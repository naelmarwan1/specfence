import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema, type CallToolResult, type Tool } from "@modelcontextprotocol/sdk/types.js";
import { REDACTED, type Attempt, type Audit } from "../audit/audit.js";
import { decide, READS, type Decision, type Limits, type Policy } from "../policy/policy.js";
import { inputSchema, type Operation } from "../spec/spec.js";

export const VERSION = "0.4.0";
const MAX_BODY = 100_000; // characters of upstream response handed to the model
const TIMEOUT_MS = 30_000;

export interface Fence {
  policy: Policy;
  operations: Operation[];
  auth?: { header: string; value: string };
  audit?: Audit;
  budget?: Budget; // created from policy.limits on the first call when absent
}

export interface Plan {
  op: Operation;
  decision: Decision;
}

/** Every operation with its policy decision. The exposed tools are the allowed ones. */
export function plan(policy: Policy, ops: Operation[]): Plan[] {
  return ops.map((op) => ({ op, decision: decide(policy, op.method, op.path) }));
}

export function toTool(op: Operation): Tool {
  const text = [op.summary, op.description].filter(Boolean).join("\n\n").slice(0, 1000);
  return {
    name: op.name,
    description: `${op.method} ${op.path}${text ? `\n\n${text}` : ""}`,
    inputSchema: inputSchema(op) as Tool["inputSchema"],
    annotations: annotations(op.method),
  };
}

/** M6: hints from the HTTP method. A write is assumed destructive, because the spec can't prove otherwise. */
export function annotations(method: string): NonNullable<Tool["annotations"]> {
  const read = READS.includes(method);
  return { readOnlyHint: read, destructiveHint: !read, idempotentHint: read || method === "PUT" || method === "DELETE", openWorldHint: true };
}

/** M4: a token bucket for requests_per_minute and a hard cap for max_calls_per_session. Only calls about to reach the upstream count. */
export class Budget {
  private calls = 0;
  private tokens: number;
  private last: number;

  constructor(
    private readonly limits: Limits = {},
    private readonly now = () => performance.now(),
  ) {
    this.tokens = limits.requests_per_minute ?? 0;
    this.last = now();
  }

  /** undefined when the call may go ahead; otherwise the denial the agent gets. */
  take(): { error: string; rule: string; reason: string; fix: string; retry_after_s?: number } | undefined {
    const { requests_per_minute: rpm, max_calls_per_session: cap } = this.limits;
    if (cap !== undefined && this.calls >= cap)
      return { error: "budget_exhausted", rule: "limits: max_calls_per_session", reason: `this session has used all ${cap} calls: stop and report`, fix: "raise limits.max_calls_per_session or start a new session" };
    if (rpm !== undefined) {
      const t = this.now();
      this.tokens = Math.min(rpm, this.tokens + ((t - this.last) / 60_000) * rpm);
      this.last = t;
      if (this.tokens < 1) {
        const retry_after_s = Math.ceil(((1 - this.tokens) * 60) / rpm);
        return { error: "rate_limited", rule: "limits: requests_per_minute", reason: `more than ${rpm} calls a minute`, fix: `wait ${retry_after_s}s, or raise limits.requests_per_minute`, retry_after_s };
      }
      this.tokens -= 1;
    }
    this.calls++;
    return undefined;
  }
}

export function createServer(fence: Fence): Server {
  const plans = plan(fence.policy, fence.operations);
  const tools = plans.filter((p) => p.decision.allow).map((p) => toTool(p.op));
  const server = new Server(
    { name: "specfence", version: VERSION },
    {
      capabilities: { tools: {} },
      instructions: `Tools are fenced by a policy file (mode ${fence.policy.mode}). ${
        fence.policy.mode === "read_only" ? "This server is read-only." : "Tools marked destructive change real data; each one was opened deliberately in the policy."
      } A denied call names the rule that blocked it: do not retry it, report it. On budget_exhausted, stop. On rate_limited, wait retry_after_s before the next call.`,
    },
  );
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools }));
  server.setRequestHandler(CallToolRequestSchema, async (req) => callTool(fence, plans, req.params.name, req.params.arguments ?? {}));
  return server;
}

/** Runs one tool call and records the attempt, allowed or denied, before the agent sees any result. */
export async function callTool(fence: Fence, plans: Plan[], name: string, args: Record<string, unknown>): Promise<CallToolResult> {
  return (await call(fence, plans, name, args)).result;
}

/** callTool, plus the attempt as the audit log saw it: replay reads the status and the response from it. */
export async function call(fence: Fence, plans: Plan[], name: string, args: Record<string, unknown>): Promise<{ result: CallToolResult; attempt: Attempt }> {
  const audit = fence.audit;
  const a: Attempt = { ts: new Date().toISOString(), tool: name, method: null, path: null, decision: "deny", rule: "unknown tool", status: null, latency_ms: null, args };
  const unavailable = () => {
    a.error = "audit_unavailable";
    const reason = `the audit log stopped accepting writes (${audit?.failed}); every call is denied until specfence restarts`;
    return { result: error({ error: "audit_unavailable", tool: name, reason }), attempt: a };
  };
  if (audit?.failed) return unavailable();
  const result = await run(fence, plans, a);
  if (!audit) return { result, attempt: a };
  try {
    audit.record(a);
  } catch (e) {
    audit.failed = (e as Error).message;
    return unavailable(); // fail closed: the agent gets nothing the log didn't record
  }
  return { result, attempt: a };
}

async function run(fence: Fence, plans: Plan[], a: Attempt): Promise<CallToolResult> {
  const { tool: name, args } = a;
  const fail = (detail: { error: string } & Record<string, unknown>) => {
    a.error = detail.error;
    return error(detail);
  };
  const p = plans.find((x) => x.op.name === name);
  if (!p) return fail({ error: "unknown_tool", tool: name, reason: "no operation in the spec has this tool name; see tools/list" });
  a.method = p.op.method;
  a.path = p.op.path;

  // Decided again at call time, not only when the tool list was built: a hidden tool called by name is still denied.
  const d = decide(fence.policy, p.op.method, p.op.path);
  a.decision = d.allow ? "allow" : "deny";
  a.rule = d.rule;
  if (!d.allow) return fail({ error: "denied_by_policy", tool: name, blocked: `${p.op.method} ${p.op.path}`, rule: d.rule, reason: d.reason, fix: d.fix });

  let url: URL;
  try {
    url = buildUrl(fence.policy.upstream.base_url, p.op, args);
  } catch (e) {
    return fail({ error: "invalid_arguments", tool: name, reason: (e as Error).message });
  }
  if (p.op.body?.required && args.body === undefined) return fail({ error: "invalid_arguments", tool: name, reason: 'missing required request body "body"' });

  const over = (fence.budget ??= new Budget(fence.policy.limits)).take();
  if (over) {
    a.decision = "deny";
    a.rule = over.rule;
    return fail({ ...over, tool: name });
  }

  const headers: Record<string, string> = { accept: "application/json" };
  const send = p.op.body && args.body !== undefined;
  if (send) headers["content-type"] = "application/json";
  for (const param of p.op.params) {
    const v = args[param.name];
    if (param.in === "header" && v !== undefined && v !== null) headers[param.name.toLowerCase()] = String(v);
  }
  if (fence.auth) headers[fence.auth.header.toLowerCase()] = fence.auth.value; // last, so no argument can replace it

  let res: Response;
  let text: string;
  const t0 = performance.now();
  try {
    // Redirects are not followed: following one could carry the credential to another host.
    res = await fetch(url, { method: p.op.method, headers, body: send ? JSON.stringify(args.body) : undefined, redirect: "manual", signal: AbortSignal.timeout(TIMEOUT_MS) });
    text = scrub(await res.text(), fence.auth);
  } catch (e) {
    a.latency_ms = Math.round(performance.now() - t0);
    return fail({ error: "upstream_unreachable", tool: name, reason: (e as Error).name === "TimeoutError" ? `no response within ${TIMEOUT_MS / 1000}s` : (e as Error).message });
  }
  a.latency_ms = Math.round(performance.now() - t0);
  a.status = res.status;
  a.response = text;
  const body = clip(text);
  const location = res.headers.get("location");
  if (res.status >= 300 && res.status < 400)
    return fail({ error: "upstream_redirect_not_followed", tool: name, status: res.status, location: location && scrub(location, fence.auth) });
  if (!res.ok) return fail({ error: "upstream_error", tool: name, status: res.status, body });
  return { content: [{ type: "text", text: body }] };
}

/** The credential never reaches the model or the log, even when the upstream echoes request headers back. */
function scrub(text: string, auth: Fence["auth"]): string {
  if (!auth) return text;
  for (const secret of [auth.value, auth.value.replace(/^(Bearer|Basic) /, "")]) text = text.split(secret).join(REDACTED);
  return text;
}

/** base_url + the path template with arguments filled in. Throws on anything that could leave the fenced route. */
export function buildUrl(baseUrl: string, op: Operation, args: Record<string, unknown>): URL {
  let path = op.path;
  const query = new URLSearchParams();
  for (const param of op.params) {
    const v = args[param.name];
    if (v === undefined || v === null) {
      if (param.required) throw new Error(`missing required ${param.in} parameter "${param.name}"`);
      continue;
    }
    if (param.in === "path") {
      const s = String(v);
      // A path argument must stay one segment, or the upstream could route it somewhere the policy never decided on.
      if (s === "" || s === "." || s === ".." || /[/\\]/.test(s)) throw new Error(`path parameter "${param.name}" must be a single path segment, got ${JSON.stringify(s)}`);
      path = path.split(`{${param.name}}`).join(encodeURIComponent(s));
    } else if (param.in === "query") {
      // shortcut: arrays explode into repeated keys and objects are sent as JSON; add OpenAPI style/explode when a spec needs deepObject.
      for (const item of Array.isArray(v) ? v : [v]) query.append(param.name, typeof item === "object" ? JSON.stringify(item) : String(item));
    }
  }
  if (/\{[^}]*\}/.test(path)) throw new Error(`path template ${op.path} has a parameter the spec does not declare`);
  const base = new URL(baseUrl);
  const url = new URL(base.origin + base.pathname.replace(/\/+$/, "") + path);
  if (url.origin !== base.origin) throw new Error("resolved URL left the upstream origin");
  url.search = query.toString();
  return url;
}

function error(detail: Record<string, unknown>): CallToolResult {
  return { isError: true, content: [{ type: "text", text: JSON.stringify(detail, null, 2) }] };
}

function clip(s: string): string {
  return s.length > MAX_BODY ? `${s.slice(0, MAX_BODY)}\n[specfence: response truncated at ${MAX_BODY} characters]` : s;
}
