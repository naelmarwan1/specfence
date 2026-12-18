import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema, type CallToolResult, type Tool } from "@modelcontextprotocol/sdk/types.js";
import { decide, type Decision, type Policy } from "../policy/policy.js";
import { inputSchema, type Operation } from "../spec/spec.js";

export const VERSION = "0.1.0";
const MAX_BODY = 100_000; // characters of upstream response handed to the model
const TIMEOUT_MS = 30_000;

export interface Fence {
  policy: Policy;
  operations: Operation[];
  auth?: { header: string; value: string };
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
    // v0.1 exposes reads only, so every tool is honestly read-only and idempotent.
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  };
}

export function createServer(fence: Fence): Server {
  const plans = plan(fence.policy, fence.operations);
  const tools = plans.filter((p) => p.decision.allow).map((p) => toTool(p.op));
  const server = new Server(
    { name: "specfence", version: VERSION },
    {
      capabilities: { tools: {} },
      instructions:
        "Tools are fenced by a policy file: this server is read-only. A denied call names the rule that blocked it; do not retry it, report it.",
    },
  );
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools }));
  server.setRequestHandler(CallToolRequestSchema, async (req) => callTool(fence, plans, req.params.name, req.params.arguments ?? {}));
  return server;
}

export async function callTool(fence: Fence, plans: Plan[], name: string, args: Record<string, unknown>): Promise<CallToolResult> {
  const p = plans.find((x) => x.op.name === name);
  if (!p) return error({ error: "unknown_tool", tool: name, reason: "no operation in the spec has this tool name; see tools/list" });

  // Decided again at call time, not only when the tool list was built: a hidden tool called by name is still denied.
  const d = decide(fence.policy, p.op.method, p.op.path);
  if (!d.allow) return error({ error: "denied_by_policy", tool: name, blocked: `${p.op.method} ${p.op.path}`, rule: d.rule, reason: d.reason, fix: d.fix });

  let url: URL;
  try {
    url = buildUrl(fence.policy.upstream.base_url, p.op, args);
  } catch (e) {
    return error({ error: "invalid_arguments", tool: name, reason: (e as Error).message });
  }

  const headers: Record<string, string> = { accept: "application/json" };
  for (const param of p.op.params) {
    const v = args[param.name];
    if (param.in === "header" && v !== undefined && v !== null) headers[param.name.toLowerCase()] = String(v);
  }
  if (fence.auth) headers[fence.auth.header.toLowerCase()] = fence.auth.value; // last, so no argument can replace it

  let res: Response;
  try {
    // Redirects are not followed: following one could carry the credential to another host.
    res = await fetch(url, { method: p.op.method, headers, redirect: "manual", signal: AbortSignal.timeout(TIMEOUT_MS) });
  } catch (e) {
    return error({ error: "upstream_unreachable", tool: name, reason: (e as Error).name === "TimeoutError" ? `no response within ${TIMEOUT_MS / 1000}s` : (e as Error).message });
  }
  const body = clip(await res.text());
  if (res.status >= 300 && res.status < 400)
    return error({ error: "upstream_redirect_not_followed", tool: name, status: res.status, location: res.headers.get("location") });
  if (!res.ok) return error({ error: "upstream_error", tool: name, status: res.status, body });
  return { content: [{ type: "text", text: body }] };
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
