import { readFileSync } from "node:fs";
import { Ajv } from "ajv";
import { Ajv2020 } from "ajv/dist/2020.js";
import addFormats from "ajv-formats";
import { hash, parseBody, REDACTED, redact, verifyChain } from "../audit/audit.js";
import { proxyCall, type ProxyFence } from "../proxy/proxy.js";
import { call, plan, type Fence } from "../server/server.js";
import type { Operation } from "../spec/spec.js";

/** The audit file can't be replayed. */
export class ReplayError extends Error {}

/** One recorded call that reached the upstream. */
export interface Recorded {
  line: number;
  session: string;
  tool: string;
  status: number; // HTTP status; 0 for a fence-mode call
  mcp: boolean; // recorded by a fence-mode (ADR 0004) fence: replay with replayTools
  tool_error: boolean; // fence mode: the server answered with isError
  req: Record<string, unknown>;
  res_hash: string | null;
}

export interface Outcome {
  line: number;
  tool: string;
  verdict: "pass" | "fail" | "skip";
  detail: string;
}

export interface Options {
  assertStatus?: boolean;
  assertSchema?: boolean;
  assertBody?: boolean;
  sleep?: (ms: number) => Promise<void>;
}

/**
 * The allowed calls in an audit file that reached the upstream, in order, optionally from one session (an id prefix).
 * Needs a session recorded with --record-bodies, and a log whose hash chain holds.
 */
export function readSession(file: string, session?: string): Recorded[] {
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch (e) {
    throw new ReplayError(`cannot read audit log ${file}: ${(e as Error).message}`);
  }
  const chain = verifyChain(text);
  if (chain.error) throw new ReplayError(`${file} fails verification, so it is not replayed: ${chain.error}`);
  let calls: Recorded[] = [];
  text.split("\n").forEach((raw, i) => {
    if (!raw.trim()) return;
    let l: Record<string, any>;
    try {
      l = JSON.parse(raw);
    } catch {
      throw new ReplayError(`${file}:${i + 1} is not a JSON line`);
    }
    const mcp = l.method === "MCP";
    // Denied and failed attempts never happened upstream. A fence-mode call has no status: it reached the server when it has a latency.
    if (l.decision !== "allow" || (mcp ? l.latency_ms === null || l.error === "upstream_error" : typeof l.status !== "number")) return;
    if (!l.req || typeof l.req !== "object") throw new ReplayError(`${file}:${i + 1} has no recorded arguments; record the session with serve --record-bodies`);
    if (l.req_truncated) throw new ReplayError(`${file}:${i + 1} has truncated arguments, so it can't be re-sent`);
    calls.push({ line: i + 1, session: String(l.session), tool: String(l.tool), status: mcp ? 0 : l.status, mcp, tool_error: l.error === "upstream_tool_error", req: l.req, res_hash: l.res_hash ?? null });
  });
  if (calls.length === 0) throw new ReplayError(`${file} has no allowed call that reached the upstream: nothing to replay`);
  if (session) {
    const all = [...new Set(calls.map((c) => c.session))];
    calls = calls.filter((c) => c.session.startsWith(session));
    if (calls.length === 0) throw new ReplayError(`no replayable call in session ${session}; ${file} holds ${all.join(", ")}`);
  }
  return calls;
}

/** Re-issues each recorded call through the fence, in order, and checks it. The current policy decides every call again. */
export async function replay(fence: Fence, calls: Recorded[], opts: Options = {}): Promise<Outcome[]> {
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const plans = plan(fence.policy, fence.operations);
  // OpenAPI 3.1 schemas are JSON Schema 2020-12; 3.0 (and converted Swagger 2.0) schemas are closest to draft-07.
  const v31 = fence.openapi?.startsWith("3.1") === true;
  const ajv = v31 ? new Ajv2020({ strict: false, logger: false }) : new Ajv({ strict: false, logger: false });
  addFormats.default(ajv); // date-time, email, uuid, uri, ...; unknown formats are ignored
  for (const [name, ok] of Object.entries(NUMBER_FORMATS)) ajv.addFormat(name, { type: "number", validate: ok });
  const redactPaths = fence.policy.audit?.redact ?? [];
  const out: Outcome[] = [];

  for (const c of calls) {
    const verdict = (v: Outcome["verdict"], detail: string) => out.push({ line: c.line, tool: c.tool, verdict: v, detail });
    if (JSON.stringify(c.req).includes(JSON.stringify(REDACTED))) {
      verdict("skip", "arguments were redacted when recorded");
      continue;
    }
    let r = await call(fence, plans, c.tool, c.req);
    for (let tries = 0; r.attempt.error === "rate_limited" && tries < 10; tries++) {
      await sleep(detailOf(r.result).retry_after_s * 1000);
      r = await call(fence, plans, c.tool, c.req);
    }
    const a = r.attempt;
    if (a.status === null || a.error === "audit_unavailable") {
      const d = detailOf(r.result);
      verdict("fail", `${d.error}: ${d.reason}${d.rule ? ` (${d.rule})` : ""}`);
      continue;
    }
    if (opts.assertStatus && a.status !== c.status) {
      verdict("fail", `expected status ${c.status}, got ${a.status}`);
      continue;
    }
    // The same redaction and hashing the audit log used, so an unchanged body hashes the same.
    if (opts.assertBody && hash(redact({ body: parseBody(a.response ?? "") }, redactPaths)) !== c.res_hash) {
      verdict("fail", `${a.status}: the response body differs from the recorded one`);
      continue;
    }
    if (!opts.assertSchema) {
      verdict("pass", String(a.status));
      continue;
    }
    const schema = schemaFor(fence.operations.find((o) => o.name === c.tool)!, a.status);
    if (!schema) {
      verdict("pass", `${a.status}, no JSON response schema in the spec to check`);
      continue;
    }
    let validate: ReturnType<typeof ajv.compile>;
    let body: unknown;
    try {
      validate = ajv.compile(v31 ? schema : draft07(schema));
    } catch (e) {
      verdict("fail", `${a.status}: the spec's response schema does not compile: ${(e as Error).message}`);
      continue;
    }
    try {
      body = JSON.parse(a.response ?? "");
    } catch {
      verdict("fail", `${a.status}: the response is not JSON, but the spec declares a JSON schema`);
      continue;
    }
    if (validate(body)) verdict("pass", `${a.status}, matches the spec's schema`);
    else verdict("fail", `${a.status}: the response breaks the spec's schema: ${ajv.errorsText(validate.errors, { dataVar: "body" })}`);
  }
  return out;
}

/**
 * Fence mode's replay(): each recorded call goes through proxyCall, so the current policy and budgets decide it again.
 * --assert-status expects the same outcome (a result or a tool error) and --assert-body the same redacted result.
 * structuredContent that breaks the tool's outputSchema fails every replay: the MCP client refuses it.
 */
export async function replayTools(f: ProxyFence, calls: Recorded[], opts: Options = {}): Promise<Outcome[]> {
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const redactPaths = f.policy.audit?.redact ?? [];
  const out: Outcome[] = [];
  for (const c of calls) {
    const verdict = (v: Outcome["verdict"], detail: string) => out.push({ line: c.line, tool: c.tool, verdict: v, detail });
    if (JSON.stringify(c.req).includes(JSON.stringify(REDACTED))) {
      verdict("skip", "arguments were redacted when recorded");
      continue;
    }
    let r = await proxyCall(f, c.tool, c.req);
    for (let tries = 0; r.attempt.error === "rate_limited" && tries < 10; tries++) {
      await sleep(detailOf(r.result).retry_after_s * 1000);
      r = await proxyCall(f, c.tool, c.req);
    }
    const a = r.attempt;
    if (a.latency_ms === null || a.error === "upstream_error" || a.error === "audit_unavailable") {
      const d = detailOf(r.result);
      verdict("fail", `${d.error}: ${d.reason}${d.rule ? ` (${d.rule})` : ""}`);
      continue;
    }
    const got = a.error === "upstream_tool_error" ? "tool error" : "result";
    if (opts.assertStatus && (a.error === "upstream_tool_error") !== c.tool_error) {
      verdict("fail", `expected ${c.tool_error ? "tool error" : "result"}, got ${got}`);
      continue;
    }
    if (opts.assertBody && hash(redact({ body: parseBody(a.response ?? "") }, redactPaths)) !== c.res_hash) {
      verdict("fail", `${got}: differs from the recorded one`);
      continue;
    }
    if (!opts.assertSchema) {
      verdict("pass", got);
      continue;
    }
    // The MCP client already refuses structuredContent that breaks the tool's outputSchema (an upstream_error above).
    const declared = (await f.upstream.tools()).find((t) => t.name === c.tool)?.outputSchema !== undefined;
    if (got === "tool error") verdict("pass", `${got}, which no outputSchema covers`);
    else verdict("pass", declared ? `${got}, matches the tool's outputSchema` : `${got}, the tool declares no outputSchema to check`);
  }
  return out;
}

const NUMBER_FORMATS: Record<string, (n: number) => boolean> = {
  int32: (n) => Number.isInteger(n) && n >= -(2 ** 31) && n < 2 ** 31,
  int64: (n) => Number.isInteger(n),
  float: Number.isFinite,
  double: Number.isFinite,
};

/** OpenAPI 3.0 keeps draft-04's boolean exclusiveMinimum/exclusiveMaximum; draft-07 wants the bound itself. */
function draft07(s: unknown): any {
  if (Array.isArray(s)) return s.map(draft07);
  if (!s || typeof s !== "object") return s;
  const out: Record<string, any> = Object.fromEntries(Object.entries(s).map(([k, v]) => [k, draft07(v)]));
  for (const [ex, bound] of [["exclusiveMinimum", "minimum"], ["exclusiveMaximum", "maximum"]]) {
    if (typeof out[ex] !== "boolean") continue;
    if (out[ex] && typeof out[bound] === "number") {
      out[ex] = out[bound];
      delete out[bound];
    } else delete out[ex];
  }
  return out;
}

/** The exact status, then its class ("4XX"), then "default". */
export function schemaFor(op: Operation, status: number): Record<string, unknown> | undefined {
  const r = op.responses;
  return r[String(status)] ?? r[`${String(status)[0]}XX`] ?? r.DEFAULT;
}

function detailOf(result: { content: unknown[] }): Record<string, any> {
  return JSON.parse((result.content[0] as { text: string }).text);
}
