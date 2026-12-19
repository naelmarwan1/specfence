import { readFileSync } from "node:fs";
import { Ajv } from "ajv";
import { REDACTED } from "../audit/audit.js";
import { call, plan, type Fence } from "../server/server.js";
import type { Operation } from "../spec/spec.js";

/** The audit file can't be replayed. */
export class ReplayError extends Error {}

/** One recorded call that reached the upstream. */
export interface Recorded {
  line: number;
  session: string;
  tool: string;
  status: number;
  req: Record<string, unknown>;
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
  sleep?: (ms: number) => Promise<void>;
}

/** The allowed calls in an audit file that reached the upstream, in order. Needs a session recorded with --record-bodies. */
export function readSession(file: string): Recorded[] {
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch (e) {
    throw new ReplayError(`cannot read audit log ${file}: ${(e as Error).message}`);
  }
  const calls: Recorded[] = [];
  text.split("\n").forEach((raw, i) => {
    if (!raw.trim()) return;
    let l: Record<string, any>;
    try {
      l = JSON.parse(raw);
    } catch {
      throw new ReplayError(`${file}:${i + 1} is not a JSON line`);
    }
    if (l.decision !== "allow" || typeof l.status !== "number") return; // denied and failed attempts never happened upstream
    if (!l.req || typeof l.req !== "object") throw new ReplayError(`${file}:${i + 1} has no recorded arguments; record the session with serve --record-bodies`);
    calls.push({ line: i + 1, session: String(l.session), tool: String(l.tool), status: l.status, req: l.req });
  });
  if (calls.length === 0) throw new ReplayError(`${file} has no allowed call that reached the upstream: nothing to replay`);
  return calls;
}

/** Re-issues each recorded call through the fence, in order, and checks it. The current policy decides every call again. */
export async function replay(fence: Fence, calls: Recorded[], opts: Options = {}): Promise<Outcome[]> {
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const plans = plan(fence.policy, fence.operations);
  // shortcut: draft-07 validation for OpenAPI 3.0 and 3.1 alike, formats unchecked; use Ajv2020 if a 3.1 spec needs prefixItems or $defs.
  const ajv = new Ajv({ strict: false, validateFormats: false, logger: false });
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
      validate = ajv.compile(schema);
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

/** The exact status, then its class ("4XX"), then "default". */
export function schemaFor(op: Operation, status: number): Record<string, unknown> | undefined {
  const r = op.responses;
  return r[String(status)] ?? r[`${String(status)[0]}XX`] ?? r.DEFAULT;
}

function detailOf(result: { content: unknown[] }): Record<string, any> {
  return JSON.parse((result.content[0] as { text: string }).text);
}
