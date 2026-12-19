#!/usr/bin/env node
/**
 * specfence: policy-scoped MCP servers from OpenAPI specs.
 *
 *   specfence check [--policy specfence.yaml]   validate the policy against the spec, print the effective tool list
 *   specfence serve [--policy specfence.yaml] [--record-bodies] [--http [--host 127.0.0.1] [--port 8787]]   run the fenced MCP server
 *   specfence replay <audit.jsonl> [--policy specfence.yaml] [--assert-status] [--assert-schema] [--assert-body] [--session <id>]
 *   specfence verify <audit.jsonl>   check an audit log's hash chain
 *   specfence init --spec <path|url> [--policy specfence.yaml] [--base-url <url>] [--force]   scaffold a policy
 *   specfence init --url <url> | -- <command> [args...]                                        scaffold a fence-mode policy
 *
 * A policy with server: instead of spec: is fence mode (ADR 0004): the same fence in front of an existing MCP server.
 *
 * See README.md and docs/adr/.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";
import type { Tool } from "@modelcontextprotocol/sdk/types.js";
import { scaffold, scaffoldServer } from "./init/init.js";
import { parseArgs } from "node:util";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { Audit, verifyChain } from "./audit/audit.js";
import { loadAnyPolicy, loadPolicy, parseFencePolicy, parsePolicy, pinHost, PolicyError, READS, resolveAuth, type FencePolicy, type McpServer, type Policy, type Route, type ToolRule } from "./policy/policy.js";
import { connectUpstream, createProxyServer, openProxy, pinServerHost, planTools, type ProxyFence, type Upstream } from "./proxy/proxy.js";
import { readSession, replay, ReplayError, replayTools } from "./replay/replay.js";
import { DEFAULT_MAX_SESSIONS, isLoopback, MIN_TOKEN_LENGTH, openFence, serveHttp } from "./server/http.js";
import { createServer, plan, VERSION, type Fence } from "./server/server.js";
import { danglingRefs, INVISIBLE, loadSpec, operations, SpecError, type Operation } from "./spec/spec.js";

const USAGE = `specfence ${VERSION}: policy-scoped MCP servers from OpenAPI specs, or a fence in front of an existing MCP server

Usage:
  specfence init --spec <path|url>            scaffold specfence.yaml from a spec: read_only, every write closed
  specfence init --url <url> | -- <command> [args...]
                                              scaffold a fence-mode policy for an MCP server, from its tool list
  specfence check [--policy specfence.yaml]   validate the policy against the spec (or the server's tools) and print the effective tool list
  specfence serve [--policy specfence.yaml]   run the fenced MCP server on stdio, or on Streamable HTTP with --http
  specfence replay <audit.jsonl> [--policy specfence.yaml]
                                              re-issue a recorded session's allowed calls through the fence, in order
  specfence verify <audit.jsonl>              check an audit log's hash chain; prints the last line's hash to pin elsewhere

A policy with server: instead of spec: fences an existing MCP server (fence mode). Every command works with either kind.

Options:
  -p, --policy <file>   policy file (default: specfence.yaml)
  --spec <path|url>     init: the OpenAPI 3.x or Swagger 2.0 document
  --url <url>           init: a Streamable HTTP MCP server to fence
  --base-url <url>      init: the upstream to fence, when the spec's servers don't name it
  --force               init: overwrite an existing policy file
  --record-bodies       serve: write redacted arguments and responses to the audit log, not only their hashes
  --http                serve: Streamable HTTP at /mcp instead of stdio; clients send Authorization: Bearer $SPECFENCE_TOKEN
  --host <address>      serve --http: interface to bind (default 127.0.0.1)
  --port <n>            serve --http: port (default 8787)
  --assert-status       replay: each call must return the status it returned when recorded (fence mode: a result or a tool error, as recorded)
  --assert-schema       replay: each response must match the spec's JSON schema for its status (fence mode: the tool's outputSchema)
  --assert-body         replay: each response body must hash the same as the recorded one, after redaction
  --session <id>        replay: only the session whose id starts with this
  -h, --help            show this help
  -v, --version         print the version

Exit codes: 0 success, 1 a replayed call failed or the policy, spec or audit log is unusable, 2 usage error.`;

async function main(argv: string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: { policy: { type: "string", short: "p", default: "specfence.yaml" }, help: { type: "boolean", short: "h" }, version: { type: "boolean", short: "v" }, "record-bodies": { type: "boolean" },
      "assert-status": { type: "boolean" },
      "assert-schema": { type: "boolean" },
      "assert-body": { type: "boolean" },
      session: { type: "string" },
      spec: { type: "string" },
      url: { type: "string" },
      "base-url": { type: "string" },
      force: { type: "boolean" },
      http: { type: "boolean" },
      host: { type: "string" },
      port: { type: "string" },
    },
  });
  const [command, ...rest] = positionals;
  if (values.version || values.help || !command) {
    out(values.version ? VERSION : USAGE);
    return command || values.version || values.help ? 0 : 1;
  }
  if (command !== "init" && (values.spec || values["base-url"] || values.force || values.url)) throw new UsageError("--spec, --url, --base-url and --force apply to init only");
  if (command === "init") {
    if ([values.spec, values.url, rest.length > 0].filter(Boolean).length !== 1)
      throw new UsageError("init needs one of --spec <path|url> (an OpenAPI spec), --url <url> (an MCP server) or -- <command> [args...] (an MCP server to start)");
    if (values["base-url"] && !values.spec) throw new UsageError("--base-url applies to init --spec only");
    if (values.spec) return init(values.spec, values.policy, values["base-url"], values.force === true);
    const server: McpServer = values.url ? { url: values.url, allowed_hosts: ["*"] } : { command: rest[0], args: rest.slice(1), env: {} };
    return initServer(server, values.policy, values.force === true);
  }
  if (command !== "serve" && (values["record-bodies"] || values.http)) throw new UsageError("--record-bodies and --http apply to serve only");
  if (!values.http && (values.host || values.port)) throw new UsageError("--host and --port apply to serve --http only");
  if (command !== "replay" && (values["assert-status"] || values["assert-schema"] || values["assert-body"] || values.session))
    throw new UsageError("--assert-status, --assert-schema, --assert-body and --session apply to replay only");
  if (command === "replay" || command === "verify") {
    if (rest.length !== 1) throw new UsageError(`${command} takes one audit log: specfence ${command} <audit.jsonl>`);
    if (command === "verify") return verify(rest[0]);
    return replayCommand(values.policy, rest[0], {
      assertStatus: values["assert-status"] === true,
      assertSchema: values["assert-schema"] === true,
      assertBody: values["assert-body"] === true,
      session: values.session,
    });
  }
  if (rest.length) throw new UsageError(`unexpected argument: ${rest[0]}`);
  if (command === "check") {
    const fenced = fenceMode(values.policy);
    return fenced ? checkMcp(fenced) : check(values.policy);
  }
  if (command === "serve") {
    const fenced = fenceMode(values.policy);
    const port = Number(values.port ?? 8787);
    if (!Number.isInteger(port) || port < 0 || port > 65535) throw new UsageError(`--port must be 0 to 65535, got ${values.port}`);
    const http = values.http ? { host: values.host ?? "127.0.0.1", port } : undefined;
    if (fenced) return serveMcp(fenced, values["record-bodies"] === true, http);
    if (!http) return serve(values.policy, values["record-bodies"] === true);
    return serveOverHttp(values.policy, values["record-bodies"] === true, http.host, http.port);
  }
  throw new UsageError(`unknown command "${command}"; run specfence --help`);
}

async function load(file: string): Promise<{ policy: Policy; pinned: string; ops: Operation[]; openapi: string; invisible: number; dangling: string[] }> {
  const policy = loadPolicy(file);
  const pinned = pinHost(policy);
  const doc = await loadSpec(policy.spec);
  const invisible = (JSON.stringify(doc).match(INVISIBLE) ?? []).length;
  return { policy, pinned, ops: operations(doc), openapi: String(doc.openapi), invisible, dangling: danglingRefs(doc) };
}

async function check(file: string): Promise<number> {
  const { policy, pinned, ops, invisible, dangling } = await load(file);
  const plans = plan(policy, ops);
  const exposed = plans.filter((p) => p.decision.allow);
  const denied = plans.filter((p) => !p.decision.allow);
  const unused = (rs: Route[], field: string) =>
    rs.filter((r) => !ops.some((o) => (r.method === "**" || r.method === o.method) && r.re.test(o.path))).map((r) => `${field} "${r.raw}" matches no operation in the spec`);
  const warnings = [...policy.warnings, ...unused(policy.tools.allow, "tools.allow"), ...unused(policy.tools.deny, "tools.deny"), ...unused(policy.tools.unlock, "tools.unlock")];
  if (policy.auth) warnings.push(...authNote(policy));
  if (dangling.length) warnings.push(`the spec references ${dangling.length} schema(s) it doesn't define, read as open schemas: ${dangling.slice(0, 4).map((r) => r.slice("#/components/schemas/".length)).join(", ")}${dangling.length > 4 ? ", ..." : ""}`);
  if (invisible) warnings.push(`the spec contains ${invisible} invisible character(s) (zero-width, bidi or tag); they are stripped from what the model sees, but check who wrote this spec`);

  const w = Math.max(4, ...plans.map((p) => p.op.name.length));
  const row = (p: (typeof plans)[number]) => `  ${p.op.name.padEnd(w)}  ${p.op.method.padEnd(6)} ${p.op.path}  (${p.decision.rule})`;
  out(`policy    ${file} (mode ${policy.mode})`);
  out(`upstream  ${policy.upstream.base_url}  pinned by "${pinned}"`);
  out(`spec      ${policy.spec}  ${ops.length} operations`);
  out(`limits    ${limitsLine(policy.limits)}`);
  out(`audit     ${auditLine(policy.audit)}`);
  out(`\nexposed (${exposed.length})`);
  out(exposed.length ? exposed.map(row).join("\n") : "  none");
  out(`\ndenied (${denied.length})`);
  out(denied.length ? denied.map(row).join("\n") : "  none");
  if (warnings.length) out(`\nwarnings\n${warnings.map((x) => `  ${x}`).join("\n")}`);
  return 0;
}

function authNote(policy: Policy): string[] {
  try {
    resolveAuth(policy);
    return [];
  } catch (e) {
    return [`${(e as Error).message}; serve will refuse to start without it`];
  }
}

/** Everything serve and replay share: the policy, the spec, the credential and the audit log. Warnings go to stderr. */
async function fence(file: string, recordBodies: boolean): Promise<{ fence: Fence; pinned: string }> {
  const { policy, pinned, ops, openapi } = await load(file);
  const auth = resolveAuth(policy);
  const audit = openAudit(policy, recordBodies);
  return { fence: { policy, operations: ops, auth, audit, openapi }, pinned };
}

/** Opens the audit log, or refuses to start; logs the policy's warnings. */
function openAudit(policy: Policy | FencePolicy, recordBodies: boolean): Audit | undefined {
  if (recordBodies && !policy.audit) throw new UsageError("--record-bodies needs audit.path in the policy");
  let audit: Audit | undefined;
  try {
    audit = policy.audit && new Audit(policy.audit.path, policy.audit.redact, recordBodies);
  } catch (e) {
    throw new PolicyError(`refusing to start: cannot open the audit log: ${(e as Error).message}`);
  }
  for (const w of policy.warnings) log(`warning: ${w}`);
  if (audit) log(`audit: ${audit.file} (session ${audit.session}${recordBodies ? ", bodies recorded" : ", hashes only"})`);
  return audit;
}

/** The fence-mode policy in this file, or undefined for an OpenAPI policy. */
function fenceMode(file: string): FencePolicy | undefined {
  const p = loadAnyPolicy(file);
  return p.kind === "mcp" ? p.policy : undefined;
}

async function connect(policy: FencePolicy): Promise<Upstream> {
  try {
    return await connectUpstream(policy);
  } catch (e) {
    if (e instanceof PolicyError) throw e;
    throw new PolicyError(`refusing to start: cannot connect to the fenced MCP server: ${(e as Error).message}`);
  }
}

const limitsLine = (l: Policy["limits"]) =>
  l ? [l.requests_per_minute && `${l.requests_per_minute}/min`, l.max_calls_per_session && `${l.max_calls_per_session} calls per session`, l.max_sessions && `${l.max_sessions} sessions (--http)`].filter(Boolean).join(", ") || "none" : "none";
const auditLine = (a: Policy["audit"]) => (a ? `${a.path}  redacting ${a.redact.length} path(s)` : "none");

/** check, in fence mode: starts or reaches the server, lists its tools, and shows what the policy makes of each. */
async function checkMcp(policy: FencePolicy): Promise<number> {
  const pinned = pinServerHost(policy);
  const upstream = await connect(policy);
  try {
    const tools = await upstream.tools();
    const plans = planTools(policy, tools);
    const exposed = plans.filter((p) => p.decision.allow);
    const denied = plans.filter((p) => !p.decision.allow);
    const unused = (rs: ToolRule[], field: string) => rs.filter((r) => !tools.some((t) => r.re.test(t.name))).map((r) => `${field} "${r.raw}" matches no tool on the server`);
    const invisible = (JSON.stringify(tools).match(INVISIBLE) ?? []).length;
    const warnings = [...policy.warnings, ...unused(policy.tools.allow, "tools.allow"), ...unused(policy.tools.deny, "tools.deny"), ...unused(policy.tools.unlock, "tools.unlock")];
    if (invisible) warnings.push(`the server's tool list contains ${invisible} invisible character(s) (zero-width, bidi or tag); they are stripped from what the model sees, but check who wrote this server`);
    if (exposed.some((p) => p.read)) warnings.push("reads are the tools the server itself marks readOnlyHint: true: review the exposed list, the server's labels decide it");

    const w = Math.max(4, ...plans.map((p) => p.tool.name.length));
    const row = (p: (typeof plans)[number]) => `  ${p.tool.name.padEnd(w)}  ${p.read ? "read " : "write"}  (${p.decision.rule})`;
    out(`policy    fence mode, mode ${policy.mode}`);
    out(`server    ${upstream.label}${pinned ? `  pinned by "${pinned}"` : ""}  ${tools.length} tools`);
    out(`limits    ${limitsLine(policy.limits)}`);
    out(`audit     ${auditLine(policy.audit)}`);
    out(`\nexposed (${exposed.length})`);
    out(exposed.length ? exposed.map(row).join("\n") : "  none");
    out(`\ndenied (${denied.length})`);
    out(denied.length ? denied.map(row).join("\n") : "  none");
    if (warnings.length) out(`\nwarnings\n${warnings.map((x) => `  ${x}`).join("\n")}`);
  } finally {
    await upstream.close();
  }
  return 0;
}

/** serve, in fence mode: the server behind the fence is shared by every session; stopping specfence stops it too. */
async function serveMcp(policy: FencePolicy, recordBodies: boolean, http?: { host: string; port: number }): Promise<number> {
  const token = http && httpToken();
  const pinned = pinServerHost(policy);
  const audit = openAudit(policy, recordBodies);
  const upstream = await connect(policy);
  const plans = planTools(policy, await upstream.tools());
  const exposed = plans.filter((p) => p.decision.allow);
  const writes = exposed.filter((p) => !p.read).length;
  log(`specfence ${VERSION}: fencing ${exposed.length} of ${plans.length} tools (${writes} write${writes === 1 ? "" : "s"}, mode ${policy.mode}) of ${upstream.label}${pinned ? ` (pinned by "${pinned}")` : ""}`);
  const base: ProxyFence = { policy, upstream, audit };
  const stop = () => void upstream.close().finally(() => process.exit(0));
  if (!http) {
    await createProxyServer(base).connect(new StdioServerTransport());
    process.stdin.once("end", stop); // the agent hung up: stop the server behind the fence too
    return -1;
  }
  if (!isLoopback(http.host)) log(`warning: binding ${http.host} exposes the fence beyond this machine over plain HTTP; the token is the only lock, so put TLS in front`);
  const h = await serveHttp(openProxy(base), policy.limits ?? {}, { ...http, token: token! });
  const sessions = policy.limits?.max_sessions ?? DEFAULT_MAX_SESSIONS;
  log(`listening on ${h.url}, at most ${sessions} session${sessions === 1 ? "" : "s"}; stop with Ctrl-C`);
  for (const signal of ["SIGINT", "SIGTERM"] as const) process.once(signal, () => void h.close().then(stop));
  return -1;
}

function httpToken(): string {
  const token = process.env.SPECFENCE_TOKEN ?? "";
  if (token.length < MIN_TOKEN_LENGTH)
    throw new UsageError(`serve --http needs SPECFENCE_TOKEN, at least ${MIN_TOKEN_LENGTH} characters (openssl rand -hex 32): every client must send it`);
  return token;
}

async function serve(file: string, recordBodies: boolean): Promise<number> {
  const { fence: f, pinned } = await fence(file, recordBodies);
  const { policy, operations: ops } = f;
  const server = createServer(f);
  const exposed = plan(policy, ops).filter((p) => p.decision.allow);
  const writes = exposed.filter((p) => !READS.includes(p.op.method)).length;
  log(`specfence ${VERSION}: serving ${exposed.length} of ${ops.length} operations (${writes} write${writes === 1 ? "" : "s"}, mode ${policy.mode}) for ${new URL(policy.upstream.base_url).host} (pinned by "${pinned}")`);
  await server.connect(new StdioServerTransport());
  return -1; // keep running until the client closes stdin
}

async function serveOverHttp(file: string, recordBodies: boolean, host: string, port: number): Promise<number> {
  const token = httpToken();
  const { fence: f, pinned } = await fence(file, recordBodies);
  const { policy, operations: ops } = f;
  if (!isLoopback(host)) log(`warning: binding ${host} exposes the fence beyond this machine over plain HTTP; the token is the only lock, so put TLS in front`);
  const http = await serveHttp(openFence(f), policy.limits ?? {}, { host, port, token });
  const exposed = plan(policy, ops).filter((p) => p.decision.allow);
  const writes = exposed.filter((p) => !READS.includes(p.op.method)).length;
  const sessions = policy.limits?.max_sessions ?? DEFAULT_MAX_SESSIONS;
  log(`specfence ${VERSION}: serving ${exposed.length} of ${ops.length} operations (${writes} write${writes === 1 ? "" : "s"}, mode ${policy.mode}) for ${new URL(policy.upstream.base_url).host} (pinned by "${pinned}")`);
  log(`listening on ${http.url}, at most ${sessions} session${sessions === 1 ? "" : "s"}; stop with Ctrl-C`);
  for (const signal of ["SIGINT", "SIGTERM"] as const) process.once(signal, () => void http.close().then(() => process.exit(0)));
  return -1; // keep running until a signal
}

async function replayCommand(file: string, logFile: string, opts: { assertStatus: boolean; assertSchema: boolean; assertBody: boolean; session?: string }): Promise<number> {
  const calls = readSession(logFile, opts.session);
  const fenced = fenceMode(file);
  if (calls.some((c) => c.mcp !== !!fenced))
    throw new ReplayError(`${logFile} was recorded by ${fenced ? "an OpenAPI" : "a fence-mode"} policy; replay it with one of the same kind`);
  const header = (target: string) => {
    out(`replay    ${logFile}  ${calls.length} call(s) from ${new Set(calls.map((c) => c.session)).size} session(s)`);
    out(`target    ${target}`);
    out(`asserts   ${[opts.assertStatus && (fenced ? "outcome" : "status"), opts.assertSchema && "schema", opts.assertBody && "body"].filter(Boolean).join(", ") || "none: a call passes when it reaches the upstream"}\n`);
  };
  let results;
  if (fenced) {
    const pinned = pinServerHost(fenced);
    const audit = openAudit(fenced, false);
    const upstream = await connect(fenced);
    try {
      header(`${upstream.label}${pinned ? `  pinned by "${pinned}"` : ""}`);
      results = await replayTools({ policy: fenced, upstream, audit }, calls, opts);
    } finally {
      await upstream.close();
    }
  } else {
    const { fence: f, pinned } = await fence(file, false);
    header(`${f.policy.upstream.base_url}  pinned by "${pinned}"`);
    results = await replay(f, calls, opts);
  }
  const w = Math.max(...results.map((r) => r.tool.length));
  for (const r of results) out(`${r.verdict.toUpperCase().padEnd(4)}  ${r.tool.padEnd(w)}  ${r.detail}  (line ${r.line})`);
  const n = (v: string) => results.filter((r) => r.verdict === v).length;
  out(`\n${n("pass")} passed, ${n("fail")} failed, ${n("skip")} skipped`);
  return n("fail") ? 1 : 0;
}

async function init(spec: string, policyFile: string, baseUrl: string | undefined, force: boolean): Promise<number> {
  if (existsSync(policyFile) && !force) throw new UsageError(`${policyFile} exists; pass --force to overwrite it`);
  const url = /^https?:\/\//i.test(spec);
  const source = url ? spec : resolve(spec);
  const doc = await loadSpec(source);
  const ref = url ? spec : relative(dirname(resolve(policyFile)), source) || ".";
  const text = scaffold(doc, { spec: url || ref.startsWith(".") ? ref : `./${ref}`, specSource: source, baseUrl });
  loadPolicyText(text, policyFile); // never write a policy specfence itself would refuse
  mkdirSync(dirname(resolve(policyFile)), { recursive: true });
  writeFileSync(policyFile, text);
  const writes = (text.match(/^ {2}# {3}- /gm) ?? []).length;
  out(`wrote ${policyFile}: read_only, ${writes} write(s) listed under unlock but left closed`);
  out(`next: review it, then run specfence check --policy ${policyFile}`);
  return 0;
}

/** init, in fence mode: starts or reaches the server, lists its tools, and writes a read_only policy for them. */
async function initServer(server: McpServer, policyFile: string, force: boolean): Promise<number> {
  if (existsSync(policyFile) && !force) throw new UsageError(`${policyFile} exists; pass --force to overwrite it`);
  if ("url" in server) server.url = new URL(server.url).href; // refuse a malformed URL before connecting
  const empty = { allow: [], unlock: [], deny: [], redact: [] };
  const upstream = await connect({ server: "command" in server ? { ...server, cwd: process.cwd() } : server, mode: "read_only", tools: empty, warnings: [] });
  let tools: Tool[];
  try {
    tools = await upstream.tools();
  } finally {
    await upstream.close();
  }
  const dir = dirname(resolve(policyFile));
  // The server runs where init ran, so relative paths in args keep meaning what they meant here.
  const text = scaffoldServer("command" in server ? { ...server, cwd: relative(dir, process.cwd()) || "." } : server, tools);
  parseFencePolicy(text, dir); // never write a policy specfence itself would refuse
  mkdirSync(dir, { recursive: true });
  writeFileSync(policyFile, text);
  const reads = tools.filter((t) => t.annotations?.readOnlyHint === true).length;
  out(`wrote ${policyFile}: read_only, ${reads} read(s) allowed, ${tools.length - reads} other tool(s) listed under unlock but left closed`);
  out(`next: review it, then run specfence check --policy ${policyFile}`);
  return 0;
}

function loadPolicyText(text: string, policyFile: string): void {
  parsePolicy(text, dirname(resolve(policyFile)), { API_TOKEN: "x", API_BASE_URL: "http://localhost" });
}

function verify(logFile: string): number {
  let text: string;
  try {
    text = readFileSync(logFile, "utf8");
  } catch (e) {
    throw new ReplayError(`cannot read audit log ${logFile}: ${(e as Error).message}`);
  }
  const v = verifyChain(text);
  if (v.error) {
    out(`broken    ${logFile}: ${v.error}`);
    return 1;
  }
  if (v.lines > 0 && v.lines === v.unchained) {
    out(`unverifiable  ${logFile}: no line carries a hash chain (written before audit lines were chained)`);
    return 1;
  }
  out(`ok        ${logFile}: ${v.lines} line(s), hash chain intact${v.unchained ? `; the first ${v.unchained} predate the chain` : ""}`);
  out(`last      ${v.last ?? "none"}  (pin this elsewhere to detect lines cut from the end)`);
  return 0;
}

class UsageError extends Error {}
const out = (s: string) => process.stdout.write(`${s}\n`);
const log = (s: string) => process.stderr.write(`${s}\n`); // stdout belongs to the MCP protocol in serve mode

main(process.argv.slice(2)).then(
  (code) => {
    if (code >= 0) process.exitCode = code;
  },
  (e: unknown) => {
    const known = e instanceof PolicyError || e instanceof SpecError || e instanceof ReplayError || e instanceof UsageError || (e as { code?: string }).code?.startsWith("ERR_PARSE_ARGS");
    log(`specfence: ${known ? (e as Error).message : (e as Error).stack ?? String(e)}`);
    process.exitCode = e instanceof UsageError || (e as { code?: string }).code?.startsWith("ERR_PARSE_ARGS") ? 2 : 1;
  },
);
