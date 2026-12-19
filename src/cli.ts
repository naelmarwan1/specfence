#!/usr/bin/env node
/**
 * specfence: policy-scoped MCP servers from OpenAPI specs.
 *
 *   specfence check [--policy specfence.yaml]   validate the policy against the spec, print the effective tool list
 *   specfence serve [--policy specfence.yaml] [--record-bodies]   run the fenced MCP server on stdio
 *
 * Planned: init (scaffold a policy), replay (v0.4). See README.md and docs/adr/.
 */
import { parseArgs } from "node:util";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { Audit } from "./audit/audit.js";
import { loadPolicy, pinHost, PolicyError, READS, resolveAuth, type Policy, type Route } from "./policy/policy.js";
import { createServer, plan, VERSION } from "./server/server.js";
import { loadSpec, operations, SpecError, type Operation } from "./spec/spec.js";

const USAGE = `specfence ${VERSION}: policy-scoped MCP servers from OpenAPI specs

Usage:
  specfence check [--policy specfence.yaml]   validate the policy against the spec and print the effective tool list
  specfence serve [--policy specfence.yaml]   run the fenced MCP server on stdio

Options:
  -p, --policy <file>   policy file (default: specfence.yaml)
  --record-bodies       serve: write redacted arguments and responses to the audit log, not only their hashes
  -h, --help            show this help
  -v, --version         print the version`;

async function main(argv: string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: { policy: { type: "string", short: "p", default: "specfence.yaml" }, help: { type: "boolean", short: "h" }, version: { type: "boolean", short: "v" }, "record-bodies": { type: "boolean" } },
  });
  const [command, ...rest] = positionals;
  if (values.version || values.help || !command) {
    out(values.version ? VERSION : USAGE);
    return command || values.version || values.help ? 0 : 1;
  }
  if (rest.length) throw new UsageError(`unexpected argument: ${rest[0]}`);
  if (command === "check" && values["record-bodies"]) throw new UsageError("--record-bodies applies to serve only");
  if (command === "check") return check(values.policy);
  if (command === "serve") return serve(values.policy, values["record-bodies"] === true);
  throw new UsageError(`unknown command "${command}"; run specfence --help`);
}

async function load(file: string): Promise<{ policy: Policy; pinned: string; ops: Operation[] }> {
  const policy = loadPolicy(file);
  const pinned = pinHost(policy);
  const ops = operations(await loadSpec(policy.spec));
  return { policy, pinned, ops };
}

async function check(file: string): Promise<number> {
  const { policy, pinned, ops } = await load(file);
  const plans = plan(policy, ops);
  const exposed = plans.filter((p) => p.decision.allow);
  const denied = plans.filter((p) => !p.decision.allow);
  const unused = (rs: Route[], field: string) =>
    rs.filter((r) => !ops.some((o) => (r.method === "**" || r.method === o.method) && r.re.test(o.path))).map((r) => `${field} "${r.raw}" matches no operation in the spec`);
  const warnings = [...policy.warnings, ...unused(policy.tools.allow, "tools.allow"), ...unused(policy.tools.deny, "tools.deny"), ...unused(policy.tools.unlock, "tools.unlock")];
  if (policy.auth) warnings.push(...authNote(policy));

  const w = Math.max(4, ...plans.map((p) => p.op.name.length));
  const row = (p: (typeof plans)[number]) => `  ${p.op.name.padEnd(w)}  ${p.op.method.padEnd(6)} ${p.op.path}  (${p.decision.rule})`;
  out(`policy    ${file} (mode ${policy.mode})`);
  out(`upstream  ${policy.upstream.base_url}  pinned by "${pinned}"`);
  out(`spec      ${policy.spec}  ${ops.length} operations`);
  const l = policy.limits;
  out(`limits    ${l ? [l.requests_per_minute && `${l.requests_per_minute}/min`, l.max_calls_per_session && `${l.max_calls_per_session} calls per session`].filter(Boolean).join(", ") || "none" : "none"}`);
  out(`audit     ${policy.audit ? `${policy.audit.path}  redacting ${policy.audit.redact.length} path(s)` : "none"}`);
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

async function serve(file: string, recordBodies: boolean): Promise<number> {
  const { policy, pinned, ops } = await load(file);
  const auth = resolveAuth(policy);
  if (recordBodies && !policy.audit) throw new UsageError("--record-bodies needs audit.path in the policy");
  let audit: Audit | undefined;
  try {
    audit = policy.audit && new Audit(policy.audit.path, policy.audit.redact, recordBodies);
  } catch (e) {
    throw new PolicyError(`refusing to start: cannot open the audit log: ${(e as Error).message}`);
  }
  const server = createServer({ policy, operations: ops, auth, audit });
  const exposed = plan(policy, ops).filter((p) => p.decision.allow);
  const writes = exposed.filter((p) => !READS.includes(p.op.method)).length;
  for (const w of policy.warnings) log(`warning: ${w}`);
  if (audit) log(`audit: ${audit.file} (session ${audit.session}${recordBodies ? ", bodies recorded" : ", hashes only"})`);
  log(`specfence ${VERSION}: serving ${exposed.length} of ${ops.length} operations (${writes} write${writes === 1 ? "" : "s"}, mode ${policy.mode}) for ${new URL(policy.upstream.base_url).host} (pinned by "${pinned}")`);
  await server.connect(new StdioServerTransport());
  return -1; // keep running until the client closes stdin
}

class UsageError extends Error {}
const out = (s: string) => process.stdout.write(`${s}\n`);
const log = (s: string) => process.stderr.write(`${s}\n`); // stdout belongs to the MCP protocol in serve mode

main(process.argv.slice(2)).then(
  (code) => {
    if (code >= 0) process.exitCode = code;
  },
  (e: unknown) => {
    const known = e instanceof PolicyError || e instanceof SpecError || e instanceof UsageError || (e as { code?: string }).code?.startsWith("ERR_PARSE_ARGS");
    log(`specfence: ${known ? (e as Error).message : (e as Error).stack ?? String(e)}`);
    process.exitCode = e instanceof UsageError || (e as { code?: string }).code?.startsWith("ERR_PARSE_ARGS") ? 2 : 1;
  },
);
