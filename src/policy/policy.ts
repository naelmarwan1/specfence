import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parse } from "yaml";
import { parseJsonPath, type Step } from "../audit/audit.js";

/** Any problem with the policy. Callers refuse to start on it: fail closed. */
export class PolicyError extends Error {}

export interface Route {
  raw: string;
  method: string; // "**" or an upper-case HTTP method
  re: RegExp;
}

export interface Auth {
  type: "bearer" | "api_key" | "basic";
  token: string; // unresolved: "${API_TOKEN}" stays as written until resolveAuth()
  header?: string;
}

export interface Policy {
  spec: string;
  upstream: { base_url: string; allowed_hosts: string[] };
  mode: Mode;
  tools: { allow: Route[]; unlock: Route[]; deny: Route[]; redact: Step[][] }; // redact: response fields the agent never sees
  auth?: Auth;
  limits?: Limits;
  audit?: { path: string; redact: Step[][] }; // path: absolute, {ts} still unexpanded
  warnings: string[];
}

export type Mode = "read_only" | "safe_writes" | "full";

export interface Limits {
  requests_per_minute?: number;
  max_calls_per_session?: number;
  max_sessions?: number; // serve --http: sessions one process accepts in its lifetime, so new sessions can't reset the per-session cap
}

export interface Decision {
  allow: boolean;
  rule: string;
  reason: string;
  fix?: string;
}

type Env = Record<string, string | undefined>;

const METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"];
export const READS = ["GET", "HEAD"];
const COMMON_KEYS = ["version", "mode", "tools", "auth", "limits", "audit"];
const OPENAPI_KEYS = [...COMMON_KEYS, "spec", "upstream"];
const FENCE_KEYS = [...COMMON_KEYS, "server"];

export function loadPolicy(file: string, env: Env = process.env): Policy {
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch (e) {
    throw new PolicyError(`cannot read policy ${file}: ${(e as Error).message}`);
  }
  return parsePolicy(text, dirname(resolve(file)), env);
}

type Doc = Record<string, unknown>;
const BOTH = "a policy fences either an OpenAPI spec (spec + upstream) or an MCP server (server), not both";

/** An OpenAPI policy (spec + upstream). A policy with server: is fence mode: parseFencePolicy. */
export function parsePolicy(text: string, baseDir: string, env: Env = process.env): Policy {
  const doc = readDoc(text);
  if (doc.server !== undefined)
    throw new PolicyError(doc.spec !== undefined || doc.upstream !== undefined ? BOTH : "this policy fences an MCP server (server:), not an OpenAPI spec");
  onlyKeys(doc, OPENAPI_KEYS, "policy");
  if (doc.version !== 1) throw new PolicyError(`version must be 1, got ${JSON.stringify(doc.version)}`);
  const sub = (v: unknown, field: string) => substitute(str(v, field), field, env);

  const specRaw = sub(doc.spec, "spec");
  const spec = /^https?:\/\//i.test(specRaw) ? specRaw : resolve(baseDir, specRaw);

  const up = mapping(doc.upstream, "upstream");
  onlyKeys(up, ["base_url", "allowed_hosts"], "upstream");
  const base_url = httpUrl(sub(up.base_url, "upstream.base_url"), "upstream.base_url");
  const allowed_hosts = hostPatterns(up.allowed_hosts, "upstream.allowed_hosts");

  const c = common(doc, baseDir, env);
  const t = doc.tools === undefined ? {} : mapping(doc.tools, "tools");
  onlyKeys(t, ["allow", "unlock", "deny", "redact"], "tools");
  const tools = { allow: routes(t.allow, "tools.allow"), unlock: routes(t.unlock, "tools.unlock"), deny: routes(t.deny, "tools.deny"), redact: jsonPaths(t.redact, "tools.redact") };
  // ADR 0003: writes open one route at a time, so an unlock rule must name its method and can't span segments with **.
  tools.unlock.forEach((r, i) => {
    if (r.method === "**" || READS.includes(r.method))
      throw new PolicyError(`tools.unlock[${i}] "${r.raw}": name the write method (POST, PUT, PATCH or DELETE); reads go under tools.allow`);
    if (r.raw.includes("**")) throw new PolicyError(`tools.unlock[${i}] "${r.raw}": ** would unlock many routes at once; list each route`);
  });
  toolWarnings(c, tools);
  return { spec, upstream: { base_url, allowed_hosts }, mode: c.mode, tools, auth: c.auth, limits: c.limits, audit: c.audit, warnings: c.warnings };
}

/** A tool name pattern: * stands for any run of characters. */
export interface ToolRule {
  raw: string;
  re: RegExp;
}

/** The existing MCP server fence mode sits in front of: a command it starts (stdio), or a Streamable HTTP URL. */
export type McpServer =
  | { command: string; args: string[]; env: Record<string, string>; cwd?: string } // env: unresolved, like auth.token
  | { url: string; allowed_hosts: string[] };

export interface FencePolicy {
  server: McpServer;
  mode: Mode;
  tools: { allow: ToolRule[]; unlock: ToolRule[]; deny: ToolRule[]; redact: Step[][] };
  auth?: Auth; // url servers only
  limits?: Limits;
  audit?: { path: string; redact: Step[][] };
  warnings: string[];
}

/** Fence mode (ADR 0004): a policy for an existing MCP server. Rules name tools; the server's readOnlyHint says what is a read. */
export function parseFencePolicy(text: string, baseDir: string, env: Env = process.env): FencePolicy {
  const doc = readDoc(text);
  if (doc.spec !== undefined || doc.upstream !== undefined) throw new PolicyError(BOTH);
  onlyKeys(doc, FENCE_KEYS, "policy");
  if (doc.version !== 1) throw new PolicyError(`version must be 1, got ${JSON.stringify(doc.version)}`);
  const sub = (v: unknown, field: string) => substitute(str(v, field), field, env);

  const s = mapping(doc.server, "server");
  let server: McpServer;
  if (s.url !== undefined) {
    onlyKeys(s, ["url", "allowed_hosts"], "server");
    server = { url: httpUrl(sub(s.url, "server.url"), "server.url"), allowed_hosts: hostPatterns(s.allowed_hosts, "server.allowed_hosts") };
  } else if (s.command !== undefined) {
    onlyKeys(s, ["command", "args", "env", "cwd"], "server");
    if (s.args !== undefined && !Array.isArray(s.args)) throw new PolicyError("server.args must be a list of strings");
    const args = ((s.args ?? []) as unknown[]).map((a, i) => sub(a, `server.args[${i}]`));
    const e = s.env === undefined ? {} : mapping(s.env, "server.env");
    const vars = Object.fromEntries(Object.entries(e).map(([k, v]) => [k, str(v, `server.env.${k}`)]));
    server = { command: sub(s.command, "server.command"), args, env: vars, ...(s.cwd !== undefined && { cwd: resolve(baseDir, sub(s.cwd, "server.cwd")) }) };
  } else throw new PolicyError("server needs command (a stdio server specfence starts) or url (a Streamable HTTP server)");
  if (doc.auth !== undefined && "command" in server) throw new PolicyError("auth applies to a server reached by url; give a stdio server its credentials in server.env");

  const c = common(doc, baseDir, env);
  const t = doc.tools === undefined ? {} : mapping(doc.tools, "tools");
  onlyKeys(t, ["allow", "unlock", "deny", "redact"], "tools");
  const tools = { allow: toolRules(t.allow, "tools.allow"), unlock: toolRules(t.unlock, "tools.unlock"), deny: toolRules(t.deny, "tools.deny"), redact: jsonPaths(t.redact, "tools.redact") };
  // ADR 0003, in fence mode: a write opens one tool at a time.
  tools.unlock.forEach((r, i) => {
    if (r.raw.includes("*")) throw new PolicyError(`tools.unlock[${i}] "${r.raw}": * would unlock many tools at once; name each tool`);
  });
  toolWarnings(c, tools);
  return { server, mode: c.mode, tools, auth: c.auth, limits: c.limits, audit: c.audit, warnings: c.warnings };
}

export type AnyPolicy = { kind: "openapi"; policy: Policy } | { kind: "mcp"; policy: FencePolicy };

/** Reads either kind of policy: server: makes it fence mode. */
export function loadAnyPolicy(file: string, env: Env = process.env): AnyPolicy {
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch (e) {
    throw new PolicyError(`cannot read policy ${file}: ${(e as Error).message}`);
  }
  const dir = dirname(resolve(file));
  return readDoc(text).server !== undefined ? { kind: "mcp", policy: parseFencePolicy(text, dir, env) } : { kind: "openapi", policy: parsePolicy(text, dir, env) };
}

function readDoc(text: string): Doc {
  let raw: unknown;
  try {
    raw = parse(text);
  } catch (e) {
    throw new PolicyError(`policy is not valid YAML: ${(e as Error).message}`);
  }
  return mapping(raw, "policy");
}

/** mode, auth, limits and audit: the same in both kinds of policy. */
function common(doc: Doc, baseDir: string, env: Env): { mode: Mode; auth?: Auth; limits?: Limits; audit?: Policy["audit"]; warnings: string[] } {
  const sub = (v: unknown, field: string) => substitute(str(v, field), field, env);
  const warnings: string[] = [];
  const mode = (doc.mode ?? "read_only") as Mode;
  if (mode !== "read_only" && mode !== "safe_writes" && mode !== "full")
    throw new PolicyError(`mode must be read_only, safe_writes or full, got ${JSON.stringify(mode)}`);

  let auth: Auth | undefined;
  if (doc.auth !== undefined) {
    const a = mapping(doc.auth, "auth");
    onlyKeys(a, ["type", "token", "header"], "auth");
    if (a.type !== "bearer" && a.type !== "api_key" && a.type !== "basic")
      throw new PolicyError(`auth.type must be bearer, api_key or basic, got ${JSON.stringify(a.type)}`);
    if (a.header !== undefined && a.type !== "api_key") throw new PolicyError("auth.header applies to type api_key only");
    auth = { type: a.type, token: str(a.token, "auth.token"), header: a.header === undefined ? undefined : str(a.header, "auth.header") };
  }

  let limits: Limits | undefined;
  if (doc.limits !== undefined) {
    const l = mapping(doc.limits, "limits");
    onlyKeys(l, ["requests_per_minute", "max_calls_per_session", "max_sessions"], "limits");
    const count = (v: unknown, field: string) => {
      if (v !== undefined && (!Number.isInteger(v) || (v as number) < 1)) throw new PolicyError(`${field} must be a whole number above 0, got ${JSON.stringify(v)}`);
      return v as number | undefined;
    };
    limits = {
      requests_per_minute: count(l.requests_per_minute, "limits.requests_per_minute"),
      max_calls_per_session: count(l.max_calls_per_session, "limits.max_calls_per_session"),
      max_sessions: count(l.max_sessions, "limits.max_sessions"),
    };
  } else warnings.push("limits are not configured: no rate limit or session cap");

  let audit: Policy["audit"];
  if (doc.audit !== undefined) {
    const a = mapping(doc.audit, "audit");
    onlyKeys(a, ["path", "redact"], "audit");
    audit = { path: resolve(baseDir, sub(a.path, "audit.path")), redact: jsonPaths(a.redact, "audit.redact") };
  } else warnings.push("audit is not configured: calls are not recorded");
  return { mode, auth, limits, audit, warnings };
}

function toolWarnings(c: { mode: Mode; warnings: string[] }, tools: { allow: unknown[]; unlock: unknown[] }): void {
  if (tools.allow.length === 0) c.warnings.unshift("tools.allow is empty: the server exposes no tools");
  if (c.mode === "read_only" && tools.unlock.length > 0) c.warnings.push("tools.unlock has no effect in read_only mode");
  if (c.mode === "full") c.warnings.push("mode full: tools.allow opens writes as well as reads");
}

function httpUrl(raw: string, field: string): string {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new PolicyError(`${field} is not a URL: ${raw}`);
  }
  if (!/^https?:$/.test(parsed.protocol)) throw new PolicyError(`${field} must be http or https: ${raw}`);
  return raw;
}

function hostPatterns(v: unknown, field: string): string[] {
  if (!Array.isArray(v) || v.length === 0) throw new PolicyError(`${field} must list at least one host pattern`);
  return v.map((h, i) => str(h, `${field}[${i}]`).toLowerCase());
}

/** The whole policy decision for one operation. Pure: no I/O, no state. */
export function decide(policy: Policy, method: string, path: string): Decision {
  const m = method.toUpperCase();
  const hit = (k: "allow" | "unlock" | "deny") => policy.tools[k].find((r) => (r.method === "**" || r.method === m) && r.re.test(path));
  return ladder(policy.mode, !READS.includes(m), `${m} ${path}`, hit, "GET and HEAD", "routes");
}

/** Fence mode's decide(): the same precedence, and a tool is a read only when the server marks it readOnlyHint: true. */
export function decideTool(policy: FencePolicy, name: string, read: boolean): Decision {
  const hit = (k: "allow" | "unlock" | "deny") => policy.tools[k].find((r) => r.re.test(name));
  return ladder(policy.mode, !read, name, hit, "tools the server marks readOnlyHint: true", "tools");
}

/** deny > unlock > allow > mode default, for routes and tools alike. */
function ladder(mode: Mode, write: boolean, target: string, hit: (k: "allow" | "unlock" | "deny") => { raw: string } | undefined, reads: string, what: string): Decision {
  const denied = hit("deny");
  if (denied)
    return { allow: false, rule: `deny: ${denied.raw}`, reason: "listed under tools.deny, which wins in every mode", fix: `remove "${denied.raw}" from tools.deny` };
  if (write && mode === "read_only")
    return { allow: false, rule: "mode: read_only", reason: `read_only mode exposes ${reads} only`, fix: `set mode: safe_writes and add "${target}" under tools.unlock` };
  const unlocked = hit("unlock");
  if (unlocked) return { allow: true, rule: `unlock: ${unlocked.raw}`, reason: "matches tools.unlock" };
  if (write && mode === "safe_writes")
    return { allow: false, rule: "mode: safe_writes", reason: "safe_writes opens a write only when tools.unlock lists it", fix: `add "${target}" under tools.unlock` };
  const allowed = hit("allow");
  if (allowed) return { allow: true, rule: `allow: ${allowed.raw}`, reason: "matches tools.allow" };
  return { allow: false, rule: "no rule matched", reason: `${what} that match no rule are denied, in every mode`, fix: `add "${target}" under ${write ? "tools.unlock" : "tools.allow"}` };
}

/** Refuse to start unless base_url's host matches an allowed_hosts pattern. Returns the matching pattern. */
export function pinHost(policy: Policy): string {
  const host = new URL(policy.upstream.base_url).hostname.toLowerCase();
  const match = policy.upstream.allowed_hosts.find((p) => hostRegex(p).test(host));
  if (!match) throw new PolicyError(`refusing to start: ${host} matches no upstream.allowed_hosts pattern (${policy.upstream.allowed_hosts.join(", ")})`);
  return match;
}

/** The header to attach upstream-side. Reads the token from the environment only here, at serve time. */
export function resolveAuth(policy: { auth?: Auth }, env: Env = process.env): { header: string; value: string } | undefined {
  const a = policy.auth;
  if (!a) return undefined;
  const token = substitute(a.token, "auth.token", env);
  if (a.type === "bearer") return { header: "Authorization", value: `Bearer ${token}` };
  if (a.type === "basic") return { header: "Authorization", value: `Basic ${Buffer.from(token).toString("base64")}` };
  return { header: a.header ?? "X-API-Key", value: token };
}

export function parseRoute(raw: string): Route {
  const m = /^(\*\*|[A-Za-z]+) (\/\S*)$/.exec(raw);
  const method = m?.[1].toUpperCase();
  if (!m || !method || (method !== "**" && !METHODS.includes(method)))
    throw new PolicyError(`invalid route "${raw}": expected "<METHOD|**> <path glob>", e.g. "GET /pets/**"`);
  // "**" spans any number of segments, a lone "*" is exactly one segment, "*" inside a segment is any run of non-slashes.
  const body = m[2]
    .split("/")
    .slice(1)
    .map((seg) => (seg === "**" ? "(?:/.*)?" : "/" + (seg === "*" ? "[^/]+" : seg.split("*").map(escape).join("[^/]*"))))
    .join("");
  return { raw, method, re: new RegExp(`^${body}$`) };
}

function hostRegex(pattern: string): RegExp {
  // "*" stands for exactly one DNS label, so "*.staging.example.com" never matches "staging.example.com.evil.io".
  return new RegExp(`^${pattern.split("*").map(escape).join("[^.]+")}$`, "i");
}

function jsonPaths(v: unknown, field: string): Step[][] {
  if (v === undefined) return [];
  if (!Array.isArray(v)) throw new PolicyError(`${field} must be a list of JSONPath expressions`);
  return v.map((r, i) => {
    const raw = str(r, `${field}[${i}]`);
    try {
      return parseJsonPath(raw);
    } catch (e) {
      throw new PolicyError(`${field}[${i}]: ${(e as Error).message}`);
    }
  });
}

function toolRules(v: unknown, field: string): ToolRule[] {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v)) throw new PolicyError(`${field} must be a list of tool names`);
  return v.map((r, i) => parseToolRule(str(r, `${field}[${i}]`)));
}

export function parseToolRule(raw: string): ToolRule {
  if (!/^[A-Za-z0-9_.\-/*]+$/.test(raw)) throw new PolicyError(`invalid tool rule "${raw}": expected a tool name, with * for any run of characters`);
  return { raw, re: new RegExp(`^${raw.split("*").map(escape).join(".*")}$`) };
}

function routes(v: unknown, field: string): Route[] {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v)) throw new PolicyError(`${field} must be a list of routes`);
  return v.map((r, i) => parseRoute(str(r, `${field}[${i}]`)));
}

/** server.env with each ${VAR} read from the environment, at serve time only, like auth.token. */
export function resolveEnv(vars: Record<string, string>, env: Env = process.env): Record<string, string> {
  return Object.fromEntries(Object.entries(vars).map(([k, v]) => [k, substitute(v, `server.env.${k}`, env)]));
}

function substitute(s: string, field: string, env: Env): string {
  return s.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (_, name: string) => {
    const v = env[name];
    if (v === undefined || v === "") throw new PolicyError(`environment variable ${name} is not set (used in ${field})`);
    return v;
  });
}

function mapping(v: unknown, field: string): Record<string, unknown> {
  if (!v || typeof v !== "object" || Array.isArray(v)) throw new PolicyError(`${field} must be a mapping`);
  return v as Record<string, unknown>;
}

function onlyKeys(o: Record<string, unknown>, keys: string[], field: string) {
  const extra = Object.keys(o).filter((k) => !keys.includes(k));
  if (extra.length) throw new PolicyError(`unknown key${extra.length > 1 ? "s" : ""} in ${field}: ${extra.join(", ")}`);
}

function str(v: unknown, field: string): string {
  if (typeof v !== "string" || v === "") throw new PolicyError(`${field} must be a non-empty string`);
  return v;
}

function escape(s: string): string {
  return s.replace(/[.+?^${}()|[\]\\]/g, "\\$&");
}
