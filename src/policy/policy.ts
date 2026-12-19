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
const TOP_KEYS = ["version", "spec", "upstream", "mode", "tools", "auth", "limits", "audit"];

export function loadPolicy(file: string, env: Env = process.env): Policy {
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch (e) {
    throw new PolicyError(`cannot read policy ${file}: ${(e as Error).message}`);
  }
  return parsePolicy(text, dirname(resolve(file)), env);
}

export function parsePolicy(text: string, baseDir: string, env: Env = process.env): Policy {
  let raw: unknown;
  try {
    raw = parse(text);
  } catch (e) {
    throw new PolicyError(`policy is not valid YAML: ${(e as Error).message}`);
  }
  const doc = mapping(raw, "policy");
  onlyKeys(doc, TOP_KEYS, "policy");
  if (doc.version !== 1) throw new PolicyError(`version must be 1, got ${JSON.stringify(doc.version)}`);

  const sub = (v: unknown, field: string) => substitute(str(v, field), field, env);
  const warnings: string[] = [];

  const specRaw = sub(doc.spec, "spec");
  const spec = /^https?:\/\//i.test(specRaw) ? specRaw : resolve(baseDir, specRaw);

  const up = mapping(doc.upstream, "upstream");
  onlyKeys(up, ["base_url", "allowed_hosts"], "upstream");
  const base_url = sub(up.base_url, "upstream.base_url");
  let parsed: URL;
  try {
    parsed = new URL(base_url);
  } catch {
    throw new PolicyError(`upstream.base_url is not a URL: ${base_url}`);
  }
  if (!/^https?:$/.test(parsed.protocol)) throw new PolicyError(`upstream.base_url must be http or https: ${base_url}`);
  if (!Array.isArray(up.allowed_hosts) || up.allowed_hosts.length === 0)
    throw new PolicyError("upstream.allowed_hosts must list at least one host pattern");
  const allowed_hosts = up.allowed_hosts.map((h, i) => str(h, `upstream.allowed_hosts[${i}]`).toLowerCase());

  const mode = (doc.mode ?? "read_only") as Mode;
  if (mode !== "read_only" && mode !== "safe_writes" && mode !== "full")
    throw new PolicyError(`mode must be read_only, safe_writes or full, got ${JSON.stringify(mode)}`);

  const t = doc.tools === undefined ? {} : mapping(doc.tools, "tools");
  onlyKeys(t, ["allow", "unlock", "deny", "redact"], "tools");
  const tools = { allow: routes(t.allow, "tools.allow"), unlock: routes(t.unlock, "tools.unlock"), deny: routes(t.deny, "tools.deny"), redact: jsonPaths(t.redact, "tools.redact") };
  if (tools.allow.length === 0) warnings.push("tools.allow is empty: the server exposes no tools");
  // ADR 0003: writes open one route at a time, so an unlock rule must name its method and can't span segments with **.
  tools.unlock.forEach((r, i) => {
    if (r.method === "**" || READS.includes(r.method))
      throw new PolicyError(`tools.unlock[${i}] "${r.raw}": name the write method (POST, PUT, PATCH or DELETE); reads go under tools.allow`);
    if (r.raw.includes("**")) throw new PolicyError(`tools.unlock[${i}] "${r.raw}": ** would unlock many routes at once; list each route`);
  });
  if (mode === "read_only" && tools.unlock.length > 0) warnings.push("tools.unlock has no effect in read_only mode");
  if (mode === "full") warnings.push("mode full: tools.allow opens writes as well as reads");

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

  return { spec, upstream: { base_url, allowed_hosts }, mode, tools, auth, limits, audit, warnings };
}

/** The whole policy decision for one operation. Pure: no I/O, no state. */
export function decide(policy: Policy, method: string, path: string): Decision {
  const m = method.toUpperCase();
  const hit = (rs: Route[]) => rs.find((r) => (r.method === "**" || r.method === m) && r.re.test(path));

  const write = !READS.includes(m);
  const route = `${m} ${path}`;

  const denied = hit(policy.tools.deny);
  if (denied)
    return { allow: false, rule: `deny: ${denied.raw}`, reason: "listed under tools.deny, which wins in every mode", fix: `remove "${denied.raw}" from tools.deny` };
  if (write && policy.mode === "read_only")
    return { allow: false, rule: "mode: read_only", reason: "read_only mode exposes GET and HEAD only", fix: `set mode: safe_writes and add "${route}" under tools.unlock` };
  const unlocked = hit(policy.tools.unlock);
  if (unlocked) return { allow: true, rule: `unlock: ${unlocked.raw}`, reason: "matches tools.unlock" };
  if (write && policy.mode === "safe_writes")
    return { allow: false, rule: "mode: safe_writes", reason: "safe_writes opens a write only when tools.unlock lists it", fix: `add "${route}" under tools.unlock` };
  const allowed = hit(policy.tools.allow);
  if (allowed) return { allow: true, rule: `allow: ${allowed.raw}`, reason: "matches tools.allow" };
  return { allow: false, rule: "no rule matched", reason: "routes that match no rule are denied, in every mode", fix: `add "${route}" under ${write ? "tools.unlock" : "tools.allow"}` };
}

/** Refuse to start unless base_url's host matches an allowed_hosts pattern. Returns the matching pattern. */
export function pinHost(policy: Policy): string {
  const host = new URL(policy.upstream.base_url).hostname.toLowerCase();
  const match = policy.upstream.allowed_hosts.find((p) => hostRegex(p).test(host));
  if (!match) throw new PolicyError(`refusing to start: ${host} matches no upstream.allowed_hosts pattern (${policy.upstream.allowed_hosts.join(", ")})`);
  return match;
}

/** The header to attach upstream-side. Reads the token from the environment only here, at serve time. */
export function resolveAuth(policy: Policy, env: Env = process.env): { header: string; value: string } | undefined {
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

function routes(v: unknown, field: string): Route[] {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v)) throw new PolicyError(`${field} must be a list of routes`);
  return v.map((r, i) => parseRoute(str(r, `${field}[${i}]`)));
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
