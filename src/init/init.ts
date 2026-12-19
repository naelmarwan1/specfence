import type { Tool } from "@modelcontextprotocol/sdk/types.js";
import { READS, type McpServer } from "../policy/policy.js";
import { operations } from "../spec/spec.js";

type Doc = Record<string, any>;

export interface ScaffoldOptions {
  spec: string; // as the policy should reference it: a URL, or a path relative to the policy file
  specSource: string; // where the spec was loaded from, to resolve a relative servers[0].url
  baseUrl?: string;
}

/**
 * A starter specfence.yaml for a spec: read_only, reads allowed by first path segment, every write listed but left
 * commented out under unlock (ADR 0003), auth from securitySchemes, default limits and an audit log.
 */
export function scaffold(doc: Doc, opts: ScaffoldOptions): string {
  const ops = operations(doc);
  const glob = (path: string) => path.replace(/\{[^}]+\}/g, "*");
  const reads = [...new Set(ops.filter((o) => READS.includes(o.method)).map((o) => `${o.method} /${glob(o.path).split("/")[1] ?? ""}${o.path === "/" ? "" : "/**"}`))];
  const writes = [...new Set(ops.filter((o) => !READS.includes(o.method)).map((o) => `${o.method} ${glob(o.path)}`))];
  const base = opts.baseUrl ?? serverUrl(doc, opts.specSource);
  const host = base ? new URL(base).hostname : undefined;
  const q = (s: string) => JSON.stringify(s);

  return [
    `# specfence.yaml, scaffolded by \`specfence init\` from ${opts.spec}.`,
    "# Review every line: this file is everything the agent can and cannot do.",
    "version: 1",
    `spec: ${q(opts.spec)}`,
    "",
    "upstream:",
    `  base_url: ${base ? q(base) : '"${API_BASE_URL}"   # the spec names no absolute server: set API_BASE_URL, or write the URL here'}`,
    `  allowed_hosts: [${q(host ?? "localhost")}]   # serve refuses to start against any other host`,
    "",
    "mode: read_only   # writes stay closed until you set safe_writes and unlock them one at a time",
    "",
    "tools:",
    reads.length ? `  allow:   # reads, by first path segment\n${reads.map((r) => `    - ${q(r)}`).join("\n")}` : "  allow: []   # the spec has no GET or HEAD operations",
    ...(writes.length ? ["  # unlock:   # every write the spec offers, closed: uncomment one at a time, with mode: safe_writes", ...writes.map((w) => `  #   - ${q(w)}`)] : []),
    "  deny: []   # never exposed, in any mode",
    ...authBlock(doc),
    "",
    "limits:",
    "  requests_per_minute: 60",
    "  max_calls_per_session: 200",
    "",
    "audit:",
    `  path: ${q("./audit/session-{ts}.jsonl")}`,
    '  redact: []   # JSONPath, e.g. "$..password"',
    "",
  ].join("\n");
}

/** servers[0].url with its variables at their defaults, made absolute against the spec's own URL. */
function serverUrl(doc: Doc, specSource: string): string | undefined {
  const server = doc.servers?.[0];
  if (!server || typeof server.url !== "string") return undefined;
  const url = server.url.replace(/\{([^}]+)\}/g, (_: string, name: string) => server.variables?.[name]?.default ?? "");
  try {
    return new URL(url, /^https?:\/\//i.test(specSource) ? specSource : undefined).href.replace(/\/$/, "");
  } catch {
    return undefined; // relative to a spec read from a file: nothing to resolve it against
  }
}

function authBlock(doc: Doc): string[] {
  const schemes = Object.values((doc.components?.securitySchemes ?? {}) as Doc);
  const s = schemes.find((x) => (x.type === "http" && ["bearer", "basic"].includes(String(x.scheme).toLowerCase())) || (x.type === "apiKey" && x.in === "header"));
  const intro = "auth:   # the token is read from the environment at serve time; the model never sees it";
  if (s?.type === "http") return ["", intro, `  type: ${String(s.scheme).toLowerCase()}`, '  token: "${API_TOKEN}"'];
  if (s) return ["", intro, "  type: api_key", '  token: "${API_TOKEN}"', `  header: ${JSON.stringify(s.name)}`];
  if (schemes.length) return ["", `# auth: the spec's security schemes (${schemes.map((x) => x.type).join(", ")}) are not supported yet`];
  return [];
}

/**
 * A starter fence-mode specfence.yaml for an MCP server (ADR 0004): read_only, the tools the server marks
 * readOnlyHint: true allowed by name, every other tool listed but left commented out under unlock, default limits and
 * an audit log. cwd keeps relative paths in args pointing where they pointed when init ran.
 */
export function scaffoldServer(server: McpServer, tools: Tool[]): string {
  const q = (s: string) => JSON.stringify(s);
  const reads = tools.filter((t) => t.annotations?.readOnlyHint === true).map((t) => t.name);
  const writes = tools.filter((t) => t.annotations?.readOnlyHint !== true).map((t) => t.name);
  const target =
    "url" in server
      ? ["server:", `  url: ${q(server.url)}`, `  allowed_hosts: [${q(new URL(server.url).hostname)}]   # serve refuses to start against any other host`, "", "# auth:   # if the server wants a credential: read from the environment at serve time, never seen by the model", "#   type: bearer", '#   token: "${MCP_TOKEN}"']
      : [
          "server:   # started by specfence; replace any secret in args with ${VAR}",
          `  command: ${q(server.command)}`,
          `  args: [${server.args.map(q).join(", ")}]`,
          ...(server.cwd ? [`  cwd: ${q(server.cwd)}`] : []),
          "  # env:   # what the server needs, read from specfence's environment at serve time; nothing else is passed",
          '  #   API_TOKEN: "${API_TOKEN}"',
        ];
  return [
    `# specfence.yaml, scaffolded by \`specfence init\` from ${"url" in server ? server.url : server.command}: ${tools.length} tools.`,
    "# Review every line: this file is everything the agent can and cannot do.",
    "version: 1",
    ...target,
    "",
    "mode: read_only   # writes stay closed until you set safe_writes and unlock them one at a time",
    "",
    "tools:",
    reads.length ? `  allow:   # the tools the server marks readOnlyHint: true\n${reads.map((r) => `    - ${q(r)}`).join("\n")}` : "  allow: []   # the server marks no tool readOnlyHint: true",
    ...(writes.length ? ["  # unlock:   # every other tool, closed: uncomment one at a time, with mode: safe_writes", ...writes.map((w) => `  #   - ${q(w)}`)] : []),
    "  deny: []   # never exposed, in any mode",
    "",
    "limits:",
    "  requests_per_minute: 60",
    "  max_calls_per_session: 200",
    "",
    "audit:",
    `  path: ${q("./audit/session-{ts}.jsonl")}`,
    '  redact: []   # JSONPath, e.g. "$..password"',
    "",
  ].join("\n");
}
