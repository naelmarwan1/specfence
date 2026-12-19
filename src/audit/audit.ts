import { createHash, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, openSync, readFileSync, writeSync } from "node:fs";
import { dirname } from "node:path";

export const REDACTED = "[REDACTED]";
const MAX_RECORDED = 100_000; // characters of each recorded argument set or response body

/** The hash a line's successor stores as "prev". */
export const lineHash = (line: string) => `sha256:${createHash("sha256").update(line).digest("hex")}`;

/** One JSONPath step: a child (`.a`, `['a']`, `[0]`, `.*`, `[*]`) or, when deep, a descendant at any depth (`..a`, `..*`). A null name matches any key. */
export interface Step {
  deep: boolean;
  name: string | null;
}

/** The JSONPath subset audit.redact accepts. Anything else throws, so a typo can't silently redact nothing. */
export function parseJsonPath(raw: string): Step[] {
  if (!raw.startsWith("$")) throw new Error(`JSONPath "${raw}" must start with $`);
  const step = /(\.\.?)([A-Za-z_$][\w$-]*|\*)|\[(\*|\d+|'[^']*'|"[^"]*")\]/y;
  const steps: Step[] = [];
  for (let i = 1; i < raw.length; i = step.lastIndex) {
    step.lastIndex = i;
    const m = step.exec(raw);
    if (!m) throw new Error(`unsupported JSONPath "${raw}" at "${raw.slice(i)}"; use $.a.b, $..a, $.a[*].b, $.a[0] or $['a-b']`);
    const name = (m[2] ?? m[3]).replace(/^(['"])(.*)\1$/, "$2");
    steps.push({ deep: m[1] === "..", name: name === "*" ? null : name });
  }
  if (steps.length === 0) throw new Error(`JSONPath "${raw}" must name a field, not the whole document`);
  return steps;
}

/** A deep copy of doc with every value a path reaches replaced by "[REDACTED]". */
export function redact(doc: unknown, paths: Step[][]): unknown {
  let out = structuredClone(doc);
  for (const path of paths) out = apply(out, path, 0);
  return out;
}

function apply(node: unknown, path: Step[], i: number): unknown {
  if (i === path.length) return REDACTED;
  if (node === null || typeof node !== "object") return node;
  const obj = node as Record<string, unknown>; // arrays too: their keys are "0", "1", ...
  const { deep, name } = path[i];
  for (const k of Object.keys(obj)) {
    if (name === null || name === k) obj[k] = apply(obj[k], path, i + 1);
    if (deep) obj[k] = apply(obj[k], path, i);
  }
  return node;
}

/** sha256 of the document with keys sorted, so argument order never changes the hash. */
export function hash(doc: unknown): string {
  return `sha256:${createHash("sha256").update(canonical(doc)).digest("hex")}`;
}

function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (v !== null && typeof v === "object")
    return `{${Object.keys(v)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical((v as Record<string, unknown>)[k])}`)
      .join(",")}}`;
  return JSON.stringify(v) ?? "null";
}

/** One attempted tool call, as the server saw it. */
export interface Attempt {
  ts: string;
  tool: string;
  method: string | null;
  path: string | null; // the operation's path template: what the policy decided on
  decision: "allow" | "deny";
  rule: string;
  status: number | null;
  latency_ms: number | null;
  error?: string;
  args: Record<string, unknown>;
  response?: string; // upstream body, already scrubbed of the credential
}

/**
 * Append-only JSONL, one line per attempted call, one file per serve session. Each line carries "prev", the hash of the
 * line before it, so editing, deleting or reordering a line breaks the chain that verifyChain() walks.
 */
export class Audit {
  readonly session = randomUUID();
  readonly file: string;
  /** Set once a write fails. The server then denies every call: nothing runs unrecorded. */
  failed?: string;
  private readonly fd: number;
  private prev: string | null = null;

  constructor(
    template: string,
    private readonly paths: Step[][] = [],
    private readonly recordBodies = false,
    start = new Date(),
  ) {
    this.file = template.replaceAll("{ts}", start.toISOString().replace(/:/g, "-"));
    mkdirSync(dirname(this.file), { recursive: true, mode: 0o700 });
    if (existsSync(this.file)) {
      // A template without {ts} appends to an earlier session's file: the chain continues from its last line.
      // shortcut: reads the whole file once at startup; read only its tail if logs get large.
      const last = readFileSync(this.file, "utf8").trimEnd().split("\n").pop();
      if (last) this.prev = lineHash(last);
    }
    this.fd = openSync(this.file, "a", 0o600); // owner-only: with --record-bodies it holds upstream data
  }

  /** session: the MCP session under serve --http, so one file holds every session and its chain stays whole. */
  record(a: Attempt, session: string = this.session): void {
    // Redaction runs before hashing too, so a hash can't be brute-forced back to a redacted value.
    const req = redact(a.args, this.paths);
    const res = a.response === undefined ? undefined : (redact({ body: parseBody(a.response) }, this.paths) as { body: unknown });
    const line = {
      ts: a.ts,
      session,
      tool: a.tool,
      method: a.method,
      path: a.path,
      decision: a.decision,
      rule: a.rule,
      status: a.status,
      latency_ms: a.latency_ms,
      req_hash: hash(req),
      res_hash: res === undefined ? null : hash(res),
      ...(a.error && { error: a.error }),
      ...(this.recordBodies && { ...capped("req", req), ...capped("res", res === undefined ? null : res.body) }),
      prev: this.prev,
    };
    const text = JSON.stringify(line);
    writeSync(this.fd, `${text}\n`);
    this.prev = lineHash(text);
  }
}

/** A recorded value, or its JSON cut at MAX_RECORDED characters with <key>_truncated set. The hashes always cover all of it. */
function capped(key: string, value: unknown): Record<string, unknown> {
  const s = JSON.stringify(value) ?? "null";
  return s.length <= MAX_RECORDED ? { [key]: value } : { [key]: `${s.slice(0, MAX_RECORDED)}…`, [`${key}_truncated`]: true };
}

export interface Verification {
  lines: number;
  /** Hash of the last line: pin it somewhere else (a CI artifact) and truncation of the tail becomes detectable too. */
  last: string | null;
  /** Leading lines without "prev", written by a specfence older than the hash chain. */
  unchained: number;
  error?: string;
}

/** Walks the hash chain. Catches an edited, deleted, inserted or reordered line; cutting lines off the end needs `last` pinned elsewhere. */
export function verifyChain(text: string): Verification {
  let prev: string | null = null;
  let lines = 0;
  let unchained = 0;
  const all = text.split("\n");
  for (let i = 0; i < all.length; i++) {
    const raw = all[i];
    if (!raw.trim()) continue;
    lines++;
    let l: Record<string, unknown>;
    try {
      l = JSON.parse(raw);
    } catch {
      return { lines, last: prev, unchained, error: `line ${i + 1} is not JSON` };
    }
    if (!("prev" in l)) {
      if (lines - 1 > unchained) return { lines, last: prev, unchained, error: `line ${i + 1} has no "prev" hash after chained lines` };
      unchained++;
    } else if (l.prev !== (lines === 1 ? null : prev))
      return { lines, last: prev, unchained, error: `line ${i + 1}: "prev" is ${l.prev}, but the line before it hashes to ${lines === 1 ? null : prev}` };
    prev = lineHash(raw);
  }
  return { lines, last: prev, unchained };
}


export function parseBody(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}
