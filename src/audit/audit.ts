import { createHash, randomUUID } from "node:crypto";
import { mkdirSync, openSync, writeSync } from "node:fs";
import { dirname } from "node:path";

export const REDACTED = "[REDACTED]";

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

/** Append-only JSONL, one line per attempted call, one file per serve session. */
export class Audit {
  readonly session = randomUUID();
  readonly file: string;
  /** Set once a write fails. The server then denies every call: nothing runs unrecorded. */
  failed?: string;
  private readonly fd: number;

  constructor(
    template: string,
    private readonly paths: Step[][] = [],
    private readonly recordBodies = false,
    start = new Date(),
  ) {
    this.file = template.replaceAll("{ts}", start.toISOString().replace(/:/g, "-"));
    mkdirSync(dirname(this.file), { recursive: true, mode: 0o700 });
    this.fd = openSync(this.file, "a", 0o600); // owner-only: with --record-bodies it holds upstream data
  }

  record(a: Attempt): void {
    // Redaction runs before hashing too, so a hash can't be brute-forced back to a redacted value.
    const req = redact(a.args, this.paths);
    const res = a.response === undefined ? undefined : (redact({ body: parseBody(a.response) }, this.paths) as { body: unknown });
    const line = {
      ts: a.ts,
      session: this.session,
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
      // shortcut: bodies are recorded whole; cap them if logs grow too large.
      ...(this.recordBodies && { req, res: res === undefined ? null : res.body }),
    };
    writeSync(this.fd, `${JSON.stringify(line)}\n`);
  }
}

function parseBody(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}
