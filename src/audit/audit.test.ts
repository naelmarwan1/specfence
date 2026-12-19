import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Audit, hash, lineHash, parseJsonPath, redact, REDACTED, verifyChain, type Attempt } from "./audit.js";

test("the JSONPath subset parses; anything else is refused", () => {
  assert.deepEqual(parseJsonPath("$.body.password"), [
    { deep: false, name: "body" },
    { deep: false, name: "password" },
  ]);
  assert.deepEqual(parseJsonPath("$..token"), [{ deep: true, name: "token" }]);
  assert.deepEqual(parseJsonPath("$.items[*]['x-key'][0].*"), [
    { deep: false, name: "items" },
    { deep: false, name: null },
    { deep: false, name: "x-key" },
    { deep: false, name: "0" },
    { deep: false, name: null },
  ]);
  for (const bad of ["body.password", "$", "$.a[?(@.b)]", "$.a[1:3]", "$.a b"]) assert.throws(() => parseJsonPath(bad), Error, bad);
});

test("redact replaces what each path reaches and leaves the input alone", () => {
  const doc = { body: { password: "p", user: "u", items: [{ secret: 1, ok: 2 }, { secret: 3 }] }, token: "t", nested: { deeper: { token: "t2" } } };
  const paths = ["$.body.password", "$.body.items[*].secret", "$..token", "$.missing.field"].map(parseJsonPath);
  assert.deepEqual(redact(doc, paths), {
    body: { password: REDACTED, user: "u", items: [{ secret: REDACTED, ok: 2 }, { secret: REDACTED }] },
    token: REDACTED,
    nested: { deeper: { token: REDACTED } },
  });
  assert.equal(doc.body.password, "p");
  assert.equal(redact("plain text", paths), "plain text");
});

test("hash ignores key order", () => {
  assert.equal(hash({ a: 1, b: [1, { c: 2, d: 3 }] }), hash({ b: [1, { d: 3, c: 2 }], a: 1 }));
  assert.notEqual(hash({ a: 1 }), hash({ a: 2 }));
  assert.match(hash({}), /^sha256:[0-9a-f]{64}$/);
});

const attempt = (over: Partial<Attempt> = {}): Attempt => ({
  ts: "2026-12-19T10:00:00.000Z",
  tool: "pets_get_pet",
  method: "GET",
  path: "/pets/{petId}",
  decision: "allow",
  rule: "allow: GET /pets/**",
  status: 200,
  latency_ms: 12,
  args: { petId: "1", password: "hunter2" },
  response: '{"name":"Rex","password":"hunter2"}',
  ...over,
});
const lines = (file: string) =>
  readFileSync(file, "utf8")
    .trim()
    .split("\n")
    .map((l) => JSON.parse(l));

test("hashes only by default; one owner-only file per session", () => {
  const dir = mkdtempSync(join(tmpdir(), "specfence-"));
  const audit = new Audit(join(dir, "logs", "session-{ts}.jsonl"), [parseJsonPath("$..password")], false, new Date("2026-12-19T10:00:00Z"));
  assert.equal(audit.file, join(dir, "logs", "session-2026-12-19T10-00-00.000Z.jsonl"));
  audit.record(attempt());
  audit.record(attempt({ decision: "deny", rule: "mode: read_only", status: null, latency_ms: null, error: "denied_by_policy", response: undefined }));
  const [ok, denied] = lines(audit.file);
  assert.deepEqual(Object.keys(ok), ["ts", "session", "tool", "method", "path", "decision", "rule", "status", "latency_ms", "req_hash", "res_hash", "prev"]);
  assert.equal(ok.session, audit.session);
  assert.deepEqual([denied.decision, denied.rule, denied.res_hash, denied.error], ["deny", "mode: read_only", null, "denied_by_policy"]);
  assert.ok(!readFileSync(audit.file, "utf8").includes("hunter2"));
  assert.equal(statSync(audit.file).mode & 0o777, 0o600);
});

test("--record-bodies writes redacted bodies, and hashes are taken after redaction", () => {
  const audit = new Audit(join(mkdtempSync(join(tmpdir(), "specfence-")), "a.jsonl"), [parseJsonPath("$..password")], true);
  audit.record(attempt());
  audit.record(attempt({ args: { password: "other", petId: "1" } })); // differs only in a redacted field and key order
  const [first, second] = lines(audit.file);
  assert.deepEqual(first.req, { petId: "1", password: REDACTED });
  assert.deepEqual(first.res, { name: "Rex", password: REDACTED });
  assert.equal(first.req_hash, second.req_hash);
  assert.ok(!readFileSync(audit.file, "utf8").includes("hunter2"));
});

test("each line chains to the one before it, across sessions; edits, deletions and reordering break the chain", () => {
  const file = join(mkdtempSync(join(tmpdir(), "specfence-")), "a.jsonl");
  const first = new Audit(file);
  first.record(attempt());
  first.record(attempt({ tool: "two" }));
  new Audit(file).record(attempt({ tool: "three" })); // a template without {ts}: the next session appends and continues the chain
  const text = readFileSync(file, "utf8");
  const raw = text.trim().split("\n");
  assert.deepEqual(verifyChain(text), { lines: 3, last: lineHash(raw[2]), unchained: 0 });
  assert.equal(JSON.parse(raw[0]).prev, null);

  const edited = [raw[0], raw[1].replace('"two"', '"owt"'), raw[2]].join("\n");
  assert.match(verifyChain(edited).error ?? "", /^line 3: "prev"/);
  assert.match(verifyChain([raw[0], raw[2]].join("\n")).error ?? "", /^line 2/);
  assert.match(verifyChain([raw[1], raw[0], raw[2]].join("\n")).error ?? "", /^line 1/);
  assert.equal(verifyChain("").lines, 0);

  // Lines from before the hash chain may lead the file, never follow chained ones.
  const legacy = JSON.stringify({ tool: "old" });
  writeFileSync(file, `${legacy}\n`);
  new Audit(file).record(attempt());
  assert.deepEqual([verifyChain(readFileSync(file, "utf8")).unchained, verifyChain(readFileSync(file, "utf8")).error], [1, undefined]);
  assert.match(verifyChain(`${raw[0]}\n${legacy}`).error ?? "", /no "prev" hash after chained lines/);
});

test("recorded bodies are capped, and the hash still covers all of the body", () => {
  const audit = new Audit(join(mkdtempSync(join(tmpdir(), "specfence-")), "a.jsonl"), [], true);
  const big = JSON.stringify({ blob: "x".repeat(150_000) });
  audit.record(attempt({ response: big }));
  const [line] = lines(audit.file);
  assert.equal(line.res_truncated, true);
  assert.equal(line.res.length, 100_001);
  assert.equal(line.res_hash, hash({ body: JSON.parse(big) }));
  assert.equal(line.req_truncated, undefined);
});
