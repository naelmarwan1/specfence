import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Audit, hash, parseJsonPath, redact, REDACTED, type Attempt } from "./audit.js";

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
  assert.deepEqual(Object.keys(ok), ["ts", "session", "tool", "method", "path", "decision", "rule", "status", "latency_ms", "req_hash", "res_hash"]);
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
