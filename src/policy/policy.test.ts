import { test } from "node:test";
import assert from "node:assert/strict";
import { decide, parsePolicy, parseRoute, pinHost, PolicyError, resolveAuth } from "./policy.js";

const base = (extra = "") => `
version: 1
spec: ./openapi.json
upstream:
  base_url: https://api.staging.example.com/v1
  allowed_hosts: ["*.staging.example.com", "localhost"]
tools:
  allow: ["GET /chargers/**", "GET /transactions/**", "** /pets/**"]
  deny: ["** /chargers/*/secrets"]
${extra}`;
const policy = (extra = "", env = {}) => parsePolicy(base(extra), "/repo", env);

test("route globs: ** spans segments, * is one segment, * inside a segment stays in it", () => {
  const r = (g: string, p: string) => parseRoute(`GET ${g}`).re.test(p);
  assert.ok(r("/chargers/**", "/chargers"));
  assert.ok(r("/chargers/**", "/chargers/{id}/connectors"));
  assert.ok(!r("/chargers/**", "/chargersx"));
  assert.ok(r("/transactions/*/stop", "/transactions/{id}/stop"));
  assert.ok(!r("/transactions/*/stop", "/transactions/a/b/stop"));
  assert.ok(r("/pet/find*", "/pet/findByStatus"));
  assert.ok(!r("/pet/find*", "/pet/find/x"));
  assert.ok(r("/**/inventory", "/store/inventory"));
  assert.ok(r("/", "/") && !r("/", "/x"));
  assert.ok(r("/a.b", "/a.b") && !r("/a.b", "/aXb"));
});

test("route grammar is enforced", () => {
  for (const bad of ["/chargers/**", "GET chargers", "FETCH /x", "GET  /x", "GET /x y"])
    assert.throws(() => parseRoute(bad), PolicyError, bad);
  assert.equal(parseRoute("get /x").method, "GET");
});

test("decide: deny beats allow, in every method", () => {
  const p = policy();
  assert.deepEqual(decide(p, "GET", "/chargers/{id}").allow, true);
  const d = decide(p, "GET", "/chargers/{id}/secrets");
  assert.equal(d.allow, false);
  assert.equal(d.rule, "deny: ** /chargers/*/secrets");
});

test("decide: read_only denies writes even when allow matches", () => {
  const d = decide(policy(), "DELETE", "/pets/{id}");
  assert.equal(d.allow, false);
  assert.equal(d.rule, "mode: read_only");
  assert.equal(decide(policy(), "HEAD", "/pets/{id}").allow, true);
});

test("decide: a route that matches no rule is denied", () => {
  const d = decide(policy(), "GET", "/stations");
  assert.equal(d.allow, false);
  assert.equal(d.rule, "no rule matched");
  assert.match(d.fix ?? "", /tools\.allow/);
});

test("parse fails closed on anything unexpected", () => {
  const bad: [string, RegExp][] = [
    ["version: 2\nspec: x", /version must be 1/],
    [base("tool:\n  allow: []"), /unknown key in policy: tool/],
    [base('  unlock: ["** /pets/{id}"]'), /name the write method/],
    [base('  unlock: ["GET /pets"]'), /reads go under tools\.allow/],
    [base('  unlock: ["POST /pets/**"]'), /list each route/],
    [base("limits:\n  requests_per_minute: 0"), /whole number above 0/],
    [base("limits:\n  burst: 5"), /unknown key in limits: burst/],
    [base('  redact: ["$.a[?(@.b)]"]'), /tools\.redact\[0\]: unsupported JSONPath/],
    [base("mode: yolo"), /mode must be/],
    [base("auth:\n  type: oauth\n  token: x"), /auth\.type/],
    [base("auth:\n  type: bearer\n  token: x\n  header: X"), /api_key only/],
    ["version: 1\nspec: x\nupstream:\n  base_url: https://a.example.com", /allowed_hosts/],
    ["version: 1\nspec: x\nupstream:\n  base_url: ftp://a.example.com\n  allowed_hosts: [a.example.com]", /http or https/],
    ["version: 1\nspec: x\nupstream:\n  base_url: ${MISSING}\n  allowed_hosts: [x]", /MISSING is not set/],
    ["version: 1\nspec: [", /not valid YAML/],
    ["- just a list", /must be a mapping/],
    [base("audit:\n  redact: [$.a]"), /audit\.path must be/],
    [base("audit:\n  path: x\n  redact: [\"$.a[?(@.b)]\"]"), /audit\.redact\[0\]: unsupported JSONPath/],
    [base("audit:\n  path: x\n  redact: $.a"), /must be a list/],
    [base("audit:\n  path: x\n  rotate: daily"), /unknown key in audit: rotate/],
  ];
  for (const [text, re] of bad) assert.throws(() => parsePolicy(text, "/repo", {}), re, text);
});

test("parse substitutes env vars, resolves spec paths, keeps the token unresolved", () => {
  const p = parsePolicy(
    "version: 1\nspec: specs/api.json\nupstream:\n  base_url: ${URL}\n  allowed_hosts: [localhost]\nauth:\n  type: bearer\n  token: ${TOKEN}\naudit:\n  path: x",
    "/repo",
    { URL: "http://localhost:3000" },
  );
  assert.equal(p.spec, "/repo/specs/api.json");
  assert.equal(p.upstream.base_url, "http://localhost:3000");
  assert.equal(p.auth?.token, "${TOKEN}");
  assert.equal(p.audit?.path, "/repo/x");
  assert.ok(!p.warnings.some((w) => /audit/.test(w)));
  assert.ok(p.warnings.some((w) => /tools\.allow is empty/.test(w)));
  assert.ok(policy().warnings.some((w) => /audit is not configured/.test(w)));
});

test("host pinning: one label per *, port ignored, mismatch refuses to start", () => {
  const at = (url: string) => parsePolicy(base().replace("https://api.staging.example.com/v1", url), "/repo", {});
  assert.equal(pinHost(at("https://api.staging.example.com/v1")), "*.staging.example.com");
  assert.equal(pinHost(at("http://localhost:8080")), "localhost");
  for (const url of ["https://api.example.com", "https://staging.example.com", "https://a.b.staging.example.com", "https://api.staging.example.com.evil.io"])
    assert.throws(() => pinHost(at(url)), /refusing to start/, url);
});

test("auth is resolved from the environment at serve time only", () => {
  const p = (a: string) => policy(`auth:\n${a}`);
  assert.deepEqual(resolveAuth(p("  type: bearer\n  token: ${T}"), { T: "abc" }), { header: "Authorization", value: "Bearer abc" });
  assert.deepEqual(resolveAuth(p("  type: basic\n  token: ${T}"), { T: "u:p" }), { header: "Authorization", value: "Basic dTpw" });
  assert.deepEqual(resolveAuth(p("  type: api_key\n  token: ${T}"), { T: "k" }), { header: "X-API-Key", value: "k" });
  assert.deepEqual(resolveAuth(p("  type: api_key\n  token: ${T}\n  header: api_key"), { T: "k" }), { header: "api_key", value: "k" });
  assert.throws(() => resolveAuth(p("  type: bearer\n  token: ${T}"), {}), /T is not set/);
  assert.equal(resolveAuth(policy()), undefined);
});

test("modes: deny > unlock > allow > mode default, and unmatched routes stay denied even in full", () => {
  const at = (mode: string) => policy(`  unlock: ["POST /transactions/*/stop", "DELETE /chargers/*/secrets"]\nmode: ${mode}`);
  const [ro, sw, full] = [at("read_only"), at("safe_writes"), at("full")];
  const rule = (p: ReturnType<typeof at>, m: string, path: string) => decide(p, m, path).rule;

  assert.equal(rule(ro, "POST", "/transactions/{id}/stop"), "mode: read_only");
  assert.match(decide(ro, "POST", "/transactions/{id}/stop").fix ?? "", /mode: safe_writes/);
  assert.equal(rule(sw, "POST", "/transactions/{id}/stop"), "unlock: POST /transactions/*/stop");
  assert.equal(rule(full, "POST", "/transactions/{id}/stop"), "unlock: POST /transactions/*/stop");

  assert.equal(rule(sw, "DELETE", "/pets/{id}"), "mode: safe_writes"); // allow alone never opens a write in safe_writes
  assert.match(decide(sw, "DELETE", "/pets/{id}").fix ?? "", /tools\.unlock/);
  assert.equal(rule(full, "DELETE", "/pets/{id}"), "allow: ** /pets/**");
  assert.equal(decide(sw, "GET", "/chargers/1").allow, true);

  for (const p of [ro, sw, full]) assert.equal(rule(p, "DELETE", "/chargers/{id}/secrets"), "deny: ** /chargers/*/secrets");
  assert.equal(rule(full, "POST", "/billing"), "no rule matched");
  assert.match(decide(full, "POST", "/billing").fix ?? "", /tools\.unlock/);

  assert.ok(ro.warnings.some((w) => /no effect in read_only/.test(w)));
  assert.ok(full.warnings.some((w) => /opens writes/.test(w)));
});

test("limits parse, and their absence is warned about", () => {
  assert.deepEqual(policy("limits:\n  requests_per_minute: 60\n  max_sessions: 3").limits, { requests_per_minute: 60, max_calls_per_session: undefined, max_sessions: 3 });
  assert.ok(policy().warnings.some((w) => /limits are not configured/.test(w)));
});
