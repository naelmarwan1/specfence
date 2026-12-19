import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { createServer as createHttp, type IncomingMessage, type Server as HttpServer } from "node:http";
import { mkdtempSync, readFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Audit, REDACTED } from "../audit/audit.js";
import { parsePolicy, resolveAuth, type Policy } from "../policy/policy.js";
import { operations } from "../spec/spec.js";
import { Budget, buildRequest, buildUrl, callTool, createServer, plan, toTool } from "./server.js";

const TOKEN = "s3cret-token-value";
const spec = {
  openapi: "3.0.3",
  paths: {
    "/pets": { get: { operationId: "listPets", tags: ["pets"], parameters: [{ name: "tag", in: "query", schema: { type: "array", items: { type: "string" } } }] }, post: { operationId: "addPet", tags: ["pets"], requestBody: { required: true, content: { "application/json": { schema: { type: "object" } } } } } },
    "/pets/{petId}": {
      get: { operationId: "getPet", tags: ["pets"], parameters: [{ name: "petId", in: "path", required: true, schema: { type: "string" } }, { name: "X-Trace", in: "header", schema: { type: "string" } }] },
      delete: { operationId: "deletePet", tags: ["pets"], parameters: [{ name: "petId", in: "path", required: true }] },
    },
    "/admin/users": { get: { operationId: "listUsers", tags: ["admin"] } },
    "/moved": { get: { operationId: "moved" } },
    "/broken": { get: { operationId: "broken" } },
    "/echo": { get: { operationId: "echo" } },
  },
};

let upstream: HttpServer;
let seen: IncomingMessage[] = [];
let client: Client;
let policy: Policy;

before(async () => {
  upstream = createHttp((req, res) => {
    seen.push(req);
    if (req.url === "/v1/moved") return res.writeHead(302, { location: "https://elsewhere.example.com/x" }).end();
    if (req.url === "/v1/broken") return res.writeHead(500).end("boom");
    if (req.method !== "GET") {
      let body = "";
      req.on("data", (c) => (body += c));
      return req.on("end", () => res.writeHead(200).end(JSON.stringify({ method: req.method, path: req.url, type: req.headers["content-type"] ?? null, body })));
    }
    if (req.url === "/v1/echo") return res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(req.headers));
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ path: req.url }));
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  const port = (upstream.address() as AddressInfo).port;

  policy = parsePolicy(
    `version: 1
spec: ./openapi.json
upstream:
  base_url: http://127.0.0.1:${port}/v1/
  allowed_hosts: ["127.0.0.1"]
tools:
  allow: ["** /pets/**", "GET /moved", "GET /broken", "GET /echo", "GET /admin/**"]
  deny: ["** /admin/**"]
auth:
  type: bearer
  token: \${TOKEN}`,
    "/repo",
    {},
  );
  const server = createServer({ policy, operations: operations(spec), auth: resolveAuth(policy, { TOKEN }) });
  const [a, b] = InMemoryTransport.createLinkedPair();
  client = new Client({ name: "test", version: "0" });
  await Promise.all([server.connect(a), client.connect(b)]);
});

after(async () => {
  await client.close();
  upstream.close();
});

const call = async (name: string, args: Record<string, unknown> = {}) => {
  seen = [];
  const r = (await client.callTool({ name, arguments: args })) as { isError?: boolean; content: { text: string }[] };
  return { error: r.isError === true, text: r.content[0].text, json: () => JSON.parse(r.content[0].text) };
};

test("tools/list exposes only allowed reads, annotated read-only, with no credential anywhere", async () => {
  const { tools } = await client.listTools();
  assert.deepEqual(tools.map((t) => t.name).sort(), ["broken", "echo", "moved", "pets_get_pet", "pets_list_pets"]);
  assert.ok(tools.every((t) => t.annotations?.readOnlyHint === true && t.annotations?.destructiveHint === false));
  assert.ok(!JSON.stringify(tools).includes(TOKEN));
});

test("an allowed call reaches the upstream with the token attached upstream-side", async () => {
  const r = await call("pets_get_pet", { petId: "a b", "X-Trace": "t1" });
  assert.equal(r.error, false);
  assert.deepEqual(r.json(), { path: "/v1/pets/a%20b" });
  assert.equal(seen[0].headers.authorization, `Bearer ${TOKEN}`);
  assert.equal(seen[0].headers["x-trace"], "t1");
  assert.ok(!r.text.includes(TOKEN));
});

test("query arrays repeat the key", async () => {
  assert.deepEqual((await call("pets_list_pets", { tag: ["a", "b"] })).json(), { path: "/v1/pets?tag=a&tag=b" });
});

test("hidden tools called by name are denied with the rule and a fix, and nothing reaches the network", async () => {
  const write = await call("pets_delete_pet", { petId: "1" });
  assert.equal(write.error, true);
  assert.equal(write.json().rule, "mode: read_only");
  const admin = await call("admin_list_users");
  assert.equal(admin.json().rule, "deny: ** /admin/**");
  assert.match(admin.json().fix, /tools\.deny/);
  assert.equal((await call("nope")).json().error, "unknown_tool");
  assert.equal(seen.length, 0);
});

test("path arguments cannot leave their segment", async () => {
  for (const petId of ["..", ".", "", "a/../../admin", "a\\b"]) {
    const r = await call("pets_get_pet", { petId });
    assert.equal(r.json().error, "invalid_arguments", petId);
  }
  assert.equal((await call("pets_get_pet", {})).json().reason, 'missing required path parameter "petId"');
  assert.equal(seen.length, 0);
});

test("redirects are reported, not followed; upstream errors come back as tool errors", async () => {
  const moved = await call("moved");
  assert.equal(moved.json().error, "upstream_redirect_not_followed");
  assert.equal(seen.length, 1);
  const broken = await call("broken");
  assert.deepEqual([broken.error, broken.json().status, broken.json().body], [true, 500, "boom"]);
});

test("buildUrl keeps the base path and drops any base query", () => {
  const op = operations(spec)[0];
  assert.equal(buildUrl("https://api.example.com/v3?x=1", op, { tag: "a" }).href, "https://api.example.com/v3/pets?tag=a");
});

test("no tool argument can replace the credential header", async () => {
  const port = (upstream.address() as AddressInfo).port;
  const policy = parsePolicy(
    `version: 1\nspec: x\nupstream:\n  base_url: http://127.0.0.1:${port}/v1\n  allowed_hosts: ["127.0.0.1"]\ntools:\n  allow: ["GET /pets/**"]\nauth:\n  type: api_key\n  token: \${TOKEN}\n  header: X-Trace`,
    "/repo",
    {},
  );
  const fence = { policy, operations: operations(spec), auth: resolveAuth(policy, { TOKEN }) };
  seen = [];
  await callTool(fence, plan(policy, fence.operations), "pets_get_pet", { petId: "1", "X-Trace": "agent-chosen" });
  assert.equal(seen[0].headers["x-trace"], TOKEN);
});

test("a credential the upstream echoes back is scrubbed before the model sees it", async () => {
  const r = await call("echo");
  assert.equal(seen[0].headers.authorization, `Bearer ${TOKEN}`);
  assert.equal(r.json().authorization, REDACTED);
  assert.ok(!r.text.includes(TOKEN));
});

test("every attempt lands in the audit log, allowed or denied, and the credential never does", async () => {
  const audit = new Audit(join(mkdtempSync(join(tmpdir(), "specfence-")), "a.jsonl"), [], true);
  const fence = { policy, operations: operations(spec), auth: resolveAuth(policy, { TOKEN }), audit };
  const plans = plan(policy, fence.operations);
  for (const [name, args] of [["pets_get_pet", { petId: "7" }], ["pets_delete_pet", { petId: "7" }], ["nope", {}], ["pets_get_pet", { petId: ".." }], ["echo", {}]] as const)
    await callTool(fence, plans, name, args);
  const text = readFileSync(audit.file, "utf8");
  const lines = text.trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(
    lines.map((l) => [l.tool, l.decision, l.rule, l.status, l.error ?? null]),
    [
      ["pets_get_pet", "allow", "allow: ** /pets/**", 200, null],
      ["pets_delete_pet", "deny", "mode: read_only", null, "denied_by_policy"],
      ["nope", "deny", "unknown tool", null, "unknown_tool"],
      ["pets_get_pet", "allow", "allow: ** /pets/**", null, "invalid_arguments"],
      ["echo", "allow", "allow: GET /echo", 200, null],
    ],
  );
  assert.equal(lines[0].path, "/pets/{petId}");
  assert.equal(typeof lines[0].latency_ms, "number");
  assert.equal(lines[4].res.authorization, REDACTED);
  assert.ok(!text.includes(TOKEN));
});

test("once the audit log fails, that call and every later one are denied", async () => {
  const audit = new Audit(join(mkdtempSync(join(tmpdir(), "specfence-")), "a.jsonl"));
  audit.record = () => {
    throw new Error("disk full");
  };
  const fence = { policy, operations: operations(spec), audit };
  const plans = plan(policy, fence.operations);
  seen = [];
  const results = [await callTool(fence, plans, "pets_list_pets", {}), await callTool(fence, plans, "pets_list_pets", {})];
  for (const r of results) {
    assert.equal(r.isError, true);
    assert.match((r.content[0] as { text: string }).text, /audit_unavailable[\s\S]*disk full/);
  }
  assert.equal(seen.length, 1); // the first call ran before the write failed; the second never left
});

const text = (r: { content: unknown[] }) => JSON.parse((r.content[0] as { text: string }).text);

test("safe_writes: an unlocked write sends its JSON body, and its annotations say it writes", async () => {
  const port = (upstream.address() as AddressInfo).port;
  const sw = parsePolicy(
    `version: 1\nspec: x\nupstream:\n  base_url: http://127.0.0.1:${port}/v1\n  allowed_hosts: ["127.0.0.1"]\nmode: safe_writes\ntools:\n  allow: ["** /pets/**"]\n  unlock: ["POST /pets", "DELETE /pets/*"]`,
    "/repo",
    {},
  );
  const ops = operations(spec);
  const fence = { policy: sw, operations: ops };
  const plans = plan(sw, ops);
  seen = [];
  assert.deepEqual(text(await callTool(fence, plans, "pets_add_pet", { body: { name: "Rex" } })), { method: "POST", path: "/v1/pets", type: "application/json", body: '{"name":"Rex"}' });
  assert.equal(text(await callTool(fence, plans, "pets_add_pet", {})).reason, 'missing required request body "body"');
  assert.equal(text(await callTool(fence, plans, "pets_delete_pet", { petId: "7" })).method, "DELETE");
  assert.equal(seen.length, 2);

  const byName = (n: string) => toTool(ops.find((o) => o.name === n)!).annotations;
  assert.deepEqual(byName("pets_add_pet"), { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true });
  assert.deepEqual(byName("pets_delete_pet"), { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: true });
  assert.deepEqual(byName("pets_get_pet"), { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true });
});

test("budgets: the rate limit says when to retry, the session cap says stop, denials spend nothing", async () => {
  let t = 0;
  const fence = { policy, operations: operations(spec), budget: new Budget({ requests_per_minute: 2, max_calls_per_session: 3 }, () => t) };
  const plans = plan(policy, fence.operations);
  const go = async (name = "pets_list_pets") => text(await callTool(fence, plans, name, { petId: "1" }));
  seen = [];
  assert.equal((await go("pets_delete_pet")).error, "denied_by_policy");
  await go();
  await go();
  assert.deepEqual(
    Object.entries(await go()).filter(([k]) => ["error", "rule", "retry_after_s"].includes(k)),
    [["error", "rate_limited"], ["rule", "limits: requests_per_minute"], ["retry_after_s", 30]],
  );
  t = 30_000; // one call's worth refilled
  assert.equal((await go()).path, "/v1/pets");
  t = 120_000;
  assert.deepEqual([(await go()).error, seen.length], ["budget_exhausted", 3]);
});

test("parameters serialize by OpenAPI style; cookies, headers and form bodies are sent", () => {
  const [styles, form, multipart] = operations({
    openapi: "3.0.3",
    paths: {
      "/s/{id}": {
        get: {
          operationId: "styles",
          parameters: [
            { name: "id", in: "path", required: true, style: "matrix", explode: true },
            { name: "id", in: "query" },
            { name: "ids", in: "query", explode: false },
            { name: "f", in: "query", style: "deepObject", explode: true },
            { name: "p", in: "query", style: "pipeDelimited" },
            { name: "o", in: "query" },
            { name: "sid", in: "cookie" },
            { name: "X-Tags", in: "header" },
          ],
        },
      },
      "/f": {
        post: { operationId: "form", requestBody: { content: { "application/x-www-form-urlencoded": {} } } },
        put: { operationId: "multipart", requestBody: { content: { "multipart/form-data": {} } } },
      },
    },
  });
  const r = buildRequest("http://h.example/v1", styles, { path_id: ["a", "b"], query_id: 7, ids: [1, 2], f: { color: "red" }, p: ["x", "y"], o: { a: 1 }, sid: "a b", "X-Tags": ["t1", "t2"] });
  assert.equal(r.url.pathname, "/v1/s/;id=a;id=b");
  assert.deepEqual([...r.url.searchParams], [["id", "7"], ["ids", "1,2"], ["f[color]", "red"], ["p", "x|y"], ["a", "1"]]);
  assert.deepEqual(r.headers, { "x-tags": "t1,t2", cookie: "sid=a%20b" });
  assert.throws(() => buildRequest("http://h.example", styles, { path_id: ["a", "../admin"] }), /single path segment/);

  const f = buildRequest("http://h.example", form, { body: { name: "Rex", tags: ["a", "b"] } });
  assert.deepEqual([String(f.body), f.headers["content-type"]], ["name=Rex&tags=a&tags=b", "application/x-www-form-urlencoded"]);
  const m = buildRequest("http://h.example", multipart, { body: { name: "Rex" } });
  assert.ok(m.body instanceof FormData && m.headers["content-type"] === undefined);
  assert.throws(() => buildRequest("http://h.example", form, { body: "name=Rex" }), /object of form fields/);
});

test("tools.redact hides response fields from the agent; the audit log keeps its own redaction", async () => {
  const port = (upstream.address() as AddressInfo).port;
  const p = parsePolicy(
    `version: 1\nspec: x\nupstream:\n  base_url: http://127.0.0.1:${port}/v1\n  allowed_hosts: ["127.0.0.1"]\ntools:\n  allow: ["GET /echo"]\n  redact: ["$.body.host", "$..connection"]`,
    "/repo",
    {},
  );
  const audit = new Audit(join(mkdtempSync(join(tmpdir(), "specfence-")), "a.jsonl"), [], true);
  const fence = { policy: p, operations: operations(spec), audit };
  const shown = text(await callTool(fence, plan(p, fence.operations), "echo", {}));
  assert.deepEqual([shown.host, shown.connection], [REDACTED, REDACTED]);
  assert.match(JSON.parse(readFileSync(audit.file, "utf8")).res.host, /^127\.0\.0\.1:/);
});
