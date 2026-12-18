import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { createServer as createHttp, type IncomingMessage, type Server as HttpServer } from "node:http";
import type { AddressInfo } from "node:net";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { parsePolicy, resolveAuth } from "../policy/policy.js";
import { operations } from "../spec/spec.js";
import { buildUrl, callTool, createServer, plan } from "./server.js";

const TOKEN = "s3cret-token-value";
const spec = {
  openapi: "3.0.3",
  paths: {
    "/pets": { get: { operationId: "listPets", tags: ["pets"], parameters: [{ name: "tag", in: "query", schema: { type: "array", items: { type: "string" } } }] }, post: { operationId: "addPet", tags: ["pets"] } },
    "/pets/{petId}": {
      get: { operationId: "getPet", tags: ["pets"], parameters: [{ name: "petId", in: "path", required: true, schema: { type: "string" } }, { name: "X-Trace", in: "header", schema: { type: "string" } }] },
      delete: { operationId: "deletePet", tags: ["pets"], parameters: [{ name: "petId", in: "path", required: true }] },
    },
    "/admin/users": { get: { operationId: "listUsers", tags: ["admin"] } },
    "/moved": { get: { operationId: "moved" } },
    "/broken": { get: { operationId: "broken" } },
  },
};

let upstream: HttpServer;
let seen: IncomingMessage[] = [];
let client: Client;

before(async () => {
  upstream = createHttp((req, res) => {
    seen.push(req);
    if (req.url === "/v1/moved") return res.writeHead(302, { location: "https://elsewhere.example.com/x" }).end();
    if (req.url === "/v1/broken") return res.writeHead(500).end("boom");
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ path: req.url }));
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  const port = (upstream.address() as AddressInfo).port;

  const policy = parsePolicy(
    `version: 1
spec: ./openapi.json
upstream:
  base_url: http://127.0.0.1:${port}/v1/
  allowed_hosts: ["127.0.0.1"]
tools:
  allow: ["** /pets/**", "GET /moved", "GET /broken", "GET /admin/**"]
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
  assert.deepEqual(tools.map((t) => t.name).sort(), ["broken", "moved", "pets_get_pet", "pets_list_pets"]);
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
