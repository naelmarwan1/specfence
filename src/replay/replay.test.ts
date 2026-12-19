import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer as createHttp, type Server as HttpServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Audit, parseJsonPath } from "../audit/audit.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema, type CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { parseFencePolicy, parsePolicy } from "../policy/policy.js";
import { connectUpstream, proxyCall, type ProxyFence } from "../proxy/proxy.js";
import { Budget, callTool, plan, type Fence } from "../server/server.js";
import { operations } from "../spec/spec.js";
import { readSession, replay, ReplayError, replayTools } from "./replay.js";

const json = (schema: object) => ({ content: { "application/json": { schema } } });
const pet = { type: "object", required: ["name"], properties: { name: { type: "string" } } };
const spec = {
  openapi: "3.0.3",
  paths: {
    "/pets": {
      get: { operationId: "listPets", tags: ["pets"], responses: { "200": json({ type: "array", items: pet }) } },
      post: { operationId: "addPet", tags: ["pets"], requestBody: { required: true, ...json(pet) }, responses: { "201": json({ type: "object" }) } },
    },
    "/pets/{id}": {
      get: {
        operationId: "getPet",
        tags: ["pets"],
        parameters: [{ name: "id", in: "path", required: true }],
        responses: { "200": json(pet), "4XX": json({ type: "object", required: ["message"] }) },
      },
    },
  },
};

let drift = false; // the upstream's behaviour after a regression
let upstream: HttpServer;
let dir: string;
const policyText = (mode: string) => {
  const port = (upstream.address() as AddressInfo).port;
  return `version: 1\nspec: x\nupstream:\n  base_url: http://127.0.0.1:${port}/v1\n  allowed_hosts: ["127.0.0.1"]\nmode: ${mode}\ntools:\n  allow: ["GET /pets/**"]\n  unlock: ["POST /pets"]`;
};
const fenceFor = (mode = "safe_writes", extra: Partial<Fence> = {}): Fence => ({ policy: parsePolicy(policyText(mode), "/repo", {}), operations: operations(spec), ...extra });

before(async () => {
  upstream = createHttp((req, res) => {
    const send = (status: number, body: unknown) => res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
    if (req.method === "POST") return req.resume().on("end", () => send(201, { id: 9 }));
    if (req.url === "/v1/pets") return send(200, drift ? [{ nom: "Rex" }] : [{ name: "Rex" }]);
    if (req.url === "/v1/pets/1") return drift ? send(500, { message: "boom" }) : send(200, { name: "Rex" });
    send(404, { message: "not found" });
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  dir = mkdtempSync(join(tmpdir(), "specfence-replay-"));
});
after(() => upstream.close());

/** Records an agent session the way serve --record-bodies does. */
async function record(): Promise<string> {
  const audit = new Audit(join(dir, `session-${Math.random()}.jsonl`), [parseJsonPath("$.body.secret")], true);
  const f = fenceFor("safe_writes", { audit });
  const plans = plan(f.policy, f.operations);
  for (const [name, args] of [
    ["pets_list_pets", {}],
    ["pets_get_pet", { id: "1" }],
    ["pets_get_pet", { id: "404" }],
    ["nope", {}],
    ["pets_add_pet", { body: { name: "Bo" } }],
    ["pets_add_pet", { body: { name: "X", secret: "s" } }],
  ] as const)
    await callTool(f, plans, name, args);
  return audit.file;
}

test("a recorded session replays green against the same upstream", async () => {
  drift = false;
  const calls = readSession(await record());
  assert.deepEqual(calls.map((c) => [c.tool, c.status]), [["pets_list_pets", 200], ["pets_get_pet", 200], ["pets_get_pet", 404], ["pets_add_pet", 201], ["pets_add_pet", 201]]);
  const results = await replay(fenceFor(), calls, { assertStatus: true, assertSchema: true });
  assert.deepEqual(results.map((r) => r.verdict), ["pass", "pass", "pass", "pass", "skip"]);
  assert.match(results[2].detail, /404, matches the spec's schema/);
  assert.match(results[4].detail, /redacted/);
});

test("drift in status or schema fails the replay; a tightened policy fails it too", async () => {
  drift = false;
  const calls = readSession(await record());
  drift = true;
  const results = await replay(fenceFor(), calls, { assertStatus: true, assertSchema: true });
  assert.match(results[0].detail, /breaks the spec's schema: body\/0 must have required property 'name'/);
  assert.equal(results[1].detail, "expected status 200, got 500");
  assert.deepEqual(results.map((r) => r.verdict), ["fail", "fail", "pass", "pass", "skip"]);

  drift = false;
  const readOnly = await replay(fenceFor("read_only"), calls, { assertStatus: true });
  assert.equal(readOnly[3].verdict, "fail");
  assert.match(readOnly[3].detail, /^denied_by_policy: .*\(mode: read_only\)$/);
});

test("without assertions, a call passes when it reaches the upstream", async () => {
  drift = false;
  const calls = readSession(await record());
  drift = true;
  assert.deepEqual((await replay(fenceFor(), calls)).map((r) => r.verdict), ["pass", "pass", "pass", "pass", "skip"]);
});

test("a rate-limited replay waits for retry_after_s instead of failing", async () => {
  drift = false;
  const calls = readSession(await record()).slice(0, 2);
  let t = 0;
  const slept: number[] = [];
  const f = fenceFor("safe_writes", { budget: new Budget({ requests_per_minute: 1 }, () => t) });
  const results = await replay(f, calls, { assertStatus: true, sleep: async (ms) => void slept.push(ms, (t += ms)) });
  assert.deepEqual(results.map((r) => r.verdict), ["pass", "pass"]);
  assert.deepEqual(slept.slice(0, 1), [60_000]);
});

test("an audit log without recorded bodies, or with nothing allowed, can't be replayed", () => {
  const file = (name: string, lines: object[]) => {
    const p = join(dir, name);
    writeFileSync(p, lines.map((l) => JSON.stringify(l)).join("\n"));
    return p;
  };
  const allowed = { tool: "pets_list_pets", decision: "allow", status: 200, req_hash: "sha256:x" };
  assert.throws(() => readSession(file("hashes.jsonl", [allowed])), (e) => e instanceof ReplayError && /--record-bodies/.test(e.message));
  assert.throws(() => readSession(file("denied.jsonl", [{ ...allowed, decision: "deny", status: null }])), /nothing to replay/);
  writeFileSync(join(dir, "bad.jsonl"), "{not json");
  assert.throws(() => readSession(join(dir, "bad.jsonl")), /bad\.jsonl fails verification, so it is not replayed: line 1 is not JSON/);
});

test("--assert-body compares the response with the recorded one; --session picks one session; a broken chain is refused", async () => {
  drift = false;
  const file = await record();
  const calls = readSession(file);
  assert.deepEqual((await replay(fenceFor(), calls.slice(0, 3), { assertBody: true })).map((r) => r.verdict), ["pass", "pass", "pass"]);
  drift = true;
  assert.equal((await replay(fenceFor(), calls.slice(0, 1), { assertBody: true }))[0].detail, "200: the response body differs from the recorded one");

  assert.equal(readSession(file, calls[0].session.slice(0, 8)).length, 5);
  assert.throws(() => readSession(file, "nope"), new RegExp(`no replayable call in session nope; .* holds ${calls[0].session}`));

  const raw = readFileSync(file, "utf8").split("\n");
  writeFileSync(file, [raw[0], raw[2], raw[1], ...raw.slice(3)].join("\n"));
  assert.throws(() => readSession(file), /fails verification/);
});

test("schemas: 3.1 validates as 2020-12, 3.0 booleans become draft-07 bounds, formats are checked", async () => {
  drift = false;
  const calls = readSession(await record()).slice(0, 1); // pets_list_pets -> [{ name: "Rex" }]
  const withSchema = (schema: object, openapi: string) => {
    const f = fenceFor();
    f.operations.find((o) => o.name === "pets_list_pets")!.responses["200"] = schema as Record<string, unknown>;
    return { ...f, openapi };
  };
  const check = async (schema: object, openapi = "3.0.3") => (await replay(withSchema(schema, openapi), calls, { assertSchema: true }))[0];
  assert.equal((await check({ type: "array", prefixItems: [{ type: "object", required: ["name"] }], items: false }, "3.1.0")).verdict, "pass");
  assert.equal((await check({ type: "array", prefixItems: [{ type: "string" }] }, "3.1.0")).verdict, "fail");
  assert.equal((await check({ type: "array", maxItems: 1, minItems: 0, items: { type: "object", properties: { name: { type: "string", format: "date-time" } } } })).verdict, "fail");
  assert.equal((await check({ type: "array", minItems: 0, exclusiveMinimum: true, items: { type: "object", properties: { name: { type: "string", format: "custom-thing" } } } })).verdict, "pass");
});

// Fence mode: a small MCP server whose answers the test can change between recording and replay.
const mcpState = { n: 0, count: (n: number): CallToolResult => ({ content: [{ type: "text", text: JSON.stringify({ n }) }], structuredContent: { n } }) };
async function mcpFence(policyText: string, dir: string, recordBodies = false): Promise<ProxyFence> {
  const server = new Server({ name: "counter", version: "0" }, { capabilities: { tools: {} } });
  const object = { type: "object" as const };
  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [
      { name: "count", inputSchema: object, outputSchema: { ...object, required: ["n"], properties: { n: { type: "integer" } } }, annotations: { readOnlyHint: true } },
      { name: "boom", inputSchema: object, annotations: { readOnlyHint: true } },
      { name: "bump", inputSchema: object },
    ],
  }));
  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    if (req.params.name === "count") return mcpState.count(mcpState.n);
    if (req.params.name === "boom") return { isError: true, content: [{ type: "text", text: "boom" }] };
    mcpState.n++;
    return { content: [{ type: "text", text: "bumped" }] };
  });
  const [up, down] = InMemoryTransport.createLinkedPair();
  await server.connect(up);
  const policy = parseFencePolicy(`version: 1\nserver:\n  command: counter\n${policyText}\naudit:\n  path: ${join(dir, "fence-{ts}.jsonl")}`, dir, {});
  return { policy, upstream: await connectUpstream(policy, {}, down), audit: new Audit(policy.audit!.path, [], recordBodies, new Date(Date.now() + Math.random() * 1e9)) };
}

test("fence mode: a recorded session replays through the fence; outcome, body, outputSchema and policy are checked", async () => {
  const dir = mkdtempSync(join(tmpdir(), "specfence-replay-mcp-"));
  const rules = "mode: safe_writes\ntools:\n  allow: ['*']\n  unlock: [bump]";
  mcpState.n = 0;
  const rec = await mcpFence(rules, dir, true);
  for (const name of ["count", "boom", "bump", "nope"]) await proxyCall(rec, name, {});
  const calls = readSession(rec.audit!.file);
  assert.deepEqual(calls.map((c) => [c.tool, c.mcp, c.tool_error]), [["count", true, false], ["boom", true, true], ["bump", true, false]]); // nope never reached the server

  const all = { assertStatus: true, assertBody: true, assertSchema: true };
  const verdicts = async (text = rules) => (await replayTools(await mcpFence(text, dir), calls, all)).map((o) => `${o.tool} ${o.verdict}: ${o.detail}`);
  mcpState.n = 0;
  assert.deepEqual(await verdicts(), ["count pass: result, matches the tool's outputSchema", "boom pass: tool error, which no outputSchema covers", "bump pass: result, the tool declares no outputSchema to check"]);

  mcpState.n = 0;
  mcpState.count = () => ({ content: [{ type: "text", text: '{"n":"zero"}' }], structuredContent: { n: "zero" } });
  const drift = await replayTools(await mcpFence(rules, dir), calls, { assertSchema: true });
  assert.match(drift[0].detail, /^upstream_error: .*output schema.*n must be integer/); // the MCP client checks outputSchema on every call
  mcpState.count = () => ({ isError: true, content: [{ type: "text", text: "gone" }] });
  assert.equal((await replayTools(await mcpFence(rules, dir), calls, { assertStatus: true }))[0].detail, "expected result, got tool error");

  const tightened = await verdicts("mode: read_only\ntools:\n  allow: ['*']");
  assert.match(tightened[2], /^bump fail: denied_by_policy: .*\(mode: read_only\)$/);
});
