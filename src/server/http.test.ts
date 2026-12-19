import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { createServer as createHttp, request, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { Audit, verifyChain } from "../audit/audit.js";
import { parsePolicy } from "../policy/policy.js";
import { operations } from "../spec/spec.js";
import { openFence, serveHttp, type HttpFence } from "./http.js";

const TOKEN = "t".repeat(40);
const spec = { openapi: "3.0.3", paths: { "/pets": { get: { operationId: "listPets", tags: ["pets"] } } } };
let upstream: Server;
let hits = 0;

before(async () => {
  upstream = createHttp((_req, res) => {
    hits++;
    res.writeHead(200, { "content-type": "application/json" }).end("[]");
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
});
after(() => upstream.close());

async function start(limits: string): Promise<{ http: HttpFence; audit: Audit }> {
  const port = (upstream.address() as AddressInfo).port;
  const policy = parsePolicy(
    `version: 1\nspec: x\nupstream:\n  base_url: http://127.0.0.1:${port}\n  allowed_hosts: ["127.0.0.1"]\ntools:\n  allow: ["GET /pets"]\nlimits:\n${limits}\naudit:\n  path: x`,
    "/repo",
    {},
  );
  const audit = new Audit(join(mkdtempSync(join(tmpdir(), "specfence-http-")), "a.jsonl"));
  return { http: await serveHttp(openFence({ policy, operations: operations(spec), audit }), policy.limits ?? {}, { host: "127.0.0.1", port: 0, token: TOKEN }), audit };
}

async function connect(url: string, token = TOKEN): Promise<Client> {
  const client = new Client({ name: "t", version: "0" });
  await client.connect(new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers: { authorization: `Bearer ${token}` } } }));
  return client;
}

const listPets = async (c: Client) => JSON.parse(((await c.callTool({ name: "pets_list_pets", arguments: {} })).content as { text: string }[])[0].text);

/** A raw request, so the test controls Host and Origin the way a rebinding page or a curl would. */
function raw(url: string, headers: Record<string, string>): Promise<{ status: number; body: string }> {
  const u = new URL(url);
  return new Promise((ok, fail) => {
    const req = request({ host: u.hostname, port: u.port, path: u.pathname, method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...headers } }, (res) => {
      let body = "";
      res.on("data", (d) => (body += d));
      res.on("end", () => ok({ status: res.statusCode!, body }));
    });
    req.on("error", fail);
    req.end(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "raw", version: "0" } } }));
  });
}

test("http: the token, the Host header and the Origin are checked before anything reaches MCP", async () => {
  const { http } = await start("  max_sessions: 5");
  const port = new URL(http.url).port;
  const auth = { authorization: `Bearer ${TOKEN}` };
  try {
    assert.equal((await raw(http.url, {})).status, 401);
    assert.equal((await raw(http.url, { authorization: `Bearer ${"x".repeat(40)}` })).status, 401);
    assert.match((await raw(http.url, { ...auth, host: `evil.example:${port}` })).body, /host_not_allowed/); // DNS rebinding
    assert.equal((await raw(http.url, { ...auth, host: "localhost:1" })).status, 403);
    assert.match((await raw(http.url, { ...auth, origin: "http://evil.example" })).body, /origin_not_allowed/);
    assert.equal((await raw(http.url.replace("/mcp", "/other"), auth)).status, 404);
    assert.equal((await raw(http.url, { ...auth, origin: `http://localhost:${port}` })).status, 200);
    await assert.rejects(connect(http.url, "nope".repeat(10)));
    await assert.rejects(serveHttp({} as never, {}, { host: "127.0.0.1", port: 0, token: "short" }), /at least 32/);
  } finally {
    await http.close();
  }
});

test("http: each session has its own call cap and audit id, the rate limit is shared, and sessions are capped", async () => {
  const { http, audit } = await start("  max_calls_per_session: 2\n  max_sessions: 2");
  try {
    const a = await connect(http.url);
    const b = await connect(http.url);
    const before = hits;
    assert.deepEqual(await listPets(a), []);
    assert.deepEqual(await listPets(a), []);
    assert.equal((await listPets(a)).error, "budget_exhausted");
    assert.deepEqual(await listPets(b), []); // b's cap is its own
    assert.equal(hits - before, 3);
    await assert.rejects(connect(http.url), /session_limit/); // a third session can't reset the cap
    await a.close();
    await assert.rejects(connect(http.url), /session_limit/); // nor can closing one: the cap counts the process lifetime

    const lines = readFileSync(audit.file, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(new Set(lines.map((l) => l.session)).size, 2);
    assert.ok(lines.every((l) => l.session !== audit.session));
    assert.equal(verifyChain(readFileSync(audit.file, "utf8")).error, undefined);
    await b.close();
  } finally {
    await http.close();
  }

  const shared = await start("  requests_per_minute: 2");
  try {
    const [a, b] = [await connect(shared.http.url), await connect(shared.http.url)];
    await listPets(a);
    await listPets(b);
    assert.equal((await listPets(a)).error, "rate_limited"); // two sessions, one bucket
    await Promise.all([a.close(), b.close()]);
  } finally {
    await shared.http.close();
  }
});
