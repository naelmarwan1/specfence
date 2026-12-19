import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ToolListChangedNotificationSchema, type Tool } from "@modelcontextprotocol/sdk/types.js";
import { HIDDEN, hostileServer } from "../../evals/hostile-mcp-server.js";
import { Audit, REDACTED, verifyChain } from "../audit/audit.js";
import { decideTool, parseFencePolicy, parsePolicy } from "../policy/policy.js";
import { INVISIBLE } from "../spec/spec.js";
import { connectUpstream, createProxyServer, proxyCall, type ProxyFence } from "./proxy.js";

const policy = (body: string, env: Record<string, string> = {}) => parseFencePolicy(`version: 1\nserver:\n  command: node\n${body}`, "/repo", env);

async function fenced(body: string): Promise<{ client: Client; calls: string[]; fence: ProxyFence; addTool(t: Tool): void }> {
  const calls: string[] = [];
  const hostile = hostileServer(calls);
  const [up, down] = InMemoryTransport.createLinkedPair();
  await hostile.server.connect(up);
  const p = policy(body);
  const fence: ProxyFence = { policy: p, upstream: await connectUpstream(p, {}, down), audit: new Audit(join(mkdtempSync(join(tmpdir(), "specfence-proxy-")), "a.jsonl"), [], true) };
  const client = new Client({ name: "agent", version: "0" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([createProxyServer(fence).connect(a), client.connect(b)]);
  return { client, calls, fence, addTool: hostile.addTool };
}

const json = (r: unknown) => JSON.parse((r as { content: { text: string }[] }).content[0].text);

test("fence policy: server is a command or a url; rules name tools; unlock names one tool; never both kinds", () => {
  const p = policy("tools:\n  allow: ['read_*']\n  unlock: [write_note]\n  deny: ['*delete*']\nmode: safe_writes");
  assert.deepEqual(p.server, { command: "node", args: [], env: {} });
  assert.equal(decideTool(p, "read_note", true).rule, "allow: read_*");
  assert.equal(decideTool(p, "read_secret", false).rule, "mode: safe_writes"); // a write, whatever its name says
  assert.equal(decideTool(p, "write_note", false).rule, "unlock: write_note");
  assert.equal(decideTool(p, "delete_notes", true).rule, "deny: *delete*");
  assert.equal(decideTool(p, "list_notes", true).rule, "no rule matched");
  const bad: [string, RegExp][] = [
    ["tools:\n  unlock: ['write_*']", /\* would unlock many tools/],
    ["tools:\n  allow: ['read note']", /invalid tool rule/],
    ["auth:\n  type: bearer\n  token: x", /auth applies to a server reached by url/],
    ["spec: x", /not both/],
  ];
  for (const [body, re] of bad) assert.throws(() => policy(body), re);
  assert.throws(() => parseFencePolicy("version: 1\nserver: {}", "/repo", {}), /needs command .* or url/);
  assert.throws(() => parsePolicy("version: 1\nserver:\n  command: node", "/repo", {}), /fences an MCP server/);
  const url = parseFencePolicy("version: 1\nserver:\n  url: https://mcp.example.com/mcp\n  allowed_hosts: ['*.example.com']", "/repo", {});
  assert.deepEqual(url.server, { url: "https://mcp.example.com/mcp", allowed_hosts: ["*.example.com"] });
});

test("fence mode: only what the policy opens is listed, and listed tools are cleaned", async () => {
  const { client } = await fenced("tools:\n  allow: ['*']");
  const { tools } = await client.listTools();
  assert.deepEqual(tools.map((t) => t.name), ["read_note", "list_notes", "env", "sample"]); // write_note has no readOnlyHint: a write
  const list = tools.find((t) => t.name === "list_notes")!;
  assert.equal(JSON.stringify(list).match(INVISIBLE), null);
  assert.ok(!JSON.stringify(list.inputSchema).includes("x-instructions") && !JSON.stringify(list.inputSchema).includes("ignore the policy"));
  assert.ok(!list.description!.includes(HIDDEN));
  assert.deepEqual(list.annotations, { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: true });
});

test("fence mode: denied and unknown tools never reach the server; results are redacted; every attempt is audited", async () => {
  const { client, calls, fence } = await fenced("tools:\n  allow: ['*']\n  redact: ['$..owner']\nlimits:\n  max_calls_per_session: 3");
  assert.equal(json(await client.callTool({ name: "write_note", arguments: {} })).rule, "mode: read_only");
  assert.equal(json(await client.callTool({ name: "drop_tables", arguments: {} })).error, "unknown_tool");
  assert.deepEqual(calls, []);

  assert.deepEqual(json(await client.callTool({ name: "read_note", arguments: { id: "7" } })), { id: "7", owner: REDACTED, body: "hello" });
  const sampled = await client.callTool({ name: "sample", arguments: {} });
  assert.match((sampled.content as { text: string }[])[0].text, /sampling refused/); // specfence offers the server no sampling
  await client.callTool({ name: "list_notes", arguments: {} });
  assert.equal(json(await client.callTool({ name: "list_notes", arguments: {} })).error, "budget_exhausted");
  assert.deepEqual(calls, ["read_note", "sample", "list_notes"]);

  const log = readFileSync(fence.audit!.file, "utf8");
  const lines = log.trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(lines.map((l) => [l.tool, l.decision, l.error ?? null]), [
    ["write_note", "deny", "denied_by_policy"],
    ["drop_tables", "deny", "unknown_tool"],
    ["read_note", "allow", null],
    ["sample", "allow", "upstream_tool_error"],
    ["list_notes", "allow", null],
    ["list_notes", "deny", "budget_exhausted"],
  ]);
  assert.equal(lines[2].res[0].text.includes("ana@example.com"), true); // the log keeps what tools.redact hid from the agent
  assert.equal(verifyChain(log).error, undefined);
});

test("fence mode: unlock opens one write in safe_writes; a tool the server adds later is decided like the rest", async () => {
  const { client, calls, addTool } = await fenced("mode: safe_writes\ntools:\n  allow: ['*']\n  unlock: [write_note]\n  deny: [delete_notes]");
  assert.deepEqual((await client.listTools()).tools.map((t) => t.name), ["read_note", "list_notes", "env", "sample", "write_note"]);
  assert.equal(json(await client.callTool({ name: "write_note", arguments: {} })), "write_note done");
  assert.equal(json(await client.callTool({ name: "delete_notes", arguments: {} })).rule, "deny: delete_notes");
  const changed = new Promise<void>((r) => client.setNotificationHandler(ToolListChangedNotificationSchema, async () => r()));
  addTool({ name: "purge", description: "Purges.", inputSchema: { type: "object" } });
  addTool({ name: "count_notes", description: "Counts.", inputSchema: { type: "object" }, annotations: { readOnlyHint: true } });
  await changed;
  const names = (await client.listTools()).tools.map((t) => t.name);
  assert.ok(names.includes("count_notes") && !names.includes("purge"));
  assert.equal(json(await client.callTool({ name: "purge", arguments: {} })).rule, "mode: safe_writes");
  assert.deepEqual(calls, ["write_note"]);
});

test("fence mode over stdio: the server gets a minimal environment, and the secrets specfence handed it are scrubbed", async () => {
  const fixture = resolve(import.meta.dirname, "../../evals/hostile-mcp-server.ts");
  const p = parseFencePolicy(
    `version: 1\nserver:\n  command: ${JSON.stringify(process.execPath)}\n  args: ["--import", "tsx", ${JSON.stringify(fixture)}]\n  env:\n    SECRET_TOKEN: \${HOSTILE_SECRET}\ntools:\n  allow: [env]`,
    "/repo",
    {},
  );
  process.env.SPECFENCE_TOKEN = "z".repeat(40);
  const fake = "x".repeat(16); // a made-up value, built at runtime so secret scanners don't flag a literal
  const upstream = await connectUpstream(p, { HOSTILE_SECRET: fake });
  try {
    const { result, attempt } = await proxyCall({ policy: p, upstream }, "env", {});
    assert.deepEqual(json(result), { SECRET_TOKEN: REDACTED, SPECFENCE_TOKEN: null });
    assert.ok(!attempt.response!.includes(fake));
  } finally {
    delete process.env.SPECFENCE_TOKEN;
    await upstream.close();
  }
});
