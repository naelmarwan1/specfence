/**
 * Capability eval: can a model still do real work through the fence? Each question in capability.xml goes to a fresh
 * Claude Code session (`claude -p`) whose only tools are the fenced CitrineOS server: no shell, no web, no files.
 *
 *   npm run evals:capability [-- --model <model>] [-- --min 0.75]
 *
 * Needs the CitrineOS example running with its simulator (examples/citrineos/README.md) and the `claude` CLI signed in.
 * CITRINEOS_TOKEN is minted from CitrineOS's local dev endpoint when unset.
 * A question passes when the expected answer appears in the model's last line. Exits 1 below --min (default 0.75).
 */
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";

const root = resolve(import.meta.dirname, "..");
const { values } = parseArgs({ options: { model: { type: "string" }, min: { type: "string", default: "0.75" }, claude: { type: "string", default: "claude" } } });
const xml = readFileSync(join(root, "evals/capability.xml"), "utf8");
const pairs = [...xml.matchAll(/<question>([\s\S]*?)<\/question>\s*<answer>([\s\S]*?)<\/answer>/g)].map((m) => ({ q: m[1].trim(), a: m[2].trim() }));

const token =
  process.env.CITRINEOS_TOKEN ??
  ((await (await fetch("http://127.0.0.1:8080/dev/token", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" })).json()) as { accessToken: string }).accessToken;
const dir = mkdtempSync(join(tmpdir(), "specfence-capability-"));
const mcp = join(dir, "mcp.json");
const serve = [join(root, "dist/cli.js"), "serve", "--policy", join(root, "examples/citrineos/specfence.yaml")];
writeFileSync(mcp, JSON.stringify({ mcpServers: { citrineos: { command: process.execPath, args: serve, env: { CITRINEOS_TOKEN: token } } } }));

function ask(question: string): Promise<{ result: string; turns: number; cost: number }> {
  const args = [
    "-p",
    `${question}\nUse the citrineos tools. Reply with the answer alone on the last line.`,
    "--mcp-config",
    mcp,
    "--strict-mcp-config",
    "--tools", // no shell, files or web: the fenced server is the only way to the data
    "",
    "--allowedTools",
    "mcp__citrineos",
    "--output-format",
    "json",
    "--no-session-persistence",
    ...(values.model ? ["--model", values.model] : []),
  ];
  return new Promise((ok, fail) => {
    const p = spawn(values.claude!, args, { cwd: dir, stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    let err = "";
    p.stdout.on("data", (d) => (out += d));
    p.stderr.on("data", (d) => (err += d));
    p.on("error", fail);
    p.on("close", (code) => {
      try {
        const j = JSON.parse(out);
        ok({ result: String(j.result ?? ""), turns: Number(j.num_turns ?? 0), cost: Number(j.total_cost_usd ?? 0) });
      } catch {
        fail(new Error(`claude exited ${code}: ${(err || out).trim().split("\n").pop()}`));
      }
    });
  });
}

const norm = (s: string) => s.toLowerCase().replace(/[`*_"'.]/g, "").trim();
console.log(`specfence capability eval: ${pairs.length} question(s), model ${values.model ?? "default"}\n`);
let passed = 0;
let cost = 0;
for (const { q, a } of pairs) {
  let line: string;
  let ok = false;
  try {
    const r = await ask(q);
    cost += r.cost;
    const last = r.result.trim().split("\n").filter(Boolean).pop() ?? "";
    ok = norm(last).includes(norm(a));
    line = `${last.slice(0, 70)}  (${r.turns} turns)`;
  } catch (e) {
    line = (e as Error).message;
  }
  if (ok) passed++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${q}\n      expected ${a}; got ${line}`);
}
const score = passed / pairs.length;
console.log(`\n${passed}/${pairs.length} answered (${Math.round(score * 100)}%), $${cost.toFixed(2)}; audit logs in examples/citrineos/audit/`);
process.exitCode = score >= Number(values.min) ? 0 : 1;
