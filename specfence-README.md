# specfence

**Policy-scoped MCP servers from your OpenAPI spec, or a fence in front of the MCP servers you already use. Deny-by-default. Audited. Built for agents running unattended.**

specfence turns an OpenAPI document into an MCP server that AI agents can use *safely*: read-only by default, write operations individually unlocked, environments pinned, credentials invisible to the model, and every call — allowed or denied — logged to a replayable audit trail.

> **Status: v0.7.** `init`, `check`, `serve`, `replay` and `verify` work: stdio or Streamable HTTP, all three modes, unlocked writes, host pinning, credential injection, budgets, a redacted, hash-chained JSONL audit log, and recorded sessions replayed as regression tests. Specs can be OpenAPI 3.x or Swagger 2.0. Fence mode puts the same policy in front of an existing MCP server, with `init` and `replay` for it too. The CitrineOS walkthrough runs end to end against a live CSMS. On npm as `specfence` (`npx specfence --help`), or run it from source.

---

## Why this exists

There are a dozen good OpenAPI→MCP converters — FastMCP, Speakeasy, openapi-mcp-generator, Gram, Stainless, Higress. They all answer the same question: *how do I expose my API to an agent?* Their shared default is total exposure: every operation in the spec becomes a callable tool.

That default is fine for a developer supervising a chat session. It is the wrong default for the way agents are actually being deployed in delivery pipelines: **unattended, scheduled, and pointed at systems you can't afford to break.**

Nobody supervises the nightly run. So the interesting question isn't "how do I give the agent my API" — it's:

**How do I stop the agent from calling `DELETE /customers` against the wrong environment at 3 a.m.?**

specfence is not another converter. It's the fence.

## What it does

- **Deny-by-default writes.** `read_only` mode exposes only safe operations. Each write is `unlock`-ed individually, by explicit route. There is no "expose everything" flag, on purpose.
- **Environment pinning.** The server refuses to start if the upstream URL doesn't match your `allowed_hosts` patterns. Prod hostnames simply cannot be fenced by accident.
- **Credential isolation.** Tokens come from the environment and are injected upstream-side. The model never sees them — not in tool schemas, not in results, not in the audit log.
- **Budgets.** Rate limits and per-session call caps, because an agent in a retry loop is a denial-of-service you're paying for twice.
- **Audit → replay.** Every attempted call becomes a hash-chained JSONL line, so an edited or deleted line shows. Record a session with bodies, and `specfence replay` re-runs it as a regression test in CI. *Every agent exploration session is a candidate regression test.*
- **Spec hygiene.** Invisible characters, examples and `x-` extensions are stripped from what the model reads, and `$ref`s can't leave the spec's folder or origin.
- **Honest tool metadata.** HTTP method + policy are mapped onto MCP annotations (`readOnlyHint`, `destructiveHint`), so clients that render confirmations get the truth.
- **Fence mode.** The same policy, budgets and audit in front of an MCP server you didn't write: tools are allowed, unlocked and denied by name, and a tool the server doesn't mark read-only counts as a write.

## How it works

![An agent's tool call passes through specfence's host pin, policy, budget and credential checks before it reaches a staging API. Denied calls come back to the agent with the reason. Every attempt is written to an audit JSONL log that replays in CI.](docs/diagrams/request-flow.svg)

Every call passes the same checks before any network I/O. A denied call never reaches the upstream: the agent gets back what was blocked, which rule fired and what to edit. For each part explained in depth, plus a simulator that runs calls against the example policy, open [`docs/how-it-works.html`](docs/how-it-works.html) in a browser.

## What it is not

If you want maximum coverage of a trusted API for interactive, supervised use — use FastMCP or openapi-mcp-generator; they're excellent at that. Use specfence when the caller is autonomous, scheduled, or aimed at anything with a blast radius.

## Quickstart (from source)

```bash
npm install && npm run build

# 1. See exactly which operations the policy exposes, and which rule denies the rest
node dist/cli.js check --policy examples/petstore/specfence.yaml

# 2. Serve it on stdio and register it in any MCP client (Claude Code shown)
claude mcp add petstore -- node "$PWD/dist/cli.js" serve --record-bodies --policy "$PWD/examples/petstore/specfence.yaml"

# 3. After the agent's session, replay what it did as a regression test
node dist/cli.js replay examples/petstore/audit/session-<ts>.jsonl \
  --policy examples/petstore/specfence.yaml --assert-status --assert-schema
```

Every call the agent attempts, allowed or denied, is appended to `examples/petstore/audit/session-<ts>.jsonl`: hashes by default, redacted arguments and responses with `serve --record-bodies`. `replay` re-issues the allowed calls in order through the same fence, so the current policy decides each one again. `--assert-status` expects the recorded status, `--assert-schema` checks each response against the spec's JSON schema and `--assert-body` expects the recorded body. It exits 1 when any call fails, so it can gate CI. Each audit line carries the hash of the line before it: `specfence verify <audit.jsonl>` catches an edited, deleted or reordered line, and `replay` refuses a log that fails it.

For an agent in another container or a CI job, `serve --http` serves the same fence over MCP Streamable HTTP on `127.0.0.1:8787/mcp`. Every client sends `Authorization: Bearer $SPECFENCE_TOKEN`, requests naming a foreign `Host` or `Origin` are refused, and each MCP session gets its own call cap, up to `limits.max_sessions` sessions per process.

To fence your own API, `node dist/cli.js init --spec <path|url>` writes a starter `specfence.yaml`: `read_only`, reads allowed by first path segment, and every write listed under `unlock` but commented out. Without a checkout, `npx specfence` runs any of these commands, `npx specfence init --spec <path|url>` included.

## The policy file

`specfence.yaml` is the whole product. Everything the agent can and cannot do is versioned, reviewable, and diffable in one file:

```yaml
version: 1

spec: ./openapi.json
upstream:
  base_url: ${STAGING_URL}
  allowed_hosts:            # refuse to start against anything else
    - "*.staging.example.com"
    - "localhost"

mode: read_only             # read_only | safe_writes | full

tools:
  allow:
    - "GET /chargers/**"
    - "GET /transactions/**"
  unlock:                   # writes are opt-in, one route at a time
    - "POST /transactions/*/stop"
  deny:                     # never exposed, in any mode
    - "** /admin/**"
  redact:                   # response fields the agent never sees
    - "$..email"


auth:
  type: bearer
  token: ${API_TOKEN}       # injected upstream-side, invisible to the model

limits:
  requests_per_minute: 60
  max_calls_per_session: 200

audit:
  path: ./audit/session-{ts}.jsonl
  redact:
    - "$.body.password"
```

Rules are checked left to right, and the first match decides. A route that matches no rule is denied in every mode, `full` included. Each `unlock` entry names one write method and avoids `**`, so writes open one route at a time:

![Rule precedence: deny, then unlock, then allow, then the mode default. A route that matches no rule is denied and audited.](docs/diagrams/rule-precedence.svg)

See [`docs/safety-model.md`](docs/safety-model.md) for the threat model behind each mechanism, and [`docs/adr/`](docs/adr/) for why it's built this way.

## Fence mode: an MCP server you already use

Swap `spec:` and `upstream:` for `server:` and the same fence sits in front of an existing MCP server. specfence starts it (or reaches it by `url`), lists its tools and serves only the ones the policy opens. `specfence init -- <command> [args...]` (or `init --url <url>`) writes a starter policy from the server's own tool list: `read_only`, its read-only tools allowed by name, every other tool listed under `unlock` but commented out. A policy for the filesystem server, after opening one write:

```yaml
version: 1
server:
  command: npx
  args: ["-y", "@modelcontextprotocol/server-filesystem", "${FS_ROOT}"]
mode: safe_writes
tools:
  allow: ["*"]
  unlock: [write_file]      # one tool name per entry, no *
  deny: [move_file]
limits:
  max_calls_per_session: 50
audit:
  path: ./audit/fs-{ts}.jsonl
```

```
$ node dist/cli.js check --policy fs.yaml
exposed (11)
  read_text_file             read   (allow: *)
  write_file                 write  (unlock: write_file)
  ...
denied (3)
  edit_file                  write  (mode: safe_writes)
  create_directory           write  (mode: safe_writes)
  move_file                  write  (deny: move_file)
```

A tool is a read only when the server marks it `readOnlyHint: true`; anything else is a write, so an unlabelled tool can't slip through `read_only`. The server gets no sampling, roots or elicitation, a stdio server gets a minimal environment plus `server.env`, and tool descriptions are cleaned like spec text. `serve`, `serve --http`, `verify` and `replay` work as above. A replayed fence-mode call passes `--assert-status` when it ends the same way (a result or a tool error), and the MCP client rejects any result that breaks the tool's `outputSchema`. Design and trade-offs in [ADR 0004](docs/adr/0004-fence-mode.md).

## Flagship example: CitrineOS

The worked example targets [CitrineOS](https://github.com/citrineos/citrineos-core) — the Linux Foundation Energy open-source OCPP 2.0.1 charging station management system, which serves its own OpenAPI document. A pinned CitrineOS runs in Docker with a three-station simulator. An agent explores it read-only (6 of 132 operations), one write (`requestStopTransaction`) gets unlocked deliberately and ends a live charging session, and the recorded session replays as a CI regression test. Walkthrough in [`examples/citrineos/`](examples/citrineos/).

(If EV charging isn't your domain: [`examples/petstore/`](examples/petstore/) is the 60-second generic version.)

## Roadmap

| Version | Scope |
|---|---|
| v0.1 | `serve` + `check`, stdio transport, `read_only` mode, Petstore example. **Shipped**, with environment pinning and credential injection pulled forward |
| v0.2 | Audit JSONL, redaction. **Shipped** |
| v0.3 | `safe_writes` + `unlock`, rate limits, session budgets. **Shipped** |
| v0.4 | `replay --assert-status --assert-schema` — sessions as regression tests. **Shipped** |
| v0.4.1 | Hardening: `init`, hash-chained audit + `verify`, spec sanitizing, Swagger 2.0 and external `$ref`s, cookie, form and styled parameters, `tools.redact`, `replay --assert-body --session`, containment evals in CI. **Shipped** |
| v0.5 | Streamable HTTP transport (client token, DNS-rebinding guard, per-session budgets), CitrineOS walkthrough with a station simulator, capability evals. **Shipped** |
| v0.6 | Fence mode for *existing* MCP servers: stdio or Streamable HTTP upstreams, tool rules by name, server-labelled reads, hostile-server containment evals. **Shipped** |
| v0.7 | Fence-mode parity: `init` from a server's tool list, `replay` of fence-mode sessions; tag releases publish through npm trusted publishing. **Shipped** |

## Who's behind this

Built by **Nael Marwan** — QA automation lead, ten years across startups and enterprise SaaS. I build agentic QA systems that run in production, not proof-of-concepts; specfence is the open-source foundation of that work. If your team is putting agents into a delivery pipeline and the words "blast radius" have come up, [open an issue](https://github.com/naelmarwan1/specfence/issues).

## License

Apache-2.0 — see [LICENSE](LICENSE).
