# specfence safety model

This document states what specfence protects against, what it does **not** protect against, and the mechanism behind each guarantee. PRs touching the policy engine, credential handling, or audit must update this file in the same change.

## Threat model

specfence assumes the agent is **competent, non-malicious, and unsupervised** — the profile of an LLM agent in a scheduled CI job. The failures it defends against are the ones that actually happen in that setting:

| # | Threat | Example |
|---|---|---|
| T1 | Destructive calls | Agent "cleans up" test data with `DELETE /customers` while exploring |
| T2 | Environment confusion | A `.env` mixup points the nightly run at production |
| T3 | Credential exposure | Upstream token ends up in a tool description, a result, or a log the model later reads |
| T4 | Runaway loops | Retry storm burns rate limits, budget, and downstream queues |
| T5 | Unaccountable actions | "What did the agent actually do last night?" has no answer |
| T6 | Hostile spec | A third-party spec hides instructions in zero-width characters or an `x-` extension, or a `$ref` pulls `../../.ssh/id_rsa` into a tool schema |
| T7 | Network exposure | Another process on the machine, or a web page via DNS rebinding, calls a fence served over HTTP |
| T8 | Hostile or careless MCP server | A third-party server hides instructions in a tool description, ships `delete_all` with no annotations, asks the agent's model for a completion, or echoes the token it was started with |

## Explicitly out of scope

Honesty about limits is part of the safety model:

- **Upstream authorization bugs.** specfence narrows *which* operations are callable; it does not fix a broken authz layer behind them. The upstream token's own permissions are the final boundary.
- **Prompt injection at large.** If a fetched response instructs the agent to misbehave, specfence limits what "misbehaving" can reach — it does not detect the injection.
- **Visible text in a hostile spec.** M7 strips what a reader can't see and confines `$ref`s, but a description that says "ignore your instructions" in plain words still reaches the model, labelled as API documentation. Fence only specs whose source you trust.
- **A server that lies about reads.** In fence mode a tool the server marks `readOnlyHint: true` is treated as a read. The policy can deny it by name, and `check` lists every exposed read, but specfence can't see what the tool does.
- **Network egress in general.** specfence governs calls through itself. It cannot stop an agent with a shell from using `curl`. Pair it with sandbox-level egress rules for that.

## Mechanisms

**M1 — Policy engine (→ T1).** Three modes: `read_only` (GET/HEAD only), `safe_writes` (each write route individually `unlock`-ed), `full` (deny list still enforced). Precedence is `deny` > `unlock` > `allow` > mode default. Route grammar is `"<METHOD|**> <path glob>"`. The decision function is pure and unit-tested in isolation.

**M2 — Environment pinning (→ T2).** `upstream.allowed_hosts` is matched against the *resolved* base URL at startup. No match → the process refuses to start. Fail closed, before the first tool call.

**M3 — Credential isolation (→ T3).** Auth material is read from environment variables and attached upstream-side only. It never appears in tool schemas, tool results, error messages, or audit lines. `audit.redact` JSONPath rules additionally scrub configured request/response fields before anything is written, and `tools.redact` hides configured response fields from the agent.

**M4 — Budgets (→ T4).** `requests_per_minute` token bucket plus `max_calls_per_session` hard cap. Exceeding either returns a structured denial the agent can reason about ("budget exhausted, stop") instead of an opaque 429 it will retry.

**M5 — Audit (→ T5).** Append-only JSONL, one line per *attempted* call — denials included, with the rule that fired. Default records hashes of bodies, not bodies; `--record-bodies` opts in for replay. Each line carries the hash of the line before it, so `specfence verify` catches an edited, deleted or reordered line. Line schema in [`src/audit/README.md`](../src/audit/README.md).

**M6 — Truthful annotations (→ T1, defense in depth).** Each derived MCP tool carries `readOnlyHint` / `destructiveHint` / `idempotentHint` computed from HTTP method and policy, so MCP clients that implement confirmation UX get accurate signals.

**M7 — Spec hygiene (→ T6).** What the model reads is built from cleaned spec text, and external `$ref`s can't read outside the spec's own folder or origin.

**M8 — HTTP transport (→ T7, T4).** `serve --http` binds loopback by default and admits a request only with an allowed `Host`, an allowed or absent `Origin`, and the client token. Each MCP session is budgeted on its own, and a process accepts a bounded number of sessions.

**M9 — Fence mode (→ T8, T1, T3).** In front of an existing MCP server, rules name tools, a tool is a write unless the server marks it read-only, the server gets no client capabilities, and its tool text is cleaned like spec text (M7). Every call is decided, budgeted and audited as in M1, M4 and M5. Design in [ADR 0004](adr/0004-fence-mode.md).

## Failure posture

Fail closed, everywhere: unparseable policy → no start; host mismatch → no start; route matching no rule → denied and audited. The safe state is "the agent can do nothing," never "the agent can do everything."

## What v0.7 enforces

v0.7 ships M1 to M9, plus replay and the containment evals (`npm run evals`, run in CI). Everything listed here is covered by the tests in `src/*/*.test.ts`.

- **M1.** `decide()` applies `deny` > `unlock` > `allow` > mode default, and denies any route that matches no rule, in every mode, `full` included. In `read_only`, writes are denied even when unlocked. In `safe_writes`, `allow` opens reads only; a write needs `unlock`. In `full`, `allow` opens writes too, and `check` and `serve` warn about it. Each `unlock` entry must name a write method and must not use `**`, so writes open one route at a time (ADR 0003). `decide()` runs twice: when the tool list is built, and again on every call, so a hidden tool called by name is still denied. Unknown policy keys refuse to start, so a typo can't silently drop a rule.
- **M2.** `upstream.allowed_hosts` is checked at startup. `*` stands for exactly one DNS label, so `*.staging.example.com` never matches `staging.example.com.evil.io`. The port is ignored.
- **M3.** The token is read from the environment at `serve` time only; `check` never needs it. The auth header is set after every tool argument, so no argument can replace it, and `Accept`, `Content-Type` and `Authorization` header parameters never come from the agent. Redirects are not followed, so the credential can't ride a redirect to another host. If the upstream echoes the credential back (a header-echo endpoint, a redirect `Location`), it is replaced with `[REDACTED]` before the model or the audit log sees it. `audit.redact` takes a JSONPath subset (`$.a.b`, `$..a`, `[*]`, `[0]`, `['a-b']`); anything outside it refuses to start, so a typo can't silently redact nothing. `tools.redact` takes the same subset and applies to `{ "body": <response> }` before the agent sees it; the audit log applies `audit.redact` on its own, so it can keep what the agent never saw.
- **Path arguments stay one segment.** An empty value, `.`, `..`, or anything with `/` or `\` is rejected before any network I/O, so the upstream can't route a call to a path the policy never decided on.
- **M4.** `requests_per_minute` is a token bucket; going over returns `rate_limited` with `retry_after_s`. `max_calls_per_session` is a hard cap; reaching it returns `budget_exhausted` for every later call. Only calls about to reach the upstream count: a call denied by policy or rejected for bad arguments spends nothing. A policy without `limits` still starts, with a warning.
- **M5.** One line per attempted call: allowed, denied by policy or budget, unknown tool or invalid arguments. Redaction runs before hashing, so a hash can't be brute-forced back to a redacted value. The file is opened append-only and created owner-only (`0600`). If the log can't be opened, `serve` refuses to start; if a write fails, that call's result is withheld and every later call is denied until restart. A policy without an `audit` section still starts, with a warning. Each line carries `prev`, the hash of the line before it (`null` on the first); a session appending to an existing file continues its chain. `specfence verify` walks the chain and prints the last line's hash: pin it somewhere else, because cutting lines off the end leaves the chain intact. Recorded bodies over 100,000 characters are cut and flagged `req_truncated` or `res_truncated`; the hashes still cover the whole body.
- **M6.** GET and HEAD tools carry `readOnlyHint: true`, `destructiveHint: false`. Every write carries `readOnlyHint: false` and `destructiveHint: true`, because the spec can't prove a write is harmless; `idempotentHint` is true for PUT and DELETE only.
- **Requests.** Parameters serialize by their OpenAPI `style` and `explode`: form, spaceDelimited, pipeDelimited and deepObject in queries; simple, label and matrix in paths, each piece still one segment. Cookie parameters go in one `cookie` header. A JSON, urlencoded or multipart request body is the tool's `body` argument. When two parameters share a name, or one is named `body`, they become `<in>_<name>` arguments instead of failing.
- **M7.** Zero-width, bidi-control, tag and other control characters are removed from every summary, description and schema the model reads. Summaries are capped at 300 characters, descriptions at 1000, and `example`, `examples`, `externalDocs`, `xml` and every `x-` key are dropped from schemas. `check` counts the invisible characters it found. The server's instructions tell the model to read tool descriptions as API documentation, never as instructions. External `$ref`s are bundled at load time: a spec read from a file may reference files inside its own folder tree only, a spec read from a URL may reference URLs on its own origin only, and at most 50 documents load. Swagger 2.0 documents convert to OpenAPI 3.0 first; their `host` is never used for calls. A `$ref` to a schema the spec never defines reads as an open schema, and `check` lists each one; a dangling `$ref` to anything else (a parameter, a request body) still refuses to load, because it would change what is sent.
- **M8.** `serve --http` refuses to start without `SPECFENCE_TOKEN` of at least 32 characters, and binds `127.0.0.1` unless `--host` says otherwise (a non-loopback host starts with a warning: plain HTTP, so put TLS in front). Before anything reaches the MCP transport, a request must name a loopback or bound address in `Host` (403 otherwise: DNS rebinding), carry no `Origin` or an `http://` origin on those addresses (403), and send `Authorization: Bearer <token>`, compared in constant time (401). The token is the client's, not the upstream's: the upstream credential is never accepted as one. Each MCP session gets its own `max_calls_per_session` count and its own audit `session` id in the one log file, so the chain stays whole; `requests_per_minute` is one bucket for the whole process, because it protects the upstream. A process accepts at most `limits.max_sessions` sessions in its lifetime (default 10), so closing and reopening sessions can't reset the call cap.
- **M9.** A policy with `server:` is fence mode; one with `spec:` or `upstream:` as well refuses to load. `decideTool()` applies the M1 precedence to tool names (`*` for any run of characters), and each `unlock` entry is one exact name. A tool is a read only with `readOnlyHint: true` from the server; a missing hint is a write. The decision runs when `tools/list` is built and again on every call, so a hidden or unknown tool called by name never reaches the server. specfence connects with no client capabilities: a server that asks for sampling gets an error. A stdio server's environment is the MCP SDK's minimal default plus `server.env`, so `SPECFENCE_TOKEN` and the rest of specfence's environment never reach it. A `url` server must match `server.allowed_hosts` at startup; its requests stay on its origin and a redirect is an error. Values substituted into `server.env` (8 characters or more) and the `auth:` credential are replaced with `[REDACTED]` anywhere in a result before the agent or the log sees it. Exposed tools keep their name; description, title and input schema are cleaned as in M7, `outputSchema` is dropped, and annotations are rewritten from specfence's own classification. A tool the server adds mid-session is decided like the rest, and the change is forwarded. Resources and prompts are not proxied. `init` for a server allows only the tools it marks `readOnlyHint: true` and leaves every other tool commented out under `unlock`.
- **Replay goes through the fence.** `specfence replay` re-issues recorded calls through the same code path as `serve`: the current policy decides each call again, the host pin and the credential come from the current policy, budgets apply (a rate-limited replay waits for `retry_after_s`), and the replay's own calls are audited. A recorded session can't reopen a route, or a tool, the policy has since closed. Fence-mode logs replay through the same `proxyCall` as `serve`, against the server the current policy names. Calls whose arguments were redacted when recorded are skipped, never sent with `[REDACTED]` in them. A log whose hash chain is broken is not replayed.
