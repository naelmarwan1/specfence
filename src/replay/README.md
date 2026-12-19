# replay/

Turn a recorded agent session into a regression test.

```bash
specfence replay audit/session-<ts>.jsonl --policy specfence.yaml [--assert-status] [--assert-schema] [--assert-body] [--session <id>]
```

- **Input:** an audit log recorded with `serve --record-bodies`. Only allowed calls that reached the upstream are replayed, in file order. A log with hashes only can't be replayed, and neither can a log whose hash chain is broken or a call whose arguments were truncated. `--session` replays one session, by id prefix, from a file several sessions appended to.
- **Through the fence:** each call goes through the same path as `serve`. The current policy decides it again, the target is the current policy's `upstream` (so CI points it at an environment with env vars), budgets apply, and the replay's own calls are audited.
- **Checks:** with no flags, a call passes when it reaches the upstream. `--assert-status` expects the recorded status. `--assert-schema` validates the response against the spec's JSON schema for the replayed status: the exact code, then its class (`4XX`), then `default`. A status with no JSON schema passes with a note. `--assert-body` hashes the response with the current `audit.redact` paths and expects the recorded `res_hash`, so changing those paths changes every hash.
- **Skips:** a call whose recorded arguments contain `[REDACTED]` is skipped, not sent.
- **Rate limits:** a `rate_limited` denial waits `retry_after_s` and retries, up to 10 times.
- **Exit codes:** 0 when nothing failed, 1 when a call failed or the policy, spec or log is unusable, 2 for usage errors.

**Fence mode** (ADR 0004): with a `server:` policy, `replay` reads lines with `method: MCP` that reached the server (allowed, with a latency, not an `upstream_error`) and re-sends each through `proxyCall`. `--assert-status` expects the same outcome, a result or a tool error. `--assert-body` works as above. A result that breaks the tool's `outputSchema` fails whether asserted or not, because the MCP client rejects it; `--assert-schema` reports whether the tool declares one. A log recorded by the other kind of policy is refused.

Schemas validate with Ajv (`strict: false`): JSON Schema 2020-12 for OpenAPI 3.1, draft-07 for 3.0 and Swagger 2.0, with 3.0's boolean `exclusiveMinimum` / `exclusiveMaximum` converted. Formats are checked (ajv-formats plus `int32`, `int64`, `float`, `double`); unknown formats pass.
