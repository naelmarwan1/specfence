# audit/

Append-only JSONL log of every attempted call, allowed *and* denied. One file per `serve` session.

## Policy

```yaml
audit:
  path: ./audit/session-{ts}.jsonl   # relative to the policy file; {ts} = session start, UTC
  redact:                            # optional; JSONPath subset, checked at startup
    - "$..password"
    - "$.body.items[*].secret"
```

Each `redact` path applies to two documents: the tool arguments (in v0.3 a request body arrives as the `body` argument), and `{ "body": <upstream response> }`. So `$.body.password` scrubs a password in either. Supported syntax: `$.a.b`, `$..a`, `.*`, `[*]`, `[0]`, `['a-b']`. Filters, slices and unions refuse to start.

## Line schema (v1)

```json
{ "ts", "session", "tool", "method", "path", "decision", "rule", "status", "latency_ms", "req_hash", "res_hash", "error"?, "req"?, "res"? }
```

- `path` is the operation's path template (`/pet/{petId}`): what the policy decided on. Arguments are in `req_hash`, and in `req` with `--record-bodies`.
- `decision` is `allow` or `deny`; `rule` is the rule that fired, or `unknown tool`.
- `status`, `latency_ms` and `res_hash` are `null` when nothing reached the upstream.
- `error` is the error kind the agent got back (`denied_by_policy`, `invalid_arguments`, `upstream_error`, ...), absent on success.
- `req_hash` / `res_hash`: `sha256:` of the redacted document with keys sorted, so argument order never changes the hash.
- `req` / `res`: only with `serve --record-bodies`, redacted. Needed by `replay` (v0.4).

The upstream credential is scrubbed from responses before anything is hashed or written.

## Failure

- The log can't be opened → `serve` refuses to start.
- A write fails → that call's result is withheld (`audit_unavailable`) and every later call is denied until restart.
