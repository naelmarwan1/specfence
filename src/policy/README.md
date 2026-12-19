# policy/

Loads and enforces `specfence.yaml`.

Contract:
- Parse + validate policy file; **fail closed** on any error (refuse to start). Unknown keys are errors.
- Route grammar: `"<METHOD|**> <path glob>"`, e.g. `"GET /chargers/**"`. `**` spans segments, a lone `*` is one segment.
- Precedence: `deny` > `unlock` > `allow` > mode default. A route that matches no rule is denied in every mode.
- Modes: `read_only` (GET/HEAD only; `unlock` has no effect), `safe_writes` (`allow` opens reads, writes need `unlock`), `full` (`allow` opens writes too; `deny` still applies).
- `unlock` entries name one write method and never use `**` (ADR 0003): writes open one route at a time.
- `tools.redact`: JSONPath subset over `{ "body": <response> }`, applied before the agent sees a response. Separate from `audit.redact`.
- `limits`: `requests_per_minute` (token bucket), `max_calls_per_session` (hard cap) and `max_sessions` (`serve --http` only: sessions per process, default 10), all whole numbers above 0. Enforced in `server/`.
- A single pure function, `decide(policy, method, path) -> { allow, rule, reason, fix? }`, so it is trivially unit-testable. MCP annotations come from the HTTP method, in `server/`.
- Fence mode (ADR 0004): a policy with `server:` (`command`/`args`/`env`/`cwd`, or `url`/`allowed_hosts`) instead of `spec:` + `upstream:` parses with `parseFencePolicy()`; `loadAnyPolicy()` picks the kind. Rules are tool names with `*`; `unlock` entries are exact names; `auth` applies to `url` servers only. `decideTool(policy, name, read)` shares `decide()`'s precedence. `server.env` values resolve at serve time (`resolveEnv()`), like `auth.token`.
