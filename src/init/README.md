# init/

`specfence init --spec <path|url> [--policy specfence.yaml] [--base-url <url>] [--force]` scaffolds a starter policy:

- `read_only`, with reads allowed by first path segment (`GET /pet/**`).
- Every write the spec offers listed under `unlock`, commented out: opening one is a deliberate edit (ADR 0003).
- `upstream.base_url` from `servers[0]` (or `--base-url`); `allowed_hosts` pinned to its host. No absolute server leaves a `${API_BASE_URL}` placeholder.
- `auth` from the first bearer, basic or header API-key security scheme, token `${API_TOKEN}`.
- Default `limits` (60/min, 200 per session) and an `audit` path.

For an MCP server (fence mode, ADR 0004), `specfence init -- <command> [args...]` starts the server and `specfence init --url <url>` reaches one; either lists its tools and writes:

- `read_only`, with the tools the server marks `readOnlyHint: true` allowed by name.
- Every other tool listed under `unlock`, commented out.
- `server.command` and `args` as given, with `cwd` set to where init ran (relative to the policy file), so relative paths in `args` keep working; or `server.url` with `allowed_hosts` pinned to its host. A commented `env` (stdio) or `auth` (url) block shows where credentials go.
- Default `limits` and an `audit` path.

It refuses to overwrite a file without `--force`, never writes a policy that `check` would refuse, and creates the policy's folder if needed.
