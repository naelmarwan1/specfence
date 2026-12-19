# init/

`specfence init --spec <path|url> [--policy specfence.yaml] [--base-url <url>] [--force]` scaffolds a starter policy:

- `read_only`, with reads allowed by first path segment (`GET /pet/**`).
- Every write the spec offers listed under `unlock`, commented out: opening one is a deliberate edit (ADR 0003).
- `upstream.base_url` from `servers[0]` (or `--base-url`); `allowed_hosts` pinned to its host. No absolute server leaves a `${API_BASE_URL}` placeholder.
- `auth` from the first bearer, basic or header API-key security scheme, token `${API_TOKEN}`.
- Default `limits` (60/min, 200 per session) and an `audit` path.

It refuses to overwrite a file without `--force`, and never writes a policy that `check` would refuse.
