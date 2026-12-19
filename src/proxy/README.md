# proxy/

Fence mode (ADR 0004): the policy in front of an existing MCP server.

Contract:
- `connectUpstream()` starts a stdio server (SDK default environment plus `server.env`, resolved at serve time) or reaches a Streamable HTTP one (origin-pinned fetch, redirects refused, `auth:` header). The client declares no capabilities: no sampling, roots or elicitation for the server.
- One upstream client serves every agent session. `tools/list` is cached, paged through, and dropped on `notifications/tools/list_changed`, which is forwarded to each agent session.
- A tool is a read only when the server marks it `readOnlyHint: true`; `policy.decideTool()` decides with the same precedence as routes.
- `tools/list` exposes allowed tools only, cleaned: description (1000 chars) and title (300) through `spec.clean`, input schema through `spec.cleanSchema`, no `outputSchema`, annotations from the policy's classification.
- `proxyCall()` decides again at call time, spends the budget, calls the server, scrubs injected secrets from the whole result, applies `tools.redact` to JSON text blocks and `structuredContent`, clips text, and audits through `server.audited()` (method `MCP`). An `isError` result is audited as `upstream_tool_error`.
- `replay/replayTools()` re-sends recorded fence-mode calls through `proxyCall()`.
- `openProxy()` is the `serveHttp` opener: each HTTP session gets its own budget and audit session id, and shares the upstream.
