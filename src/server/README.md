# server/

MCP server runtime (TypeScript SDK).

Contract:
- v0.1: stdio transport (local agent use, Claude Code et al.). v0.5: streamable HTTP.
- Every tool call passes through `policy.decide()` before any network I/O.
- Upstream client injects credentials server-side; the model never sees tokens.
- Denials return actionable MCP errors: what was blocked, which rule, what to edit.
- Parameters serialize by OpenAPI `style` / `explode`; cookies go in one `cookie` header; urlencoded and multipart bodies are sent from an object of fields.
- `tools.redact` applies to each response before the agent sees it.
