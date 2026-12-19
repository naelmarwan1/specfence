# server/

MCP server runtime (TypeScript SDK).

Contract:
- Transports: stdio (`serve`), and Streamable HTTP at `/mcp` (`serve --http`, `http.ts`). Over HTTP every request passes the Host, Origin and client-token checks first; each MCP session gets its own fence (call cap, audit session id) and shares the rate bucket; `limits.max_sessions` caps sessions per process (default 10).
- Every tool call passes through `policy.decide()` before any network I/O.
- Upstream client injects credentials server-side; the model never sees tokens.
- Denials return actionable MCP errors: what was blocked, which rule, what to edit.
- Parameters serialize by OpenAPI `style` / `explode`; cookies go in one `cookie` header; urlencoded and multipart bodies are sent from an object of fields.
- `tools.redact` applies to each response before the agent sees it.
