# spec/

OpenAPI 3.x loading and tool derivation.

Contract:
- Load spec from path or URL; resolve `$ref`s; tolerate the mess real specs are.
- Derive one MCP tool per operation that survives the policy filter.
- Tool naming: `<tag>_<operationId>` snake_case, action-oriented.
- Map HTTP method + policy onto MCP annotations: `readOnlyHint`, `destructiveHint`, `idempotentHint`.
- Strip response schemas to what the agent needs; never leak `securitySchemes` details into tool descriptions.
