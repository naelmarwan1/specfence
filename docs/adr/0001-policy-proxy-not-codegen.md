# ADR 0001 — Runtime policy proxy, not a code generator

Date: 2026-07-30 · Status: accepted

## Context
The OpenAPI→MCP converter space is crowded and commoditized (FastMCP,
openapi-mcp-generator, Speakeasy/Gram, Stainless, Higress, MCPize, ...).
Their common shape: emit or host a server where every spec operation
becomes a tool. Generated code also drifts: spec changes require
regeneration, and hand-edits to generated servers are lost.

## Decision
specfence is a single runtime that reads `spec + specfence.yaml` and
serves a fenced MCP server directly. No generated project. The policy
file — not generated code — is the reviewable, diffable artifact.
An `eject` codegen command may come later for teams that need to own
the code, but it is not the product.

## Consequences
+ Spec updates picked up on restart; policy changes are one-line diffs.
+ The policy file becomes a PR-reviewable security artifact.
+ Clear differentiation: governance layer, not another converter.
- We own the runtime's correctness; a bug ships to everyone at once
  (mitigated by the pure `decide()` core and its test suite).
