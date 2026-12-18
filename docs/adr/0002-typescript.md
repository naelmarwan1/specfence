# ADR 0002 — TypeScript

Date: 2026-07-30 · Status: accepted

## Context
Candidates: Python (FastMCP is excellent) or TypeScript (official MCP
SDK, strong typing, `npx` distribution).

## Decision
TypeScript, Node >= 20, official MCP SDK.

## Rationale
- `npx specfence serve` is the lowest-friction install path for the
  target user (a QA/platform engineer wiring an agent into CI).
- The MCP TypeScript SDK is mature and first-party.
- Static types on the policy engine's `decide()` function make the
  security-critical core reviewable.
- The flagship example (CitrineOS) is itself TypeScript/Fastify —
  one language across the whole demo story.
