# ADR 0003 — Deny-by-default writes, no bulk-expose flag

Date: 2026-07-30 · Status: accepted

## Context
Every existing converter defaults to exposing all operations. Users ask
for an `--expose-all` escape hatch because it is convenient.

## Decision
There is no flag that exposes all write operations. `read_only` is the
default mode; every mutating route must be listed individually under
`tools.unlock`, even in `safe_writes` mode. `full` mode still enforces
`deny`.

## Consequences
+ The dangerous state (agent can mutate anything) cannot be reached by
  accident or by a lazy default — only by typing every route you mean.
+ Policy reviews in PRs see exactly which writes were opened, and when.
- Friction for users fencing write-heavy APIs. Accepted: that friction
  is the product. Convenience tools already exist; this is the fence.
