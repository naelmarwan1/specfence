# ADR 0004: Fence mode, the same policy in front of an existing MCP server

Date: 2026-12-19 · Status: accepted

## Context
Most agents don't reach APIs through an OpenAPI spec. They reach them through MCP servers someone else wrote: the
filesystem server, a vendor's server, an internal one. Those servers expose every tool they have, and nothing
between the agent and the server decides, budgets or records the calls. ADR 0001 made specfence a runtime proxy,
not a code generator. A proxy can sit in front of an MCP server as easily as in front of an HTTP API.

## Decision
A policy with `server:` instead of `spec:` + `upstream:` is fence mode. specfence starts the server (`command`,
`args`, `env`, `cwd`) or reaches it (`url`, pinned by `allowed_hosts`, with `auth:` for its credential), connects as
an MCP client, and serves the tools the policy opens. A policy is one kind or the other; mixing them refuses to load.

- **Rules name tools.** `tools.allow`, `tools.unlock` and `tools.deny` take tool names, with `*` for any run of
  characters. Precedence is the same as for routes: `deny` > `unlock` > `allow` > mode default, and a tool that
  matches no rule is denied in every mode. An `unlock` entry is one exact tool name (ADR 0003).
- **A read is what the server says is a read.** A tool counts as a read only when the server marks it
  `readOnlyHint: true`. No annotation, or `false`, makes it a write: fail closed. This is the one place specfence
  trusts the server rather than the policy, and `check` says so. The policy can always deny a tool the server
  mislabels; it can't make an unlabelled tool a read.
- **The server gets nothing it didn't need.** specfence connects with no client capabilities, so the server can't
  ask the agent's side for sampling, roots or elicitation. A stdio server gets the SDK's minimal environment plus
  `server.env`, never specfence's own. A URL server's requests never leave its origin and never follow a redirect.
- **What the agent sees is cleaned.** Titles and descriptions go through the same cleaning as spec text (M7), input
  schemas lose `x-` keys and examples, `outputSchema` is dropped (redaction could break it), and annotations are
  rewritten to match the policy's own classification.
- **Every call is decided twice, budgeted and audited**, with the same `Budget`, `Audit` and HTTP transport as
  OpenAPI mode. The audit line's `method` is `MCP` and `tool` is the upstream tool's name. Values specfence
  substituted into `server.env` (8 characters or more) and the `auth:` credential are replaced with `[REDACTED]` in
  every result and log line.
- **Tools only.** Resources and prompts are not proxied: neither reaches the agent. `tools/list_changed` from the
  server is forwarded, and a tool that appears later is decided like the rest.

## Consequences
+ One policy format and one audit trail for both kinds of upstream; `check`, `serve`, `serve --http` and `verify`
  work the same way.
+ Unlabelled third-party tools are writes by default, so a server that never thought about annotations can't widen
  what `read_only` exposes.
- A server that labels a destructive tool `readOnlyHint: true` gets it treated as a read. The policy has to deny it
  by name; `check` lists every exposed read so a reviewer can catch it.
- Servers whose `tools/list` fails the MCP SDK's validation (for example an `inputSchema` without `type: object`)
  can't be fenced: specfence refuses to start rather than guess.
- Resources and prompts wait until someone needs them fenced.

Update (v0.7): `init` scaffolds a fence-mode policy from a server's tool list, and `replay` covers fence-mode logs. A
fence-mode audit line has `method: MCP` and no status; it reached the server when it has a latency.
