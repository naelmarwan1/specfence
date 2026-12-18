#!/usr/bin/env node
/**
 * specfence — policy-scoped MCP servers from OpenAPI specs.
 *
 * Planned command surface (see docs/adr/ for rationale):
 *
 *   specfence init   --spec <url|path>         scaffold specfence.yaml from a spec
 *   specfence serve  [--policy specfence.yaml]  run the fenced MCP server (stdio)
 *   specfence check  [--policy specfence.yaml]  validate policy against spec, print effective tool list
 *   specfence replay <audit.jsonl> [--assert-status] [--assert-schema]
 *                                               re-run a recorded agent session as a regression test
 *
 * Status: design phase. v0.1 implements `serve` in read_only mode.
 */
const [, , command] = process.argv;
console.log(
  `specfence v0.0.0 — design phase.\n` +
    `Command "${command ?? "(none)"}" is not implemented yet.\n` +
    `Follow the build: see README.md and docs/adr/.`
);
process.exit(command ? 1 : 0);
