# Petstore in 60 seconds

The generic quickstart: fence Swagger's public Petstore, read-only.

```bash
npm install && npm run build                                        # from the repo root
node dist/cli.js check --policy examples/petstore/specfence.yaml   # see the effective tool list
node dist/cli.js serve --record-bodies --policy examples/petstore/specfence.yaml   # stdio MCP server
```

Register the `serve` command in any MCP client and ask the agent to
"find all available pets and summarize inventory." Then ask it to
*delete* one — and read the denial it gets back: what was blocked,
which rule fired, what to edit. That denial is the product. Then open
`examples/petstore/audit/session-<ts>.jsonl`: the attempt is there too,
with the rule that fired.

Then replay the session as a test:

```bash
node dist/cli.js replay examples/petstore/audit/session-<ts>.jsonl \
  --policy examples/petstore/specfence.yaml --assert-status --assert-schema
```

Expect a failure: the public Petstore is shared, and some pets other
people created have no `name`, which the spec marks as required. That
is replay doing its job.

Status: runnable since v0.1; audited since v0.2; replayable since v0.4.
