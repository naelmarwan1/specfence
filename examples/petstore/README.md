# Petstore in 60 seconds

The generic quickstart: fence Swagger's public Petstore, read-only.

```bash
npm install && npm run build                                        # from the repo root
node dist/cli.js check --policy examples/petstore/specfence.yaml   # see the effective tool list
node dist/cli.js serve --policy examples/petstore/specfence.yaml   # stdio MCP server
```

Register the `serve` command in any MCP client and ask the agent to
"find all available pets and summarize inventory." Then ask it to
*delete* one — and read the denial it gets back: what was blocked,
which rule fired, what to edit. That denial is the product. Then open
`examples/petstore/audit/session-<ts>.jsonl`: the attempt is there too,
with the rule that fired.

Status: runnable since v0.1; audited since v0.2.
