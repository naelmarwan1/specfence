# Petstore in 60 seconds

The generic quickstart: fence Swagger's public Petstore, read-only.

```bash
npx specfence check  --policy examples/petstore/specfence.yaml   # see the effective tool list
npx specfence serve  --policy examples/petstore/specfence.yaml   # stdio MCP server
```

Register the `serve` command in any MCP client and ask the agent to
"find all available pets and summarize inventory." Then ask it to
*delete* one — and read the denial it gets back, and the audit line
that recorded the attempt. That denial is the product.

Status: runnable at v0.1.
