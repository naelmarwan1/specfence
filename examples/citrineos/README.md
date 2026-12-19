# Flagship example: fencing a live OCPP 2.0.1 CSMS

[CitrineOS](https://github.com/citrineos/citrineos-core) is the Linux Foundation Energy open-source charging station
management system: TypeScript/Fastify, OCPP 2.0.1, and it serves its own OpenAPI document. Real domain, real API
surface (132 operations), real blast radius: exactly what specfence is for.

Everything here runs on your machine: CitrineOS v2.1.0 in Docker, a three-station simulator, and a policy whose
`allowed_hosts` can't point anywhere else.

## The walkthrough

From the repository root, with Docker running and `npm install && npm run build` done:

**1. Start CitrineOS and its fleet.**

```bash
docker compose -f examples/citrineos/docker-compose.yml up -d    # wait until citrine is healthy: about a minute
npx tsx examples/citrineos/simulator.ts                            # leave it running in its own terminal
```

The simulator boots `SIM-1` (2 EVSEs), `SIM-2` (DC, 1 EVSE) and `SIM-3`, and starts charging sessions `SIM-1-TX-1`
and `SIM-2-TX-1`. It prints every OCPP message CitrineOS sends it.

**2. Get a token and look at the fence.**

```bash
export CITRINEOS_TOKEN=$(curl -s -X POST http://127.0.0.1:8080/dev/token -H 'content-type: application/json' -d '{}' | node -pe 'JSON.parse(require("fs").readFileSync(0)).accessToken')
node dist/cli.js check --policy examples/citrineos/specfence.yaml
```

`/dev/token` is CitrineOS's local-development token endpoint; the policy denies `** /dev/**`, so the agent can't mint
its own. `check` shows 6 of 132 operations exposed, all reads under `/commands`. The OCPP commands, the router and the
token endpoint are denied, each with the rule that did it. It also warns that the spec references a few schemas it never
defines: specfence reads those as open schemas instead of refusing the whole spec.

**3. Let an agent explore, read-only.**

```bash
claude mcp add citrineos -e CITRINEOS_TOKEN="$CITRINEOS_TOKEN" -- \
  node "$PWD/dist/cli.js" serve --record-bodies --policy "$PWD/examples/citrineos/specfence.yaml"
```

Ask it about the fleet: "What model is SIM-2?", "Is SIM-2-TX-1 still charging?". Every call lands in
`examples/citrineos/audit/citrineos-<ts>.jsonl`.

**4. Unlock exactly one write.** In `specfence.yaml`, change `mode: read_only` to `mode: safe_writes`. That opens the
one route under `unlock`, `POST /ocpp/2.0.1/evdriver/requestStopTransaction`, and nothing else. Restart the server and
ask the agent to stop `SIM-1-TX-1`. The simulator prints:

```
SIM-1  <- RequestStopTransaction
SIM-1  stopped: SIM-1-TX-1 after 7400 Wh, EVSE 1 Available
```

and CitrineOS now reports the transaction inactive with 7.4 kWh. Ask it to unlock a connector instead and it gets
`denied_by_policy`, rule `mode: safe_writes`.

**5. Replay the session in CI.**

```bash
node dist/cli.js verify examples/citrineos/audit/citrineos-<ts>.jsonl
node dist/cli.js replay examples/citrineos/audit/citrineos-<ts>.jsonl --policy examples/citrineos/specfence.yaml --assert-status
```

**Over HTTP instead of stdio**, for an agent in another container or a CI job:

```bash
export SPECFENCE_TOKEN=$(openssl rand -hex 32)
node dist/cli.js serve --http --port 8787 --record-bodies --policy examples/citrineos/specfence.yaml
claude mcp add --transport http citrineos http://127.0.0.1:8787/mcp --header "Authorization: Bearer $SPECFENCE_TOKEN"
```

**Capability eval.** `npm run evals:capability` asks the questions in [`evals/capability.xml`](../../evals/capability.xml)
through this fence, each in a fresh `claude -p` session with no tools but the fenced server.

**Stop everything:** Ctrl-C the simulator, then `docker compose -f examples/citrineos/docker-compose.yml down -v`.

## Notes

- Pinned to the `ghcr.io/citrineos/citrineos-server:v2.1.0` image. The compose file keeps the server, Postgres and
  RabbitMQ only; the operator UI, Hasura and OCPI are left out, so fleet-wide listings (which CitrineOS serves over
  GraphQL) aren't part of this REST surface.
- The simulator answers only what the walkthrough needs. It is not an OCPP conformance tool.
- Running step 4 twice: the simulator ends `SIM-1-TX-1` once. Restart it with a clean database
  (`down -v`, then `up -d`) to start over.
