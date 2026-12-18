# Flagship example: fencing a live OCPP 2.0.1 CSMS

[CitrineOS](https://github.com/citrineos/citrineos-core) is the Linux
Foundation Energy open-source charging station management system —
TypeScript/Fastify, OCPP 2.0.1, and it ships a generated OpenAPI spec.
Real domain, real API surface, real blast radius: exactly what
specfence is for.

## The walkthrough (lands with v0.5)

1. `docker compose up` a local CitrineOS with its charger simulator.
2. Point `specfence.yaml` at the generated spec; note
   `allowed_hosts: ["localhost"]` — this policy physically cannot run
   against a real network.
3. Let the agent explore **read-only**: stations, connectors, active
   transactions. Watch the audit log fill.
4. Unlock exactly one write — `requestStopTransaction` — and have the
   agent write an integration test: start a simulated session, stop it
   remotely, assert the OCPP status transitions.
5. `specfence replay audit/citrineos-<ts>.jsonl --assert-status`
   in CI: the agent's exploration is now a regression test.

Note: endpoint paths above are illustrative pending pinning against a
specific CitrineOS release; the walkthrough will pin exact routes and
a docker-compose file.

If you run a charging platform and this walkthrough looks like your
Tuesday: that is not an accident. See "Who's behind this" in the root
README.
