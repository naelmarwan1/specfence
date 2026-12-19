# Contributing

specfence is in design phase: the policy format, safety model, and ADRs are the current source of truth. The most valuable contributions right now are design review issues against `docs/safety-model.md` and the ADRs.

Ground rules:
- Architectural changes go through an ADR in `docs/adr/` (copy the format of 0001).
- Conventional commits (`feat:`, `fix:`, `docs:` ...).
- Sign-off required (`git commit -s`, DCO).
- Safety-relevant changes (policy engine, credential handling, audit) require a test *and* an update to `docs/safety-model.md` in the same PR.
- `npm test` and `npm run evals` pass before a PR. A new bypass class gets a containment scenario in `evals/containment.ts`.
