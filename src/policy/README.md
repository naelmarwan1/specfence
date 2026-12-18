# policy/

Loads and enforces `specfence.yaml`.

Contract:
- Parse + validate policy file; **fail closed** on any error (refuse to start).
- Route grammar: `"<METHOD|**> <path glob>"`, e.g. `"GET /chargers/**"`.
- Precedence: `deny` > `unlock` > `allow` > mode default.
- Modes: `read_only` (GET/HEAD only), `safe_writes` (writes require `unlock`), `full` (deny list still applies).
- Expose a single pure function: `decide(request) -> { allow, reason, annotations }` so it is trivially unit-testable.
