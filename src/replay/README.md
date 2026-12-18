# replay/

Turn a recorded agent session into a regression test.

Contract:
- Input: audit JSONL (with recorded bodies).
- Re-issues allowed calls in order against a target env; asserts status and (optionally) response schema.
- Exit code semantics suitable for CI.
- This module is the reason specfence exists: every agent exploration session is a candidate regression test.
