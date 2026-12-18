# audit/

Append-only JSONL log of every attempted call (allowed *and* denied).

Line schema (v1):
{ "ts", "session", "tool", "method", "path", "decision", "rule", "status", "latency_ms", "req_hash", "res_hash" }

- Redaction paths from policy (`audit.redact`) applied before write.
- Hashes, not bodies, by default; `--record-bodies` opt-in enables replay assertions.
- Rotation per session; path template from policy.
