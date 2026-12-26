# Changelog

## v1.0.0 (2026-12-26)
- Initial MIT Open-Core release of `agent-audit-shield` (Python >= 3.11 stdlib-only, 0 runtime dependencies).
- Deterministic rule engine `AAS001`–`AAS010` covering Claude Code, Codex, OpenClaw, Hermes, Cursor, and n8n configurations.
- Fail-closed secret & optional PII redaction for plain text, JSON/TOML quoted secrets, URLs, and auth headers.
- SARIF 2.1.0 and tamper-evident SHA-256 hash-chained NDJSON audit log exporters.
- 5-tool strictly read-only JSON-RPC 2.0 stdio MCP server (`scan_mcp_configs`, `scan_secret_leaks`, `redact_payload`, `format_audit_log`, `evaluate_compliance_policy`).
- Hardened against path traversal, intermediate symlink escapes, `O_NOFOLLOW` TOCTOU races, trampoline shell bypasses, and oversized JSON-RPC DoS payloads.
