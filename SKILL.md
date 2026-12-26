---
name: agent-audit-shield
description: Use when auditing MCP or AI agent configs (Claude Code, Codex, OpenClaw, Hermes, Cursor, n8n), scanning for AI secret leaks, redacting payloads fail-closed, or exporting SARIF 2.1.0 and SHA-256 NDJSON audit logs.
---

# agent-audit-shield

Zero-dependency MIT CLI, fail-closed AI secret scanner, MCP & agent config hardener (`AAS001`–`AAS010`), SARIF 2.1.0 + SHA-256 NDJSON audit log exporter, and 5-tool strictly read-only stdio MCP server.

## When to Trigger
- Auditing Claude Code, Codex, OpenClaw, Hermes, Cursor, or n8n configurations before deployment or client handover.
- Scanning prompts, logs, `.env` files, or workspace configs for exposed AI API keys, cloud tokens, private keys, JWT/Bearer headers, DB URIs, or PII without echoing raw secrets.
- Running fail-closed redaction on text or JSON payloads before sending traces to SIEM or external LLMs.
- Generating SARIF 2.1.0 reports for GitHub Code Scanning or tamper-evident SHA-256 hash-chained NDJSON audit logs.
- Evaluating configs against `strict`, `soc2-aligned`, `agency-client`, or `ci-runner` compliance profiles.

## 5 Read-Only stdio MCP Tools
1. `scan_mcp_configs(config_text?, path?, root_dir?, filename?, format_hint?)` — Audit MCP/agent configs against `AAS001`–`AAS010`.
2. `scan_secret_leaks(text?, path?, root_dir?, location?, include_pii?)` — Detect exposed keys, tokens, DB URIs, and optional PII with redacted snippets.
3. `redact_payload(payload, parse_json?, include_pii?)` — Fail-closed deterministic secret and optional PII redaction for text or JSON.
4. `format_audit_log(records_json, output_format?, actor?, environment?)` — Export SARIF 2.1.0 or SHA-256 hash-chained NDJSON audit logs.
5. `evaluate_compliance_policy(profile?, config_text?, findings_json?, rule?)` — Gate configs against policy profiles or explain `AAS001`–`AAS010`.

## CLI Quick Reference

```bash
PYTHONPATH=src python3 -m agent_audit_shield.cli self-test
PYTHONPATH=src python3 -m agent_audit_shield.cli scan-config examples/hardened_mcp.json --json
PYTHONPATH=src python3 -m agent_audit_shield.cli scan-config examples/risky_mcp.json --sarif
PYTHONPATH=src python3 -m agent_audit_shield.cli policy examples/hardened_mcp.json --profile soc2-aligned --json
PYTHONPATH=src python3 -m agent_audit_shield.cli explain AAS001
PYTHONPATH=src python3 -m agent_audit_shield.cli mcp
```

## Safety Invariants
- Never echoes raw secrets in findings, SARIF messages, or NDJSON logs.
- Enforces `Path.resolve()`, intermediate symlink rejection, `O_NOFOLLOW`, and 512 KiB / 1 MiB payload DoS caps.
- Rejects mutating or unknown JSON-RPC methods fail-closed with `-32601`.
