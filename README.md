# agent-audit-shield

**Fail-closed AI secret leak scanner, MCP & agent config hardener (`AAS001`–`AAS010`), SARIF 2.1.0 + SHA-256 NDJSON audit log exporter, and 5-tool read-only stdio MCP server.**  
Built on Python >= 3.11 standard library (`json`, `tomllib`, `hashlib`, `os`, `stat`, `re`) — **zero runtime dependencies, zero telemetry, MIT Open-Core.**

![Agent Audit Shield Demo](https://www.chaladshop.store/demos/media/demo-agent-audit-shield.gif)

## Why Engineering Teams & AI Agencies Use This
AI coding agents and workflow runners (Claude Code, Codex, OpenClaw, Hermes, Cursor, n8n) routinely accumulate hardcoded API keys, wildcard `autoApprove: ["*"]` flags, `dangerouslySkipPermissions: true`, unpinned `npx -y` launchers, cleartext `http://` MCP endpoints, and `bash -c` / `curl|sh` trampolines.

`agent-audit-shield` stops credential leaks and unsafe agent configs before they reach git, CI, or client handover:
- **Multi-Agent Config Hardener (`AAS001`–`AAS010`)** — Audits Claude Code, Codex (`config.toml`), OpenClaw, Hermes (`config.yaml`), Cursor (`.cursor/mcp.json`), and n8n workflow JSON with deterministic 0–100 scoring and fail-closed exit codes.
- **Zero-Echo Secret & PII Redaction** — Detects AI provider keys (OpenAI, Anthropic, Google, HuggingFace), cloud tokens (AWS, GitHub, Stripe, Slack, Resend), private PEM keys, JWT/Bearer/Basic/X-API-Key headers, DB URIs, URL userinfo/query secrets, and optional PII — and never echoes raw secrets in findings, SARIF, or NDJSON logs.
- **Hardened Against Red-Team Bypasses** — Blocks path traversal (`../`), NUL bytes, direct & intermediate symlink escapes, `O_NOFOLLOW` TOCTOU races, trampoline shell wrappers (`env`, `sudo`, `nohup`, `timeout`, `node -e`, `python3 -c`), and >512 KiB / >1 MiB DoS payloads.
- **SARIF 2.1.0 + Tamper-Evident SHA-256 NDJSON** — Export GitHub Code Scanning SARIF or hash-chained NDJSON audit logs for SIEM ingestion.
- **5 Read-Only MCP Tools (Local Stdio + Hosted Streamable HTTP)** — Connect directly from Claude Code, Cursor, Codex, OpenClaw, or Hermes (`https://www.chaladshop.store/mcp/audit-shield`).

## Quickstart

### Install via PyPI / `uvx` or Agent Skills
```bash
uvx chaladshop-agent-audit-shield self-test
# or install as an Agent Skill:
npx skills add chaladshop/agent-audit-shield --skill agent-audit-shield
```

### Run Locally from Source
```bash
git clone https://github.com/chaladshop/agent-audit-shield.git
cd agent-audit-shield
PYTHONPATH=src python3 -m agent_audit_shield.cli self-test
PYTHONPATH=src python3 -m agent_audit_shield.cli scan-config examples/hardened_mcp.json --json
PYTHONPATH=src python3 -m agent_audit_shield.cli scan-config examples/risky_mcp.json --sarif
PYTHONPATH=src python3 -m agent_audit_shield.cli policy examples/hardened_mcp.json --profile soc2-aligned --json
PYTHONPATH=src python3 -m agent_audit_shield.cli explain all
```

### Hosted Read-Only MCP Server (Zero Install)
Official MCP Registry ID: `store.chaladshop.www/agent-audit-shield`
```json
{
  "mcpServers": {
    "agent-audit-shield": {
      "url": "https://www.chaladshop.store/mcp/audit-shield"
    }
  }
}
```

Or run locally over stdio (`mcp.json`):
```json
{
  "mcpServers": {
    "agent-audit-shield": {
      "command": "python3",
      "args": ["-m", "agent_audit_shield.cli", "mcp"],
      "env": { "PYTHONPATH": "src" }
    }
  }
}
```

## 5 Strictly Read-Only MCP Tools
| Tool | Description |
| --- | --- |
| `scan_mcp_configs` | Audit Claude Code, Codex, OpenClaw, Hermes, Cursor, or n8n configs against `AAS001`–`AAS010` |
| `scan_secret_leaks` | Detect exposed AI keys, cloud tokens, PEM keys, JWT/Bearer headers, DB URIs, and optional PII |
| `redact_payload` | Deterministically redact secrets and optional PII from raw text or JSON payloads fail-closed |
| `format_audit_log` | Export findings or events into SARIF 2.1.0 JSON or SHA-256 hash-chained NDJSON audit logs |
| `evaluate_compliance_policy` | Gate configs against `strict`, `soc2-aligned`, `agency-client`, or `ci-runner` profiles, or explain rules |

## MIT Open-Core vs $49 Pro Compliance Pack
| Feature | MIT Open-Core (Free) | Pro Compliance Pack ($49 one-time) |
| --- | --- | --- |
| Local CLI (`scan-config`, `scan-secrets`, `redact`, `policy`, `explain`) | Included | Included |
| 5 Read-Only MCP Tools (stdio + hosted `/mcp/audit-shield`) | Included | Included |
| Rules `AAS001`–`AAS010`, SARIF 2.1.0 & SHA-256 NDJSON | Included | Included |
| Production Redaction Rulesets (JSON + YAML for AI gateways & CI) | — | Included |
| Fail-Closed Compliance Policy Packs (SOC2-aligned, Agency Client, CI Runner) | — | Included |
| Turnkey Pre-Commit Hook & GitHub Actions PR Security Gate | — | Included |
| Standalone SIEM / NDJSON Hash-Chain Formatter & Verifier CLI | — | Included |
| 48-Hour DFY Client Security Handover Report Template & Ops Runbook | — | Included |
| Commercial Team License (`COMMERCIAL_LICENSE.txt`) | — | Included |

- **Buy Pro Compliance Pack ($49 one-time, use `LAUNCH20` for $39.20):** https://buy.stripe.com/bJe00i9nfai4fyWggUcjS0j
- Storefront & Live Demos: https://www.chaladshop.store
- 20% launch discount code: `LAUNCH20`

> **Compliance Disclaimer:** Automated rulesets and policy profiles assist technical security hygiene and audit preparation only. They do not constitute legal advice or formal SOC 2, ISO 27001, or HIPAA certification.

## Security & Testing
See [THREAT_MODEL.md](THREAT_MODEL.md). Run the full unit + red-team security suite (zero-echo secret redaction, path traversal, direct & intermediate symlink escape, `O_NOFOLLOW` guards, oversized payload DoS cap, trampoline shell bypasses, mutating JSON-RPC `-32601` rejection, SARIF 2.1.0 & SHA-256 chain verification):
```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License
MIT License — see [LICENSE](LICENSE).
