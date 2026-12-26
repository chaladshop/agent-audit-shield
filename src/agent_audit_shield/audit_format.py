"""SARIF 2.1.0 and tamper-evident SHA-256 chained NDJSON audit log formatters."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from typing import Any

from .rules import AAS_RULES, redact_value

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_NAME = "agent-audit-shield"
TOOL_INFO_URI = "https://github.com/chaladshop/agent-audit-shield"


def _sarif_level(severity: str) -> str:
    sev = str(severity or "LOW").upper()
    if sev in {"CRITICAL", "HIGH"}:
        return "error"
    if sev == "MEDIUM":
        return "warning"
    return "note"


def format_sarif_report(
    findings: list[dict[str, Any]],
    *,
    tool_version: str = "1.0.0",
) -> dict[str, Any]:
    """Build a spec-compliant SARIF 2.1.0 document with all messages fail-closed redacted."""
    clean_findings, _ = redact_value(findings, include_pii=False)
    rules_out = []
    for rule_id in sorted(AAS_RULES):
        r = AAS_RULES[rule_id]
        rules_out.append({
            "id": r["id"],
            "name": r["slug"],
            "shortDescription": {"text": r["title"]},
            "help": {"text": r["remediation"]},
            "defaultConfiguration": {"level": _sarif_level(r["severity"])},
            "properties": {"severity": r["severity"], "tags": ["security", "mcp", "ai-agent"]},
        })

    results_out = []
    for f in clean_findings if isinstance(clean_findings, list) else []:
        if not isinstance(f, dict):
            continue
        rule_id = str(f.get("rule_id") or "AAS001")
        uri = str(f.get("location") or "inline").replace("\\", "/")
        line_no = max(1, int(f.get("line") or 1))
        msg_text = str(f.get("detail") or f.get("title") or "Security finding detected")
        results_out.append({
            "ruleId": rule_id,
            "level": _sarif_level(str(f.get("severity") or "MEDIUM")),
            "message": {"text": msg_text},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": line_no},
                    }
                }
            ],
        })

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": tool_version,
                        "informationUri": TOOL_INFO_URI,
                        "rules": rules_out,
                    }
                },
                "results": results_out,
            }
        ],
    }


def _clean_meta(value: str, fallback: str) -> str:
    cleaned = "".join(ch for ch in str(value or "") if ord(ch) >= 32 and ch not in ("\x7f", "\u2028", "\u2029")).strip()
    return (cleaned[:120] or fallback)


def format_ndjson_audit_log(
    records: list[dict[str, Any]],
    *,
    actor: str = "agent-audit-shield",
    environment: str = "local",
    include_pii_redaction: bool = True,
) -> dict[str, Any]:
    """Emit tamper-evident SHA-256 hash-chained NDJSON audit log lines with fail-closed redaction."""
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    safe_actor = _clean_meta(actor, "agent-audit-shield")
    safe_env = _clean_meta(environment, "local")
    prev_hash = "0" * 64
    lines: list[str] = []
    total_redactions = 0

    for idx, rec in enumerate(records, start=1):
        clean_rec, red_counts = redact_value(rec if isinstance(rec, dict) else {"raw": str(rec)}, include_pii=include_pii_redaction)
        total_redactions += sum(red_counts.values())
        raw_ts = str(clean_rec.get("timestamp_utc") or ts) if isinstance(clean_rec, dict) else ts
        entry: dict[str, Any] = {
            "schema_version": "1.0",
            "seq": idx,
            "timestamp_utc": _clean_meta(raw_ts, ts),
            "actor": safe_actor,
            "environment": safe_env,
            "prev_sha256": prev_hash,
            "event": clean_rec,
        }
        canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        digest = hashlib.sha256(canonical.encode("ascii")).hexdigest()
        entry["entry_sha256"] = digest
        prev_hash = digest
        lines.append(json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=True))

    return {
        "ok": True,
        "format": "ndjson",
        "record_count": len(lines),
        "redactions_applied": total_redactions,
        "head_sha256": prev_hash,
        "ndjson": "\n".join(lines),
    }
