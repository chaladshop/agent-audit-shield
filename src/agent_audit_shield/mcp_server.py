"""Strictly read-only JSON-RPC 2.0 stdio MCP server for agent-audit-shield.

Rejects unknown or mutating methods fail-closed with JSON-RPC -32601.
Exposes 5 deterministic read-only tools:
  1. scan_mcp_configs
  2. scan_secret_leaks
  3. redact_payload
  4. format_audit_log
  5. evaluate_compliance_policy
"""

from __future__ import annotations

import json
import sys
from typing import Any

from . import __version__
from .audit_format import format_ndjson_audit_log, format_sarif_report
from .rules import AAS_RULES, COMPLIANCE_POLICIES, explain_rule, redact_text, redact_value
from .scanner import (
    MAX_INLINE_BYTES,
    SecurityBoundaryError,
    enforce_payload_limit,
    evaluate_compliance_policy,
    scan_mcp_config_text,
    scan_mcp_path,
    scan_secret_leaks_path,
    scan_secret_leaks_text,
)

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {
    "name": "chaladshop-agent-audit-shield",
    "version": __version__,
}

MAX_RPC_LINE_BYTES = 1024 * 1024

TOOLS: list[dict[str, Any]] = [
    {
        "name": "scan_mcp_configs",
        "description": "Audit MCP or AI agent configuration content or a bounded local file/directory (Claude Code, Codex, OpenClaw, Hermes, Cursor, n8n) against deterministic rules AAS001-AAS010 with fail-closed redaction.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "config_text": {"type": "string", "description": "Raw JSON, TOML, or YAML config text to audit"},
                "filename": {"type": "string", "description": "Logical filename hint (e.g. mcp.json, config.toml, openclaw.json)"},
                "format_hint": {"type": "string", "description": "Optional format hint: claude, codex, openclaw, hermes, cursor, n8n, json, toml, yaml"},
                "path": {"type": "string", "description": "Optional local config path bounded inside root_dir (read-only)"},
                "root_dir": {"type": "string", "description": "Optional allowed root directory boundary for path scans"},
            },
        },
    },
    {
        "name": "scan_secret_leaks",
        "description": "Scan text, logs, env files, or a bounded local path for leaked AI provider API keys, cloud tokens, PEM private keys, JWT/Bearer tokens, DB URIs, and PII without echoing raw secrets.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Inline text, prompt, log, or env content to scan"},
                "location": {"type": "string", "description": "Logical location label (default 'inline')"},
                "include_pii": {"type": "boolean", "description": "Include email/SSN PII checks (default true)"},
                "path": {"type": "string", "description": "Optional local file/directory path bounded inside root_dir"},
                "root_dir": {"type": "string", "description": "Optional allowed root directory boundary"},
            },
        },
    },
    {
        "name": "redact_payload",
        "description": "Deterministically redact AI API keys, cloud tokens, private keys, bearer/JWT tokens, URL credentials, and optional PII from text or JSON payloads fail-closed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "payload": {"type": "string", "description": "Raw text or JSON string to redact"},
                "parse_json": {"type": "boolean", "description": "Parse payload as JSON and redact keys/values recursively (default false)"},
                "include_pii": {"type": "boolean", "description": "Also redact emails and SSNs (default false)"},
            },
            "required": ["payload"],
        },
    },
    {
        "name": "format_audit_log",
        "description": "Format findings or event records into tamper-evident SHA-256 hash-chained NDJSON audit logs or SARIF 2.1.0 JSON for SIEM and GitHub Code Scanning.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "output_format": {"type": "string", "enum": ["ndjson", "sarif"], "description": "Target export format (default 'ndjson')"},
                "records_json": {"type": "string", "description": "JSON array of findings or audit event objects"},
                "actor": {"type": "string", "description": "Logical actor identifier for NDJSON entries"},
                "environment": {"type": "string", "description": "Logical environment label (e.g. prod, ci, agency-client)"},
            },
            "required": ["records_json"],
        },
    },
    {
        "name": "evaluate_compliance_policy",
        "description": "Evaluate a scan report or inline agent config against a compliance profile (strict, soc2-aligned, agency-client, ci-runner), or explain any rule AAS001-AAS010.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": {"type": "string", "enum": ["strict", "soc2-aligned", "agency-client", "ci-runner"], "description": "Policy profile name (default 'soc2-aligned')"},
                "config_text": {"type": "string", "description": "Optional inline config text to scan and evaluate in one step"},
                "filename": {"type": "string", "description": "Optional filename hint for inline config_text"},
                "findings_json": {"type": "string", "description": "Optional JSON array of existing findings from scan_mcp_configs or scan_secret_leaks"},
                "rule": {"type": "string", "description": "Optional rule ID (AAS001-AAS010) or slug to explain"},
            },
        },
    },
]

_ALLOWED_TOOL_NAMES = frozenset(t["name"] for t in TOOLS)


def dispatch_tool_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Execute one of the 5 strictly read-only tools fail-closed."""
    if name not in _ALLOWED_TOOL_NAMES:
        raise KeyError(f"Unknown or disallowed tool: {name}")
    if not isinstance(args, dict):
        raise ValueError("Tool arguments must be a JSON object")

    if name == "scan_mcp_configs":
        if args.get("path"):
            return scan_mcp_path(
                str(args["path"]),
                root_dir=str(args["root_dir"]) if args.get("root_dir") else None,
                format_hint=str(args.get("format_hint") or ""),
            )
        cfg_text = args.get("config_text")
        if not isinstance(cfg_text, str):
            raise ValueError("Provide either 'config_text' or 'path'")
        return scan_mcp_config_text(
            cfg_text,
            filename=str(args.get("filename") or "mcp.json"),
            format_hint=str(args.get("format_hint") or ""),
        )

    if name == "scan_secret_leaks":
        include_pii = bool(args.get("include_pii", True))
        if args.get("path"):
            return scan_secret_leaks_path(
                str(args["path"]),
                root_dir=str(args["root_dir"]) if args.get("root_dir") else None,
                include_pii=include_pii,
            )
        text = args.get("text")
        if not isinstance(text, str):
            raise ValueError("Provide either 'text' or 'path'")
        return scan_secret_leaks_text(
            text,
            location=str(args.get("location") or "inline"),
            include_pii=include_pii,
        )

    if name == "redact_payload":
        raw = args.get("payload")
        if not isinstance(raw, str):
            raise ValueError("'payload' must be a string")
        enforce_payload_limit(raw, max_bytes=MAX_INLINE_BYTES, label="payload")
        include_pii = bool(args.get("include_pii", False))
        parse_json = bool(args.get("parse_json", False))
        if parse_json:
            parsed = json.loads(raw)
            redacted_obj, counts = redact_value(parsed, include_pii=include_pii)
            return {
                "ok": True,
                "mode": "json",
                "redaction_count": sum(counts.values()),
                "categories": counts,
                "redacted_json": json.dumps(redacted_obj, ensure_ascii=False),
            }
        clean_text, counts = redact_text(raw, include_pii=include_pii)
        return {
            "ok": True,
            "mode": "text",
            "redaction_count": sum(counts.values()),
            "categories": counts,
            "redacted_text": clean_text,
        }

    if name == "format_audit_log":
        raw_records = args.get("records_json")
        if not isinstance(raw_records, str):
            raise ValueError("'records_json' must be a JSON array string")
        enforce_payload_limit(raw_records, max_bytes=MAX_INLINE_BYTES, label="records_json")
        parsed_recs = json.loads(raw_records)
        if not isinstance(parsed_recs, list):
            raise ValueError("'records_json' must decode to a JSON array")
        out_fmt = str(args.get("output_format") or "ndjson").strip().lower()
        if out_fmt == "sarif":
            sarif = format_sarif_report(parsed_recs, tool_version=__version__)
            return {"ok": True, "format": "sarif", "sarif": sarif}
        if out_fmt == "ndjson":
            return format_ndjson_audit_log(
                parsed_recs,
                actor=str(args.get("actor") or "agent-audit-shield"),
                environment=str(args.get("environment") or "local"),
            )
        raise ValueError(f"Unsupported output_format: {out_fmt}")

    if name == "evaluate_compliance_policy":
        if args.get("rule"):
            rule = explain_rule(str(args["rule"]))
            if not rule:
                return {"ok": False, "error": f"Unknown rule '{args['rule']}'", "available_rules": sorted(AAS_RULES)}
            return {"ok": True, "rule": rule}
        profile = str(args.get("profile") or "soc2-aligned")
        if args.get("config_text") is not None:
            scan_res = scan_mcp_config_text(
                str(args["config_text"]),
                filename=str(args.get("filename") or "mcp.json"),
            )
            eval_res = evaluate_compliance_policy(scan_res, profile=profile)
            eval_res["scan_summary"] = {
                "score": scan_res["score"],
                "finding_count": scan_res["finding_count"],
                "severity_counts": scan_res["severity_counts"],
            }
            return eval_res
        if args.get("findings_json") is not None:
            raw_f = str(args["findings_json"])
            enforce_payload_limit(raw_f, max_bytes=MAX_INLINE_BYTES, label="findings_json")
            parsed_f = json.loads(raw_f)
            if not isinstance(parsed_f, list):
                raise ValueError("'findings_json' must decode to a JSON array")
            return evaluate_compliance_policy({"findings": parsed_f}, profile=profile)
        return {
            "ok": True,
            "profiles": sorted(COMPLIANCE_POLICIES),
            "rules": sorted(AAS_RULES),
        }

    raise KeyError(f"Unknown tool: {name}")


def handle_rpc_request(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 request fail-closed (read-only)."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request"}}

    mid = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}

    if method == "notifications/initialized" or ("id" not in msg and str(method or "").startswith("notifications/")):
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        if not isinstance(params, dict):
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "Invalid params"}}
        t_name = str(params.get("name") or "")
        t_args = params.get("arguments")
        if t_args is None:
            t_args = {}
        if not isinstance(t_args, dict):
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "Tool arguments must be a JSON object"}}
        if t_name not in _ALLOWED_TOOL_NAMES:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Unknown or disallowed tool: {t_name}"}}
        try:
            result = dispatch_tool_call(t_name, t_args)
            return {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}],
                    "isError": False,
                },
            }
        except (SecurityBoundaryError, ValueError, TypeError, json.JSONDecodeError) as exc:
            return {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": mid,
        "error": {"code": -32601, "message": f"Method not found or disallowed in read-only mode: {method}"},
    }


def serve_stdio() -> int:
    """Run bounded newline-delimited JSON-RPC 2.0 MCP server over stdin/stdout."""
    stream = sys.stdin.buffer
    while True:
        raw_bytes = stream.readline(MAX_RPC_LINE_BYTES + 1)
        if not raw_bytes:
            break
        if len(raw_bytes) > MAX_RPC_LINE_BYTES and not raw_bytes.endswith(b"\n"):
            # Drain the remainder of the oversized line without buffering it in memory
            while True:
                chunk = stream.readline(65536)
                if not chunk or chunk.endswith(b"\n"):
                    break
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Request exceeds 1 MiB limit"}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue
        if len(raw_bytes) > MAX_RPC_LINE_BYTES:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Request exceeds 1 MiB limit"}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue
        try:
            line = raw_bytes.decode("utf-8").strip()
        except UnicodeDecodeError:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid UTF-8 encoding"}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue
        if not isinstance(msg, dict):
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "JSON-RPC batch arrays and non-object requests are rejected"}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc_request(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0
