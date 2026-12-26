"""agent-audit-shield — Fail-closed AI secret leak scanner, MCP config hardener & read-only stdio MCP server."""

from __future__ import annotations

__version__ = "1.0.0"

from .audit_format import format_ndjson_audit_log, format_sarif_report
from .rules import (
    AAS_RULES,
    COMPLIANCE_POLICIES,
    explain_rule,
    redact_text,
    redact_value,
)
from .scanner import (
    SecurityBoundaryError,
    evaluate_compliance_policy,
    scan_mcp_config_text,
    scan_mcp_path,
    scan_secret_leaks_path,
    scan_secret_leaks_text,
    validate_safe_path,
)

__all__ = [
    "__version__",
    "AAS_RULES",
    "COMPLIANCE_POLICIES",
    "SecurityBoundaryError",
    "explain_rule",
    "redact_text",
    "redact_value",
    "scan_mcp_config_text",
    "scan_mcp_path",
    "scan_secret_leaks_text",
    "scan_secret_leaks_path",
    "evaluate_compliance_policy",
    "format_sarif_report",
    "format_ndjson_audit_log",
    "validate_safe_path",
]
