"""Deterministic rules AAS001-AAS010, linear-time secret/PII detectors, fail-closed redaction, and compliance profiles."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

AAS_RULES: dict[str, dict[str, str]] = {
    "AAS001": {
        "id": "AAS001",
        "slug": "exposed-ai-provider-key",
        "severity": "CRITICAL",
        "title": "Hardcoded AI provider API key, cloud token, or private key detected",
        "remediation": "Revoke and rotate the credential immediately; inject it at runtime via a secret manager or environment reference.",
    },
    "AAS002": {
        "id": "AAS002",
        "slug": "mcp-wildcard-or-shell-exec",
        "severity": "CRITICAL",
        "title": "MCP or agent config invokes raw shell execution or piped remote script",
        "remediation": "Replace sh/bash/cmd/powershell wrappers and curl|sh pipes with a pinned executable binary and explicit argument list.",
    },
    "AAS003": {
        "id": "AAS003",
        "slug": "mcp-inline-secret-env",
        "severity": "HIGH",
        "title": "Inline credential literal inside MCP env, headers, or n8n credential block",
        "remediation": "Replace literal secrets with ${ENV_VAR} placeholders or secret-manager lookups and never commit populated env blocks.",
    },
    "AAS004": {
        "id": "AAS004",
        "slug": "unencrypted-http-remote-mcp",
        "severity": "HIGH",
        "title": "Remote MCP/webhook endpoint uses cleartext HTTP or embedded URL credentials",
        "remediation": "Enforce https:// with TLS verification for all non-localhost remote endpoints and strip username:password userinfo.",
    },
    "AAS005": {
        "id": "AAS005",
        "slug": "overbroad-filesystem-scope",
        "severity": "HIGH",
        "title": "Agent or MCP server exposes root, home, or sensitive credential directory",
        "remediation": "Restrict filesystem roots and CLI arguments to a dedicated project directory, never /, ~, ~/.ssh, ~/.aws, or /etc.",
    },
    "AAS006": {
        "id": "AAS006",
        "slug": "auto-approve-or-bypass-permissions",
        "severity": "HIGH",
        "title": "Agent config disables permission prompts or enables wildcard auto-approval",
        "remediation": "Disable dangerouslySkipPermissions/yolo/bypassPermissions and replace wildcard autoApprove with explicit read-only tool allowlists.",
    },
    "AAS007": {
        "id": "AAS007",
        "slug": "pii-or-bearer-leak-in-payload",
        "severity": "MEDIUM",
        "title": "Unmasked bearer/JWT token, database credential URI, or PII detected",
        "remediation": "Run payloads through fail-closed redaction before persisting logs, traces, or sending context to external LLMs.",
    },
    "AAS008": {
        "id": "AAS008",
        "slug": "unpinned-or-suspicious-mcp-package",
        "severity": "MEDIUM",
        "title": "MCP launcher uses unpinned @latest or auto-confirmed npx/uvx remote package",
        "remediation": "Pin exact package versions (package@x.y.z) and avoid unreviewed npx -y downloads in production agent configs.",
    },
    "AAS009": {
        "id": "AAS009",
        "slug": "weak-config-file-permissions",
        "severity": "MEDIUM",
        "title": "Local agent or secret configuration file is group- or world-readable",
        "remediation": "Restrict file permissions to owner-only read/write (chmod 600).",
    },
    "AAS010": {
        "id": "AAS010",
        "slug": "missing-audit-logging-or-redaction",
        "severity": "LOW",
        "title": "Agent config lacks explicit read-only posture or audit logging metadata",
        "remediation": "Enable structured NDJSON audit logging with redaction and document an owner/review cadence for every MCP server.",
    },
}

SEVERITY_PENALTIES: dict[str, int] = {
    "CRITICAL": 30,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 4,
}

COMPLIANCE_DISCLAIMER = (
    "Automated technical controls assist security hygiene and audit preparation only; "
    "they do not constitute legal advice or formal SOC 2, ISO 27001, or HIPAA certification."
)

COMPLIANCE_POLICIES: dict[str, dict[str, Any]] = {
    "strict": {
        "name": "strict",
        "description": "Zero-tolerance fail-closed gate for production AI agents and enterprise MCP fleets.",
        "min_score": 90,
        "max_critical": 0,
        "max_high": 0,
        "max_medium": 0,
        "required_blocked_rules": ["AAS001", "AAS002", "AAS003", "AAS004", "AAS005", "AAS006"],
        "disclaimer": COMPLIANCE_DISCLAIMER,
    },
    "soc2-aligned": {
        "name": "soc2-aligned",
        "description": "SOC 2 CC6/CC7-aligned technical hygiene baseline (no hardcoded keys, least privilege, encrypted transport, auditability).",
        "min_score": 85,
        "max_critical": 0,
        "max_high": 0,
        "max_medium": 1,
        "required_blocked_rules": ["AAS001", "AAS002", "AAS003", "AAS004", "AAS005", "AAS006", "AAS009"],
        "disclaimer": COMPLIANCE_DISCLAIMER,
    },
    "agency-client": {
        "name": "agency-client",
        "description": "Client handover gate for AI automation agencies deploying Claude Code, Cursor, Hermes, OpenClaw, or n8n workflows.",
        "min_score": 80,
        "max_critical": 0,
        "max_high": 0,
        "max_medium": 2,
        "required_blocked_rules": ["AAS001", "AAS002", "AAS003", "AAS004", "AAS006"],
        "disclaimer": COMPLIANCE_DISCLAIMER,
    },
    "ci-runner": {
        "name": "ci-runner",
        "description": "CI/CD pull-request gate blocking secret leaks, shell execution, and permission bypasses.",
        "min_score": 75,
        "max_critical": 0,
        "max_high": 1,
        "max_medium": 3,
        "required_blocked_rules": ["AAS001", "AAS002", "AAS003"],
        "disclaimer": COMPLIANCE_DISCLAIMER,
    },
}

# Linear-time bounded secret patterns (zero catastrophic backtracking)
SECRET_REGEXES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("anthropic_api_key", "AAS001", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,160}\b")),
    ("openai_project_key", "AAS001", re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{16,180}\b")),
    ("openai_legacy_key", "AAS001", re.compile(r"\bsk-[A-Za-z0-9]{20,96}\b")),
    ("stripe_secret_key", "AAS001", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,120}\b")),
    ("github_token", "AAS001", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,120}\b")),
    ("github_fine_pat", "AAS001", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{24,140}\b")),
    ("google_api_key", "AAS001", re.compile(r"\bAIza[0-9A-Za-z_-]{30,45}\b")),
    ("aws_access_key", "AAS001", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("slack_token", "AAS001", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,120}\b")),
    ("huggingface_token", "AAS001", re.compile(r"\bhf_[A-Za-z0-9]{20,80}\b")),
    ("resend_api_key", "AAS001", re.compile(r"\bre_[A-Za-z0-9_]{20,80}\b")),
    ("private_key_pem", "AAS001", re.compile(r"-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----[\s\S]{0,4096}?-----END [A-Z0-9 ]{0,24}PRIVATE KEY-----")),
    ("private_key_header", "AAS001", re.compile(r"-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----")),
)

PAYLOAD_LEAK_REGEXES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("jwt_token", "AAS007", re.compile(r"\beyJ[A-Za-z0-9_-]{10,120}\.eyJ[A-Za-z0-9_-]{10,200}\.[A-Za-z0-9_-]{10,160}\b")),
    ("bearer_token", "AAS007", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,200}")),
    ("basic_auth_header", "AAS007", re.compile(r"(?i)\b(?:Proxy-)?Authorization\s*:\s*(?:Basic|Token|Digest|ApiKey)\s+[A-Za-z0-9._~+/=-]{12,200}")),
    ("api_key_header", "AAS007", re.compile(r"(?i)\bX-[A-Za-z0-9-]{1,32}-(?:API-Key|Auth-Token|Secret|Token)\s*:\s*[A-Za-z0-9._~+/=-]{12,200}")),
    ("db_uri_secret", "AAS007", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@]{1,64}:[^/\s@]{3,128}@[^\s\"'<>]{3,120}")),
    ("url_userinfo_secret", "AAS004", re.compile(r"\bhttps?://[^/\s:@]{1,64}:[^/\s@]{2,128}@[^\s\"'<>]{3,120}")),
)

PII_REGEXES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("email_address", "AAS007", re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,120}\.[A-Za-z]{2,24}\b")),
    ("us_ssn", "AAS007", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
)

SENSITIVE_ENV_KEY_RE = re.compile(
    r"(?i)(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|auth(?:orization)?|access[_-]?key|client[_-]?secret|webhook[_-]?secret|signing[_-]?key|cookie)"
)

SENSITIVE_QUERY_KEYS = frozenset({
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "password",
    "passwd",
    "auth",
    "authorization",
    "session",
    "sig",
    "signature",
    "email",
})

PLACEHOLDER_VALUE_RE = re.compile(
    r"^(?:\$\{[A-Za-z0-9_.-]+\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^{}]+\}\}|<[^<>]{1,64}>|REDACTED|\[REDACTED(?:_[A-Z0-9]+)?\]|changeme|your[_-].+|placeholder|example|none|null|true|false)$",
    re.IGNORECASE,
)


def explain_rule(rule_ref: str) -> dict[str, Any] | None:
    """Resolve an AAS001-AAS010 rule by ID or slug."""
    needle = str(rule_ref or "").strip().lower()
    if not needle:
        return None
    for rule in AAS_RULES.values():
        if rule["id"].lower() == needle or rule["slug"].lower() == needle:
            return dict(rule)
    return None


def is_placeholder_secret(value: str) -> bool:
    """Return True if a value looks like an env-var reference or safe placeholder."""
    cleaned = value.strip().strip('"').strip("'")
    if not cleaned or len(cleaned) < 6:
        return True
    if PLACEHOLDER_VALUE_RE.match(cleaned):
        return True
    if cleaned.startswith(("op://", "vault://", "gcp-secret://", "aws-sm://", "env:")):
        return True
    return False


def redact_url_secrets(raw_url: str) -> tuple[str, int]:
    """Strip userinfo credentials and sensitive query params from URLs."""
    text = str(raw_url or "").strip()
    if not text or "://" not in text:
        return text, 0
    try:
        parts = urlsplit(text)
    except ValueError:
        return text, 0
    redactions = 0
    netloc = parts.netloc
    if "@" in netloc:
        _, hostport = netloc.rsplit("@", 1)
        netloc = f"[REDACTED]@{hostport}"
        redactions += 1
    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        new_pairs: list[tuple[str, str]] = []
        for k, v in pairs:
            if k.lower() in SENSITIVE_QUERY_KEYS and v != "[REDACTED]":
                new_pairs.append((k, "[REDACTED]"))
                redactions += 1
            else:
                new_pairs.append((k, v))
        query = urlencode(new_pairs)
    return urlunsplit((parts.scheme, netloc, parts.path, query, "")), redactions


def redact_text(text: str, *, include_pii: bool = False) -> tuple[str, dict[str, int]]:
    """Fail-closed deterministic redaction of secrets, tokens, credential URIs, and optional PII."""
    out = str(text or "")
    counts: dict[str, int] = {}

    def _apply(label: str, pattern: re.Pattern[str], replacement: str) -> None:
        nonlocal out
        out, n = pattern.subn(replacement, out)
        if n > 0:
            counts[label] = counts.get(label, 0) + n

    for label, _, rx in SECRET_REGEXES:
        _apply(label, rx, f"[REDACTED:{label.upper()}]")

    for label, _, rx in PAYLOAD_LEAK_REGEXES:
        if label == "bearer_token":
            _apply(label, rx, "Bearer [REDACTED:BEARER_TOKEN]")
        elif label == "db_uri_secret":
            _apply(label, rx, "[REDACTED:DB_URI]")
        elif label == "url_userinfo_secret":
            _apply(label, rx, "[REDACTED:URL_USERINFO]")
        else:
            _apply(label, rx, f"[REDACTED:{label.upper()}]")

    # Redact sensitive URL query parameters inline
    url_re = re.compile(r"https?://[^\s\"'<>]{6,512}")

    def _url_sub(match: re.Match[str]) -> str:
        sanitized, n = redact_url_secrets(match.group(0))
        if n > 0:
            counts["url_query_secret"] = counts.get("url_query_secret", 0) + n
        return sanitized

    out = url_re.sub(_url_sub, out)

    # Redact JSON/TOML quoted sensitive key-value pairs (e.g. "apiKey": "secret_value")
    json_kv_re = re.compile(
        r"""(?i)(["'][A-Za-z0-9_.-]{1,48}(?:key|secret|token|password|passwd|auth(?:orization)?)[A-Za-z0-9_.-]{0,24}["']\s*[:=]\s*["'])([^"'\n\\]{8,200})(["'])"""
    )

    def _json_kv_sub(match: re.Match[str]) -> str:
        prefix, raw_val, suffix = match.group(1), match.group(2), match.group(3)
        if is_placeholder_secret(raw_val):
            return match.group(0)
        counts["quoted_secret_assignment"] = counts.get("quoted_secret_assignment", 0) + 1
        return f"{prefix}[REDACTED:QUOTED_SECRET]{suffix}"

    out = json_kv_re.sub(_json_kv_sub, out)

    # Redact inline KEY=value secret assignments (never match URI schemes like gcp-secret://)
    kv_re = re.compile(
        r"(?im)^([ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_-]{1,64}(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|AUTH)[A-Za-z0-9_-]{0,32}[ \t]*(?::(?!/)|=)[ \t]*)([^\s#,'\"]{8,200}|\"[^\"\n]{8,200}\"|'[^'\n]{8,200}')"
    )

    def _kv_sub(match: re.Match[str]) -> str:
        prefix, raw_val = match.group(1), match.group(2)
        if is_placeholder_secret(raw_val):
            return match.group(0)
        counts["inline_secret_assignment"] = counts.get("inline_secret_assignment", 0) + 1
        quote = raw_val[0] if raw_val and raw_val[0] in ("'", '"') else ""
        return f"{prefix}{quote}[REDACTED:INLINE_SECRET]{quote}"

    out = kv_re.sub(_kv_sub, out)

    if include_pii:
        for label, _, rx in PII_REGEXES:
            _apply(label, rx, f"[REDACTED:{label.upper()}]")

    return out, counts


def redact_value(value: Any, *, include_pii: bool = False, _depth: int = 0) -> tuple[Any, dict[str, int]]:
    """Recursively redact secrets across JSON-compatible Python data structures (depth-bounded)."""
    if _depth > 32:
        return "[REDACTED:MAX_DEPTH]", {"max_depth_truncated": 1}
    total: dict[str, int] = {}

    def _merge(part: dict[str, int]) -> None:
        for k, v in part.items():
            total[k] = total.get(k, 0) + v

    if isinstance(value, str):
        return redact_text(value, include_pii=include_pii)
    if isinstance(value, list):
        out_list = []
        for item in value:
            clean_item, sub_counts = redact_value(item, include_pii=include_pii, _depth=_depth + 1)
            out_list.append(clean_item)
            _merge(sub_counts)
        return out_list, total
    if isinstance(value, dict):
        out_dict: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if isinstance(v, str) and SENSITIVE_ENV_KEY_RE.search(key_str) and not is_placeholder_secret(v):
                out_dict[key_str] = "[REDACTED:SENSITIVE_FIELD]"
                total["sensitive_field"] = total.get("sensitive_field", 0) + 1
            else:
                clean_v, sub_counts = redact_value(v, include_pii=include_pii, _depth=_depth + 1)
                out_dict[key_str] = clean_v
                _merge(sub_counts)
        return out_dict, total
    return value, total
