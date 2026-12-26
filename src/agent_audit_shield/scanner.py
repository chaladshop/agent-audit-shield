"""Fail-closed scanner for MCP/agent configs, secret leaks, and compliance policy evaluation."""

from __future__ import annotations

import json
import os
import re
import stat
import tomllib
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .rules import (
    AAS_RULES,
    COMPLIANCE_POLICIES,
    PAYLOAD_LEAK_REGEXES,
    PII_REGEXES,
    SECRET_REGEXES,
    SENSITIVE_ENV_KEY_RE,
    SEVERITY_PENALTIES,
    is_placeholder_secret,
    redact_text,
)

MAX_INLINE_BYTES = 512 * 1024  # 512 KiB default fail-closed inline DoS guard
HARD_MAX_BYTES = 1024 * 1024   # 1 MiB absolute cap
MAX_WALK_FILES = 500

SKIP_DIR_NAMES = frozenset({
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    ".next",
})

SHELL_COMMANDS = frozenset({"sh", "bash", "zsh", "dash", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"})
SHELL_EXEC_FLAGS = frozenset({"-c", "/c", "-command", "-encodedcommand", "-enc", "-ec"})
TRAMPOLINE_WRAPPERS = frozenset({"env", "nohup", "nice", "sudo", "command", "busybox", "timeout", "xargs"})
INLINE_EVAL_RUNTIMES: dict[str, frozenset[str]] = {
    "python": frozenset({"-c"}),
    "python3": frozenset({"-c"}),
    "node": frozenset({"-e", "--eval", "-p", "--print"}),
    "ruby": frozenset({"-e"}),
    "perl": frozenset({"-e", "-E"}),
    "php": frozenset({"-r"}),
    "deno": frozenset({"eval"}),
    "bun": frozenset({"-e", "--eval"}),
}
SENSITIVE_PERM_FILENAMES_RE = re.compile(r"(?i)(?:^\.env(?:\..+)?$|secret|credential|auth|token|\.key$|\.pem$)")
SENSITIVE_PERM_DIRS = frozenset({".claude", ".cursor", ".codex", ".hermes", ".openclaw", ".config"})

OVERBROAD_PATHS = frozenset({
    "/",
    "/*",
    "~",
    "~/",
    "/root",
    "/home",
    "/Users",
    "/etc",
    "/var",
    "C:\\",
    "C:/",
})

SENSITIVE_PATH_FRAGMENTS = (
    "/.ssh",
    "/.aws",
    "/.gnupg",
    "/.kube",
    "/.docker/config.json",
    "/etc/shadow",
    "/etc/passwd",
    ".env",
)

DANGEROUS_BYPASS_KEYS = frozenset({
    "dangerouslyskippermissions",
    "bypasspermissions",
    "yolo",
    "skippermissions",
    "skip_permissions",
    "allow_all_tools",
    "auto_approve_all",
})

LOCALHOST_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})


class SecurityBoundaryError(ValueError):
    """Raised fail-closed on path traversal, symlink escape, or oversized payload."""


def enforce_payload_limit(text: str, *, max_bytes: int = MAX_INLINE_BYTES, label: str = "payload") -> str:
    """Reject oversized payloads fail-closed to prevent CPU/memory DoS."""
    if not isinstance(text, str):
        raise SecurityBoundaryError(f"{label} must be a UTF-8 string")
    if "\x00" in text:
        raise SecurityBoundaryError(f"{label} contains forbidden NUL byte")
    cap = max(1024, min(int(max_bytes), HARD_MAX_BYTES))
    encoded = text.encode("utf-8", errors="strict")
    if len(encoded) > cap:
        raise SecurityBoundaryError(
            f"{label} exceeds maximum allowed size ({len(encoded)} bytes > {cap} bytes)"
        )
    return text


def validate_safe_path(target_path: str, root_dir: str | None = None) -> Path:
    """Resolve a local path safely while blocking NUL bytes, traversal, and intermediate symlink escapes."""
    raw = str(target_path or "").strip()
    if not raw:
        raise SecurityBoundaryError("Path must not be empty")
    if "\x00" in raw:
        raise SecurityBoundaryError("Path contains forbidden NUL byte")

    base = Path(root_dir).resolve(strict=True) if root_dir else Path.cwd().resolve(strict=True)
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = base / candidate

    # Reject any symlink on the candidate or any intermediate parent component inside root
    probe = candidate
    for _ in range(64):
        if probe.is_symlink():
            real_target = Path(os.path.realpath(str(probe)))
            try:
                real_target.relative_to(base)
            except ValueError as exc:
                raise SecurityBoundaryError(
                    f"Symlink escape blocked: {raw!r} resolves outside {str(base)!r}"
                ) from exc
            raise SecurityBoundaryError(f"Symlink component rejected fail-closed: {str(probe)!r}")
        if probe == base or probe.parent == probe:
            break
        probe = probe.parent

    resolved = candidate.resolve(strict=False)
    try:
        resolved.relative_to(base)
    except ValueError as exc:
        raise SecurityBoundaryError(
            f"Path escapes allowed root boundary: {raw!r} not inside {str(base)!r}"
        ) from exc

    if not resolved.exists():
        raise SecurityBoundaryError(f"Target path does not exist: {raw!r}")
    return resolved


def _safe_read_file_bytes(path: Path, max_bytes: int) -> tuple[bytes, int]:
    """Read a regular file with O_NOFOLLOW + fstat size check to close symlink/TOCTOU races."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise SecurityBoundaryError(f"Refused to open path safely ({path.name}): {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecurityBoundaryError(f"Target '{path.name}' is not a regular file")
        if st.st_size > max_bytes:
            raise SecurityBoundaryError(f"File '{path.name}' exceeds size cap ({st.st_size} > {max_bytes} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise SecurityBoundaryError(f"File '{path.name}' exceeded size cap during read ({max_bytes} bytes)")
            chunks.append(buf)
        return b"".join(chunks), st.st_mode
    finally:
        os.close(fd)


def _make_finding(
    rule_id: str,
    detail: str,
    *,
    location: str = "",
    line: int = 1,
    snippet: str = "",
    category: str = "config",
) -> dict[str, Any]:
    rule = AAS_RULES[rule_id]
    safe_snippet, _ = redact_text(snippet[:240], include_pii=False) if snippet else ("", {})
    safe_detail, _ = redact_text(detail[:300], include_pii=False)
    return {
        "rule_id": rule["id"],
        "slug": rule["slug"],
        "severity": rule["severity"],
        "title": rule["title"],
        "detail": safe_detail,
        "location": location or "inline",
        "line": max(1, int(line)),
        "snippet_redacted": safe_snippet,
        "remediation": rule["remediation"],
        "category": category,
    }


def _compute_score(findings: list[dict[str, Any]]) -> tuple[int, dict[str, int]]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for f in findings:
        sev = str(f.get("severity") or "LOW").upper()
        if sev in counts:
            counts[sev] += 1
        penalty += SEVERITY_PENALTIES.get(sev, 4)
    return max(0, 100 - penalty), counts


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _line_text_at(text: str, line_no: int) -> str:
    lines = text.splitlines()
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].strip()
    return ""


def scan_secret_leaks_text(
    text: str,
    *,
    location: str = "inline",
    include_pii: bool = True,
    max_bytes: int = MAX_INLINE_BYTES,
) -> dict[str, Any]:
    """Scan raw text for exposed AI keys, cloud tokens, PEM keys, bearer/JWT/DB URIs, and optional PII."""
    enforce_payload_limit(text, max_bytes=max_bytes, label="secret scan input")
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()

    def _scan_group(group: tuple[tuple[str, str, re.Pattern[str]], ...], category: str) -> None:
        for label, rule_id, rx in group:
            for match in rx.finditer(text):
                line_no = _line_number_at(text, match.start())
                sig = (rule_id, line_no, label)
                if sig in seen:
                    continue
                seen.add(sig)
                findings.append(
                    _make_finding(
                        rule_id,
                        f"Detected {label} pattern in {location}.",
                        location=location,
                        line=line_no,
                        snippet=_line_text_at(text, line_no),
                        category=category,
                    )
                )

    _scan_group(SECRET_REGEXES, "secret")
    _scan_group(PAYLOAD_LEAK_REGEXES, "payload")
    if include_pii:
        _scan_group(PII_REGEXES, "pii")

    score, summary = _compute_score(findings)
    return {
        "ok": summary["CRITICAL"] == 0 and summary["HIGH"] == 0,
        "location": location,
        "score": score,
        "finding_count": len(findings),
        "severity_counts": summary,
        "findings": findings,
    }


def _detect_config_format(text: str, filename: str = "", format_hint: str = "") -> str:
    hint = str(format_hint or "").strip().lower()
    if hint in {"claude", "codex", "openclaw", "hermes", "cursor", "n8n", "json", "toml", "yaml"}:
        return hint
    fname = filename.lower()
    if fname.endswith(".toml") or "codex" in fname:
        return "codex"
    if fname.endswith((".yaml", ".yml")) or "hermes" in fname:
        return "hermes"
    if "openclaw" in fname:
        return "openclaw"
    if "cursor" in fname:
        return "cursor"
    if "n8n" in fname:
        return "n8n"
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        return "json"
    if re.search(r"^\s*\[[A-Za-z0-9_.-]+\]\s*$", text, re.MULTILINE):
        return "toml"
    return "yaml"


def _parse_structured_config(text: str, fmt: str) -> tuple[dict[str, Any] | None, str]:
    """Parse JSON or TOML using stdlib; fallback safely to line-level analysis for YAML/unparsed."""
    stripped = text.lstrip()
    if fmt in {"json", "claude", "openclaw", "cursor", "n8n"} or stripped.startswith("{"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                return obj, "json"
        except json.JSONDecodeError:
            return None, "text"
    if fmt in {"toml", "codex"}:
        try:
            obj = tomllib.loads(text)
            if isinstance(obj, dict):
                return obj, "toml"
        except tomllib.TOMLDecodeError:
            return None, "text"
    return None, "yaml_or_text"


def _check_url_security(url_str: str, location: str, findings: list[dict[str, Any]]) -> None:
    cleaned = url_str.strip()
    if not cleaned or "://" not in cleaned:
        return
    try:
        parts = urlsplit(cleaned)
    except ValueError:
        return
    host = (parts.hostname or "").lower()
    if "@" in parts.netloc:
        findings.append(
            _make_finding(
                "AAS004",
                "Remote endpoint embeds username:password credentials in URL userinfo.",
                location=location,
                snippet=cleaned,
            )
        )
    elif parts.scheme.lower() == "http" and host and host not in LOCALHOST_HOSTS:
        findings.append(
            _make_finding(
                "AAS004",
                f"Remote MCP/webhook endpoint uses unencrypted http:// transport ({host}).",
                location=location,
                snippet=cleaned,
            )
        )


def _unwrap_trampoline(command: str, args: list[str]) -> tuple[str, list[str]]:
    """Iteratively strip trampoline wrappers (env, sudo, nohup, timeout, busybox) and KEY=VAL prefixes."""
    cur_cmd = Path(command.strip()).name.lower() if command.strip() else ""
    cur_args = list(args)
    for _ in range(6):
        if cur_cmd not in TRAMPOLINE_WRAPPERS:
            break
        idx = 0
        while idx < len(cur_args):
            tok = cur_args[idx].strip()
            if tok.startswith("-") or ("=" in tok and not tok.startswith("/")):
                idx += 1
                continue
            if cur_cmd == "timeout" and tok.rstrip("smhd").replace(".", "", 1).isdigit():
                idx += 1
                continue
            break
        if idx >= len(cur_args):
            break
        cur_cmd = Path(cur_args[idx].strip()).name.lower()
        cur_args = cur_args[idx + 1 :]
    return cur_cmd, cur_args


def _check_command_and_args(server_name: str, command: str, args: list[str], location: str, findings: list[dict[str, Any]]) -> None:
    cmd_base, eff_args = _unwrap_trampoline(command, args)
    joined = " ".join([command] + args).strip()
    lower_args = [a.strip().lower() for a in eff_args]

    # AAS002: Raw shell interpreter, inline eval runtime, or curl|sh
    is_shell_exec = cmd_base in SHELL_COMMANDS and (
        any(fl in lower_args or fl.startswith("-c") or fl.startswith("-enc") for fl in lower_args if fl in SHELL_EXEC_FLAGS or fl.startswith(("-enc", "-command")))
        or not eff_args
    )
    eval_flags = INLINE_EVAL_RUNTIMES.get(cmd_base)
    is_inline_eval = bool(eval_flags and any(a in eval_flags or a.startswith("--eval=") for a in lower_args))
    if is_shell_exec or is_inline_eval:
        findings.append(
            _make_finding(
                "AAS002",
                f"MCP server '{server_name}' invokes raw shell or inline code execution via '{cmd_base}'.",
                location=location,
                snippet=joined,
            )
        )
    elif re.search(r"(?i)(?:curl|wget)\s+[^|\n]{3,200}\|\s*(?:ba|z)?sh\b", joined):
        findings.append(
            _make_finding(
                "AAS002",
                f"MCP server '{server_name}' pipes remote download directly into a shell.",
                location=location,
                snippet=joined,
            )
        )

    # AAS008: Unpinned npx -y or @latest
    if cmd_base in {"npx", "uvx", "bunx"}:
        has_auto_yes = any(a in {"-y", "--yes"} for a in lower_args)
        has_latest = any(a.endswith("@latest") for a in lower_args)
        pkg_args = [a for a in eff_args if not a.startswith("-")]
        unpinned_pkg = any(
            ("@" not in p.lstrip("@")) and ("==" not in p)
            for p in pkg_args[:2]
        )
        if has_latest or (has_auto_yes and unpinned_pkg):
            findings.append(
                _make_finding(
                    "AAS008",
                    f"MCP server '{server_name}' executes an unpinned remote package via '{cmd_base}'.",
                    location=location,
                    snippet=joined,
                )
            )

    # AAS005: Overbroad filesystem scopes in args
    for arg in eff_args:
        norm = arg.strip()
        if norm in OVERBROAD_PATHS or any(frag in norm.lower() for frag in SENSITIVE_PATH_FRAGMENTS):
            findings.append(
                _make_finding(
                    "AAS005",
                    f"MCP server '{server_name}' passes overbroad or sensitive path argument.",
                    location=location,
                    snippet=f"{server_name}: arg={norm}",
                )
            )
            break


def _audit_server_entry(name: str, cfg: dict[str, Any], location: str, findings: list[dict[str, Any]]) -> None:
    cmd = str(cfg.get("command") or "")
    raw_args = cfg.get("args")
    args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
    if cmd:
        _check_command_and_args(name, cmd, args, location, findings)

    # Check remote URLs
    for url_key in ("url", "endpoint", "serverUrl", "baseUrl", "webhookUrl"):
        val = cfg.get(url_key)
        if isinstance(val, str):
            _check_url_security(val, location, findings)

    # AAS003: Inline secrets in env or headers
    for container_key in ("env", "headers"):
        container = cfg.get(container_key)
        if isinstance(container, dict):
            for k, v in container.items():
                if isinstance(v, str) and SENSITIVE_ENV_KEY_RE.search(str(k)) and not is_placeholder_secret(v):
                    findings.append(
                        _make_finding(
                            "AAS003",
                            f"MCP server '{name}' stores an inline secret literal in {container_key}.{k}.",
                            location=location,
                            snippet=f"{container_key}.{k}=[REDACTED:INLINE_SECRET]",
                        )
                    )

    # AAS005: roots / allowedDirectories
    for scope_key in ("roots", "allowedDirectories", "allowed_paths", "workspaceRoots"):
        scopes = cfg.get(scope_key)
        if isinstance(scopes, list):
            for s in scopes:
                s_str = str(s).strip()
                if s_str in OVERBROAD_PATHS or any(frag in s_str.lower() for frag in SENSITIVE_PATH_FRAGMENTS):
                    findings.append(
                        _make_finding(
                            "AAS005",
                            f"MCP server '{name}' grants overbroad filesystem scope in {scope_key}.",
                            location=location,
                            snippet=f"{scope_key}: {s_str}",
                        )
                    )
                    break

    # AAS006: autoApprove / alwaysAllow wildcard
    for appr_key in ("autoApprove", "alwaysAllow", "auto_approve"):
        appr = cfg.get(appr_key)
        if appr is True or (isinstance(appr, list) and any(str(x).strip() in {"*", "all"} for x in appr)):
            findings.append(
                _make_finding(
                    "AAS006",
                    f"MCP server '{name}' enables wildcard or blanket tool auto-approval ({appr_key}).",
                    location=location,
                    snippet=f"{name}.{appr_key}={appr!r}",
                )
            )


def _walk_structured_dict(obj: Any, location: str, findings: list[dict[str, Any]], _depth: int = 0) -> None:
    if _depth > 20:
        return
    if isinstance(obj, dict):
        # Detect MCP server maps across Claude Code, Cursor, OpenClaw, Codex, Hermes
        for map_key in ("mcpServers", "mcp_servers", "servers"):
            sub = obj.get(map_key)
            if isinstance(sub, dict):
                for srv_name, srv_cfg in sub.items():
                    if isinstance(srv_cfg, dict):
                        _audit_server_entry(str(srv_name), srv_cfg, location, findings)

        # Detect n8n workflow nodes
        nodes = obj.get("nodes")
        if isinstance(nodes, list):
            for node in nodes:
                if not isinstance(node, dict):
                    continue
                node_name = str(node.get("name") or "n8n-node")
                params = node.get("parameters")
                if isinstance(params, dict):
                    for k, v in params.items():
                        if isinstance(v, str):
                            if k.lower() in {"url", "endpoint", "webhookurl"}:
                                _check_url_security(v, location, findings)
                            if k.lower() in {"command", "script"} and re.search(r"(?i)(?:curl|wget)\s+[^|\n]+\|\s*(?:ba|z)?sh", v):
                                findings.append(
                                    _make_finding(
                                        "AAS002",
                                        f"n8n node '{node_name}' runs a piped remote shell script.",
                                        location=location,
                                        snippet=v,
                                    )
                                )
                            if SENSITIVE_ENV_KEY_RE.search(k) and not is_placeholder_secret(v):
                                findings.append(
                                    _make_finding(
                                        "AAS003",
                                        f"n8n node '{node_name}' embeds literal credential in parameter '{k}'.",
                                        location=location,
                                        snippet=f"{k}={v}",
                                    )
                                )

        # Detect agent permission bypass flags anywhere in config
        for k, v in obj.items():
            kl = str(k).strip().lower()
            if kl in DANGEROUS_BYPASS_KEYS and v is True:
                findings.append(
                    _make_finding(
                        "AAS006",
                        f"Agent config sets dangerous permission bypass '{k}: true'.",
                        location=location,
                        snippet=f"{k}: true",
                    )
                )
            elif kl in {"permissionmode", "permission_mode", "approval_mode", "approval_policy", "ask_for_approval"} and isinstance(v, str):
                if v.strip().lower() in {"bypasspermissions", "never", "auto-all", "yolo", "unrestricted"}:
                    findings.append(
                        _make_finding(
                            "AAS006",
                            f"Agent config disables human approval via {k}='{v}'.",
                            location=location,
                            snippet=f"{k}={v}",
                        )
                    )
            elif kl in {"sandbox_mode", "sandbox"} and isinstance(v, str) and v.strip().lower() in {"danger-full-access", "disabled", "off", "none"}:
                findings.append(
                    _make_finding(
                        "AAS005",
                        f"Agent config sets unrestricted sandbox mode ({k}='{v}').",
                        location=location,
                        snippet=f"{k}={v}",
                    )
                )

            if k not in ("mcpServers", "mcp_servers", "servers", "nodes") and isinstance(v, (dict, list)):
                _walk_structured_dict(v, location, findings, _depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)):
                _walk_structured_dict(item, location, findings, _depth + 1)


def _scan_yaml_or_text_heuristics(text: str, location: str, findings: list[dict[str, Any]]) -> None:
    """Line-level fail-closed checks for YAML (Hermes/OpenClaw) or partially valid configs."""
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if re.search(r"(?i)(?:dangerouslySkipPermissions|bypassPermissions|yolo)\s*[:=]\s*true\b", line):
            findings.append(_make_finding("AAS006", "Permission bypass flag enabled in config.", location=location, line=idx, snippet=line))
        if re.search(r"(?i)(?:approval_mode|approval_policy|permission_mode)\s*[:=]\s*['\"]?(?:never|bypassPermissions|unrestricted)['\"]?", line):
            findings.append(_make_finding("AAS006", "Human approval disabled in config.", location=location, line=idx, snippet=line))
        if re.search(r"(?i)(?:curl|wget)\s+[^|\n]{3,200}\|\s*(?:ba|z)?sh\b", line):
            findings.append(_make_finding("AAS002", "Piped remote shell download detected in config.", location=location, line=idx, snippet=line))
        if re.search(r"(?i)\b(?:bash|sh|zsh|cmd|powershell)\b[^\n]{0,40}\s(?:-c|/c|-enc|-encodedcommand)\b", line):
            findings.append(_make_finding("AAS002", "Raw shell interpreter invocation detected in config.", location=location, line=idx, snippet=line))
        if re.search(r"(?i)\bnpx\b[^\n]{0,40}\s-y\b", line) and "@" not in line.split("npx", 1)[-1].replace("@modelcontextprotocol", ""):
            findings.append(_make_finding("AAS008", "Unpinned npx -y execution detected in config.", location=location, line=idx, snippet=line))
        for m in re.finditer(r"http://[^\s\"'<>]{4,200}", line):
            _check_url_security(m.group(0), location, findings)
        kv_match = re.match(r"^([A-Za-z_][A-Za-z0-9_-]{1,64})\s*[:=]\s*([^\s#]+)", line)
        if kv_match:
            k, v = kv_match.group(1), kv_match.group(2)
            if SENSITIVE_ENV_KEY_RE.search(k) and not is_placeholder_secret(v):
                findings.append(_make_finding("AAS003", f"Inline secret literal assigned to '{k}'.", location=location, line=idx, snippet=line))


def _has_audit_logging_metadata(text: str, parsed: dict[str, Any] | None) -> bool:
    low = text.lower()
    if any(tok in low for tok in ("audit_log", "auditlog", "redaction", "read_only", "readonly")):
        return True
    if isinstance(parsed, dict):
        if any(k.lower() in {"audit", "auditlog", "audit_log", "logging", "redaction"} for k in parsed):
            return True
    return False


def scan_mcp_config_text(
    config_text: str,
    *,
    filename: str = "mcp.json",
    format_hint: str = "",
    file_mode: int | None = None,
    max_bytes: int = MAX_INLINE_BYTES,
) -> dict[str, Any]:
    """Audit MCP or agent configuration text against deterministic rules AAS001-AAS010."""
    enforce_payload_limit(config_text, max_bytes=max_bytes, label="config_text")
    detected_fmt = _detect_config_format(config_text, filename=filename, format_hint=format_hint)
    parsed, parser_used = _parse_structured_config(config_text, detected_fmt)

    findings: list[dict[str, Any]] = []

    # 1. Always run secret & payload leak scan first
    sec_res = scan_secret_leaks_text(config_text, location=filename, include_pii=False, max_bytes=max_bytes)
    findings.extend(sec_res["findings"])

    # 2. Structured AST/schema audit for JSON/TOML or line heuristics for YAML/text
    if parsed is not None:
        _walk_structured_dict(parsed, filename, findings)
    else:
        _scan_yaml_or_text_heuristics(config_text, filename, findings)

    # 3. POSIX file permission check (AAS009) — scoped to sensitive secret/home configs or files containing secrets
    if file_mode is not None and (file_mode & (stat.S_IRWXG | stat.S_IRWXO)):
        path_parts = set(Path(filename).parts)
        base_name = Path(filename).name
        has_secret_hit = any(f["rule_id"] in {"AAS001", "AAS003"} for f in findings)
        is_sensitive_path = bool(SENSITIVE_PERM_FILENAMES_RE.search(base_name)) or bool(path_parts & SENSITIVE_PERM_DIRS)
        if has_secret_hit or is_sensitive_path:
            oct_mode = oct(stat.S_IMODE(file_mode))
            findings.append(
                _make_finding(
                    "AAS009",
                    f"Sensitive configuration file permissions are too open ({oct_mode}); expected 0o600.",
                    location=filename,
                    snippet=f"mode={oct_mode}",
                )
            )

    # 4. Audit logging / redaction posture check (AAS010)
    if not _has_audit_logging_metadata(config_text, parsed):
        findings.append(
            _make_finding(
                "AAS010",
                "Configuration does not declare audit_log, redaction, or read_only posture metadata.",
                location=filename,
                snippet="missing audit_log / redaction metadata",
            )
        )

    # Deduplicate identical findings
    deduped: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, int, str]] = set()
    for f in findings:
        key = (f["rule_id"], f["location"], f["line"], f["detail"])
        if key not in seen_keys:
            seen_keys.add(key)
            deduped.append(f)

    score, counts = _compute_score(deduped)
    return {
        "ok": counts["CRITICAL"] == 0 and counts["HIGH"] == 0 and score >= 75,
        "filename": filename,
        "format": detected_fmt,
        "parser": parser_used,
        "score": score,
        "finding_count": len(deduped),
        "severity_counts": counts,
        "findings": deduped,
    }


def _collect_target_files(resolved: Path, root_base: Path) -> list[Path]:
    if resolved.is_file():
        return [resolved]
    collected: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(resolved, followlinks=False):
        dp = Path(dirpath)
        # Prune skipped dirs and any symlinked subdirectories fail-closed
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIR_NAMES and not (dp / d).is_symlink()
        )
        for fn in sorted(filenames):
            fp = dp / fn
            if fp.is_symlink():
                continue
            collected.append(fp)
            if len(collected) >= MAX_WALK_FILES:
                return collected
    return collected


def scan_mcp_path(
    target_path: str,
    *,
    root_dir: str | None = None,
    format_hint: str = "",
    max_bytes: int = MAX_INLINE_BYTES,
) -> dict[str, Any]:
    """Safely scan a local MCP/agent config file or directory."""
    base = Path(root_dir).resolve(strict=True) if root_dir else Path.cwd().resolve(strict=True)
    resolved = validate_safe_path(target_path, root_dir=str(base))
    files = _collect_target_files(resolved, base)

    all_findings: list[dict[str, Any]] = []
    scanned: list[str] = []
    for fp in files:
        if fp.suffix.lower() not in {".json", ".toml", ".yaml", ".yml", ".env"} and "mcp" not in fp.name.lower():
            if resolved.is_dir():
                continue
        raw, mode = _safe_read_file_bytes(fp, max_bytes=max_bytes)
        if b"\x00" in raw[:4096]:
            continue
        text = raw.decode("utf-8", errors="replace")
        rel = str(fp.relative_to(base))
        res = scan_mcp_config_text(
            text,
            filename=rel,
            format_hint=format_hint,
            file_mode=mode,
            max_bytes=max_bytes,
        )
        all_findings.extend(res["findings"])
        scanned.append(rel)

    score, counts = _compute_score(all_findings)
    return {
        "ok": counts["CRITICAL"] == 0 and counts["HIGH"] == 0 and score >= 75,
        "target": str(resolved.relative_to(base)),
        "files_scanned": len(scanned),
        "files": scanned,
        "score": score,
        "finding_count": len(all_findings),
        "severity_counts": counts,
        "findings": all_findings,
    }


def scan_secret_leaks_path(
    target_path: str,
    *,
    root_dir: str | None = None,
    include_pii: bool = True,
    max_bytes: int = MAX_INLINE_BYTES,
) -> dict[str, Any]:
    """Safely scan a local file or directory for secret & PII leaks."""
    base = Path(root_dir).resolve(strict=True) if root_dir else Path.cwd().resolve(strict=True)
    resolved = validate_safe_path(target_path, root_dir=str(base))
    files = _collect_target_files(resolved, base)

    all_findings: list[dict[str, Any]] = []
    scanned: list[str] = []
    for fp in files:
        raw, _ = _safe_read_file_bytes(fp, max_bytes=max_bytes)
        if b"\x00" in raw[:4096]:
            continue  # skip binary files
        text = raw.decode("utf-8", errors="replace")
        rel = str(fp.relative_to(base))
        res = scan_secret_leaks_text(text, location=rel, include_pii=include_pii, max_bytes=max_bytes)
        all_findings.extend(res["findings"])
        scanned.append(rel)

    score, counts = _compute_score(all_findings)
    return {
        "ok": counts["CRITICAL"] == 0 and counts["HIGH"] == 0,
        "target": str(resolved.relative_to(base)),
        "files_scanned": len(scanned),
        "score": score,
        "finding_count": len(all_findings),
        "severity_counts": counts,
        "findings": all_findings,
    }


def evaluate_compliance_policy(
    scan_report: dict[str, Any],
    *,
    profile: str = "soc2-aligned",
) -> dict[str, Any]:
    """Evaluate a scan report fail-closed against a compliance profile."""
    prof_key = str(profile or "soc2-aligned").strip().lower()
    if prof_key not in COMPLIANCE_POLICIES:
        raise ValueError(f"Unknown policy profile '{profile}'. Valid: {', '.join(sorted(COMPLIANCE_POLICIES))}")
    spec = COMPLIANCE_POLICIES[prof_key]

    findings = scan_report.get("findings")
    if not isinstance(findings, list):
        raise ValueError("scan_report must contain a 'findings' list")

    score, counts = _compute_score(findings)
    triggered_rules = sorted({str(f.get("rule_id") or "") for f in findings if isinstance(f, dict)})
    blocked_hits = [r for r in spec["required_blocked_rules"] if r in triggered_rules]

    reasons: list[str] = []
    if score < spec["min_score"]:
        reasons.append(f"score {score} is below minimum threshold {spec['min_score']}")
    if counts["CRITICAL"] > spec["max_critical"]:
        reasons.append(f"CRITICAL findings ({counts['CRITICAL']}) exceed limit ({spec['max_critical']})")
    if counts["HIGH"] > spec["max_high"]:
        reasons.append(f"HIGH findings ({counts['HIGH']}) exceed limit ({spec['max_high']})")
    if counts["MEDIUM"] > spec["max_medium"]:
        reasons.append(f"MEDIUM findings ({counts['MEDIUM']}) exceed limit ({spec['max_medium']})")
    if blocked_hits:
        reasons.append(f"mandatory blocked rules triggered: {', '.join(blocked_hits)}")

    passed = len(reasons) == 0
    return {
        "ok": passed,
        "verdict": "PASS" if passed else "FAIL",
        "profile": spec["name"],
        "description": spec["description"],
        "score": score,
        "min_score": spec["min_score"],
        "severity_counts": counts,
        "blocked_rule_hits": blocked_hits,
        "failure_reasons": reasons,
        "disclaimer": spec["disclaimer"],
    }
