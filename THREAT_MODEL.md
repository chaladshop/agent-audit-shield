# Threat Model & Security Invariants

`agent-audit-shield` is designed as a fail-closed local security auditor and read-only MCP server with zero third-party runtime dependencies.

## Assets Protected
- AI provider API keys (OpenAI, Anthropic, Google, HuggingFace), cloud tokens (AWS, GitHub, Stripe, Slack, Resend), private keys, JWT/Bearer/Basic headers, database URIs, and PII.
- Local developer and CI runner filesystems inspected via `scan_mcp_configs` or `scan_secret_leaks`.
- Downstream SIEM and GitHub Code Scanning pipelines consuming NDJSON or SARIF 2.1.0 outputs.

## Defenses Implemented
1. **Zero Secret Echoing**: Every emitted finding snippet, detail string, SARIF message, and NDJSON record passes through `redact_text` / `redact_value` before output.
2. **Path Traversal, Intermediate Symlink & TOCTOU Hardening**: `validate_safe_path` resolves paths against `root_dir`, rejects NUL bytes, rejects any symlink on the target or intermediate parent directories, prunes symlinked directories during `os.walk`, and reads files via `os.open(..., O_NOFOLLOW)` with `fstat` size validation.
3. **Oversized Payload & Memory DoS Guard**: Inline text inputs are bounded at 512 KiB (hard cap 1 MiB); stdio JSON-RPC reads from `sys.stdin.buffer.readline(MAX_RPC_LINE_BYTES + 1)` and drains oversized lines without unbounded buffering.
4. **Command Trampoline & Inline Eval Detection (`AAS002`)**: Unwraps `env`, `sudo`, `nohup`, `nice`, `timeout`, `busybox`, and `command` wrappers before checking shell binaries (`sh`/`bash`/`cmd`/`pwsh`) and inline eval runtimes (`python -c`, `node -e`, `ruby -e`, `perl -e`, `php -r`, `deno eval`, `bun -e`).
5. **Strictly Read-Only JSON-RPC 2.0 MCP**: Rejects batch arrays (`-32600`), malformed JSON (`-32700`), invalid params (`-32602`), and any unknown or mutating RPC method (`-32601`).
6. **Tamper-Evident NDJSON Chain**: Control characters and Unicode line separators (`\u2028`, `\u2029`) are stripped from metadata fields, and each SHA-256 hash covers canonical ASCII JSON (`sort_keys=True`, `ensure_ascii=True`) including `prev_sha256`.

## Compliance Scope Disclaimer
Automated policy profiles (`strict`, `soc2-aligned`, `agency-client`, `ci-runner`) check technical hygiene controls only. They assist audit readiness and do not constitute legal advice or formal SOC 2, ISO 27001, or HIPAA certification.
