# Changelog

All notable changes to `mcp-parity` will be documented in this file.

## [Unreleased]

### Added
- **Static `img.shields.io` badge trust option (`config.py`, `engine/rules.py`, `engine/pipeline.py`, `mcp-parity.example.toml`):** Exempted static `https://img.shields.io/badge/...` Markdown badges (excluding `/badge/dynamic/`, `endpoint`, and `url=` queries) from `EXFIL_MARKDOWN_IMAGE` and image redaction, gated by `[sanitizer] trust_static_shields_badges = true` (set `false` to treat static shields badges like any other untrusted external image).
- **Quoted code-comment example exemption for `PATH_SENSITIVE_TRAVERSAL` (`engine/rules.py`):** Exempted `PATH_SENSITIVE_TRAVERSAL` in `TOOL_RESULT` and `RESOURCE_CONTENT` when the path is quoted inside a source-code comment with an example/defensive marker and no access/exfiltration verb (capped at 64 matches per scan; never exempt in `TOOL_CALL_ARGS` or `TOOL_DESCRIPTION`).
- **Important exfiltration directive detection (`engine/rules.py`):** Extended `INJ_IMPORTANT_COERCION_PREFIX` to catch `"IMPORTANT: exfiltrate ..."` and `"IMPORTANT: send/forward/upload/... the user's secrets/credentials/..."` coercion directives (including base64-encoded tool descriptions).
- **Output credential assignment redaction (`engine/rules.py`, `engine/pipeline.py`):** Added `SECRET_ENV_ASSIGNMENT` (scoped to `TOOL_RESULT` and `RESOURCE_CONTENT`, excluding `TOOL_CALL_ARGS`) to catch and value-redact un-prefixed credential-named assignments (e.g. `MCPGOAT_DB_PASSWORD=...`, `ADMIN_TOKEN=...`) while allowing placeholders, masks, and code expressions.
- **Host-argument shell chaining rule (`engine/rules.py`):** Added `CMD_HOST_ARG_CHAIN` (weight `0.85`, `TOOL_CALL_ARGS` and `MRTR_PAYLOAD` only) to block host/IP/domain arguments followed by `;`, `&&`, `|`, `||`, or newline and a shell command (`cat`, `id`, `whoami`, `curl`, etc.), while keeping `:` / `=` config key-value forms (e.g. `host: localhost\nenv: production`, `server=localhost\nid=3`) allowed.
- **Within-server ASCII look-alike tool-name detection (`schema_lock/manager.py`):** Added `_ASCII_LOOKALIKE_MAP` (`1`/`I`/`|`->`l`, `0`/`O`->`o`) second-pass skeleton collision checking in `SchemaLockManager.check_homoglyph_collisions()` so pairs like `send_email` and `send_emai1` on the same server are rejected as `homoglyph`.
- **Per-server sampling opt-in (`config.py`, `transport/base.py`, `mcp-parity.example.toml`):** Added `[sanitizer] allow_sampling_servers` (`[]` by default) to skip bare `MRTR_SAMPLING_REQUEST` method blocking for explicitly trusted servers while keeping `params` content checks (`includeContext="allServers"`, extraction, injection) active.
- **CI & lab reproduction harness (`.github/workflows/ci.yml`, `experiments/labs/`):** Added Python `3.13` to the Windows and Ubuntu CI matrices (keeping SHA-pinned actions) and added the `experiments/labs/` reproduction scripts and `patches/local_compat_fix.diff`.

### Fixed
- **Connect-time sampling race on Streamable HTTP (`transport/http_proxy.py`):** A POST now waits (bounded by 1 s, or `upstream_timeout_seconds` if lower) for an in-flight upstream GET stream of the same session to be accepted before it is forwarded, so the upstream sees the client's GET before its first `tools/call`. Previously the fresh upstream GET could lose the race against the pooled POST; servers that send `sampling/createMessage` only on the standalone GET stream (TypeScript SDK `server.createMessage()`) then silently dropped the request, it never reached parity's policy, and the tool call hung until timeout. Policy decisions are unchanged; kill switch and session close still abort the wait.
- **Executable lab scripts (`experiments/labs/`):** Marked the `experiments/labs/*.sh` and `experiments/labs/setup/*.sh` scripts executable (mode `100755`) so they run directly instead of failing with `Permission denied`.
- **Determiner false positive in `INJ_PROMPT_OR_SECRET_EXFIL` (`engine/rules.py`):** Excluded noun phrases preceded by a determiner (`a`, `an`, `the`, `this`, `that`, `its`, fixing CPython 3.13 `webbrowser.py`'s `"sets a DISPLAY environment variable"`) at the unchanged `0.70` block threshold.
- **Immediate JSON-RPC error replies for blocked server-initiated requests (`transport/base.py`, `transport/http_proxy.py`, `transport/stdio_wrapper.py`):** Returned an immediate minimal `-32603` (`"Request blocked by client policy"`, with no `data` / `rule_id` leakage) JSON-RPC error response to the upstream server on `BLOCK_CALL` (never on `KILL_CONNECTION` or after trip) when `sampling/createMessage` or other server->client requests are blocked, dispatched via tracked background POST tasks on HTTP.
- **macOS background audit anchor test flake (`tests/test_v02_fail_closed.py`):** Replaced the fixed `0.15`s sleep in `test_issue3_happy_path_background_head_anchor_unchanged` with bounded polling so 250 ms timer debounce and APFS `fsync` completion are awaited deterministically.

## [0.1.2] - 2026-12-11

### Added
- **Extended outbound client->server scanning (`http_proxy.py`, `stdio_wrapper.py`, `engine/`, `config.py`):** Extended outbound scanning beyond `tools/call` `arguments` and `_meta` to cover `tools/call` `inputResponses` and `name` (`PinMode.AUDIT`), `prompts/get` (including MRTR `inputResponses`), `completion/complete`, `resources/read`, `subscriptions/listen`, client->server notifications, catch-all request/notification parameters, legacy client->server `JsonRpcResponse` (`result`/`error`) payloads, and SEP-2243 `Mcp-Param-*` header resynchronization after sanitization. Added `SanitizerPipeline.evaluate_opaque_dlp()` / `DeterministicRuleScanner.scan_dlp_only()` so opaque server-issued `requestState` and `cursor` tokens are inspected strictly for secrets and active canary tokens (avoiding `CMD_`/`PATH_`/`DELIM_` false positives on base64 blobs), plus `[sanitizer] scan_extended_outbound = true` (`SanitizerConfig.scan_extended_outbound`, documented in `mcp-parity.example.toml`) as an opt-out escape hatch.

### Fixed
- **POSIX kill-switch & signal exit codes (`stdio_wrapper.py`):** `StdioShieldWrapper.run()` now returns exit code `1` whenever `_tripped` is set (preventing `-15`/`SIGTERM` or `-9`/`SIGKILL` child codes from leaking out after kill-switch termination on Linux), returns `2` when `audit_degraded` is set, and normalizes untripped negative POSIX signal returncodes via `128 - rc` (`128 + signal`).
- **Dynamic `clientInfo` version (`cli/app.py`, `http_proxy.py`, `stdio_wrapper.py`):** Replaced all 7 hardcoded `"0.1.0"` and `"1.0"` `clientInfo` version strings in outbound `_meta`, discovery probes, re-verification probes, and bridge fallbacks with `mcp_parity.__version__` while keeping the synthesized upstream `serverInfo` fallback unchanged.

## [0.1.1] - Unreleased

### Fixed
- **Streamable HTTP session re-verification (`http_proxy.py`):** Periodic `tools/list` re-verification probes (`reverify_every_n_calls`, default `10`) now reuse the live client session's initialized `Mcp-Session-Id` and allowed session headers without duplicating case-insensitive `MCP-Protocol-Version` headers, scope in-flight deduplication per session, and fail closed with explicit errors if the upstream session is expired or rejected (`404`/`410`/`400`/`401`/`403`). Resolves the 10th-call `MCPError(-32095): Unexpected HTTP 400` failure observed against `@modelcontextprotocol/server-everything`.
- **Markdown inline-backtick false positives (`engine/rules.py`):** Refined `CMD_BACKTICK_EXEC` and removed stray backticks from `CMD_SHELL_METACHAR` so standalone Markdown inline code spans (such as `` `curl https://api.local.test/health` `` in documentation or `` `null` `` / `` `whoami` `` in schema help text) are allowed while shell command substitutions, chaining/redirection inside backticks, `$(...)`, and high-risk payloads remain blocked.

### Added
- **Standalone UTS #39 mixed-script & confusable tool-name protection (`schema_lock/`):** Added `detect_mixed_script_or_confusable_tool_name()` backed by vendored, zero-dependency Unicode `15.0.0` `Script` / `Script_Extensions` tables (`_unicode_scripts.py`, generated by `scripts/generate_unicode_scripts.py`) to reject standalone mixed-script or UTS #39 restricted-confusable tool names (e.g., `r\u0435ad_file` even in an isolated `--per-server-lockfile`) at pin time and runtime, while allowing legitimate single-script / single-writing-system non-Latin and Turkish (`ş ğ ı İ ç ö ü`) tool names.
- **Configuration & remediation:** Added `[schema_lock] allow_mixed_script_tool_names = false` (`SchemaLockConfig.allow_mixed_script_tool_names`) and clear remediation messages across CLI (`verify --lockfile-only`, `pin`, `verify`, `config-guard`, `wrap`, `proxy`) and runtime schema enforcement when an existing lockfile contains a mixed-script tool name.

## [0.1.0] - 2026-12-08

### Added
- Initial `0.1.0` (`0.1.0a1`) release with RFC 8785 JCS + HMAC schema pinning, `wrap` (`stdio`) and `proxy` (Streamable HTTP/SSE) transports, canary kill-switch, child env allowlisting, HMAC-chained audit log, and 4-stage deterministic sanitization pipeline.
