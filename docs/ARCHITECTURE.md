# mcp-parity Architecture

This document describes the high-level design of `mcp-parity` 0.2.x: its major components, how they relate, and how a message travels through the proxy. Security properties and their limits are in [`THREAT_MODEL.md`](THREAT_MODEL.md) and [`ASSURANCE_CASE.md`](ASSURANCE_CASE.md).

## 1. What the software is

`mcp-parity` is a local process that sits between an MCP client (for example an AI coding assistant) and one or more MCP servers. It runs under the same operating system user as the client. It does not host anything remotely and opens no port unless `proxy` is used without `--stdio`, and then only on a loopback address.

```
 MCP client ──stdio──▶ mcp-parity wrap  ──stdio──▶ local MCP server (child process)
 MCP client ──HTTP───▶ mcp-parity proxy ──HTTPS──▶ remote Streamable HTTP / SSE server
 MCP client ──stdio──▶ mcp-parity proxy --stdio ──HTTPS──▶ remote server (no listening port)
```

## 2. Components

| Package / module | Role |
| :--- | :--- |
| `cli/app.py` | Typer command line: `wrap`, `proxy`, `pin`, `verify`, `audit`, `config-guard`. Loads configuration, builds the components below and wires them to a transport. |
| `config.py` | Pydantic models for the TOML configuration (`ShieldConfig`, `SchemaLockConfig`, `SanitizerConfig`, `AuthGuardConfig`, `TransportConfig`). Every model uses `extra="forbid"`, so unknown keys are rejected. |
| `protocol/` | Strict JSON-RPC 2.0 parsing with duplicate-key and depth limits (`jsonrpc.py`), MCP `2026-07-28` schemas (`mcp_2026.py`), and HTTP header handling: `Mcp-Method`/`Mcp-Name` (SEP-2243) checks, `Host`/`Origin` allowlist and request smuggling guards (`headers.py`). |
| `transport/stdio_wrapper.py` | `wrap`: starts the MCP server as a child process with a sanitized environment, reads and writes newline-delimited JSON-RPC in both directions, and enforces the kill switch. |
| `transport/http_proxy.py` | `proxy`: a loopback Streamable HTTP and SSE reverse proxy (also usable as an ASGI app), with server-generated session IDs, optional inbound JWT authentication and DNS-pinned upstream connections. |
| `transport/sse_parser.py` | Incremental SSE parser and frame assembler with buffer limits and holdback, so events are inspected before they are forwarded. |
| `transport/base.py` | Shared inspection logic for both transports: request and response inspection, the schema-lock checks per message, scan scheduling and the kill-switch state. |
| `transport/_scan_worker.py` | A persistent subprocess that runs the sanitizer engine over a binary length-prefixed frame protocol. Heavy and bulk scans run in a small pool of these workers so a slow scan does not stall the event loop; lighter scans use a thread executor. Both are bounded by `max_concurrent_scans` and `max_bulk_concurrent_scans`. |
| `schema_lock/` | Schema pinning. `canonical.py` is an RFC 8785 (JCS) serializer; `lockfile.py` stores and verifies the HMAC-protected `mcp-parity.lock.json` with generation rollback checks; `manager.py` decides TOFU/strict/audit behaviour, detects drift, shadowing and homoglyph tool names, and validates tool-call arguments against the pinned `inputSchema`; `_filelock.py` provides cross-platform file locks, atomic writes and the local integrity key. |
| `engine/` | The text sanitizer, run on tool descriptions, tool-call arguments, tool results, resource content and MRTR payloads (`ScanTarget`). Stage 1 `normalizer.py` (Unicode normalization, bounded decoding of Base64/hex/URL/HTML entities, confusables); Stage 2 `rules.py` (deterministic, ReDoS-safe rules, Markdown exfiltration, secret and canary detection); Stage 3 `classifier.py` (a hand-tuned lexical scorer, plus an optional ONNX classifier that is off by default); Stage 4 `pipeline.py` (risk fusion, redaction, spotlighting and the final `RiskAction`: `ALLOW`, `SANITIZE`, `BLOCK_CALL` or `KILL_CONNECTION`). |
| `auth/` | `token_guard.py` verifies inbound JWTs (signature, `iss`, RFC 8707 `aud`, JWKS) and MRTR `requestState` HMAC and nonces; `ssrf_guard.py` resolves and pins upstream, JWKS and metadata hosts and rejects private or loopback targets where they are not allowed; `cimd_client.py` fetches OAuth client metadata through that guard. |
| `env_allowlist.py` | Builds the child-process environment from an allowlist, blocks code-injecting variables (`PYTHONPATH`, `NODE_OPTIONS`, `LD_PRELOAD` and others) and detects secrets in values. |
| `telemetry/` | `audit_log.py` writes the HMAC-SHA256 chained JSONL audit log with anchors and a degraded state that stops traffic; `console.py` prints live events to stderr only, so stdout stays a clean protocol channel. |
| `errors.py` | JSON-RPC error codes, including the project's security codes (for example `-32091` schema drift, `-32093` secret or canary leak). |

## 3. How a message flows

**Startup (`wrap` and `proxy`).** The CLI loads the TOML configuration, the lockfile and the integrity keys (operator keys from `MCP_PARITY_LOCK_KEY` / `MCP_PARITY_AUDIT_KEY`, otherwise the local `integrity.key`). Missing or corrupt key material stops startup. `wrap` starts the server with the sanitized environment and a per-session canary token. `proxy` refuses any `--listen` host that is not loopback.

**Discovery.** `tools/list`, `resources/list` and `prompts/list` responses are canonicalized and compared with the lockfile. In `tofu` mode the first clean catalog is pinned; in `strict` mode an unpinned or mismatching catalog is rejected; in `audit` mode differences are only logged. Drift after pinning trips the kill switch.

**Client to server.** Each request is parsed strictly, checked against the protocol headers (HTTP), checked against the pinned tool and its `inputSchema`, and the arguments are scanned (`TOOL_CALL_ARGS`). Blocked requests get a JSON-RPC error and are not forwarded.

**Server to client.** Responses, notifications and SSE events are scanned before they are forwarded (`TOOL_RESULT`, `RESOURCE_CONTENT`). The pipeline either passes them, redacts and spotlights them, blocks the call, or kills the connection. Server-initiated requests such as `sampling/createMessage` are blocked by default.

**Kill switch.** A canary leak, schema drift or a `drain_cap` violation puts the process into a permanent tripped state; later calls are rejected (`-32091` / HTTP `409`). A damaged audit chain also stops traffic, until the operator runs `mcp-parity audit --rotate`.

**Audit.** Security events are appended to the chained audit log. `mcp-parity audit` verifies the chain and can rotate it after damage.

## 4. Files on disk

| File | Default location | Purpose |
| :--- | :--- | :--- |
| Lockfile | `mcp-parity.lock.json` (working directory) | Pinned catalogs, HMAC-protected; meant to be kept in version control. |
| Audit log | `mcp-parity-audit.jsonl` (working directory) | HMAC-chained security events, with side files for anchors. |
| State directory | `~/.mcp-parity/` or `MCP_PARITY_STATE_DIR` | Local integrity key (`integrity.key`), anchors and generation state. |
| Configuration | passed with `--config` (see `mcp-parity.example.toml`) | All settings; unknown keys are rejected. |

## 5. Design choices worth knowing

- **Fail closed.** Errors in key handling, the audit log, the optional ONNX classifier or a scan worker stop traffic instead of letting it through unscanned.
- **Deterministic engine.** The default engine contains no machine-learning model; the optional ONNX classifier must be enabled explicitly.
- **Bounded work.** Every scan, frame, JSON document and SSE buffer has a size or depth limit (for example `max_scan_bytes`, 2 MiB by default).
- **Same-user scope.** The proxy runs with the client's privileges and is not a sandbox for what an MCP server does on the machine; see [`THREAT_MODEL.md`](THREAT_MODEL.md) §4.

## 6. What each layer does

**Schema pinning.** `mcp-parity pin` fetches `tools/list`, `resources/list`, `prompts/list` and `server/discover`, canonicalizes each entry with RFC 8785 (JCS), hashes it with SHA-256 and signs the lockfile with HMAC. At runtime any drift from the lockfile ends the session. Tool names that collide across servers, including look-alike Unicode names, are rejected. `tools/call` arguments are validated against the pinned `inputSchema`. `pin` also records resource templates and the `prompts/get` body of each listed prompt (with the argument values masked). There is no implicit trust on first use by default: in that mode the proxy refuses anything `pin` did not record instead of pinning it while it runs. After a successful pin, parity prints a capability summary: tool, resource and prompt counts, and which tools look like they run commands, write files, make network requests or drive a browser (a heuristic from names, descriptions and argument names, for information only; it does not change the exit code or the lockfile). If a stdio server fails the probe, the last lines of its stderr are shown, with secrets redacted.

**Both transports, both protocol eras.** `wrap` runs a local stdio server as a child process. `proxy` fronts a Streamable HTTP/SSE server, either on a loopback port or as a stdio bridge that opens no port. It speaks MCP `2026-07-28` (`Mcp-Method`/`Mcp-Name` header checks, SEP-2243) and the older `2025-11-25` / `2025-06-18` session-based flow. The protocol version is bound per session, and a mid-session downgrade is rejected. A server that answers `initialize` with any other version (for example `2025-03-26`, which MCP TypeScript SDK 1.12.x sends) is refused by `pin` and `verify` as well as by `wrap` and `proxy`.

**HTTP hardening.** Server-generated session IDs only (no session fixation), Host/Origin checks against DNS rebinding, optional JWT/JWKS validation with RFC 8707 audience checks, and SSRF protection with DNS pinning for upstream, JWKS and metadata URLs. With auth enabled, sessions are bound to the authenticated principal and the Origin.

**Kill switch and canaries.** `wrap` injects a per-session canary token into the server's environment. If that token shows up in traffic (plain, upper/lower case, with simple separators, or Base64/hex/URL/UTF-16/UTF-32/zlib encoded) the proxy stops for good. Schema drift does the same. After a kill, every later request is refused.

**Child process isolation.** The server gets a minimal environment allowlist. Variables that inject code or redirect package installs (`NODE_OPTIONS`, `PYTHONPATH`, `LD_PRELOAD`, `ELECTRON_RUN_AS_NODE`, `PIP_INDEX_URL`, `NPM_CONFIG_REGISTRY` and similar) are blocked even with `--pass-env`, unless you also pass `--allow-dangerous-env`. On Windows the server runs inside a Job Object so its whole process tree can be killed.

**Tamper-evident audit log.** Security events go to a JSONL log where each line carries a sequence number and an HMAC over the previous entry. If the chain or its side files are damaged, traffic stops until an operator runs `mcp-parity audit --rotate`.

**Text scanning (best effort).** Tool output and arguments go through bounded decoding (Base64, hex, URL, HTML entities, Unicode normalization and confusables), English and Turkish rules, a small lexical scorer, and secret/canary redaction. Anything larger than the scan budget (2 MiB by default) is blocked rather than passed through unscanned. `tools/call` arguments that point at a `file://` URL, a cloud metadata service, loopback, link-local or private addresses get a stderr warning and an `ARG_NETWORK_HINT` audit event (warn only, once per tool, argument and host; `[sanitizer] warn_internal_network_args = false` turns it off), because a tool that fetches or opens URLs can be steered into reading local files or internal services (SSRF). This layer is defense in depth, not a security boundary. The boundaries are the lockfile, the kill switch, the audit chain, the environment allowlist and the session checks.
