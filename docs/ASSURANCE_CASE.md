# mcp-parity Security Requirements and Assurance Case

This document states what users can and cannot expect from `mcp-parity` in terms of security (its security requirements), and argues why those requirements are met: the threat model, the trust boundaries, the secure design principles applied, and how common implementation weaknesses are countered. It covers version 0.2.x. The detailed threat model and measured limits are in [`THREAT_MODEL.md`](THREAT_MODEL.md); the components are described in [`ARCHITECTURE.md`](ARCHITECTURE.md).

## 1. Security requirements

### What `mcp-parity` is meant to provide

| ID | Requirement |
| :--- | :--- |
| SR1 | **Pinned catalogs.** After a server's `tools/list`, `resources/list` and `prompts/list` are pinned, any change to a pinned entry is detected and ends the session (`-32091`). In `strict` mode, unpinned servers and tools are rejected. |
| SR2 | **Argument validation.** Tool-call arguments are validated against the pinned `inputSchema` (`enforce_argument_schema = true` by default). |
| SR3 | **Name confusion.** Tool names that shadow another server's tool, or that are homoglyph or ASCII look-alikes of another tool, are rejected. |
| SR4 | **Integrity of the lockfile and audit log.** The lockfile and the audit log are HMAC-SHA256 protected, with generation rollback checks and a hash chain. Against an attacker who is not the same OS user, this holds when operator keys (`MCP_PARITY_LOCK_KEY`, `MCP_PARITY_AUDIT_KEY`) are set. |
| SR5 | **Containment.** A canary leak, schema drift or a `drain_cap` violation trips a permanent kill switch; a damaged audit chain stops traffic until the operator rotates it. |
| SR6 | **Child process isolation.** A wrapped server gets an allowlisted environment; code-injecting variables are blocked unless `allow_dangerous_env` is set. |
| SR7 | **HTTP proxy hardening.** The proxy listens only on loopback, issues its own session IDs, checks `Host` and `Origin` against DNS rebinding, warns (or, opt-in, refuses) when a local `http://` upstream answers a foreign `Host`, and can require inbound JWT authentication with RFC 8707 audience checks. |
| SR8 | **Outbound connections.** Upstream, JWKS and client-metadata hosts are resolved once and pinned (SSRF protection); TLS certificates are verified; plaintext `http://` to a non-loopback upstream is refused unless `--allow-http-upstream` is given; redirects are not followed. |
| SR9 | **Bounded resources.** Scans, frames, JSON depth, HTTP bodies and SSE buffers all have limits. |
| SR10 | **Fail closed.** Errors in key handling, the audit log, the optional ONNX classifier or a scan worker stop traffic rather than pass it unscanned. |

### What it does not provide

- **The text scanner is best effort, not a security boundary.** Prompt-injection detection in free text can be evaded by paraphrase, by languages other than English and Turkish, and by encodings that are deliberately out of scope. See [`THREAT_MODEL.md`](THREAT_MODEL.md) §3 and §5 for the measured limits.
- **No protection against the same OS user.** A process running as the same user can read the local `integrity.key`, edit the client configuration or roll state back.
- **Not a sandbox.** An MCP server keeps the user's permissions for everything it does outside the protocol (files, network). Code that exfiltrates data without sending it over MCP is not seen.
- **No authentication by default on HTTP.** `require_inbound_auth = false` assumes a single local user; the proxy must not be exposed on a shared network.

## 2. Threat model (summary)

**Assets:** the user's secrets and data reachable through MCP tools, the integrity of what the model is told about tools, and the evidence in the audit log.

**Attackers in scope:** a malicious or compromised MCP server (including one that changes after it was reviewed), poisoned third-party content returned by a tool, a server that registers look-alike or shadowing tool names, a network attacker between the proxy and a remote server, and a web page or local process trying to reach the loopback proxy (DNS rebinding, cross-origin requests).

**Out of scope:** an attacker with the same OS user, a compromised client, and flaws inside upstream servers themselves. Full details: [`THREAT_MODEL.md`](THREAT_MODEL.md).

## 3. Trust boundaries

| # | Boundary | What crosses it | Controls |
| :--- | :--- | :--- | :--- |
| TB1 | MCP server → `mcp-parity` | Tool descriptions, catalogs, results, resources, notifications, server-initiated requests | Strict JSON-RPC parsing, schema pinning (SR1, SR3), sanitizer on every result surface, sampling blocked by default, size limits (SR9) |
| TB2 | MCP client → `mcp-parity` | Requests and tool-call arguments | Argument validation (SR2), argument scanning, canary and secret detection before forwarding |
| TB3 | Local network → HTTP proxy | HTTP requests from any local process or browser | Loopback-only listener, `Host`/`Origin` checks, server-generated session IDs, optional JWT (SR7) |
| TB4 | `mcp-parity` → remote network | Upstream, JWKS and client-metadata fetches | DNS pinning and SSRF checks, TLS verification, no redirects (SR8) |
| TB5 | `mcp-parity` → child process | Environment variables and stdio | Environment allowlist, injector blocklist, per-session canary (SR6) |
| TB6 | `mcp-parity` ↔ file system | Lockfile, audit log, state directory | HMAC, generation checks, file locks and atomic writes; same-user tampering out of scope (SR4) |
| TB7 | `mcp-parity` ↔ scan worker subprocess | Length-prefixed frames | Frame size limit, worker errors fail closed (SR10) |

## 4. Secure design principles

The argument follows the principles of Saltzer and Schroeder.

- **Fail-safe defaults.** `missing_lockfile_policy = "strict"`, `allow_implicit_tofu = false`, `allow_dangerous_env = false`, `allow_cross_server_same_name = false`, `allow_mixed_script_tool_names = false`, sampling blocked, plaintext non-loopback upstream refused, JWT algorithm `none` rejected in configuration. Errors fail closed (SR10).
- **Complete mediation.** Every message in both directions passes through the shared inspection in `transport/base.py`; JSON-RPC batches containing a gated request are rejected before any part is forwarded; pinned tools are re-verified periodically (`reverify_every_n_calls`, TTL re-verification).
- **Open design.** The source, the threat model and the measured detection limits are public; security does not depend on keeping the rules secret.
- **Separation of privilege.** Operator keys can be supplied from the environment, separately from the local key file; publishing to PyPI requires the release workflow, Trusted Publishing and an approved `pypi` deployment environment.
- **Least privilege.** Wrapped servers get a minimal environment; CI workflows default to `permissions: contents: read`; the PyPI publish job runs only for `v*` tags and in the protected `pypi` environment.
- **Least common mechanism.** Each HTTP session has its own server-generated ID and, with authentication, is bound to the caller's identity; heavy scans run in separate worker processes.
- **Economy of mechanism.** This is the weakest principle here: the code base is large (about 50,800 lines of Python in `src/`, counted on 2026-12-12). It is mitigated by keeping the hard boundaries (pinning, HMAC, allowlists, size limits) deterministic and separate from the best-effort scanner, and by tests and fuzzing.
- **Psychological acceptability.** The default `tofu` mode works without a lockfile prepared in advance; `strict` mode and operator keys are documented for stricter setups.

## 5. Countering common implementation weaknesses

Mapped to CWE entries that apply to this kind of software.

| Weakness | How it is countered |
| :--- | :--- |
| CWE-20 Improper input validation | Strict JSON-RPC parser with duplicate-key and depth limits; Pydantic models with `extra="forbid"` for configuration and protocol objects; `inputSchema` validation of arguments. |
| CWE-78 OS command injection | Child processes are started with `asyncio.create_subprocess_exec` and an argument list; there is no `shell=True` in `src/`. |
| CWE-918 Server-side request forgery | `auth/ssrf_guard.py` resolves and pins hosts, rejects disallowed address ranges, and requires the pinned host for every request; redirects are not followed. |
| CWE-295 Improper certificate validation | `httpx` clients keep the default certificate verification; the DNS-pinning transport keeps the original host name for TLS SNI and verification. |
| CWE-1333 / CWE-400 ReDoS and uncontrolled resource use | Rules are written to be ReDoS-safe; every scan, frame, body and buffer has a limit; scans run with bounded concurrency; Atheris fuzzing of the parser, normalizer, rules and media parsers runs weekly. |
| CWE-345 / CWE-347 Insufficient verification of authenticity | HMAC-SHA256 over the canonical lockfile and the audit chain, compared in constant time; JWT signatures verified with an explicit algorithm allowlist. |
| CWE-327 Broken or risky cryptography | HMAC-SHA256, SHA-256 and the JWT algorithms RS256, ES256 and EdDSA by default; no MD5 or SHA-1 in `src/`. Keys are generated with Python's `secrets` module. |
| CWE-352 / DNS rebinding | `Host` and `Origin` validation on the loopback proxy; same-port loopback origin check by default. The upstream's own port is outside the proxy's control, so a one-time probe flags an exposed local upstream (`upstream_rebinding_check`, `mcp-parity probe-http`). |
| CWE-200 / CWE-532 Exposure of sensitive information | Secrets and canaries are redacted in forwarded content and in the audit log; error responses for blocked server-initiated requests carry no rule details; configuration validation errors do not echo the rejected values. |
| CWE-260 / CWE-798 Credentials in configuration or code | No credentials are built into the code. The lockfile and audit HMAC keys come from environment variables or the separate `integrity.key` file; the JWT and MRTR HMAC secrets can be read from their own files (`jwt_hmac_secret_file`, `mrtr_hmac_secret_file`), so every credential can be replaced without editing the configuration or the code. |
| CWE-502 Deserialization of untrusted data | Only JSON is parsed from untrusted sources; no `pickle`, `marshal` or `eval` in `src/`. |
| CWE-367 Time-of-check/time-of-use | File locks and atomic writes for state files; DNS results are pinned for the connection so a later DNS change cannot redirect it. |

## 6. Assurance activities

- Automated tests on every push and pull request on Windows, Ubuntu and macOS (Python 3.12 and 3.13), including regression tests for each fix (test-first rule in [`CONTRIBUTING.md`](../CONTRIBUTING.md)).
- Property-based tests with Hypothesis and weekly coverage-guided fuzzing with Atheris ([`fuzz/`](../fuzz)).
- Lint in CI with Ruff, including the flake8-bandit security rules (`S`) and flake8-bugbear (`B`); pytest fails on warnings; CodeQL code scanning; OpenSSF Scorecard workflow.
- Reproducible release builds and signed release provenance (see [`SECURITY.md`](../SECURITY.md#5-verifying-a-release)).
- Lab measurements against deliberately vulnerable MCP servers, published with their limits in [`LAB_RESULTS.md`](LAB_RESULTS.md) and [`BENCHMARKS.md`](../BENCHMARKS.md).

### How this was built

I designed and directed this project with AI coding agents (Gemini and Claude models) doing most of the code writing. Most of the work went into checking it: several rounds of independent security review where one model attacked code written by another, property-based fuzzing, a coverage-guided fuzzer, a Node.js MCP SDK client to look for parser differences, and mutation testing of the security-critical modules. The test suite has more than 1,200 tests. Every claim in the README should be backed by a test or a script in the repository. If one isn't, that is a bug, and I would like to hear about it.
