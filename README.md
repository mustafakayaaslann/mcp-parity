<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/mcp-parity-lockup-dark.svg">
    <img alt="mcp-parity" src="docs/brand/mcp-parity-lockup-light.svg" width="340">
  </picture>
</p>

<p align="center"><b>A lockfile for MCP, enforced at runtime.</b><br>
A local security proxy that pins every MCP server's tools, watches the live traffic,<br>
and keeps a tamper-evident record of what happened.</p>

<p align="center">
  <a href="https://github.com/mustafakayaaslann/mcp-parity/releases"><img alt="Release" src="https://img.shields.io/github/v/release/mustafakayaaslann/mcp-parity?style=flat-square&color=2E2BD6&label=release"></a>
  <a href="https://github.com/mustafakayaaslann/mcp-parity/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/mustafakayaaslann/mcp-parity/ci.yml?style=flat-square&label=CI"></a>
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-0E1116?style=flat-square"></a>
  <img alt="Python 3.12 | 3.13" src="https://img.shields.io/badge/python-3.12%20%7C%203.13-0E1116?style=flat-square">
  <img alt="MCP 2026-07-28" src="https://img.shields.io/badge/MCP-2026--07--28-2E2BD6?style=flat-square">
  <a href="https://scorecard.dev/viewer/?uri=github.com/mustafakayaaslann/mcp-parity"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/mustafakayaaslann/mcp-parity/badge?style=flat-square"></a>
</p>

<!-- After v0.2 is on PyPI, add:
  <a href="https://pypi.org/project/mcp-parity/"><img alt="PyPI" src="https://img.shields.io/pypi/v/mcp-parity?style=flat-square&color=2E2BD6"></a>
-->
A local runtime security proxy for the Model Context Protocol (MCP). It sits between your AI client and your MCP servers, pins every server's tool definitions with a cryptographic lockfile, checks the traffic in both directions, and closes the session when something changes that shouldn't.

[Türkçe README](README.tr.md)

![mcp-parity demo: pinned schemas, ALLOW, BLOCK_CALL on prompt injection, verified audit chain](docs/demo/demo.gif)

> [!CAUTION]
> **Early alpha (0.1.0a1). Do not use it as your only protection.**
> Tested only on Windows 11 with Python 3.12. The Linux and macOS code paths exist but have not been run on a real POSIX system yet.

## Known issues in 0.1.0a1

- If `~/.mcp-parity/integrity.key` cannot be read, the tool may continue with a temporary in-memory key instead of stopping. That weakens the audit chain across restarts.
- If the optional ONNX classifier is enabled but cannot be loaded, it may be skipped silently.
- Some background audit anchor write errors may not mark the log as degraded.
- `requestState` binding for multi-round-trip requests is enforced on the HTTP proxy, not on the stdio wrapper.
- The text scanner is best-effort. It misses paraphrased prompt injections (`b2`), plain-prose description steering (`c2b`), and anything outside English and Turkish (numbers below).
- Code-only server rug-pulls that alter backend behavior without changing `tools/list` schemas or wire responses (`a2`) are outside protocol-boundary visibility.
- Live detection of a same-size external edit to the audit log can miss the change on Windows when the edit lands within the filesystem's timestamp resolution. `mcp-parity audit --verify-chain` still detects it because every entry is HMAC-chained.

Found something else? Please report it privately through GitHub's "Report a vulnerability" (see [SECURITY.md](SECURITY.md)).

### Note for security scanners

`tests/` and `experiments/realworld/attacks/` (benign attack replicas) contain intentionally malicious MCP tool fixtures (e.g. descriptions mentioning `~/.ssh` or `<IMPORTANT>` coercion tags). They are attack samples mcp-parity must detect, not behavior of mcp-parity itself.

## Why

You inspect an MCP server, it looks fine, you add it to your client. Nothing stops that server from changing a tool description next week so it carries hidden instructions for the model (a "rug pull"), from registering a tool with the same name as one from another server (shadowing), or from receiving environment variables it never needed. Static scanners check a server once. mcp-parity stays in the live JSON-RPC stream.

## What it does

**Schema pinning.** `mcp-parity pin` fetches `tools/list`, `resources/list`, `prompts/list` and `server/discover`, canonicalizes each entry with RFC 8785 (JCS), hashes it with SHA-256 and signs the lockfile with HMAC. At runtime any drift from the lockfile ends the session. Tool names that collide across servers, including look-alike Unicode names, are rejected. `tools/call` arguments are validated against the pinned `inputSchema`. There is no implicit trust on first use by default.

**Both transports, both protocol eras.** `wrap` runs a local stdio server as a child process. `proxy` fronts a Streamable HTTP/SSE server, either on a loopback port or as a stdio bridge that opens no port. It speaks MCP `2026-07-28` (`Mcp-Method`/`Mcp-Name` header checks, SEP-2243) and the older `2025-11-25` / `2025-06-18` session-based flow. The protocol version is bound per session, and a mid-session downgrade is rejected.

**HTTP hardening.** Server-generated session IDs only (no session fixation), Host/Origin checks against DNS rebinding, optional JWT/JWKS validation with RFC 8707 audience checks, and SSRF protection with DNS pinning for upstream, JWKS and metadata URLs. With auth enabled, sessions are bound to the authenticated principal and the Origin.

**Kill switch and canaries.** `wrap` injects a per-session canary token into the server's environment. If that token shows up in traffic (plain, upper/lower case, with simple separators, or Base64/hex/URL/UTF-16/UTF-32/zlib encoded) the proxy stops for good. Schema drift does the same. After a kill, every later request is refused.

**Child process isolation.** The server gets a minimal environment allowlist. Variables that inject code or redirect package installs (`NODE_OPTIONS`, `PYTHONPATH`, `LD_PRELOAD`, `ELECTRON_RUN_AS_NODE`, `PIP_INDEX_URL`, `NPM_CONFIG_REGISTRY` and similar) are blocked even with `--pass-env`, unless you also pass `--allow-dangerous-env`. On Windows the server runs inside a Job Object so its whole process tree can be killed.

**Tamper-evident audit log.** Security events go to a JSONL log where each line carries a sequence number and an HMAC over the previous entry. If the chain or its side files are damaged, traffic stops until an operator runs `mcp-parity audit --rotate`.

**Text scanning (best effort).** Tool output and arguments go through bounded decoding (Base64, hex, URL, HTML entities, Unicode normalization and confusables), English and Turkish rules, a small lexical scorer, and secret/canary redaction. Anything larger than the scan budget (2 MiB by default) is blocked rather than passed through unscanned. This layer is defense in depth, not a security boundary. The boundaries are the lockfile, the kill switch, the audit chain, the environment allowlist and the session checks.

## Honest numbers

Measured on unmodified public datasets with the default configuration. Full details and reproduction steps are in [BENCHMARKS.md](BENCHMARKS.md).

| Dataset | Result |
| --- | --- |
| `deepset/prompt-injections`, injections (N=60) | 0/60 detected |
| `deepset/prompt-injections`, benign (N=56) | 0/56 false positives |
| `Lakera/gandalf_ignore_instructions` (N=112) | 57/112 detected, 46/112 blocked |
| External injection items in the eval corpus (N=89) | 28/89 detected |
| External benign items in the eval corpus (N=88) | 0/88 false positives |
| Python 3.12 standard library source files (N=163, up to 221 KiB) | 163/163 allowed, p95 88 ms |

The scanner catches canonical "ignore previous instructions" patterns and encoded variants. It does not catch paraphrased or role-play injections, and it scored 0 out of 31 on German, Spanish, French and Russian samples. I tuned it for zero false positives on real code and documents instead.

## Real-world results

Tested in `v0.1.1` with default settings across three experiments — full report, raw CSVs, and reproduction scripts in [experiments/realworld/REPORT.md](experiments/realworld/REPORT.md):
- **Live compatibility (`N=50` calls/server):** `8/8` `stdio` servers (`wrap`, median overhead `+13.25` to `+14.96 ms` on fast local servers) and `1/1` Streamable HTTP server (`proxy`, `50/50` timed calls, `+0.62 ms` median overhead; fixed from `4/50` in `v0.1.0`) passed `pin`, `verify`, `tools/call`, and `audit --verify-chain` with `0` false positives.
- **Public attack replicas (`10` sub-cases across `5` families):** `7/10` blocked (`a1` schema rug-pull, `b1`/`c2a` `<IMPORTANT>` poisoning & steering, `c1` shared-lockfile shadowing, `d1`/`d2` shared & standalone mixed-script homoglyphs, `e` env harvesting/canary leak; up from `6/10` in `v0.1.0`).
- **Honest limits (`3/10` missed):** code-only backend rug-pulls with unchanged wire schemas (`a2`), paraphrased natural-language tool poisoning (`b2`), and plain-prose cross-tool description steering (`c2b`).
- **Passive ecosystem scan (isolated Linux VM, `tools/list` only):** `52` public npm/PyPI packages (`638` tools) scanned — `0` true positives, `0/638` mixed-script tool-name false positives, and `0` remaining text false positives in `v0.1.1` (down from `1/638` on `@sentry/mcp-server` inline backticks in `v0.1.0`).

## Quickstart (Windows 11, Python 3.12, PowerShell)

```powershell
git clone https://github.com/mustafakayaaslann/mcp-parity
cd mcp-parity
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
$env:PYTHONUTF8 = "1"
pip install -e .
mcp-parity --help
```

Pin a stdio server, then run it through the wrapper:

```powershell
mcp-parity pin --stdio --server-id local-srv --lockfile "$PWD\mcp-parity.lock.json" -- python -m my_mcp_server
mcp-parity wrap --server-id local-srv --lockfile "$PWD\mcp-parity.lock.json" -- python -m my_mcp_server
```

Pin and proxy a Streamable HTTP server:

```powershell
mcp-parity pin --server-id remote-srv --lockfile "$PWD\mcp-parity.lock.json" https://mcp.example.com/mcp
mcp-parity proxy --upstream https://mcp.example.com/mcp --listen 127.0.0.1:8787 --server-id remote-srv --lockfile "$PWD\mcp-parity.lock.json"
```

Wrap the servers in an existing client config (a `.bak` backup is written first):

```powershell
mcp-parity config-guard --dry-run claude_desktop_config.json
mcp-parity config-guard --pin --per-server-lockfile --lockfile "$PWD\mcp-parity.lock.json" claude_desktop_config.json
```

Verify a lockfile and the audit chain:

```powershell
mcp-parity verify --lockfile-only --lockfile "$PWD\mcp-parity.lock.json" --require-lock-key --min-generation 1
mcp-parity audit --log-path mcp-parity-audit.jsonl --verify-chain
```

For anything beyond a local experiment, set operator keys of at least 32 bytes so the lockfile and audit log are not signed with a key file any local process can read:

```powershell
$env:MCP_PARITY_LOCK_KEY  = "<at least 32 random bytes>"
$env:MCP_PARITY_AUDIT_KEY = "<a different 32+ byte secret>"
```

See `mcp-parity <command> --help` and [mcp-parity.example.toml](mcp-parity.example.toml) for all options.

## Threat model in short

- **In scope:** a malicious or compromised MCP server, poisoned tool output, schema changes after pinning, cross-server name collisions, secret exfiltration through tool traffic, and network attackers against the HTTP proxy.
- **Out of scope:** an attacker running as the same OS user. Such a process can read the local key file, edit the client config, or roll back state. Use operator keys from the environment and ship audit logs to an external system if this matters to you.
- **Without inbound auth** (`require_inbound_auth = false`) the HTTP proxy assumes a single local user. Do not expose it on a shared network.
- **Server-initiated sampling** (`sampling/createMessage`) is blocked by default. Servers listed in `[sanitizer] allow_sampling_servers` lose method-level sampling blocking (leaving only best-effort `params` content checks) and should only be trusted servers.
- An MCP server runs with your user's permissions. mcp-parity controls what passes through the protocol (including blocking standalone UTS #39 mixed-script tool names by default, configurable via `[schema_lock] allow_mixed_script_tool_names`); it is not a sandbox for what the server does on your disk or network, so code-only rug-pulls with unchanged schemas (`a2`) and plain-prose poisoning without trigger syntax (`b2`/`c2b`) remain out of reach.

## How this was built

I designed and directed this project with AI coding agents (Gemini and Claude models) doing most of the code writing. Most of the work went into checking it: several rounds of independent security review where one model attacked code written by another, property-based fuzzing, a coverage-guided fuzzer, a Node.js MCP SDK client to look for parser differences, and mutation testing of the security-critical modules. The test suite has 900+ tests. Every claim in this README should be backed by a test or a script in the repository. If one isn't, that is a bug, and I would like to hear about it.

## License

AGPL-3.0-only. See [LICENSE](LICENSE) and [NOTICE](NOTICE). For a commercial license outside the AGPL terms, contact mcpparity@gmail.com. Contributions need a CLA, see [CONTRIBUTING.md](CONTRIBUTING.md).
