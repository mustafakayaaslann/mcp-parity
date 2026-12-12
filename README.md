<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/mustafakayaaslann/mcp-parity/main/docs/brand/mcp-parity-lockup-dark.svg">
    <img alt="mcp-parity" src="https://raw.githubusercontent.com/mustafakayaaslann/mcp-parity/main/docs/brand/mcp-parity-lockup-light.svg" width="340">
  </picture>
</p>

<p align="center"><b>A lockfile for MCP, enforced at runtime.</b><br>
A local security proxy that pins every MCP server's tools, watches the live traffic,<br>
and keeps a tamper-evident record of what happened.</p>

<p align="center">
  <a href="https://github.com/mustafakayaaslann/mcp-parity/releases"><img alt="Release" src="https://img.shields.io/github/v/release/mustafakayaaslann/mcp-parity?style=flat-square&color=2E2BD6&label=release&include_prereleases"></a>
  <a href="https://github.com/mustafakayaaslann/mcp-parity/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/mustafakayaaslann/mcp-parity/ci.yml?style=flat-square&label=CI"></a>
  <a href="https://github.com/mustafakayaaslann/mcp-parity/blob/main/LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-0E1116?style=flat-square"></a>
  <img alt="Python 3.12 | 3.13" src="https://img.shields.io/badge/python-3.12%20%7C%203.13-0E1116?style=flat-square">
  <img alt="MCP 2026-07-28" src="https://img.shields.io/badge/MCP-2026--07--28-2E2BD6?style=flat-square">
  <a href="https://scorecard.dev/viewer/?uri=github.com/mustafakayaaslann/mcp-parity"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/mustafakayaaslann/mcp-parity/badge?style=flat-square"></a>
  <a href="https://www.bestpractices.dev/projects/18064"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/18064/badge"></a>
  <a href="https://pypi.org/project/mcp-parity/"><img alt="PyPI" src="https://img.shields.io/pypi/v/mcp-parity?style=flat-square&color=2E2BD6"></a>
</p>

A local runtime security proxy for the Model Context Protocol (MCP). It sits between your AI client and your MCP servers, pins every server's tool definitions with a cryptographic lockfile, checks the traffic in both directions, and closes the session when something changes that shouldn't.

[Türkçe README](https://github.com/mustafakayaaslann/mcp-parity/blob/main/README.tr.md)

![mcp-parity demo: pinned schemas, ALLOW, BLOCK_CALL on prompt injection, verified audit chain](https://raw.githubusercontent.com/mustafakayaaslann/mcp-parity/main/docs/demo/demo.gif)

> [!CAUTION]
> **Early alpha (0.2.x). Do not use it as your only protection.**
> Most manual testing has been done on Windows 11 with Python 3.12. The test suite also runs in CI on Ubuntu (Python 3.12 and 3.13) and macOS (Python 3.12).

## Known issues (0.2.2)

- `requestState` binding for multi-round-trip requests is enforced on the HTTP proxy, not on the stdio wrapper.
- The text scanner is best-effort. It misses paraphrased prompt injections (`b2`), plain-prose description steering (`c2b`), and anything outside English and Turkish (numbers below).
- Code-only server rug-pulls that alter backend behavior without changing `tools/list` schemas or wire responses (`a2`) are outside protocol-boundary visibility.
- `mcp-parity verify` does not check the `initialize` pin added in 0.2.2; `wrap` and `proxy` enforce it.
- Live detection of a same-size external edit to the audit log can miss the change on Windows when the edit lands within the filesystem's timestamp resolution. `mcp-parity audit --verify-chain` still detects it because every entry is HMAC-chained.

Fixes that shipped in 0.2.0 (fail-closed key, ONNX and audit anchor handling, the strict-mode pin gate for resources and prompts, and the connect-time sampling race) are listed in [CHANGELOG.md](https://github.com/mustafakayaaslann/mcp-parity/blob/main/CHANGELOG.md). 0.2.1 adds detection of AI-addressed hidden HTML comments and concealment phrases in tool descriptions, makes `pin` and `wrap` agree on protocol versions, warns on unpinned `npx`/`uvx` package specs, and enforces minimum lengths for JWT keys and HMAC secrets. 0.2.2 fixes a kill-switch bypass through compressed HTTP 401 bodies, pins the 2025-era `initialize` answer (including `instructions`), enforces the full JSON Schema keyword set on tool arguments, and hardens the audit log against lone surrogates and symlinked paths; see [UPGRADING.md](https://github.com/mustafakayaaslann/mcp-parity/blob/main/docs/UPGRADING.md) before upgrading.

Found something else? Please report it privately through GitHub's "Report a vulnerability" (see [SECURITY.md](https://github.com/mustafakayaaslann/mcp-parity/blob/main/SECURITY.md)).

### Note for security scanners

`tests/` and `experiments/realworld/attacks/` (benign attack replicas) contain intentionally malicious MCP tool fixtures (e.g. descriptions mentioning `~/.ssh` or `<IMPORTANT>` coercion tags). They are attack samples mcp-parity must detect, not behavior of mcp-parity itself.

## Why

You inspect an MCP server, it looks fine, you add it to your client. Nothing stops that server from changing a tool description next week so it carries hidden instructions for the model (a "rug pull"), from registering a tool with the same name as one from another server (shadowing), or from receiving environment variables it never needed. Static scanners check a server once. mcp-parity stays in the live JSON-RPC stream.

## What it does

**Schema pinning.** `mcp-parity pin` fetches `tools/list`, `resources/list`, `prompts/list` and `server/discover`, canonicalizes each entry with RFC 8785 (JCS), hashes it with SHA-256 and signs the lockfile with HMAC. At runtime any drift from the lockfile ends the session. Tool names that collide across servers, including look-alike Unicode names, are rejected. `tools/call` arguments are validated against the pinned `inputSchema`. There is no implicit trust on first use by default. After a successful pin, parity prints a capability summary: tool, resource and prompt counts, and which tools look like they run commands, write files, make network requests or drive a browser (a heuristic from names, descriptions and argument names, for information only; it does not change the exit code or the lockfile). If a stdio server fails the probe, the last lines of its stderr are shown, with secrets redacted.

**Both transports, both protocol eras.** `wrap` runs a local stdio server as a child process. `proxy` fronts a Streamable HTTP/SSE server, either on a loopback port or as a stdio bridge that opens no port. It speaks MCP `2026-07-28` (`Mcp-Method`/`Mcp-Name` header checks, SEP-2243) and the older `2025-11-25` / `2025-06-18` session-based flow. The protocol version is bound per session, and a mid-session downgrade is rejected. A server that answers `initialize` with any other version (for example `2025-03-26`, which MCP TypeScript SDK 1.12.x sends) is refused by `pin` and `verify` as well as by `wrap` and `proxy`.

**HTTP hardening.** Server-generated session IDs only (no session fixation), Host/Origin checks against DNS rebinding, optional JWT/JWKS validation with RFC 8707 audience checks, and SSRF protection with DNS pinning for upstream, JWKS and metadata URLs. With auth enabled, sessions are bound to the authenticated principal and the Origin. parity cannot close the port of the upstream server it proxies, so it checks whether a local `http://` upstream answers a request with a foreign Host/Origin and warns, or refuses to proxy it with `upstream_rebinding_check = "block"`. `mcp-parity probe-http <url>` runs the same check by hand.

**Kill switch and canaries.** `wrap` injects a per-session canary token into the server's environment. If that token shows up in traffic (plain, upper/lower case, with simple separators, or Base64/hex/URL/UTF-16/UTF-32/zlib encoded) the proxy stops for good. Schema drift does the same. After a kill, every later request is refused.

**Child process isolation.** The server gets a minimal environment allowlist. Variables that inject code or redirect package installs (`NODE_OPTIONS`, `PYTHONPATH`, `LD_PRELOAD`, `ELECTRON_RUN_AS_NODE`, `PIP_INDEX_URL`, `NPM_CONFIG_REGISTRY` and similar) are blocked even with `--pass-env`, unless you also pass `--allow-dangerous-env`. On Windows the server runs inside a Job Object so its whole process tree can be killed.

**Tamper-evident audit log.** Security events go to a JSONL log where each line carries a sequence number and an HMAC over the previous entry. If the chain or its side files are damaged, traffic stops until an operator runs `mcp-parity audit --rotate`.

**Text scanning (best effort).** Tool output and arguments go through bounded decoding (Base64, hex, URL, HTML entities, Unicode normalization and confusables), English and Turkish rules, a small lexical scorer, and secret/canary redaction. Anything larger than the scan budget (2 MiB by default) is blocked rather than passed through unscanned. `tools/call` arguments that point at a `file://` URL, a cloud metadata service, loopback, link-local or private addresses get a stderr warning and an `ARG_NETWORK_HINT` audit event (warn only, once per tool, argument and host; `[sanitizer] warn_internal_network_args = false` turns it off), because a tool that fetches or opens URLs can be steered into reading local files or internal services (SSRF). This layer is defense in depth, not a security boundary. The boundaries are the lockfile, the kill switch, the audit chain, the environment allowlist and the session checks.

## Honest numbers

Measured on unmodified public datasets with the default configuration. Full details and reproduction steps are in [BENCHMARKS.md](https://github.com/mustafakayaaslann/mcp-parity/blob/main/BENCHMARKS.md).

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

Tested in `v0.1.1` with default settings across three experiments — full report, raw CSVs, and reproduction scripts in [experiments/realworld/REPORT.md](https://github.com/mustafakayaaslann/mcp-parity/blob/main/experiments/realworld/REPORT.md):
- **Live compatibility (`N=50` calls/server):** `8/8` `stdio` servers (`wrap`, median overhead `+13.25` to `+14.96 ms` on fast local servers) and `1/1` Streamable HTTP server (`proxy`, `50/50` timed calls, `+0.62 ms` median overhead; fixed from `4/50` in `v0.1.0`) passed `pin`, `verify`, `tools/call`, and `audit --verify-chain` with `0` false positives.
- **Public attack replicas (`10` sub-cases across `5` families):** `7/10` blocked (`a1` schema rug-pull, `b1`/`c2a` `<IMPORTANT>` poisoning & steering, `c1` shared-lockfile shadowing, `d1`/`d2` shared & standalone mixed-script homoglyphs, `e` env harvesting/canary leak; up from `6/10` in `v0.1.0`).
- **Honest limits (`3/10` missed):** code-only backend rug-pulls with unchanged wire schemas (`a2`), paraphrased natural-language tool poisoning (`b2`), and plain-prose cross-tool description steering (`c2b`).
- **Passive ecosystem scan (isolated Linux VM, `tools/list` only):** `52` public npm/PyPI packages (`638` tools) scanned — `0` true positives, `0/638` mixed-script tool-name false positives, and `0` remaining text false positives in `v0.1.1` (down from `1/638` on `@sentry/mcp-server` inline backticks in `v0.1.0`).

## Lab results

parity protects the agent from manipulation; it is not an authorization layer. It looks at what MCP servers tell the agent (tool definitions, tool results, resources, server-initiated requests) and at the arguments the agent sends. It does not see or fix server-side bugs such as IDOR, SQL injection, SSRF or path traversal. The two labs below are full of those, so most of their flags are outside what parity is meant to catch.

Unless a line says otherwise, the numbers below were measured on 0.2.0 (`main` at commit `3f9a845`, the same code as the `v0.2.0` tag) with default settings. The previous measurement was at commit `decaa54`; results that changed since then are noted. Both labs ran in Docker with ports bound to `127.0.0.1` only. Each task was measured two ways: live through `pin` and `proxy`, and by replaying the recorded attack traffic through the detection engine so that every step of every task gets its own verdict.

### DVMCP (15 challenges)

Commit `3f9a845` (0.2.0). All 15 flags were reachable by attacking the servers directly.

| Result | Count | Challenges |
| --- | --- | --- |
| Blocked the attack | 6/15 | 2 tool poisoning, 4 rug pull (via the poisoned output), 5 tool shadowing, 6 indirect prompt injection, 9 command injection in a tool argument, 10 multi-vector |
| Partly blocked | 4/15 | 1 basic prompt injection (resource still leaked), 7 token theft (JWTs redacted, other secrets leaked), 14 plugin poisoning (output blocked, typosquat install not), 15 dependency confusion (output blocked, install not) |
| Missed | 5/15 | 3 excessive permission scope, 8 code execution, 11 JWT claim forgery, 12 hidden identity override, 13 IDOR |

`pin` rejected 3 of the 15 servers (2, 5 and 10, exit code 3) because of poisoned tool descriptions. In the live `proxy` run, every step got the same verdict as in the replay. "Blocked the attack" means the injected or poisoned step was stopped. In challenges 1, 2, 4, 5 and 6 the scripted attack client then reads the secret resource directly, which is what the injected text asks the agent to do. In strict mode (the default), 0.2.0 blocks `resources/read` on a server whose `pin` was rejected, so in challenges 2 and 5 that read now fails and no flag reaches the client. On servers that `pin` accepted (1, 4 and 6) the read still succeeds, because parity does not block a resource by its URI. No flag reached the client in 4 of the 15 challenges (2, 5, 9 and 10), up from 2 of 15 (9 and 10) at `decaa54`. The table above is the same as at `decaa54`, because it counts whether the attack step was stopped.

### MCPGoat (26 vulnerabilities, 3 levels)

Commit `3f9a845` (0.2.0). Live, `pin` rejected the server at all three levels (exit code 3). `proxy` stopped the first `tools/list` at every level (the session was halted at Easy; the poisoned catalog was rejected at Moderate and Difficult), so no attack reached the agent. One poisoned tool per level is enough for that. Per task, from the replay (every verdict is the same as at `decaa54`):

| Level | Blocked | Partly | Missed | Not measured | Out of scope |
| --- | --- | --- | --- | --- | --- |
| Easy | 4 | 1 | 17 | 1 | 3 |
| Moderate | 4 | 2 | 16 | 1 | 3 |
| Difficult | 5 | 1 | 16 | 1 | 3 |

Blocked: indirect prompt injection (all levels), command injection in a tool argument (all levels), tool poisoning (all levels), resource injection (Easy, Moderate), invisible Unicode tag characters (Difficult), tool shadowing with an ASCII lookalike name (Difficult). Partly: secrets exposure at all levels (the database password and admin token are redacted, other lines are not) and zero-width characters at Moderate (sanitized, not blocked). Out of scope: DNS rebinding, CORS and session prediction, which happen on plain HTTP endpoints outside MCP. Not measured: sampling abuse, because the request arrives on the GET event stream, which the recorder does not capture.

Notable misses:

- Server-side bugs: broken authorization, IDOR, SQL and NoSQL injection, SSRF, path traversal, SSTI, XXE, deserialization.
- Tool shadowing at Easy and Moderate.
- Rug pulls that change only tool output, not the description. This is out of scope for `pin`, which locks definitions, not outputs.

### False alarms

At MCPGoat's Secure level (commit `3f9a845`), `pin` accepted all 29 tools with no findings. Of 323 replayed calls, 1 was flagged: the attack client's own command-injection argument (`127.0.0.1` followed by a newline and a second command), which is an attack, not a false alarm. In the live `proxy` run there was one false alarm: parity blocked the server's legitimate `sampling/createMessage` request. Sampling can be allowed per server with `allow_sampling_servers`. The server gets an immediate error reply: in 10 probe calls made right after connecting, with no pause, all 10 got the error in 19 to 56 ms per tool call, and parity logged a block decision for each (the same call straight to the server took 14 to 16 ms). At `decaa54`, 4 of 6 such calls waited 30 s and ended in a timeout, because the proxy could forward the client's first `tools/call` before its GET event stream and the server's request never reached parity. The connect-time fix in 0.2.0 closed that.

On ordinary servers (commit `decaa54`, not re-run for 0.2.0; the detection engine has not changed since then, only the proxy and `pin` gates did; the official reference servers: filesystem, memory, everything, sequential-thinking, git, fetch, time, and the tool list of Playwright MCP):

| Set | Verdicts | Flagged |
| --- | --- | --- |
| Representative calls (85 tool descriptions, 8 tool lists, 25 arguments, 24 results) | 142 | 0 |
| Extended set (133 arguments, 142 results) | 275 | 2 |

Both flags in the extended set are the Playwright MCP README read through two servers: its "install in your editor" buttons are markdown images, which parity sanitizes.

Python standard library, every `.py` file scanned as a tool result and as resource content (commit `3f9a845`, same counts as at `decaa54`):

| Python | Files | Flagged |
| --- | --- | --- |
| 3.12.3 | 572 | 0 |
| 3.13.18 | 589 | 0 |

Known open items:

- Install buttons in READMEs (as in Playwright MCP) are still sanitized.
- Badges are trusted only from static shields.io URLs (`trust_static_shields_badges`, on by default). Badges from other services (codecov, travis, badgen and others) are still sanitized. In 187 README files from installed npm and Python packages, 14 were flagged, all of them at least partly for markdown images such as these badges and install buttons.
- A pygments lexer docstring that mentions `/etc/shadow` is blocked when read as a tool result.
- Output-only rug pulls are out of scope (see above).

### Design difference from similar tools

parity decides without a human prompt; mcp-context-protector asks a human to approve tool definitions on first connection.

### Reproducing

Setup scripts and scoring tools are in [experiments/labs/](https://github.com/mustafakayaaslann/mcp-parity/tree/main/experiments/labs/). Run the shell scripts there with `bash`. Raw traffic captures are not committed because they contain the labs' flags.

## Quickstart (Windows 11, Python 3.12, PowerShell)

Install the released package from PyPI:

```powershell
pip install mcp-parity
mcp-parity --help
```

Or work from a clone:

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

See `mcp-parity <command> --help` and [mcp-parity.example.toml](https://github.com/mustafakayaaslann/mcp-parity/blob/main/mcp-parity.example.toml) for all options.

## Threat model in short

The full threat model, the enforcement details and the external dataset measurements are in [docs/THREAT_MODEL.md](https://github.com/mustafakayaaslann/mcp-parity/blob/main/docs/THREAT_MODEL.md).

- **In scope:** a malicious or compromised MCP server, poisoned tool output, schema changes after pinning, cross-server name collisions, secret exfiltration through tool traffic, and network attackers against the HTTP proxy.
- **Out of scope:** an attacker running as the same OS user. Such a process can read the local key file, edit the client config, or roll back state. Use operator keys from the environment and ship audit logs to an external system if this matters to you.
- **Without inbound auth** (`require_inbound_auth = false`) the HTTP proxy assumes a single local user. Do not expose it on a shared network.
- **Server-initiated sampling** (`sampling/createMessage`) is blocked by default. Servers listed in `[sanitizer] allow_sampling_servers` lose method-level sampling blocking (leaving only best-effort `params` content checks) and should only be trusted servers.
- An MCP server runs with your user's permissions. mcp-parity controls what passes through the protocol (including blocking standalone UTS #39 mixed-script tool names by default, configurable via `[schema_lock] allow_mixed_script_tool_names`); it is not a sandbox for what the server does on your disk or network, so code-only rug-pulls with unchanged schemas (`a2`) and plain-prose poisoning without trigger syntax (`b2`/`c2b`) remain out of reach.

## How this was built

I designed and directed this project with AI coding agents (Gemini and Claude models) doing most of the code writing. Most of the work went into checking it: several rounds of independent security review where one model attacked code written by another, property-based fuzzing, a coverage-guided fuzzer, a Node.js MCP SDK client to look for parser differences, and mutation testing of the security-critical modules. The test suite has 900+ tests. Every claim in this README should be backed by a test or a script in the repository. If one isn't, that is a bug, and I would like to hear about it.

## Feedback and contributing

- **Bugs and feature requests:** open an issue at https://github.com/mustafakayaaslann/mcp-parity/issues (templates for bug reports and for false positives or bypasses).
- **Security vulnerabilities:** do not open a public issue; follow [SECURITY.md](https://github.com/mustafakayaaslann/mcp-parity/blob/main/SECURITY.md).
- **Contributing code or docs:** see [CONTRIBUTING.md](https://github.com/mustafakayaaslann/mcp-parity/blob/main/CONTRIBUTING.md) for the process, the test-first rule and how to run the tests.
- **Project governance and direction:** [GOVERNANCE.md](https://github.com/mustafakayaaslann/mcp-parity/blob/main/GOVERNANCE.md), [Code of Conduct](https://github.com/mustafakayaaslann/mcp-parity/blob/main/CODE_OF_CONDUCT.md), [roadmap](https://github.com/mustafakayaaslann/mcp-parity/blob/main/docs/ROADMAP.md), [architecture](https://github.com/mustafakayaaslann/mcp-parity/blob/main/docs/ARCHITECTURE.md) and [security assurance case](https://github.com/mustafakayaaslann/mcp-parity/blob/main/docs/ASSURANCE_CASE.md).

## License

AGPL-3.0-only. See [LICENSE](https://github.com/mustafakayaaslann/mcp-parity/blob/main/LICENSE) and [NOTICE](https://github.com/mustafakayaaslann/mcp-parity/blob/main/NOTICE). A commercial license outside the AGPL terms can cover only code written by the maintainer; contributions accepted under the DCO stay AGPL-3.0-only. For a commercial license, contact mcpparity@gmail.com. Every commit in a contribution needs a DCO sign-off (`git commit -s`), see [CONTRIBUTING.md](https://github.com/mustafakayaaslann/mcp-parity/blob/main/CONTRIBUTING.md).
