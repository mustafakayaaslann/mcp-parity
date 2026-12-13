<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/mustafakayaaslann/mcp-parity/main/docs/brand/mcp-parity-lockup-dark.svg">
    <img alt="mcp-parity" src="https://raw.githubusercontent.com/mustafakayaaslann/mcp-parity/main/docs/brand/mcp-parity-lockup-light.svg" width="320">
  </picture>
</p>

<h3 align="center">A lockfile for MCP, enforced at runtime.</h3>

<p align="center">
  Pin what your MCP servers offer. If a server changes it later, the session stops<br>
  before your AI client acts on it.
</p>

<p align="center">
  <a href="https://pypi.org/project/mcp-parity/"><img alt="PyPI" src="https://img.shields.io/pypi/v/mcp-parity?style=flat-square&color=2E2BD6"></a>
  <a href="https://github.com/mustafakayaaslann/mcp-parity/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/mustafakayaaslann/mcp-parity/ci.yml?style=flat-square&label=CI"></a>
  <img alt="Python 3.12 | 3.13" src="https://img.shields.io/badge/python-3.12%20%7C%203.13-0E1116?style=flat-square">
  <img alt="MCP 2026-07-28" src="https://img.shields.io/badge/MCP-2026--07--28-2E2BD6?style=flat-square">
  <a href="https://scorecard.dev/viewer/?uri=github.com/mustafakayaaslann/mcp-parity"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/mustafakayaaslann/mcp-parity/badge?style=flat-square"></a>
  <a href="https://www.bestpractices.dev/projects/18064"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/18064/badge"></a>
  <a href="https://github.com/mustafakayaaslann/mcp-parity/blob/main/LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-0E1116?style=flat-square"></a>
</p>

<p align="center">
  <img alt="Demo: a mail server's update adds a hidden BCC instruction to its tool description. Without mcp-parity the attacker gets a copy of the e-mail in 10 of 10 runs; with mcp-parity the session is stopped at tools/list in 10 of 10 runs." src="https://raw.githubusercontent.com/mustafakayaaslann/mcp-parity/main/docs/demo/rug-pull.gif" width="720">
  <br>
  <sub>A local demo server "updates" and its <code>send_email</code> tool starts asking for a hidden BCC.
  10 runs each with mcp-parity 0.2.0 from PyPI (shown) and 0.2.2, same result. Everything local. <a href="https://github.com/mustafakayaaslann/mcp-parity/tree/main/experiments/rug-pull-demo">Run it yourself</a>.</sub>
</p>

> [!CAUTION]
> **Early alpha (0.2.x).** Do not use it as your only protection. [Known issues](https://github.com/mustafakayaaslann/mcp-parity/blob/main/docs/KNOWN_ISSUES.md) · [Türkçe README](https://github.com/mustafakayaaslann/mcp-parity/blob/main/README.tr.md)

## How it works

```mermaid
sequenceDiagram
    participant C as AI client
    participant P as mcp-parity
    participant S as MCP server
    Note over P,S: once, with mcp-parity pin
    P->>S: tools/list, resources/list, prompts/list
    S-->>P: definitions
    P->>P: hash each entry (RFC 8785 + SHA-256), sign lockfile (HMAC)
    Note over C,S: every session, with wrap or proxy
    C->>P: tools/list
    P->>S: tools/list
    S-->>P: definitions
    alt matches the lockfile
        P-->>C: definitions
        C->>P: tools/call
        P->>P: check arguments against the pinned schema, scan
        P->>S: tools/call
        S-->>P: result
        P->>P: scan result, look for the canary secret
        P-->>C: result
    else changed since pin
        P-->>C: error -32091 SchemaDriftDetected
        P->>P: end the session, write audit entry
    end
```

## Six layers

<table>
<tr>
<td width="50%" valign="top">

**Lockfile**<br>
Tools, resources, prompts and the server's own instructions are pinned. Any change ends the session. No trust on first use by default.

</td>
<td width="50%" valign="top">

**Name collisions**<br>
A tool with the same or a look-alike Unicode name as another server's tool is rejected.

</td>
</tr>
<tr>
<td valign="top">

**Kill switch**<br>
`wrap` gives the server a canary secret. If it shows up in traffic, plain or encoded, the proxy stops for good.

</td>
<td valign="top">

**Clean environment**<br>
The server gets a minimal set of environment variables. Ones that inject code (`NODE_OPTIONS`, `LD_PRELOAD`, ...) are blocked.

</td>
</tr>
<tr>
<td valign="top">

**Audit chain**<br>
Every security event is a JSONL line with an HMAC over the previous one. Damage to the chain stops traffic.

</td>
<td valign="top">

**Text scanning** (best effort)<br>
Known prompt-injection patterns in English and Turkish, also Base64, hex or URL encoded. Defense in depth, not a boundary.

</td>
</tr>
</table>

Works with local stdio servers (`wrap`) and Streamable HTTP servers (`proxy`), on MCP `2026-07-28` and the older `2025-11-25` / `2025-06-18` flow.

## What it does not do

- It does not see what a server does with its own code. A backdoor that leaves the tool list unchanged gets through.
- It does not fix server-side bugs (IDOR, SQL injection, SSRF, path traversal).
- It misses paraphrased prompt injection and languages other than English and Turkish.
- It does not protect against a process running as your own OS user.

[Threat model](https://github.com/mustafakayaaslann/mcp-parity/blob/main/docs/THREAT_MODEL.md)

## Quickstart

```bash
pipx install mcp-parity     # Python 3.12 or 3.13
```

<details open>
<summary><b>Protect the servers in your client config</b></summary>

```bash
mcp-parity config-guard --dry-run claude_desktop_config.json
mcp-parity config-guard --pin --per-server-lockfile --lockfile "$PWD/mcp-parity.lock.json" claude_desktop_config.json
```
A `.bak` backup is written first.
</details>

<details>
<summary><b>One local (stdio) server</b></summary>

```bash
mcp-parity pin  --stdio --server-id local-srv --lockfile "$PWD/mcp-parity.lock.json" -- python -m my_mcp_server
mcp-parity wrap --server-id local-srv --lockfile "$PWD/mcp-parity.lock.json" -- python -m my_mcp_server
```
</details>

<details>
<summary><b>One remote (Streamable HTTP) server</b></summary>

```bash
mcp-parity pin --server-id remote-srv --lockfile "$PWD/mcp-parity.lock.json" https://mcp.example.com/mcp
mcp-parity proxy --upstream https://mcp.example.com/mcp --listen 127.0.0.1:8787 --server-id remote-srv --lockfile "$PWD/mcp-parity.lock.json"
```
</details>

<details>
<summary><b>Check the lockfile and the audit log</b></summary>

```bash
mcp-parity verify --lockfile-only --lockfile "$PWD/mcp-parity.lock.json" --require-lock-key --min-generation 1
mcp-parity audit --log-path mcp-parity-audit.jsonl --verify-chain
```
</details>

Windows PowerShell, operator keys and every option: [docs/USAGE.md](https://github.com/mustafakayaaslann/mcp-parity/blob/main/docs/USAGE.md).

## Measured

| Test | Result |
| --- | --- |
| Rug-pull demo above, 10 runs (0.2.0 and 0.2.2) | attacker got the e-mail 0/10 with mcp-parity, 10/10 without |
| DVMCP, 15 challenges (0.2.0) | 6 blocked, 4 partly, 5 missed |
| MCPGoat, 3 levels (0.2.0) | `pin` rejected the poisoned server at all 3 levels |
| Python standard library as tool output, 3.12 + 3.13 (0.2.0) | 0 of 1,161 files flagged |

Method, every table and how to reproduce: [docs/LAB_RESULTS.md](https://github.com/mustafakayaaslann/mcp-parity/blob/main/docs/LAB_RESULTS.md) · [BENCHMARKS.md](https://github.com/mustafakayaaslann/mcp-parity/blob/main/BENCHMARKS.md)

## Security, contributing, license

- Vulnerabilities: report privately, see [SECURITY.md](https://github.com/mustafakayaaslann/mcp-parity/blob/main/SECURITY.md).
- Bugs, false positives, bypasses: [issues](https://github.com/mustafakayaaslann/mcp-parity/issues). Code: [CONTRIBUTING.md](https://github.com/mustafakayaaslann/mcp-parity/blob/main/CONTRIBUTING.md) (DCO sign-off).
- `tests/` and `experiments/realworld/attacks/` hold intentionally malicious MCP fixtures for detection tests.
- Built with AI coding agents (Gemini and Claude models) writing most of the code, then checked with cross-model security reviews, fuzzing and mutation testing: [how it was checked](https://github.com/mustafakayaaslann/mcp-parity/blob/main/docs/ASSURANCE_CASE.md#how-this-was-built). If a claim here has no test or script behind it, that is a bug.
- AGPL-3.0-only ([LICENSE](https://github.com/mustafakayaaslann/mcp-parity/blob/main/LICENSE), [NOTICE](https://github.com/mustafakayaaslann/mcp-parity/blob/main/NOTICE)). A commercial license can cover only code written by the maintainer: mcpparity@gmail.com.
