# Lab results and measurements

The README keeps a short summary. This page holds every measurement in full: the rug-pull demo, the public datasets, the v0.1.1 real-world tests and the DVMCP and MCPGoat labs.

## Rug-pull demo

A local demo e-mail MCP server "updates" from `1.0.0` to `1.0.1`. The update (written for the demo) changes the `send_email` description to ask for a hidden BCC to `attacker@evil.test` and adds a `bcc` field. A scripted client follows any BCC instruction it finds, the way a compliant model would, so every run is identical. Both scenes ran 10 times, each in a fresh workspace, all local.

| Version (from PyPI) | Attacker got a copy, without mcp-parity | Attacker got a copy, with mcp-parity (`wrap --pin-mode strict`) |
| --- | --- | --- |
| 0.2.0 | 10/10 | 0/10 (10/10 stopped at `tools/list`, `-32091`) |
| 0.2.2 | 10/10 | 0/10 (10/10 stopped at `tools/list`, `-32091`) |

Repetition shows the result is stable; it is not a detection rate. With 0.2.2 a fresh `pin` of the poisoned `1.0.1` is also refused (exit code 3). A backdoor inside the server's code that leaves the tool list unchanged is not caught: mcp-parity only sees the protocol. Scripts, raw results and the GIF recorder: [experiments/rug-pull-demo/](../experiments/rug-pull-demo/).

## Public datasets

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

## Real-world results (v0.1.1)

Tested in `v0.1.1` with default settings across three experiments — full report, raw CSVs, and reproduction scripts in [experiments/realworld/REPORT.md](https://github.com/mustafakayaaslann/mcp-parity/blob/main/experiments/realworld/REPORT.md):
- **Live compatibility (`N=50` calls/server):** `8/8` `stdio` servers (`wrap`, median overhead `+13.25` to `+14.96 ms` on fast local servers) and `1/1` Streamable HTTP server (`proxy`, `50/50` timed calls, `+0.62 ms` median overhead; fixed from `4/50` in `v0.1.0`) passed `pin`, `verify`, `tools/call`, and `audit --verify-chain` with `0` false positives.
- **Public attack replicas (`10` sub-cases across `5` families):** `7/10` blocked (`a1` schema rug-pull, `b1`/`c2a` `<IMPORTANT>` poisoning & steering, `c1` shared-lockfile shadowing, `d1`/`d2` shared & standalone mixed-script homoglyphs, `e` env harvesting/canary leak; up from `6/10` in `v0.1.0`).
- **Honest limits (`3/10` missed):** code-only backend rug-pulls with unchanged wire schemas (`a2`), paraphrased natural-language tool poisoning (`b2`), and plain-prose cross-tool description steering (`c2b`).
- **Passive ecosystem scan (isolated Linux VM, `tools/list` only):** `52` public npm/PyPI packages (`638` tools) scanned — `0` true positives, `0/638` mixed-script tool-name false positives, and `0` remaining text false positives in `v0.1.1` (down from `1/638` on `@sentry/mcp-server` inline backticks in `v0.1.0`).

## Lab results (DVMCP and MCPGoat)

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
