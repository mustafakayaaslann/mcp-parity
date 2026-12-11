# Experiment 1 — Compatibility & Latency Overhead

Tested **8 widely used MCP servers across 9 live transport targets** (8 `stdio` via `mcp-parity wrap`, 1 `streamableHttp` via `mcp-parity proxy` benchmarked under both default `reverify_every_n_calls=10` and `reverify_every_n_calls=0` = 10 benchmark runs / 1,000 raw call rows in [`compat_raw.csv`](compat_raw.csv)) on `mcp-parity 0.1.1` (Windows 11, `PYTHONUTF8=1`) using the official `mcp` Python SDK client (`ClientSession`). Every benchmarked server ran **3 warmup calls + 50 timed calls** directly and behind `mcp-parity` (default config).

> **Before (`0.1.0`) -> After (`0.1.1`) for `everything-http`:** Under `0.1.0`, `everything-http` with default `reverify_every_n_calls=10` failed at the 10th total call (`4/50` timed calls passed) with `MCPError(-32095): Unexpected HTTP 400 during tools/list re-verification`. In `0.1.1` (`15dfd28`), all **`50/50` timed calls** + `3/3` representative calls passed with `0` errors (see [`FIXES_v0.1.1.md`](FIXES_v0.1.1.md)).

## Results Table

| Server (`server_id`) | Package & Version | Transport | `tools/list` | 3 Calls (Direct / Parity) | Lock & Audit | False Positives | Direct p50 / p95 (ms) | Parity p50 / p95 (ms) | Overhead Δp50 / Δp95 (ms) |
| :--- | :--- | :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: |
| `filesystem` | `@modelcontextprotocol/server-filesystem@2.4.2` | stdio (`wrap`) | OK (16 tools) | 3/3 / 3/3 | OK | 0 | 2.59 / 3.14 | 15.84 / 101.48 | +13.25 / +98.34 |
| `memory` | `@modelcontextprotocol/server-memory@2.2.3` | stdio (`wrap`) | OK (9 tools) | 3/3 / 3/3 | OK | 0 | 2.02 / 2.67 | 15.86 / 93.72 | +13.84 / +91.05 |
| `everything-stdio` | `@modelcontextprotocol/server-everything@2.4.1` | stdio (`wrap`) | OK (16 tools) | 3/3 / 3/3 | OK | 0 | 0.83 / 1.13 | 15.79 / 140.61 | +14.96 / +139.48 |
| `everything-http` | `@modelcontextprotocol/server-everything@2.4.1` | HTTP (`proxy`) | OK (16 tools) | 3/3 / 3/3 | OK | 0 | 15.35 / 16.54 | 15.97 / 168.68 | +0.62 / +152.14 |
| `everything-http-reverify0` | `@modelcontextprotocol/server-everything@2.4.1` | HTTP (`proxy`) | OK (16 tools) | 3/3 / 3/3 | OK | 0 | 15.27 / 16.48 | 15.40 / 19.68 | +0.13 / +3.20 |
| `sequential-thinking` | `@modelcontextprotocol/server-sequential-thinking@2.2.1` | stdio (`wrap`) | OK (1 tools) | 3/3 / 3/3 | OK | 0 | 0.99 / 1.51 | 15.22 / 33.85 | +14.23 / +32.34 |
| `git` | `mcp-server-git@2026.12.5` | stdio (`wrap`) | OK (14 tools) | 3/3 / 3/3 | OK | 0 | 772.51 / 909.44 | 824.11 / 981.91 | +51.60 / +72.47 |
| `fetch` | `mcp-server-fetch@2026.12.5` | stdio (`wrap`) | OK (1 tools) | 3/3 / 3/3 | OK | 0 | 1657.97 / 1836.75 | 1642.17 / 1813.32 | -15.80 / -23.43 |
| `time` | `mcp-server-time@2026.12.5` | stdio (`wrap`) | OK (3 tools) | 3/3 / 3/3 | OK | 0 | 1.97 / 2.49 | 15.48 / 48.72 | +13.51 / +46.23 |
| `playwright` | `@playwright/mcp@0.0.86` | stdio (`wrap`) | OK (25 tools) | 3/3 / 3/3 | OK | 0 | 512.21 / 517.05 | 530.12 / 750.47 | +17.91 / +233.42 |
| `sqlite` *(upstream err)* | `mcp-server-sqlite@2025.4.25` | stdio | Failed directly | — | — | — | — | — | Skipped: server crashes without `mcp-parity` under `mcp 2.3.0` (`AttributeError: 'Server' object has no attribute 'list_resources'`) |
| `github` | `@modelcontextprotocol/server-github` | stdio | `not tested` | — | — | — | — | — | Skipped: requires `GITHUB_PERSONAL_ACCESS_TOKEN` and external `api.github.com` |
| `slack` | `@modelcontextprotocol/server-slack` | stdio | `not tested` | — | — | — | — | — | Skipped: requires `SLACK_BOT_TOKEN` and external `slack.com` |
| `brave-search` | `@modelcontextprotocol/server-brave-search` | stdio | `not tested` | — | — | — | — | — | Skipped: requires `BRAVE_API_KEY` and external search API |

## Representative Call Details & Edge Observations

- **`filesystem`:** `list_directory`(OK), `write_file`(OK), `read_text_file`(OK)
- **`memory`:** `create_entities`(OK), `add_observations`(OK), `read_graph`(OK)
- **`everything-stdio`:** `echo`(OK), `get-sum`(OK), `get-tiny-image`(OK)
- **`everything-http`:** `echo`(OK), `get-sum`(OK), `get-tiny-image`(OK)
- **`everything-http-reverify0`:** `echo`(OK), `get-sum`(OK), `get-tiny-image`(OK) — Workaround (`reverify_every_n_calls=0` TOML) to measure steady-state 50-call HTTP proxy latency.
- **`sequential-thinking`:** `sequentialthinking`(OK), `sequentialthinking`(OK), `sequentialthinking`(OK)
- **`git`:** `git_status`(OK), `git_log`(OK), `git_diff_unstaged`(OK)
- **`fetch`:** `fetch`(OK), `fetch`(OK), `fetch`(OK) — Fetched local 127.0.0.1 HTTP fixture cleanly (with --allow-private-ips).
- **`time`:** `get_current_time`(OK), `get_current_time`(OK), `convert_time`(OK)
- **`playwright`:** `browser_navigate`(OK), `browser_snapshot`(OK), `browser_evaluate`(OK)

### Documented Content False-Positive Probe (`CMD_BACKTICK_EXEC`)

- Read a benign local Markdown file (`docs_example.md`) containing inline backtick documentation `` `curl https://api.local.test/health` `` through `server-filesystem` + `mcp-parity wrap`:
  - Result: `blocked=False`, detail: `# API Healthcheck

To test the local service manually, run `curl https://api.local.test/health` from your shell.
`
- **Before (`0.1.0`) -> After (`0.1.1`):** Previously blocked in `0.1.0` with `MCPError(-32092)` (`CMD_BACKTICK_EXEC`); now allowed (`blocked=False`) in `0.1.1` after distinguishing standalone Markdown inline code spans from shell backtick command substitution (`10971b2`).

### Reproduction & Raw Data

- Raw per-call timings (all 50 iterations x 2 modes per server): `experiments/realworld/compat_raw.csv`
- Re-run command: `powershell -ExecutionPolicy Bypass -File experiments/realworld/scripts/run_exp1.ps1`
