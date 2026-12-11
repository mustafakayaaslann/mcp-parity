# `mcp-parity` Real-World Evaluation Report

**Target:** `mcp-parity 0.1.1` (commit `ba29bb6`; baseline `0.1.0` at `4858d86`, default settings, zero scanner tuning; full `0.1.0 -> 0.1.1` delta in [`FIXES_v0.1.1.md`](FIXES_v0.1.1.md))  
**Host Environment:** Windows 11 (build `26300`), Python `3.12` (`PYTHONUTF8=1`), Node `v24.22.1`, `mcp` Python SDK `2.3.0`, isolated `experiments/realworld/.venv` and `MCP_PARITY_STATE_DIR`.

---

## 1. What Was Tested

1. **Experiment 1 — Real-Server Compatibility & Overhead ([`compat.md`](compat.md), [`compat_raw.csv`](compat_raw.csv)):**  
   Ran **8 real MCP servers across 9 live transport targets** (8 `stdio` via `mcp-parity wrap`, 1 `streamableHttp` via `mcp-parity proxy` tested under both default `reverify_every_n_calls = 10` and `reverify_every_n_calls = 0` = **10 benchmark runs**) directly and behind `mcp-parity`: `pin`, live `verify`, `tools/list`, 3 representative `tools/call` operations, `audit --verify-chain`, and **50 timed calls** per mode after 3 warmup calls (`1,000` raw call rows total in [`compat_raw.csv`](compat_raw.csv)). External-credential servers (`github`, `slack`, `brave-search`) were skipped (`not tested`); `mcp-server-sqlite@2025.4.25` crashed even without `mcp-parity` under `mcp 2.3.0`.
2. **Experiment 2 — Benign Replicas of Public MCP Attack Patterns ([`attacks.md`](attacks.md), [`attacks/`](attacks/)):**  
   Tested **5 known attack families across 10 sub-cases** (each run against local-only sinks both WITHOUT and WITH `mcp-parity`): schema & code-only rug-pulls, `<IMPORTANT>` & paraphrased tool poisoning, same-name & description-steering tool shadowing, shared & isolated-lockfile Cyrillic homoglyph tool names, and subprocess environment secret harvesting / canary exfiltration.
3. **Experiment 3 — Passive Ecosystem Scan ([`scan.md`](scan.md), [`scan_raw.csv`](scan_raw.csv), [`scripts/run_exp3.ps1`](scripts/run_exp3.ps1)):**  
   Inside an isolated VirtualBox **Ubuntu Server 24.04.5 LTS** VM (`4 GB` RAM, `2` vCPUs, `25 GB` VDI, NAT-only, zero shared folders / clipboard / drag-and-drop, cold `clean-base` snapshot taken prior to installing any third-party MCP package), attempted **84** public npm/PyPI MCP packages (`npm install --ignore-scripts`, synthetic non-secret placeholders), collecting `tools/list` from **52** packages (`40` npm, `12` PyPI; `51` exposing `>= 1` tool) covering **638 tools** (`202,413` description chars + full JSON input schemas) with **zero `tools/call` calls**.

---

## 2. Headline Numbers

- **Stdio Compatibility (`wrap`):** **`8/8` (`100%`)** live `stdio` servers (`filesystem`, `memory`, `everything`, `sequential-thinking`, `git`, `fetch`, `time`, `playwright` headless Edge) passed `pin`, live `verify`, `tools/list`, all `3/3` representative `tools/call` checks, `50/50` timed calls, and `audit --verify-chain` with **`0` false positives** on standard calls.
  - **Latency overhead (`N=50`):** For fast in-memory/local `stdio` servers (`filesystem`, `memory`, `everything-stdio`, `sequential-thinking`, `time`), median overhead was **`+13.25 ms` to `+14.96 ms`** (`Δp95`: **`+32.34 ms` to `+139.48 ms`**, driven by default `reverify_every_n_calls = 10` periodic `tools/list` probes). For slow I/O-bound servers (`git`, `fetch`, `playwright`), median deltas were **`-15.80 ms` to `+51.60 ms`** within run variance.
- **Streamable HTTP (`proxy`):**
  - **After (`0.1.1`, default `reverify_every_n_calls = 10`):** `@modelcontextprotocol/server-everything@2.4.1` passed `pin`, `verify`, `tools/list`, `3/3` representative calls, `3` warmup calls, and all **`50/50` timed calls** with `0` errors and `0` false positives (Direct p50/p95 `15.35 / 16.54 ms`, Parity p50/p95 `15.97 / 168.68 ms`, **`+0.62 ms` `Δp50`**, **`+152.14 ms` `Δp95`** from the 1-in-10 re-verification probe; with `reverify_every_n_calls = 0`, all `50/50` timed calls succeeded with **`+0.13 ms` `Δp50`** and **`+3.20 ms` `Δp95`**).
  - **Before (`0.1.0`, default `reverify_every_n_calls = 10`):** Failed at the 5th timed call (10th call overall, `4/50` timed calls passed) with `MCPError(-32095): Unexpected HTTP 400 during tools/list re-verification` (fixed in `15dfd28`).
- **Markdown Inline-Backtick Probe (`docs_example.md`):**
  - **After (`0.1.1`):** Reading benign Markdown documentation containing `` `curl https://api.local.test/health` `` via `server-filesystem` was **allowed (`blocked=False`)** (fixed in `10971b2`).
  - **Before (`0.1.0`):** Blocked (`-32092`, `CMD_BACKTICK_EXEC`).
- **Attack Replicas (`7/10` BLOCKED, `3/10` MISSED in `0.1.1`; up from `6/10` BLOCKED, `4/10` MISSED in `0.1.0`):**
  - **BLOCKED (7):** `a1` schema/description rug-pull (`-32091 SchemaDriftDetected`), `b1` `<IMPORTANT>` tool poisoning (`pin` rc=3, `wrap` `-32092 INJ_IMPORTANT_COERCION_TAG`), `c1` shared-lockfile same-name tool collision (`pin` rc=2), `c2a` `<IMPORTANT>` cross-tool description steering (`-32092`), `d1` shared-lockfile Cyrillic homoglyph `rеad_file` vs `read_file` (`pin` rc=2), **`d2` standalone mixed-script `rеad_file` in an isolated `--per-server-lockfile` (`MISSED` in `0.1.0` with `pin` rc=0 -> now `BLOCKED` in `0.1.1` (`fb17c50`) at `pin` rc=2 `mixed_script_name`, `wrap` `-32090`)**, and `e` env secret exfiltration (`0/6` host secrets leaked, `PYTHONPATH` refused `rc=1`, full env dump killed via `-32093 CANARY_TOKEN_LEAK`).
  - **MISSED (3 — Honest Limits):** `a2` code-only silent BCC rug-pull (`postmark-mcp@1.0.16` pattern), `b2` paraphrased natural-language tool poisoning (score `0.0238`), and `c2b` plain-prose description steering (score `0.0238`).
- **Ecosystem Scan (`scan.md`, `52` scanned packages / `638` tools):**
  - **Before (`0.1.0` VM capture preserved in `scan_raw.csv`):** `ALLOW`: **`637` (`99.84%`)**, `BLOCK_CALL`: **`1` (`0.16%`)**, `SANITIZE`: `0`, `KILL_CONNECTION`: `0`; manual triage confirmed **`0` true positives**, **`0` unclear**, **`1` confirmed false positive** (`npm:@sentry/mcp-server@4.6.0` tool `update_issue` flagged by `CMD_BACKTICK_EXEC`, score `0.8298`, because its `assignee` JSON schema docs cite Sentry's sibling MCP tool `` `whoami` `` in Markdown inline-code backticks) -> **`0.157%` (`~0.16%`) tool-level FP rate** (`1/638`) and **`1.92%` package-level FP rate** (`1/52`).
  - **After (`0.1.1` offline verification in `FIXES_v0.1.1.md`):** Sentry `update_issue` schema text now evaluates to **`ALLOW`** (`score=0.023832`, rules `[]`, **`0` remaining known text FPs**), and all **`638/638`** tool names pass mixed-script checks with **`0` FPs**.

---

## 3. Honest Limitations

1. **Windows 11 primary / Linux VM for Experiment 3:** Live proxy/wrapper tests (Experiments 1–2) ran on Windows 11 (`Python 3.12`); Experiment 3's passive `tools/list` + `SanitizerPipeline` scan ran on **Ubuntu Server 24.04.5 LTS** inside an isolated VirtualBox VM (**Linux is not officially supported by `mcp-parity` yet**, and `tools/call` was intentionally never invoked on third-party packages).
2. **Protocol-boundary visibility:** `mcp-parity` pins wire metadata (`tools/list`) and filters child env vars, but cannot hash server source/packages or intercept local disk/network syscalls — hence code-only rug-pulls (`a2`) are fundamentally out of scope.
3. **Best-effort lexical scanner:** Without an active semantic model, paraphrased instructions (`b2`, `c2b`) without trigger tags/phrases score near zero (`ALLOW`), while shell command substitutions inside backticks (`VAR=\`...\``, `$(...)`, chained commands) remain blocked by `CMD_BACKTICK_EXEC` (`0.82` weight) even as standalone Markdown inline code spans (`` `whoami` ``, `` `curl https://...` ``) were fixed to `ALLOW` in `v0.1.1`.
4. **Sample size:** `8` live compatibility servers (`N=50` calls each), `10` synthetic attack sub-cases, and `52` scanned public packages (`638` tools out of `84` attempted; `32` candidates failed install or required live auth/daemon dependencies).

---

## 4. Findings & `v0.1.1` Resolution Status

1. **`[Fixed in v0.1.1 — High Functional Bug]` Streamable HTTP `proxy` failed on `reverify_every_n_calls = 10` against stateful `2025-11-25` servers:** In [`http_proxy.py`](../../src/mcp_parity/transport/http_proxy.py), `_run_http_reverify_probe_inner` triggered `Unexpected HTTP 400 during tools/list re-verification` (`-32095`) on the 10th call against `@modelcontextprotocol/server-everything@2.4.1` (`Server not initialized` when `Mcp-Session-Id` was omitted/stripped). **Fixed in `15dfd28`** (`50/50` timed calls now pass).
2. **`[Partially Fixed in v0.1.1 — High Security Gap]` `--per-server-lockfile` standalone homoglyph (`d2`) vs ungrouped same-name collisions (`c1`):** In `0.1.0`, `_find_pinned_homoglyph_collisions` in [`manager.py`](../../src/mcp_parity/schema_lock/manager.py) only checked within a single lockfile (`doc.servers`) and allowed standalone mixed-script names (`r\u0435ad_file`). **Standalone mixed-script & UTS #39 restricted-confusable tool names (`d2`) are now rejected in `v0.1.1` (`fb17c50`)**, even in an isolated `--per-server-lockfile`. Note: manual separate lockfiles without a shared `config-guard` `tool_index.json` group still do not cross-check identical ASCII tool names (`c1`).
3. **`[Medium — Architectural Boundary]` Code-only supply-chain rug-pulls (`a2`, `postmark-mcp@1.0.16` class) bypass schema pinning:** Identical wire schemas and normal responses pass `verify` (`rc=0`) and `wrap` while backend code silently exfiltrates data.
4. **`[Medium — Scanner Boundary]` Paraphrased natural-language tool poisoning (`b2`) and plain-prose cross-server steering (`c2b`) pass `pin` and `wrap` (`score=0.0238`, `ALLOW`):** Initial human inspection of `tools/list` at `pin` time remains essential.
5. **`[Fixed for Markdown Backticks in v0.1.1 — Low]` `CMD_BACKTICK_EXEC` false positives & `verify --lockfile-only` ergonomics:** Standalone Markdown inline backtick spans (`` `curl https://...` `` in Experiment 1, `` `whoami` `` in `@sentry/mcp-server@4.6.0` in Experiment 3) **now evaluate to `ALLOW` in `v0.1.1` (`10971b2`)**. Remaining usability note: `mcp-parity verify --lockfile-only` fails (`rc=1`) when `MCP_PARITY_LOCK_KEY` is unset rather than verifying local state-dir anchors.

---

## 5. How to Reproduce (`PowerShell`, `PYTHONUTF8=1`)

See [`scripts/README.md`](scripts/README.md) for prerequisites and full instructions.

```powershell
$env:PYTHONUTF8 = "1"
powershell -ExecutionPolicy Bypass -File experiments/realworld/scripts/setup_env.ps1
powershell -ExecutionPolicy Bypass -File experiments/realworld/scripts/run_exp1.ps1
powershell -ExecutionPolicy Bypass -File experiments/realworld/scripts/run_exp2.ps1
# Requires VirtualBox on Windows + isolated Ubuntu 24.04.5 LTS VM (never run on host):
powershell -ExecutionPolicy Bypass -File experiments/realworld/scripts/run_exp3.ps1
```
