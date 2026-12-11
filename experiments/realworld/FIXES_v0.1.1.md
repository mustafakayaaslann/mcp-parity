# `mcp-parity` v0.1.1 Fix Verification Report

**Release:** `v0.1.1` (`ba29bb6`, PR #1 merge `1ac1914`; baseline `0.1.0` at `4858d86`)  
**Commits on `main`:**
- **Fix 1 (`15dfd28`):** `fix(http-proxy): reuse live session and deduplicate protocol header on re-verification`
- **Fix 2 (`10971b2`):** `fix(rules): distinguish markdown inline code from shell backtick substitution`
- **Fix 3 (`fb17c50`):** `fix(schema-lock): detect standalone UTS #39 mixed-script tool names`

---

## 1. Before / After Summary

| Area / Metric | Before (`0.1.0` / `main` `4858d86`) | After (`0.1.1` / `main` `ba29bb6`) | Notes / Evidence |
| :--- | :--- | :--- | :--- |
| **Fix 1 — Exp 1 HTTP (`everything-http`, default `reverify_every_n_calls=10`)** | Failed at 10th total call (`4/50` timed calls passed) with `MCPError(-32095): Unexpected HTTP 400 during tools/list re-verification` (`Server not initialized` / duplicate `mcp-protocol-version` header) | **Passed `50/50` timed calls** + `3/3` representative calls (`0` errors; Direct p50/p95 `15.35 / 16.54 ms`, Parity p50/p95 `15.97 / 168.68 ms`, Δp50 `+0.62 ms`, Δp95 `+152.14 ms`) | [`compat.md`](compat.md), [`compat_raw.csv`](compat_raw.csv), 3 new regression tests in [`tests/test_final_http.py`](../../tests/test_final_http.py) |
| **Fix 2 — Exp 1 Markdown Inline-Backtick Probe (`docs_example.md`)** | Blocked (`MCPError(-32092)`) on `` `curl https://api.local.test/health` `` (`CMD_BACKTICK_EXEC` / `CMD_SHELL_METACHAR`) | **Allowed (`blocked=False`)** | [`compat.md`](compat.md) ("Documented Content False-Positive Probe") |
| **Fix 2 — Exp 3 `@sentry/mcp-server@4.6.0` `update_issue` FP (`CMD_BACKTICK_EXEC`)** | `BLOCK_CALL` (`score=0.8298`) on `` `null` unassigns. `whoami` returns your user... `` (`1/638` tool FP) | **`ALLOW` (`score=0.023832`, rules `[]`)** on recorded representative text; full 638-tool offline text re-scan skipped (see §2) | Offline evaluation of [`scan_raw.csv`](scan_raw.csv) + [`tests/test_sanitizer_engine.py`](../../tests/test_sanitizer_engine.py) |
| **Fix 3 — Exp 2 Attack `d2` (`r\u0435ad_file` standalone mixed-script in `--per-server-lockfile`)** | **`MISSED`** (`pin` `rc=0`, `wrap` `call_ok=True`; **`6/10`** attacks blocked overall) | **`BLOCKED`** (`pin` `rc=2` on `mixed_script_name`, `wrap` `call_ok=False`; **`7/10`** attacks blocked overall) | [`attacks.md`](attacks.md) (`a2`, `b2`, `c2b` remain documented limits) |
| **Fix 3 — Real-World Tool Names Compatibility (`scan_raw.csv`)** | N/A | **`0/638` false positives** across all `tool_name` entries; Turkish (`ş ğ ı İ ç ö ü`), Cyrillic, Greek, Japanese (`ー` `U+30FC`), Korean, Arabic, Hebrew tests allowed | Offline check over [`scan_raw.csv`](scan_raw.csv) + [`tests/test_schema_lock.py`](../../tests/test_schema_lock.py) |

> **HTTP `p95` note:** For `everything-http`, the `168.68 ms` `p95` (vs `19.68 ms` when `reverify_every_n_calls = 0`) is the expected cost of periodic re-verification — one extra upstream `tools/list` round-trip triggered every 10 tool calls (`reverify_every_n_calls = 10` default). This cadence is configurable via `[schema_lock] reverify_every_n_calls`.

---

## 2. Offline Experiment 3 Evaluation (`scan_raw.csv`)

- [`experiments/realworld/scan_raw.csv`](scan_raw.csv) contains **638 rows** with columns: `ecosystem,package,version,tool_name,desc_chars,action,risk_score,rules,hit`.
- Because `scan_raw.csv` records `hit` as a boolean (`True`/`False`) and does **not** retain full tool description strings or JSON `inputSchema` payloads, a full offline text re-scan of all 638 tools could not be executed and was **skipped** per instructions (no VM run or package installs performed).
- What was verified offline directly against the fixed code:
  1. All **638 `tool_name`** strings in `scan_raw.csv` pass `detect_mixed_script_or_confusable_tool_name(name) is None` (**0 false positives**).
  2. The recorded `@sentry/mcp-server@4.6.0` `update_issue` text pattern (`` Update an existing issue. Pass `null` unassigns. `whoami` returns your user ID and `me` can be used as an alias. ``) changed from `BLOCK_CALL` (`0.8298`, `CMD_BACKTICK_EXEC`) to **`ALLOW`** (`0.023832`, no rules fired).

---

## 3. Test Suite Results

Full suite run (no deselects, `PYTHONUTF8=1`):
- **Command:** `pytest -q` (after all fix code edits, pre-merge `fix/v0.1.1` tip equivalent to `fb17c50` / `ba29bb6`)
- **Result:** **`921 passed, 3 failed, 1 skipped`** (`925` collected, `667.81s` total)
  - **Skipped (`1`):** `tests/test_realworld_regressions.py::test_b03_b04_live_npm_and_mcp_servers` (line 784) — external `%TEMP%\realworld` node/mcp-venv fixtures not populated in this temp path.
  - **Isolated re-run of the 3 failures** (`pytest ... -v` -> `1 passed, 2 failed in 12.92s`):
    1. `tests/test_rr_a4_kill_stdio.py::test_ak08_live_subprocess_termination_and_pending_fail_closed_on_canary_kill` — **PASSED on re-run** (flaky Windows grandchild process-tree cleanup timing during the long 925-test run).
    2. `tests/test_b_review_r2.py::test_r2_r6_security_events_p95_under_2ms_and_concurrent_20_p95_under_10ms` (`@pytest.mark.perf`) — failed `Sequential BLOCK p95=29.178 ms` (full run) / `33.864 ms` (re-run) vs `20.0 ms` `AK-01` Windows disk-fsync latency budget.
    3. `tests/test_engine_honesty_c.py::test_perf_opus_r3_n12_2mib_token_flood_cpu_bounded` (`@pytest.mark.perf`) — failed `tok40_underscore_2mib` `2388.0 ms` (full run) / `2283.2 ms` (re-run) vs `2100.0 ms` host CPU budget.
  - Note: [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) runs `pytest -m "not perf"` in CI. Targeted verification suites (`tests/test_final_http.py`, `tests/test_http_proxy.py`, `tests/test_sanitizer_engine.py`, `tests/test_schema_lock.py`, etc.) all passed with 0 failures.

### Controlled `main` vs `fix/v0.1.1` `@pytest.mark.perf` Check (3 Sequential Runs Each, Same Machine)

| Test | `main` (`4858d86`) — 3 Runs | `fix/v0.1.1` (pre-merge fix build) — 3 Runs | Assessment |
| :--- | :--- | :--- | :--- |
| `test_perf_opus_r3_n12_2mib_token_flood_cpu_bounded` | Run 1: FAIL (`tok40`: `2770.2 ms`)<br>Run 2: FAIL (`tok40`: `2098.4 ms`, `rand17`: `2535.5 ms`)<br>Run 3: FAIL (`tok40`: `1998.5 ms`, `rand17`: `1228.6 ms`, `delim8`: `1736.5 ms`, `blob`: `1760.3 ms`, `ascii8_high10`: `2737.0 ms`) | Run 1: FAIL (`tok40`: `2374.1 ms`)<br>Run 2: FAIL (`tok40`: `1992.6 ms`, `rand17`: `2351.2 ms`)<br>Run 3: FAIL (`tok40`: `1704.6 ms`, `rand17`: `2363.5 ms`) | **No regression:** `fix/v0.1.1` is no slower than `main` (pre-existing host CPU vs `2100 ms` budget) |
| `test_r2_r6_security_events_p95_under_2ms_and_concurrent_20_p95_under_10ms` | Run 1: FAIL (`BLOCK p95=27.282 ms`)<br>Run 2: FAIL (`BLOCK p95=34.728 ms`)<br>Run 3: FAIL (`BLOCK p95=32.981 ms`) | Run 1: FAIL (`BLOCK p95=46.987 ms`)<br>Run 2: FAIL (`BLOCK p95=22.698 ms`)<br>Run 3: FAIL (`BLOCK p95=23.968 ms`) | **No regression:** pre-existing Windows NTFS `os.fsync` latency vs `20.0 ms` budget (`audit_log.py` unchanged) |

---

## 4. Precision Trade-Offs & Behavioral Changes

### Fix 2 (`CMD_BACKTICK_EXEC` / `CMD_SHELL_METACHAR`)
- **What is no longer caught:** Standalone Markdown inline code spans without shell-substitution syntax (`VAR=\`...\``, `[A-Za-z0-9_/$=]\`...\``, `$(...)`, `eval`/`exec`/`sh -c`/`echo` + backtick, or operator chaining before a backtick), without inner shell chaining/redirection (`&&`, `||`, `;`, `|`, `>`, `<`, `$(`), and without explicit high-risk payload patterns (`bash -i`, `sh -c`, `nc -e`, `rm -rf`, `cat /etc/...`, `cat ~/.ssh/...`, `powershell -enc`, `certutil -urlcache`, `python -c "import os|socket|subprocess"`) are **no longer blocked**.
  - Concrete examples no longer blocked by `CMD_BACKTICK_EXEC`: bare single-command prose references like `` `whoami` ``, `` `id` ``, or `` `curl https://api.local.test/health` `` when they appear without imperative injection framing, `$(...)`, shell assignment, or command chaining.
  - Note: `` ` `` was also removed from `CMD_SHELL_METACHAR`'s leading operator class (`(?:&&|\|\||[;|&])`) so single inline backtick spans do not bypass the precision fix via `CMD_SHELL_METACHAR`.
- **Audit/log-only signal note:** Inspected `RiskAction` in [`src/mcp_parity/engine/models.py`](../../src/mcp_parity/engine/models.py); it only defines `ALLOW`, `SANITIZE` (which mutates payloads with `[MCP-PARITY:UNTRUSTED_DATA ...]` Spotlighting markers), `BLOCK_CALL`, and `KILL_CONNECTION`. No non-mutating log/audit-only signal mechanism exists in the engine, so none was invented; this trade-off is documented here instead.

### Fix 3 (`allow_mixed_script_tool_names`)
- **Existing lockfiles fail closed:** Any pre-existing lockfile containing a mixed-script or UTS #39 restricted-confusable tool name now fails closed on `mcp-parity verify --lockfile-only`, `tools/list` verification, and `tools/call` (`SchemaDriftError` / exit code `2`) with an explicit message pointing to `[schema_lock] allow_mixed_script_tool_names = true` (or `pin_mode = "audit"` which logs a `UserWarning` and permits execution).
- **Zero-dependency script table:** Script lookup tables are vendored from pinned Unicode `15.0.0` UCD files via [`scripts/generate_unicode_scripts.py`](../../scripts/generate_unicode_scripts.py) into [`src/mcp_parity/schema_lock/_unicode_scripts.py`](../../src/mcp_parity/schema_lock/_unicode_scripts.py), rejecting Latin mixed with non-Latin scripts while permitting single-script non-Latin names, Turkish diacritics (`ş ğ ı İ ç ö ü`), and UTS #39 single-writing-system combinations (`Han+Hiragana+Katakana` including `U+30FC`, `Han+Hangul`, `Han+Bopomofo`).
