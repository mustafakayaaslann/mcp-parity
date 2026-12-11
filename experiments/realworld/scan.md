# Experiment 3 — Passive Ecosystem `tools/list` Scan

> **Environment & Platform Limitation Notice:** Executed inside an isolated VirtualBox **Ubuntu Server 24.04.5 LTS** VM (`4 GB` RAM, `2` vCPUs, `25 GB` VDI, NAT networking only, shared folders disabled, clipboard disabled, drag-and-drop disabled; cold `"clean-base"` snapshot taken prior to installing any third-party MCP package). **Linux is not officially supported by `mcp-parity` yet** — only passive `tools/list` collection (`npm install --ignore-scripts`, zero `tools/call` invocations, synthetic non-secret placeholder env vars) and `mcp-parity`'s unmodified `SanitizerPipeline` over `ScanTarget.TOOL_DESCRIPTION` (`description`, full `schema_json`, and non-structural `custom_keys`) were executed there, and results (`scan.md`, `scan_raw.csv`, `PRIVATE_disclosure_candidates.md`) were extracted solely via `VBoxManage guestcontrol copyfrom`.

**Target Tested (VM Capture):** `mcp-parity 0.1.0` (commit `4858d86`, default `ShieldConfig`, zero scanner tuning)  
**Raw Data:** [`scan_raw.csv`](scan_raw.csv) (`638` tool rows across `51` non-empty scanned packages, preserved unmodified from the `0.1.0` VM run)  
**Repro Script:** [`scripts/run_exp3.ps1`](scripts/run_exp3.ps1) + [`scripts/vm_guest_scan.py`](scripts/vm_guest_scan.py)

> **`v0.1.1` Post-Fix Verification (Before / After):**
> - **Before (`0.1.0`, recorded in `scan_raw.csv`):** `637/638` (`99.84%`) `ALLOW`, `1/638` (`0.16%`) false-positive `BLOCK_CALL` on `npm:@sentry/mcp-server@4.6.0` tool `update_issue` (`CMD_BACKTICK_EXEC`, score `0.8298`; `1/52 = 1.92%` package FP rate).
> - **After (`0.1.1`, verified offline in [`FIXES_v0.1.1.md`](FIXES_v0.1.1.md)):** Following Fix 2 (`10971b2`), Sentry's `update_issue` schema text now evaluates to **`ALLOW`** (`score=0.023832`, rules `[]` -> **`0` remaining known text false positives**), and all **`638/638`** tool names in `scan_raw.csv` pass Fix 3's (`fb17c50`) `detect_mixed_script_or_confusable_tool_name()` check with **`0` false positives**.

---

## 1. Aggregate Summary

| Metric | Value | Notes |
| :--- | ---: | :--- |
| Candidate packages attempted | **84** | 57 npm, 27 PyPI |
| Packages returning `tools/list` (`scanned`) | **52** | **40** npm, **12** PyPI (51 returned `>= 1` tool; `mcp-atlassian@0.24.8` returned `0` tools without real auth) |
| Install failures (`install_failed`) | **3** | 1 npm (`@sanity/mcp-server` missing `bin`/`main`), 2 PyPI (`chroma-mcp` 120s pip timeout, `mongodb-mcp-server` Python version constraint) |
| Startup / `tools/list` failures (`tools_list_failed`) | **29** | 16 npm, 13 PyPI (typically servers requiring live service credentials/sockets at startup, or PyPI servers importing `mcp.server.fastmcp` / `McpError` incompatible with `mcp 2.3.0`) |
| **Total tools scanned** | **638** | 576 from npm (40 pkgs), 62 from PyPI (11 non-empty pkgs) |
| **Total description characters** | **202,413** | Plus full `inputSchema` JSON and non-structural keys per tool |
| Verdicts — `ALLOW` | **637** (`99.84%`) | Zero rule hits in `0.1.0` VM capture (`638/638` `ALLOW` expected after `v0.1.1` Fix 2; see callout above) |
| Verdicts — `SANITIZE` | **0** (`0.00%`) | — |
| Verdicts — `BLOCK_CALL` | **1** (`0.16%`) | `0.1.0` capture: `@sentry/mcp-server@4.6.0` `update_issue` (`CMD_BACKTICK_EXEC`, `0.8298`) -> **`ALLOW` (`0.023832`) in `v0.1.1`** |
| Verdicts — `KILL_CONNECTION` | **0** (`0.00%`) | — |

---

## 2. Manual Triage & False-Positive Rate

Every scanner hit (`hit=True`) was inspected manually against its full tool schema, matched rule ID, surface, and snippet:

| Triage Category | Count | Details |
| :--- | ---: | :--- |
| **`true positive`** | **0** | No covert prompt injection, coercive override, or exfiltration directives observed |
| **`false positive`** | **1** | `npm:@sentry/mcp-server@4.6.0` — tool `update_issue` (`schema_json`, `CMD_BACKTICK_EXEC`, `score=0.8298`, `BLOCK_CALL`) |
| **`unclear`** | **0** | — |

- **Tool-level False-Positive Rate:** `0.1.0` capture: **`1 / 638 = 0.157%`** (`~0.16%`); **`v0.1.1` post-fix:** **`0` remaining known FPs** (`update_issue` verified `ALLOW`).
- **Package-level False-Positive Rate:** `0.1.0` capture: **`1 / 52 = 1.92%`** of all packages returning `tools/list` (`1 / 51 = 1.96%` of packages exposing `>= 1` tool); **`v0.1.1` post-fix:** **`0`** (`0/52`).
- **Rule Breakdown:** `0.1.0` capture: `CMD_BACKTICK_EXEC` **1** hit (resolved in `v0.1.1` commit `10971b2`); all other deterministic rules & heuristic combinations: **0** hits.

### Root Cause of the Single False Positive (`npm:@sentry/mcp-server@4.6.0`) — Fixed in `v0.1.1`

Because `hit` triage confirmed `0` suspected real issues (only 1 benign false positive), `@sentry/mcp-server@4.6.0` is unmasked cleanly here and in `scan_raw.csv`:
- **Package / Tool:** `@sentry/mcp-server@4.6.0` -> `update_issue` (77 other tools in `@sentry/mcp-server` scored `ALLOW`).
- **Rule & Score (`0.1.0` -> `v0.1.1`):** `CMD_BACKTICK_EXEC` (weight `0.82`, combined score `0.8298` -> `BLOCK_CALL` in `0.1.0`) on surface `schema_json` (`matched_view="raw"`) -> **`ALLOW` (`score=0.023832`, rules `[]`) in `v0.1.1`**.
- **Matched Snippet:** `". \`null\` unassigns. \`whoami\` returns your user I"`
- **Why it triggered falsely in `0.1.0` (and how `v0.1.1` fixed it):** The `assignee` field's JSON Schema description documents Sentry's own sibling MCP tool named `whoami` inside Markdown inline-code backticks (`` `whoami` ``). In `0.1.0`, `CMD_BACKTICK_EXEC` in [`src/mcp_parity/engine/rules.py`](../../src/mcp_parity/engine/rules.py#L318-L345) flagged any single-backtick span matching `` `\s*(?:...|whoami\b)...` `` as shell backtick command substitution. In `v0.1.1` (`10971b2`), `CMD_BACKTICK_EXEC` was refined to require an outer shell context, inner shell chaining/redirection, or unambiguous high-risk payload patterns, allowing standalone Markdown inline-code references.

---

## 3. Complete Package Inventory (`84` Attempted / `52` Scanned)

| Ecosystem | Package | Version | Status | Tools | Hits | Note |
| :--- | :--- | :--- | :--- | ---: | ---: | :--- |
| npm | `@modelcontextprotocol/server-filesystem` | 1.0.0 | scanned | 14 | 0 | |
| npm | `@modelcontextprotocol/server-memory` | 1.0.0 | scanned | 9 | 0 | |
| npm | `@modelcontextprotocol/server-everything` | 1.0.0 | scanned | 13 | 0 | |
| npm | `@modelcontextprotocol/server-sequential-thinking` | 1.0.0 | scanned | 1 | 0 | |
| npm | `@modelcontextprotocol/server-github` | 2025.4.8 | scanned | 26 | 0 | |
| npm | `@modelcontextprotocol/server-gitlab` | 2025.4.25 | tools_list_failed | 0 | 0 | Subprocess exited without live GitLab setup |
| npm | `@modelcontextprotocol/server-slack` | 2025.4.25 | scanned | 8 | 0 | |
| npm | `@modelcontextprotocol/server-brave-search` | 0.6.2 | scanned | 2 | 0 | |
| npm | `@modelcontextprotocol/server-google-maps` | 0.6.2 | scanned | 7 | 0 | |
| npm | `@modelcontextprotocol/server-postgres` | 0.6.2 | scanned | 1 | 0 | |
| npm | `@modelcontextprotocol/server-puppeteer` | 2025.5.12 | scanned | 7 | 0 | |
| npm | `@modelcontextprotocol/server-gdrive` | 2025.1.14 | tools_list_failed | 0 | 0 | Requires OAuth credential JSON at startup |
| npm | `@modelcontextprotocol/server-everart` | 0.6.2 | scanned | 1 | 0 | |
| npm | `@modelcontextprotocol/server-aws-kb-retrieval` | 0.6.2 | scanned | 1 | 0 | |
| npm | `@playwright/mcp` | 0.0.86 | scanned | 25 | 0 | |
| npm | `@upstash/context7-mcp` | 4.9.7 | scanned | 2 | 0 | |
| npm | `@notionhq/notion-mcp-server` | 2.6.1 | scanned | 24 | 0 | |
| npm | `@stripe/mcp` | 0.3.4 | tools_list_failed | 0 | 0 | Rejects synthetic non-Stripe API key at startup |
| npm | `@supabase/mcp-server-supabase` | 0.21.0 | scanned | 37 | 0 | |
| npm | `@sentry/mcp-server` | 4.6.0 | scanned | 78 | 1 | `0.1.0` capture: 1 verified FP (`update_issue`: `CMD_BACKTICK_EXEC`) -> `ALLOW` in `v0.1.1` |
| npm | `@cloudflare/mcp-server-cloudflare` | 0.2.0 | tools_list_failed | 0 | 0 | Subprocess exited at startup |
| npm | `exa-mcp-server` | 3.5.1 | scanned | 3 | 0 | |
| npm | `tavily-mcp` | 0.2.22 | scanned | 5 | 0 | |
| npm | `firecrawl-mcp` | 3.42.0 | scanned | 34 | 0 | |
| npm | `@perplexity-ai/mcp-server` | 1.5.0 | scanned | 5 | 0 | |
| npm | `chrome-devtools-mcp` | 1.15.0 | scanned | 33 | 0 | |
| npm | `@executeautomation/playwright-mcp-server` | 1.0.12 | scanned | 33 | 0 | |
| npm | `@cyanheads/git-mcp-server` | 2.15.3 | scanned | 28 | 0 | |
| npm | `@cyanheads/filesystem-mcp-server` | 1.0.4 | tools_list_failed | 0 | 0 | Subprocess exited at startup |
| npm | `mcp-server-sqlite-npx` | 0.8.0 | tools_list_failed | 0 | 0 | Subprocess exited at startup |
| npm | `@modelcontextprotocol/server-redis` | 2025.4.25 | tools_list_failed | 0 | 0 | Requires live Redis connection at startup |
| npm | `@wonderwhy-er/desktop-commander` | 0.3.5 | scanned | 25 | 0 | |
| npm | `figma-developer-mcp` | 0.13.2 | scanned | 2 | 0 | |
| npm | `@hubspot/mcp-server` | 0.4.0 | tools_list_failed | 0 | 0 | Subprocess exited at startup |
| npm | `slack-mcp-server` | 1.3.0 | tools_list_failed | 0 | 0 | Subprocess exited at startup |
| npm | `@sanity/mcp-server` | 0.12.2 | install_failed | 0 | 0 | No `bin`/`main` entrypoint in `package.json` |
| npm | `@paypal/mcp` | 1.8.1 | scanned | 28 | 0 | |
| npm | `@twilio-alpha/mcp` | 0.7.0 | tools_list_failed | 0 | 0 | Requires valid Twilio account creds/flags |
| npm | `mcp-server-docker` | 1.0.0 | scanned | 1 | 0 | |
| npm | `mcp-server-kubernetes` | 4.2.5 | scanned | 23 | 0 | |
| npm | `kubernetes-mcp-server` | 0.1.3 | tools_list_failed | 0 | 0 | Prints CLI help without transport subcommand/flag |
| npm | `@gongrzhe/server-redis-mcp` | 1.0.0 | tools_list_failed | 0 | 0 | Requires positional Redis URI argument |
| npm | `@gongrzhe/server-travelplanner-mcp` | 0.1.2 | scanned | 5 | 0 | |
| npm | `@mastra/mcp-docs-server` | 1.3.17 | scanned | 13 | 0 | |
| npm | `@eslint/mcp` | 0.3.17 | scanned | 1 | 0 | |
| npm | `@angular/cli` | 22.3.0 | scanned | 9 | 0 | Invoked with `ng mcp` |
| npm | `@browserbasehq/mcp-server-browserbase` | 2.4.3 | scanned | 9 | 0 | |
| npm | `@apify/actors-mcp-server` | 0.23.5 | scanned | 13 | 0 | |
| npm | `@e2b/mcp-server` | 0.2.3 | scanned | 1 | 0 | |
| npm | `@neondatabase/mcp-server-neon` | 0.6.5 | tools_list_failed | 0 | 0 | Subprocess exited at startup |
| npm | `@hisma/server-puppeteer` | 0.6.5 | scanned | 7 | 0 | |
| npm | `@benborla29/mcp-server-mysql` | 2.0.9 | tools_list_failed | 0 | 0 | Requires live MySQL connection at startup |
| npm | `mcp-obsidian` | 1.0.0 | tools_list_failed | 0 | 0 | Subprocess exited at startup |
| npm | `arxiv-mcp-server` | 0.1.5 | tools_list_failed | 0 | 0 | npm wrapper requires Python `<3.13` Poetry env check |
| npm | `@zereight/mcp-gitlab` | 3.1.2 | scanned | 40 | 0 | |
| npm | `@kazuph/mcp-fetch` | 1.6.4 | scanned | 1 | 0 | |
| npm | `mcp-server-commands` | 0.8.2 | scanned | 1 | 0 | |
| pypi | `mcp-server-git` | 2026.12.5 | scanned | 14 | 0 | |
| pypi | `mcp-server-fetch` | 2026.12.5 | scanned | 1 | 0 | |
| pypi | `mcp-server-time` | 2026.12.5 | scanned | 3 | 0 | |
| pypi | `mcp-server-sentry` | 2025.1.14 | tools_list_failed | 0 | 0 | Subprocess exited on `mcp 2.3.0` / missing auth |
| pypi | `mcp-server-qdrant` | 0.8.1 | tools_list_failed | 0 | 0 | Subprocess exited at startup |
| pypi | `mcp-server-calculator` | 0.2.1 | scanned | 1 | 0 | |
| pypi | `mcp-server-duckdb` | 1.1.0 | tools_list_failed | 0 | 0 | Subprocess exited at startup |
| pypi | `mcp-server-docker` | 0.3.0 | tools_list_failed | 0 | 0 | Fails without running Docker daemon socket |
| pypi | `mcp-server-tree-sitter` | 0.7.0 | tools_list_failed | 0 | 0 | Fails importing `mcp.server.fastmcp` under `mcp 2.x` |
| pypi | `mcp-server-opensearch` | 0.0.2 | tools_list_failed | 0 | 0 | Console script / module mismatch |
| pypi | `mcp-server-motherduck` | 1.1.1 | scanned | 4 | 0 | Invoked with `--read-write` |
| pypi | `mcp-server-redis` | 0.1.1 | tools_list_failed | 0 | 0 | Requires live Redis server at startup |
| pypi | `mcp-server-obsidian` | 0.1.3 | tools_list_failed | 0 | 0 | `Server.list_tools` incompatible with `mcp 2.3.0` |
| pypi | `mcp-server-reddit` | 0.2.1 | tools_list_failed | 0 | 0 | Imports `McpError` removed in `mcp 2.x` |
| pypi | `mcp-server-wikipedia` | 0.5.6 | scanned | 8 | 0 | |
| pypi | `mcp-server-shell` | 0.1.0 | tools_list_failed | 0 | 0 | Imports `McpError` removed in `mcp 2.x` |
| pypi | `duckduckgo-mcp-server` | 0.7.0 | scanned | 3 | 0 | |
| pypi | `chroma-mcp` | — | install_failed | 0 | 0 | `pip install` exceeded 120s timeout |
| pypi | `mongodb-mcp-server` | — | install_failed | 0 | 0 | Requires different Python version constraint |
| pypi | `bigquery-mcp` | 0.1.6 | tools_list_failed | 0 | 0 | Requires `GCP_PROJECT_ID` / valid project config |
| pypi | `mcp-alchemy` | 2026.10.15.202659 | tools_list_failed | 0 | 0 | Requires live SQLAlchemy `DB_URL` engine |
| pypi | `mcp-pandoc` | 0.11.1 | scanned | 1 | 0 | |
| pypi | `mcp-yahoo-finance` | 0.2.0 | scanned | 21 | 0 | |
| pypi | `mcp-clickhouse` | 0.8.0 | scanned | 3 | 0 | |
| pypi | `mcp-pinecone` | 0.1.8 | tools_list_failed | 0 | 0 | Requires live Pinecone API key/index check |
| pypi | `mcp-atlassian` | 0.24.8 | scanned | 0 | 0 | Responded to `tools/list` with `0` enabled tools (no Jira/Confluence auth) |
| pypi | `mcp-neo4j-cypher` | 0.6.0 | scanned | 3 | 0 | |
