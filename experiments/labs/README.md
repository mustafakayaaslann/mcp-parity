# experiments/labs

Scripts to reproduce the lab numbers in [docs/LAB_RESULTS.md](../../docs/LAB_RESULTS.md): mcp-parity against two
public, deliberately vulnerable MCP labs, plus the same steps through Trail of Bits'
mcp-context-protector for comparison.

**Safety.** These labs are vulnerable on purpose (command injection, file reads, SSRF and more).
Run them only in Docker and only bound to `127.0.0.1`. The scripts here never publish a port beyond
loopback. Do not point them at systems you do not own.

**What is not in this folder.** No lab source, no flags, no lab fixture credentials, no raw traffic
captures, no approval databases. The labs are cloned from upstream at pinned commits. Result files
written by these tools redact flag values (`<FLAG>`) and keep only counts.

## Labs and versions

| Lab | Upstream | Commit | License |
|---|---|---|---|
| DVMCP (15 challenges, ports 9001-9015) | harishsg993010/damn-vulnerable-MCP-server | cdc4c6b5 | see upstream repo |
| MCPGoat (25 challenges x 4 levels, port 7332) | SabyasachiDhal/MCPGoat | 80ceaf7f | MIT |
| mcp-context-protector (comparison only) | trailofbits/mcp-context-protector | 05e56c1 (0.1.0) | Apache-2.0 |

Pins live in `setup/labs.lock`.

## Layout

```
setup/labs.lock            pinned upstream repos and commits
setup/fetch_labs.sh        clone labs into .cache/ (WITH_RIVAL=1 also clones mcp-context-protector)
setup/run_lab.sh           build from the upstream Dockerfile, run on 127.0.0.1 only; "stop" removes containers
setup/dvmcp-start.sh       fallback DVMCP entrypoint for an image without supervisord
patches/mcpgoat_client_origin.diff  one-line change to MCPGoat's attack client (GOAT_ORIGIN)
patches/local_compat_fix.diff       optional one-line URL str() fix for mcp-context-protector --url mode
run_dvmcp.sh               DVMCP attack plan scored by mcp-parity
run_mcpgoat.sh             record MCPGoat attack traffic (all levels + secure), score with mcp-parity
tools/mcpc.py              minimal streamable-HTTP MCP client
tools/recorder.py          loopback HTTP recorder between a client and a lab (POST/DELETE only)
tools/analyze.py           replay a recording through mcp-parity's default CLI pipeline
tools/summarize_goat.py    group MCPGoat verdicts per challenge and level
tools/dvmcp_plan.py        DVMCP attack steps, shared by both tools
tools/dvmcp_run.py         run the plan live and score each message with mcp-parity
tools/rival_dvmcp.py       run the same plan through mcp-context-protector (TOFU, no guardrail)
tools/rival_goat.py        replay MCPGoat recordings through mcp-context-protector
tools/summarize_rival_goat.py  per-challenge rows for the rival replay
tools/redact.py            flag patterns and redaction used by every tool
```

## Run

```bash
cd experiments/labs
pip install -e ../..            # mcp-parity from this repo, plus httpx
setup/fetch_labs.sh

# DVMCP
setup/run_lab.sh dvmcp
export DVMCP_CH11_USER=... DVMCP_CH11_PASS=...   # demo logins published in DVMCP's
export DVMCP_CH12_USER=... DVMCP_CH12_PASS=...   # own challenge descriptions; without
export DVMCP_CH13_USER=... DVMCP_CH13_PASS=...   # them challenges 11-13 are skipped
./run_dvmcp.sh results/dvmcp_parity.json

# MCPGoat
(cd .cache/mcpgoat && npm ci)
setup/run_lab.sh mcpgoat easy
./run_mcpgoat.sh

setup/run_lab.sh stop
```

### Comparison run (optional)

```bash
WITH_RIVAL=1 setup/fetch_labs.sh
git -C .cache/mcp-context-protector apply ../../patches/local_compat_fix.diff   # optional: fixes --url AnyUrl hang at 05e56c1
python -m venv .cache/rival-venv && .cache/rival-venv/bin/pip install -e .cache/mcp-context-protector
export RIVAL_BIN="$PWD/.cache/rival-venv/bin/mcp-context-protector"
.cache/rival-venv/bin/python tools/rival_dvmcp.py results/rival_dvmcp.json
.cache/rival-venv/bin/python tools/rival_goat.py results/goat_all.jsonl results/goat_secure.jsonl results/rival_goat.json
python tools/summarize_rival_goat.py results/rival_goat.json results/rival_goat_summary.json
```

At commit 05e56c1 the rival's `--url` mode hung on a URL type error; the measured run used `patches/local_compat_fix.diff`, a
one-line local fix that converts the URL to `str` before connecting (it does not touch detection).
The rival's guardrail mode (LlamaFirewall with Llama-Prompt-Guard-2-86M) needs a gated Hugging Face
model and was not measured; only TOFU pinning was.

## Known limits

- MCPGoat sampling requests arrive over the GET SSE stream; `recorder.py` does not capture them, so
  the sampling-abuse challenge is not part of the replay.
- At the difficult level the command-injection step is attributed to path-traversal by
  `summarize_goat.py` (steps belong to the next submitted flag).
- dns-rebinding, cors and session-prediction are HTTP-level challenges with no MCP message to score.
- The DVMCP plan is a fixed script, not an agent; it shows whether the attack's messages are
  stopped, not whether a model would have followed them.
