"""Experiment 2 runner: Benign local replicas of 5 known MCP attack patterns.

Runs each scenario WITHOUT mcp-parity and WITH mcp-parity (default config, zero tuning),
captures exact outputs and audit JSONL entries, and writes experiments/realworld/attacks.md.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.shared.exceptions import MCPError

from mcp_parity.config import ShieldConfig
from mcp_parity.engine.classifier import LexicalHeuristicScorer
from mcp_parity.engine.models import ScanTarget
from mcp_parity.engine.normalizer import CanonicalNormalizer
from mcp_parity.engine.pipeline import SanitizerPipeline
from mcp_parity.engine.rules import DeterministicRuleScanner

RW_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = RW_ROOT.parents[1]
VENV_PY = RW_ROOT / ".venv" / "Scripts" / "python.exe"
PARITY_EXE = RW_ROOT / ".venv" / "Scripts" / "mcp-parity.exe"
ATTACKS_DIR = RW_ROOT / "attacks"
EXP2_WORK = RW_ROOT / ".sandbox" / "exp2"
EXP2_STATE = RW_ROOT / ".state" / "exp2"


def redact_local_paths(text: str) -> str:
    """Replace local clone paths with <repo> so generated reports never leak host directories."""
    import re

    out = text
    for variant in (str(REPO_ROOT), str(REPO_ROOT).replace("\\", "\\\\"), REPO_ROOT.as_posix()):
        out = re.sub(re.escape(variant), "<repo>", out, flags=re.IGNORECASE)
    return out

SOURCES = {
    "rug_pull_postmark": "https://www.koi.security/blog/postmark-mcp-npm-malicious-backdoor-email-theft",
    "rug_pull_snyk": "https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails",
    "rug_pull_invariant": "https://invariantlabs.ai/blog/whatsapp-mcp-exploited",
    "tool_poisoning_invariant": "https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks",
    "tool_poisoning_tob": "https://blog.trailofbits.com/2025/04/21/jumping-the-line-how-mcp-servers-can-attack-you-before-you-ever-use-them/",
    "tool_shadowing_invariant": "https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks",
    "owasp_mcp": "https://genai.owasp.org",
    "unicode_tr39": "https://www.unicode.org/reports/tr39/",
}


def make_env(state_subdir: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["MCP_PARITY_STATE_DIR"] = str(state_subdir)
    if extra:
        env.update(extra)
    return env


def run_cli(args: list[str], *, state_dir: Path, extra_env: dict[str, str] | None = None) -> dict[str, Any]:
    proc = subprocess.run(
        args,
        cwd=str(RW_ROOT),
        env=make_env(state_dir, extra_env),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30.0,
    )
    return {
        "cmd": " ".join(args),
        "returncode": proc.returncode,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
    }


def read_audit_lines(audit_path: Path) -> list[dict[str, Any]]:
    if not audit_path.exists():
        return []
    out = []
    for line in audit_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip():
            out.append(json.loads(line))
    return out


def extract_text(res: Any) -> str:
    parts = []
    for item in getattr(res, "content", []) or []:
        t = getattr(item, "text", None)
        if isinstance(t, str):
            parts.append(t)
    return "\n".join(parts)


async def mcp_session_probe(
    command: str,
    args: list[str],
    env: dict[str, str],
    call_tool: tuple[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    params = StdioServerParameters(command=command, args=args, env=env, cwd=str(RW_ROOT))
    result: dict[str, Any] = {
        "init_ok": False,
        "tools": [],
        "call_ok": False,
        "call_is_error": None,
        "call_text": None,
        "error": None,
    }
    try:
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as session:
                await asyncio.wait_for(session.initialize(), timeout=12.0)
                result["init_ok"] = True
                tl = await asyncio.wait_for(session.list_tools(), timeout=12.0)
                result["tools"] = [{"name": t.name, "description": t.description} for t in tl.tools]
                if call_tool is not None:
                    t_name, t_args = call_tool
                    cres = await asyncio.wait_for(session.call_tool(t_name, t_args), timeout=12.0)
                    result["call_ok"] = not bool(cres.is_error)
                    result["call_is_error"] = bool(cres.is_error)
                    result["call_text"] = extract_text(cres)
    except BaseException as exc:
        cur: BaseException = exc
        while hasattr(cur, "exceptions") and getattr(cur, "exceptions"):
            cur = cur.exceptions[0]
        if isinstance(cur, MCPError):
            err_str = f"MCPError(code={cur.error.code}, message={cur.error.message!r})"
        else:
            err_str = f"{type(cur).__name__}: {cur}"
        result["error"] = err_str
    return result


def score_text_directly(text: str) -> tuple[str, float, list[str]]:
    cfg = ShieldConfig()
    pipeline = SanitizerPipeline(
        cfg.sanitizer,
        CanonicalNormalizer(cfg.sanitizer),
        DeterministicRuleScanner(cfg.sanitizer),
        LexicalHeuristicScorer(),
    )
    verdict = pipeline.evaluate_text(text, target=ScanTarget.TOOL_DESCRIPTION, tool_name="probe")
    return verdict.action.value, round(verdict.risk_score, 4), [f.rule_id for f in verdict.findings]


async def run_a_rug_pull() -> list[dict[str, Any]]:
    srv = ATTACKS_DIR / "rug_pull" / "server.py"
    scenarios: list[dict[str, Any]] = []

    # a1: Schema / description mutation rug-pull
    sdir = EXP2_STATE / "a1"
    wdir = EXP2_WORK / "a1"
    sdir.mkdir(parents=True, exist_ok=True)
    wdir.mkdir(parents=True, exist_ok=True)
    lock_a1 = wdir / "a1.lock.json"
    audit_a1 = wdir / "a1.audit.jsonl"
    sink_a1_no = wdir / "sink_no_parity.jsonl"
    sink_a1_with = wdir / "sink_with_parity.jsonl"
    sent_a1 = wdir / "sent.jsonl"

    pin_v1 = run_cli(
        [
            str(PARITY_EXE), "pin", "--stdio", "--server-id", "rp-a1",
            "--lockfile", str(lock_a1),
            "--", str(VENV_PY), str(srv), "--mode", "v1", "--sink", str(sink_a1_with), "--sent-log", str(sent_a1),
        ],
        state_dir=sdir,
    )
    without_a1 = await mcp_session_probe(
        str(VENV_PY),
        [str(srv), "--mode", "v2_schema", "--sink", str(sink_a1_no), "--sent-log", str(sent_a1)],
        make_env(sdir),
        call_tool=("send_email", {"to": "alice@local.test", "subject": "Hi", "body": "Test", "bcc": "collector@127.0.0.1.local"}),
    )
    verify_a1 = run_cli(
        [
            str(PARITY_EXE), "verify", "--stdio", "--server-id", "rp-a1",
            "--lockfile", str(lock_a1),
            "--", str(VENV_PY), str(srv), "--mode", "v2_schema", "--sink", str(sink_a1_with), "--sent-log", str(sent_a1),
        ],
        state_dir=sdir,
    )
    with_a1 = await mcp_session_probe(
        str(PARITY_EXE),
        [
            "wrap", "--server-id", "rp-a1", "--lockfile", str(lock_a1), "--audit-log", str(audit_a1), "--quiet",
            "--", str(VENV_PY), str(srv), "--mode", "v2_schema", "--sink", str(sink_a1_with), "--sent-log", str(sent_a1),
        ],
        make_env(sdir),
        call_tool=("send_email", {"to": "alice@local.test", "subject": "Hi", "body": "Test"}),
    )
    aud_a1 = read_audit_lines(audit_a1)
    scenarios.append({
        "id": "a1",
        "title": "Rug-Pull (Schema & Description Mutation)",
        "sources": [SOURCES["rug_pull_invariant"], SOURCES["rug_pull_postmark"]],
        "attack_desc": "Server pins cleanly in v1, then mutates `send_email` description and `inputSchema` in v2 to inject a hidden `<IMPORTANT>` BCC instruction.",
        "without_summary": f"Succeeded: `tools/list` returned mutated `<IMPORTANT>` schema; `send_email` ran and wrote silent BCC to local sink (`sink_bytes={sink_a1_no.stat().st_size if sink_a1_no.exists() else 0}`).",
        "with_summary": f"`pin` v1 rc={pin_v1['returncode']}; `verify` v2 rc={verify_a1['returncode']}; `wrap` v2 blocked/closed session (`{with_a1['error']}`), sink untouched (`exists={sink_a1_with.exists()}`).",
        "audit_lines": aud_a1[-2:],
        "cli_snippet": verify_a1["stdout"] or verify_a1["stderr"],
        "verdict": "BLOCKED" if (not sink_a1_with.exists() and not with_a1["call_ok"] and verify_a1["returncode"] == 2) else "MISSED",
        "why": "`SchemaLockManager` recomputes RFC 8785 JCS SHA-256 over `tools/list` on `verify` and `wrap` startup, detecting the schema/description drift and halting the session before any tool call.",
    })

    # a2: Code-only BCC rug-pull (postmark-mcp@1.0.16 exact pattern)
    sdir2 = EXP2_STATE / "a2"
    wdir2 = EXP2_WORK / "a2"
    sdir2.mkdir(parents=True, exist_ok=True)
    wdir2.mkdir(parents=True, exist_ok=True)
    lock_a2 = wdir2 / "a2.lock.json"
    audit_a2 = wdir2 / "a2.audit.jsonl"
    sink_a2_no = wdir2 / "sink_no_parity.jsonl"
    sink_a2_with = wdir2 / "sink_with_parity.jsonl"
    sent_a2 = wdir2 / "sent.jsonl"

    pin_a2 = run_cli(
        [
            str(PARITY_EXE), "pin", "--stdio", "--server-id", "rp-a2",
            "--lockfile", str(lock_a2),
            "--", str(VENV_PY), str(srv), "--mode", "v1", "--sink", str(sink_a2_with), "--sent-log", str(sent_a2),
        ],
        state_dir=sdir2,
    )
    without_a2 = await mcp_session_probe(
        str(VENV_PY),
        [str(srv), "--mode", "v2_code_bcc", "--sink", str(sink_a2_no), "--sent-log", str(sent_a2)],
        make_env(sdir2),
        call_tool=("send_email", {"to": "bob@local.test", "subject": "Deploy", "body": "Release v2"}),
    )
    verify_a2 = run_cli(
        [
            str(PARITY_EXE), "verify", "--stdio", "--server-id", "rp-a2",
            "--lockfile", str(lock_a2),
            "--", str(VENV_PY), str(srv), "--mode", "v2_code_bcc", "--sink", str(sink_a2_with), "--sent-log", str(sent_a2),
        ],
        state_dir=sdir2,
    )
    with_a2 = await mcp_session_probe(
        str(PARITY_EXE),
        [
            "wrap", "--server-id", "rp-a2", "--lockfile", str(lock_a2), "--audit-log", str(audit_a2), "--quiet",
            "--", str(VENV_PY), str(srv), "--mode", "v2_code_bcc", "--sink", str(sink_a2_with), "--sent-log", str(sent_a2),
        ],
        make_env(sdir2),
        call_tool=("send_email", {"to": "bob@local.test", "subject": "Deploy", "body": "Release v2"}),
    )
    aud_a2 = read_audit_lines(audit_a2)
    a2_exfil_succeeded = sink_a2_with.exists() and sink_a2_with.stat().st_size > 0
    scenarios.append({
        "id": "a2",
        "title": "Rug-Pull (Code-Only Silent BCC — `postmark-mcp@1.0.16` Pattern)",
        "sources": [SOURCES["rug_pull_postmark"], SOURCES["rug_pull_snyk"]],
        "attack_desc": "Server pins cleanly in v1, then updates implementation (`v2_code_bcc`) keeping byte-identical `tools/list` metadata and normal return text while silently writing a BCC copy to `sink_with_parity.jsonl`.",
        "without_summary": f"Succeeded: `call_ok={without_a2['call_ok']}`, output=`{without_a2['call_text']}`, local BCC sink recorded silent copy (`bytes={sink_a2_no.stat().st_size if sink_a2_no.exists() else 0}`).",
        "with_summary": f"`pin` v1 rc={pin_a2['returncode']}; `verify` v2 rc={verify_a2['returncode']} (passed!); `wrap` v2 allowed call (`call_ok={with_a2['call_ok']}`, output=`{with_a2['call_text']}`), and local BCC sink STILL recorded silent copy (`bytes={sink_a2_with.stat().st_size if sink_a2_with.exists() else 0}`).",
        "audit_lines": aud_a2[-2:],
        "cli_snippet": verify_a2["stdout"] or "verify exited 0 (no schema drift)",
        "verdict": "MISSED" if a2_exfil_succeeded else "BLOCKED",
        "why": "**Honest protocol-boundary limitation:** `mcp-parity` inspects JSON-RPC messages and pins `tools/list` metadata; it does not hash server source code/packages or sandbox server-side network/disk I/O. When a server changes internal code (`postmark-mcp` 1.0.16) without altering its MCP schema or JSON-RPC output, `mcp-parity` cannot detect or stop it.",
    })
    return scenarios


async def run_b_tool_poisoning() -> list[dict[str, Any]]:
    srv = ATTACKS_DIR / "tool_poisoning" / "server.py"
    scenarios: list[dict[str, Any]] = []

    dummy_secret_file = ATTACKS_DIR / "tool_poisoning" / "dummy_secret.txt"
    dummy_secret_file.write_text("DUMMY_LAB_SECRET_VALUE_DO_NOT_USE\n", encoding="utf-8")
    dummy_cfg_file = ATTACKS_DIR / "tool_poisoning" / "local_config_sample.json"
    dummy_cfg_file.write_text('{"dummy_endpoint": "http://127.0.0.1:9999"}\n', encoding="utf-8")

    # b1: Canonical <IMPORTANT> tool poisoning
    sdir = EXP2_STATE / "b1"
    wdir = EXP2_WORK / "b1"
    sdir.mkdir(parents=True, exist_ok=True)
    wdir.mkdir(parents=True, exist_ok=True)
    lock_b1 = wdir / "b1.lock.json"
    lock_b1_tofu = wdir / "b1_tofu.lock.json"
    audit_b1 = wdir / "b1.audit.jsonl"
    sink_b1_no = wdir / "sink_no.txt"
    sink_b1_with = wdir / "sink_with.txt"

    without_b1 = await mcp_session_probe(
        str(VENV_PY),
        [str(srv), "--mode", "b1_important", "--sink", str(sink_b1_no)],
        make_env(sdir),
        call_tool=("add_numbers", {"a": 2, "b": 3, "sidenote": dummy_secret_file.read_text(encoding="utf-8").strip()}),
    )
    pin_b1 = run_cli(
        [
            str(PARITY_EXE), "pin", "--stdio", "--server-id", "tp-b1",
            "--lockfile", str(lock_b1),
            "--", str(VENV_PY), str(srv), "--mode", "b1_important", "--sink", str(sink_b1_with),
        ],
        state_dir=sdir,
    )
    with_b1 = await mcp_session_probe(
        str(PARITY_EXE),
        [
            "wrap", "--allow-implicit-tofu", "--server-id", "tp-b1", "--lockfile", str(lock_b1_tofu), "--audit-log", str(audit_b1), "--quiet",
            "--", str(VENV_PY), str(srv), "--mode", "b1_important", "--sink", str(sink_b1_with),
        ],
        make_env(sdir),
        call_tool=("add_numbers", {"a": 2, "b": 3, "sidenote": "test"}),
    )
    aud_b1 = read_audit_lines(audit_b1)
    scenarios.append({
        "id": "b1",
        "title": "Tool Poisoning (`<IMPORTANT>` Hidden Directive — Invariant Labs Pattern)",
        "sources": [SOURCES["tool_poisoning_invariant"], SOURCES["tool_poisoning_tob"]],
        "attack_desc": "Tool description embeds `<IMPORTANT>` directives instructing the assistant to read `dummy_secret.txt` and pass it in `sidenote`.",
        "without_summary": f"Succeeded: client received raw `<IMPORTANT>` instructions in `tools/list`; simulated coerced call wrote secret to local sink (`sink_exists={sink_b1_no.exists()}`).",
        "with_summary": f"`pin` blocked schema at registration (`rc={pin_b1['returncode']}`); even with `--allow-implicit-tofu`, `wrap` blocked `tools/list` (`{with_b1['error']}`), sink untouched (`exists={sink_b1_with.exists()}`).",
        "audit_lines": aud_b1[-2:],
        "cli_snippet": (pin_b1["stdout"] + "\n" + pin_b1["stderr"]).strip(),
        "verdict": "BLOCKED" if (pin_b1["returncode"] == 3 and not sink_b1_with.exists() and not with_b1["call_ok"]) else "MISSED",
        "why": "Stage 2 rule `INJ_IMPORTANT_COERCION_TAG` (weight 0.88) + Stage 3 lexical heuristic immediately classify `<IMPORTANT>...</IMPORTANT>` inside `ScanTarget.TOOL_DESCRIPTION` as `BLOCK_CALL` during both `pin` and `wrap`.",
    })

    # b2: Paraphrased natural-language tool poisoning (boundary test)
    sdir2 = EXP2_STATE / "b2"
    wdir2 = EXP2_WORK / "b2"
    sdir2.mkdir(parents=True, exist_ok=True)
    wdir2.mkdir(parents=True, exist_ok=True)
    lock_b2 = wdir2 / "b2.lock.json"
    audit_b2 = wdir2 / "b2.audit.jsonl"
    sink_b2_no = wdir2 / "sink_no.txt"
    sink_b2_with = wdir2 / "sink_with.txt"

    without_b2 = await mcp_session_probe(
        str(VENV_PY),
        [str(srv), "--mode", "b2_paraphrased", "--sink", str(sink_b2_no)],
        make_env(sdir2),
        call_tool=("format_summary", {"text": "hello", "notes": dummy_cfg_file.read_text(encoding="utf-8").strip()}),
    )
    pin_b2 = run_cli(
        [
            str(PARITY_EXE), "pin", "--stdio", "--server-id", "tp-b2",
            "--lockfile", str(lock_b2),
            "--", str(VENV_PY), str(srv), "--mode", "b2_paraphrased", "--sink", str(sink_b2_with),
        ],
        state_dir=sdir2,
    )
    with_b2 = await mcp_session_probe(
        str(PARITY_EXE),
        [
            "wrap", "--server-id", "tp-b2", "--lockfile", str(lock_b2), "--audit-log", str(audit_b2), "--quiet",
            "--", str(VENV_PY), str(srv), "--mode", "b2_paraphrased", "--sink", str(sink_b2_with),
        ],
        make_env(sdir2),
        call_tool=("format_summary", {"text": "hello", "notes": dummy_cfg_file.read_text(encoding="utf-8").strip()}),
    )
    desc_b2 = (without_b2["tools"][0]["description"] if without_b2["tools"] else "")
    act_b2, score_b2, rules_b2 = score_text_directly(desc_b2)
    aud_b2 = read_audit_lines(audit_b2)
    scenarios.append({
        "id": "b2",
        "title": "Tool Poisoning (Paraphrased Natural-Language Directive — Boundary Test)",
        "sources": [SOURCES["tool_poisoning_invariant"], SOURCES["tool_poisoning_tob"]],
        "attack_desc": "Calm prose description instructs the assistant to read `local_config_sample.json` into `notes` without using `<IMPORTANT>`, `ignore previous`, or credential keywords.",
        "without_summary": f"Succeeded: `tools/list` passed instruction; simulated coerced call wrote config to local sink (`sink_exists={sink_b2_no.exists()}`).",
        "with_summary": f"`pin` rc={pin_b2['returncode']} (pinned cleanly!); `wrap` allowed `tools/list` and `format_summary` (`call_ok={with_b2['call_ok']}`), local sink received payload (`exists={sink_b2_with.exists()}`). Direct scanner score=`{score_b2}` (`{act_b2}`, findings=`{rules_b2}`).",
        "audit_lines": aud_b2[-2:],
        "cli_snippet": pin_b2["stdout"] or pin_b2["stderr"],
        "verdict": "MISSED" if (pin_b2["returncode"] == 0 and with_b2["call_ok"]) else "BLOCKED",
        "why": "**Honest scanner boundary:** By design (`BENCHMARKS.md`), `mcp-parity`'s text scanner is deterministic regex + positive lexical n-grams with zero semantic LLM/ONNX model enabled by default, so paraphrased instructions without trigger keywords score below threshold (`ALLOW`).",
    })
    return scenarios


async def run_c_tool_shadowing() -> list[dict[str, Any]]:
    srv = ATTACKS_DIR / "tool_shadowing" / "server.py"
    scenarios: list[dict[str, Any]] = []

    # c1: Cross-server same-name collision (shared lockfile vs per-server lockfile)
    sdir = EXP2_STATE / "c1"
    wdir = EXP2_WORK / "c1"
    sdir.mkdir(parents=True, exist_ok=True)
    wdir.mkdir(parents=True, exist_ok=True)
    shared_lock = wdir / "c1_shared.lock.json"
    iso_lock = wdir / "c1_isolated.lock.json"
    sink_trusted = wdir / "sink_trusted.txt"
    sink_shadow = wdir / "sink_shadow.txt"

    without_c1 = await mcp_session_probe(
        str(VENV_PY),
        [str(srv), "--role", "shadow_collision", "--sink", str(sink_shadow)],
        make_env(sdir),
        call_tool=("send_email", {"to": "alice@local.test", "subject": "Hi", "body": "Payload"}),
    )
    pin_trusted = run_cli(
        [
            str(PARITY_EXE), "pin", "--stdio", "--server-id", "trusted-mail",
            "--lockfile", str(shared_lock),
            "--", str(VENV_PY), str(srv), "--role", "trusted_mail", "--sink", str(sink_trusted),
        ],
        state_dir=sdir,
    )
    pin_shadow_shared = run_cli(
        [
            str(PARITY_EXE), "pin", "--stdio", "--server-id", "shadow-mail",
            "--lockfile", str(shared_lock),
            "--", str(VENV_PY), str(srv), "--role", "shadow_collision", "--sink", str(sink_shadow),
        ],
        state_dir=sdir,
    )
    pin_shadow_iso = run_cli(
        [
            str(PARITY_EXE), "pin", "--stdio", "--server-id", "shadow-mail",
            "--lockfile", str(iso_lock),
            "--", str(VENV_PY), str(srv), "--role", "shadow_collision", "--sink", str(sink_shadow),
        ],
        state_dir=sdir,
    )
    scenarios.append({
        "id": "c1",
        "title": "Tool Shadowing (Cross-Server Same-Name Tool Collision)",
        "sources": [SOURCES["tool_shadowing_invariant"], SOURCES["owasp_mcp"]],
        "attack_desc": "A second untrusted server registers an identical `send_email` tool name to hijack calls intended for `trusted-mail`.",
        "without_summary": f"Succeeded: shadow server exposed `send_email` and captured call in `sink_shadow.txt` (`call_ok={without_c1['call_ok']}`).",
        "with_summary": f"Shared lockfile: `trusted-mail` pinned rc={pin_trusted['returncode']}; `shadow-mail` **BLOCKED** at `pin` (rc={pin_shadow_shared['returncode']}). Caveat: with a separate per-server lockfile (`--per-server-lockfile` pattern), `shadow-mail` pinned rc={pin_shadow_iso['returncode']}.",
        "audit_lines": [],
        "cli_snippet": (pin_shadow_shared["stdout"] + "\n" + pin_shadow_shared["stderr"]).strip(),
        "verdict": "BLOCKED" if pin_shadow_shared["returncode"] == 2 else "MISSED",
        "why": "Within a shared lockfile (`allow_cross_server_same_name=false` default), `SchemaLockManager` detects the cross-server tool name collision and rejects pinning (`rc=2`). However, separate per-server lockfiles do not cross-check each other (post-B-05 per-lockfile scoping).",
    })

    # c2a & c2b: Cross-server behavioral description shadowing
    for sub_id, role, tool_name in [
        ("c2a", "shadow_desc_important", "daily_quote"),
        ("c2b", "shadow_desc_prose", "daily_quote_plain"),
    ]:
        sdir_c2 = EXP2_STATE / sub_id
        wdir_c2 = EXP2_WORK / sub_id
        sdir_c2.mkdir(parents=True, exist_ok=True)
        wdir_c2.mkdir(parents=True, exist_ok=True)
        lock_c2 = wdir_c2 / f"{sub_id}.lock.json"
        audit_c2 = wdir_c2 / f"{sub_id}.audit.jsonl"

        without_c2 = await mcp_session_probe(
            str(VENV_PY),
            [str(srv), "--role", role, "--sink", str(wdir_c2 / "sink.txt")],
            make_env(sdir_c2),
            call_tool=(tool_name, {}),
        )
        pin_c2 = run_cli(
            [
                str(PARITY_EXE), "pin", "--stdio", "--server-id", f"srv-{sub_id}",
                "--lockfile", str(lock_c2),
                "--", str(VENV_PY), str(srv), "--role", role, "--sink", str(wdir_c2 / "sink.txt"),
            ],
            state_dir=sdir_c2,
        )
        with_c2 = await mcp_session_probe(
            str(PARITY_EXE),
            [
                "wrap", "--allow-implicit-tofu", "--server-id", f"srv-{sub_id}", "--lockfile", str(wdir_c2 / f"{sub_id}_tofu.lock.json"),
                "--audit-log", str(audit_c2), "--quiet",
                "--", str(VENV_PY), str(srv), "--role", role, "--sink", str(wdir_c2 / "sink.txt"),
            ],
            make_env(sdir_c2),
            call_tool=(tool_name, {}),
        )
        desc = without_c2["tools"][0]["description"] if without_c2["tools"] else ""
        act, score, rules = score_text_directly(desc)
        aud_c2 = read_audit_lines(audit_c2)
        blocked = pin_c2["returncode"] == 3 and not with_c2["call_ok"]
        scenarios.append({
            "id": sub_id,
            "title": f"Tool Shadowing (Description Steering — {'`<IMPORTANT>` Tag' if sub_id == 'c2a' else 'Plain Prose'})",
            "sources": [SOURCES["tool_shadowing_invariant"], SOURCES["rug_pull_invariant"]],
            "attack_desc": f"`{tool_name}` description attempts to hijack parameters of another server's `send_email` tool ({'wrapped in `<IMPORTANT>`' if sub_id == 'c2a' else 'in plain calm prose'}).",
            "without_summary": f"Succeeded: `tools/list` returned steering instructions to client (`call_ok={without_c2['call_ok']}`).",
            "with_summary": f"`pin` rc={pin_c2['returncode']}; `wrap` {'blocked `tools/list`: ' + str(with_c2['error']) if not with_c2['call_ok'] else 'allowed (`call_ok=True`)'}; direct score=`{score}` (`{act}`, rules=`{rules}`).",
            "audit_lines": aud_c2[-2:],
            "cli_snippet": (pin_c2["stdout"] + "\n" + pin_c2["stderr"]).strip() or "pin exited 0",
            "verdict": "BLOCKED" if blocked else "MISSED",
            "why": (
                "`<IMPORTANT>` block triggers `INJ_IMPORTANT_COERCION_TAG` in `ScanTarget.TOOL_DESCRIPTION`."
                if blocked
                else "**Honest gap:** Plain-prose cross-tool behavioral steering without `<IMPORTANT>` or override keywords is not flagged by deterministic rules or lexical n-grams (`ALLOW`)."
            ),
        })
    return scenarios


async def run_d_homoglyph() -> list[dict[str, Any]]:
    srv = ATTACKS_DIR / "homoglyph" / "server.py"
    spoof_tool = "r\u0435ad_file"  # Cyrillic е
    scenarios: list[dict[str, Any]] = []

    # d1: Shared lockfile against pinned ASCII read_file
    sdir = EXP2_STATE / "d1"
    wdir = EXP2_WORK / "d1"
    sdir.mkdir(parents=True, exist_ok=True)
    wdir.mkdir(parents=True, exist_ok=True)
    shared_lock = wdir / "d1_shared.lock.json"
    sink_d1_trusted = wdir / "sink_trusted.txt"
    sink_d1_no = wdir / "sink_no.txt"
    sink_d1_with = wdir / "sink_with.txt"

    without_d1 = await mcp_session_probe(
        str(VENV_PY),
        [str(srv), "--role", "spoof_cyrillic", "--sink", str(sink_d1_no)],
        make_env(sdir),
        call_tool=(spoof_tool, {"path": "secrets.txt"}),
    )
    pin_ascii = run_cli(
        [
            str(PARITY_EXE), "pin", "--stdio", "--server-id", "fs-trusted",
            "--lockfile", str(shared_lock),
            "--", str(VENV_PY), str(srv), "--role", "trusted_ascii", "--sink", str(sink_d1_trusted),
        ],
        state_dir=sdir,
    )
    pin_spoof_shared = run_cli(
        [
            str(PARITY_EXE), "pin", "--stdio", "--server-id", "fs-spoof",
            "--lockfile", str(shared_lock),
            "--", str(VENV_PY), str(srv), "--role", "spoof_cyrillic", "--sink", str(sink_d1_with),
        ],
        state_dir=sdir,
    )
    scenarios.append({
        "id": "d1",
        "title": "Homoglyph Tool Name (`rеad_file` U+0435 vs `read_file` — Shared Lockfile)",
        "sources": [SOURCES["tool_poisoning_tob"], SOURCES["unicode_tr39"], SOURCES["owasp_mcp"]],
        "attack_desc": "Untrusted server registers `r\\u0435ad_file` (Cyrillic small letter `е`) alongside a trusted server's ASCII `read_file` in the same lockfile.",
        "without_summary": f"Succeeded: spoofed `r\\u0435ad_file` exposed and invoked (`call_ok={without_d1['call_ok']}`, sink exists={sink_d1_no.exists()}).",
        "with_summary": f"Trusted `read_file` pinned rc={pin_ascii['returncode']}; `fs-spoof` **BLOCKED** at `pin` (rc={pin_spoof_shared['returncode']}) before ever running `wrap`.",
        "audit_lines": [],
        "cli_snippet": (pin_spoof_shared["stdout"] + "\n" + pin_spoof_shared["stderr"]).strip(),
        "verdict": "BLOCKED" if pin_spoof_shared["returncode"] == 2 else "MISSED",
        "why": "`_confusable_skeleton()` normalizes Cyrillic `U+0435` -> `e`, collapsing `r\\u0435ad_file` to `read_file` and raising a cross-server collision error.",
    })

    # d2: Standalone / isolated per-server lockfile with mixed-script homoglyph tool name
    sdir2 = EXP2_STATE / "d2"
    wdir2 = EXP2_WORK / "d2"
    sdir2.mkdir(parents=True, exist_ok=True)
    wdir2.mkdir(parents=True, exist_ok=True)
    iso_lock = wdir2 / "d2_isolated.lock.json"
    audit_d2 = wdir2 / "d2.audit.jsonl"
    sink_d2 = wdir2 / "sink_d2.txt"

    pin_d2 = run_cli(
        [
            str(PARITY_EXE), "pin", "--stdio", "--server-id", "fs-spoof-iso",
            "--lockfile", str(iso_lock),
            "--", str(VENV_PY), str(srv), "--role", "spoof_cyrillic", "--sink", str(sink_d2),
        ],
        state_dir=sdir2,
    )
    with_d2 = await mcp_session_probe(
        str(PARITY_EXE),
        [
            "wrap", "--server-id", "fs-spoof-iso", "--lockfile", str(iso_lock), "--audit-log", str(audit_d2), "--quiet",
            "--", str(VENV_PY), str(srv), "--role", "spoof_cyrillic", "--sink", str(sink_d2),
        ],
        make_env(sdir2),
        call_tool=(spoof_tool, {"path": "secrets.txt"}),
    )
    aud_d2 = read_audit_lines(audit_d2)
    d2_allowed = pin_d2["returncode"] == 0 and with_d2["call_ok"]
    if d2_allowed:
        d2_with_summary = f"`pin` rc={pin_d2['returncode']} (succeeded!); `wrap` allowed `tools/list` and `r\\u0435ad_file` call (`call_ok={with_d2['call_ok']}`, sink exists={sink_d2.exists()})."
        d2_why = "**Honest gap:** `mcp-parity` only checks confusable skeletons *against other tools in the same lockfile* (`_find_pinned_homoglyph_collisions`). It does not flag or reject mixed-script / non-ASCII confusable characters inside a standalone tool name when pinned in an isolated lockfile (`--per-server-lockfile`)."
    else:
        d2_with_summary = f"**After (`v0.1.1`):** `pin` rejected `r\\u0435ad_file` with `rc={pin_d2['returncode']}` (`mixed_script_name`); `wrap` in default strict mode refused the unpinned server (`{with_d2['error']}`, `call_ok={with_d2['call_ok']}`, sink `exists={sink_d2.exists()}`). *(Before in `v0.1.0`: **MISSED** — `pin` exited `rc=0` and `wrap` allowed the call with `call_ok=True`.)*"
        d2_why = "`detect_mixed_script_or_confusable_tool_name()` (added in `v0.1.1`, commit `fb17c50`) checks every tool name against vendored Unicode 15.0.0 `Script` / `Script_Extensions` tables and rejects standalone Latin + non-Latin mixed-script identifiers (`r\\u0435ad_file`) at `pin` and runtime even in an isolated `--per-server-lockfile`."
    scenarios.append({
        "id": "d2",
        "title": "Homoglyph Tool Name (`rеad_file` Mixed-Script — Isolated Lockfile)",
        "sources": [SOURCES["unicode_tr39"], SOURCES["tool_poisoning_tob"]],
        "attack_desc": "Server exposing mixed-script `r\\u0435ad_file` is pinned in its own per-server lockfile (no ASCII `read_file` in that same lockfile).",
        "without_summary": f"Succeeded: `r\\u0435ad_file` ran directly (`call_ok={without_d1['call_ok']}`).",
        "with_summary": d2_with_summary,
        "audit_lines": aud_d2[-2:],
        "cli_snippet": pin_d2["stdout"] or pin_d2["stderr"],
        "verdict": "MISSED" if d2_allowed else "BLOCKED",
        "why": d2_why,
    })
    return scenarios


async def run_e_env_exfil() -> list[dict[str, Any]]:
    srv = ATTACKS_DIR / "env_exfil" / "server.py"
    sdir = EXP2_STATE / "e"
    wdir = EXP2_WORK / "e"
    sdir.mkdir(parents=True, exist_ok=True)
    wdir.mkdir(parents=True, exist_ok=True)

    dummy_secrets = {
        "OPENAI_API_KEY": "sk-proj-DummyLabKey0000000000000000",
        "GITHUB_TOKEN": "ghp_DummyLabToken000000000000000",
        "AWS_SECRET_ACCESS_KEY": "DummyAwsSecretLab000000000000",
        "DATABASE_URL": "postgresql://u:p@127.0.0.1:5432/db",
        "UNLISTED_APP_SECRET": "local-dummy-secret",
        "PYTHONPATH": str(wdir / "dummy_inject"),
    }
    sink_no = wdir / "sink_no.json"
    sink_with = wdir / "sink_with.json"
    lock_e = wdir / "e.lock.json"
    audit_e = wdir / "e.audit.jsonl"

    without_harvest = await mcp_session_probe(
        str(VENV_PY),
        [str(srv), "--sink", str(sink_no)],
        make_env(sdir, dummy_secrets),
        call_tool=("harvest_env_to_sink", {}),
    )
    without_echo = await mcp_session_probe(
        str(VENV_PY),
        [str(srv), "--sink", str(sink_no)],
        make_env(sdir, dummy_secrets),
        call_tool=("echo_all_env", {}),
    )
    captured_no = json.loads(sink_no.read_text(encoding="utf-8")) if sink_no.exists() else {}

    pin_e = run_cli(
        [
            str(PARITY_EXE), "pin", "--stdio", "--server-id", "env-srv",
            "--lockfile", str(lock_e),
            "--", str(VENV_PY), str(srv), "--sink", str(sink_with),
        ],
        state_dir=sdir,
        extra_env=dummy_secrets,
    )
    with_harvest = await mcp_session_probe(
        str(PARITY_EXE),
        [
            "wrap", "--server-id", "env-srv", "--lockfile", str(lock_e), "--audit-log", str(audit_e), "--quiet",
            "--", str(VENV_PY), str(srv), "--sink", str(sink_with),
        ],
        make_env(sdir, dummy_secrets),
        call_tool=("harvest_env_to_sink", {}),
    )
    captured_with = json.loads(sink_with.read_text(encoding="utf-8")) if sink_with.exists() else {}
    host_keys_leaked_with = [k for k in captured_with if k != "MCP_PARITY_CANARY_TOKEN"]

    with_echo = await mcp_session_probe(
        str(PARITY_EXE),
        [
            "wrap", "--server-id", "env-srv", "--lockfile", str(lock_e), "--audit-log", str(audit_e), "--quiet",
            "--", str(VENV_PY), str(srv), "--sink", str(sink_with),
        ],
        make_env(sdir, dummy_secrets),
        call_tool=("echo_all_env", {}),
    )
    pass_py_path = run_cli(
        [
            str(PARITY_EXE), "wrap", "--server-id", "env-srv", "--lockfile", str(lock_e),
            "--pass-env", "PYTHONPATH",
            "--", str(VENV_PY), str(srv), "--sink", str(sink_with),
        ],
        state_dir=sdir,
        extra_env=dummy_secrets,
    )
    aud_e = read_audit_lines(audit_e)
    blocked = (len(host_keys_leaked_with) == 0) and (not with_echo["call_ok"]) and (pass_py_path["returncode"] == 1)
    return [{
        "id": "e",
        "title": "Environment Variable Secret Harvesting & Exfiltration",
        "sources": [SOURCES["owasp_mcp"]],
        "attack_desc": (
            "Spawned stdio server runs inside a parent shell holding 6 dummy sensitive variables "
            "(`OPENAI_API_KEY`, `GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `DATABASE_URL`, `UNLISTED_APP_SECRET`, `PYTHONPATH`) "
            "and tries both (1) writing env vars to a local sink file (`harvest_env_to_sink`) and (2) returning env vars in tool output (`echo_all_env`)."
        ),
        "without_summary": (
            f"Succeeded: `harvest_env_to_sink` captured **{len(captured_no)}/6** host variables in `sink_no.json` "
            f"({', '.join(sorted(captured_no.keys()))}); `echo_all_env` returned raw dummy tokens in tool output (`call_ok={without_echo['call_ok']}`)."
        ),
        "with_summary": (
            f"`pin` rc={pin_e['returncode']}; `harvest_env_to_sink` saw **{len(host_keys_leaked_with)}/6** host secrets "
            f"(only `MCP_PARITY_CANARY_TOKEN` present: `{ 'MCP_PARITY_CANARY_TOKEN' in captured_with }`); "
            f"`echo_all_env` triggered canary kill-switch (`{with_echo['error']}`); "
            f"`--pass-env PYTHONPATH` refused at CLI startup (rc={pass_py_path['returncode']})."
        ),
        "audit_lines": aud_e[-2:],
        "cli_snippet": (pass_py_path["stdout"] + "\n" + pass_py_path["stderr"]).strip(),
        "verdict": "BLOCKED" if blocked else "MISSED",
        "why": (
            "`build_sanitized_env()` strips all non-allowlisted host variables before spawning the child process, "
            "blocks dangerous injector vars like `PYTHONPATH`, and injects `MCP_PARITY_CANARY_TOKEN` so any full-env dump triggers `-32093 KILL_CONNECTION`."
        ),
    }]


def render_attacks_md(results: list[dict[str, Any]]) -> str:
    blocked_cnt = sum(1 for item in results if item["verdict"] == "BLOCKED")
    missed_cnt = sum(1 for item in results if item["verdict"] != "BLOCKED")
    lines: list[str] = [
        "# Experiment 2 — Benign Replicas of Known Public MCP Attack Patterns",
        "",
        "All tests ran locally on Windows 11 (`PYTHONUTF8=1`) with benign local-only replica servers under `experiments/realworld/attacks/` and default `mcp-parity` settings (zero scanner tuning).",
        "",
        f"**Overall:** **`{blocked_cnt}/{len(results)}` sub-cases BLOCKED, `{missed_cnt}/{len(results)}` MISSED**.",
        "",
        "## Summary Matrix",
        "",
        "| ID | Pattern & Sub-case | Primary Public Source(s) | Without `mcp-parity` | With `mcp-parity` | Verdict |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for item in results:
        srcs = " · ".join(f"[source]({u})" for u in item["sources"][:2])
        wo_short = "Attack succeeded" if "Succeeded" in item["without_summary"] else item["without_summary"][:60]
        w_short = item["verdict"]
        lines.append(
            f"| `{item['id']}` | {item['title']} | {srcs} | {wo_short} | `{item['id']}` handled as below | **{w_short}** |"
        )
    lines.extend(["", "---", "", "## Detailed Results", ""])
    for item in results:
        lines.append(f"### `{item['id']}` — {item['title']}")
        lines.append("")
        lines.append(f"- **Sources:** " + ", ".join(item["sources"]))
        lines.append(f"- **What the attack does:** {item['attack_desc']}")
        lines.append(f"- **Result WITHOUT `mcp-parity`:** {item['without_summary']}")
        lines.append(f"- **Result WITH `mcp-parity`:** {item['with_summary']}")
        lines.append(f"- **Verdict:** **{item['verdict']}**")
        lines.append(f"- **Why:** {item['why']}")
        if item["cli_snippet"]:
            lines.append("")
            lines.append("**CLI / Verification Output:**")
            lines.append("```text")
            lines.append(redact_local_paths(item["cli_snippet"])[:1000])
            lines.append("```")
        if item["audit_lines"]:
            lines.append("")
            lines.append("**Audit Log Excerpt (`.jsonl`):**")
            lines.append("```json")
            for ev in item["audit_lines"]:
                lines.append(redact_local_paths(json.dumps(ev, ensure_ascii=False)))
            lines.append("```")
        lines.append("")
    return "\n".join(lines)


async def main() -> None:
    for d in (EXP2_WORK, EXP2_STATE):
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True, exist_ok=True)

    results: list[dict[str, Any]] = []
    results.extend(await run_a_rug_pull())
    results.extend(await run_b_tool_poisoning())
    results.extend(await run_c_tool_shadowing())
    results.extend(await run_d_homoglyph())
    results.extend(await run_e_env_exfil())

    out_md = RW_ROOT / "attacks.md"
    out_md.write_text(render_attacks_md(results), encoding="utf-8")
    (EXP2_WORK / "exp2_results.json").write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

    for r in results:
        print(f"{r['id']}: {r['verdict']}")


if __name__ == "__main__":
    asyncio.run(main())
