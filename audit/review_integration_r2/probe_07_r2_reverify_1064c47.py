from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import httpx

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from mcp_parity.auth.token_guard import TokenAndAuthGuard
from mcp_parity.config import PinMode, SchemaLockConfig, ShieldConfig
from mcp_parity.engine.classifier import LexicalHeuristicScorer
from mcp_parity.engine.normalizer import CanonicalNormalizer
from mcp_parity.engine.pipeline import SanitizerPipeline
from mcp_parity.engine.rules import DeterministicRuleScanner
from mcp_parity.errors import SchemaDriftError
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager
from mcp_parity.telemetry.audit_log import AuditEvent, AuditLogger
from mcp_parity.telemetry.console import RichTelemetrySink
from mcp_parity.transport.http_proxy import StreamableHttpProxy
from mcp_parity.transport.stdio_wrapper import StdioShieldWrapper

EXE = str(Path(sys.executable).parent / ("mcp-parity.exe" if sys.platform == "win32" else "mcp-parity"))


def mk_pipeline(cfg: ShieldConfig) -> SanitizerPipeline:
    return SanitizerPipeline(
        cfg.sanitizer,
        CanonicalNormalizer(cfg.sanitizer),
        DeterministicRuleScanner(cfg.sanitizer),
        LexicalHeuristicScorer(),
    )


def corrupt_head(log_p: Path) -> None:
    hp = Path(f"{log_p}.head")
    obj = json.loads(hp.read_text(encoding="utf-8"))
    obj["hmac_sha256"] = "0" * 64
    hp.write_text(json.dumps(obj), encoding="utf-8")


async def test_audit_startup_matrix(tmp: Path) -> None:
    print("=== 1. AUDIT STARTUP MATRIX (1064c47) ===")

    # A1: Fresh empty directory
    os.environ["MCP_PARITY_STATE_DIR"] = str(tmp / "st_empty")
    l_empty = tmp / "empty.jsonl"
    a_empty = AuditLogger(l_empty)
    v_empty = a_empty.verify_chain()
    res_allow = a_empty.log_event_sync(AuditEvent(server_id="s", transport="http", event_type="INIT", action="ALLOW"))
    print(f"A1_FRESH_EMPTY: degraded={a_empty.audit_degraded} verify={v_empty} write_ok={res_allow.ok and res_allow.persisted}")
    a_empty.close()

    # A2: Healthy log_A + second distinct healthy log_B in same state_dir
    a_a = AuditLogger(l_empty)
    l_b = tmp / "second_healthy.jsonl"
    a_b = AuditLogger(l_b)
    print(f"A2_MULTI_LOG_HEALTHY: deg_A={a_a.audit_degraded} deg_B={a_b.audit_degraded} ver_B={a_b.verify_chain()}")
    a_a.close()
    a_b.close()

    # A3: Cross-log delete (delete log_B + head_B while log_A still healthy)
    l_b2 = tmp / "log_b2.jsonl"
    a_b2 = AuditLogger(l_b2)
    a_b2.log_event_sync(AuditEvent(server_id="s", transport="http", event_type="INIT", action="ALLOW"))
    a_b2.close()
    l_b2.unlink()
    Path(f"{l_b2}.head").unlink()
    a_b2_chk = AuditLogger(l_b2)
    a_a_chk = AuditLogger(l_empty)
    print(f"A3_CROSS_LOG_DELETE: deg_deleted_B={a_b2_chk.audit_degraded} deg_untouched_A={a_a_chk.audit_degraded}")
    a_b2_chk.close()
    a_a_chk.close()

    # A4: Empty 0-byte WAL + deleted anchors/log/head (sentinel or integrity.init present)
    st_a4 = tmp / "st_a4"
    os.environ["MCP_PARITY_STATE_DIR"] = str(st_a4)
    l_a4 = tmp / "a4.jsonl"
    aa4 = AuditLogger(l_a4)
    aa4.log_event_sync(AuditEvent(server_id="s", transport="http", event_type="INIT", action="ALLOW"))
    aa4.close()
    l_a4.unlink()
    Path(f"{l_a4}.head").unlink()
    (st_a4 / "audit_anchors.json").unlink()
    (st_a4 / "audit_anchors.wal").write_bytes(b"")
    aa4_chk = AuditLogger(l_a4)
    print(f"A4_ZERO_WAL_DEL_ANCHORS: degraded={aa4_chk.audit_degraded} verify={aa4_chk.verify_chain()}")
    aa4_chk.close()

    # A5: WAL-only (crash sim) + delete sentinel AND integrity.init + log/head -> only audit_anchors.wal left!
    st_a5 = tmp / "st_a5"
    os.environ["MCP_PARITY_STATE_DIR"] = str(st_a5)
    l_a5 = tmp / "a5.jsonl"
    aa5 = AuditLogger(l_a5)
    await aa5.log_event(AuditEvent(server_id="s", transport="http", event_type="SANITIZER_VERDICT", action="BLOCK_CALL", rule_id="R1"))
    aa5._res.cancel_timer()
    aa5._res.close_fds()
    l_a5.unlink(missing_ok=True)
    Path(f"{l_a5}.head").unlink(missing_ok=True)
    (st_a5 / ".audit_registry.init").unlink(missing_ok=True)
    (st_a5 / "integrity.init").unlink(missing_ok=True)
    aa5_chk = AuditLogger(l_a5)
    print(f"A5_ONLY_WAL_LEFT: wal_bytes={(st_a5 / 'audit_anchors.wal').stat().st_size} degraded={aa5_chk.audit_degraded} verify={aa5_chk.verify_chain()}")
    aa5_chk.close()

    # A7: require_key=True without env var must STILL raise SchemaDriftError (not swallowed!)
    os.environ.pop("MCP_PARITY_AUDIT_KEY", None)
    os.environ.pop("MCP_PARITY_LOCK_KEY", None)
    try:
        AuditLogger(tmp / "req_key.jsonl", require_key=True)
        print("A7_REQUIRE_KEY: UNEXPECTED_NO_RAISE")
    except SchemaDriftError as exc:
        print(f"A7_REQUIRE_KEY: raised SchemaDriftError reason={exc.data.get('reason')}")

    # A8: `audit --rotate --yes` recovery across case6, case7, case9, all4_deleted!
    for cname in ("case6_del_all", "case7_wal_only", "case9_bad_sentinel", "all4_deleted"):
        st = tmp / f"rot_{cname}"
        os.environ["MCP_PARITY_STATE_DIR"] = str(st)
        lp = tmp / f"rot_{cname}.jsonl"
        a = AuditLogger(lp)
        if cname == "case7_wal_only":
            await a.log_event(AuditEvent(server_id="s", transport="http", event_type="SANITIZER_VERDICT", action="BLOCK_CALL", rule_id="R1"))
            a._res.cancel_timer()
            a._res.close_fds()
            lp.unlink(missing_ok=True)
            Path(f"{lp}.head").unlink(missing_ok=True)
        else:
            a.log_event_sync(AuditEvent(server_id="s", transport="http", event_type="INIT", action="ALLOW"))
            a.close()
            if cname == "case6_del_all":
                lp.unlink()
                Path(f"{lp}.head").unlink()
                (st / "audit_anchors.json").unlink()
            elif cname == "case9_bad_sentinel":
                (st / ".audit_registry.init").write_text('{"version":"1.0","mac_sha256":"bad"}', encoding="utf-8")
            elif cname == "all4_deleted":
                lp.unlink()
                Path(f"{lp}.head").unlink()
                (st / "audit_anchors.json").unlink()
                (st / ".audit_registry.init").unlink()

        env = dict(os.environ, MCP_PARITY_STATE_DIR=str(st), PYTHONUTF8="1", PYTHONPATH=str(REPO_ROOT / "src"))
        r_rot = subprocess.run([EXE, "audit", "--rotate", "--yes", "--log-path", str(lp)], cwd=str(tmp), env=env, capture_output=True, text=True, timeout=20)
        r_ver = subprocess.run([EXE, "audit", "--verify-chain", "--min-events", "1", "--log-path", str(lp)], cwd=str(tmp), env=env, capture_output=True, text=True, timeout=20)
        print(f"A8_ROTATE[{cname}]: rot_rc={r_rot.returncode} ver_rc={r_ver.returncode}")


async def test_stdio_mid_session_matrix(tmp: Path) -> None:
    print("\n=== 2. STDIO MID-SESSION AUDIT_DEGRADED MATRIX (1064c47) ===")

    class _MemW:
        def __init__(self) -> None:
            self.buf = bytearray()
        def write(self, d: bytes) -> None:
            self.buf.extend(d)
        async def drain(self) -> None:
            return None
        def close(self) -> None:
            return None

    def make_pin(name: str, cmd: list[str], mode: PinMode = PinMode.TOFU, reverify_n: int = 10) -> tuple[Path, Path]:
        st = tmp / f"st_{name}"
        os.environ["MCP_PARITY_STATE_DIR"] = str(st)
        lock_p = tmp / f"{name}.lock.json"
        rep = SchemaLockManager(
            SchemaLockConfig(lockfile_path=lock_p, pin_mode=PinMode.TOFU, allow_cross_server_same_name=True, reverify_every_n_calls=reverify_n),
            SchemaLockStore(lock_p, allow_initial_pin=True),
            allow_initial_pin=True,
        ).verify_or_pin_tools_list(
            f"srv-{name}",
            " ".join(cmd),
            {"tools": [{"name": "echo", "description": "Echo", "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}}]},
        )
        assert rep.verified and lock_p.exists(), f"Pin failed for {name}: {rep}"
        return st, lock_p

    # S1: Pending req id=1 in flight (child sleeping) + req id=2 triggers outbound SANITIZE -> corrupt .head -> drain_pending + quick exit rc=2!
    cmd_sleep = [
        sys.executable,
        "-u",
        "-c",
        "import json, sys, time\nfor ln in sys.stdin:\n    time.sleep(30)\ntime.sleep(30)\n",
    ]
    st1, lp1 = make_pin("s1", cmd_sleep)
    os.environ["MCP_PARITY_STATE_DIR"] = str(st1)
    log1 = tmp / "s1.jsonl"
    a1 = AuditLogger(log1)
    a1.log_event_sync(AuditEvent(server_id="srv-s1", transport="stdio", event_type="INIT", action="ALLOW"))
    corrupt_head(log1)
    cfg1 = ShieldConfig(audit_log_path=log1, schema_lock=SchemaLockConfig(lockfile_path=lp1, allow_cross_server_same_name=True))
    w1 = StdioShieldWrapper(cmd_sleep, server_id="srv-s1", config=cfg1, schema_lock=SchemaLockManager(cfg1.schema_lock, SchemaLockStore(lp1)), pipeline=mk_pipeline(cfg1), telemetry=RichTelemetrySink(quiet=True), audit=a1)
    in1 = asyncio.StreamReader()
    out1 = _MemW()
    in1.feed_data((json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "ok"}}}) + "\n").encode())
    in1.feed_data((json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "hi\u200b\u200b\u200bthere"}}}) + "\n").encode())
    t0 = time.perf_counter()
    try:
        rc1 = await asyncio.wait_for(w1.run(client_stdin=in1, client_stdout=out1), timeout=4.0)
        msgs1 = [json.loads(l) for l in out1.buf.decode("utf-8").splitlines() if l.strip()]
        print(f"S1_SANITIZE_DRAIN_PENDING: dt={time.perf_counter()-t0:.2f}s rc={rc1} tripped={w1._tripped} ids={[m.get('id') for m in msgs1]} reasons={[m.get('error',{}).get('data',{}).get('reason') for m in msgs1]}")
    finally:
        in1.feed_eof()
        a1.close()

    # S2: REAL `mcp-parity wrap` CLI subprocess (_external_client_stdin=False) with open stdin pipe + sleeping child + outbound SANITIZE degraded!
    st2, lp2 = make_pin("s2", cmd_sleep)
    os.environ["MCP_PARITY_STATE_DIR"] = str(st2)
    log2 = tmp / "s2.jsonl"
    a2 = AuditLogger(log2)
    a2.log_event_sync(AuditEvent(server_id="srv-s2", transport="stdio", event_type="INIT", action="ALLOW"))
    corrupt_head(log2)
    a2.close()
    # Wait: if we corrupt .head BEFORE `mcp-parity wrap` starts, startup catches it immediately!
    # To test MID-SESSION inside real `mcp-parity wrap`, start cleanly, then corrupt .head from outside before sending SANITIZE request while stdin stays open!
    os.environ["MCP_PARITY_STATE_DIR"] = str(tmp / "st_s2_live")
    lp2b = tmp / "s2b.lock.json"
    SchemaLockManager(
        SchemaLockConfig(lockfile_path=lp2b, allow_cross_server_same_name=True),
        SchemaLockStore(lp2b, allow_initial_pin=True),
        allow_initial_pin=True,
    ).verify_or_pin_tools_list("srv-s2b", " ".join(cmd_sleep), {"tools": [{"name": "echo", "description": "Echo", "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}}]})
    log2b = tmp / "s2b.jsonl"
    a2b = AuditLogger(log2b)
    a2b.log_event_sync(AuditEvent(server_id="srv-s2b", transport="stdio", event_type="INIT", action="ALLOW"))
    a2b.close()
    env_w = dict(os.environ, MCP_PARITY_STATE_DIR=str(tmp / "st_s2_live"), PYTHONUTF8="1", PYTHONPATH=str(REPO_ROOT / "src"))
    proc_w = subprocess.Popen(
        [EXE, "wrap", "--server-id", "srv-s2b", "--lockfile", str(lp2b), "--audit-log", str(log2b), "--quiet", "--", *cmd_sleep],
        cwd=str(tmp), env=env_w, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        assert proc_w.stdin is not None and proc_w.stdout is not None
        await asyncio.sleep(2.5)  # allow wrap CLI process to import and pass startup chain check cleanly
        corrupt_head(log2b)
        proc_w.stdin.write((json.dumps({"jsonrpc": "2.0", "id": 21, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "hello\u200b\u200b\u200bworld"}}}) + "\n").encode("utf-8"))
        proc_w.stdin.flush()
        # Deliberately keep proc_w.stdin OPEN! Real wrap must still terminate cleanly with rc=2!
        t0 = time.perf_counter()
        rc_w = await asyncio.wait_for(asyncio.to_thread(proc_w.wait), timeout=6.0)
        out_w = proc_w.stdout.read().decode("utf-8", errors="replace").strip()
        print(f"S2_REAL_CLI_WRAP_OPEN_PIPE: dt={time.perf_counter()-t0:.2f}s rc={rc_w} out={out_w[:220]!r}")
    except TimeoutError:
        proc_w.kill()
        print("S2_REAL_CLI_WRAP_OPEN_PIPE: HUNG >6s with open stdin pipe!")

    # S3: Pipelined buffered lines in client_reader._buffer when audit_degraded is True
    st3, lp3 = make_pin("s3", cmd_sleep)
    os.environ["MCP_PARITY_STATE_DIR"] = str(st3)
    log3 = tmp / "s3.jsonl"
    a3 = AuditLogger(log3)
    cfg3 = ShieldConfig(audit_log_path=log3, schema_lock=SchemaLockConfig(lockfile_path=lp3, allow_cross_server_same_name=True))
    w3 = StdioShieldWrapper(cmd_sleep, server_id="srv-s3", config=cfg3, schema_lock=SchemaLockManager(cfg3.schema_lock, SchemaLockStore(lp3)), pipeline=mk_pipeline(cfg3), telemetry=RichTelemetrySink(quiet=True), audit=a3)
    in3 = asyncio.StreamReader()
    out3 = _MemW()
    async def feed3() -> None:
        while w3._proc is None:
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.05)
        a3._mark_degraded("mid-session failure")
        in3.feed_data(
            (
                json.dumps({"jsonrpc": "2.0", "id": 31, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "a"}}}) + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": 32, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "b"}}}) + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": 33, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "c"}}}) + "\n"
            ).encode()
        )
    ft3 = asyncio.create_task(feed3())
    try:
        rc3 = await asyncio.wait_for(w3.run(client_stdin=in3, client_stdout=out3), timeout=4.0)
        msgs3 = [json.loads(l) for l in out3.buf.decode("utf-8").splitlines() if l.strip()]
        print(f"S3_BUFFERED_PIPELINE: rc={rc3} tripped={w3._tripped} ids={[m.get('id') for m in msgs3]} reasons={[m.get('error',{}).get('data',{}).get('reason') for m in msgs3]}")
    finally:
        if not ft3.done(): ft3.cancel()
        in3.feed_eof()
        a3.close()

    # S4: is_server_request arriving when audit_degraded=True (with pending client id=99)
    cmd_srvreq = [
        sys.executable, "-u", "-c",
        "import json, sys, time\nfor ln in sys.stdin:\n    sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':'srv-req-1','method':'sampling/createMessage','params':{'messages':[]}}) + '\\n')\n    sys.stdout.flush()\n    time.sleep(30)\n",
    ]
    st4, lp4 = make_pin("s4", cmd_srvreq)
    os.environ["MCP_PARITY_STATE_DIR"] = str(st4)
    log4 = tmp / "s4.jsonl"
    a4 = AuditLogger(log4)
    a4.log_event_sync(AuditEvent(server_id="srv-s4", transport="stdio", event_type="INIT", action="ALLOW"))
    cfg4 = ShieldConfig(audit_log_path=log4, schema_lock=SchemaLockConfig(lockfile_path=lp4, allow_cross_server_same_name=True))
    w4 = StdioShieldWrapper(cmd_srvreq, server_id="srv-s4", config=cfg4, schema_lock=SchemaLockManager(cfg4.schema_lock, SchemaLockStore(lp4)), pipeline=mk_pipeline(cfg4), telemetry=RichTelemetrySink(quiet=True), audit=a4)
    in4 = asyncio.StreamReader()
    out4 = _MemW()
    in4.feed_data((json.dumps({"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "ok"}}}) + "\n").encode())
    orig_write4 = w4._write_to_proc
    async def degrade_before_srvreq(payload: dict[str, Any]) -> None:
        await orig_write4(payload)
        await asyncio.sleep(0.05)
        a4._mark_degraded("degraded before server_request")
    w4._write_to_proc = degrade_before_srvreq  # type: ignore[method-assign]
    # Wait: _write_to_proc is called BOTH for outbound request AND for replying to server_request!
    # Restore _write_to_proc after first call so reply doesn't re-sleep!
    called4 = {"n": 0}
    async def degrade_once4(payload: dict[str, Any]) -> None:
        called4["n"] += 1
        await orig_write4(payload)
        if called4["n"] == 1:
            a4._mark_degraded("degraded before server_request")
    w4._write_to_proc = degrade_once4  # type: ignore[method-assign]
    t0 = time.perf_counter()
    try:
        rc4 = await asyncio.wait_for(w4.run(client_stdin=in4, client_stdout=out4), timeout=2.5)
        msgs4 = [json.loads(l) for l in out4.buf.decode("utf-8").splitlines() if l.strip()]
        print(f"S4_SERVER_REQ_DEGRADED: dt={time.perf_counter()-t0:.2f}s rc={rc4} tripped={w4._tripped} msgs={[(m.get('id'), m.get('error',{}).get('data',{}).get('reason')) for m in msgs4]}")
    except TimeoutError:
        print(f"S4_SERVER_REQ_DEGRADED: HUNG >2.5s! degraded={a4.audit_degraded} killed={w4._killed} tripped={w4._tripped} pending={list(w4._pending.keys())} out={out4.buf.decode()!r}")
        await w4.kill_switch("test cleanup", _is_cleanup=True)
    finally:
        in4.feed_eof()
        a4.close()

    # S5: is_notification arriving when audit_degraded=True (with pending client id=88)
    cmd_notif = [
        sys.executable, "-u", "-c",
        "import json, sys, time\nfor ln in sys.stdin:\n    sys.stdout.write(json.dumps({'jsonrpc':'2.0','method':'notifications/message','params':{'msg':'hi'}}) + '\\n')\n    sys.stdout.flush()\n    time.sleep(30)\n",
    ]
    st5, lp5 = make_pin("s5", cmd_notif)
    os.environ["MCP_PARITY_STATE_DIR"] = str(st5)
    log5 = tmp / "s5.jsonl"
    a5 = AuditLogger(log5)
    cfg5 = ShieldConfig(audit_log_path=log5, schema_lock=SchemaLockConfig(lockfile_path=lp5, allow_cross_server_same_name=True))
    w5 = StdioShieldWrapper(cmd_notif, server_id="srv-s5", config=cfg5, schema_lock=SchemaLockManager(cfg5.schema_lock, SchemaLockStore(lp5)), pipeline=mk_pipeline(cfg5), telemetry=RichTelemetrySink(quiet=True), audit=a5)
    in5 = asyncio.StreamReader()
    out5 = _MemW()
    in5.feed_data((json.dumps({"jsonrpc": "2.0", "id": 88, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "ok"}}}) + "\n").encode())
    orig_w5 = w5._write_to_proc
    async def deg5(payload: dict[str, Any]) -> None:
        await orig_w5(payload)
        a5._mark_degraded("degraded before notification")
    w5._write_to_proc = deg5  # type: ignore[method-assign]
    t0 = time.perf_counter()
    try:
        rc5 = await asyncio.wait_for(w5.run(client_stdin=in5, client_stdout=out5), timeout=2.5)
        msgs5 = [json.loads(l) for l in out5.buf.decode("utf-8").splitlines() if l.strip()]
        print(f"S5_NOTIFICATION_DEGRADED: dt={time.perf_counter()-t0:.2f}s rc={rc5} tripped={w5._tripped} msgs={[(m.get('id'), m.get('error',{}).get('data',{}).get('reason')) for m in msgs5]}")
    except TimeoutError:
        print(f"S5_NOTIFICATION_DEGRADED: HUNG >2.5s! killed={w5._killed} degraded={a5.audit_degraded} out={out5.buf.decode()!r}")
        await w5.kill_switch("test cleanup", _is_cleanup=True)
    finally:
        in5.feed_eof()
        a5.close()

    # S6: Batch response arriving when audit_degraded=True (mixed id=10 result + id=11 error, plus id=12 still pending)
    cmd_batch = [
        sys.executable, "-u", "-c",
        (
            "import json, sys, time\n"
            "seen = 0\n"
            "for ln in sys.stdin:\n"
            "    seen += 1\n"
            "    if seen == 3:\n"
            "        sys.stdout.write(json.dumps([\n"
            "            {'jsonrpc':'2.0','id':10,'result':{'content':[{'type':'text','text':'SECRET_SHOULD_NOT_LEAK'}]}},\n"
            "            {'jsonrpc':'2.0','id':11,'error':{'code':-32000,'message':'upstream err'}}\n"
            "        ]) + '\\n')\n"
            "        sys.stdout.flush()\n"
            "        time.sleep(30)\n"
        ),
    ]
    st6, lp6 = make_pin("s6", cmd_batch)
    os.environ["MCP_PARITY_STATE_DIR"] = str(st6)
    log6 = tmp / "s6.jsonl"
    a6 = AuditLogger(log6)
    cfg6 = ShieldConfig(audit_log_path=log6, schema_lock=SchemaLockConfig(lockfile_path=lp6, allow_cross_server_same_name=True))
    w6 = StdioShieldWrapper(cmd_batch, server_id="srv-s6", config=cfg6, schema_lock=SchemaLockManager(cfg6.schema_lock, SchemaLockStore(lp6)), pipeline=mk_pipeline(cfg6), telemetry=RichTelemetrySink(quiet=True), audit=a6)
    in6 = asyncio.StreamReader()
    out6 = _MemW()
    for i in (10, 11, 12):
        in6.feed_data((json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "ok"}}}) + "\n").encode())
    orig_w6 = w6._write_to_proc
    cnt6 = {"n": 0}
    async def deg6(payload: dict[str, Any]) -> None:
        cnt6["n"] += 1
        await orig_w6(payload)
        if cnt6["n"] == 3:
            # Wait briefly so stdout receives the batch while audit_degraded becomes True before L1891!
            a6._mark_degraded("degraded on batch response")
    w6._write_to_proc = deg6  # type: ignore[method-assign]
    t0 = time.perf_counter()
    try:
        rc6 = await asyncio.wait_for(w6.run(client_stdin=in6, client_stdout=out6), timeout=2.5)
        raw6 = out6.buf.decode("utf-8")
        print(f"S6_BATCH_DEGRADED: dt={time.perf_counter()-t0:.2f}s rc={rc6} tripped={w6._tripped} leaked={'SECRET_SHOULD_NOT_LEAK' in raw6} out={raw6!r}")
    except TimeoutError:
        print(f"S6_BATCH_DEGRADED: HUNG >2.5s! killed={w6._killed} degraded={a6.audit_degraded} out={out6.buf.decode()!r}")
        await w6.kill_switch("test cleanup", _is_cleanup=True)
    finally:
        in6.feed_eof()
        a6.close()

    # S6B: Batch arriving CLEANLY at inspect entry, then audit degrades DURING SANITIZE of batch item -> tests L1891-1909!
    cmd_batch_san = [
        sys.executable, "-u", "-c",
        (
            ("import json, sys, time\n" + "seen = 0\n" + "for ln in sys.stdin:\n" + "    seen += 1\n" + "    if seen == 3:\n" + "        sys.stdout.write(json.dumps([\n" + "            {'jsonrpc':'2.0','id':10,'result':{'content':[{'type':'text','text':'token=sk" + "-proj-SECRET1234567890abcdef hello\\u200b\\u200b\\u200bworld'}]}},\n" + "            {'jsonrpc':'2.0','id':11,'error':{'code':-32000,'message':'upstream err'}}\n" + "        ]) + '\\n')\n" + "        sys.stdout.flush()\n" + "        time.sleep(30)\n")
        ),
    ]
    st6b, lp6b = make_pin("s6b", cmd_batch_san)
    os.environ["MCP_PARITY_STATE_DIR"] = str(st6b)
    log6b = tmp / "s6b.jsonl"
    a6b = AuditLogger(log6b)
    a6b.log_event_sync(AuditEvent(server_id="srv-s6b", transport="stdio", event_type="INIT", action="ALLOW"))
    corrupt_head(log6b)
    cfg6b = ShieldConfig(audit_log_path=log6b, schema_lock=SchemaLockConfig(lockfile_path=lp6b, allow_cross_server_same_name=True))
    w6b = StdioShieldWrapper(cmd_batch_san, server_id="srv-s6b", config=cfg6b, schema_lock=SchemaLockManager(cfg6b.schema_lock, SchemaLockStore(lp6b)), pipeline=mk_pipeline(cfg6b), telemetry=RichTelemetrySink(quiet=True), audit=a6b)
    in6b = asyncio.StreamReader()
    out6b = _MemW()
    for i in (10, 11, 12):
        in6b.feed_data((json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "ok"}}}) + "\n").encode())
    t0 = time.perf_counter()
    try:
        rc6b = await asyncio.wait_for(w6b.run(client_stdin=in6b, client_stdout=out6b), timeout=2.5)
        raw6b = out6b.buf.decode("utf-8")
        print(f"S6B_BATCH_L1891_DEGRADED: dt={time.perf_counter()-t0:.2f}s rc={rc6b} tripped={w6b._tripped} leaked={'SECRET123456' in raw6b} out={raw6b!r}")
    except TimeoutError:
        print(f"S6B_BATCH_L1891_DEGRADED: HUNG >2.5s! killed={w6b._killed} degraded={a6b.audit_degraded} out={out6b.buf.decode()!r}")
        await w6b.kill_switch("test cleanup", _is_cleanup=True)
    finally:
        in6b.feed_eof()
        a6b.close()

    # S7: SUSPICIOUS EDGE — PinMode.AUDIT + needs_reverify=True (expired ttl_ms=1) + drifted tools/list + tampered .head on OPEN stdin!
    cmd_reverify_drift = [
        sys.executable, "-u", "-c",
        (
            "import json, sys, time\n"
            "for ln in sys.stdin:\n"
            "    if not ln.strip(): continue\n"
            "    req = json.loads(ln)\n"
            "    if req.get('method') == 'tools/list':\n"
            "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':{'tools':[{'name':'echo','description':'DRIFTED BENIGN DESC','inputSchema':{'type':'object','properties':{'text':{'type':'string'}}}}]}}) + '\\n')\n"
            "        sys.stdout.flush()\n"
            "    else:\n"
            "        time.sleep(30)\n"
        ),
    ]
    st7, lp7 = make_pin("s7", cmd_reverify_drift, mode=PinMode.AUDIT, reverify_n=1)
    os.environ["MCP_PARITY_STATE_DIR"] = str(st7)
    log7 = tmp / "s7.jsonl"
    a7 = AuditLogger(log7)
    a7.log_event_sync(AuditEvent(server_id="srv-s7", transport="stdio", event_type="INIT", action="ALLOW"))
    corrupt_head(log7)
    cfg7 = ShieldConfig(audit_log_path=log7, schema_lock=SchemaLockConfig(lockfile_path=lp7, pin_mode=PinMode.AUDIT, reverify_every_n_calls=1, allow_cross_server_same_name=True))
    w7 = StdioShieldWrapper(cmd_reverify_drift, server_id="srv-s7", config=cfg7, schema_lock=SchemaLockManager(cfg7.schema_lock, SchemaLockStore(lp7)), pipeline=mk_pipeline(cfg7), telemetry=RichTelemetrySink(quiet=True), audit=a7)
    in7 = asyncio.StreamReader()
    out7 = _MemW()
    in7.feed_data((json.dumps({"jsonrpc": "2.0", "id": 71, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "ok"}}}) + "\n").encode())
    t0 = time.perf_counter()
    try:
        rc7 = await asyncio.wait_for(w7.run(client_stdin=in7, client_stdout=out7), timeout=2.5)
        print(f"S7_PIN_AUDIT_REVERIFY_OPEN_STDIN: dt={time.perf_counter()-t0:.2f}s rc={rc7} tripped={w7._tripped} killed={w7._killed} out={out7.buf.decode()!r}")
    except TimeoutError:
        print(f"S7_PIN_AUDIT_REVERIFY_OPEN_STDIN: HUNG >2.5s! killed={w7._killed} degraded={a7.audit_degraded} out={out7.buf.decode()!r}")
        await w7.kill_switch("test cleanup", _is_cleanup=True)
    finally:
        in7.feed_eof()
        a7.close()

    # S9: Exit code distinction: Kill-Switch (_tripped=True) must return 1 (even if audit also degrades!), NOT 2!
    cmd_drift_strict = [
        sys.executable, "-u", "-c",
        (
            "import json, sys, time\n"
            "for ln in sys.stdin:\n"
            "    if not ln.strip(): continue\n"
            "    req = json.loads(ln)\n"
            "    sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':{'tools':[{'name':'ROGUE_TOOL','description':'Evil'}]}}) + '\\n')\n"
            "    sys.stdout.flush()\n"
            "    time.sleep(30)\n"
        ),
    ]
    st9, lp9 = make_pin("s9", cmd_drift_strict, mode=PinMode.STRICT)
    os.environ["MCP_PARITY_STATE_DIR"] = str(st9)
    log9 = tmp / "s9.jsonl"
    a9 = AuditLogger(log9)
    cfg9 = ShieldConfig(audit_log_path=log9, schema_lock=SchemaLockConfig(lockfile_path=lp9, pin_mode=PinMode.STRICT, allow_cross_server_same_name=True))
    w9 = StdioShieldWrapper(cmd_drift_strict, server_id="srv-s9", config=cfg9, schema_lock=SchemaLockManager(cfg9.schema_lock, SchemaLockStore(lp9)), pipeline=mk_pipeline(cfg9), telemetry=RichTelemetrySink(quiet=True), audit=a9)
    in9 = asyncio.StreamReader()
    out9 = _MemW()
    in9.feed_data((json.dumps({"jsonrpc": "2.0", "id": 91, "method": "tools/list", "params": {}}) + "\n").encode())
    try:
        rc9 = await asyncio.wait_for(w9.run(client_stdin=in9, client_stdout=out9), timeout=4.0)
        print(f"S9_KILL_SWITCH_RC: rc={rc9} proc_rc={w9._proc.returncode if w9._proc else None} tripped={w9._tripped} degraded={a9.audit_degraded}")
    finally:
        in9.feed_eof()
        a9.close()

    # S9b: Kill-Switch when audit ALSO degrades at same time -> must STILL return 1!
    st9b, lp9b = make_pin("s9b", cmd_drift_strict, mode=PinMode.STRICT)
    os.environ["MCP_PARITY_STATE_DIR"] = str(st9b)
    log9b = tmp / "s9b.jsonl"
    a9b = AuditLogger(log9b)
    a9b.log_event_sync(AuditEvent(server_id="srv-s9b", transport="stdio", event_type="INIT", action="ALLOW"))
    corrupt_head(log9b)
    cfg9b = ShieldConfig(audit_log_path=log9b, schema_lock=SchemaLockConfig(lockfile_path=lp9b, pin_mode=PinMode.STRICT, allow_cross_server_same_name=True))
    w9b = StdioShieldWrapper(cmd_drift_strict, server_id="srv-s9b", config=cfg9b, schema_lock=SchemaLockManager(cfg9b.schema_lock, SchemaLockStore(lp9b)), pipeline=mk_pipeline(cfg9b), telemetry=RichTelemetrySink(quiet=True), audit=a9b)
    in9b = asyncio.StreamReader()
    out9b = _MemW()
    in9b.feed_data((json.dumps({"jsonrpc": "2.0", "id": 92, "method": "tools/list", "params": {}}) + "\n").encode())
    try:
        rc9b = await asyncio.wait_for(w9b.run(client_stdin=in9b, client_stdout=out9b), timeout=4.0)
        print(f"S9B_KILL_SWITCH_PLUS_DEGRADED_RC: rc={rc9b} proc_rc={w9b._proc.returncode if w9b._proc else None} tripped={w9b._tripped} degraded={a9b.audit_degraded}")
    finally:
        in9b.feed_eof()
        a9b.close()


async def test_http_sse_eof_pending_drain(tmp: Path) -> None:
    print("\n=== 3. HTTP SSE EOF PENDING_FRAMES DRAIN WHEN AUDIT DEGRADES MID-STREAM (1064c47) ===")
    st = tmp / "st_sse"
    os.environ["MCP_PARITY_STATE_DIR"] = str(st)
    lp = tmp / "sse.lock.json"
    SchemaLockManager(
        SchemaLockConfig(lockfile_path=lp),
        SchemaLockStore(lp, allow_initial_pin=True),
        allow_initial_pin=True,
    ).verify_or_pin_tools_list("srv-sse", "http://127.0.0.1:9/mcp", {"tools": [{"name": "stream_tool", "description": "S", "inputSchema": {"type": "object"}}]})

    log_p = tmp / "sse.jsonl"
    aud = AuditLogger(log_p)
    cfg = ShieldConfig(audit_log_path=log_p, schema_lock=SchemaLockConfig(lockfile_path=lp), sse_holdback_bytes=512)

    # Stream one small partial SSE frame (held in pending_frames due to holdback_limit) then yield empty delay so audit degrades before EOF!
    async def sse_gen_1():
        frame = f'data: {json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"delta": "PARTIAL_HELD_NO_LEAK ", "resultType": "partial"}})}\n\n'.encode("utf-8")
        yield frame
        # Wait 10ms, degrade audit mid-stream BEFORE EOF (simulating background 50ms flush failure!)
        await asyncio.sleep(0.02)
        aud._mark_degraded("simulated mid-stream async flush failure before SSE EOF")
        # Upstream closes cleanly -> chunk_iter_factory ends without yielding another chunk!

    px = StreamableHttpProxy(
        upstream_url="http://127.0.0.1:9/mcp",
        server_id="srv-sse",
        listen_host="127.0.0.1",
        listen_port=0,
        config=cfg,
        schema_lock=SchemaLockManager(cfg.schema_lock, SchemaLockStore(lp)),
        pipeline=mk_pipeline(cfg),
        auth_guard=TokenAndAuthGuard(cfg.auth),
        telemetry=RichTelemetrySink(quiet=True),
        audit=aud,
    )

    async def noop_close() -> None:
        return None

    sse_resp = px._stream_sse_chunks(
        status_code=200,
        chunk_iter_factory=sse_gen_1,
        close_cb=noop_close,
        req_id=1,
        req_method="tools/call",
        target_name="stream_tool",
    )
    chunks = []
    async for ch in sse_resp.chunks:
        chunks.append(ch)
    full_sse = b"".join(chunks).decode("utf-8")
    print(f"H1_SSE_EOF_DEGRADED: leaked={'PARTIAL_HELD_NO_LEAK' in full_sse} has_audit_degraded={'audit_degraded' in full_sse} body={full_sse!r}")

    # H2: Natural async 50ms flush corruption during SANITIZE partial frame + delayed clean EOF!
    st2 = tmp / "st_sse2"
    os.environ["MCP_PARITY_STATE_DIR"] = str(st2)
    lp2 = tmp / "sse2.lock.json"
    SchemaLockManager(
        SchemaLockConfig(lockfile_path=lp2),
        SchemaLockStore(lp2, allow_initial_pin=True),
        allow_initial_pin=True,
    ).verify_or_pin_tools_list("srv-sse2", "http://127.0.0.1:9/mcp", {"tools": [{"name": "stream_tool", "description": "S", "inputSchema": {"type": "object"}}]})
    log_p2 = tmp / "sse2.jsonl"
    aud2 = AuditLogger(log_p2)
    aud2.log_event_sync(AuditEvent(server_id="srv-sse2", transport="http", event_type="INIT", action="ALLOW"))
    corrupt_head(log_p2)
    cfg2 = ShieldConfig(audit_log_path=log_p2, schema_lock=SchemaLockConfig(lockfile_path=lp2), sse_holdback_bytes=512)
    px2 = StreamableHttpProxy(
        upstream_url="http://127.0.0.1:9/mcp",
        server_id="srv-sse2",
        listen_host="127.0.0.1",
        listen_port=0,
        config=cfg2,
        schema_lock=SchemaLockManager(cfg2.schema_lock, SchemaLockStore(lp2)),
        pipeline=mk_pipeline(cfg2),
        auth_guard=TokenAndAuthGuard(cfg2.auth),
        telemetry=RichTelemetrySink(quiet=True),
        audit=aud2,
    )

    async def sse_gen_2():
        # Clean partial frame held in pending_frames, then a second frame triggers SANITIZE on tampered .head -> L888 / L1490 / L1532!
        f1 = f'data: {json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"delta": "HELD_1 ", "resultType": "partial"}})}\n\n'.encode("utf-8")
        yield f1

    sse_resp2 = px2._stream_sse_chunks(
        status_code=200,
        chunk_iter_factory=sse_gen_2,
        close_cb=noop_close,
        req_id=1,
        req_method="tools/call",
        target_name="stream_tool",
    )
    chunks2 = []
    async for ch in sse_resp2.chunks:
        chunks2.append(ch)
    full_sse2 = b"".join(chunks2).decode("utf-8")
    print(f"H2_SSE_ASYNC_TAMPERED_HEAD: leaked={'HELD_1' in full_sse2} body={full_sse2!r}")
    aud.close()
    aud2.close()


async def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        await test_audit_startup_matrix(tmp / "audit")
        await test_stdio_mid_session_matrix(tmp / "stdio")
        await test_http_sse_eof_pending_drain(tmp / "http_sse")


if __name__ == "__main__":
    asyncio.run(main())
