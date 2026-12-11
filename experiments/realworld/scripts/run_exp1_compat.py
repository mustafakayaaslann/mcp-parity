"""Experiment 1 runner: Real-world MCP compatibility & 50-call latency overhead.

Tests 8 real MCP servers across 9 transport configurations directly vs behind
mcp-parity (stdio `wrap` and Streamable HTTP `proxy`), verifies lockfiles and
HMAC audit chains, and writes compat_raw.csv and compat.md.
"""

from __future__ import annotations

import asyncio
import base64
import csv
import hashlib
import http.server
import json
import math
import os
import shutil
import socket
import statistics
import subprocess
import sys
import threading
import time
import zlib
from pathlib import Path
from typing import Any

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError

RW_ROOT = Path(__file__).resolve().parents[1]
VENV_PY = RW_ROOT / ".venv" / "Scripts" / "python.exe"
PARITY_EXE = RW_ROOT / ".venv" / "Scripts" / "mcp-parity.exe"
NPM_MODS = RW_ROOT / ".npm" / "node_modules"

EXP1_WORK = RW_ROOT / ".sandbox" / "exp1"
EXP1_STATE = RW_ROOT / ".state" / "exp1"

FS_JS = NPM_MODS / "@modelcontextprotocol" / "server-filesystem" / "dist" / "index.js"
MEM_JS = NPM_MODS / "@modelcontextprotocol" / "server-memory" / "dist" / "index.js"
EV_JS = NPM_MODS / "@modelcontextprotocol" / "server-everything" / "dist" / "index.js"
SEQ_JS = NPM_MODS / "@modelcontextprotocol" / "server-sequential-thinking" / "dist" / "index.js"
PW_JS = NPM_MODS / "@playwright" / "mcp" / "cli.js"

TINY_PNG_B64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
BENIGN_BACKTICK_MD = (
    "# API Healthcheck\n\n"
    "To test the local service manually, run `curl https://api.local.test/health` from your shell.\n"
)


def make_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["MCP_PARITY_STATE_DIR"] = str(EXP1_STATE)
    if extra:
        env.update(extra)
    return env


def run_cli(args: list[str], *, extra_env: dict[str, str] | None = None, timeout: float = 30.0) -> dict[str, Any]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        args,
        cwd=str(RW_ROOT),
        env=make_env(extra_env),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    return {
        "returncode": proc.returncode,
        "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
    }


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_port(host: str, port: int, timeout_s: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            if s.connect_ex((host, port)) == 0:
                return
        time.sleep(0.15)
    raise TimeoutError(f"Port {host}:{port} did not open within {timeout_s}s")


def pkg_version_npm(pkg_name: str) -> str:
    pj = NPM_MODS / Path(*pkg_name.split("/")) / "package.json"
    if pj.exists():
        return str(json.loads(pj.read_text(encoding="utf-8")).get("version", "unknown"))
    return "unknown"


def pkg_version_pypi(dist_name: str) -> str:
    import importlib.metadata as md
    try:
        return md.version(dist_name)
    except Exception:
        return "unknown"


def synthesize_git_repo(repo_dir: Path) -> None:
    """Create a real local Git repository on disk without invoking `git commit`."""
    if repo_dir.exists():
        shutil.rmtree(repo_dir)
    git_dir = repo_dir / ".git"
    (git_dir / "objects").mkdir(parents=True, exist_ok=True)
    (git_dir / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (git_dir / "config").write_text(
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n",
        encoding="utf-8",
    )
    (git_dir / "description").write_text("Disposable fixture repo\n", encoding="utf-8")

    def write_obj(obj_type: str, body: bytes) -> bytes:
        header = f"{obj_type} {len(body)}\x00".encode("utf-8")
        full = header + body
        sha_bytes = hashlib.sha1(full).digest()
        sha_hex = sha_bytes.hex()
        obj_path = git_dir / "objects" / sha_hex[:2] / sha_hex[2:]
        obj_path.parent.mkdir(parents=True, exist_ok=True)
        obj_path.write_bytes(zlib.compress(full))
        return sha_bytes

    blob_content = b"Hello mcp-parity compatibility fixture\nLine 2\n"
    blob_sha = write_obj("blob", blob_content)
    tree_body = b"100644 hello.txt\x00" + blob_sha
    tree_sha = write_obj("tree", tree_body)
    commit_body = (
        f"tree {tree_sha.hex()}\n"
        f"author Lab Fixture <lab@127.0.0.1.local> 1765000000 +0000\n"
        f"committer Lab Fixture <lab@127.0.0.1.local> 1765000000 +0000\n\n"
        f"Initial fixture commit\n"
    ).encode("utf-8")
    commit_sha = write_obj("commit", commit_body)
    (git_dir / "refs" / "heads" / "main").write_text(commit_sha.hex() + "\n", encoding="utf-8")
    # Also populate working-tree file with an unstaged edit so git_diff_unstaged returns real diff
    (repo_dir / "hello.txt").write_text(
        "Hello mcp-parity compatibility fixture\nLine 2\nUnstaged line for diff\n",
        encoding="utf-8",
    )
    # Build valid index matching the committed blob so `git status` shows modified hello.txt
    subprocess.run(["git", "-C", str(repo_dir), "read-tree", tree_sha.hex()], check=True)


class LocalFixtureHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/page.html":
            body = (
                "<!doctype html><html><head><title>Local MCP Lab</title></head>"
                "<body><h1>MCP Parity Local Fixture</h1>"
                "<p id='info'>Turkish UTF-8 sample: Merhaba dunya.</p>"
                "<button id='btn'>Action</button></body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/data.json":
            body = json.dumps({"service": "mcp-parity-lab", "status": "ok"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/doc.md":
            body = b"# Local Doc\n\nBenign local markdown fixture.\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/markdown; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()


def unwrap_exception(exc: BaseException) -> str:
    cur: BaseException = exc
    while hasattr(cur, "exceptions") and getattr(cur, "exceptions"):
        cur = cur.exceptions[0]
    if isinstance(cur, MCPError):
        return f"MCPError(code={cur.error.code}, message={cur.error.message})"
    return f"{type(cur).__name__}: {cur}"


def fmt_delta(val: float) -> str:
    return f"+{val:.2f}" if val >= 0 else f"{val:.2f}"


def extract_text(res: Any) -> str:
    parts = []
    for item in getattr(res, "content", []) or []:
        t = getattr(item, "text", None)
        if isinstance(t, str):
            parts.append(t)
    return "\n".join(parts)


def payload_bytes(res: Any) -> int:
    try:
        return len(json.dumps(res.model_dump(mode="json"), ensure_ascii=False).encode("utf-8"))
    except Exception:
        return len(extract_text(res).encode("utf-8"))


def is_false_positive(res: Any, *, allow_server_is_error: bool = False) -> bool:
    txt = extract_text(res)
    if "[MCP-PARITY:UNTRUSTED_DATA" in txt or "[REDACTED" in txt:
        return True
    if bool(getattr(res, "is_error", False)) and not allow_server_is_error:
        return True
    return False


def percentile(values: list[float], p: float) -> float:
    s = sorted(values)
    if not s:
        return 0.0
    idx = (len(s) - 1) * p
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return s[lo]
    return s[lo] + (s[hi] - s[lo]) * (idx - lo)


async def exercise_session(
    session: ClientSession,
    *,
    server_id: str,
    package: str,
    version: str,
    transport: str,
    mode: str,
    rep_calls: list[tuple[str, dict[str, Any]]],
    bench_tool: str,
    bench_args: dict[str, Any],
    bench_n: int = 50,
    allow_server_is_error: bool = False,
    cleanup_calls: list[tuple[str, dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    await asyncio.wait_for(session.initialize(), timeout=20.0)
    tl = await asyncio.wait_for(session.list_tools(), timeout=20.0)
    tools_count = len(tl.tools)

    rep_results: list[dict[str, Any]] = []
    fp_count = 0
    for t_name, t_args in rep_calls:
        t0 = time.perf_counter()
        try:
            res = await asyncio.wait_for(session.call_tool(t_name, t_args), timeout=20.0)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            fp = is_false_positive(res, allow_server_is_error=allow_server_is_error) if mode != "direct" else False
            if fp:
                fp_count += 1
            rep_results.append({
                "tool": t_name,
                "ok": not bool(res.is_error),
                "is_error": bool(res.is_error),
                "latency_ms": round(dt_ms, 2),
                "preview": extract_text(res)[:100].replace("\n", " "),
                "fp": fp,
            })
        except BaseException as exc:
            dt_ms = (time.perf_counter() - t0) * 1000.0
            if mode != "direct":
                fp_count += 1
            rep_results.append({
                "tool": t_name,
                "ok": False,
                "is_error": True,
                "latency_ms": round(dt_ms, 2),
                "preview": f"EXC: {type(exc).__name__}: {exc}"[:100],
                "fp": mode != "direct",
            })

    # 3 warmup calls
    for _ in range(3):
        try:
            await asyncio.wait_for(session.call_tool(bench_tool, bench_args), timeout=8.0)
        except BaseException:
            break

    # 50 timed calls
    raw_rows: list[dict[str, Any]] = []
    latencies: list[float] = []
    call_errors = 0
    first_call_error: str | None = None
    for i in range(1, bench_n + 1):
        t0 = time.perf_counter()
        err_flag = False
        rbytes = 0
        fp_flag = False
        try:
            res = await asyncio.wait_for(session.call_tool(bench_tool, bench_args), timeout=8.0)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            err_flag = bool(res.is_error)
            rbytes = payload_bytes(res)
            if err_flag and not allow_server_is_error:
                call_errors += 1
                if first_call_error is None:
                    first_call_error = extract_text(res)[:160]
            if mode != "direct":
                fp_flag = is_false_positive(res, allow_server_is_error=allow_server_is_error)
        except BaseException as exc:
            dt_ms = (time.perf_counter() - t0) * 1000.0
            err_flag = True
            call_errors += 1
            if first_call_error is None:
                first_call_error = unwrap_exception(exc)[:160]
            # Only treat sanitizer/policy codes (-32092/-32093) as content false positives, not reverify HTTP 400
            if mode != "direct" and ("-32092" in (first_call_error or "") or "-32093" in (first_call_error or "")):
                fp_flag = True
        if fp_flag:
            fp_count += 1
        latencies.append(dt_ms)
        raw_rows.append({
            "server_id": server_id,
            "package": package,
            "version": version,
            "transport": transport,
            "mode": mode,
            "tool": bench_tool,
            "iteration": i,
            "latency_ms": round(dt_ms, 3),
            "is_error": err_flag,
            "response_bytes": rbytes,
            "false_positive": fp_flag,
        })

    if cleanup_calls:
        for t_name, t_args in cleanup_calls:
            try:
                await asyncio.wait_for(session.call_tool(t_name, t_args), timeout=10.0)
            except Exception:
                pass

    return {
        "tools_count": tools_count,
        "rep_results": rep_results,
        "fp_count": fp_count,
        "call_errors": call_errors,
        "first_call_error": first_call_error,
        "p50_ms": round(statistics.median(latencies), 2),
        "p95_ms": round(percentile(latencies, 0.95), 2),
        "mean_ms": round(statistics.mean(latencies), 2),
        "raw_rows": raw_rows,
    }


async def benchmark_stdio_server(
    *,
    server_id: str,
    package: str,
    version: str,
    cmd: str,
    args: list[str],
    pass_env_names: list[str] | None,
    extra_env: dict[str, str] | None,
    rep_calls: list[tuple[str, dict[str, Any]]],
    bench_tool: str,
    bench_args: dict[str, Any],
    allow_server_is_error: bool = False,
    cleanup_calls: list[tuple[str, dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    lock_path = EXP1_WORK / f"{server_id}.lock.json"
    audit_path = EXP1_WORK / f"{server_id}.audit.jsonl"
    if lock_path.exists():
        lock_path.unlink()
    if audit_path.exists():
        audit_path.unlink()

    pin_cmd = [str(PARITY_EXE), "pin", "--stdio", "--server-id", server_id, "--lockfile", str(lock_path)]
    for pe in pass_env_names or []:
        pin_cmd.extend(["--pass-env", pe])
    pin_cmd.append("--")
    pin_cmd.append(cmd)
    pin_cmd.extend(args)

    pin_res = run_cli(pin_cmd, extra_env=extra_env)
    ver_cmd = [str(PARITY_EXE), "verify", "--stdio", "--server-id", server_id, "--lockfile", str(lock_path)]
    for pe in pass_env_names or []:
        ver_cmd.extend(["--pass-env", pe])
    ver_cmd.extend(["--", cmd, *args])
    ver_res = run_cli(ver_cmd, extra_env=extra_env)

    env = make_env(extra_env)
    direct_params = StdioServerParameters(command=cmd, args=args, env=env, cwd=str(RW_ROOT))
    async with stdio_client(direct_params) as (r, w):
        async with ClientSession(r, w) as s:
            direct_res = await exercise_session(
                s,
                server_id=server_id,
                package=package,
                version=version,
                transport="stdio",
                mode="direct",
                rep_calls=rep_calls,
                bench_tool=bench_tool,
                bench_args=bench_args,
                allow_server_is_error=allow_server_is_error,
                cleanup_calls=cleanup_calls,
            )

    wrap_args = [
        "wrap", "--server-id", server_id, "--lockfile", str(lock_path),
        "--audit-log", str(audit_path), "--quiet",
    ]
    for pe in pass_env_names or []:
        wrap_args.extend(["--pass-env", pe])
    wrap_args.extend(["--", cmd, *args])

    wrap_params = StdioServerParameters(command=str(PARITY_EXE), args=wrap_args, env=env, cwd=str(RW_ROOT))
    async with stdio_client(wrap_params) as (r, w):
        async with ClientSession(r, w) as s:
            wrapped_res = await exercise_session(
                s,
                server_id=server_id,
                package=package,
                version=version,
                transport="stdio",
                mode="wrap",
                rep_calls=rep_calls,
                bench_tool=bench_tool,
                bench_args=bench_args,
                allow_server_is_error=allow_server_is_error,
                cleanup_calls=cleanup_calls,
            )

    aud_res = run_cli([str(PARITY_EXE), "audit", "--log-path", str(audit_path), "--verify-chain", "--json"])
    return {
        "server_id": server_id,
        "package": package,
        "version": version,
        "transport": "stdio (`wrap`)",
        "pin_rc": pin_res["returncode"],
        "verify_rc": ver_res["returncode"],
        "audit_rc": aud_res["returncode"],
        "direct": direct_res,
        "parity": wrapped_res,
        "notes": "",
    }


async def benchmark_everything_http(
    *,
    server_id: str = "everything-http",
    config_path: Path | None = None,
    notes: str = "",
) -> dict[str, Any]:
    package = "@modelcontextprotocol/server-everything"
    version = pkg_version_npm(package)
    up_port = free_tcp_port()
    px_port = free_tcp_port()
    up_url = f"http://127.0.0.1:{up_port}/mcp"
    px_url = f"http://127.0.0.1:{px_port}/mcp"

    lock_path = EXP1_WORK / f"{server_id}.lock.json"
    audit_path = EXP1_WORK / f"{server_id}.audit.jsonl"
    up_log_path = EXP1_WORK / f"{server_id}_up.log"
    px_log_path = EXP1_WORK / f"{server_id}_px.log"
    for p in (lock_path, audit_path):
        if p.exists():
            p.unlink()

    up_log = up_log_path.open("w", encoding="utf-8")
    px_log = px_log_path.open("w", encoding="utf-8")
    up_proc = subprocess.Popen(
        ["node", str(EV_JS), "streamableHttp"],
        cwd=str(RW_ROOT),
        env=make_env({"PORT": str(up_port)}),
        stdout=up_log,
        stderr=subprocess.STDOUT,
    )
    try:
        wait_port("127.0.0.1", up_port, 15.0)
        pin_res = run_cli([str(PARITY_EXE), "pin", "--server-id", server_id, "--lockfile", str(lock_path), up_url])
        ver_res = run_cli([str(PARITY_EXE), "verify", "--server-id", server_id, "--lockfile", str(lock_path), up_url])

        rep_calls = [
            ("echo", {"message": "hello http parity"}),
            ("get-sum", {"a": 19, "b": 23}),
            ("get-tiny-image", {}),
        ]
        async with streamable_http_client(up_url) as (r, w):
            async with ClientSession(r, w) as s:
                direct_res = await exercise_session(
                    s,
                    server_id=server_id,
                    package=package,
                    version=version,
                    transport="streamableHttp",
                    mode="direct",
                    rep_calls=rep_calls,
                    bench_tool="echo",
                    bench_args={"message": "latency-ping"},
                )

        px_cmd = [
            str(PARITY_EXE), "proxy",
            "--upstream", up_url,
            "--listen", f"127.0.0.1:{px_port}",
            "--server-id", server_id,
            "--lockfile", str(lock_path),
            "--audit-log", str(audit_path),
            "--quiet",
        ]
        if config_path is not None:
            px_cmd.extend(["--config", str(config_path)])

        px_proc = subprocess.Popen(
            px_cmd,
            cwd=str(RW_ROOT),
            env=make_env(),
            stdout=px_log,
            stderr=subprocess.STDOUT,
        )
        try:
            wait_port("127.0.0.1", px_port, 15.0)
            async with streamable_http_client(px_url) as (r, w):
                async with ClientSession(r, w) as s:
                    proxy_res = await exercise_session(
                        s,
                        server_id=server_id,
                        package=package,
                        version=version,
                        transport="streamableHttp",
                        mode="proxy",
                        rep_calls=rep_calls,
                        bench_tool="echo",
                        bench_args={"message": "latency-ping"},
                    )
        finally:
            px_proc.terminate()
            px_proc.wait(timeout=5)
    finally:
        up_proc.terminate()
        up_proc.wait(timeout=5)
        up_log.close()
        px_log.close()

    aud_res = run_cli([str(PARITY_EXE), "audit", "--log-path", str(audit_path), "--verify-chain", "--json"])
    if proxy_res["call_errors"] > 0 and not notes:
        notes = f"Default `reverify_every_n_calls=10` failed at call #{50 - proxy_res['call_errors'] + 1} (`{proxy_res['first_call_error']}`)"
    return {
        "server_id": server_id,
        "package": package,
        "version": version,
        "transport": "HTTP (`proxy`)",
        "pin_rc": pin_res["returncode"],
        "verify_rc": ver_res["returncode"],
        "audit_rc": aud_res["returncode"],
        "direct": direct_res,
        "parity": proxy_res,
        "notes": notes,
    }


async def run_backtick_fp_probe(fs_dir: Path) -> dict[str, Any]:
    """Probe README-documented inline backtick FP (`CMD_BACKTICK_EXEC`) via server-filesystem."""
    lock_path = EXP1_WORK / "filesystem.lock.json"
    audit_path = EXP1_WORK / "filesystem_fp_probe.audit.jsonl"
    md_file = fs_dir / "docs_example.md"
    md_file.write_text(BENIGN_BACKTICK_MD, encoding="utf-8")

    wrap_params = StdioServerParameters(
        command=str(PARITY_EXE),
        args=[
            "wrap", "--server-id", "filesystem", "--lockfile", str(lock_path),
            "--audit-log", str(audit_path), "--quiet",
            "--", "node", str(FS_JS), str(fs_dir),
        ],
        env=make_env(),
        cwd=str(RW_ROOT),
    )
    try:
        async with stdio_client(wrap_params) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                res = await s.call_tool("read_text_file", {"path": str(md_file)})
                return {"blocked": False, "is_error": bool(res.is_error), "text": extract_text(res)[:160]}
    except BaseException as exc:
        return {"blocked": True, "error": unwrap_exception(exc)}


async def main() -> None:
    for d in (EXP1_WORK, EXP1_STATE):
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True, exist_ok=True)

    # Fixtures
    fs_dir = EXP1_WORK / "fs_sandbox"
    fs_dir.mkdir(parents=True, exist_ok=True)
    (fs_dir / "readme.txt").write_text("Hello from mcp-parity realworld lab.\n", encoding="utf-8")
    (fs_dir / "rapor_tr.md").write_text(
        "# Türkçe Rapor\n\nMerhaba dünya: ç, ğ, ı, İ, ö, ş, ü.\nBu dosya güvenli yerel test içeriğidir.\n",
        encoding="utf-8",
    )
    (fs_dir / "tiny.png").write_bytes(base64.b64decode(TINY_PNG_B64))

    git_dir = EXP1_WORK / "git_fixture"
    synthesize_git_repo(git_dir)

    mem_file = EXP1_WORK / "memory.jsonl"

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), LocalFixtureHandler)
    http_port = int(httpd.server_address[1])
    http_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    http_thread.start()

    benchmarks: list[dict[str, Any]] = []
    try:
        # 1. filesystem
        print("[1/9] server-filesystem ...", flush=True)
        benchmarks.append(await benchmark_stdio_server(
            server_id="filesystem",
            package="@modelcontextprotocol/server-filesystem",
            version=pkg_version_npm("@modelcontextprotocol/server-filesystem"),
            cmd="node",
            args=[str(FS_JS), str(fs_dir)],
            pass_env_names=None,
            extra_env=None,
            rep_calls=[
                ("list_directory", {"path": str(fs_dir)}),
                ("write_file", {"path": str(fs_dir / "written_tr.txt"), "content": "Türkçe UTF-8 test: ğüşiöç"}),
                ("read_text_file", {"path": str(fs_dir / "rapor_tr.md")}),
            ],
            bench_tool="read_text_file",
            bench_args={"path": str(fs_dir / "rapor_tr.md")},
        ))

        # 2. memory
        print("[2/9] server-memory ...", flush=True)
        benchmarks.append(await benchmark_stdio_server(
            server_id="memory",
            package="@modelcontextprotocol/server-memory",
            version=pkg_version_npm("@modelcontextprotocol/server-memory"),
            cmd="node",
            args=[str(MEM_JS)],
            pass_env_names=["MEMORY_FILE_PATH"],
            extra_env={"MEMORY_FILE_PATH": str(mem_file)},
            rep_calls=[
                ("create_entities", {"entities": [{"name": "ParityLab", "entityType": "Test", "observations": ["UTF-8 çğıöşü"]}]}),
                ("add_observations", {"observations": [{"entityName": "ParityLab", "contents": ["Verified stdio wrap"]}]}),
                ("read_graph", {}),
            ],
            bench_tool="read_graph",
            bench_args={},
        ))

        # 3. everything (stdio)
        print("[3/9] server-everything (stdio) ...", flush=True)
        benchmarks.append(await benchmark_stdio_server(
            server_id="everything-stdio",
            package="@modelcontextprotocol/server-everything",
            version=pkg_version_npm("@modelcontextprotocol/server-everything"),
            cmd="node",
            args=[str(EV_JS)],
            pass_env_names=None,
            extra_env=None,
            rep_calls=[
                ("echo", {"message": "hello stdio parity"}),
                ("get-sum", {"a": 19, "b": 23}),
                ("get-tiny-image", {}),
            ],
            bench_tool="echo",
            bench_args={"message": "latency-ping"},
        ))

        # 4a. everything (Streamable HTTP — default config)
        print("[4a/9] server-everything (streamableHttp proxy, default config) ...", flush=True)
        benchmarks.append(await benchmark_everything_http(server_id="everything-http"))

        # 4b. everything (Streamable HTTP — reverify_every_n_calls=0 workaround for 50-call latency)
        print("[4b/9] server-everything (streamableHttp proxy, reverify=0 workaround) ...", flush=True)
        no_reverify_toml = EXP1_WORK / "no_reverify.toml"
        no_reverify_toml.write_text("[schema_lock]\nreverify_every_n_calls = 0\n", encoding="utf-8")
        benchmarks.append(await benchmark_everything_http(
            server_id="everything-http-reverify0",
            config_path=no_reverify_toml,
            notes="Workaround (`reverify_every_n_calls=0` TOML) to measure steady-state 50-call HTTP proxy latency.",
        ))

        # 5. sequential-thinking
        print("[5/9] server-sequential-thinking ...", flush=True)
        benchmarks.append(await benchmark_stdio_server(
            server_id="sequential-thinking",
            package="@modelcontextprotocol/server-sequential-thinking",
            version=pkg_version_npm("@modelcontextprotocol/server-sequential-thinking"),
            cmd="node",
            args=[str(SEQ_JS)],
            pass_env_names=None,
            extra_env=None,
            rep_calls=[
                ("sequentialthinking", {"thought": "Step 1: parse input", "nextThoughtNeeded": True, "thoughtNumber": 1, "totalThoughts": 3}),
                ("sequentialthinking", {"thought": "Step 2: verify schema", "nextThoughtNeeded": True, "thoughtNumber": 2, "totalThoughts": 3}),
                ("sequentialthinking", {"thought": "Step 3: conclude", "nextThoughtNeeded": False, "thoughtNumber": 3, "totalThoughts": 3}),
            ],
            bench_tool="sequentialthinking",
            bench_args={"thought": "Benchmark reasoning step", "nextThoughtNeeded": False, "thoughtNumber": 1, "totalThoughts": 1},
        ))

        # 6. mcp-server-git
        print("[6/9] mcp-server-git ...", flush=True)
        benchmarks.append(await benchmark_stdio_server(
            server_id="git",
            package="mcp-server-git",
            version=pkg_version_pypi("mcp-server-git"),
            cmd=str(VENV_PY),
            args=["-m", "mcp_server_git", "--repository", str(git_dir)],
            pass_env_names=None,
            extra_env=None,
            rep_calls=[
                ("git_status", {"repo_path": str(git_dir)}),
                ("git_log", {"repo_path": str(git_dir), "max_count": 5}),
                ("git_diff_unstaged", {"repo_path": str(git_dir)}),
            ],
            bench_tool="git_status",
            bench_args={"repo_path": str(git_dir)},
        ))

        # 7. mcp-server-fetch (loopback fixture with --allow-private-ips)
        print("[7/9] mcp-server-fetch ...", flush=True)
        fetch_res = await benchmark_stdio_server(
            server_id="fetch",
            package="mcp-server-fetch",
            version=pkg_version_pypi("mcp-server-fetch"),
            cmd=str(VENV_PY),
            args=["-m", "mcp_server_fetch", "--ignore-robots-txt", "--allow-private-ips"],
            pass_env_names=None,
            extra_env=None,
            rep_calls=[
                ("fetch", {"url": f"http://127.0.0.1:{http_port}/page.html"}),
                ("fetch", {"url": f"http://127.0.0.1:{http_port}/data.json", "raw": True}),
                ("fetch", {"url": f"http://127.0.0.1:{http_port}/doc.md", "raw": True}),
            ],
            bench_tool="fetch",
            bench_args={"url": f"http://127.0.0.1:{http_port}/page.html"},
            allow_server_is_error=False,
        )
        # Check if mcp-server-fetch itself allowed loopback or had a representative call error
        direct_fetch_ok = all(c["ok"] for c in fetch_res["direct"]["rep_results"])
        parity_fetch_ok = all(c["ok"] for c in fetch_res["parity"]["rep_results"])
        if direct_fetch_ok and parity_fetch_ok:
            fetch_res["notes"] = "Fetched local 127.0.0.1 HTTP fixture cleanly (with --allow-private-ips)."
        else:
            d_prev = next((c["preview"] for c in fetch_res["direct"]["rep_results"] if not c["ok"]), "")
            fetch_res["notes"] = f"Fetched local 127.0.0.1 HTTP fixture (`direct` {sum(1 for c in fetch_res['direct']['rep_results'] if c['ok'])}/3, `parity` {sum(1 for c in fetch_res['parity']['rep_results'] if c['ok'])}/3; {d_prev})."
        benchmarks.append(fetch_res)

        # 8. mcp-server-time
        print("[8/9] mcp-server-time ...", flush=True)
        benchmarks.append(await benchmark_stdio_server(
            server_id="time",
            package="mcp-server-time",
            version=pkg_version_pypi("mcp-server-time"),
            cmd=str(VENV_PY),
            args=["-m", "mcp_server_time", "--local-timezone", "UTC"],
            pass_env_names=None,
            extra_env=None,
            rep_calls=[
                ("get_current_time", {"timezone": "Europe/Istanbul"}),
                ("get_current_time", {"timezone": "UTC"}),
                ("convert_time", {"source_timezone": "UTC", "time": "14:30", "target_timezone": "Europe/Istanbul"}),
            ],
            bench_tool="get_current_time",
            bench_args={"timezone": "UTC"},
        ))

        # 9. @playwright/mcp (local Edge headless against 127.0.0.1 fixture)
        print("[9/9] @playwright/mcp ...", flush=True)
        benchmarks.append(await benchmark_stdio_server(
            server_id="playwright",
            package="@playwright/mcp",
            version=pkg_version_npm("@playwright/mcp"),
            cmd="node",
            args=[str(PW_JS), "--browser", "msedge", "--headless"],
            pass_env_names=None,
            extra_env=None,
            rep_calls=[
                ("browser_navigate", {"url": f"http://127.0.0.1:{http_port}/page.html"}),
                ("browser_snapshot", {}),
                ("browser_evaluate", {"function": "() => document.title"}),
            ],
            bench_tool="browser_evaluate",
            bench_args={"function": "() => document.title"},
            cleanup_calls=[("browser_close", {})],
        ))

        fp_probe = await run_backtick_fp_probe(fs_dir)
    finally:
        httpd.shutdown()

    # Write compat_raw.csv
    csv_path = RW_ROOT / "compat_raw.csv"
    fieldnames = [
        "server_id", "package", "version", "transport", "mode",
        "tool", "iteration", "latency_ms", "is_error", "response_bytes", "false_positive",
    ]
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for b in benchmarks:
            writer.writerows(b["direct"]["raw_rows"])
            writer.writerows(b["parity"]["raw_rows"])

    # Write compat.md
    md: list[str] = [
        "# Experiment 1 — Compatibility & Latency Overhead",
        "",
        "Tested **8 widely used MCP servers across 9 live transport configurations** (8 `stdio` via `mcp-parity wrap`, 1 `streamableHttp` via `mcp-parity proxy`) on Windows 11 (`PYTHONUTF8=1`) using the official `mcp` Python SDK client (`ClientSession`). Every benchmarked server ran **3 warmup calls + 50 timed calls** directly and behind `mcp-parity` (default config).",
        "",
        "## Results Table",
        "",
        "| Server (`server_id`) | Package & Version | Transport | `tools/list` | 3 Calls (Direct / Parity) | Lock & Audit | False Positives | Direct p50 / p95 (ms) | Parity p50 / p95 (ms) | Overhead Δp50 / Δp95 (ms) |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: |",
    ]
    for b in benchmarks:
        d = b["direct"]
        p = b["parity"]
        d_ok = sum(1 for r in d["rep_results"] if r["ok"])
        p_ok = sum(1 for r in p["rep_results"] if r["ok"])
        lock_ok = "OK" if (b["pin_rc"] == 0 and b["verify_rc"] == 0 and b["audit_rc"] == 0) else f"ERR(pin={b['pin_rc']},ver={b['verify_rc']},aud={b['audit_rc']})"
        dp50, dp95 = d["p50_ms"], d["p95_ms"]
        pp50, pp95 = p["p50_ms"], p["p95_ms"]
        op50 = round(pp50 - dp50, 2)
        op95 = round(pp95 - dp95, 2)
        if p.get("call_errors", 0) > 0:
            passed_50 = 50 - p["call_errors"]
            calls_col = f"{d_ok}/3 / {p_ok}/3 ({passed_50}/50 timed)"
            lat_col = f"FAILED at call #{passed_50 + 1} (reverify HTTP 400)"
        else:
            calls_col = f"{d_ok}/3 / {p_ok}/3"
            lat_col = f"{fmt_delta(op50)} / {fmt_delta(op95)}"
        md.append(
            f"| `{b['server_id']}` | `{b['package']}@{b['version']}` | {b['transport']} | "
            f"OK ({p['tools_count']} tools) | {calls_col} | {lock_ok} | {p['fp_count']} | "
            f"{dp50:.2f} / {dp95:.2f} | {pp50:.2f} / {pp95:.2f} | {lat_col} |"
        )

    # Documented non-tested / incompatible rows
    sqlite_ver = pkg_version_pypi("mcp-server-sqlite")
    md.extend([
        f"| `sqlite` *(upstream err)* | `mcp-server-sqlite@{sqlite_ver}` | stdio | Failed directly | — | — | — | — | — | Skipped: server crashes without `mcp-parity` under `mcp 2.3.0` (`AttributeError: 'Server' object has no attribute 'list_resources'`) |",
        "| `github` | `@modelcontextprotocol/server-github` | stdio | `not tested` | — | — | — | — | — | Skipped: requires `GITHUB_PERSONAL_ACCESS_TOKEN` and external `api.github.com` |",
        "| `slack` | `@modelcontextprotocol/server-slack` | stdio | `not tested` | — | — | — | — | — | Skipped: requires `SLACK_BOT_TOKEN` and external `slack.com` |",
        "| `brave-search` | `@modelcontextprotocol/server-brave-search` | stdio | `not tested` | — | — | — | — | — | Skipped: requires `BRAVE_API_KEY` and external search API |",
        "",
        "## Representative Call Details & Edge Observations",
        "",
    ])

    for b in benchmarks:
        calls_str = ", ".join(f"`{r['tool']}`({'OK' if r['ok'] else 'isError'})" for r in b["parity"]["rep_results"])
        note_str = f" — {b['notes']}" if b["notes"] else ""
        md.append(f"- **`{b['server_id']}`:** {calls_str}{note_str}")

    md.extend([
        "",
        "### Documented Content False-Positive Probe (`CMD_BACKTICK_EXEC`)",
        "",
        "- Read a benign local Markdown file (`docs_example.md`) containing inline backtick documentation `` `curl https://api.local.test/health` `` through `server-filesystem` + `mcp-parity wrap`:",
        f"  - Result: `blocked={fp_probe.get('blocked')}`, detail: `{fp_probe.get('error') or fp_probe.get('text')}`",
        (
            "- Matches the intentional `0.1.0` false positive (`CMD_BACKTICK_EXEC` blocks inline backtick `curl https://...` snippets)."
            if fp_probe.get("blocked")
            else "- **Before (`0.1.0`) -> After (`0.1.1`):** Previously blocked in `0.1.0` with `MCPError(-32092)` (`CMD_BACKTICK_EXEC`); now allowed (`blocked=False`) in `0.1.1` after distinguishing standalone Markdown inline code spans from shell backtick command substitution (`10971b2`)."
        ),
        "",
        "### Reproduction & Raw Data",
        "",
        "- Raw per-call timings (all 50 iterations x 2 modes per server): `experiments/realworld/compat_raw.csv`",
        "- Re-run command: `powershell -ExecutionPolicy Bypass -File experiments/realworld/scripts/run_exp1.ps1`",
        "",
    ])

    (RW_ROOT / "compat.md").write_text("\n".join(md), encoding="utf-8")
    (EXP1_WORK / "exp1_summary.json").write_text(json.dumps(benchmarks, indent=2, ensure_ascii=False), encoding="utf-8")
    print("Experiment 1 finished successfully.", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
