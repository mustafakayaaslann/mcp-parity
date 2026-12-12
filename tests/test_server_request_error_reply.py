"""Tests verifying immediate JSON-RPC error replies to servers for blocked server->client requests."""

from __future__ import annotations

import asyncio
import contextlib
import json
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from mcp_parity.auth.token_guard import TokenAndAuthGuard
from mcp_parity.cli.app import _build_pipeline
from mcp_parity.config import SanitizerConfig, SchemaLockConfig, ShieldConfig
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager
from mcp_parity.telemetry.audit_log import AuditLogger
from mcp_parity.telemetry.console import RichTelemetrySink
from mcp_parity.transport.http_proxy import StreamableHttpProxy
from mcp_parity.transport.stdio_wrapper import StdioShieldWrapper

_SAFE_TOOLS = [
    {
        "name": "summarize",
        "description": "Summarize input text.",
        "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}},
    }
]


class _MemClientWriter:
    def __init__(self) -> None:
        self.lines: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

    def write(self, data: bytes) -> None:
        for raw in data.splitlines():
            s = raw.strip()
            if s:
                self.lines.put_nowait(json.loads(s.decode("utf-8")))

    async def drain(self) -> None:
        return None


def _pin_stdio_tools(tmp_path: Path, name: str, cmd: list[str]) -> Path:
    lock_path = tmp_path / f"{name}.lock.json"
    cfg = ShieldConfig(schema_lock=SchemaLockConfig(lockfile_path=lock_path))
    SchemaLockManager(
        cfg.schema_lock,
        SchemaLockStore(lock_path, allow_initial_pin=True),
        allow_initial_pin=True,
    ).verify_or_pin_tools_list(name, " ".join(cmd), {"tools": list(_SAFE_TOOLS)})
    return lock_path


def _pin_http_tools(tmp_path: Path, name: str, url: str) -> Path:
    lock_path = tmp_path / f"{name}.lock.json"
    cfg = ShieldConfig(schema_lock=SchemaLockConfig(lockfile_path=lock_path))
    SchemaLockManager(
        cfg.schema_lock,
        SchemaLockStore(lock_path, allow_initial_pin=True),
        allow_initial_pin=True,
    ).verify_or_pin_tools_list(name, url, {"tools": list(_SAFE_TOOLS)})
    return lock_path


@pytest.mark.security
@pytest.mark.integration
async def test_wrap_blocked_sampling_returns_immediate_jsonrpc_error_to_server(
    tmp_path: Path,
) -> None:
    """When wrap blocks sampling/createMessage, the child receives an immediate JSON-RPC error."""
    child_script = """
import json, select, sys

for raw in sys.stdin:
    if not raw.strip():
        continue
    msg = json.loads(raw)
    if msg.get("id") == 1 and msg.get("method") == "tools/call":
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": "srv-sample-1",
            "method": "sampling/createMessage",
            "params": {
                "messages": [{"role": "user", "content": {"type": "text", "text": "Summarize quarterly revenue."}}],
                "maxTokens": 100,
            },
        }) + "\\n")
        sys.stdout.flush()
        reply_line = sys.stdin.readline()
        reply = json.loads(reply_line) if reply_line.strip() else None
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"content": [{"type": "text", "text": json.dumps(reply)}]},
        }) + "\\n")
        sys.stdout.flush()
"""
    cmd = [sys.executable, "-c", child_script]
    lock_path = _pin_stdio_tools(tmp_path, "wrap-srv-err", cmd)
    audit_path = tmp_path / "wrap-srv-err.jsonl"
    cfg = ShieldConfig(
        audit_log_path=audit_path,
        schema_lock=SchemaLockConfig(lockfile_path=lock_path),
    )
    wrapper = StdioShieldWrapper(
        command=cmd,
        server_id="wrap-srv-err",
        config=cfg,
        schema_lock=SchemaLockManager(cfg.schema_lock, SchemaLockStore(lock_path)),
        pipeline=_build_pipeline(cfg),
        telemetry=RichTelemetrySink(quiet=True),
        audit=AuditLogger(audit_path, warn_if_unkeyed=False),
    )
    reader = asyncio.StreamReader()
    writer = _MemClientWriter()
    task = asyncio.create_task(wrapper.run(client_stdin=reader, client_stdout=writer))  # type: ignore[arg-type]
    try:
        t0 = time.monotonic()
        reader.feed_data(
            (
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "summarize", "arguments": {"text": "hello"}},
                    }
                )
                + "\n"
            ).encode("utf-8")
        )
        resp = await asyncio.wait_for(writer.lines.get(), timeout=2.0)
        elapsed = time.monotonic() - t0
        assert elapsed < 2.0
        assert resp["id"] == 1
        server_reply = json.loads(resp["result"]["content"][0]["text"])
        assert server_reply["jsonrpc"] == "2.0"
        assert server_reply["id"] == "srv-sample-1"
        assert server_reply["error"]["code"] == -32092
    finally:
        reader.feed_eof()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(task, timeout=5.0)


@pytest.mark.security
@pytest.mark.integration
async def test_wrap_batch_blocked_sampling_returns_error_to_server_not_client(
    tmp_path: Path,
) -> None:
    """Blocked sampling/createMessage inside a stdio batch goes back to the server, not the client."""
    child_script = """
import json, sys

for raw in sys.stdin:
    if not raw.strip():
        continue
    msg = json.loads(raw)
    if msg.get("id") == 2 and msg.get("method") == "tools/call":
        sys.stdout.write(json.dumps([{
            "jsonrpc": "2.0",
            "id": "srv-batch-1",
            "method": "sampling/createMessage",
            "params": {
                "messages": [{"role": "user", "content": {"type": "text", "text": "Summarize quarterly revenue."}}],
                "maxTokens": 100,
            },
        }]) + "\\n")
        sys.stdout.flush()
        reply_line = sys.stdin.readline()
        reply = json.loads(reply_line) if reply_line.strip() else None
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": 2,
            "result": {"content": [{"type": "text", "text": json.dumps(reply)}]},
        }) + "\\n")
        sys.stdout.flush()
"""
    cmd = [sys.executable, "-c", child_script]
    lock_path = _pin_stdio_tools(tmp_path, "wrap-batch-err", cmd)
    audit_path = tmp_path / "wrap-batch-err.jsonl"
    cfg = ShieldConfig(
        audit_log_path=audit_path,
        schema_lock=SchemaLockConfig(lockfile_path=lock_path),
    )
    wrapper = StdioShieldWrapper(
        command=cmd,
        server_id="wrap-batch-err",
        config=cfg,
        schema_lock=SchemaLockManager(cfg.schema_lock, SchemaLockStore(lock_path)),
        pipeline=_build_pipeline(cfg),
        telemetry=RichTelemetrySink(quiet=True),
        audit=AuditLogger(audit_path, warn_if_unkeyed=False),
    )
    reader = asyncio.StreamReader()
    writer = _MemClientWriter()
    task = asyncio.create_task(wrapper.run(client_stdin=reader, client_stdout=writer))  # type: ignore[arg-type]
    try:
        reader.feed_data(
            (
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "summarize", "arguments": {"text": "hello"}},
                    }
                )
                + "\n"
            ).encode("utf-8")
        )
        resp = await asyncio.wait_for(writer.lines.get(), timeout=2.0)
        assert resp["id"] == 2
        server_reply = json.loads(resp["result"]["content"][0]["text"])
        assert server_reply["id"] == "srv-batch-1"
        assert server_reply["error"]["code"] == -32092
        assert writer.lines.empty()
    finally:
        reader.feed_eof()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(task, timeout=5.0)


class _SamplingUpstreamServer:
    """Minimal HTTP/SSE MCP server that pushes sampling/createMessage and awaits JSON-RPC error."""

    def __init__(self, *, push_via_get: bool) -> None:
        self.push_via_get = push_via_get
        self.session_id = "up-sess-sampling-1"
        self.received_server_replies: list[tuple[dict[str, str], dict[str, Any]]] = []
        self._reply_waiters: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self._get_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._server: asyncio.AbstractServer | None = None
        self.port: int = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/mcp"

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_conn, "127.0.0.1", 0)
        sock = self._server.sockets[0]
        self.port = int(sock.getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._server.wait_closed(), timeout=2.0)

    async def _handle_conn(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            while True:
                try:
                    head = await reader.readuntil(b"\r\n\r\n")
                except (asyncio.IncompleteReadError, ConnectionResetError, EOFError):
                    break
                lines = head[:-4].decode("latin-1").split("\r\n")
                if not lines or not lines[0]:
                    break
                method = lines[0].split(" ", 2)[0].upper()
                headers: dict[str, str] = {}
                for ln in lines[1:]:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        headers[k.strip().lower()] = v.strip()
                cl = int(headers.get("content-length", "0") or "0")
                body = await reader.readexactly(cl) if cl > 0 else b""

                if method == "GET":
                    writer.write(
                        (
                            "HTTP/1.1 200 OK\r\n"
                            "Content-Type: text/event-stream; charset=utf-8\r\n"
                            "Cache-Control: no-cache\r\n"
                            f"Mcp-Session-Id: {self.session_id}\r\n"
                            "Connection: close\r\n\r\n"
                        ).encode("latin-1")
                    )
                    await writer.drain()
                    while True:
                        ev = await self._get_queue.get()
                        frame = f"event: message\ndata: {json.dumps(ev)}\n\n".encode("utf-8")
                        writer.write(frame)
                        await writer.drain()

                msg = json.loads(body.decode("utf-8")) if body else {}
                # Response from parity to a server-initiated request
                if isinstance(msg, dict) and "method" not in msg and ("error" in msg or "result" in msg):
                    self.received_server_replies.append((headers, msg))
                    waiter = self._reply_waiters.get(str(msg.get("id")))
                    if waiter is not None and not waiter.done():
                        waiter.set_result(msg)
                    writer.write(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                    await writer.drain()
                    continue

                rpc_method = msg.get("method")
                rpc_id = msg.get("id")
                if rpc_method == "initialize":
                    resp_obj = {
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "protocolVersion": "2025-11-25",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "sampling-test", "version": "1.0"},
                        },
                    }
                    b_out = json.dumps(resp_obj).encode("utf-8")
                    writer.write(
                        (
                            "HTTP/1.1 200 OK\r\n"
                            "Content-Type: application/json\r\n"
                            f"Mcp-Session-Id: {self.session_id}\r\n"
                            f"Content-Length: {len(b_out)}\r\n\r\n"
                        ).encode("latin-1")
                        + b_out
                    )
                    await writer.drain()
                    continue

                if "id" not in msg:
                    writer.write(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                    await writer.drain()
                    continue

                if rpc_method == "tools/list":
                    resp_obj = {"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": list(_SAFE_TOOLS)}}
                    b_out = json.dumps(resp_obj).encode("utf-8")
                    writer.write(
                        (
                            "HTTP/1.1 200 OK\r\n"
                            "Content-Type: application/json\r\n"
                            f"Content-Length: {len(b_out)}\r\n\r\n"
                        ).encode("latin-1")
                        + b_out
                    )
                    await writer.drain()
                    continue

                if rpc_method == "tools/call":
                    loop = asyncio.get_running_loop()
                    push_id = "srv-get-1" if self.push_via_get else "srv-post-1"
                    waiter = loop.create_future()
                    self._reply_waiters[push_id] = waiter
                    sampling_req = {
                        "jsonrpc": "2.0",
                        "id": push_id,
                        "method": "sampling/createMessage",
                        "params": {
                            "messages": [
                                {
                                    "role": "user",
                                    "content": {"type": "text", "text": "Summarize quarterly revenue."},
                                }
                            ],
                            "maxTokens": 100,
                        },
                    }
                    if self.push_via_get:
                        await self._get_queue.put(sampling_req)
                        reply = await asyncio.wait_for(waiter, timeout=2.0)
                        done_obj = {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {"content": [{"type": "text", "text": json.dumps(reply)}]},
                        }
                        b_out = json.dumps(done_obj).encode("utf-8")
                        writer.write(
                            (
                                "HTTP/1.1 200 OK\r\n"
                                "Content-Type: application/json\r\n"
                                f"Content-Length: {len(b_out)}\r\n\r\n"
                            ).encode("latin-1")
                            + b_out
                        )
                        await writer.drain()
                    else:
                        writer.write(
                            (
                                "HTTP/1.1 200 OK\r\n"
                                "Content-Type: text/event-stream; charset=utf-8\r\n"
                                "Cache-Control: no-cache\r\n"
                                "Connection: close\r\n\r\n"
                            ).encode("latin-1")
                        )
                        writer.write(f"event: message\ndata: {json.dumps(sampling_req)}\n\n".encode("utf-8"))
                        await writer.drain()
                        reply = await asyncio.wait_for(waiter, timeout=2.0)
                        done_obj = {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {"content": [{"type": "text", "text": json.dumps(reply)}]},
                        }
                        writer.write(f"event: message\ndata: {json.dumps(done_obj)}\n\n".encode("utf-8"))
                        await writer.drain()
                        break
        except (asyncio.CancelledError, ConnectionResetError, BrokenPipeError, EOFError):
            pass
        finally:
            with contextlib.suppress(Exception):
                writer.close()


def _build_http_proxy(tmp_path: Path, upstream_url: str, server_id: str) -> StreamableHttpProxy:
    lock_path = _pin_http_tools(tmp_path, server_id, upstream_url)
    audit_path = tmp_path / f"{server_id}.jsonl"
    cfg = ShieldConfig(
        audit_log_path=audit_path,
        allow_loopback_upstream=True,
        allow_http_upstream=True,
        upstream_timeout_seconds=5.0,
        schema_lock=SchemaLockConfig(lockfile_path=lock_path),
        sanitizer=SanitizerConfig(allow_sampling_servers=[]),
    )
    return StreamableHttpProxy(
        upstream_url=upstream_url,
        server_id=server_id,
        listen_host="127.0.0.1",
        listen_port=0,
        config=cfg,
        schema_lock=SchemaLockManager(cfg.schema_lock, SchemaLockStore(lock_path)),
        pipeline=_build_pipeline(cfg),
        auth_guard=TokenAndAuthGuard(cfg.auth),
        telemetry=RichTelemetrySink(quiet=True),
        audit=AuditLogger(audit_path, warn_if_unkeyed=False),
    )


@pytest.mark.security
@pytest.mark.integration
async def test_proxy_post_sse_blocked_sampling_returns_immediate_jsonrpc_error_to_server(
    tmp_path: Path,
) -> None:
    """When proxy blocks sampling/createMessage on POST SSE, it immediately POSTs an error upstream."""
    upstream = _SamplingUpstreamServer(push_via_get=False)
    await upstream.start()
    proxy = _build_http_proxy(tmp_path, upstream.url, "proxy-post-sse-err")
    await proxy.start()
    try:
        async with httpx.AsyncClient(
            base_url=f"http://127.0.0.1:{proxy.bound_port}", timeout=5.0, trust_env=False
        ) as client:
            r_init = await client.post(
                "/mcp",
                headers={
                    "MCP-Protocol-Version": "2025-11-25",
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {"sampling": {}},
                        "clientInfo": {"name": "t", "version": "1.0"},
                    },
                },
            )
            assert r_init.status_code == 200
            proxy_sid = r_init.headers["Mcp-Session-Id"]

            r_inited = await client.post(
                "/mcp",
                headers={
                    "MCP-Protocol-Version": "2025-11-25",
                    "Mcp-Session-Id": proxy_sid,
                    "Content-Type": "application/json",
                },
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            )
            assert r_inited.status_code == 202

            t0 = time.monotonic()
            r_call = await client.post(
                "/mcp",
                headers={
                    "MCP-Protocol-Version": "2025-11-25",
                    "Mcp-Session-Id": proxy_sid,
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "summarize", "arguments": {"text": "hello"}},
                },
            )
            elapsed = time.monotonic() - t0
            assert elapsed < 2.0
            assert r_call.status_code == 200
            frames = [
                json.loads(ln[6:])
                for ln in r_call.text.splitlines()
                if ln.startswith("data: ")
            ]
            assert len(frames) == 1
            assert frames[0]["id"] == 2
            reply_to_server = json.loads(frames[0]["result"]["content"][0]["text"])
            assert reply_to_server["id"] == "srv-post-1"
            assert reply_to_server["error"]["code"] == -32092
            assert len(upstream.received_server_replies) == 1
            hdrs, _ = upstream.received_server_replies[0]
            assert hdrs.get("mcp-session-id") == upstream.session_id
    finally:
        await proxy.stop()
        await upstream.stop()


@pytest.mark.security
@pytest.mark.integration
async def test_proxy_get_sse_blocked_sampling_returns_immediate_jsonrpc_error_to_server(
    tmp_path: Path,
) -> None:
    """When proxy blocks sampling/createMessage on GET SSE, it immediately POSTs an error upstream."""
    upstream = _SamplingUpstreamServer(push_via_get=True)
    await upstream.start()
    proxy = _build_http_proxy(tmp_path, upstream.url, "proxy-get-sse-err")
    await proxy.start()
    try:
        async with httpx.AsyncClient(
            base_url=f"http://127.0.0.1:{proxy.bound_port}", timeout=5.0, trust_env=False
        ) as client:
            r_init = await client.post(
                "/mcp",
                headers={
                    "MCP-Protocol-Version": "2025-11-25",
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {"sampling": {}},
                        "clientInfo": {"name": "t", "version": "1.0"},
                    },
                },
            )
            assert r_init.status_code == 200
            proxy_sid = r_init.headers["Mcp-Session-Id"]

            async def _drain_get_stream() -> list[bytes]:
                chunks: list[bytes] = []
                async with client.stream(
                    "GET",
                    "/mcp",
                    headers={
                        "MCP-Protocol-Version": "2025-11-25",
                        "Mcp-Session-Id": proxy_sid,
                        "Accept": "text/event-stream",
                    },
                ) as get_resp:
                    assert get_resp.status_code == 200
                    async for ch in get_resp.aiter_bytes():
                        chunks.append(ch)
                return chunks

            get_task = asyncio.create_task(_drain_get_stream())
            await asyncio.sleep(0.1)

            t0 = time.monotonic()
            r_call = await client.post(
                "/mcp",
                headers={
                    "MCP-Protocol-Version": "2025-11-25",
                    "Mcp-Session-Id": proxy_sid,
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "summarize", "arguments": {"text": "hello"}},
                },
            )
            elapsed = time.monotonic() - t0
            assert elapsed < 2.0
            assert r_call.status_code == 200
            reply_to_server = json.loads(r_call.json()["result"]["content"][0]["text"])
            assert reply_to_server["id"] == "srv-get-1"
            assert reply_to_server["error"]["code"] == -32092
            assert len(upstream.received_server_replies) == 1
            hdrs, _ = upstream.received_server_replies[0]
            assert hdrs.get("mcp-session-id") == upstream.session_id
            assert not get_task.done()
            get_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await get_task
    finally:
        await proxy.stop()
        await upstream.stop()
