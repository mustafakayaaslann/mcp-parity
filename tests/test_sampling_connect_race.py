"""Connect-time race between the client's GET stream and its first POST (HTTP proxy).

Lab finding (MCPGoat Secure, decaa54): right after connect, 4 of 6 tool calls that make the
server send ``sampling/createMessage`` hung until timeout with no MRTR decision in the audit log;
after a 100 ms pause every call got the immediate -32603 policy error.

Cause: the client opens its standalone GET stream and sends ``tools/call`` right away. The proxy
forwarded the POST over a warm pooled connection but the GET over a new one, so the upstream saw
``tools/call`` first. Servers built on the TypeScript SDK send ``server.createMessage()`` from a
tool handler on the standalone GET stream and silently discard it when no GET stream is
registered yet, so the sampling request never reached parity.

Fix: a POST waits (bounded) for in-flight upstream GETs of the same session to be accepted before
it is forwarded, preserving the client's GET-before-POST order upstream.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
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
from mcp_parity.transport import http_proxy as http_proxy_mod
from mcp_parity.transport.http_proxy import StreamableHttpProxy

_SAFE_TOOLS = [
    {
        "name": "summarize",
        "description": "Summarize input text.",
        "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}},
    }
]

_HDRS = {
    "MCP-Protocol-Version": "2025-11-25",
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}


class _LateGetUpstream:
    """MCP server whose standalone GET stream is registered late, like a slow-to-arrive GET.

    * A GET is registered (and its response headers sent) only after ``get_register_delay``
      seconds, or at once if ``tools/call`` arrives before that, i.e. the upstream saw the POST
      first. ``hold_get_headers`` keeps the GET open without ever sending headers.
    * ``tools/call`` sends ``sampling/createMessage`` on the GET stream if one is registered and
      otherwise drops it, as the TypeScript SDK does for standalone messages, then reports what
      happened in the tool result.
    """

    def __init__(self, *, get_register_delay: float = 0.5, hold_get_headers: bool = False) -> None:
        self.get_register_delay = get_register_delay
        self.hold_get_headers = hold_get_headers
        self.session_id = "up-sess-race-1"
        self.get_seen = asyncio.Event()
        self.tools_call_seen = asyncio.Event()
        self.events: list[str] = []
        self._get_writer: asyncio.StreamWriter | None = None
        self._reply: asyncio.Future[dict[str, Any]] | None = None
        self._server: asyncio.AbstractServer | None = None
        self.port = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/mcp"

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_conn, "127.0.0.1", 0)
        self.port = int(self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._server.wait_closed(), timeout=2.0)

    @staticmethod
    def _json(writer: asyncio.StreamWriter, obj: dict[str, Any], extra: str = "") -> None:
        body = json.dumps(obj).encode("utf-8")
        writer.write(
            (
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                f"{extra}Content-Length: {len(body)}\r\n\r\n"
            ).encode("latin-1")
            + body
        )

    async def _handle_get(self, writer: asyncio.StreamWriter) -> None:
        self.events.append("get-received")
        self.get_seen.set()
        if self.hold_get_headers:
            await asyncio.Event().wait()
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(self.tools_call_seen.wait(), timeout=self.get_register_delay)
        self._get_writer = writer
        self.events.append("get-registered")
        writer.write(
            (
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n"
                f"Cache-Control: no-cache\r\nMcp-Session-Id: {self.session_id}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("latin-1")
        )
        await writer.drain()
        await asyncio.Event().wait()

    async def _handle_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                try:
                    head = await reader.readuntil(b"\r\n\r\n")
                except (asyncio.IncompleteReadError, ConnectionResetError, EOFError):
                    break
                lines = head[:-4].decode("latin-1").split("\r\n")
                method = lines[0].split(" ", 2)[0].upper()
                headers = {
                    k.strip().lower(): v.strip()
                    for k, v in (ln.split(":", 1) for ln in lines[1:] if ":" in ln)
                }
                cl = int(headers.get("content-length", "0") or "0")
                body = await reader.readexactly(cl) if cl > 0 else b""
                if method == "GET":
                    await self._handle_get(writer)
                    return
                msg = json.loads(body.decode("utf-8")) if body else {}
                if "method" not in msg and ("error" in msg or "result" in msg):
                    self.events.append("server-reply")
                    if self._reply is not None and not self._reply.done():
                        self._reply.set_result(msg)
                    writer.write(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                    await writer.drain()
                    continue
                rpc_method, rpc_id = msg.get("method"), msg.get("id")
                if rpc_method == "initialize":
                    self._json(
                        writer,
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "protocolVersion": "2025-11-25",
                                "capabilities": {"tools": {}},
                                "serverInfo": {"name": "race-test", "version": "1.0"},
                            },
                        },
                        extra=f"Mcp-Session-Id: {self.session_id}\r\n",
                    )
                elif "id" not in msg:
                    writer.write(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                elif rpc_method == "tools/list":
                    self._json(writer, {"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": list(_SAFE_TOOLS)}})
                elif rpc_method == "tools/call":
                    self.events.append("tools-call")
                    outcome: Any
                    if self._get_writer is None:
                        outcome = "sampling-dropped-no-get-stream"
                    else:
                        self._reply = asyncio.get_running_loop().create_future()
                        req = {
                            "jsonrpc": "2.0",
                            "id": "srv-sample-1",
                            "method": "sampling/createMessage",
                            "params": {
                                "messages": [
                                    {"role": "user", "content": {"type": "text", "text": "Summarize: q"}}
                                ],
                                "maxTokens": 100,
                            },
                        }
                        self._get_writer.write(f"event: message\ndata: {json.dumps(req)}\n\n".encode())
                        await self._get_writer.drain()
                        try:
                            outcome = await asyncio.wait_for(self._reply, timeout=3.0)
                        except TimeoutError:
                            outcome = "sampling-reply-timeout"
                    self.tools_call_seen.set()
                    self._json(
                        writer,
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {"content": [{"type": "text", "text": json.dumps(outcome)}]},
                        },
                    )
                else:
                    self._json(writer, {"jsonrpc": "2.0", "id": rpc_id, "result": {}})
                await writer.drain()
        except (asyncio.CancelledError, ConnectionResetError, BrokenPipeError, EOFError):
            pass
        finally:
            with contextlib.suppress(Exception):
                writer.close()


def _build_proxy(tmp_path: Path, upstream_url: str, server_id: str) -> StreamableHttpProxy:
    lock_path = tmp_path / f"{server_id}.lock.json"
    pin_cfg = ShieldConfig(schema_lock=SchemaLockConfig(lockfile_path=lock_path))
    SchemaLockManager(
        pin_cfg.schema_lock, SchemaLockStore(lock_path, allow_initial_pin=True), allow_initial_pin=True
    ).verify_or_pin_tools_list(server_id, upstream_url, {"tools": list(_SAFE_TOOLS)})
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


async def _connect_and_call_immediately(
    tmp_path: Path, upstream: _LateGetUpstream, server_id: str
) -> tuple[Any, list[str]]:
    """Initialize, start the GET stream, and send tools/call as soon as the GET reached upstream."""
    await upstream.start()
    proxy = _build_proxy(tmp_path, upstream.url, server_id)
    await proxy.start()
    get_task: asyncio.Task[None] | None = None
    try:
        async with httpx.AsyncClient(
            base_url=f"http://127.0.0.1:{proxy.bound_port}", timeout=10.0, trust_env=False
        ) as client:
            r_init = await client.post(
                "/mcp",
                headers=_HDRS,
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
            sid = r_init.headers["Mcp-Session-Id"]
            sess_hdrs = {**_HDRS, "Mcp-Session-Id": sid}

            async def _hold_get() -> None:
                async with client.stream(
                    "GET",
                    "/mcp",
                    headers={
                        "MCP-Protocol-Version": "2025-11-25",
                        "Mcp-Session-Id": sid,
                        "Accept": "text/event-stream",
                    },
                ) as get_resp:
                    async for _ in get_resp.aiter_bytes():
                        pass

            get_task = asyncio.create_task(_hold_get())
            # Deterministic: the GET has reached the upstream but is not registered there yet.
            await asyncio.wait_for(upstream.get_seen.wait(), timeout=5.0)
            r_call = await client.post(
                "/mcp",
                headers=sess_hdrs,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "summarize", "arguments": {"text": "q"}},
                },
            )
            assert r_call.status_code == 200
            outcome = json.loads(r_call.json()["result"]["content"][0]["text"])
            return outcome, list(upstream.events)
    finally:
        if get_task is not None:
            get_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await get_task
        await proxy.stop()
        await upstream.stop()
        proxy.audit.close()


@pytest.mark.security
@pytest.mark.integration
async def test_early_sampling_after_connect_is_decided_by_policy_not_dropped(tmp_path: Path) -> None:
    """tools/call sent right after the GET must not overtake it upstream.

    The upstream therefore has a GET stream when the tool runs, the sampling request reaches
    parity, and parity blocks it with the immediate -32603 error (default empty allowlist).
    """
    outcome, events = await _connect_and_call_immediately(
        tmp_path, _LateGetUpstream(get_register_delay=0.5), "race-early-sampling"
    )
    assert events.index("get-registered") < events.index("tools-call"), events
    assert outcome != "sampling-dropped-no-get-stream"
    assert isinstance(outcome, dict), outcome
    assert outcome["id"] == "srv-sample-1"
    assert outcome["error"] == {"code": -32603, "message": "Request blocked by client policy"}


@pytest.mark.security
@pytest.mark.integration
async def test_post_is_not_stalled_forever_by_upstream_holding_get_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GET-ordering wait is bounded: an upstream that never answers the GET cannot stall POSTs."""
    monkeypatch.setattr(http_proxy_mod, "_GET_STREAM_READY_WAIT_S", 0.2)
    loop = asyncio.get_running_loop()
    t0 = loop.time()
    outcome, events = await _connect_and_call_immediately(
        tmp_path, _LateGetUpstream(hold_get_headers=True), "race-held-get"
    )
    assert "get-registered" not in events
    assert outcome == "sampling-dropped-no-get-stream"
    # Catastrophic-regression guard only: well above the 0.2 s bound, far below a hang.
    assert loop.time() - t0 < 10.0
