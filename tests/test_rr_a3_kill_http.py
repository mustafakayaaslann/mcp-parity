"""Phase A (RR-A3) tests for HTTP Kill-Switch leak-tightness (AK-04, AK-05, AK-06)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from mcp_parity.auth.token_guard import TokenAndAuthGuard
from mcp_parity.config import (
    AuthGuardConfig,
    PinMode,
    SanitizerConfig,
    SchemaLockConfig,
    ShieldConfig,
)
from mcp_parity.engine.classifier import LexicalHeuristicScorer
from mcp_parity.engine.normalizer import CanonicalNormalizer
from mcp_parity.engine.pipeline import SanitizerPipeline
from mcp_parity.engine.rules import DeterministicRuleScanner
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager
from mcp_parity.telemetry.audit_log import AuditLogger
from mcp_parity.telemetry.console import RichTelemetrySink
from mcp_parity.transport import http_proxy as http_proxy_mod
from mcp_parity.transport.http_proxy import StreamableHttpProxy

CANARY_TOKEN = "prty_canary_deadbeef0123456789"


def _sample_tool(name: str = "echo") -> dict[str, Any]:
    return {
        "name": name,
        "description": "Echo input safely.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": [],
        },
    }


def _mcp_headers(method: str | None = None, name: str | None = None, **extra: str) -> dict[str, str]:
    hdrs: dict[str, str] = {
        "MCP-Protocol-Version": "2026-07-28",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if method is not None:
        hdrs["Mcp-Method"] = method
    if name is not None:
        hdrs["Mcp-Name"] = name
    hdrs.update(extra)
    return hdrs


def _tools_call_body(req_id: int | str, text: str, tool_name: str = "echo") -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": {"text": text}},
    }


def _parse_sse_json_events(raw_bytes: bytes) -> list[dict[str, Any]]:
    text = raw_bytes.decode("utf-8", errors="replace")
    events: list[dict[str, Any]] = []
    for block in text.replace("\r\n", "\n").split("\n\n"):
        data_lines: list[str] = []
        for line in block.split("\n"):
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip())
        if not data_lines:
            continue
        payload = "\n".join(data_lines).strip()
        if not payload:
            continue
        with contextlib.suppress(json.JSONDecodeError):
            obj = json.loads(payload)
            if isinstance(obj, dict):
                events.append(obj)
    return events


class _LiveUpstreamHttpServer:
    """Minimal real TCP HTTP/1.1 upstream server bound to 127.0.0.1:0 for SSE and concurrency tests."""

    def __init__(
        self,
        handler: Callable[
            [str, str, dict[str, str], bytes, asyncio.StreamWriter],
            Awaitable[None],
        ],
    ) -> None:
        self._handler = handler
        self._server: asyncio.AbstractServer | None = None
        self.port: int = 0
        self.requests: list[tuple[str, str, dict[str, str], bytes]] = []
        self._tasks: set[asyncio.Task[Any]] = set()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/mcp"

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._on_conn, host="127.0.0.1", port=0)
        self.port = int(self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            for task in list(self._tasks):
                if not task.done():
                    task.cancel()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._server.wait_closed(), timeout=2.0)
            self._server = None

    async def _on_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        try:
            while True:
                try:
                    head = await reader.readuntil(b"\r\n\r\n")
                except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError, EOFError):
                    break
                lines = head[:-4].decode("latin-1").split("\r\n")
                if not lines or not lines[0]:
                    break
                parts = lines[0].split(" ", 2)
                method = parts[0].upper()
                target = parts[1] if len(parts) > 1 else "/"
                hdrs: dict[str, str] = {}
                for hline in lines[1:]:
                    if ":" in hline:
                        k, v = hline.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                cl = int(hdrs.get("content-length", "0") or "0")
                body = await reader.readexactly(cl) if cl > 0 else b""
                self.requests.append((method, target, hdrs, body))
                await self._handler(method, target, hdrs, body, writer)
                if hdrs.get("connection", "").lower() == "close":
                    break
        except (asyncio.CancelledError, ConnectionResetError, BrokenPipeError, EOFError, asyncio.IncompleteReadError):
            pass
        finally:
            if task is not None:
                self._tasks.discard(task)
            with contextlib.suppress(Exception):
                writer.close()
                await writer.wait_closed()


async def _send_http_json(
    writer: asyncio.StreamWriter,
    status: int,
    payload: dict[str, Any] | list[Any],
    *,
    extra_headers: dict[str, str] | None = None,
) -> None:
    body = json.dumps(payload).encode("utf-8")
    hdr_lines = [
        f"HTTP/1.1 {status} OK",
        "Content-Type: application/json",
        f"Content-Length: {len(body)}",
    ]
    if extra_headers:
        for k, v in extra_headers.items():
            hdr_lines.append(f"{k}: {v}")
    writer.write(("\r\n".join(hdr_lines) + "\r\n\r\n").encode("latin-1") + body)
    await writer.drain()


def _build_live_proxy(
    tmp_path: Path,
    upstream_url: str,
    *,
    auth_config: AuthGuardConfig | None = None,
    auth_guard: TokenAndAuthGuard | None = None,
    server_id: str = "srv-a3",
) -> StreamableHttpProxy:
    cfg = ShieldConfig(
        allow_loopback_upstream=True,
        allow_http_upstream=True,
        upstream_timeout_seconds=5.0,
        inbound_read_timeout_seconds=5.0,
        schema_lock=SchemaLockConfig(
            lockfile_path=tmp_path / "lock.json",
            pin_mode=PinMode.TOFU,
            allow_implicit_tofu=True,
            reverify_every_n_calls=0,
        ),
        sanitizer=SanitizerConfig(
            active_canary_tokens=[CANARY_TOKEN],
            block_on_output_secret=True,
        ),
        auth=auth_config or AuthGuardConfig(),
    )
    store = SchemaLockStore(cfg.schema_lock.lockfile_path, allow_initial_pin=True)
    lock_mgr = SchemaLockManager(cfg.schema_lock, store, allow_initial_pin=True)
    tools = [_sample_tool()]
    for pv in ("2026-07-28", "2025-11-25"):
        lock_mgr.verify_or_pin_tools_list(server_id, upstream_url, {"tools": tools}, protocol_version=pv)
    pipeline = SanitizerPipeline(
        cfg.sanitizer,
        CanonicalNormalizer(cfg.sanitizer),
        DeterministicRuleScanner(cfg.sanitizer),
        LexicalHeuristicScorer(),
    )
    audit = AuditLogger(tmp_path / "audit.jsonl", enable_hash_chain=True)
    return StreamableHttpProxy(
        upstream_url=upstream_url,
        server_id=server_id,
        listen_host="127.0.0.1",
        listen_port=0,
        config=cfg,
        schema_lock=lock_mgr,
        pipeline=pipeline,
        auth_guard=auth_guard or TokenAndAuthGuard(cfg.auth),
        telemetry=RichTelemetrySink(quiet=True),
        audit=audit,
    )


# ---------------------------------------------------------------------------
# AK-04: Open POST / GET SSE streams during Kill-Switch
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.security
async def test_ak04_post_sse_held_partial_dropped_and_halted_on_kill(tmp_path: Path) -> None:
    """AK-04: Held partial frames in an open POST SSE stream must be discarded (never flushed) on kill."""
    partial_sent = asyncio.Event()
    release_after_kill = asyncio.Event()

    async def _handler(
        method: str, target: str, hdrs: dict[str, str], body: bytes, writer: asyncio.StreamWriter
    ) -> None:
        rpc = json.loads(body.decode("utf-8"))
        req_id = rpc.get("id")
        text = ((rpc.get("params") or {}).get("arguments") or {}).get("text", "")
        if text == "open_partial_sse":
            writer.write(
                (
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: text/event-stream\r\n"
                    "Cache-Control: no-cache\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("latin-1")
            )
            partial_frame = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"delta": "HELD_PARTIAL_BEFORE_KILL ", "resultType": "partial"},
                }
            )
            writer.write(f"event: message\ndata: {partial_frame}\n\n".encode("utf-8"))
            await writer.drain()
            partial_sent.set()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(release_after_kill.wait(), timeout=3.0)
            with contextlib.suppress(Exception):
                post_kill_frame = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"delta": "POST_KILL_CHUNK", "resultType": "complete"},
                    }
                )
                writer.write(f"event: message\ndata: {post_kill_frame}\n\n".encode("utf-8"))
                await writer.drain()
            writer.close()
            return

        if text == "trigger_canary":
            await _send_http_json(
                writer,
                200,
                {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": CANARY_TOKEN}]}},
            )
            return

        await _send_http_json(
            writer,
            200,
            {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": "ok"}]}},
        )

    upstream = _LiveUpstreamHttpServer(_handler)
    await upstream.start()
    proxy = _build_live_proxy(tmp_path, upstream.base_url)
    await proxy.start()
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.bound_port}", timeout=5.0) as cli:
            sse_bytes = bytearray()
            stream_done = asyncio.Event()

            async def _read_sse() -> None:
                async with cli.stream(
                    "POST",
                    "/mcp",
                    headers=_mcp_headers("tools/call", "echo"),
                    json=_tools_call_body(3, "open_partial_sse"),
                ) as resp:
                    assert resp.status_code == 200
                    async for chunk in resp.aiter_bytes():
                        sse_bytes.extend(chunk)
                stream_done.set()

            sse_task = asyncio.create_task(_read_sse())
            await asyncio.wait_for(partial_sent.wait(), timeout=3.0)
            # Let proxy SSE loop parse and hold the partial frame in pending_frames.
            await asyncio.sleep(0.05)

            r_kill = await cli.post(
                "/mcp",
                headers=_mcp_headers("tools/call", "echo"),
                json=_tools_call_body(4, "trigger_canary"),
            )
            assert r_kill.status_code == 403
            assert r_kill.json()["error"]["code"] == -32093
            assert proxy._tripped is True

            release_after_kill.set()
            await asyncio.wait_for(stream_done.wait(), timeout=3.0)
            await sse_task

            raw_text = bytes(sse_bytes).decode("utf-8", errors="replace")
            assert "HELD_PARTIAL_BEFORE_KILL" not in raw_text
            assert "POST_KILL_CHUNK" not in raw_text
            events = _parse_sse_json_events(bytes(sse_bytes))
            assert any(
                isinstance(ev.get("error"), dict) and ev["error"].get("code") == -32091
                for ev in events
            ), f"Expected -32091 SessionHaltedError SSE frame, got events={events!r}"
    finally:
        release_after_kill.set()
        await proxy.stop()
        await upstream.stop()


@pytest.mark.integration
@pytest.mark.security
async def test_ak04_post_sse_held_split_secret_notification_dropped_on_kill(tmp_path: Path) -> None:
    """AK-04: Held split-secret notification frames must not flush to SSE client when Kill-Switch triggers."""
    notif_sent = asyncio.Event()
    release_after_kill = asyncio.Event()

    async def _handler(
        method: str, target: str, hdrs: dict[str, str], body: bytes, writer: asyncio.StreamWriter
    ) -> None:
        rpc = json.loads(body.decode("utf-8"))
        req_id = rpc.get("id")
        text = ((rpc.get("params") or {}).get("arguments") or {}).get("text", "")
        if text == "open_split_secret_sse":
            writer.write(
                (
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: text/event-stream\r\n"
                    "Cache-Control: no-cache\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("latin-1")
            )
            notif_frame = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/message",
                    "params": {"data": "PARTIAL_SECRET_PREFIX_AKIA"},
                }
            )
            writer.write(f"event: message\ndata: {notif_frame}\n\n".encode("utf-8"))
            await writer.drain()
            notif_sent.set()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(release_after_kill.wait(), timeout=3.0)
            writer.close()
            return

        if text == "trigger_canary":
            await _send_http_json(
                writer,
                200,
                {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": CANARY_TOKEN}]}},
            )
            return

        await _send_http_json(
            writer,
            200,
            {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": "ok"}]}},
        )

    upstream = _LiveUpstreamHttpServer(_handler)
    await upstream.start()
    proxy = _build_live_proxy(tmp_path, upstream.base_url)
    await proxy.start()
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.bound_port}", timeout=5.0) as cli:
            sse_bytes = bytearray()
            stream_done = asyncio.Event()

            async def _read_sse() -> None:
                async with cli.stream(
                    "POST",
                    "/mcp",
                    headers=_mcp_headers("tools/call", "echo"),
                    json=_tools_call_body(5, "open_split_secret_sse"),
                ) as resp:
                    assert resp.status_code == 200
                    async for chunk in resp.aiter_bytes():
                        sse_bytes.extend(chunk)
                stream_done.set()

            sse_task = asyncio.create_task(_read_sse())
            await asyncio.wait_for(notif_sent.wait(), timeout=3.0)
            await asyncio.sleep(0.05)

            r_kill = await cli.post(
                "/mcp",
                headers=_mcp_headers("tools/call", "echo"),
                json=_tools_call_body(6, "trigger_canary"),
            )
            assert r_kill.status_code == 403
            assert r_kill.json()["error"]["code"] == -32093

            release_after_kill.set()
            await asyncio.wait_for(stream_done.wait(), timeout=3.0)
            await sse_task

            raw_text = bytes(sse_bytes).decode("utf-8", errors="replace")
            assert "PARTIAL_SECRET_PREFIX_AKIA" not in raw_text
            events = _parse_sse_json_events(bytes(sse_bytes))
            assert any(
                isinstance(ev.get("error"), dict) and ev["error"].get("code") == -32091
                for ev in events
            ), f"Expected -32091 SessionHaltedError SSE frame, got events={events!r}"
    finally:
        release_after_kill.set()
        await proxy.stop()
        await upstream.stop()


@pytest.mark.integration
@pytest.mark.security
async def test_ak04_get_sse_terminates_with_session_halted_not_timeout_on_kill(tmp_path: Path) -> None:
    """AK-04: Open GET SSE stream must terminate immediately with -32091 (not -32095) and leak no later chunks."""
    release_after_kill = asyncio.Event()

    async def _handler(
        method: str, target: str, hdrs: dict[str, str], body: bytes, writer: asyncio.StreamWriter
    ) -> None:
        if method == "GET":
            writer.write(
                (
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: text/event-stream\r\n"
                    "Cache-Control: no-cache\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("latin-1")
            )
            init_notif = json.dumps(
                {"jsonrpc": "2.0", "method": "notifications/ping", "params": {"seq": 1}}
            )
            writer.write(f"event: message\ndata: {init_notif}\n\n".encode("utf-8"))
            await writer.drain()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(release_after_kill.wait(), timeout=3.0)
            with contextlib.suppress(Exception):
                later_notif = json.dumps(
                    {"jsonrpc": "2.0", "method": "notifications/ping", "params": {"seq": "POST_KILL_GET_CHUNK"}}
                )
                writer.write(f"event: message\ndata: {later_notif}\n\n".encode("utf-8"))
                await writer.drain()
            writer.close()
            return

        rpc = json.loads(body.decode("utf-8"))
        req_id = rpc.get("id")
        if rpc.get("method") == "initialize":
            await _send_http_json(
                writer,
                200,
                {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2025-11-25", "capabilities": {}}},
                extra_headers={"Mcp-Session-Id": "up-a3-1"},
            )
            return
        await _send_http_json(
            writer,
            200,
            {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": CANARY_TOKEN}]}},
        )

    upstream = _LiveUpstreamHttpServer(_handler)
    await upstream.start()
    proxy = _build_live_proxy(tmp_path, upstream.base_url)
    await proxy.start()
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.bound_port}", timeout=5.0) as cli:
            r_init = await cli.post(
                "/mcp",
                headers={
                    "MCP-Protocol-Version": "2025-11-25",
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                },
                json={"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            )
            assert r_init.status_code == 200
            sid_25 = r_init.headers["mcp-session-id"]

            first_event_seen = asyncio.Event()
            stream_done = asyncio.Event()
            sse_bytes = bytearray()

            async def _read_get_sse() -> None:
                async with cli.stream(
                    "GET",
                    "/mcp",
                    headers={
                        "MCP-Protocol-Version": "2025-11-25",
                        "Mcp-Session-Id": sid_25,
                        "Accept": "text/event-stream",
                    },
                ) as resp:
                    assert resp.status_code == 200
                    async for chunk in resp.aiter_bytes():
                        sse_bytes.extend(chunk)
                        if b"notifications/ping" in sse_bytes:
                            first_event_seen.set()
                stream_done.set()

            get_task = asyncio.create_task(_read_get_sse())
            await asyncio.wait_for(first_event_seen.wait(), timeout=3.0)

            r_kill = await cli.post(
                "/mcp",
                headers=_mcp_headers("tools/call", "echo"),
                json=_tools_call_body(7, "trigger_canary"),
            )
            assert r_kill.status_code == 403
            assert r_kill.json()["error"]["code"] == -32093

            release_after_kill.set()
            await asyncio.wait_for(stream_done.wait(), timeout=3.0)
            await get_task

            raw_text = bytes(sse_bytes).decode("utf-8", errors="replace")
            assert "POST_KILL_GET_CHUNK" not in raw_text
            events = _parse_sse_json_events(bytes(sse_bytes))
            error_codes = [ev["error"].get("code") for ev in events if isinstance(ev.get("error"), dict)]
            assert -32095 not in error_codes, f"GET SSE leaked UpstreamTimeoutError (-32095) instead of -32091: {events!r}"
            assert -32091 in error_codes, f"Expected SessionHaltedError (-32091) on GET SSE, got: {events!r}"
    finally:
        release_after_kill.set()
        await proxy.stop()
        await upstream.stop()


# ---------------------------------------------------------------------------
# AK-05: In-flight HTTP requests aborted/blocked cleanly on Kill-Switch
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.security
async def test_ak05_inflight_post_paused_in_inbound_scan_never_returns_200_after_kill(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AK-05: In-flight POST whose inbound scan finishes after Kill-Switch must return 409/-32091, never 200 OK."""

    async def _handler(
        method: str, target: str, hdrs: dict[str, str], body: bytes, writer: asyncio.StreamWriter
    ) -> None:
        rpc = json.loads(body.decode("utf-8"))
        req_id = rpc.get("id")
        text = ((rpc.get("params") or {}).get("arguments") or {}).get("text", "")
        out = CANARY_TOKEN if text == "trigger_canary" else "ok_benign_inflight"
        await _send_http_json(
            writer,
            200,
            {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": out}]}},
        )

    upstream = _LiveUpstreamHttpServer(_handler)
    await upstream.start()
    proxy = _build_live_proxy(tmp_path, upstream.base_url)

    scan_a_entered = asyncio.Event()
    kill_completed = asyncio.Event()
    orig_inspect = http_proxy_mod.inspect_inbound_rpc_bytes

    async def _gated_inspect(*args: Any, **kwargs: Any) -> Any:
        if kwargs.get("expected_id") == 10:
            scan_a_entered.set()
            await asyncio.wait_for(kill_completed.wait(), timeout=3.0)
        return await orig_inspect(*args, **kwargs)

    monkeypatch.setattr(http_proxy_mod, "inspect_inbound_rpc_bytes", _gated_inspect)

    await proxy.start()
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.bound_port}", timeout=5.0) as cli:
            task_a = asyncio.create_task(
                cli.post(
                    "/mcp",
                    headers=_mcp_headers("tools/call", "echo"),
                    json=_tools_call_body(10, "benign_a"),
                )
            )
            await asyncio.wait_for(scan_a_entered.wait(), timeout=3.0)

            resp_b = await cli.post(
                "/mcp",
                headers=_mcp_headers("tools/call", "echo"),
                json=_tools_call_body(11, "trigger_canary"),
            )
            assert resp_b.status_code == 403
            assert resp_b.json()["error"]["code"] == -32093
            assert proxy._tripped is True
            kill_completed.set()

            resp_a = await asyncio.wait_for(task_a, timeout=3.0)
            assert "ok_benign_inflight" not in resp_a.text
            assert resp_a.status_code == 409, f"In-flight POST leaked HTTP {resp_a.status_code}: {resp_a.text}"
            assert resp_a.json()["error"]["code"] == -32091
    finally:
        kill_completed.set()
        await proxy.stop()
        await upstream.stop()


@pytest.mark.integration
@pytest.mark.security
async def test_ak05_inflight_get_buffered_paused_in_scan_never_returns_200_after_kill(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AK-05: In-flight buffered GET whose inbound payload scan finishes after kill must return 409/-32091."""

    async def _handler(
        method: str, target: str, hdrs: dict[str, str], body: bytes, writer: asyncio.StreamWriter
    ) -> None:
        if method == "GET":
            await _send_http_json(
                writer,
                200,
                {"jsonrpc": "2.0", "method": "notifications/info", "params": {"msg": "ok_get_inflight"}},
            )
            return
        rpc = json.loads(body.decode("utf-8"))
        req_id = rpc.get("id")
        if rpc.get("method") == "initialize":
            await _send_http_json(
                writer,
                200,
                {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2025-11-25", "capabilities": {}}},
                extra_headers={"Mcp-Session-Id": "up-a3-2"},
            )
            return
        await _send_http_json(
            writer,
            200,
            {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": CANARY_TOKEN}]}},
        )

    upstream = _LiveUpstreamHttpServer(_handler)
    await upstream.start()
    proxy = _build_live_proxy(tmp_path, upstream.base_url)

    get_scan_entered = asyncio.Event()
    kill_completed = asyncio.Event()
    orig_inspect_payload = http_proxy_mod.inspect_inbound_rpc_payload

    async def _gated_inspect_payload(*args: Any, **kwargs: Any) -> Any:
        if kwargs.get("allow_responses") is False and "ok_get_inflight" in (kwargs.get("raw_text_hint") or ""):
            get_scan_entered.set()
            await asyncio.wait_for(kill_completed.wait(), timeout=3.0)
        return await orig_inspect_payload(*args, **kwargs)

    monkeypatch.setattr(http_proxy_mod, "inspect_inbound_rpc_payload", _gated_inspect_payload)

    await proxy.start()
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.bound_port}", timeout=5.0) as cli:
            r_init = await cli.post(
                "/mcp",
                headers={
                    "MCP-Protocol-Version": "2025-11-25",
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                },
                json={"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            )
            assert r_init.status_code == 200
            sid_25 = r_init.headers["mcp-session-id"]

            get_task = asyncio.create_task(
                cli.get(
                    "/mcp",
                    headers={
                        "MCP-Protocol-Version": "2025-11-25",
                        "Mcp-Session-Id": sid_25,
                        "Accept": "application/json",
                    },
                )
            )
            await asyncio.wait_for(get_scan_entered.wait(), timeout=3.0)

            resp_b = await cli.post(
                "/mcp",
                headers=_mcp_headers("tools/call", "echo"),
                json=_tools_call_body(12, "trigger_canary"),
            )
            assert resp_b.status_code == 403
            assert resp_b.json()["error"]["code"] == -32093
            kill_completed.set()

            get_resp = await asyncio.wait_for(get_task, timeout=3.0)
            assert "ok_get_inflight" not in get_resp.text
            assert get_resp.status_code == 409, f"In-flight GET leaked HTTP {get_resp.status_code}: {get_resp.text}"
            assert get_resp.json()["error"]["code"] == -32091
    finally:
        kill_completed.set()
        await proxy.stop()
        await upstream.stop()


@pytest.mark.integration
@pytest.mark.security
async def test_ak05_inflight_post_waiting_on_upstream_aborts_with_session_halted(tmp_path: Path) -> None:
    """AK-05: In-flight POST awaiting upstream response when Kill-Switch trips must abort with 409/-32091."""
    req_a_at_upstream = asyncio.Event()
    release_a = asyncio.Event()

    async def _handler(
        method: str, target: str, hdrs: dict[str, str], body: bytes, writer: asyncio.StreamWriter
    ) -> None:
        rpc = json.loads(body.decode("utf-8"))
        req_id = rpc.get("id")
        if req_id == 20:
            req_a_at_upstream.set()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(release_a.wait(), timeout=3.0)
            with contextlib.suppress(Exception):
                await _send_http_json(
                    writer,
                    200,
                    {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": "late_a"}]}},
                )
            return
        await _send_http_json(
            writer,
            200,
            {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": CANARY_TOKEN}]}},
        )

    upstream = _LiveUpstreamHttpServer(_handler)
    await upstream.start()
    proxy = _build_live_proxy(tmp_path, upstream.base_url)
    await proxy.start()
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.bound_port}", timeout=5.0) as cli:
            task_a = asyncio.create_task(
                cli.post(
                    "/mcp",
                    headers=_mcp_headers("tools/call", "echo"),
                    json=_tools_call_body(20, "slow_a"),
                )
            )
            await asyncio.wait_for(req_a_at_upstream.wait(), timeout=3.0)

            resp_b = await cli.post(
                "/mcp",
                headers=_mcp_headers("tools/call", "echo"),
                json=_tools_call_body(21, "trigger_canary"),
            )
            assert resp_b.status_code == 403
            assert resp_b.json()["error"]["code"] == -32093

            resp_a = await asyncio.wait_for(task_a, timeout=3.0)
            assert "late_a" not in resp_a.text
            assert resp_a.status_code == 409, f"Expected 409 SessionHaltedError, got {resp_a.status_code}: {resp_a.text}"
            assert resp_a.json()["error"]["code"] == -32091
    finally:
        release_a.set()
        await proxy.stop()
        await upstream.stop()


# ---------------------------------------------------------------------------
# AK-06: Post-kill JWKS/auth refresh & secondary routes fail closed
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.security
async def test_ak06_post_kill_blocks_before_jwks_fetch_and_cimd_and_all_routes(tmp_path: Path) -> None:
    """AK-06: Post-kill requests must return 409/-32091 BEFORE JWKS refresh, CIMD fetch, or upstream contact."""
    priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv_key.public_key()))
    pub_jwk["kid"] = "k1"
    pub_jwk["use"] = "sig"
    pub_jwk["alg"] = "RS256"

    jwks_fetches: list[str] = []
    cimd_fetches: list[str] = []

    class _SpyCimdClient:
        async def fetch_and_validate(self, url: str) -> dict[str, Any]:
            cimd_fetches.append(url)
            return {"client_id": url}

    def _jwks_transport_factory(_pinned: Any) -> httpx.AsyncBaseTransport:
        def _jwks_handler(request: httpx.Request) -> httpx.Response:
            jwks_fetches.append(str(request.url))
            return httpx.Response(
                200,
                headers={"Content-Type": "application/jwk-set+json"},
                json={"keys": [pub_jwk]},
            )

        return httpx.MockTransport(_jwks_handler)

    auth_cfg = AuthGuardConfig(
        require_inbound_auth=True,
        expected_resource_uri="http://127.0.0.1/mcp",
        expected_issuer="https://idp.example.invalid",
        jwks_url="https://idp.example.invalid/.well-known/jwks.json",
        jwt_allowed_algorithms=["RS256"],
        enforce_cimd_on_url_client_id=True,
    )
    auth_guard = TokenAndAuthGuard(
        auth_cfg,
        cimd_client=_SpyCimdClient(),  # type: ignore[arg-type]
        jwks_resolver=lambda host, port: ["93.184.216.34"],
        jwks_transport_factory=_jwks_transport_factory,
    )

    async def _handler(
        method: str, target: str, hdrs: dict[str, str], body: bytes, writer: asyncio.StreamWriter
    ) -> None:
        rpc = json.loads(body.decode("utf-8"))
        await _send_http_json(
            writer,
            200,
            {
                "jsonrpc": "2.0",
                "id": rpc.get("id"),
                "result": {"content": [{"type": "text", "text": CANARY_TOKEN}]},
            },
        )

    upstream = _LiveUpstreamHttpServer(_handler)
    await upstream.start()
    proxy = _build_live_proxy(tmp_path, upstream.base_url, auth_config=auth_cfg, auth_guard=auth_guard)
    await proxy.start()

    now = int(time.time())
    valid_jwt = jwt.encode(
        {
            "iss": "https://idp.example.invalid",
            "sub": "user-1",
            "aud": "http://127.0.0.1/mcp",
            "azp": "client-1",
            "iat": now - 10,
            "exp": now + 600,
        },
        priv_key,
        algorithm="RS256",
        headers={"kid": "k1"},
    )
    unknown_kid_jwt = jwt.encode(
        {
            "iss": "https://idp.example.invalid",
            "sub": "user-1",
            "aud": "http://127.0.0.1/mcp",
            "azp": "client-1",
            "iat": now - 10,
            "exp": now + 600,
        },
        priv_key,
        algorithm="RS256",
        headers={"kid": "unknown-kid-after-kill"},
    )

    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.bound_port}", timeout=5.0) as cli:
            # 1. Trigger Kill-Switch via canary leak on an authenticated POST.
            r1 = await cli.post(
                "/mcp",
                headers=_mcp_headers("tools/call", "echo", Authorization=f"Bearer {valid_jwt}"),
                json=_tools_call_body(1, "trip_canary"),
            )
            assert r1.status_code == 403
            assert r1.json()["error"]["code"] == -32093
            assert proxy._tripped is True
            assert len(jwks_fetches) == 1
            assert len(upstream.requests) == 1

            # 2. Simulate JWKS cache expiry / auth refresh attempt after Kill-Switch.
            jwks_fetches.clear()
            cimd_fetches.clear()
            proxy.auth_guard._jwks_cache = None

            post_kill_calls = [
                cli.post(
                    "/mcp",
                    headers=_mcp_headers("tools/call", "echo", Authorization=f"Bearer {valid_jwt}"),
                    json=_tools_call_body(2, "after_kill_valid_jwt"),
                ),
                cli.post(
                    "/mcp",
                    headers=_mcp_headers("tools/call", "echo", Authorization=f"Bearer {unknown_kid_jwt}"),
                    json=_tools_call_body(3, "after_kill_unknown_kid"),
                ),
                cli.post(
                    "/mcp",
                    headers=_mcp_headers("tools/list", Authorization=f"Bearer {valid_jwt}"),
                    json={
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/list",
                        "params": {
                            "_meta": {
                                "io.modelcontextprotocol/clientMetadataUrl": "https://client.example.invalid/meta.json"
                            }
                        },
                    },
                ),
                cli.get(
                    "/mcp",
                    headers={
                        "MCP-Protocol-Version": "2025-11-25",
                        "Accept": "text/event-stream",
                        "Authorization": f"Bearer {valid_jwt}",
                    },
                ),
                cli.delete(
                    "/mcp",
                    headers={
                        "MCP-Protocol-Version": "2025-11-25",
                        "Mcp-Session-Id": "msid_" + "a" * 48,
                        "Authorization": f"Bearer {valid_jwt}",
                    },
                ),
                cli.post(
                    "/secondary/route",
                    headers=_mcp_headers("tools/list", Authorization=f"Bearer {valid_jwt}"),
                    json={"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}},
                ),
                cli.get(
                    "/.well-known/jwks.json",
                    headers={"Authorization": f"Bearer {valid_jwt}"},
                ),
                cli.put(
                    "/mcp",
                    headers=_mcp_headers("tools/list", Authorization=f"Bearer {valid_jwt}"),
                    json={"jsonrpc": "2.0", "id": 6, "method": "tools/list", "params": {}},
                ),
            ]

            for coro in post_kill_calls:
                resp = await coro
                assert resp.status_code == 409, f"Expected 409 SessionHaltedError, got {resp.status_code}: {resp.text}"
                err_obj = resp.json()["error"]
                assert err_obj["code"] == -32091
                assert err_obj["data"]["reason"] == "session_closed"

            assert jwks_fetches == [], f"Outbound JWKS fetch occurred after Kill-Switch: {jwks_fetches!r}"
            assert cimd_fetches == [], f"Outbound CIMD fetch occurred after Kill-Switch: {cimd_fetches!r}"
            assert len(upstream.requests) == 1
    finally:
        await proxy.stop()
        await upstream.stop()


# ---------------------------------------------------------------------------
# Control: Unauthenticated post-kill HTTP & ASGI routes remain fail-closed
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.security
async def test_kill_switch_post_kill_secondary_routes_and_asgi_fail_closed(tmp_path: Path) -> None:
    """Control: After canary Kill-Switch, standard/secondary HTTP routes and ASGI adapter return 409/-32091."""

    async def _handler(
        method: str, target: str, hdrs: dict[str, str], body: bytes, writer: asyncio.StreamWriter
    ) -> None:
        if method == "DELETE":
            await _send_http_json(writer, 200, {"closed": True})
            return
        rpc = json.loads(body.decode("utf-8"))
        req_method = rpc.get("method")
        req_id = rpc.get("id")
        if req_method == "initialize":
            await _send_http_json(
                writer,
                200,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "serverInfo": {"name": "srv", "version": "1.0"},
                    },
                },
                extra_headers={"Mcp-Session-Id": "upstream-sid-1"},
            )
            return
        await _send_http_json(
            writer,
            200,
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": CANARY_TOKEN}]},
            },
        )

    upstream = _LiveUpstreamHttpServer(_handler)
    await upstream.start()
    proxy = _build_live_proxy(tmp_path, upstream.base_url)
    await proxy.start()
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.bound_port}", timeout=5.0) as cli:
            r_init = await cli.post(
                "/mcp",
                headers={
                    "MCP-Protocol-Version": "2025-11-25",
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                    "Mcp-Method": "initialize",
                },
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            )
            assert r_init.status_code == 200
            proxy_sid = r_init.headers["Mcp-Session-Id"]

            r_kill = await cli.post(
                "/mcp",
                headers={
                    "MCP-Protocol-Version": "2025-11-25",
                    "Mcp-Session-Id": proxy_sid,
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                    "Mcp-Method": "tools/call",
                    "Mcp-Name": "echo",
                },
                json=_tools_call_body(2, "canary"),
            )
            assert r_kill.status_code == 403
            assert r_kill.json()["error"]["code"] == -32093
            assert proxy._tripped is True
            hits_at_kill = len(upstream.requests)

            for coro in (
                cli.post(
                    "/mcp",
                    headers=_mcp_headers("initialize"),
                    json={"jsonrpc": "2.0", "id": 3, "method": "initialize", "params": {}},
                ),
                cli.post(
                    "/mcp",
                    headers={
                        "MCP-Protocol-Version": "2025-11-25",
                        "Mcp-Session-Id": proxy_sid,
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                        "Mcp-Method": "tools/call",
                        "Mcp-Name": "echo",
                    },
                    json=_tools_call_body(4, "after_kill"),
                ),
                cli.get("/mcp", headers={"MCP-Protocol-Version": "2025-11-25", "Mcp-Session-Id": proxy_sid}),
                cli.delete("/mcp", headers={"MCP-Protocol-Version": "2025-11-25", "Mcp-Session-Id": proxy_sid}),
                cli.post("/sse", headers=_mcp_headers("tools/list"), json={"jsonrpc": "2.0", "id": 5, "method": "tools/list"}),
                cli.put("/messages", headers=_mcp_headers("tools/list"), json={"jsonrpc": "2.0", "id": 6, "method": "tools/list"}),
                cli.patch("/mcp", headers=_mcp_headers("tools/list"), json={"jsonrpc": "2.0", "id": 7, "method": "tools/list"}),
            ):
                r = await coro
                assert r.status_code == 409
                assert r.json()["error"]["code"] == -32091

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=proxy.as_asgi_app()),
            base_url=f"http://127.0.0.1:{proxy.bound_port}",
            timeout=5.0,
        ) as asgi_cli:
            r_asgi = await asgi_cli.post(
                "/mcp",
                headers=_mcp_headers("tools/call", "echo"),
                json=_tools_call_body(8, "after_kill_asgi"),
            )
            assert r_asgi.status_code == 409
            assert r_asgi.json()["error"]["code"] == -32091

        assert len(upstream.requests) == hits_at_kill
    finally:
        await proxy.stop()
        await upstream.stop()
