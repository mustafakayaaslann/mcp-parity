"""Finding K (0.2.3): the inbound chunked-body reader ran before the Host/Origin/auth checks and
kept every chunk as its own bytes object, so one unauthenticated connection of 2-byte chunks grew
the proxy by ~280 MiB. Requests that headers alone will refuse are now answered before the body is
read, the body is collected in one buffer, and an inbound body may have at most 65,536 chunks.
"""

from __future__ import annotations

import asyncio
import contextlib
import time

import pytest

from tests.vulnmcp.profiles import AttackProfile


def _head(host: str, extra: str = "") -> bytes:
    return (
        "POST /mcp HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "Content-Type: application/json\r\n"
        "MCP-Protocol-Version: 2026-07-28\r\n"
        "Mcp-Method: tools/list\r\n"
        f"{extra}"
        "Transfer-Encoding: chunked\r\n\r\n"
    ).encode("latin-1")


@pytest.mark.integration
@pytest.mark.security
async def test_foreign_host_is_refused_before_the_body_is_read(make_vulnmcp_http, shield_http_proxy) -> None:
    srv = await make_vulnmcp_http(profile=AttackProfile.P5_BENIGN_CORPUS)
    proxy, _ = await shield_http_proxy(srv.base_url)
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy.bound_port)
    # Headers and a few chunks, never the terminating 0-chunk: the old reader waited for the body.
    writer.write(_head("evil.example") + b"2\r\nAA\r\n" * 100)
    await writer.drain()
    started = time.monotonic()
    resp = (await asyncio.wait_for(reader.read(), timeout=5.0)).decode("utf-8", errors="replace")
    writer.close()
    assert time.monotonic() - started < 4.0
    assert resp.startswith("HTTP/1.1 4"), resp[:200]
    assert len(srv.state.recorded_requests) == 0


@pytest.mark.integration
@pytest.mark.security
async def test_too_many_inbound_chunks_are_refused(make_vulnmcp_http, shield_http_proxy) -> None:
    srv = await make_vulnmcp_http(profile=AttackProfile.P5_BENIGN_CORPUS)
    proxy, _ = await shield_http_proxy(srv.base_url)
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy.bound_port)
    writer.write(_head(f"127.0.0.1:{proxy.bound_port}"))
    block = b"1\r\n \r\n" * 10_000
    with contextlib.suppress(ConnectionResetError, BrokenPipeError):
        for _ in range(7):
            writer.write(block)
            await writer.drain()
    resp = (await asyncio.wait_for(reader.read(), timeout=10.0)).decode("utf-8", errors="replace")
    writer.close()
    assert "400 Bad Request" in resp, resp[:300]
    assert len(srv.state.recorded_requests) == 0

