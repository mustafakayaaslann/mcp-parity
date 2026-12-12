"""Regression: opaque-token DLP on dict payloads (cursor / requestState sent as a JSON object).

``SanitizerPipeline.evaluate_opaque_dlp`` referenced an undefined ``target`` in its key=value
secret pass, so any dict payload with a non-empty string value raised ``NameError``. The
transports failed closed (HTTP: 500 ``internal_proxy_error``, nothing forwarded; stdio: the
whole session was killed), but a benign object cursor took the session down and a secret split
across a key and its value was never classified as a secret.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from mcp_parity.config import SanitizerConfig, ShieldConfig
from mcp_parity.engine.models import RiskAction
from mcp_parity.engine.rules import contains_secret_exposure
from mcp_parity.transport.base import evaluate_opaque_dlp_async
from tests.test_outbound_scanning_v012 import (
    _build_http_proxy,
    _build_pipeline,
    _build_stdio_wrapper,
    _MemPipeWriter,
    _modern_headers,
    _modern_meta,
    _sample_tool,
)

# High-entropy value that is not a secret on its own; only the sensitive key name makes it one.
_KV_SECRET_VALUE = "Zx9Qw3Lr7Tp2Vb8Nm4Kd6Hs1Fj5Gy0Ua"
_KV_SECRET_PAYLOAD = {"api_key": _KV_SECRET_VALUE}


def _pipeline() -> Any:
    return _build_pipeline(ShieldConfig(sanitizer=SanitizerConfig()))


@pytest.mark.unit
@pytest.mark.security
def test_opaque_dlp_dict_payloads_do_not_raise() -> None:
    pipe = _pipeline()
    for payload in (
        {"page": "2"},
        {"outer": {"inner": "value"}},
        {"cursor": {"offset": "40", "sort": "asc"}, "items": ["a", {"k": "v"}]},
    ):
        verdict = pipe.evaluate_opaque_dlp(payload)
        assert verdict.action == RiskAction.ALLOW, (payload, verdict)


@pytest.mark.unit
@pytest.mark.security
def test_opaque_dlp_catches_secret_split_across_key_and_value() -> None:
    # The value alone and the key alone are clean; only key=value is a secret.
    assert not contains_secret_exposure(_KV_SECRET_VALUE)
    assert not contains_secret_exposure("api_key")
    verdict = _pipeline().evaluate_opaque_dlp(_KV_SECRET_PAYLOAD)
    assert verdict.action == RiskAction.BLOCK_CALL
    assert verdict.blocked_error_code == -32093
    assert any(
        f.rule_id == "SECRET_HIGH_ENTROPY" and f.matched_view == "json_key_value"
        for f in verdict.findings
    )


@pytest.mark.unit
@pytest.mark.security
def test_opaque_dlp_ignores_high_entropy_value_under_neutral_key() -> None:
    verdict = _pipeline().evaluate_opaque_dlp({"page_token": _KV_SECRET_VALUE})
    assert verdict.action == RiskAction.ALLOW


@pytest.mark.security
async def test_opaque_dlp_async_inline_and_scan_worker_paths() -> None:
    cfg = ShieldConfig(sanitizer=SanitizerConfig())
    pipe = _build_pipeline(cfg)
    # Small payload: evaluated inline.
    v_small = await evaluate_opaque_dlp_async(pipe, {"page": "2"}, config=cfg)
    assert v_small.action == RiskAction.ALLOW
    v_small_sec = await evaluate_opaque_dlp_async(pipe, _KV_SECRET_PAYLOAD, config=cfg)
    assert v_small_sec.action == RiskAction.BLOCK_CALL
    assert v_small_sec.blocked_error_code == -32093
    # Large payload: offloaded to the scan worker process.
    filler = "page_token_0123456789abcdef_" * 350
    v_large = await evaluate_opaque_dlp_async(pipe, {"page": filler}, config=cfg)
    assert v_large.action == RiskAction.ALLOW
    v_large_sec = await evaluate_opaque_dlp_async(
        pipe, {"page": filler, **_KV_SECRET_PAYLOAD}, config=cfg
    )
    assert v_large_sec.action == RiskAction.BLOCK_CALL
    assert v_large_sec.blocked_error_code == -32093


@pytest.mark.integration
@pytest.mark.security
async def test_http_object_cursor_is_scanned_not_crashing(tmp_path: Path) -> None:
    hits: list[dict[str, Any]] = []

    async def _handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        hits.append(body)
        return httpx.Response(
            200, json={"jsonrpc": "2.0", "id": body["id"], "result": {"tools": [_sample_tool()]}}
        )

    proxy, audit, _ = _build_http_proxy(tmp_path, _handler)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=proxy.as_asgi_app()),
            base_url="http://127.0.0.1",
        ) as cli:
            r_ok = await cli.post(
                "/mcp",
                headers=_modern_headers("tools/list"),
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/list",
                    "params": {"_meta": _modern_meta(), "cursor": {"page": "2"}},
                },
            )
            assert r_ok.status_code == 200, r_ok.text
            assert len(hits) == 1

            r_sec = await cli.post(
                "/mcp",
                headers=_modern_headers("tools/list"),
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/list",
                    "params": {"_meta": _modern_meta(), "cursor": _KV_SECRET_PAYLOAD},
                },
            )
            assert r_sec.status_code == 403, r_sec.text
            assert r_sec.json()["error"]["code"] == -32093
            assert len(hits) == 1
            assert proxy._tripped is False
    finally:
        await proxy.stop()
        audit.close()


@pytest.mark.integration
@pytest.mark.security
async def test_stdio_object_cursor_is_scanned_without_killing_session(tmp_path: Path) -> None:
    srv_script = tmp_path / "srv.py"
    srv_script.write_text(
        f"TOOLS = {json.dumps([_sample_tool()])!r}\n"
        + """
import json, sys
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    req = json.loads(line)
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": {"tools": json.loads(TOOLS)}}) + "\\n")
    sys.stdout.flush()
""",
        encoding="utf-8",
    )
    wrapper = _build_stdio_wrapper(
        tmp_path, server_id="srv-stdio-opaque", command=[sys.executable, str(srv_script)]
    )
    reader = asyncio.StreamReader()
    writer = _MemPipeWriter()
    task = asyncio.create_task(wrapper.run(client_stdin=reader, client_stdout=writer))  # type: ignore[arg-type]

    def _send(req_id: int, cursor: Any) -> None:
        reader.feed_data(
            (
                json.dumps(
                    {"jsonrpc": "2.0", "id": req_id, "method": "tools/list", "params": {"cursor": cursor}}
                )
                + "\n"
            ).encode("utf-8")
        )

    try:
        _send(1, _KV_SECRET_PAYLOAD)
        r1 = await asyncio.wait_for(writer.lines.get(), timeout=5.0)
        assert r1["id"] == 1 and r1["error"]["code"] == -32093, r1
        assert wrapper._killed is False

        _send(2, {"page": "2"})
        r2 = await asyncio.wait_for(writer.lines.get(), timeout=5.0)
        assert r2["id"] == 2 and "error" not in r2, r2
        assert wrapper._killed is False

        reader.feed_eof()
        rc = await asyncio.wait_for(task, timeout=5.0)
        assert rc == 0
    finally:
        if not task.done():
            reader.feed_eof()
        wrapper.audit.close()
