"""Tests that outbound clientInfo uses mcp_parity.__version__ across all modules (v0.1.2)."""

from __future__ import annotations

import asyncio
import io
import json
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from mcp_parity import __version__
from mcp_parity.auth.token_guard import TokenAndAuthGuard
from mcp_parity.cli.app import (
    _build_modern_meta as cli_build_modern_meta,
    _fetch_schemas_http,
    _fetch_schemas_stdio,
    _run_http_stdio_bridge,
)
from mcp_parity.config import (
    PinMode,
    SanitizerConfig,
    SchemaLockConfig,
    ShieldConfig,
)
from mcp_parity.engine.classifier import LexicalHeuristicScorer
from mcp_parity.engine.normalizer import CanonicalNormalizer
from mcp_parity.engine.pipeline import SanitizerPipeline
from mcp_parity.engine.rules import DeterministicRuleScanner
from mcp_parity.protocol.headers import LEGACY_PROTOCOL_VERSION, MODERN_PROTOCOL_VERSION
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager
from mcp_parity.telemetry.audit_log import AuditLogger
from mcp_parity.telemetry.console import RichTelemetrySink
from mcp_parity.transport.http_proxy import (
    StreamableHttpProxy,
    _build_modern_meta as proxy_build_modern_meta,
)
from mcp_parity.transport.stdio_wrapper import StdioShieldWrapper


def _make_cfg(tmp_path: Path, *, allow_http_upstream: bool = True) -> ShieldConfig:
    return ShieldConfig(
        allow_loopback_upstream=True,
        allow_http_upstream=allow_http_upstream,
        audit_log_path=tmp_path / "audit.jsonl",
        schema_lock=SchemaLockConfig(
            lockfile_path=tmp_path / "lock.json",
            pin_mode=PinMode.TOFU,
            allow_implicit_tofu=True,
            reverify_every_n_calls=0,
        ),
        sanitizer=SanitizerConfig(block_on_output_secret=True),
    )


def test_modern_meta_builders_use_package_version() -> None:
    cli_meta = cli_build_modern_meta()
    proxy_meta = proxy_build_modern_meta()
    assert cli_meta["io.modelcontextprotocol/clientInfo"] == {
        "name": "mcp-parity",
        "version": __version__,
    }
    assert proxy_meta["io.modelcontextprotocol/clientInfo"] == {
        "name": "mcp-parity",
        "version": __version__,
    }


async def test_fetch_schemas_http_client_info_uses_package_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_cfg(tmp_path)
    seen_meta_client_info: list[dict[str, Any]] = []
    seen_legacy_client_info: list[dict[str, Any]] = []

    async def _handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        method = body.get("method")
        params = body.get("params") or {}
        if "_meta" in params and "io.modelcontextprotocol/clientInfo" in params["_meta"]:
            seen_meta_client_info.append(params["_meta"]["io.modelcontextprotocol/clientInfo"])
            # Reject modern RPC so _fetch_schemas_http falls through to legacy initialize probes
            return httpx.Response(404, json={"error": "not modern"})
        if method == "initialize":
            seen_legacy_client_info.append(params["clientInfo"])
            return httpx.Response(
                200,
                headers={"Mcp-Session-Id": "up-sess-1"},
                json={
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {
                        "protocolVersion": LEGACY_PROTOCOL_VERSION,
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "legacy-http", "version": "9.9.9"},
                    },
                },
            )
        if method == "notifications/initialized":
            return httpx.Response(202)
        if method == "tools/list":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": {"tools": []}})
        if method == "resources/list":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": {"resources": []}})
        if method == "prompts/list":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": {"prompts": []}})
        return httpx.Response(404, json={})

    orig_async_client = httpx.AsyncClient

    def _mock_async_client(*_args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = httpx.MockTransport(_handler)
        return orig_async_client(**kwargs)

    monkeypatch.setattr("mcp_parity.cli.app.httpx.AsyncClient", _mock_async_client)

    res = await _fetch_schemas_http("http://127.0.0.1:9999/mcp", cfg=cfg)
    assert res[1] == {"tools": []}
    assert seen_meta_client_info
    assert all(ci == {"name": "mcp-parity", "version": __version__} for ci in seen_meta_client_info)
    # Both initial empty-caps probe and full-caps retry used __version__
    assert len(seen_legacy_client_info) >= 2
    assert all(ci == {"name": "mcp-parity", "version": __version__} for ci in seen_legacy_client_info)


async def test_fetch_schemas_stdio_client_info_uses_package_version(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    recorded_path = tmp_path / "stdio_init_seen.json"
    srv_script = tmp_path / "srv_init_probe.py"
    srv_script.write_text(
        f"""
import json, pathlib, sys
rec = pathlib.Path({str(recorded_path)!r})
seen = []
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    seen.append(msg)
    rec.write_text(json.dumps(seen), encoding="utf-8")
    method = msg.get("method")
    if method == "initialize":
        sys.stdout.write(json.dumps({{
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {{
                "protocolVersion": "2025-11-25",
                "capabilities": {{"tools": {{}}}},
                "serverInfo": {{"name": "stdio-test", "version": "1.2.3"}},
            }},
        }}) + "\\n")
        sys.stdout.flush()
    elif method == "tools/list":
        sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"tools": []}}}}) + "\\n")
        sys.stdout.flush()
    elif method == "resources/list":
        sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"resources": []}}}}) + "\\n")
        sys.stdout.flush()
    elif method == "prompts/list":
        sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"prompts": []}}}}) + "\\n")
        sys.stdout.flush()
""",
        encoding="utf-8",
    )
    res = await _fetch_schemas_stdio([sys.executable, str(srv_script)], cfg=cfg)
    assert res[1] == {"tools": []}
    msgs = json.loads(recorded_path.read_text(encoding="utf-8"))
    init_msgs = [m for m in msgs if m.get("method") == "initialize"]
    assert init_msgs
    for m in init_msgs:
        assert m["params"]["clientInfo"] == {"name": "mcp-parity", "version": __version__}


async def test_stdio_wrapper_reverify_probe_client_info_uses_package_version(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    store = SchemaLockStore(cfg.schema_lock.lockfile_path, allow_initial_pin=True)
    lock_mgr = SchemaLockManager(cfg.schema_lock, store, allow_initial_pin=True)
    lock_mgr.verify_or_pin_tools_list("srv-reverify", "fake", {"tools": []})
    pipeline = SanitizerPipeline(
        cfg.sanitizer,
        CanonicalNormalizer(cfg.sanitizer),
        DeterministicRuleScanner(cfg.sanitizer),
        LexicalHeuristicScorer(),
    )
    audit = AuditLogger(cfg.audit_log_path, enable_hash_chain=True)
    wrapper = StdioShieldWrapper(
        [sys.executable, "-c", "pass"],
        server_id="srv-reverify",
        config=cfg,
        schema_lock=lock_mgr,
        pipeline=pipeline,
        telemetry=RichTelemetrySink(quiet=True),
        audit=audit,
    )
    wrapper._session_protocol_version = MODERN_PROTOCOL_VERSION
    sent_to_proc: list[dict[str, Any]] = []

    async def _fake_write_to_proc(payload: dict[str, Any]) -> None:
        sent_to_proc.append(payload)
        probe_id = payload["id"]
        fut = wrapper._internal_probes.get(probe_id)
        if fut is not None and not fut.done():
            fut.set_result({"jsonrpc": "2.0", "id": probe_id, "result": {"tools": []}})

    wrapper._write_to_proc = _fake_write_to_proc  # type: ignore[method-assign]
    try:
        resp = await wrapper._run_reverify_probe()
        assert resp["result"] == {"tools": []}
        assert len(sent_to_proc) == 1
        client_info = sent_to_proc[0]["params"]["_meta"]["io.modelcontextprotocol/clientInfo"]
        assert client_info == {"name": "mcp-parity", "version": __version__}
    finally:
        audit.close()


async def test_bridge_client_info_fallback_uses_version_and_server_info_fallback_stays_010(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_cfg(tmp_path)
    upstream_inits: list[dict[str, Any]] = []
    mode = {"modern_discover": False}

    async def _handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        method = body.get("method")
        if method == "initialize":
            upstream_inits.append(body)
            if mode["modern_discover"]:
                # Reject legacy initialize so bridge falls back to modern server/discover
                return httpx.Response(404, json={"error": "modern-only"})
            return httpx.Response(
                200,
                headers={"Mcp-Session-Id": "up-bridge-1"},
                json={
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {
                        "protocolVersion": LEGACY_PROTOCOL_VERSION,
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "up", "version": "2.0.0"},
                    },
                },
            )
        if method == "server/discover":
            if not mode["modern_discover"]:
                # Force bridge fallback to legacy initialize (line 2345) when client omitted protocolVersion & clientInfo
                return httpx.Response(404, json={"error": "no server/discover"})
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {
                        "protocolVersion": MODERN_PROTOCOL_VERSION,
                        "capabilities": {"tools": {}},
                        # Deliberately omit serverInfo to test synthesized fallback version
                    },
                },
            )
        if method == "notifications/initialized":
            return httpx.Response(202)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": {"tools": []}})

    store = SchemaLockStore(cfg.schema_lock.lockfile_path, allow_initial_pin=True)
    lock_mgr = SchemaLockManager(cfg.schema_lock, store, allow_initial_pin=True)
    lock_mgr.verify_or_pin_tools_list("srv-bridge-ver", "http://127.0.0.1:9/mcp", {"tools": []})
    pipeline = SanitizerPipeline(
        cfg.sanitizer,
        CanonicalNormalizer(cfg.sanitizer),
        DeterministicRuleScanner(cfg.sanitizer),
        LexicalHeuristicScorer(),
    )
    audit = AuditLogger(cfg.audit_log_path, enable_hash_chain=True)
    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_cli:
        proxy = StreamableHttpProxy(
            server_id="srv-bridge-ver",
            upstream_url="http://127.0.0.1:9/mcp",
            listen_host="127.0.0.1",
            listen_port=0,
            config=cfg,
            schema_lock=lock_mgr,
            pipeline=pipeline,
            auth_guard=TokenAndAuthGuard(cfg.auth),
            telemetry=RichTelemetrySink(quiet=True),
            audit=audit,
            http_client=http_cli,
        )
        try:
            # Part A: initialize omitting protocolVersion and clientInfo falls back via server/discover -> legacy initialize with __version__
            in_buf = io.BytesIO(
                (
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {"capabilities": {}},
                        }
                    )
                    + "\n"
                ).encode("utf-8")
            )
            out_buf = io.BytesIO()
            monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(in_buf, encoding="utf-8"))
            monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(out_buf, encoding="utf-8"))
            rc = await _run_http_stdio_bridge(proxy, cfg=cfg, extra_headers={})
            sys.stdout.flush()
            assert rc == 0
            assert upstream_inits
            assert upstream_inits[0]["params"]["clientInfo"] == {
                "name": "mcp-parity",
                "version": __version__,
            }

            # Part B: modern server/discover fallback serverInfo preserves server identity version "0.1.0"
            mode["modern_discover"] = True
            in_buf2 = io.BytesIO(
                (
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "initialize",
                            "params": {"protocolVersion": MODERN_PROTOCOL_VERSION, "capabilities": {}},
                        }
                    )
                    + "\n"
                ).encode("utf-8")
            )
            out_buf2 = io.BytesIO()
            monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(in_buf2, encoding="utf-8"))
            monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(out_buf2, encoding="utf-8"))
            rc2 = await _run_http_stdio_bridge(proxy, cfg=cfg, extra_headers={})
            sys.stdout.flush()
            assert rc2 == 0
            out_lines = [
                json.loads(line.decode("utf-8"))
                for line in out_buf2.getvalue().splitlines()
                if line.strip()
            ]
            assert out_lines and out_lines[0]["id"] == 2
            assert out_lines[0]["result"]["serverInfo"] == {
                "name": "srv-bridge-ver",
                "version": "0.1.0",
            }
        finally:
            await proxy.stop()
            audit.close()


def test_no_hardcoded_client_info_versions_remain_in_src() -> None:
    src_root = Path(__file__).resolve().parents[1] / "src" / "mcp_parity"
    offending: list[str] = []
    for py_path in sorted(src_root.rglob("*.py")):
        lines = py_path.read_text(encoding="utf-8").splitlines()
        for idx, line in enumerate(lines, start=1):
            window = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 3)])
            if "clientInfo" in window and ('"0.1.0"' in line or '"1.0"' in line):
                offending.append(f"{py_path.relative_to(src_root)}:{idx}: {line.strip()}")
    assert not offending, f"Hardcoded clientInfo version found: {offending}"
