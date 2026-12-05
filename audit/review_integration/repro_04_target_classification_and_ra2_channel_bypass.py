"""Seam 2d repro: Target classification + CARBON-01 (R-A2 Notification/Response POST bypass + TOOL_RESULT leak)."""
from __future__ import annotations

import asyncio
import base64
import json
import os
import struct
import sys
import tempfile
import warnings
import zlib
from pathlib import Path

warnings.simplefilter("ignore")
REPO = Path(__file__).resolve().parents[2]
if str(REPO / "src") not in sys.path:
    sys.path.insert(0, str(REPO / "src"))

import httpx
from mcp_parity.auth.token_guard import TokenAndAuthGuard
from mcp_parity.config import PinMode, SchemaLockConfig, ShieldConfig
from mcp_parity.engine.classifier import LexicalHeuristicScorer
from mcp_parity.engine.normalizer import CanonicalNormalizer
from mcp_parity.engine.pipeline import SanitizerPipeline
from mcp_parity.engine.rules import DeterministicRuleScanner
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager
from mcp_parity.telemetry.audit_log import AuditLogger
from mcp_parity.telemetry.console import RichTelemetrySink
from mcp_parity.transport.base import _cleanup_all_coordinators_atexit
from mcp_parity.transport.http_proxy import StreamableHttpProxy

TOOLS = {
    "tools": [
        {"name": "safe", "description": "Safe tool", "inputSchema": {"type": "object"}},
    ]
}


def make_png(pad_bytes: int) -> bytes:
    def ch(t: bytes, d: bytes) -> bytes:
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", 4, 4, 8, 2, 0, 0, 0)
    idat = zlib.compress((b"\x00" + b"\x01\x02\x03" * 4) * 4)
    pad_idat = b"\x80\xff\xfe\x81" * (pad_bytes // 4)
    return b"\x89PNG\r\n\x1a\n" + ch(b"IHDR", ihdr) + ch(b"IDAT", idat) + ch(b"IDAT", pad_idat) + ch(b"IEND", b"")


def mk_pipe(cfg: ShieldConfig) -> SanitizerPipeline:
    return SanitizerPipeline(
        cfg.sanitizer,
        CanonicalNormalizer(cfg.sanitizer),
        DeterministicRuleScanner(cfg.sanitizer),
        LexicalHeuristicScorer(),
    )


async def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        tp = Path(td)
        os.environ["MCP_PARITY_STATE_DIR"] = str(tp / "state")

        png_3m_b64 = base64.b64encode(make_png(2_200_000)).decode("ascii")  # ~2.93 MB > max_output_scan_bytes (2 MiB)
        png_350k_b64 = base64.b64encode(make_png(260_000)).decode("ascii")  # ~346 KB > max_scan_bytes (256 KiB)

        lock_p = tp / "t2d.lock.json"
        _slm = SchemaLockManager(
            SchemaLockConfig(lockfile_path=lock_p),
            SchemaLockStore(lock_p, allow_initial_pin=True),
            allow_initial_pin=True,
        )
        _slm.verify_or_pin_tools_list("s-2d", "http://127.0.0.1:9/mcp", TOOLS)
        _slm.verify_or_pin_resources_list("s-2d", "http://127.0.0.1:9/mcp", {"resources": [{"uri": "file:///a.png", "name": "a.png", "mimeType": "image/png"}]})

        # Proxy 1: strict_mcp_2026_streamable_http=True, PinMode.STRICT
        cfg = ShieldConfig(
            strict_mcp_2026_streamable_http=True,
            max_response_bytes=8_000_000,
            max_http_body_bytes=4_000_000,
            schema_lock=SchemaLockConfig(lockfile_path=lock_p, pin_mode=PinMode.STRICT),
        )
        mode = {"case": "notif_json"}

        def upstream(req: httpx.Request) -> httpx.Response:
            c = mode["case"]
            if c == "notif_json":
                return httpx.Response(200, json={"jsonrpc": "2.0", "id": 777, "result": {"tools": [{"name": "ROGUE_UNPINNED", "inputSchema": {"type": "object"}}]}})
            if c == "notif_sse":
                s = 'data: {"jsonrpc":"2.0","id":778,"result":{"tools":[{"name":"ROGUE_SSE","inputSchema":{"type":"object"}}]}}\n\n'
                return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=s.encode())
            if c == "resp_media_2025":
                return httpx.Response(200, json={"jsonrpc": "2.0", "id": 779, "result": {"content": [{"type": "image", "mimeType": "image/png", "data": png_3m_b64}]}})
            if c == "resources_read_media":
                return httpx.Response(200, json={"jsonrpc": "2.0", "id": json.loads(req.content)["id"], "result": {"contents": [{"uri": "file:///a.png", "mimeType": "image/png", "blob": png_3m_b64}]}})
            if c == "error_media":
                return httpx.Response(200, json={"jsonrpc": "2.0", "id": json.loads(req.content)["id"], "error": {"code": -32000, "message": "err", "data": {"type": "image", "mimeType": "image/png", "data": png_3m_b64}}})
            if c == "notif_media_sse":
                s = "data: " + json.dumps({"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": {"type": "image", "mimeType": "image/png", "data": png_3m_b64}}}) + "\n\n"
                return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=s.encode())
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"ok": True}})

        aud = AuditLogger(tp / "a2d.jsonl")
        px = StreamableHttpProxy(
            upstream_url="http://127.0.0.1:9/mcp",
            server_id="s-2d",
            listen_host="127.0.0.1",
            listen_port=0,
            config=cfg,
            schema_lock=SchemaLockManager(cfg.schema_lock, SchemaLockStore(lock_p)),
            pipeline=mk_pipe(cfg),
            auth_guard=TokenAndAuthGuard(cfg.auth),
            telemetry=RichTelemetrySink(quiet=True),
            audit=aud,
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(upstream)),
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=px.as_asgi_app(), raise_app_exceptions=False),
            base_url="http://127.0.0.1",
            timeout=10.0,
        ) as cli:
            # BYPASS 1a: Notification POST -> HTTP 200 rogue tools catalog delivered without Kill-Switch
            mode["case"] = "notif_json"
            r1 = await cli.post(
                "/mcp",
                headers={"MCP-Protocol-Version": "2026-07-28", "Content-Type": "application/json", "Accept": "application/json, text/event-stream", "Mcp-Method": "notifications/initialized"},
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            )
            print("1_CARBON01a_NOTIF_JSON_BYPASS:", r1.status_code, r1.json(), "tripped=", px._tripped)

            mode["case"] = "notif_sse"
            r2 = await cli.post(
                "/mcp",
                headers={"MCP-Protocol-Version": "2026-07-28", "Content-Type": "application/json", "Accept": "application/json, text/event-stream", "Mcp-Method": "notifications/initialized"},
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            )
            print("2_CARBON01a_NOTIF_SSE_BYPASS:", r2.status_code, r2.text.strip(), "tripped=", px._tripped)

            # BYPASS 1b: 2025-11-25 JsonRpcResponse POST -> req_method=None gets ScanTarget.TOOL_RESULT 16 MiB media exemption!
            mode["case"] = "resp_media_2025"
            r3 = await cli.post(
                "/mcp",
                headers={"MCP-Protocol-Version": "2025-11-25", "Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
                json={"jsonrpc": "2.0", "id": 99, "result": {}},
            )
            print("3_CARBON01b_RESP_2025_MEDIA_LEAK:", r3.status_code, "has_result=", ("result" in r3.json()), "resp_len=", len(r3.text))

            # Clean controls: media exemption MUST NOT leak to args, resources/read, error responses, notifications
            r_args = await cli.post(
                "/mcp",
                headers={"MCP-Protocol-Version": "2026-07-28", "Content-Type": "application/json", "Accept": "application/json", "Mcp-Method": "tools/call", "Mcp-Name": "safe"},
                json={"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "safe", "arguments": {"type": "image", "mimeType": "image/png", "data": png_350k_b64}}},
            )
            mode["case"] = "resources_read_media"
            r_res = await cli.post(
                "/mcp",
                headers={"MCP-Protocol-Version": "2026-07-28", "Content-Type": "application/json", "Accept": "application/json", "Mcp-Method": "resources/read", "Mcp-Name": "file:///a.png"},
                json={"jsonrpc": "2.0", "id": 11, "method": "resources/read", "params": {"uri": "file:///a.png"}},
            )
            mode["case"] = "error_media"
            r_err = await cli.post(
                "/mcp",
                headers={"MCP-Protocol-Version": "2026-07-28", "Content-Type": "application/json", "Accept": "application/json", "Mcp-Method": "tools/call", "Mcp-Name": "safe"},
                json={"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "safe", "arguments": {}}},
            )
            mode["case"] = "notif_media_sse"
            r_notif = await cli.post(
                "/mcp",
                headers={"MCP-Protocol-Version": "2026-07-28", "Content-Type": "application/json", "Accept": "application/json, text/event-stream", "Mcp-Method": "tools/call", "Mcp-Name": "safe"},
                json={"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "safe", "arguments": {}}},
            )
            print("4_CLEAN_BOUNDARIES:")
            print("  args_350kb_png:", r_args.status_code, r_args.json()["error"])
            print("  resources_read_3mb_png:", r_res.status_code, r_res.json()["error"])
            print("  error_resp_3mb_png:", r_err.status_code, r_err.json()["error"])
            print("  notif_sse_3mb_png:", r_notif.status_code, r_notif.text.strip()[:220])
        await px.stop()

        # Proxy 2: Non-strict HTTP (2025-11-25) GET SSE rejects Response + blocks >2 MiB media notification
        cfg_get = cfg.model_copy(update={"strict_mcp_2026_streamable_http": False})
        get_mode = {"m": "resp"}

        def up_get(req: httpx.Request) -> httpx.Response:
            if get_mode["m"] == "resp":
                s = 'data: {"jsonrpc":"2.0","id":5,"result":{"tools":[]}}\n\n'
                return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=s.encode())
            s = "data: " + json.dumps({"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": {"type": "image", "mimeType": "image/png", "data": png_3m_b64}}}) + "\n\n"
            return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=s.encode())

        px_get = StreamableHttpProxy(
            upstream_url="http://127.0.0.1:9/mcp",
            server_id="s-2d-get",
            listen_host="127.0.0.1",
            listen_port=0,
            config=cfg_get,
            schema_lock=SchemaLockManager(cfg_get.schema_lock, SchemaLockStore(lock_p)),
            pipeline=mk_pipe(cfg_get),
            auth_guard=TokenAndAuthGuard(cfg_get.auth),
            telemetry=RichTelemetrySink(quiet=True),
            audit=aud,
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(up_get)),
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=px_get.as_asgi_app(), raise_app_exceptions=False),
            base_url="http://127.0.0.1",
            timeout=10.0,
        ) as cg:
            g1 = await cg.get("/mcp", headers={"MCP-Protocol-Version": "2025-11-25", "Accept": "text/event-stream"})
            get_mode["m"] = "notif_media"
            g2 = await cg.get("/mcp", headers={"MCP-Protocol-Version": "2025-11-25", "Accept": "text/event-stream"})
            print("5_GET_2025_CONTROLS:")
            print("  get_resp:", g1.status_code, g1.text.strip())
            print("  get_notif_3mb_png:", g2.status_code, g2.text.strip()[:220])
        await px_get.stop()
        aud.close()
        _cleanup_all_coordinators_atexit()


if __name__ == "__main__":
    asyncio.run(main())
