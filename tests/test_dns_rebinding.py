"""DNS rebinding: parity's own port (Host/Origin gate) and the upstream exposure probe."""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from mcp_parity.config import ShieldConfig
from mcp_parity.transport import http_proxy as http_proxy_mod
from mcp_parity.transport.rebinding_probe import (
    PROBE_FOREIGN_HOSTNAME,
    RebindingProbeResult,
    classify_status,
    is_rebindable_address,
    probe_upstream_rebinding,
)

PING = {"jsonrpc": "2.0", "id": 7, "method": "ping"}
BASE_HEADERS = {
    "MCP-Protocol-Version": "2026-07-28",
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
    "Mcp-Method": "ping",
}


@dataclass
class _Req:
    method: str
    target: str
    headers: dict[str, str]
    body: bytes


@dataclass
class _LocalUpstream:
    """127.0.0.1 HTTP/1.1 server. mode: 'exposed' (answers everything), 'protected' (403 on a
    non-loopback Host), or a fixed status code; 'silent' never answers."""

    mode: str | int = "exposed"
    session_id: str | None = "sess-probe-1"
    requests: list[_Req] = field(default_factory=list)
    port: int = 0
    _server: asyncio.AbstractServer | None = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/mcp"

    def probe_requests(self) -> list[_Req]:
        return [r for r in self.requests if r.headers.get("host", "").startswith(PROBE_FOREIGN_HOSTNAME)]

    def client_requests(self) -> list[_Req]:
        return [
            r
            for r in self.requests
            if not r.headers.get("host", "").startswith(PROBE_FOREIGN_HOSTNAME)
            and r.headers.get("user-agent") != "mcp-parity-rebinding-probe"
        ]

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = int(self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._server.wait_closed(), timeout=2.0)
            self._server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                try:
                    head = await reader.readuntil(b"\r\n\r\n")
                except (asyncio.IncompleteReadError, ConnectionResetError):
                    break
                lines = head[:-4].decode("latin-1").split("\r\n")
                method, target = lines[0].split(" ")[:2]
                hdrs: dict[str, str] = {}
                for ln in lines[1:]:
                    k, _, v = ln.partition(":")
                    hdrs[k.strip().lower()] = v.strip()
                cl = int(hdrs.get("content-length", "0") or 0)
                body = await reader.readexactly(cl) if cl else b""
                self.requests.append(_Req(method, target, hdrs, body))
                if self.mode == "silent":
                    with contextlib.suppress(Exception):
                        await asyncio.wait_for(reader.read(), timeout=10)
                    break
                status = 200
                if isinstance(self.mode, int):
                    status = self.mode
                elif self.mode == "protected" and not hdrs.get("host", "").startswith("127.0.0.1"):
                    status = 403
                resp_body = b""
                extra = ""
                if status == 200 and method == "POST":
                    req_id: Any = None
                    with contextlib.suppress(Exception):
                        req_id = json.loads(body).get("id")
                    resp_body = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {}}).encode()
                    extra = "Content-Type: application/json\r\n"
                    if self.session_id:
                        extra += f"Mcp-Session-Id: {self.session_id}\r\n"
                writer.write(
                    (
                        f"HTTP/1.1 {status} X\r\n{extra}Content-Length: {len(resp_body)}\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode("latin-1")
                    + resp_body
                )
                await writer.drain()
                break
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()


@pytest.fixture
async def local_upstream() -> AsyncIterator[Any]:
    started: list[_LocalUpstream] = []

    async def _factory(mode: str | int = "exposed", session_id: str | None = "sess-probe-1") -> _LocalUpstream:
        up = _LocalUpstream(mode=mode, session_id=session_id)
        await up.start()
        started.append(up)
        return up

    yield _factory
    for up in started:
        await up.stop()


def _audit_events(path: Path, event_type: str) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    events = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        if rec.get("event_type") == event_type:
            events.append(rec)
    return events


def _reason(resp: Any) -> str | None:
    try:
        return resp.json()["error"]["data"]["reason"]
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Probe helpers
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize(
    ("ip", "expected"),
    [
        ("127.0.0.1", True),
        ("127.8.9.10", True),
        ("::1", True),
        ("[::1]", True),
        ("10.1.2.3", True),
        ("172.16.0.5", True),
        ("192.168.1.10", True),
        ("169.254.169.254", True),
        ("fe80::1", True),
        ("fd00::1", True),
        ("::ffff:127.0.0.1", True),
        ("8.8.8.8", False),
        ("2606:4700::1111", False),
        ("0.0.0.0", False),
        ("::", False),
        ("224.0.0.1", False),
        ("not-an-ip", False),
    ],
)
def test_is_rebindable_address(ip: str, expected: bool) -> None:
    assert is_rebindable_address(ip) is expected


@pytest.mark.unit
@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (200, RebindingProbeResult.EXPOSED),
        (202, RebindingProbeResult.EXPOSED),
        (401, RebindingProbeResult.PROTECTED),
        (403, RebindingProbeResult.PROTECTED),
        (407, RebindingProbeResult.PROTECTED),
        (421, RebindingProbeResult.PROTECTED),
        (302, RebindingProbeResult.REJECTED),
        (400, RebindingProbeResult.REJECTED),
        (404, RebindingProbeResult.REJECTED),
        (500, RebindingProbeResult.UNKNOWN),
        (503, RebindingProbeResult.UNKNOWN),
    ],
)
def test_classify_status(status: int, expected: RebindingProbeResult) -> None:
    assert classify_status(status) is expected


# ---------------------------------------------------------------------------
# Probe against real local servers
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.security
async def test_probe_exposed_server_and_cleans_up_session(local_upstream: Any) -> None:
    up = await local_upstream("exposed")
    rep = await probe_upstream_rebinding(
        scheme="http", hostname="127.0.0.1", port=up.port, pinned_ip="127.0.0.1", path="/mcp"
    )
    assert rep.result is RebindingProbeResult.EXPOSED
    assert rep.status == 200
    probe = up.requests[0]
    assert probe.method == "POST"
    assert probe.target == "/mcp"
    assert probe.headers["host"] == f"{PROBE_FOREIGN_HOSTNAME}:{up.port}"
    assert probe.headers["origin"] == f"http://{PROBE_FOREIGN_HOSTNAME}:{up.port}"
    assert json.loads(probe.body)["method"] == "initialize"
    cleanup = up.requests[1]
    assert cleanup.method == "DELETE"
    assert cleanup.headers["host"] == f"127.0.0.1:{up.port}"
    assert cleanup.headers["mcp-session-id"] == "sess-probe-1"
    assert len(up.requests) == 2


@pytest.mark.integration
async def test_probe_exposed_without_session_sends_no_delete(local_upstream: Any) -> None:
    up = await local_upstream("exposed", session_id=None)
    rep = await probe_upstream_rebinding(
        scheme="http", hostname="localhost", port=up.port, pinned_ip="127.0.0.1", path="/mcp?x=1"
    )
    assert rep.result is RebindingProbeResult.EXPOSED
    assert [r.method for r in up.requests] == ["POST"]
    assert up.requests[0].target == "/mcp?x=1"


@pytest.mark.integration
async def test_probe_report_target_drops_query_secrets(local_upstream: Any) -> None:
    up = await local_upstream("exposed", session_id=None)
    rep = await probe_upstream_rebinding(
        scheme="http", hostname="localhost", port=up.port, pinned_ip="127.0.0.1", path="/mcp?api_key=SECRETQ#frag"
    )
    assert rep.result is RebindingProbeResult.EXPOSED
    assert up.requests[0].target == "/mcp?api_key=SECRETQ"
    assert rep.target == f"http://localhost:{up.port}/mcp"
    assert "SECRETQ" not in json.dumps(rep.to_audit_details())


@pytest.mark.integration
@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        ("protected", RebindingProbeResult.PROTECTED),
        (421, RebindingProbeResult.PROTECTED),
        (401, RebindingProbeResult.PROTECTED),
        (400, RebindingProbeResult.REJECTED),
        (500, RebindingProbeResult.UNKNOWN),
    ],
)
async def test_probe_classifies_server_answers(local_upstream: Any, mode: Any, expected: Any) -> None:
    up = await local_upstream(mode)
    rep = await probe_upstream_rebinding(
        scheme="http", hostname="127.0.0.1", port=up.port, pinned_ip="127.0.0.1", path="/mcp"
    )
    assert rep.result is expected
    assert all(r.method == "POST" for r in up.requests)


@pytest.mark.integration
async def test_probe_unknown_on_refused_and_timeout(local_upstream: Any) -> None:
    up = await local_upstream("exposed")
    port = up.port
    await up.stop()
    refused = await probe_upstream_rebinding(
        scheme="http", hostname="127.0.0.1", port=port, pinned_ip="127.0.0.1", path="/mcp"
    )
    assert refused.result is RebindingProbeResult.UNKNOWN
    assert refused.status is None

    silent = await local_upstream("silent")
    timed_out = await probe_upstream_rebinding(
        scheme="http", hostname="127.0.0.1", port=silent.port, pinned_ip="127.0.0.1", path="/mcp", timeout_s=0.3
    )
    assert timed_out.result is RebindingProbeResult.UNKNOWN


@pytest.mark.unit
@pytest.mark.parametrize(
    ("scheme", "ip", "path", "host"),
    [
        ("https", "127.0.0.1", "/mcp", "127.0.0.1"),
        ("http", "8.8.8.8", "/mcp", "8.8.8.8"),
        ("http", "127.0.0.1", "/mcp\r\nX: y", "127.0.0.1"),
        ("http", "127.0.0.1", "mcp", "127.0.0.1"),
        ("http", "127.0.0.1", "/mcp", "evil\r\nhost"),
    ],
)
async def test_probe_skips_without_sending(scheme: str, ip: str, path: str, host: str) -> None:
    rep = await probe_upstream_rebinding(scheme=scheme, hostname=host, port=1, pinned_ip=ip, path=path)
    assert rep.result is RebindingProbeResult.SKIPPED


# ---------------------------------------------------------------------------
# parity's own port: rebinding requests never reach the upstream
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.security
async def test_inbound_rebinding_requests_are_refused_on_every_method(
    shield_http_proxy: Any, local_upstream: Any, tmp_path: Path
) -> None:
    up = await local_upstream("protected")
    proxy, client = await shield_http_proxy(up.url, server_id="rebind-inbound")
    port = proxy.bound_port
    rebound = {"Host": f"attacker.example:{port}", "Origin": f"http://attacker.example:{port}"}
    for method in ("POST", "GET", "DELETE"):
        kwargs: dict[str, Any] = {"headers": {**BASE_HEADERS, **rebound}}
        if method == "POST":
            kwargs["content"] = json.dumps(PING)
        resp = await client.request(method, "/mcp", **kwargs)
        assert resp.status_code == 403, (method, resp.status_code, resp.text)
        assert _reason(resp) == "disallowed_host"

    cases = [
        ({"Origin": f"http://attacker.example:{port}"}, "disallowed_origin"),
        ({"Origin": f"http://localhost:{port + 1 if port < 65535 else port - 1}"}, "disallowed_origin"),
        ({"Origin": f"https://localhost:{port}"}, "disallowed_origin"),
        ({"Origin": f"http://[::1]:{port + 1 if port < 65535 else port - 1}"}, "disallowed_origin"),
        ({"Origin": "null"}, "disallowed_origin"),
        ({"Host": f"[::2]:{port}"}, "disallowed_host"),
        ({"Host": f"127.0.0.2:{port}"}, "disallowed_host"),
        ({"Host": f"localhost.:{port}"}, "disallowed_host"),
        ({"Host": f"0.0.0.0:{port}"}, "disallowed_host"),
    ]
    for extra, reason in cases:
        resp = await client.post("/mcp", headers={**BASE_HEADERS, **extra}, content=json.dumps(PING))
        assert resp.status_code == 403, (extra, resp.status_code, resp.text)
        assert _reason(resp) == reason, extra

    assert up.requests == [], "a refused request must not reach the upstream (no probe either)"
    blocked = _audit_events(tmp_path / "audit.jsonl", "POLICY_VIOLATION")
    assert len(blocked) >= 3 + len(cases)


@pytest.mark.integration
@pytest.mark.security
async def test_inbound_loopback_and_ipv6_and_allowed_origin_pass_the_gate(
    shield_http_proxy: Any, local_upstream: Any, tmp_path: Path
) -> None:
    up = await local_upstream("protected")
    proxy, client = await shield_http_proxy(up.url, server_id="rebind-ok")
    port = proxy.bound_port
    for extra in (
        {},
        {"Host": f"localhost:{port}"},
        {"Host": f"[::1]:{port}", "Origin": f"http://[::1]:{port}"},
        {"Origin": f"http://127.0.0.1:{port}"},
    ):
        resp = await client.post("/mcp", headers={**BASE_HEADERS, **extra}, content=json.dumps(PING))
        assert _reason(resp) not in ("disallowed_host", "disallowed_origin"), (extra, resp.text)

    cfg = ShieldConfig.model_validate(
        {"allowed_hosts": ["mcp.internal"], "allowed_origins": ["https://app.internal"]}
    )
    _, client2 = await shield_http_proxy(
        up.url, server_id="rebind-ok-2", config=cfg, lockfile_path=tmp_path / "l2.json"
    )
    ok = await client2.post(
        "/mcp",
        headers={**BASE_HEADERS, "Host": "mcp.internal", "Origin": "https://app.internal"},
        content=json.dumps(PING),
    )
    assert _reason(ok) not in ("disallowed_host", "disallowed_origin"), ok.text
    # With an explicit origin list, even a same-port loopback origin is no longer implied.
    denied = await client2.post(
        "/mcp", headers={**BASE_HEADERS, "Origin": "http://localhost:80"}, content=json.dumps(PING)
    )
    assert denied.status_code == 403
    assert _reason(denied) == "disallowed_origin"


@pytest.mark.unit
@pytest.mark.parametrize(
    "bad",
    [
        {"allowed_hosts": ["http://x"]},
        {"allowed_hosts": ["a b"]},
        {"allowed_origins": ["app.internal"]},
        {"allowed_origins": ["https://app.internal/path"]},
        {"upstream_rebinding_check": "maybe"},
        {"transport": {"upstream_rebinding_check": "on"}},
    ],
)
def test_invalid_rebinding_config_fails_closed(bad: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        ShieldConfig.model_validate(bad)


@pytest.mark.unit
def test_upstream_rebinding_check_default_and_transport_section() -> None:
    assert ShieldConfig().upstream_rebinding_check == "warn"
    cfg = ShieldConfig.model_validate({"transport": {"upstream_rebinding_check": "block"}})
    assert cfg.upstream_rebinding_check == "block"


# ---------------------------------------------------------------------------
# Upstream exposure probe inside the proxy
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.security
async def test_proxy_warns_once_about_exposed_upstream(
    shield_http_proxy: Any, local_upstream: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    up = await local_upstream("exposed")
    _, client = await shield_http_proxy(up.url, server_id="rebind-warn")
    for _ in range(3):
        resp = await client.post("/mcp", headers=BASE_HEADERS, content=json.dumps(PING))
        assert _reason(resp) != "upstream_dns_rebinding_exposed", resp.text
    assert len(up.probe_requests()) == 1, "a conclusive result is cached"
    assert len(up.client_requests()) >= 3, "warn mode keeps forwarding client traffic"
    events = _audit_events(tmp_path / "audit.jsonl", "UPSTREAM_REBINDING_PROBE")
    assert len(events) == 1
    assert events[0]["action"] == "AUDIT"
    assert "upstream_dns_rebinding_exposed" in json.dumps(events[0])
    assert "foreign Host and Origin" in capsys.readouterr().err


@pytest.mark.integration
@pytest.mark.security
async def test_proxy_block_mode_refuses_exposed_upstream(
    shield_http_proxy: Any, local_upstream: Any, tmp_path: Path
) -> None:
    up = await local_upstream("exposed")
    cfg = ShieldConfig.model_validate({"upstream_rebinding_check": "block"})
    _, client = await shield_http_proxy(up.url, server_id="rebind-block", config=cfg)
    for _ in range(2):
        resp = await client.post("/mcp", headers=BASE_HEADERS, content=json.dumps(PING))
        assert resp.status_code == 403
        assert _reason(resp) == "upstream_dns_rebinding_exposed"
    assert up.client_requests() == [], "no client traffic may reach a refused upstream"
    assert len(up.probe_requests()) == 1
    events = _audit_events(tmp_path / "audit.jsonl", "UPSTREAM_REBINDING_PROBE")
    assert [e["action"] for e in events] == ["BLOCK_CALL"]


@pytest.mark.integration
async def test_proxy_block_mode_forwards_to_protected_upstream(
    shield_http_proxy: Any, local_upstream: Any, tmp_path: Path
) -> None:
    up = await local_upstream("protected")
    cfg = ShieldConfig.model_validate({"upstream_rebinding_check": "block"})
    _, client = await shield_http_proxy(up.url, server_id="rebind-block-ok", config=cfg)
    resp = await client.post("/mcp", headers=BASE_HEADERS, content=json.dumps(PING))
    assert _reason(resp) != "upstream_dns_rebinding_exposed", resp.text
    assert len(up.client_requests()) >= 1
    events = _audit_events(tmp_path / "audit.jsonl", "UPSTREAM_REBINDING_PROBE")
    assert [e["action"] for e in events] == ["INFO"]


@pytest.mark.integration
async def test_proxy_off_mode_sends_no_probe(shield_http_proxy: Any, local_upstream: Any, tmp_path: Path) -> None:
    up = await local_upstream("exposed")
    cfg = ShieldConfig.model_validate({"upstream_rebinding_check": "off"})
    _, client = await shield_http_proxy(up.url, server_id="rebind-off", config=cfg)
    await client.post("/mcp", headers=BASE_HEADERS, content=json.dumps(PING))
    assert up.probe_requests() == []
    assert _audit_events(tmp_path / "audit.jsonl", "UPSTREAM_REBINDING_PROBE") == []


@pytest.mark.integration
async def test_proxy_block_mode_does_not_block_on_unknown_and_retries(
    shield_http_proxy: Any, local_upstream: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    up = await local_upstream(500)
    cfg = ShieldConfig.model_validate({"upstream_rebinding_check": "block"})
    _, client = await shield_http_proxy(up.url, server_id="rebind-unknown", config=cfg)
    resp = await client.post("/mcp", headers=BASE_HEADERS, content=json.dumps(PING))
    assert _reason(resp) != "upstream_dns_rebinding_exposed"
    assert len(up.probe_requests()) == 1
    # Within the retry window an inconclusive probe is not repeated...
    await client.post("/mcp", headers=BASE_HEADERS, content=json.dumps(PING))
    assert len(up.probe_requests()) == 1
    # ...after it, the probe runs again and a now-exposed upstream is refused.
    monkeypatch.setattr(http_proxy_mod, "_REBINDING_PROBE_RETRY_S", 0.0)
    up.mode = "exposed"
    resp = await client.post("/mcp", headers=BASE_HEADERS, content=json.dumps(PING))
    assert len(up.probe_requests()) == 2
    assert resp.status_code == 403
    assert _reason(resp) == "upstream_dns_rebinding_exposed"


# ---------------------------------------------------------------------------
# mcp-parity probe-http
# ---------------------------------------------------------------------------


class _ThreadedUpstream:
    """Blocking http.server in a thread, for the synchronous CLI runner."""

    def __init__(self, mode: str) -> None:
        import http.server
        import threading

        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                self.rfile.read(int(self.headers.get("Content-Length", "0") or 0))
                host = self.headers.get("Host", "")
                status = 403 if outer.mode == "protected" and not host.startswith("127.0.0.1") else 200
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.mode = mode
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> _ThreadedUpstream:
        self.thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


@pytest.mark.integration
@pytest.mark.parametrize(("mode", "code"), [("exposed", 3), ("protected", 0)])
def test_cli_probe_http_exit_codes(mode: str, code: int) -> None:
    from typer.testing import CliRunner

    from mcp_parity.cli.app import app

    with _ThreadedUpstream(mode) as up:
        res = CliRunner().invoke(app, ["probe-http", f"http://127.0.0.1:{up.port}/mcp"])
    assert res.exit_code == code, res.output
    assert ("exposed" if code == 3 else "protected") in res.output


@pytest.mark.integration
def test_cli_probe_http_unknown_and_out_of_scope() -> None:
    import socket

    from typer.testing import CliRunner

    from mcp_parity.cli.app import app

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        free_port = s.getsockname()[1]
    runner = CliRunner()
    assert runner.invoke(app, ["probe-http", f"http://127.0.0.1:{free_port}/mcp"]).exit_code == 4
    for bad in ("https://127.0.0.1:1/mcp", "http://8.8.8.8/mcp", "http://user:pw@127.0.0.1:1/", "ftp://x"):
        assert runner.invoke(app, ["probe-http", bad]).exit_code == 2, bad
