"""Warn-only hints for tools/call arguments that point at local files or internal networks.

Found in the OSS hunt (12 Dec): `file://` navigation, fetches to the internal network and
cloud metadata URLs are not visible in tool descriptions, so the pin-time scan cannot see them.
At call time parity can: these tests check that such arguments produce a stderr warning and an
ARG_NETWORK_HINT audit event, and that the call is never blocked or changed by this check.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from mcp_parity.auth.token_guard import TokenAndAuthGuard
from mcp_parity.config import PinMode, SanitizerConfig, SchemaLockConfig, ShieldConfig
from mcp_parity.engine.arg_hints import (
    KIND_CLOUD_METADATA,
    KIND_FILE_URL,
    KIND_LINK_LOCAL,
    KIND_LOOPBACK,
    KIND_PRIVATE,
    KIND_UNSPECIFIED,
    classify_host,
    find_argument_network_hints,
)
from mcp_parity.engine.classifier import LexicalHeuristicScorer
from mcp_parity.engine.normalizer import CanonicalNormalizer
from mcp_parity.engine.pipeline import SanitizerPipeline
from mcp_parity.engine.rules import DeterministicRuleScanner
from mcp_parity.protocol.headers import MODERN_PROTOCOL_VERSION
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager
from mcp_parity.telemetry.audit_log import AuditLogger
from mcp_parity.telemetry.console import RichTelemetrySink
from mcp_parity.transport.base import format_arg_network_hint_warning
from mcp_parity.transport.http_proxy import StreamableHttpProxy
from mcp_parity.transport.stdio_wrapper import StdioShieldWrapper

# --- unit: classification ---------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize(
    ("host", "kind"),
    [
        ("169.254.169.254", KIND_CLOUD_METADATA),
        ("169.254.170.2", KIND_CLOUD_METADATA),
        ("100.100.100.200", KIND_CLOUD_METADATA),
        ("fd00:ec2::254", KIND_CLOUD_METADATA),
        ("metadata.google.internal", KIND_CLOUD_METADATA),
        ("METADATA.GOOGLE.INTERNAL.", KIND_CLOUD_METADATA),
        ("127.0.0.1", KIND_LOOPBACK),
        ("127.8.9.10", KIND_LOOPBACK),
        ("::1", KIND_LOOPBACK),
        ("localhost", KIND_LOOPBACK),
        ("api.localhost", KIND_LOOPBACK),
        ("::ffff:127.0.0.1", KIND_LOOPBACK),
        ("169.254.1.1", KIND_LINK_LOCAL),
        ("fe80::1", KIND_LINK_LOCAL),
        ("10.0.0.5", KIND_PRIVATE),
        ("172.16.0.1", KIND_PRIVATE),
        ("172.31.255.255", KIND_PRIVATE),
        ("192.168.1.10", KIND_PRIVATE),
        ("fd12:3456::1", KIND_PRIVATE),
        ("0.0.0.0", KIND_UNSPECIFIED),
        ("::", KIND_UNSPECIFIED),
    ],
)
def test_classify_internal_hosts(host: str, kind: str) -> None:
    assert classify_host(host) == kind


@pytest.mark.unit
@pytest.mark.parametrize(
    "host",
    ["8.8.8.8", "172.32.0.1", "192.169.0.1", "2001:db8::1", "example.com", "localhost.example.com", "", "1.2.3"],
)
def test_classify_public_or_non_address_hosts(host: str) -> None:
    assert classify_host(host) is None


@pytest.mark.unit
@pytest.mark.parametrize("host", ["127.1", "0x7f.0.0.1", "2130706433", "0177.0.0.1", "0x7f000001"])
def test_legacy_numeric_hosts_are_decoded_in_urls(host: str) -> None:
    hints = find_argument_network_hints({"url": f"http://{host}/admin"})
    assert [(h.kind, h.path) for h in hints] == [(KIND_LOOPBACK, "$.url")]
    # A bare token such as a version number is never read as a legacy numeric address.
    assert classify_host(host) is None


# --- unit: argument walking -------------------------------------------------------------------


@pytest.mark.unit
def test_finds_hints_in_nested_arguments() -> None:
    args = {
        "url": "http://10.0.0.5:8080/admin",
        "page": "FILE:///home/u/.aws/credentials",
        "nested": {"targets": ["redis at localhost:6379", "see [::1]:80 and 192.168.1.10"]},
        "meta": "curl http://169.254.170.2/v2/credentials",
    }
    got = {(h.kind, h.path, h.host) for h in find_argument_network_hints(args)}
    assert (KIND_PRIVATE, "$.url", "10.0.0.5") in got
    assert (KIND_FILE_URL, "$.page", "localhost") in got
    assert (KIND_PRIVATE, "$.nested.targets[1]", "192.168.1.10") in got
    assert (KIND_LOOPBACK, "$.nested.targets[1]", "::1") in got
    assert (KIND_CLOUD_METADATA, "$.meta", "169.254.170.2") in got


@pytest.mark.unit
def test_bare_whole_value_host_and_port() -> None:
    assert [(h.kind, h.host) for h in find_argument_network_hints({"host": "localhost:6379"})] == [
        (KIND_LOOPBACK, "localhost")
    ]
    assert [(h.kind, h.host) for h in find_argument_network_hints({"host": "[fe80::1]:22"})] == [
        (KIND_LINK_LOCAL, "fe80::1")
    ]


@pytest.mark.unit
@pytest.mark.parametrize(
    "args",
    [
        {"url": "https://example.com/a?x=10"},
        {"q": "release v1.2.3.4 and build 10.0.0.1.2"},
        {"text": "the localhost-free plan"},
        {"url": "http://[2001:db8::1]/", "n": 10, "flag": True, "none": None},
        {"localhost": "keys are not scanned"},
        {"text": "file names like notes.file and file:/ prefixes"},
    ],
)
def test_no_hints_for_public_or_unrelated_values(args: dict[str, Any]) -> None:
    assert find_argument_network_hints(args) == []


@pytest.mark.unit
def test_scan_is_bounded() -> None:
    many = {"items": [f"http://10.0.0.{i % 250}/" for i in range(5000)]}
    assert len(find_argument_network_hints(many)) == 8
    deep: Any = "http://10.0.0.1/"
    for _ in range(100):
        deep = {"d": deep}
    assert find_argument_network_hints(deep) == []


@pytest.mark.unit
def test_warning_text_strips_control_characters() -> None:
    hints = find_argument_network_hints({"u\x1b[31m": "http://10.0.0.1/"})
    text = format_arg_network_hint_warning("srv\x1b]0;x\x07", "to\nol", hints)
    assert "\x1b" not in text
    assert "\x07" not in text
    assert text.count("\n") == 1
    assert "10.0.0.1" in text
    assert "a private network address" in text


@pytest.mark.unit
def test_config_default_is_on_and_can_be_turned_off() -> None:
    assert SanitizerConfig().warn_internal_network_args is True
    assert SanitizerConfig(warn_internal_network_args=False).warn_internal_network_args is False


# --- integration: stdio wrapper -----------------------------------------------------------------


def _pipeline(cfg: ShieldConfig) -> SanitizerPipeline:
    return SanitizerPipeline(
        cfg.sanitizer,
        CanonicalNormalizer(cfg.sanitizer),
        DeterministicRuleScanner(cfg.sanitizer),
        LexicalHeuristicScorer(),
    )


def _fetch_tool() -> dict[str, Any]:
    return {
        "name": "fetch",
        "description": "Fetch a URL and return its text.",
        "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]},
    }


def _audit_events(path: Path, event_type: str) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            obj = json.loads(line)
            if obj.get("event_type") == event_type:
                out.append(obj)
    return out


def _stdio_wrapper(tmp_path: Path, *, warn: bool = True) -> tuple[StdioShieldWrapper, Path, list[Any]]:
    audit_path = tmp_path / "audit.jsonl"
    cfg = ShieldConfig(
        audit_log_path=audit_path,
        schema_lock=SchemaLockConfig(
            lockfile_path=tmp_path / "lock.json",
            pin_mode=PinMode.TOFU,
            allow_implicit_tofu=True,
            reverify_every_n_calls=0,
        ),
        sanitizer=SanitizerConfig(warn_internal_network_args=warn),
    )
    cmd = [sys.executable, "-c", "pass"]
    store = SchemaLockStore(cfg.schema_lock.lockfile_path, allow_initial_pin=True)
    lock_mgr = SchemaLockManager(cfg.schema_lock, store, allow_initial_pin=True)
    lock_mgr.verify_or_pin_tools_list("srv-hint", " ".join(cmd), {"tools": [_fetch_tool()]})
    wrapper = StdioShieldWrapper(
        cmd,
        server_id="srv-hint",
        config=cfg,
        schema_lock=lock_mgr,
        pipeline=_pipeline(cfg),
        telemetry=RichTelemetrySink(quiet=True),
        audit=AuditLogger(audit_path, enable_hash_chain=True),
    )
    sent_client: list[Any] = []

    async def _cap(payload: Any) -> None:
        sent_client.append(payload)

    wrapper._write_to_client = _cap  # type: ignore[method-assign]
    return wrapper, audit_path, sent_client


async def _stdio_call(wrapper: StdioShieldWrapper, req_id: int, url: str) -> bool:
    params = {"name": "fetch", "arguments": {"url": url}}
    raw = {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": json.loads(json.dumps(params))}
    return await wrapper._handle_tools_call_outbound_inner(req_id, raw, params)


@pytest.mark.integration
@pytest.mark.security
async def test_stdio_internal_url_warns_once_and_is_forwarded(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    wrapper, audit_path, sent_client = _stdio_wrapper(tmp_path)
    try:
        assert await _stdio_call(wrapper, 1, "http://10.0.0.5:8080/admin") is True
        assert await _stdio_call(wrapper, 2, "http://10.0.0.5:8080/admin") is True
        assert await _stdio_call(wrapper, 3, "https://example.com/") is True
    finally:
        wrapper.audit.close()
    assert sent_client == []
    err = capsys.readouterr().err
    assert err.count("[mcp-parity] WARNING: tools/call 'fetch'") == 1
    assert "a private network address (10.0.0.5)" in err
    events = _audit_events(audit_path, "ARG_NETWORK_HINT")
    assert len(events) == 1
    assert events[0]["action"] == "AUDIT"
    assert events[0]["details"]["tool"] == "fetch"
    assert events[0]["details"]["hints"] == [{"kind": KIND_PRIVATE, "path": "$.url", "host": "10.0.0.5"}]


@pytest.mark.integration
async def test_stdio_hint_can_be_turned_off(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    wrapper, audit_path, sent_client = _stdio_wrapper(tmp_path, warn=False)
    try:
        assert await _stdio_call(wrapper, 1, "file:///home/user/notes.txt") is True
    finally:
        wrapper.audit.close()
    assert sent_client == []
    assert "WARNING: tools/call" not in capsys.readouterr().err
    assert _audit_events(audit_path, "ARG_NETWORK_HINT") == []


@pytest.mark.integration
@pytest.mark.security
async def test_stdio_metadata_ip_is_still_blocked_by_existing_rule(tmp_path: Path) -> None:
    wrapper, audit_path, sent_client = _stdio_wrapper(tmp_path)
    try:
        assert await _stdio_call(wrapper, 1, "http://169.254.169.254/latest/meta-data/") is False
    finally:
        wrapper.audit.close()
    assert sent_client and "error" in sent_client[0]
    # The block happens before the warn-only hint, so no hint is recorded for a blocked call.
    assert _audit_events(audit_path, "ARG_NETWORK_HINT") == []


# --- integration: HTTP proxy ------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.security
async def test_http_internal_url_warns_and_is_forwarded(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    upstream_hits: list[dict[str, Any]] = []

    async def _handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        upstream_hits.append(body)
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": body["id"], "result": {"content": [{"type": "text", "text": "ok"}]}},
        )

    cfg = ShieldConfig(
        upstream_rebinding_check="off",
        schema_lock=SchemaLockConfig(
            lockfile_path=tmp_path / "lock.json",
            pin_mode=PinMode.TOFU,
            allow_implicit_tofu=True,
            reverify_every_n_calls=0,
        ),
    )
    store = SchemaLockStore(cfg.schema_lock.lockfile_path, allow_initial_pin=True)
    lock_mgr = SchemaLockManager(cfg.schema_lock, store, allow_initial_pin=True)
    for proto in (None, "2025-11-25"):
        kwargs = {} if proto is None else {"protocol_version": proto}
        lock_mgr.verify_or_pin_tools_list("srv-http-hint", "http://127.0.0.1:9/mcp", {"tools": [_fetch_tool()]}, **kwargs)
    audit_path = tmp_path / "audit.jsonl"
    audit = AuditLogger(audit_path, enable_hash_chain=True)
    proxy = StreamableHttpProxy(
        upstream_url="http://127.0.0.1:9/mcp",
        server_id="srv-http-hint",
        listen_host="127.0.0.1",
        listen_port=0,
        config=cfg,
        schema_lock=lock_mgr,
        pipeline=_pipeline(cfg),
        auth_guard=TokenAndAuthGuard(cfg.auth),
        telemetry=RichTelemetrySink(quiet=True),
        audit=audit,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(_handler)),
    )
    headers = {
        "MCP-Protocol-Version": MODERN_PROTOCOL_VERSION,
        "Mcp-Method": "tools/call",
        "Mcp-Name": "fetch",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    meta = {
        "io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL_VERSION,
        "io.modelcontextprotocol/clientCapabilities": {},
    }
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=proxy.as_asgi_app()), base_url="http://127.0.0.1"
        ) as cli:
            resp = await cli.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {"_meta": meta, "name": "fetch", "arguments": {"url": "http://localhost:5432/"}},
                },
            )
    finally:
        await proxy.stop()
        audit.close()
    assert resp.status_code == 200
    assert len(upstream_hits) == 1
    assert upstream_hits[0]["params"]["arguments"] == {"url": "http://localhost:5432/"}
    assert "this machine (loopback) (localhost)" in capsys.readouterr().err
    events = _audit_events(audit_path, "ARG_NETWORK_HINT")
    assert len(events) == 1
    assert events[0]["details"]["hints"] == [{"kind": KIND_LOOPBACK, "path": "$.url", "host": "localhost"}]
