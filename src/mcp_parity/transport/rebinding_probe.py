"""Check whether a local Streamable HTTP MCP server is reachable through DNS rebinding.

A page that rebinds its own hostname to 127.0.0.1 (or a LAN address) can talk to any local HTTP
server that does not check the ``Host``/``Origin`` headers. mcp-parity validates both on its own
port, but it cannot close the port of an upstream server it proxies. This module sends the request
such a page would send and reports whether the upstream accepted it.

The probe connects to an already pinned IP address over a plain socket, so DNS cannot redirect it,
and it only targets loopback, private and link-local addresses: the ones a victim's browser can reach.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
from dataclasses import dataclass
from enum import StrEnum

PROBE_FOREIGN_HOSTNAME = "mcp-parity-rebinding-probe.invalid"
PROBE_REQUEST_ID = "mcp-parity-rebinding-probe"
PROBE_PROTOCOL_VERSION = "2025-06-18"
DEFAULT_PROBE_TIMEOUT_S = 3.0
_MAX_RESPONSE_HEAD_BYTES = 16_384
_PROTECTED_STATUSES = frozenset({401, 403, 407, 421})


class RebindingProbeResult(StrEnum):
    """Outcome of one rebinding probe."""

    EXPOSED = "exposed"
    PROTECTED = "protected"
    REJECTED = "rejected"
    UNKNOWN = "unknown"
    SKIPPED = "skipped"

    @property
    def conclusive(self) -> bool:
        return self is not RebindingProbeResult.UNKNOWN


@dataclass(frozen=True)
class RebindingProbeReport:
    """What the probe sent and what it concluded."""

    result: RebindingProbeResult
    status: int | None
    target: str
    detail: str

    def to_audit_details(self) -> dict[str, object]:
        return {
            "result": self.result.value,
            "status": self.status,
            "target": self.target,
            "foreign_host": PROBE_FOREIGN_HOSTNAME,
            "detail": self.detail,
        }


def is_rebindable_address(ip_text: str) -> bool:
    """Return True for addresses a victim's browser can reach and an attacker can rebind a name to."""
    try:
        addr = ipaddress.ip_address(ip_text.strip("[]"))
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.is_unspecified or addr.is_multicast:
        return False
    return bool(addr.is_loopback or addr.is_private or addr.is_link_local)


def classify_status(status: int) -> RebindingProbeResult:
    """Map the HTTP status of the foreign-Host initialize to a probe result."""
    if 200 <= status < 300:
        return RebindingProbeResult.EXPOSED
    if status in _PROTECTED_STATUSES:
        return RebindingProbeResult.PROTECTED
    if 300 <= status < 500:
        return RebindingProbeResult.REJECTED
    return RebindingProbeResult.UNKNOWN


def _format_authority(hostname: str, port: int) -> str:
    host = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    return host if port == 80 else f"{host}:{port}"


def _initialize_body() -> bytes:
    payload = {
        "jsonrpc": "2.0",
        "id": PROBE_REQUEST_ID,
        "method": "initialize",
        "params": {
            "protocolVersion": PROBE_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "mcp-parity-rebinding-probe", "version": "1"},
        },
    }
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def _build_request(method: str, path: str, headers: list[tuple[str, str]], body: bytes) -> bytes:
    lines = [f"{method} {path} HTTP/1.1"]
    lines.extend(f"{name}: {value}" for name, value in headers)
    lines.append(f"Content-Length: {len(body)}")
    lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


async def _read_status_and_headers(reader: asyncio.StreamReader) -> tuple[int, dict[str, str]]:
    head = await reader.readuntil(b"\r\n\r\n")
    if len(head) > _MAX_RESPONSE_HEAD_BYTES:
        raise ValueError("response head too large")
    text = head[:-4].decode("latin-1")
    status_line, *header_lines = text.split("\r\n")
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/1.") or not parts[1].isdigit() or len(parts[1]) != 3:
        raise ValueError("malformed status line")
    headers: dict[str, str] = {}
    for line in header_lines:
        name, sep, value = line.partition(":")
        if sep:
            headers.setdefault(name.strip().lower(), value.strip())
    return int(parts[1]), headers


async def _send_once(
    ip: str, port: int, request: bytes, timeout_s: float
) -> tuple[int, dict[str, str]]:
    async def _exchange() -> tuple[int, dict[str, str]]:
        reader, writer = await asyncio.open_connection(ip, port, limit=_MAX_RESPONSE_HEAD_BYTES)
        try:
            writer.write(request)
            await writer.drain()
            return await _read_status_and_headers(reader)
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    return await asyncio.wait_for(_exchange(), timeout=timeout_s)


async def probe_upstream_rebinding(
    *,
    scheme: str,
    hostname: str,
    port: int,
    pinned_ip: str,
    path: str,
    timeout_s: float = DEFAULT_PROBE_TIMEOUT_S,
) -> RebindingProbeReport:
    """Send a foreign-Host ``initialize`` to ``pinned_ip:port`` and classify the answer.

    ``hostname`` is the upstream's real name, used only for the cleanup ``DELETE``. Nothing is sent
    unless the scheme is ``http`` and ``pinned_ip`` is loopback, private or link-local.
    """
    # The query string can carry credentials (``?api_key=...``), and the target ends up in logs and
    # error data, so it names the upstream without its query or fragment.
    path = path.split("#", 1)[0]  # a fragment never goes on the wire
    target = f"{scheme}://{_format_authority(hostname, port)}{path.split('?', 1)[0]}"
    if scheme.lower() != "http":
        return RebindingProbeReport(RebindingProbeResult.SKIPPED, None, target, "only http:// upstreams are probed")
    if not is_rebindable_address(pinned_ip):
        return RebindingProbeReport(
            RebindingProbeResult.SKIPPED, None, target, "upstream address is not loopback, private or link-local"
        )

    if not path.startswith("/") or any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in path + hostname):
        return RebindingProbeReport(RebindingProbeResult.SKIPPED, None, target, "upstream path or host is not plain ASCII")

    connect_ip = pinned_ip.strip("[]")
    foreign_authority = _format_authority(PROBE_FOREIGN_HOSTNAME, port)
    body = _initialize_body()
    request = _build_request(
        "POST",
        path,
        [
            ("Host", foreign_authority),
            ("Origin", f"http://{foreign_authority}"),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("User-Agent", "mcp-parity-rebinding-probe"),
        ],
        body,
    )
    try:
        status, headers = await _send_once(connect_ip, port, request, timeout_s)
    except (TimeoutError, OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ValueError) as exc:
        return RebindingProbeReport(RebindingProbeResult.UNKNOWN, None, target, f"no usable answer: {type(exc).__name__}")

    result = classify_status(status)
    session_id = headers.get("mcp-session-id")
    if result is RebindingProbeResult.EXPOSED and session_id and all(0x21 <= ord(ch) <= 0x7E for ch in session_id):
        cleanup = _build_request(
            "DELETE",
            path,
            [
                ("Host", _format_authority(hostname, port)),
                ("Mcp-Session-Id", session_id[:256]),
                ("Mcp-Protocol-Version", PROBE_PROTOCOL_VERSION),
                ("User-Agent", "mcp-parity-rebinding-probe"),
            ],
            b"",
        )
        with contextlib.suppress(TimeoutError, OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ValueError):
            await _send_once(connect_ip, port, cleanup, timeout_s)

    details = {
        RebindingProbeResult.EXPOSED: "upstream answered an initialize sent with a foreign Host and Origin",
        RebindingProbeResult.PROTECTED: "upstream refused the foreign Host/Origin or required authentication",
        RebindingProbeResult.REJECTED: "upstream refused the probe for another reason; not exposed by this probe",
        RebindingProbeResult.UNKNOWN: "upstream returned a server error; nothing concluded",
    }
    return RebindingProbeReport(result, status, target, details[result])


__all__ = [
    "DEFAULT_PROBE_TIMEOUT_S",
    "PROBE_FOREIGN_HOSTNAME",
    "RebindingProbeReport",
    "RebindingProbeResult",
    "classify_status",
    "is_rebindable_address",
    "probe_upstream_rebinding",
]
