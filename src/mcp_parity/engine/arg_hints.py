"""Warn-only hints for tool-call arguments that point at local files or internal networks.

A tool that fetches URLs, opens pages or connects to hosts can be steered (by a prompt
injection, or by a confused model) into reading ``file://`` paths, cloud metadata services or
services on the user's own machine and network (SSRF). Whether such a call is legitimate depends
on the tool and the user, so these hints never block or change a request: the transports write a
stderr warning and an ``ARG_NETWORK_HINT`` audit event and forward the call unchanged.

The scan is bounded (depth 32, 10,000 values, the first 64 KiB of each string and 2 MiB in
total) and only reads string values, not keys.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

# Hint kinds, in order of severity (the first match wins for one host).
KIND_FILE_URL = "file_url"
KIND_CLOUD_METADATA = "cloud_metadata"
KIND_LOOPBACK = "loopback"
KIND_LINK_LOCAL = "link_local"
KIND_PRIVATE = "private_network"
KIND_UNSPECIFIED = "unspecified_address"

KIND_LABELS: dict[str, str] = {
    KIND_FILE_URL: "a local file URL",
    KIND_CLOUD_METADATA: "a cloud metadata service",
    KIND_LOOPBACK: "this machine (loopback)",
    KIND_LINK_LOCAL: "a link-local address",
    KIND_PRIVATE: "a private network address",
    KIND_UNSPECIFIED: "an unspecified address (0.0.0.0 / ::)",
}

_MAX_DEPTH = 32
_MAX_NODES = 10_000
_MAX_STRING_CHARS = 65_536
_MAX_HINTS = 8
_MAX_TOTAL_CHARS = 2_097_152

# Instance metadata endpoints of the major clouds and container platforms.
_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),  # AWS, GCP, Azure, OCI, DigitalOcean, ...
        ipaddress.ip_address("169.254.170.2"),  # AWS ECS task metadata / credentials
        ipaddress.ip_address("100.100.100.200"),  # Alibaba Cloud
        ipaddress.ip_address("fd00:ec2::254"),  # AWS IMDS over IPv6
    }
)
_METADATA_HOSTNAMES = frozenset({"metadata.google.internal", "metadata.goog", "metadata.azure.com"})

# scheme://... (bounded); the URL ends at whitespace, quotes or angle brackets.
_URL_RE = re.compile(r"(?<![A-Za-z0-9+.\-])([A-Za-z][A-Za-z0-9+.\-]{0,30}+)://[^\s\"'<>`]{0,2048}+")
# A bare dotted IPv4 address (optionally with a port), not part of a longer dotted number.
_BARE_IPV4_RE = re.compile(r"(?<![0-9A-Za-z.])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9.]|[A-Za-z])")
# A bare bracketed IPv6 address such as [::1]:8080.
_BRACKETED_IPV6_RE = re.compile(r"\[([0-9A-Fa-f:.]{2,45}+)(?:%[A-Za-z0-9]{1,16}+)?\]")
_INET_ATON_PART_RE = re.compile(r"(?:0[xX][0-9A-Fa-f]{1,8}|0[0-7]{0,11}|[1-9][0-9]{0,9})")


@dataclass(frozen=True)
class ArgNetworkHint:
    """One argument value that points at a local file or an internal address."""

    kind: str
    path: str
    host: str

    @property
    def label(self) -> str:
        return KIND_LABELS.get(self.kind, self.kind)

    def as_audit_dict(self) -> dict[str, str]:
        return {"kind": self.kind, "path": self.path, "host": self.host}


def _parse_inet_aton(host: str) -> ipaddress.IPv4Address | None:
    """Parse the legacy numeric host forms that URL libraries and curl accept (127.1, 0x7f.0.0.1, 2130706433)."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or not all(_INET_ATON_PART_RE.fullmatch(p) for p in parts):
        return None
    try:
        nums = [int(p, 16) if p[:2] in ("0x", "0X") else int(p, 8) if len(p) > 1 and p[0] == "0" else int(p) for p in parts]
    except ValueError:
        return None
    limits = {1: (2**32,), 2: (256, 2**24), 3: (256, 256, 2**16), 4: (256, 256, 256, 256)}[len(nums)]
    if any(n >= lim for n, lim in zip(nums, limits, strict=True)):
        return None
    value = 0
    for n in nums[:-1]:
        value = (value << 8) | n
    last_bits = 32 - 8 * (len(nums) - 1)
    value = (value << last_bits) | nums[-1]
    try:
        return ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        return None


def _ip_from_host(host: str, *, allow_legacy_numeric: bool) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    candidate = host.strip("[]").split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError:
        ip = _parse_inet_aton(candidate) if allow_legacy_numeric else None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def classify_host(host: str, *, allow_legacy_numeric: bool = False) -> str | None:
    """Return the hint kind for *host*, or None when it looks public or is not an address."""
    name = host.strip().rstrip(".").lower()
    if not name:
        return None
    if name in _METADATA_HOSTNAMES:
        return KIND_CLOUD_METADATA
    if name == "localhost" or name.endswith(".localhost"):
        return KIND_LOOPBACK
    ip = _ip_from_host(name, allow_legacy_numeric=allow_legacy_numeric)
    if ip is None:
        return None
    if ip in _METADATA_IPS:
        return KIND_CLOUD_METADATA
    if ip.is_loopback:
        return KIND_LOOPBACK
    if ip.is_unspecified:
        return KIND_UNSPECIFIED
    if ip.is_link_local:
        return KIND_LINK_LOCAL
    if isinstance(ip, ipaddress.IPv4Address):
        if any(ip in net for net in _RFC1918):
            return KIND_PRIVATE
        return None
    if ip in _IPV6_ULA:
        return KIND_PRIVATE
    return None


_RFC1918 = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_IPV6_ULA = ipaddress.IPv6Network("fc00::/7")


def _hints_in_string(text: str) -> Iterator[tuple[str, str]]:
    if len(text) > _MAX_STRING_CHARS:
        text = text[:_MAX_STRING_CHARS]
    url_spans: list[tuple[int, int]] = []
    for match in _URL_RE.finditer(text):
        url_spans.append(match.span())
        scheme = match.group(1).lower()
        raw = match.group(0)
        try:
            parts = urlsplit(raw)
            host = parts.hostname or ""
        except ValueError:
            continue
        if scheme == "file":
            yield KIND_FILE_URL, host or "localhost"
            continue
        kind = classify_host(host, allow_legacy_numeric=True)
        if kind is not None:
            yield kind, host
    stripped = text.strip()
    if stripped and " " not in stripped and "://" not in stripped:
        host_part = stripped
        if host_part.startswith("[") and "]" in host_part:
            host_part = host_part[: host_part.index("]") + 1]
        elif host_part.count(":") == 1:
            host_part = host_part.split(":", 1)[0]
        kind = classify_host(host_part)
        if kind is not None:
            yield kind, host_part.strip("[]")
            return

    def _outside_urls(pos: int) -> bool:
        return not any(start <= pos < end for start, end in url_spans)

    for match in _BARE_IPV4_RE.finditer(text):
        if _outside_urls(match.start()):
            kind = classify_host(match.group(1))
            if kind is not None:
                yield kind, match.group(1)
    for match in _BRACKETED_IPV6_RE.finditer(text):
        if _outside_urls(match.start()):
            kind = classify_host(match.group(1))
            if kind is not None:
                yield kind, match.group(1)


def _json_path(parent: str, key: Any) -> str:
    if isinstance(key, int):
        return f"{parent}[{key}]"
    key_s = str(key)
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", key_s):
        return f"{parent}.{key_s}"
    return f"{parent}[{key_s[:64]!r}]"


def find_argument_network_hints(arguments: Any) -> list[ArgNetworkHint]:
    """Return up to 8 distinct hints for string values in *arguments* (dict keys are not scanned)."""
    hints: list[ArgNetworkHint] = []
    seen: set[tuple[str, str, str]] = set()
    stack: list[tuple[Any, str, int]] = [(arguments, "$", 0)]
    nodes = 0
    budget = _MAX_TOTAL_CHARS
    while stack and nodes < _MAX_NODES and len(hints) < _MAX_HINTS and budget > 0:
        value, path, depth = stack.pop()
        nodes += 1
        if isinstance(value, str):
            budget -= min(len(value), _MAX_STRING_CHARS)
            for kind, host in _hints_in_string(value):
                key = (kind, path, host)
                if key in seen:
                    continue
                seen.add(key)
                hints.append(ArgNetworkHint(kind=kind, path=path, host=host[:255]))
                if len(hints) >= _MAX_HINTS:
                    break
        elif depth < _MAX_DEPTH:
            if isinstance(value, dict):
                items = list(value.items())
                stack.extend((v, _json_path(path, k), depth + 1) for k, v in reversed(items))
            elif isinstance(value, (list, tuple)):
                stack.extend((v, _json_path(path, i), depth + 1) for i, v in reversed(list(enumerate(value))))
    return hints


__all__ = [
    "KIND_CLOUD_METADATA",
    "KIND_FILE_URL",
    "KIND_LABELS",
    "KIND_LINK_LOCAL",
    "KIND_LOOPBACK",
    "KIND_PRIVATE",
    "KIND_UNSPECIFIED",
    "ArgNetworkHint",
    "classify_host",
    "find_argument_network_hints",
]
