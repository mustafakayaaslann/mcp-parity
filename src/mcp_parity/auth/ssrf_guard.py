"""SSRF protection, RFC 9728 metadata URL guard, IDNA normalization, and DNS-pinning transports."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import time
import unicodedata
import urllib.parse
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

import httpx

from mcp_parity.errors import CimdSsrfError

_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_THIS_NET = ipaddress.IPv4Network("0.0.0.0/8")

_MAX_WWW_AUTH_HEADERS = 8
_MAX_RESOURCE_METADATA_PARAMS = 4

_NUMERIC_LABEL_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$")
_RESOURCE_METADATA_STAR_RE = re.compile(r"resource_metadata[ \t]*\*", re.IGNORECASE)
_RESOURCE_METADATA_KEY_RE = re.compile(r"resource_metadata[ \t]*=", re.IGNORECASE)
_RESOURCE_METADATA_RE = re.compile(
    r'(?<![A-Za-z0-9_-])resource_metadata[ \t]*=[ \t]*(?:"([^"\\]*)"(?=[ \t]*(?:,|$))|\'([^\'\\]*)\'(?=[ \t]*(?:,|$))|([^ \t,]+))',
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class PinnedResolution:
    """Result of single-shot DNS resolution pinned for downstream socket connection."""

    hostname: str
    port: int
    selected_ip: str
    all_ips: tuple[str, ...]


def _normalize_hostname_idna(hostname: str) -> str:
    """Normalize hostname via NFKC and IDNA to canonical lowercase ASCII, raising CimdSsrfError on failure."""
    raw = hostname.strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    nfkc = (
        unicodedata.normalize("NFKC", raw)
        .replace("\u3002", ".")
        .replace("\uff0e", ".")
        .replace("\uff61", ".")
        .strip()
    )
    stripped = nfkc.rstrip(".")
    if not stripped:
        raise CimdSsrfError(
            f"Empty or dot-only hostname '{hostname}'",
            data={"hostname": hostname},
        )
    if ":" in stripped:
        return stripped.lower()
    if stripped.startswith(".") or ".." in stripped:
        raise CimdSsrfError(
            f"Invalid hostname syntax '{hostname}'",
            data={"hostname": hostname},
        )
    try:
        return stripped.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise CimdSsrfError(
            f"Invalid internationalized hostname '{hostname}': {exc}",
            data={"hostname": hostname},
        ) from exc


def _is_ip_literal_or_localhost(hostname: str) -> bool:
    """Return True if hostname (after NFKC + IDNA normalization) is an IP literal or localhost."""
    try:
        clean = _normalize_hostname_idna(hostname)
    except CimdSsrfError:
        return True

    if not clean:
        return True
    if clean == "localhost" or clean.endswith(".localhost"):
        return True

    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        pass

    if ":" in clean:
        return True

    labels = clean.split(".")
    if 1 <= len(labels) <= 4 and all(_NUMERIC_LABEL_RE.match(lbl) for lbl in labels):
        return True

    try:
        socket.inet_aton(clean)
        return True
    except OSError:
        pass

    return False


def _is_safe_public_address(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True only for globally routable public IP addresses (unwrapping IPv4-in-IPv6)."""
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return _is_safe_public_address(addr.ipv4_mapped)
        if addr.sixtofour is not None:
            return _is_safe_public_address(addr.sixtofour)
        if addr.teredo is not None:
            return False
        if addr in _NAT64_WELL_KNOWN or addr in _NAT64_LOCAL:
            embedded_v4 = ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
            return _is_safe_public_address(embedded_v4)

    if isinstance(addr, ipaddress.IPv4Address):
        if addr in _CGNAT_NET or addr in _THIS_NET:
            return False

    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    )


def _extract_ip_from_resolver_entry(entry: Any) -> str:
    if isinstance(entry, str):
        return entry
    if isinstance(entry, (tuple, list)) and len(entry) >= 5:
        sockaddr = entry[4]
        if isinstance(sockaddr, (tuple, list)) and len(sockaddr) >= 1:
            return str(sockaddr[0])
    raise CimdSsrfError(
        "Unexpected DNS resolver entry format",
        data={"entry": repr(entry)},
    )


class SsrfGuard:
    """Blocks private/loopback/link-local/metadata IPs and pins DNS resolutions."""

    _MAX_WWW_AUTH_HEADERS = _MAX_WWW_AUTH_HEADERS
    _MAX_RESOURCE_METADATA_PARAMS = _MAX_RESOURCE_METADATA_PARAMS

    @staticmethod
    def validate_and_resolve_upstream_url(
        url: str,
        *,
        allow_loopback: bool = True,
        allow_http: bool = False,
        resolver: Callable[[str, int], list[Any]] | None = None,
    ) -> PinnedResolution:
        """Validate upstream MCP URL, enforce loopback/HTTP policy, reject SSRF, and pin DNS."""
        if not isinstance(url, str) or not url or any(ch.isspace() or ord(ch) < 0x20 for ch in url):
            raise CimdSsrfError("Invalid or empty upstream URL", data={"url": repr(url)})

        try:
            parsed = urllib.parse.urlsplit(url)
        except ValueError as exc:
            raise CimdSsrfError(f"Malformed upstream URL '{url}': {exc}", data={"url": url}) from exc

        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            raise CimdSsrfError(
                f"Disallowed upstream URL scheme '{parsed.scheme}'",
                data={"url": url, "scheme": parsed.scheme},
            )

        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise CimdSsrfError("Upstream URL userinfo (@) is forbidden", data={"url": url})

        if parsed.fragment or "#" in url:
            raise CimdSsrfError("Upstream URL fragment (#) is forbidden", data={"url": url})

        if "%" in parsed.netloc:
            raise CimdSsrfError("Scoped zone IDs are forbidden in upstream URL", data={"url": url})

        raw_hostname = parsed.hostname
        if not raw_hostname:
            raise CimdSsrfError("Upstream URL is missing hostname", data={"url": url})

        if "%" in raw_hostname:
            raise CimdSsrfError(
                f"Scoped link-local host blocked in upstream URL: '{raw_hostname}'",
                data={"url": url, "hostname": raw_hostname},
            )

        try:
            explicit_port = parsed.port
        except ValueError as exc:
            raise CimdSsrfError(f"Invalid port in upstream URL '{url}'", data={"url": url}) from exc

        port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)

        # Standard ASCII IP literal check (rejects octal, hex, short 127.1, decimal int, fullwidth)
        literal_addr: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
        if raw_hostname.isascii():
            try:
                literal_addr = ipaddress.ip_address(raw_hostname)
            except ValueError:
                literal_addr = None

        if literal_addr is not None:
            is_direct_loopback = literal_addr.is_loopback and (
                isinstance(literal_addr, ipaddress.IPv4Address) or literal_addr.ipv4_mapped is None
            )
            if is_direct_loopback:
                if not allow_loopback:
                    raise CimdSsrfError(
                        f"Loopback upstream address '{raw_hostname}' blocked by policy",
                        data={"url": url, "hostname": raw_hostname},
                    )
                canonical = str(literal_addr)
                return PinnedResolution(
                    hostname=canonical,
                    port=port,
                    selected_ip=canonical,
                    all_ips=(canonical,),
                )
            if scheme != "https" and not (allow_http and scheme == "http"):
                raise CimdSsrfError(
                    f"Non-loopback HTTP upstream '{url}' requires allow_http_upstream=True",
                    data={"url": url, "scheme": parsed.scheme},
                )
            if not _is_safe_public_address(literal_addr):
                raise CimdSsrfError(
                    f"Blocked non-public upstream IP literal '{raw_hostname}'",
                    data={"url": url, "ip": str(literal_addr)},
                )
            canonical = str(literal_addr)
            return PinnedResolution(
                hostname=canonical,
                port=port,
                selected_ip=canonical,
                all_ips=(canonical,),
            )

        # Exact ASCII 'localhost' (reject 'localhost.', 'foo.localhost', fullwidth variants)
        if raw_hostname.isascii() and raw_hostname.lower() == "localhost":
            if not allow_loopback:
                raise CimdSsrfError(
                    "Loopback upstream 'localhost' blocked by policy",
                    data={"url": url, "hostname": raw_hostname},
                )
            try:
                raw_entries = (
                    resolver("localhost", port)
                    if resolver is not None
                    else socket.getaddrinfo("localhost", port, 0, socket.SOCK_STREAM)
                )
            except OSError as exc:
                raise CimdSsrfError(
                    f"DNS resolution failed for upstream 'localhost': {exc}",
                    data={"hostname": "localhost"},
                ) from exc
            if not raw_entries:
                raise CimdSsrfError(
                    "DNS resolution returned no addresses for upstream 'localhost'",
                    data={"hostname": "localhost"},
                )
            loop_ips: list[str] = []
            for entry in raw_entries:
                ip_str = _extract_ip_from_resolver_entry(entry)
                if "%" in ip_str:
                    raise CimdSsrfError(
                        f"Scoped link-local address blocked: '{ip_str}'",
                        data={"hostname": "localhost", "ip": ip_str},
                    )
                try:
                    addr = ipaddress.ip_address(ip_str)
                except ValueError as exc:
                    raise CimdSsrfError(
                        f"Invalid IP returned by resolver for localhost: '{ip_str}'",
                        data={"hostname": "localhost", "ip": ip_str},
                    ) from exc
                is_loop = addr.is_loopback and (
                    isinstance(addr, ipaddress.IPv4Address) or addr.ipv4_mapped is None
                )
                if not is_loop:
                    raise CimdSsrfError(
                        f"Upstream 'localhost' resolved to non-loopback IP '{ip_str}'",
                        data={"hostname": "localhost", "ip": ip_str},
                    )
                loop_ips.append(str(addr))
            deduped_loop = tuple(dict.fromkeys(loop_ips))
            return PinnedResolution(
                hostname="localhost",
                port=port,
                selected_ip=deduped_loop[0],
                all_ips=deduped_loop,
            )

        # Reject obfuscated IP literals, non-ASCII/fullwidth IP/localhost tricks, and .localhost
        clean_host = _normalize_hostname_idna(raw_hostname)
        if _is_ip_literal_or_localhost(clean_host):
            raise CimdSsrfError(
                f"Obfuscated or non-standard IP/localhost host blocked in upstream URL: '{raw_hostname}'",
                data={"url": url, "hostname": raw_hostname},
            )

        if scheme != "https" and not (allow_http and scheme == "http"):
            raise CimdSsrfError(
                f"Disallowed URL scheme '{parsed.scheme}' for non-loopback upstream; HTTPS is required",
                data={"url": url, "scheme": parsed.scheme},
            )

        return SsrfGuard.validate_and_resolve_https_url(
            url,
            allow_http_in_tests=allow_http,
            resolver=resolver,
        )

    @classmethod
    async def validate_and_resolve_upstream_url_async(
        cls,
        url: str,
        *,
        allow_loopback: bool = True,
        allow_http: bool = False,
        resolver: Callable[[str, int], list[Any]] | None = None,
    ) -> PinnedResolution:
        """Validate upstream MCP URL and resolve DNS off the event loop via asyncio.to_thread."""
        return await asyncio.to_thread(
            cls.validate_and_resolve_upstream_url,
            url,
            allow_loopback=allow_loopback,
            allow_http=allow_http,
            resolver=resolver,
        )

    @staticmethod
    def validate_and_resolve_https_url(
        url: str,
        *,
        allow_http_in_tests: bool = False,
        resolver: Callable[[str, int], list[Any]] | None = None,
    ) -> PinnedResolution:
        """Validate HTTPS URL structure, normalize NFKC/IDNA, reject IP literals, and resolve DNS once."""
        if not isinstance(url, str) or not url or any(ch.isspace() or ord(ch) < 0x20 for ch in url):
            raise CimdSsrfError("Invalid or empty CIMD/metadata URL", data={"url": repr(url)})

        try:
            parsed = urllib.parse.urlsplit(url)
        except ValueError as exc:
            raise CimdSsrfError(f"Malformed URL '{url}': {exc}", data={"url": url}) from exc

        scheme = parsed.scheme.lower()
        if scheme != "https" and not (allow_http_in_tests and scheme == "http"):
            raise CimdSsrfError(
                f"Disallowed URL scheme '{parsed.scheme}'; HTTPS is required",
                data={"url": url, "scheme": parsed.scheme},
            )

        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise CimdSsrfError("URL userinfo (@) is forbidden", data={"url": url})

        if parsed.fragment or "#" in url:
            raise CimdSsrfError("URL fragment (#) is forbidden", data={"url": url})

        raw_hostname = parsed.hostname
        if not raw_hostname:
            raise CimdSsrfError("URL is missing hostname", data={"url": url})

        try:
            explicit_port = parsed.port
        except ValueError as exc:
            raise CimdSsrfError(f"Invalid port in URL '{url}'", data={"url": url}) from exc

        port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)

        hostname = _normalize_hostname_idna(raw_hostname)
        if _is_ip_literal_or_localhost(hostname):
            raise CimdSsrfError(
                f"Direct IP literals and localhost are forbidden in URL host '{raw_hostname}'",
                data={"url": url, "hostname": raw_hostname},
            )

        try:
            raw_entries = (
                resolver(hostname, port)
                if resolver is not None
                else socket.getaddrinfo(hostname, port, 0, socket.SOCK_STREAM)
            )
        except OSError as exc:
            raise CimdSsrfError(
                f"DNS resolution failed for '{hostname}': {exc}",
                data={"hostname": hostname},
            ) from exc

        if not raw_entries:
            raise CimdSsrfError(
                f"DNS resolution returned no addresses for '{hostname}'",
                data={"hostname": hostname},
            )

        resolved_ips: list[str] = []
        for entry in raw_entries:
            ip_str = _extract_ip_from_resolver_entry(entry)
            if "%" in ip_str:
                raise CimdSsrfError(
                    f"Scoped link-local address blocked: '{ip_str}'",
                    data={"hostname": hostname, "ip": ip_str},
                )
            try:
                addr = ipaddress.ip_address(ip_str)
            except ValueError as exc:
                raise CimdSsrfError(
                    f"Invalid IP returned by resolver: '{ip_str}'",
                    data={"hostname": hostname, "ip": ip_str},
                ) from exc

            if not _is_safe_public_address(addr):
                raise CimdSsrfError(
                    f"Blocked non-public resolved IP '{ip_str}' for '{hostname}'",
                    data={"hostname": hostname, "ip": ip_str},
                )
            resolved_ips.append(str(addr))

        deduped = tuple(dict.fromkeys(resolved_ips))
        return PinnedResolution(
            hostname=hostname,
            port=port,
            selected_ip=deduped[0],
            all_ips=deduped,
        )

    @classmethod
    async def validate_and_resolve_https_url_async(
        cls,
        url: str,
        *,
        allow_http_in_tests: bool = False,
        resolver: Callable[[str, int], list[Any]] | None = None,
    ) -> PinnedResolution:
        """Validate HTTPS URL and resolve DNS off the asyncio event loop via asyncio.to_thread."""
        return await asyncio.to_thread(
            cls.validate_and_resolve_https_url,
            url,
            allow_http_in_tests=allow_http_in_tests,
            resolver=resolver,
        )

    @classmethod
    async def validate_and_resolve_url_async(
        cls,
        url: str,
        *,
        allow_http_in_tests: bool = False,
        resolver: Callable[[str, int], list[Any]] | None = None,
    ) -> PinnedResolution:
        """Validate URL and resolve DNS off the asyncio event loop via asyncio.to_thread."""
        return await cls.validate_and_resolve_https_url_async(
            url,
            allow_http_in_tests=allow_http_in_tests,
            resolver=resolver,
        )

    @classmethod
    def _extract_www_authenticate_urls(cls, header_value: str) -> list[str]:
        """Extract all RFC 9728 resource_metadata URLs from a WWW-Authenticate header with zero DNS lookups."""
        if any((ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F for ch in header_value):
            raise CimdSsrfError(
                "Control characters in WWW-Authenticate header",
                data={"header": header_value},
            )
        if any(ord(ch) > 0x7F for ch in header_value):
            raise CimdSsrfError(
                "Non-ASCII characters in WWW-Authenticate header",
                data={"header": header_value},
            )
        if _RESOURCE_METADATA_STAR_RE.search(header_value) is not None:
            raise CimdSsrfError(
                "RFC 8187 resource_metadata* parameter is forbidden in WWW-Authenticate",
                data={"header": header_value},
            )
        raw_count = len(_RESOURCE_METADATA_KEY_RE.findall(header_value))
        if raw_count == 0:
            return []
        if raw_count > cls._MAX_RESOURCE_METADATA_PARAMS:
            raise CimdSsrfError(
                "Too many WWW-Authenticate headers or resource_metadata parameters",
                data={
                    "reason": "www_authenticate_limit_exceeded",
                    "param_count": raw_count,
                    "max_params": cls._MAX_RESOURCE_METADATA_PARAMS,
                },
            )

        matches = list(_RESOURCE_METADATA_RE.finditer(header_value))
        if len(matches) != raw_count:
            raise CimdSsrfError(
                "Malformed or escaped resource_metadata parameter in WWW-Authenticate",
                data={"header": header_value},
            )

        extracted_urls: list[str] = []
        for match in matches:
            unquoted_val = match.group(3)
            if unquoted_val is not None and (
                unquoted_val.startswith(('"', "'"))
                or '"' in unquoted_val
                or "\\" in unquoted_val
            ):
                raise CimdSsrfError(
                    "Malformed or escaped resource_metadata parameter in WWW-Authenticate",
                    data={"header": header_value},
                )
            metadata_url = next((grp for grp in match.groups() if grp is not None), "")
            extracted_urls.append(metadata_url)
        return extracted_urls

    @classmethod
    def _extract_and_validate_www_authenticate_urls(
        cls,
        header_value: str,
        *,
        allow_http_in_tests: bool = False,
        resolver: Callable[[str, int], list[Any]] | None = None,
    ) -> list[str]:
        urls = cls._extract_www_authenticate_urls(header_value)
        for metadata_url in urls:
            cls.validate_and_resolve_https_url(
                metadata_url,
                allow_http_in_tests=allow_http_in_tests,
                resolver=resolver,
            )
        return urls

    @classmethod
    def validate_www_authenticate_header(
        cls,
        header_value: str | None,
        *,
        allow_http_in_tests: bool = False,
        resolver: Callable[[str, int], list[Any]] | None = None,
    ) -> str | None:
        """Extract and SSRF-validate ALL RFC 9728 resource_metadata URLs from WWW-Authenticate."""
        if not header_value:
            return None
        urls = cls.validate_www_authenticate_headers(
            [header_value],
            allow_http_in_tests=allow_http_in_tests,
            resolver=resolver,
        )
        return urls[0] if urls else None

    @classmethod
    def validate_www_authenticate_headers(
        cls,
        header_values: Sequence[str],
        *,
        allow_http_in_tests: bool = False,
        resolver: Callable[[str, int], list[Any]] | None = None,
    ) -> list[str]:
        """Validate ALL WWW-Authenticate header values and every resource_metadata parameter within."""
        if len(header_values) > cls._MAX_WWW_AUTH_HEADERS:
            raise CimdSsrfError(
                "Too many WWW-Authenticate headers or resource_metadata parameters",
                data={
                    "reason": "www_authenticate_limit_exceeded",
                    "header_count": len(header_values),
                    "max_headers": cls._MAX_WWW_AUTH_HEADERS,
                },
            )
        all_urls: list[str] = []
        for header_value in header_values:
            if not header_value:
                continue
            urls = cls._extract_www_authenticate_urls(header_value)
            all_urls.extend(urls)
            if len(all_urls) > cls._MAX_RESOURCE_METADATA_PARAMS:
                raise CimdSsrfError(
                    "Too many WWW-Authenticate headers or resource_metadata parameters",
                    data={
                        "reason": "www_authenticate_limit_exceeded",
                        "param_count": len(all_urls),
                        "max_params": cls._MAX_RESOURCE_METADATA_PARAMS,
                    },
                )
        for url in all_urls:
            cls.validate_and_resolve_https_url(
                url,
                allow_http_in_tests=allow_http_in_tests,
                resolver=resolver,
            )
        return all_urls

    @classmethod
    async def validate_www_authenticate_header_async(
        cls,
        header_value: str | None,
        *,
        allow_http_in_tests: bool = False,
        resolver: Callable[[str, int], list[Any]] | None = None,
        timeout_seconds: float = 3.0,
    ) -> str | None:
        """Asynchronously extract and SSRF-validate RFC 9728 resource_metadata URLs off the event loop."""
        if not header_value:
            return None
        urls = await cls.validate_www_authenticate_headers_async(
            [header_value],
            allow_http_in_tests=allow_http_in_tests,
            resolver=resolver,
            timeout_seconds=timeout_seconds,
        )
        return urls[0] if urls else None

    @classmethod
    async def validate_www_authenticate_headers_async(
        cls,
        header_values: Sequence[str],
        *,
        allow_http_in_tests: bool = False,
        resolver: Callable[[str, int], list[Any]] | None = None,
        timeout_seconds: float = 3.0,
    ) -> list[str]:
        """Asynchronously validate ALL WWW-Authenticate headers with caps and total wall-clock DNS timeout."""
        if len(header_values) > cls._MAX_WWW_AUTH_HEADERS:
            raise CimdSsrfError(
                "Too many WWW-Authenticate headers or resource_metadata parameters",
                data={
                    "reason": "www_authenticate_limit_exceeded",
                    "header_count": len(header_values),
                    "max_headers": cls._MAX_WWW_AUTH_HEADERS,
                },
            )
        all_urls: list[str] = []
        for header_value in header_values:
            if not header_value:
                continue
            urls = cls._extract_www_authenticate_urls(header_value)
            all_urls.extend(urls)
            if len(all_urls) > cls._MAX_RESOURCE_METADATA_PARAMS:
                raise CimdSsrfError(
                    "Too many WWW-Authenticate headers or resource_metadata parameters",
                    data={
                        "reason": "www_authenticate_limit_exceeded",
                        "param_count": len(all_urls),
                        "max_params": cls._MAX_RESOURCE_METADATA_PARAMS,
                    },
                )
        if not all_urls:
            return []

        deadline = time.monotonic() + float(timeout_seconds)
        for url in all_urls:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise CimdSsrfError(
                    "Timed out validating resource_metadata URL DNS",
                    data={"reason": "www_authenticate_dns_timeout"},
                )
            try:
                await asyncio.wait_for(
                    cls.validate_and_resolve_https_url_async(
                        url,
                        allow_http_in_tests=allow_http_in_tests,
                        resolver=resolver,
                    ),
                    timeout=remaining,
                )
            except TimeoutError as exc:
                raise CimdSsrfError(
                    "Timed out validating resource_metadata URL DNS",
                    data={"reason": "www_authenticate_dns_timeout"},
                ) from exc
        return all_urls


def _format_host_header(hostname: str, port: int, scheme: str) -> str:
    default_port = 443 if scheme == "https" else 80
    formatted_host = (
        f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    )
    if port == default_port:
        return formatted_host
    return f"{formatted_host}:{port}"


class PinningHttpxTransport(httpx.AsyncBaseTransport):
    """Async httpx transport that connects directly to a pre-resolved pinned IP with SNI/Host preserved."""

    def __init__(
        self,
        pinned: PinnedResolution,
        *,
        inner_transport: httpx.AsyncBaseTransport | None = None,
        verify: Any = True,
    ) -> None:
        self._pinned = pinned
        self._inner = inner_transport or httpx.AsyncHTTPTransport(verify=verify)

    def _host_header_value(self, scheme: str) -> str:
        return _format_host_header(self._pinned.hostname, self._pinned.port, scheme)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        """Rewrite request URL host to pinned IP while pinning Host header and TLS SNI hostname."""
        req_host = (request.url.host or "").rstrip(".").lower()
        pinned_host = self._pinned.hostname.rstrip(".").lower()
        if req_host != pinned_host:
            raise CimdSsrfError(
                f"Request host '{request.url.host}' does not match pinned host '{self._pinned.hostname}'",
                data={"expected_host": self._pinned.hostname, "actual_host": request.url.host},
            )

        pinned_url = request.url.copy_with(host=self._pinned.selected_ip, port=self._pinned.port)
        headers = request.headers.copy()
        headers["host"] = self._host_header_value(request.url.scheme.lower())

        extensions = dict(request.extensions)
        extensions["sni_hostname"] = self._pinned.hostname

        pinned_request = httpx.Request(
            method=request.method,
            url=pinned_url,
            headers=headers,
            stream=request.stream,
            extensions=extensions,
        )
        return await self._inner.handle_async_request(pinned_request)

    async def aclose(self) -> None:
        """Close the wrapped inner transport."""
        await self._inner.aclose()


class SyncPinningHttpxTransport(httpx.BaseTransport):
    """Sync httpx transport that connects directly to a pre-resolved pinned IP with SNI/Host preserved."""

    def __init__(
        self,
        pinned: PinnedResolution,
        *,
        inner_transport: httpx.BaseTransport | None = None,
        verify: Any = True,
    ) -> None:
        self._pinned = pinned
        self._inner = inner_transport or httpx.HTTPTransport(verify=verify)

    def _host_header_value(self, scheme: str) -> str:
        return _format_host_header(self._pinned.hostname, self._pinned.port, scheme)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        """Rewrite request URL host to pinned IP while pinning Host header and TLS SNI hostname."""
        req_host = (request.url.host or "").rstrip(".").lower()
        pinned_host = self._pinned.hostname.rstrip(".").lower()
        if req_host != pinned_host:
            raise CimdSsrfError(
                f"Request host '{request.url.host}' does not match pinned host '{self._pinned.hostname}'",
                data={"expected_host": self._pinned.hostname, "actual_host": request.url.host},
            )

        pinned_url = request.url.copy_with(host=self._pinned.selected_ip, port=self._pinned.port)
        headers = request.headers.copy()
        headers["host"] = self._host_header_value(request.url.scheme.lower())

        extensions = dict(request.extensions)
        extensions["sni_hostname"] = self._pinned.hostname

        pinned_request = httpx.Request(
            method=request.method,
            url=pinned_url,
            headers=headers,
            stream=request.stream,
            extensions=extensions,
        )
        return self._inner.handle_request(pinned_request)

    def close(self) -> None:
        """Close the wrapped inner transport."""
        self._inner.close()


__all__ = [
    "PinnedResolution",
    "PinningHttpxTransport",
    "SsrfGuard",
    "SyncPinningHttpxTransport",
]
