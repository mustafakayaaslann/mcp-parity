"""SSRF-protected and DNS-pinned OAuth 2.1 CIMD metadata client."""

from __future__ import annotations

import hmac
import json
from collections.abc import Callable
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, ValidationError

from mcp_parity.auth.ssrf_guard import (
    PinnedResolution,
    PinningHttpxTransport,
    SsrfGuard,
)
from mcp_parity.config import AuthGuardConfig
from mcp_parity.errors import CimdSsrfError, ShieldError, UpstreamTimeoutError
from mcp_parity.protocol.jsonrpc import DEFAULT_MAX_JSON_DEPTH, parse_json_strict

_ALLOWED_JSON_CONTENT_TYPES = frozenset({
    "application/json",
    "application/oauth-client-metadata+json",
})


class CimdMetadataDocument(BaseModel):
    """OAuth 2.1 Client ID Metadata Document (CIMD) schema."""

    model_config = ConfigDict(extra="allow")

    client_id: str
    client_name: str | None = None
    redirect_uris: list[str]
    grant_types: list[str] | None = None
    token_endpoint_auth_method: str | None = None


class CimdClient:
    """Fetches and validates OAuth 2.1 CIMD documents under strict SSRF and redirect controls."""

    def __init__(
        self,
        config: AuthGuardConfig,
        *,
        resolver: Callable[[str, int], list[Any]] | None = None,
        transport_factory: Callable[[PinnedResolution], httpx.AsyncBaseTransport] | None = None,
    ) -> None:
        self._config = config
        self._resolver = resolver
        self._transport_factory = transport_factory

    async def fetch_and_validate(self, client_id_url: str) -> CimdMetadataDocument:
        """Resolve client_id_url once safely off-loop, fetch without redirects, and verify schema."""
        pinned = await SsrfGuard.validate_and_resolve_url_async(
            client_id_url,
            allow_http_in_tests=self._config.allow_http_cimd_in_tests,
            resolver=self._resolver,
        )
        transport = (
            self._transport_factory(pinned)
            if self._transport_factory is not None
            else PinningHttpxTransport(pinned)
        )

        max_bytes = self._config.cimd_max_bytes
        try:
            async with httpx.AsyncClient(
                transport=transport,
                follow_redirects=False,
                timeout=self._config.cimd_timeout_seconds,
            ) as client:
                async with client.stream(
                    "GET",
                    client_id_url,
                    headers={"Accept": "application/json"},
                ) as resp:
                    if 300 <= resp.status_code < 400:
                        raise CimdSsrfError(
                            f"HTTP redirect blocked during CIMD fetch (status {resp.status_code})",
                            data={"url": client_id_url, "status_code": resp.status_code},
                        )
                    if resp.status_code != 200:
                        raise CimdSsrfError(
                            f"CIMD metadata fetch returned unexpected HTTP {resp.status_code}",
                            data={"url": client_id_url, "status_code": resp.status_code},
                        )

                    media_type = resp.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                    if media_type not in _ALLOWED_JSON_CONTENT_TYPES:
                        raise CimdSsrfError(
                            f"Invalid CIMD Content-Type '{media_type}'",
                            data={"url": client_id_url, "content_type": media_type},
                        )

                    raw_len = resp.headers.get("content-length")
                    if raw_len is not None:
                        try:
                            declared_len = int(raw_len)
                        except ValueError as exc:
                            raise CimdSsrfError(
                                "Invalid Content-Length header on CIMD response",
                                data={"url": client_id_url},
                            ) from exc
                        if declared_len > max_bytes:
                            raise CimdSsrfError(
                                f"CIMD Content-Length {declared_len} exceeds limit {max_bytes}",
                                data={"url": client_id_url, "max_bytes": max_bytes},
                            )

                    buf = bytearray()
                    async for chunk in resp.aiter_bytes():
                        buf.extend(chunk)
                        if len(buf) > max_bytes:
                            raise CimdSsrfError(
                                f"CIMD response body exceeds {max_bytes} bytes limit",
                                data={"url": client_id_url, "max_bytes": max_bytes},
                            )
                    body_bytes = bytes(buf)
        except httpx.TimeoutException as exc:
            raise UpstreamTimeoutError(
                f"Timed out fetching CIMD metadata from '{client_id_url}'",
                data={"url": client_id_url},
            ) from exc
        except httpx.HTTPError as exc:
            raise CimdSsrfError(
                f"HTTP transport error fetching CIMD metadata: {exc}",
                data={"url": client_id_url},
            ) from exc

        try:
            raw_json = parse_json_strict(body_bytes, max_depth=DEFAULT_MAX_JSON_DEPTH)
            doc = CimdMetadataDocument.model_validate(raw_json)
        except (UnicodeDecodeError, json.JSONDecodeError, ValidationError, RecursionError, ShieldError) as exc:
            raise CimdSsrfError(
                f"Malformed CIMD metadata JSON document: {exc}",
                data={"url": client_id_url},
            ) from exc

        if not hmac.compare_digest(
            doc.client_id.encode("utf-8"),
            client_id_url.encode("utf-8"),
        ):
            raise CimdSsrfError(
                f"CIMD client_id mismatch: expected '{client_id_url}', got '{doc.client_id}'",
                data={"expected": client_id_url, "actual": doc.client_id},
            )

        return doc


__all__ = ["CimdClient", "CimdMetadataDocument"]
