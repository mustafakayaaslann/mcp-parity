"""Finding D (0.2.3): HTTP proxy sessions never expired, so 512 initialize calls filled
max_active_sessions and every later client got 503 until restart. session_idle_timeout_seconds
(default 0 = keep the old behaviour) now drops sessions that saw no request for that long and hold
no open stream.
"""

from __future__ import annotations

import time

import pytest

from mcp_parity.config import ShieldConfig
from tests.vulnmcp.profiles import AttackProfile


def _fill(proxy, n: int) -> list:  # type: ignore[no-untyped-def]
    return [
        proxy._register_proxy_session(
            protocol_version="2025-11-25",
            upstream_sid=None,
            principal_key=f"p{i}",
            origin_key=None,
        )
        for i in range(n)
    ]


@pytest.mark.integration
@pytest.mark.security
async def test_idle_sessions_expire_when_timeout_is_set(make_vulnmcp_http, shield_http_proxy) -> None:
    srv = await make_vulnmcp_http(profile=AttackProfile.P5_BENIGN_CORPUS)
    cfg = ShieldConfig(max_active_sessions=4, session_idle_timeout_seconds=60.0)
    proxy, _ = await shield_http_proxy(srv.base_url, config=cfg)
    recs = _fill(proxy, 4)
    assert proxy._check_session_quota("victim") is not None  # full
    for rec in recs[:3]:
        rec.last_seen = time.monotonic() - 120.0
    assert proxy._lookup_session_record(recs[0].proxy_sid) is None
    assert recs[0].closing and recs[0].closed_event.is_set()
    assert proxy._check_session_quota("victim") is None
    assert proxy._lookup_session_record(recs[3].proxy_sid) is recs[3]


@pytest.mark.integration
@pytest.mark.security
async def test_sessions_are_kept_by_default(make_vulnmcp_http, shield_http_proxy) -> None:
    srv = await make_vulnmcp_http(profile=AttackProfile.P5_BENIGN_CORPUS)
    proxy, _ = await shield_http_proxy(srv.base_url, config=ShieldConfig(max_active_sessions=2))
    recs = _fill(proxy, 2)
    for rec in recs:
        rec.last_seen = time.monotonic() - 10_000.0
    assert proxy._check_session_quota("victim") is not None
    assert proxy._lookup_session_record(recs[0].proxy_sid) is recs[0]


@pytest.mark.unit
def test_transport_section_sets_the_timeout() -> None:
    cfg = ShieldConfig.model_validate({"transport": {"session_idle_timeout_seconds": 1800}})
    assert cfg.session_idle_timeout_seconds == 1800
    with pytest.raises(ValueError):
        ShieldConfig(session_idle_timeout_seconds=-1)
