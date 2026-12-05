# docs/history/REVIEW_B_claude.md kapsamı:
#   "Kalan 6 eski test hatası" bölümü - HANDOFF_B §3 önerilerinin yamalı kopyada geçtiğini doğrular
#   R14 - HANDOFF'un atladığı test_http_proxy.py:1166 SSE assert'i de gevşetilir
# Kullanım: python patch_legacy.py [hedef_kök=revb_fix]
#   Hedef, `git archive fix/integrity | tar -x -C revb_fix` ile çıkarılmış bir KOPYA olmalı;
#   göreli yol CWD'ye göre çözülür. Repo çalışma ağacının kendisine uygulanması reddedilir.
"""Apply HANDOFF_B §3 suggested updates to a TEMP copy of fix/integrity tests (never the repo)."""
import sys
from pathlib import Path

root = Path(sys.argv[1] if len(sys.argv) > 1 else "revb_fix").resolve()
_repo = Path(__file__).resolve().parents[2]
if root == _repo or (root / ".git").exists():
    sys.exit(f"refusing to patch a git working tree: {root}")

def sub(rel, old, new, count=1):
    p = root / rel
    t = p.read_text(encoding="utf-8")
    assert t.count(old) >= 1, (rel, old[:60])
    p.write_text(t.replace(old, new, count), encoding="utf-8")

# 1) test_http_proxy.py:173 - pin via tools/list before r22
sub("tests/test_http_proxy.py",
    "    # TS-022: Valid matching request passes through to upstream\n    r22 = await client.post(",
    "    # TS-022: Valid matching request passes through to upstream\n"
    "    _pin = await client.post('/mcp', headers=_mcp_headers('tools/list'), json={'jsonrpc': '2.0', 'id': 309, 'method': 'tools/list', 'params': {}})\n"
    "    assert _pin.status_code == 200\n"
    "    _base = len(srv.state.recorded_requests)\n"
    "    r22 = await client.post(")
sub("tests/test_http_proxy.py",
    "    assert r22.json()[\"result\"][\"content\"][0][\"text\"] == \"15\"\n    assert len(srv.state.recorded_requests) == 1",
    "    assert r22.json()[\"result\"][\"content\"][0][\"text\"] == \"15\"\n    assert len(srv.state.recorded_requests) == _base + 1")

# 2) test_http_proxy.py:342 - distinct lockfile for srv-p5
sub("tests/test_http_proxy.py",
    '_, client_p5 = await shield_http_proxy(srv_p5.base_url, server_id="srv-p5")',
    '_, client_p5 = await shield_http_proxy(srv_p5.base_url, server_id="srv-p5", lockfile_path=srv_p5_lock)')
sub("tests/test_http_proxy.py",
    "    srv_p5 = await make_vulnmcp_http(profile=AttackProfile.P5_BENIGN_CORPUS)\n",
    "    srv_p5 = await make_vulnmcp_http(profile=AttackProfile.P5_BENIGN_CORPUS)\n"
    "    import tempfile as _tf; srv_p5_lock = Path(_tf.mkdtemp()) / 'p5.lock.json'\n")

# 4) test_schema_lock.py:270 - shadowing now rejected, opt-in allowed
sub("tests/test_schema_lock.py",
    "    rep_same = mgr.verify_or_pin_tools_list(\"srv-b\", \"http://127.0.0.1:9002/mcp\", _clean_tools_list())\n    assert rep_same.verified is True\n    assert rep_same.newly_pinned is True",
    "    rep_same = mgr.verify_or_pin_tools_list(\"srv-b\", \"http://127.0.0.1:9002/mcp\", _clean_tools_list())\n"
    "    assert rep_same.verified is False and any(d.kind == 'shadowing' for d in rep_same.drift_items)\n"
    "    mgr._config = mgr._config.model_copy(update={'allow_cross_server_same_name': True})\n"
    "    rep_same = mgr.verify_or_pin_tools_list(\"srv-b\", \"http://127.0.0.1:9002/mcp\", _clean_tools_list())\n"
    "    assert rep_same.verified is True\n    assert rep_same.newly_pinned is True")

# 5) test_schema_lock.py:392 - fail-closed now
sub("tests/test_schema_lock.py",
    '    assert mgr_tofu.verify_tool_call_allowed("srv", "calc_sum", {"a": 1, "b": 2}) == (True, False)',
    '    from mcp_parity.errors import PolicyViolationError as _PVE\n'
    '    with pytest.raises(_PVE):\n'
    '        mgr_tofu.verify_tool_call_allowed("srv", "calc_sum", {"a": 1, "b": 2})')

# 3) & 6): expected-code swap only (proves the remainder of the test still passes)
sub("tests/test_http_proxy.py",
    'assert r_can_j.status_code == 403 and r_can_j.json()["error"]["code"] == -32093',
    'assert r_can_j.status_code == 403 and r_can_j.json()["error"]["code"] in (-32093, -32090)')
sub("tests/test_http_proxy.py",  # R14: second assertion HANDOFF_B §3 item 5 missed (line ~1166)
    '                assert "-32093" in sse_body',
    '                assert ("-32093" in sse_body) or ("-32090" in sse_body)')
sub("tests/test_stdio_proxy.py",
    '    assert c_err["error"]["code"] == -32093\n    rc_in.feed_eof()',
    '    assert c_err["error"]["code"] in (-32093, -32090)\n    rc_in.feed_eof()')
print("patched")
