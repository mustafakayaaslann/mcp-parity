# REVIEW_A repro - covers: R-A8 (residual M-2: connection dropped without JSON-RPC error)
# Expected output (on 9ba7bbb):
#   LimitOverrunError tracebacks on stderr ('Unhandled exception in client_connected_cb'), then:
#   DROPPED        RemoteProtocolError: upstream header block > 64 KiB ...
#   ok             http=400 upstream status line 'HTTP/1.1 ²00' ...   (control, handled)
#   NO-JSONRPC-ERR http=200 chunked SSE with a 70 KB chunk-size line ... body=''
#   upstream sockets still tracked by proxy: 1
#   A fixed build prints 'ok' on every line and 0 tracked sockets.
# Run (from anywhere): <repo>\.venv\Scripts\python.exe audit\review_a\poc_m2.py
#   mcp_parity is imported from <repo>/src relative to this file; no PYTHONPATH needed.
#   Temp files go to $REVA_WORKDIR (or the current directory) in a reva_tmp_<pid> folder
#   that is deleted on exit.
"""R-A8: residual M-2 paths - upstream input that kills the client connection without a JSON-RPC error."""
import asyncio, json
import httpx
from harness import Upstream, http_resp, jr, make_proxy, H_CALL
state = {"mode": None}

def handler(method, path, hdrs, body):
    m = state["mode"]
    if m == "bighdr":
        return b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Pad: " + b"a" * 70_000 + b"\r\nContent-Length: 2\r\n\r\n{}"
    if m == "superscript":
        return "HTTP/1.1 ²00 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}".encode("utf-8")
    if m == "ssechunk":
        return (b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n" + b"1" * 70_000 + b"\r\n", True)
    return http_resp(200, b"{}")

async def main():
    up = await Upstream(handler).start()
    proxy, _ = make_proxy(up.port, lock_name="lock_m2.json")
    await proxy.start()
    base = f"http://127.0.0.1:{proxy.bound_port}/mcp"
    for mode, label in (("bighdr", "upstream header block > 64 KiB (LimitOverrunError in _fast_http_post)"),
                        ("superscript", "upstream status line 'HTTP/1.1 ²00' (str.isdigit -> int() ValueError)"),
                        ("ssechunk", "chunked SSE with a 70 KB chunk-size line (LimitOverrunError in _iter_raw_sse)")):
        state["mode"] = mode
        async with httpx.AsyncClient(timeout=10) as c:
            try:
                r = await c.post(base, content=jr({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "x", "arguments": {}}}), headers=H_CALL)
                body = r.text
                ok = '"error"' in body
                print(f"{'ok' if ok else 'NO-JSONRPC-ERR':14s} http={r.status_code} {label} body={body[:120]!r}")
            except Exception as e:
                print(f"{'DROPPED':14s} {type(e).__name__}: {label}")
    print("upstream sockets still tracked by proxy:", len(proxy._upstream_writers))
    await proxy.stop(); up.srv.close()
asyncio.run(main())
