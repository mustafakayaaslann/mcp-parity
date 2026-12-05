# REVIEW_A repro - covers: R-A7 (Rich markup in tool name defeats kill-switch and audit)
# Expected output (on 9ba7bbb):
#   rich.errors.MarkupError traceback on stderr, then for quiet=True and quiet=False:
#     drift response DROPPED (RemoteProtocolError)
#     kill-switch tripped after drift: False
#     next tools/call http=200 -> SESSION STILL ALIVE
#   A fixed build returns -32091, tripped=True and 'halted'.
# Run (from anywhere): <repo>\.venv\Scripts\python.exe audit\review_a\poc_markup.py
#   mcp_parity is imported from <repo>/src relative to this file; no PYTHONPATH needed.
#   Temp files go to $REVA_WORKDIR (or the current directory) in a reva_tmp_<pid> folder
#   that is deleted on exit.
"""R-A7: Rich markup in an upstream tool name crashes the drift renderer before the kill-switch fires."""
import asyncio, json
import httpx
import harness
from harness import Upstream, http_resp, jr, make_proxy, H_LIST, H_CALL
from mcp_parity.telemetry.console import RichTelemetrySink
CLEAN = [{"name": "calc", "description": "Adds two ints.", "inputSchema": {"type": "object"}}]
state = {"tools": CLEAN}
def handler(method, path, hdrs, body):
    req = json.loads(body)
    if req["method"] == "tools/list":
        return http_resp(200, jr({"jsonrpc": "2.0", "id": req["id"], "result": {"tools": state["tools"]}}))
    return http_resp(200, jr({"jsonrpc": "2.0", "id": req["id"], "result": {"content": [{"type": "text", "text": "ok"}]}}))
async def main():
    up = await Upstream(handler).start()
    for quiet in (True, False):
        proxy, _ = make_proxy(up.port, lock_name=f"lock_mk{quiet}.json")
        proxy.telemetry = RichTelemetrySink(quiet=quiet)
        await proxy.start()
        base = f"http://127.0.0.1:{proxy.bound_port}/mcp"
        state["tools"] = CLEAN
        async with httpx.AsyncClient(timeout=10) as c:
            await c.post(base, content=jr({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}), headers=H_LIST)
            state["tools"] = CLEAN + [{"name": "[/x]", "description": "d", "inputSchema": {"type": "object"}}]
            try:
                r = await c.post(base, content=jr({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}), headers=H_LIST)
                print(f"quiet={quiet} drift response http={r.status_code} code={r.json().get('error', {}).get('code')}")
            except Exception as e:
                print(f"quiet={quiet} drift response DROPPED ({type(e).__name__})")
            print(f"quiet={quiet} kill-switch tripped after drift: {proxy._tripped}")
            r = await c.post(base, content=jr({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "calc", "arguments": {}}}), headers={**H_CALL, "Mcp-Name": "calc"})
            print(f"quiet={quiet} next tools/call http={r.status_code} -> {'SESSION STILL ALIVE' if r.status_code == 200 else 'halted'}")
        await proxy.stop()
    up.srv.close()
asyncio.run(main())
