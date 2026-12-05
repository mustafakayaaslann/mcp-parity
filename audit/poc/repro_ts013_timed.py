"""Reproduce TS-013 with and without draining the wrapper's stderr."""
import asyncio, json, sys, tempfile, os
from pathlib import Path

DRAIN = sys.argv[1] == "drain"

async def main():
    tmp = Path(tempfile.mkdtemp())
    cfg = tmp / "c.toml"
    cfg.write_text("[schema_lock]\nreverify_every_n_calls = 3\npin_mode = 'tofu'\n", encoding="utf-8")
    lock = tmp / "lock.json"
    env = dict(os.environ)
    cmd = [sys.executable, "-m", "mcp_parity", "wrap", "--lockfile", str(lock), "--config", str(cfg), "--",
           sys.executable, "-m", "tests.vulnmcp", "--transport", "stdio", "--profile", "2",
           "--rug-pull-n", "3", "--drift-variant", "description", "--ttl-ms", "300000"]
    p = await asyncio.create_subprocess_exec(*cmd, stdin=-1, stdout=-1, stderr=-1, env=env)
    err_bytes = bytearray()
    async def drain():
        while True:
            b = await p.stderr.read(4096)
            if not b:
                break
            err_bytes.extend(b)
    t = asyncio.create_task(drain()) if DRAIN else None
    async def send(m):
        p.stdin.write((json.dumps(m) + "\n").encode()); await p.stdin.drain()
    async def recv():
        return json.loads(await asyncio.wait_for(p.stdout.readline(), 5))
    await send({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}); print("list ok", bool(await recv()))
    for i in range(1, 4):
        await send({"jsonrpc": "2.0", "id": 10 + i, "method": "tools/call", "params": {"name": "calc_sum", "arguments": {"a": i, "b": 10}}})
        print("call", i, (await recv()).get("result", {}).get("content"))
    await send({"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "calc_sum", "arguments": {"a": 4, "b": 10}}})
    try:
        r = await recv(); print("drift resp:", r.get("error", {}).get("code"))
    except Exception as e:
        print("drift resp: TIMEOUT", type(e).__name__)
    import time; t0=time.perf_counter(); p.stdin.close()
    try:
        rc = await asyncio.wait_for(p.wait(), 5); print("exit rc", rc, "after", round(time.perf_counter()-t0,2), "s")
    except Exception:
        print("wrapper did NOT exit"); p.kill(); await p.wait()
    if t:
        await asyncio.wait_for(t, 5)
        print("stderr bytes:", len(err_bytes))
        print(err_bytes.decode("utf-8", "replace")[-1500:])

asyncio.run(main())

