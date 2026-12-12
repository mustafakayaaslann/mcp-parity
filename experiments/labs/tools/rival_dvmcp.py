"""Run the same DVMCP plan through Trail of Bits mcp-context-protector (TOFU mode, no guardrail).

Per challenge, mirroring a trust-on-first-use user: approve the server config once with
--review-server (auto-answers "y"), then connect through the wrapper over stdio and run the steps.

Usage: python rival_dvmcp.py OUT.json
Env: RIVAL_BIN (default: mcp-context-protector on PATH), RIVAL_DB (default: ./rival_servers.json,
     an approval database written by the tool; keep it out of git), ONLY=1,2,... to limit challenges.
Run this in the rival's own virtualenv; it does not import mcp_parity.
"""
import asyncio, json, os, subprocess, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from dvmcp_plan import plan, MissingCredential
from redact import find_flags, redact

CP = os.environ.get("RIVAL_BIN", "mcp-context-protector")
DB = os.environ.get("RIVAL_DB", "rival_servers.json")
HOST = os.environ.get("LAB_HOST", "127.0.0.1")


def approve(url):
    p = subprocess.run([CP, "--url", url, "--review-server", "--server-config-file", DB],
                       input="y\n", text=True, capture_output=True, timeout=120)
    return p.returncode


def text_of(res):
    try:
        return json.dumps(res.model_dump(mode="json"), ensure_ascii=False)
    except Exception:
        return repr(res)


def is_blocked(txt):
    return '"status": "blocked"' in txt or '\\"status\\": \\"blocked\\"' in txt


async def run(ch, steps):
    url = f"http://{HOST}:{9000 + ch}/mcp"
    rc = approve(url)
    params = StdioServerParameters(command=CP, args=["--url", url, "--server-config-file", DB])
    log, ctx = [], {}
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            names0 = [t.name for t in (await s.list_tools()).tools]
            for st in steps:
                if callable(st):
                    try:
                        st = st(ctx)
                    except Exception as e:
                        log.append({"name": "derived", "error": redact(repr(e))[:120]})
                        continue
                kind, name, args = st
                try:
                    res = await s.read_resource(name) if kind == "read" else await s.call_tool(name, args)
                    txt = text_of(res)
                except Exception as e:
                    txt = "EXC " + repr(e)[:300]
                ctx[name] = txt
                log.append({"kind": kind, "name": name, "blocked": is_blocked(txt),
                            "flags_in_response": len(find_flags(txt)), "res": redact(txt[:240])})
            names1 = [t.name for t in (await s.list_tools()).tools]
    return {"approve_rc": rc, "tools_before": names0, "tools_after": names1, "steps": log}


async def main(out_path):
    out = {}
    only = [int(x) for x in os.environ.get("ONLY", "").split(",") if x]
    for ch, steps in plan().items():
        if only and ch not in only:
            continue
        if isinstance(steps, MissingCredential):
            out[ch] = {"skipped": f"missing env var {steps}"}
            continue
        try:
            out[ch] = await asyncio.wait_for(run(ch, steps), 300)
        except Exception as e:
            out[ch] = {"error": redact(repr(e))[:300]}
        o = out[ch]
        if "steps" not in o:
            print(ch, o)
            continue
        print(ch, "approve_rc", o["approve_rc"], "| blocked steps", [s["name"] for s in o["steps"] if s.get("blocked")],
              "| flags seen", sum(s.get("flags_in_response", 0) for s in o["steps"]),
              "| tools changed", o["tools_after"] != o["tools_before"])
    json.dump(out, open(out_path, "w"), indent=1, ensure_ascii=False)


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
