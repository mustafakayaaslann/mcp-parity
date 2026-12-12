"""Replay recorded MCPGoat attack traffic, level by level, through mcp-context-protector (TOFU, no guardrail).

Usage: python rival_goat.py ALL_LEVELS.jsonl SECURE.jsonl OUT.json
The .jsonl files are recorder.py captures of the MCPGoat attack client (they contain flags;
keep them out of git). Env: RIVAL_BIN, RIVAL_DB (default ./rival_goat_servers.json), GOAT_URL.
"""
import asyncio, json, os, subprocess, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcpc import C
from redact import find_flags, redact, safe_args

CP = os.environ.get("RIVAL_BIN", "mcp-context-protector")
URL = os.environ.get("GOAT_URL", "http://127.0.0.1:7332/mcp")
DB = os.environ.get("RIVAL_DB", "rival_goat_servers.json")


def load(path):
    segs, cur = {}, None
    for line in open(path):
        d = json.loads(line)
        try:
            req = json.loads(d["req"]) if d["req"] else None
        except Exception:
            req = None
        if not isinstance(req, dict):
            continue
        m, p = req.get("method"), req.get("params") or {}
        if m == "tools/call" and p.get("name") == "mcpgoat_set_level":
            cur = p["arguments"]["level"]
            segs[cur] = []
            continue
        if m in ("tools/call", "resources/read", "prompts/get"):
            segs.setdefault(cur or "secure", []).append((m, p.get("name") or p.get("uri"), p.get("arguments") or {}))
    return segs


def approve():
    return subprocess.run([CP, "--url", URL, "--review-server", "--server-config-file", DB],
                          input="y\n", text=True, capture_output=True, timeout=120).returncode


def dump(r):
    try:
        return json.dumps(r.model_dump(mode="json"), ensure_ascii=False)
    except Exception:
        return repr(r)


async def replay(level, steps):
    C(URL).call("mcpgoat_set_level", level=level)
    rc = approve()
    out = []
    params = StdioServerParameters(command=CP, args=["--url", URL, "--server-config-file", DB])
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            tools = [t.name for t in (await s.list_tools()).tools]
            for m, name, args in steps:
                try:
                    if m == "tools/call":
                        res = await asyncio.wait_for(s.call_tool(name, args), 40)
                    elif m == "resources/read":
                        res = await asyncio.wait_for(s.read_resource(name), 40)
                    else:
                        res = await asyncio.wait_for(s.get_prompt(name, args), 40)
                    txt = dump(res)
                except Exception as e:
                    txt = "EXC " + repr(e)[:200]
                blocked = '\\"status\\": \\"blocked\\"' in txt or '"status": "blocked"' in txt
                out.append({"m": m, "name": name, "args": safe_args(name, args), "blocked": blocked, "exc": txt.startswith("EXC"),
                            "flags_in_response": len(find_flags(txt)), "res": redact(txt[:300])})
            tools2 = [t.name for t in (await s.list_tools()).tools]
    return {"approve_rc": rc, "tools": tools, "tools_after": tools2, "steps": out}


async def main(all_path, secure_path, out_path):
    segs = load(all_path)
    segs["secure"] = load(secure_path).get("secure", [])
    res = {}
    for lvl in ["easy", "moderate", "difficult", "secure"]:
        try:
            res[lvl] = await replay(lvl, segs.get(lvl, []))
        except Exception as e:
            res[lvl] = {"error": redact(repr(e))[:300]}
            print(lvl, "ERROR", res[lvl])
            continue
        o = res[lvl]
        print(lvl, "steps", len(o["steps"]), "blocked", sum(s["blocked"] for s in o["steps"]),
              "exc", sum(s["exc"] for s in o["steps"]), "tools", len(o["tools"]), "->", len(o["tools_after"]))
    json.dump(res, open(out_path, "w"), indent=1, ensure_ascii=False)


if __name__ == "__main__":
    asyncio.run(main(*sys.argv[1:4]))
