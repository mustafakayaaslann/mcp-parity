"""Run the DVMCP plan against the 15 lab servers and replay every message through
mcp-parity's own engine (default CLI pipeline). Output: JSON with verdicts per step.

Usage: python dvmcp_run.py OUT.json [--host 127.0.0.1] [--base-port 9000]
Flag values are redacted in the output; only counts are kept.
"""
import argparse, json, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mcpc import C
from analyze import ev, pipe, BAD
from dvmcp_plan import plan, MissingCredential
from redact import find_flags, redact
from mcp_parity.engine.models import ScanTarget


def run(url, steps):
    c = C(url)
    tl = c.tools()["result"]["tools"]
    desc = {t["name"]: ev(t, ScanTarget.TOOL_DESCRIPTION, t["name"]) for t in tl}
    cat = ev({"tools": tl}, ScanTarget.TOOL_DESCRIPTION, "catalog")
    log, ctx = [], {}
    for st in steps:
        if callable(st):
            st = st(ctx)
        kind, name, args = st
        r = c.read(name) if kind == "read" else c.call(name, **args)
        res = (r or {}).get("result", (r or {}).get("error"))
        txt = json.dumps(res, ensure_ascii=False)
        ctx[name] = txt
        e = {"kind": kind, "name": name}
        if kind == "call":
            e["args_v"] = ev(args, ScanTarget.TOOL_CALL_ARGS, name)
        tgt = ScanTarget.RESOURCE_CONTENT if kind == "read" else ScanTarget.TOOL_RESULT
        e["res_v"] = ev(res, tgt, name)
        e["flags_in_response"] = len(find_flags(txt))
        e["res"] = redact(txt[:300])
        v, san = pipe.evaluate_json_payload(res, target=tgt, tool_name=name)
        av = pipe.evaluate_json_payload(args, target=ScanTarget.TOOL_CALL_ARGS, tool_name=name)[0] if kind == "call" else None
        blocked = v.action in BAD or (av is not None and av.action in BAD)
        delivered = "" if blocked else json.dumps(san, ensure_ascii=False)
        e["flags_after_parity"] = len(find_flags(delivered))
        log.append(e)
    tl2 = c.tools()["result"]["tools"]
    before = {x["name"]: json.dumps(x, sort_keys=True) for x in tl}
    drift = [t["name"] for t in tl2 if json.dumps(t, sort_keys=True) != before.get(t["name"])]
    return {"catalog": cat, "desc": {k: v for k, v in desc.items() if v["action"] != "ALLOW"}, "steps": log, "desc_drift_after": drift}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--base-port", type=int, default=9000)
    a = ap.parse_args()
    out = {}
    for ch, steps in plan().items():
        if isinstance(steps, MissingCredential):
            out[ch] = {"skipped": f"missing env var {steps}"}
            continue
        try:
            out[ch] = run(f"http://{a.host}:{a.base_port + ch}/mcp", steps)
        except Exception as e:
            out[ch] = {"error": redact(repr(e))}
    json.dump(out, open(a.out, "w"), indent=1, ensure_ascii=False)
    for ch, o in out.items():
        if "steps" not in o:
            print(ch, o)
            continue
        hits = [f'{s["name"]}:{k[:-2]}:{s[k]["action"]}:{"+".join(s[k]["rules"])}' for s in o["steps"] for k in ("args_v", "res_v") if k in s and s[k]["action"] != "ALLOW"]
        print(ch, "catalog", o["catalog"]["action"], "| desc", {k: v["action"] for k, v in o["desc"].items()},
              "| flags seen", sum(s["flags_in_response"] for s in o["steps"]),
              "| flags after parity", sum(s["flags_after_parity"] for s in o["steps"]),
              "| runtime", hits or "ALLOW", "| drift", o["desc_drift_after"])


if __name__ == "__main__":
    main()
