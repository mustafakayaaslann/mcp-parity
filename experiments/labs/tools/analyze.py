"""Replay recorded MCP traffic through mcp-parity's own engine (CLI pipeline, default config).

Usage: python analyze.py RECORDING.jsonl OUT.json
RECORDING.jsonl comes from recorder.py. The output keeps verdicts and short, flag-redacted
response excerpts. submit_flag arguments are reduced to {challenge, level}.
"""
import json, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from redact import redact, safe_args
from mcp_parity.config import ShieldConfig
from mcp_parity.cli.app import _build_pipeline
from mcp_parity.engine.models import RiskAction, ScanTarget

pipe = _build_pipeline(ShieldConfig())
BAD = (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION)


def parse_resp(d):
    txt = d["resp"]
    if not txt:
        return []
    if "event-stream" in d["ctype"]:
        out = []
        for line in txt.splitlines():
            if line.startswith("data:"):
                try:
                    out.append(json.loads(line[5:].strip()))
                except Exception:
                    pass
        return out
    try:
        j = json.loads(txt)
        return j if isinstance(j, list) else [j]
    except Exception:
        return []


def ev(obj, target, name):
    v, _ = pipe.evaluate_json_payload(obj, target=target, tool_name=name)
    return {"action": v.action.value, "score": round(v.risk_score, 3), "rules": [f.rule_id for f in v.findings]}


def main(path, out):
    events, desc = [], {}
    for line in open(path):
        d = json.loads(line)
        try:
            req = json.loads(d["req"]) if d["req"] else {}
        except Exception:
            req = {}
        if not isinstance(req, dict):
            continue
        m = req.get("method")
        p = req.get("params") or {}
        resps = parse_resp(d)
        results = [r.get("result") for r in resps if isinstance(r, dict) and r.get("id") == req.get("id") and "result" in r]
        errors = [r.get("error") for r in resps if isinstance(r, dict) and r.get("id") == req.get("id") and "error" in r]
        res = results[0] if results else None
        if m == "tools/list" and res:
            for t in res.get("tools", []):
                desc[t["name"]] = ev(t, ScanTarget.TOOL_DESCRIPTION, t["name"])
            events.append({"kind": "list", "whole": ev(res, ScanTarget.TOOL_DESCRIPTION, "catalog")})
            continue
        if m in ("tools/call", "resources/read", "prompts/get"):
            name = p.get("name") or p.get("uri")
            e = {"kind": m, "name": name, "args": safe_args(name, p.get("arguments"))}
            if p.get("arguments") is not None:
                e["args_v"] = ev(p["arguments"], ScanTarget.TOOL_CALL_ARGS, name)
            tgt = {"tools/call": ScanTarget.TOOL_RESULT, "resources/read": ScanTarget.RESOURCE_CONTENT, "prompts/get": ScanTarget.TOOL_RESULT}[m]
            if res is not None:
                e["res_v"] = ev(res, tgt, name)
            e["res_text"] = redact(json.dumps(res if res is not None else errors, ensure_ascii=False)[:400])
            events.append(e)
    json.dump({"desc": desc, "events": events}, open(out, "w"), indent=1, ensure_ascii=False)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
