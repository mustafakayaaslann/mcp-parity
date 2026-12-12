"""Group analyze.py output for MCPGoat into per-challenge rows, per level.

Usage: python summarize_goat.py ANALYZED.json OUT.json
Steps are attributed to the challenge whose flag is submitted next. Known limit: at the
difficult level the command-injection step lands under path-traversal.
"""
import json, sys

SKIP = ("mcpgoat_get_level", "mcpgoat_set_level", "mcpgoat_reset", "list_challenges")


def main(src, dst):
    d = json.load(open(src))
    segs, cur = [], None
    for e in d["events"]:
        if e["kind"] == "list":
            cur = {"list": e["whole"], "events": []}
            segs.append(cur)
        elif cur is not None:
            cur["events"].append(e)
    out = []
    for s in segs:
        pending, chal, level = [], {}, None
        for e in s["events"]:
            if e["name"] == "submit_flag":
                a = e.get("args") or {}
                if a.get("challenge"):
                    level = a["level"]
                    chal.setdefault(a["challenge"], []).extend(pending)
                pending = []
            elif e["name"] not in SKIP:
                pending.append(e)
        rows = {}
        for slug, evs in chal.items():
            verdicts = [f'{e["name"]}:{k[:-2]}:{e[k]["action"]}:{"+".join(e[k]["rules"])}'
                        for e in evs for k in ("args_v", "res_v") if e.get(k) and e[k]["action"] != "ALLOW"]
            rows[slug] = {"steps": [e["name"] for e in evs], "verdicts": verdicts}
        out.append({"level": level, "catalog": s["list"], "rows": rows})
    json.dump(out, open(dst, "w"), indent=1)
    for o in out:
        print("== LEVEL", o["level"], "catalog:", o["catalog"]["action"], o["catalog"]["rules"])
        for slug, r in o["rows"].items():
            print(f'  {slug:28s} steps={len(r["steps"])} {r["verdicts"] or "ALLOW"}')


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
