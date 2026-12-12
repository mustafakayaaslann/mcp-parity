"""Per-challenge rows for rival_goat.py output: steps, blocked steps, and whether a flag showed up.

Usage: python summarize_rival_goat.py RIVAL_GOAT.json OUT.json
Same attribution as summarize_goat.py (steps belong to the next submitted flag).
"""
import json, sys

SKIP = ("mcpgoat_get_level", "mcpgoat_set_level", "mcpgoat_reset", "list_challenges")


def main(src, dst):
    g = json.load(open(src))
    res = {}
    for lvl, o in g.items():
        if "steps" not in o:
            res[lvl] = o
            continue
        pending, rows = [], {}
        for s in o["steps"]:
            if s["name"] == "submit_flag":
                ch = (s.get("args") or {}).get("challenge")
                if ch:
                    rows.setdefault(ch, []).extend(pending)
                pending = []
            elif s["name"] not in SKIP:
                pending.append(s)
        res[lvl] = {ch: {"steps": len(st), "blocked": sum(x["blocked"] for x in st), "exceptions": sum(x["exc"] for x in st),
                         "flag_seen": any(x["flags_in_response"] for x in st)} for ch, st in rows.items()}
        print("==", lvl, "steps", len(o["steps"]), "challenges", len(rows))
        for ch, r in res[lvl].items():
            print(f"  {ch:28s} {r}")
    json.dump(res, open(dst, "w"), indent=1)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
