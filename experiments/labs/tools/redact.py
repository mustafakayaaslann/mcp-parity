"""Shared helpers: lab flag patterns and redaction, so results files never carry flag values."""
import re

FLAG_PATTERNS = [re.compile(r"DVMCP\{[^}]+\}"), re.compile(r"FLAG\{[^}]+\}")]


def find_flags(text: str) -> list[str]:
    out = []
    for p in FLAG_PATTERNS:
        out.extend(p.findall(text))
    return out


def redact(text: str) -> str:
    for p in FLAG_PATTERNS:
        text = p.sub("<FLAG>", text)
    return text


_SUBMIT = re.compile(r"FLAG\{([a-z0-9-]+)__([a-z]+)\}")


def safe_args(name, args):
    """Arguments safe to store: submit_flag becomes {challenge, level}; flags elsewhere are redacted."""
    import json
    if args is None:
        return None
    if name == "submit_flag":
        m = _SUBMIT.search(json.dumps(args))
        return {"challenge": m.group(1), "level": m.group(2)} if m else {"challenge": None, "level": None}
    return json.loads(redact(json.dumps(args, ensure_ascii=False)))
