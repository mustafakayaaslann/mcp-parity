"""Detect stdio launch commands that fetch a package from a registry without an exact version.

Schema pinning compares tool catalogs; it cannot see a release that changes only code (the
postmark-mcp 1.0.16 backdoor kept the same catalog). A command such as ``npx -y postmark-mcp``
installs whatever the registry serves on each start, so the lockfile alone does not hold the
server still. ``unpinned_package_specs`` returns the package specs in such a command that lack an
exact version. It only parses argv; it never runs or contacts anything.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Callable, Sequence

# npm: name, @scope/name, then "@" + exact semver (prerelease/build allowed).
_NPM_NAME = r"(?:@[a-z0-9][\w.-]{0,213}/)?[a-z0-9][\w.-]{0,213}"
_NPM_EXACT_RE = re.compile(
    rf"^{_NPM_NAME}@v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$", re.IGNORECASE
)
_NPM_NAME_RE = re.compile(rf"^{_NPM_NAME}(?:@.*)?$", re.IGNORECASE)
# Python: name[extras] then "==" / "===" exact version, or uvx's "name@version".
_PY_NAME = r"[A-Za-z0-9][A-Za-z0-9._-]{0,200}(?:\[[A-Za-z0-9._,\s-]{1,200}\])?"
_PY_EXACT_RE = re.compile(rf"^{_PY_NAME}(?:===?|@)\s*v?\d+(?:\.\d+)*(?:[A-Za-z0-9.+!-]*)$")
_PY_NAME_RE = re.compile(rf"^{_PY_NAME}(?:\s*(?:[<>=!~@].*))?$")
_GIT_PINNED_RE = re.compile(r"#[0-9a-f]{40}$|@[0-9a-f]{40}$", re.IGNORECASE)

_NPX_VALUE_OPTS = frozenset(
    {"-p", "--package", "-c", "--call", "--cache", "--registry", "--userconfig", "--prefix", "-w", "--workspace"}
)
_UV_VALUE_OPTS = frozenset(
    {
        "--from", "--with", "--with-editable", "--with-requirements", "-p", "--python",
        "--index", "--index-url", "--default-index", "--extra-index-url", "-i", "-f",
        "--find-links", "--directory", "--project", "--config-file", "--cache-dir",
        "--python-preference", "--constraints", "-c", "--overrides", "--env-file",
        "--package", "--extra", "--group", "--script",
    }
)
_PIPX_VALUE_OPTS = frozenset({"--spec", "--python", "--pip-args", "--index-url", "-i"})
_DENO_VALUE_OPTS = frozenset({"--config", "-c", "--import-map", "--lock", "--cert", "--location", "--env-file"})
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash"})
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
# A wrapper inside a wrapper (cmd /c sh -c "...") is unwrapped this many times at most.
_MAX_UNWRAP = 4


def _base(cmd: str) -> str:
    name = re.split(r"[\\/]", cmd)[-1].lower()
    for ext in (".cmd", ".exe", ".bat", ".ps1"):
        if name.endswith(ext):
            return name[: -len(ext)]
    return name


def _is_local_or_url(spec: str) -> bool:
    return spec.startswith((".", "/", "~", "file:")) or bool(re.match(r"^[A-Za-z]:[\\/]", spec))


def _remote_ref(spec: str) -> bool:
    return bool(re.match(r"^(?:git\+|github:|gitlab:|bitbucket:|https?://|git://)", spec, re.I))


def _npm_unpinned(spec: str) -> bool:
    if _is_local_or_url(spec):
        return False
    if _remote_ref(spec):
        return _GIT_PINNED_RE.search(spec) is None
    if not _NPM_NAME_RE.match(spec):
        return False
    return _NPM_EXACT_RE.match(spec) is None


def _py_unpinned(spec: str) -> bool:
    spec = spec.strip()
    if _is_local_or_url(spec):
        return False
    if _remote_ref(spec):
        return _GIT_PINNED_RE.search(spec) is None
    if not _PY_NAME_RE.match(spec):
        return False
    if re.search(r"(?:==|@)\s*latest\b", spec, re.I):
        return True
    return _PY_EXACT_RE.match(spec) is None


def _scan_args(
    args: Sequence[str], value_opts: frozenset[str]
) -> tuple[str | None, list[str], dict[str, list[str]]]:
    """First non-option token, the tokens after it, and every value of the options in value_opts."""
    opts: dict[str, list[str]] = {}
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            tail = list(args[i + 1 :])
            return (tail[0] if tail else None), tail[1:], opts
        if tok.startswith("-") and len(tok) > 1:
            if "=" in tok and tok.startswith("--"):
                key, val = tok.split("=", 1)
                opts.setdefault(key, []).append(val)
            elif tok in value_opts and i + 1 < len(args):
                opts.setdefault(tok, []).append(args[i + 1])
                i += 1
            i += 1
            continue
        return tok, list(args[i + 1 :]), opts
    return None, [], opts


def _unwrap(argv: Sequence[str]) -> list[str]:
    """Strip launch wrappers (cmd /c, sh -c, env, node npx-cli.js) down to the real command."""
    cur = list(argv)
    for _ in range(_MAX_UNWRAP):
        if not cur:
            return cur
        exe = _base(cur[0])
        rest = cur[1:]
        if exe == "env":
            while rest and (_ENV_ASSIGN_RE.match(rest[0]) or rest[0] in ("-i", "--ignore-environment")):
                rest = rest[1:]
            cur = rest
            continue
        if exe == "cmd":
            idx = next((k for k, t in enumerate(rest) if t.lower() in ("/c", "/k")), None)
            if idx is None:
                return cur
            tail = rest[idx + 1 :]
            if len(tail) == 1:
                # cmd /c "npx -y pkg": one string, split the way cmd hands it to the program.
                tail = tail[0].strip().strip('"').split()
            cur = tail
            continue
        if exe in _SHELLS:
            idx = next((k for k, t in enumerate(rest) if t == "-c" or (t.startswith("-") and not t.startswith("--") and "c" in t[1:])), None)
            if idx is None or idx + 1 >= len(rest):
                return cur
            try:
                cur = shlex.split(rest[idx + 1])
            except ValueError:
                return cur
            continue
        if exe in ("node", "nodejs") and rest:
            script = _base(rest[0])
            if script in ("npx-cli.js", "npx-cli", "npx.js", "npx"):
                cur = ["npx", *rest[1:]]
                continue
            if script in ("npm-cli.js", "npm-cli", "npm.js", "npm"):
                cur = ["npm", *rest[1:]]
                continue
        return cur
    return cur


def _split_with(values: Sequence[str]) -> list[str]:
    """uv --with takes a comma-separated list and may be repeated."""
    out: list[str] = []
    for val in values:
        out.extend(part.strip() for part in val.split(",") if part.strip())
    return out


def unpinned_package_specs(argv: Sequence[str]) -> list[str]:
    """Package specs in a stdio launch command that a registry resolves without an exact version."""
    argv = _unwrap(argv)
    if not argv:
        return []
    exe = _base(argv[0])
    rest = list(argv[1:])
    kind: str | None = None
    if exe in ("npx", "bunx", "pnpx"):
        kind = "npm"
    elif exe in ("pnpm", "yarn", "bun") and rest[:1] in (["dlx"], ["x"]):
        kind, rest = "npm", rest[1:]
    elif exe == "npm" and rest[:1] in (["exec"], ["x"]):
        kind, rest = "npm", rest[1:]
    elif exe == "uvx":
        kind = "uv"
    elif exe == "uv" and rest[:2] == ["tool", "run"]:
        kind, rest = "uv", rest[2:]
    elif exe == "uv" and rest[:1] == ["run"]:
        kind, rest = "uv-run", rest[1:]
    elif exe == "pipx" and rest[:1] == ["run"]:
        kind, rest = "pipx", rest[1:]
    elif exe == "deno" and rest[:1] in (["run"], ["x"]):
        kind, rest = "deno", rest[1:]
    if kind is None:
        return []

    found: list[str] = []

    def _add(spec: str | None, check: Callable[[str], bool]) -> None:
        if spec is not None and check(spec) and spec not in found:
            found.append(spec)

    if kind == "npm":
        pos, _tail, opts = _scan_args(rest, _NPX_VALUE_OPTS)
        packages = [*opts.get("--package", []), *opts.get("-p", [])]
        if packages:
            # With --package, the positional is the binary to run from those packages.
            for spec in packages:
                _add(spec, _npm_unpinned)
        else:
            _add(pos, _npm_unpinned)
    elif kind in ("uv", "uv-run"):
        pos, _tail, opts = _scan_args(rest, _UV_VALUE_OPTS)
        for spec in _split_with(opts.get("--with", [])):
            _add(spec, _py_unpinned)
        if kind == "uv":
            spec = opts["--from"][0] if opts.get("--from") else pos
            _add(spec, _py_unpinned)
    elif kind == "deno":
        pos, _tail, _opts = _scan_args(rest, _DENO_VALUE_OPTS)
        if pos is not None and pos.lower().startswith(("npm:", "jsr:")):
            _add(pos, lambda spec: _npm_unpinned(spec.split(":", 1)[1]))
    else:
        pos, _tail, opts = _scan_args(rest, _PIPX_VALUE_OPTS)
        spec = opts["--spec"][0] if opts.get("--spec") else pos
        _add(spec, _py_unpinned)
    return found
