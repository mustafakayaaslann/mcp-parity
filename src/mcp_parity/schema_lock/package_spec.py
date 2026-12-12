"""Detect stdio launch commands that fetch a package from a registry without an exact version.

Schema pinning compares tool catalogs; it cannot see a release that changes only code (the
postmark-mcp 1.0.16 backdoor kept the same catalog). A command such as ``npx -y postmark-mcp``
installs whatever the registry serves on each start, so the lockfile alone does not hold the
server still. ``unpinned_package_specs`` returns the package specs in such a command that lack an
exact version. It only parses argv; it never runs or contacts anything.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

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

_NPX_VALUE_OPTS = frozenset({"-p", "--package", "-c", "--call", "--cache", "--registry", "--userconfig"})
_UV_VALUE_OPTS = frozenset(
    {
        "--from", "--with", "--with-editable", "--with-requirements", "-p", "--python",
        "--index", "--index-url", "--default-index", "--extra-index-url", "-i", "-f",
        "--find-links", "--directory", "--project", "--config-file", "--cache-dir",
        "--python-preference", "--constraints", "-c", "--overrides", "--env-file",
    }
)
_PIPX_VALUE_OPTS = frozenset({"--spec", "--python", "--pip-args", "--index-url", "-i"})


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


def _first_positional(args: Sequence[str], value_opts: frozenset[str]) -> tuple[str | None, dict[str, str]]:
    """First non-option token, plus the values of the options in value_opts."""
    opts: dict[str, str] = {}
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            return (args[i + 1] if i + 1 < len(args) else None), opts
        if tok.startswith("-") and len(tok) > 1:
            if "=" in tok and tok.startswith("--"):
                key, val = tok.split("=", 1)
                opts.setdefault(key, val)
            elif tok in value_opts and i + 1 < len(args):
                opts.setdefault(tok, args[i + 1])
                i += 1
            i += 1
            continue
        return tok, opts
    return None, opts


def unpinned_package_specs(argv: Sequence[str]) -> list[str]:
    """Package specs in a stdio launch command that a registry resolves without an exact version."""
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
    elif exe == "pipx" and rest[:1] == ["run"]:
        kind, rest = "pipx", rest[1:]
    if kind is None:
        return []

    found: list[str] = []
    if kind == "npm":
        pos, opts = _first_positional(rest, _NPX_VALUE_OPTS)
        pkg = opts.get("--package") or opts.get("-p")
        spec = pkg if pkg is not None else pos
        if spec is not None and _npm_unpinned(spec):
            found.append(spec)
    elif kind == "uv":
        pos, opts = _first_positional(rest, _UV_VALUE_OPTS)
        spec = opts.get("--from") if opts.get("--from") is not None else pos
        if spec is not None and _py_unpinned(spec):
            found.append(spec)
    else:
        pos, opts = _first_positional(rest, _PIPX_VALUE_OPTS)
        spec = opts.get("--spec") if opts.get("--spec") is not None else pos
        if spec is not None and _py_unpinned(spec):
            found.append(spec)
    return found
