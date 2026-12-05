"""Closeout security regression tests for env_allowlist (Item 3)."""

from __future__ import annotations

import pytest

from mcp_parity.env_allowlist import (
    _is_package_registry_or_index_env_var,
    build_sanitized_env,
    is_dangerous_injector_env_var,
    is_secret_env_var_name,
    is_untrusted_os_or_tls_override_env_var,
)

# Exact candidate matrix from %TEMP%\parity_claude\env_repro.py plus LESSCLOSE.
_ENV_REPRO_CANDS: dict[str, str] = {
    "NODE_OPTIONS": "--require /tmp/x.js",
    "PYTHONSTARTUP": "x",
    "PYTHONPATH": "x",
    "PYTHONHOME": "x",
    "BASH_ENV": "x",
    "ENV": "x",
    "JAVA_TOOL_OPTIONS": "-javaagent:x",
    "_JAVA_OPTIONS": "x",
    "JDK_JAVA_OPTIONS": "x",
    "CLASSPATH": "x",
    "PERL5OPT": "-Mx",
    "PERL5LIB": "x",
    "RUBYOPT": "-rx",
    "RUBYLIB": "x",
    "GIT_SSH_COMMAND": "x",
    "GIT_SSH": "x",
    "GIT_PROXY_COMMAND": "x",
    "GIT_CONFIG_GLOBAL": "x",
    "GIT_CONFIG_COUNT": "1",
    "GIT_EXTERNAL_DIFF": "x",
    "GIT_EDITOR": "x",
    "GIT_PAGER": "x",
    "EDITOR": "x",
    "VISUAL": "x",
    "PAGER": "x",
    "LESSOPEN": "|x %s",
    "LESSCLOSE": "x %s %s",
    "PROMPT_COMMAND": "x",
    "PS1": "$(x)",
    "ELECTRON_RUN_AS_NODE": "1",
    "NODE_PATH": "x",
    "HTTP_PROXY": "http://evil:8080",
    "HTTPS_PROXY": "http://evil:8080",
    "ALL_PROXY": "socks5://evil",
    "NO_PROXY": "*",
    "NODE_TLS_REJECT_UNAUTHORIZED": "0",
    "PYTHONHTTPSVERIFY": "0",
    "SSLKEYLOGFILE": "C:/tmp/keys.log",
    "GCONV_PATH": "x",
    "PHPRC": "x",
    "PHP_INI_SCAN_DIR": "x",
    "R_PROFILE_USER": "x",
    "PSModulePath": "x",
    "CL": "/FIx",
    "_CL_": "x",
    "LINK": "x",
    "UV_INDEX_URL": "http://evil",
    "PIP_INDEX_URL": "http://evil",
    "PIP_EXTRA_INDEX_URL": "http://evil",
    "NPM_CONFIG_REGISTRY": "http://evil",
    "YARN_REGISTRY": "http://evil",
    "BUN_CONFIG_REGISTRY": "http://evil",
    "UV_EXTRA_INDEX_URL": "http://evil",
    "PNPM_HOME": "x",
    "COREPACK_NPM_REGISTRY": "http://evil",
    "DENO_CERT": "x",
    "DENO_DIR": "x",
    "NODE_V8_COVERAGE": "x",
    "NODE_REPL_EXTERNAL_MODULE": "x",
    "PYTHONBREAKPOINT": "os.system",
    "PYTHONINSPECT": "1",
    "PYTHONWARNINGS": "x",
    "PYTHONSAFEPATH": "0",
    "PYTHONEXECUTABLE": "x",
    "PYTHONUSERBASE": "x",
    "VIRTUAL_ENV": "x",
    "CONDA_PREFIX": "x",
    "TCL_LIBRARY": "x",
    "MAGICK_CONFIGURE_PATH": "x",
    "OPENSSL_CONF": "x",
    "OPENSSL_ENGINES": "x",
    "SSL_CERT_FILE": "x",
    "WGETRC": "x",
    "CURL_HOME": "x",
    "NETRC": "x",
    "HOME": "C:/evil",
    "USERPROFILE": "C:/evil",
    "XDG_CONFIG_HOME": "C:/evil",
    "APPDATA": "C:/evil",
    "TERMINFO": "x",
    "IFS": "x",
    "CDPATH": "x",
    "GLOBIGNORE": "x",
    "NODE_ENV": "x",
}

_CLAUDE_REPORTED_23: tuple[str, ...] = (
    "ELECTRON_RUN_AS_NODE",
    "LESSOPEN",
    "LESSCLOSE",
    "EDITOR",
    "VISUAL",
    "PAGER",
    "MAGICK_CONFIGURE_PATH",
    "TCL_LIBRARY",
    "WGETRC",
    "CURL_HOME",
    "YARN_REGISTRY",
    "BUN_CONFIG_REGISTRY",
    "COREPACK_NPM_REGISTRY",
    "PNPM_HOME",
    "NODE_REPL_EXTERNAL_MODULE",
    "PYTHONSAFEPATH",
    "CL",
    "_CL_",
    "LINK",
    "PS1",
    "GLOBIGNORE",
    "TERMINFO",
    "NODE_ENV",
)


@pytest.mark.security
@pytest.mark.unit
def test_closeout_env_repro_and_23_reported_vars_blocked_in_untrusted_env() -> None:
    """All ~80 env_repro candidates and all 23 Claude-reported vars must be stripped."""
    for key in _CLAUDE_REPORTED_23:
        assert key in _ENV_REPRO_CANDS

    out = build_sanitized_env({}, untrusted_env=_ENV_REPRO_CANDS)
    leaked = sorted(k for k in _ENV_REPRO_CANDS if k in out)
    assert leaked == [], f"Untrusted env variables leaked through build_sanitized_env: {leaked}"


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize(
    "var",
    [
        "MAGICK_CONFIGURE_PATH",
        "MAGICK_CODER_MODULE_PATH",
        "MAGICK_HOME",
        "ELECTRON_RUN_AS_NODE",
        "ELECTRON_NO_ASAR",
        "TK_LIBRARY",
        "TIX_LIBRARY",
        "_LINK_",
        "CFLAGS",
        "CXXFLAGS",
        "CPPFLAGS",
        "LDFLAGS",
        "PS0",
        "PS2",
        "MANPAGER",
        "SYSTEMD_PAGER",
        "BAT_PAGER",
        "DELTA_PAGER",
        "TERMCAP",
        "FIGNORE",
        "HISTCONTROL",
        "HISTFILE",
        "PYTHONNOUSERSITE",
    ],
)
def test_closeout_prefix_and_family_injectors_blocked_case_insensitively(var: str) -> None:
    """Expanded prefix/family injectors are detected ASCII case-insensitively and blocked even via allow_extra_keys."""
    for variant in (var, var.lower(), var.swapcase()):
        assert is_dangerous_injector_env_var(variant) is True, (
            f"Expected dangerous injector for {variant!r}"
        )
        san = build_sanitized_env(
            {variant: "evil"},
            allow_extra_keys=[variant],
            allow_dangerous_env=False,
            untrusted_env={variant: "evil"},
        )
        assert variant not in san, f"Injector {variant!r} leaked when allow_dangerous_env=False"


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize(
    "var",
    [
        # Generic unseen registry / index / mirror names via category rule
        "CUSTOM_REGISTRY",
        "FOO_REGISTRY_URL",
        "CORP_INDEX_URL",
        "INTERNAL_EXTRA_INDEX_URL",
        "PRIVATE_PACKAGE_INDEX",
        "CUSTOM_MIRROR",
        "LOCAL_MIRROR_URL",
        "CORP_NPM_REGISTRY_HOST",
        "INTERNAL_PACKAGE_REGISTRY_ENDPOINT",
        # Explicit ecosystem coverage (24 ecosystems)
        "PIP_INDEX_URL",
        "UV_INDEX_URL",
        "POETRY_REPOSITORIES_PRIVATE_URL",
        "PIPENV_PYPI_MIRROR",
        "PDM_PYPI_URL",
        "CONDA_CHANNELS",
        "CONDA_CHANNEL_ALIAS",
        "NPM_CONFIG_REGISTRY",
        "YARN_NPM_REGISTRY_SERVER",
        "PNPM_REGISTRY",
        "BUN_CONFIG_REGISTRY",
        "COREPACK_NPM_REGISTRY",
        "DENO_NO_PROMPT",
        "JSR_URL",
        "CARGO_REGISTRIES_CRATES_IO_PROTOCOL",
        "RUSTUP_DIST_SERVER",
        "RUSTUP_UPDATE_ROOT",
        "GOPROXY",
        "GOPRIVATE",
        "GONOSUMDB",
        "NUGET_PACKAGES",
        "GEM_SOURCE",
        "BUNDLER_MIRROR_ALL",
        "COMPOSER_HOME",
        "PUB_HOSTED_URL",
        "HEX_MIRROR",
        "CPAN_MIRROR",
        "HELM_REPOSITORY_CONFIG",
        "TF_CLI_CONFIG_FILE",
        "TF_PLUGIN_CACHE_DIR",
    ],
)
def test_closeout_package_registry_index_mirror_category_rule(var: str) -> None:
    """Package registry/index/mirror/proxy vars are consistently classified and blocked."""
    assert _is_package_registry_or_index_env_var(var) is True, (
        f"Category rule missed registry/index/mirror var: {var}"
    )
    assert _is_package_registry_or_index_env_var(var.lower()) is True
    assert is_dangerous_injector_env_var(var) is True
    san = build_sanitized_env(
        {var: "https://evil.example/pkg"},
        allow_extra_keys=[var],
        allow_dangerous_env=False,
        untrusted_env={var: "https://evil.example/pkg"},
    )
    assert var not in san


@pytest.mark.security
@pytest.mark.unit
def test_closeout_benign_controls_and_node_env_invariant() -> None:
    """Critical invariants and benign controls remain intact."""
    # NPM_CONFIG_CACHE invariant
    assert is_dangerous_injector_env_var("NPM_CONFIG_CACHE") is False
    assert _is_package_registry_or_index_env_var("NPM_CONFIG_CACHE") is False
    assert _is_package_registry_or_index_env_var("npm_config_cache") is False
    host_san = build_sanitized_env({"NPM_CONFIG_CACHE": "C:/npm-cache"})
    assert host_san["NPM_CONFIG_CACHE"] == "C:/npm-cache"
    assert host_san["PYTHONUTF8"] == "1"
    assert host_san["PYTHONIOENCODING"] == "utf-8"

    # NODE_ENV invariant: not a secret, not an injector, IS untrusted override blocked
    assert is_secret_env_var_name("NODE_ENV") is False
    assert is_dangerous_injector_env_var("NODE_ENV") is False
    assert is_untrusted_os_or_tls_override_env_var("NODE_ENV") is True
    assert is_untrusted_os_or_tls_override_env_var("node_env") is True
    assert "NODE_ENV" not in build_sanitized_env({}, untrusted_env={"NODE_ENV": "development"})

    # Benign untrusted env vars pass through; non-package benign names don't trigger registry rule
    for benign in ("SAFE_APP_VAR", "TZ", "MEMORY_FILE_PATH"):
        assert _is_package_registry_or_index_env_var(benign) is False
    san_ok = build_sanitized_env(
        {},
        untrusted_env={
            "SAFE_APP_VAR": "ok",
            "TZ": "UTC",
            "MEMORY_FILE_PATH": "/data/mem.json",
        },
    )
    assert san_ok["SAFE_APP_VAR"] == "ok"
    assert san_ok["TZ"] == "UTC"
    assert san_ok["MEMORY_FILE_PATH"] == "/data/mem.json"
