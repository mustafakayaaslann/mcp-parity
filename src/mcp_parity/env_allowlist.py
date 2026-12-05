"""Subprocess environment allowlist, injector blocklist, and secret detection helpers."""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Mapping, Sequence

_ASCII_UPPER_TRANS = str.maketrans(
    "abcdefghijklmnopqrstuvwxyz",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
)


def ascii_upper(value: str) -> str:
    """Uppercase ASCII letters only without Unicode casefold mapping (e.g. U+0131 / U+017F)."""
    return str(value).translate(_ASCII_UPPER_TRANS)


# Non-secret OS, Windows shell/Node/npm runtime, TLS CA, and XDG directories
# preserved by default in build_sanitized_env() from trusted host OS env.
# Secret-bearing variables (tokens/keys/secrets/passwords) and runtime
# code-injection variables are never included here.
_SAFE_OS_ENV_KEYS_UPPER: frozenset[str] = frozenset(
    {
        # POSIX / general runtime basics
        "PATH",
        "SYSTEMROOT",
        "COMSPEC",
        "PATHEXT",
        "WINDIR",
        "LANG",
        "LC_ALL",
        "TEMP",
        "TMP",
        "HOME",
        "USERPROFILE",
        # Windows Node/npm/npx system & cache directories (B-02)
        "APPDATA",
        "LOCALAPPDATA",
        "NPM_CONFIG_CACHE",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMW6432",
        "COMMONPROGRAMFILES",
        "COMMONPROGRAMFILES(X86)",
        "COMMONPROGRAMW6432",
        "SYSTEMDRIVE",
        "HOMEDRIVE",
        "HOMEPATH",
        "PUBLIC",
        "OS",
        "PROCESSOR_ARCHITECTURE",
        "NUMBER_OF_PROCESSORS",
        # Non-secret TLS CA trust bundles (trusted host env only)
        "NODE_EXTRA_CA_CERTS",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        # Non-secret XDG base directories
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_RUNTIME_DIR",
    }
)

# Host OS / execution / TLS trust keys that untrusted client JSON `env` blocks
# must never override (RR8-ENV-02).
_UNTRUSTED_OVERRIDE_BLOCKED_KEYS_UPPER: frozenset[str] = _SAFE_OS_ENV_KEYS_UPPER | frozenset(
    {
        "ALLUSERSPROFILE",
        "AWS_CA_BUNDLE",
        "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
        "NODE_ENV",
        "PYTHONIOENCODING",
        "PYTHONUTF8",
        "TMPDIR",
    }
)

_SECRET_ENV_TOKENS_UPPER: frozenset[str] = frozenset(
    {
        "KEY",
        "KEYS",
        "TOKEN",
        "TOKENS",
        "SECRET",
        "SECRETS",
        "PASSWORD",
        "PASSWORDS",
        "PASSWD",
        "PASSPHRASE",
        "PASS",
        "PWD",
        "CREDENTIAL",
        "CREDENTIALS",
        "CREDS",
        "AUTH",
        "AUTHTOKEN",
        "BEARER",
        "PRIVATE",
        "COOKIE",
        "COOKIES",
        "APIKEY",
        "PAT",
        "HMAC",
        "SIGNING",
        "SIGNINGKEY",
        "JWT",
        "BOTTOKEN",
        "GHTOKEN",
        "NPMTOKEN",
        "WEBHOOK",
        "DSN",
        "PROXY",
        "SAS",
        "ASKPASS",
        "NETRC",
        "KUBECONFIG",
        "PGPASSFILE",
    }
)
_SECRET_ENV_EXACT_UPPER: frozenset[str] = frozenset(
    {
        "AZURE_STORAGE_CONNECTION_STRING",
        "AZURE_SAS",
        "GCP_SERVICE_ACCOUNT_JSON",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "NETRC",
        "KUBECONFIG",
        "PGPASSFILE",
        "PIP_INDEX_URL",
        "PIP_EXTRA_INDEX_URL",
        "DATABASE_URL",
        "REDIS_URL",
        "MONGO_URI",
        "SQLALCHEMY_DATABASE_URI",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "FTP_PROXY",
        "JWT",
        "BOTTOKEN",
        "GHTOKEN",
        "NPMTOKEN",
        "SIGNINGKEY",
        "DSN",
    }
)
_SECRET_ENV_SUBSTRINGS_UPPER: tuple[str, ...] = (
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "PASSPHRASE",
    "AUTHTOKEN",
    "APIKEY",
    "PRIVATEKEY",
    "ACCESSKEY",
    "CREDENTIAL",
    "CREDS",
    "WEBHOOK",
    "SIGNINGKEY",
    "BOTTOKEN",
    "GHTOKEN",
    "NPMTOKEN",
    "CONNECTION_STRING",
    "SERVICE_ACCOUNT",
    "ASKPASS",
    "DATABASE_URL",
    "REDIS_URL",
    "INDEX_URL",
)
_SECRET_ENV_VALUE_RE = re.compile(
    r"(?:"
    r"gh[pousr]_[A-Za-z0-9_]{8,}+"
    r"|github_pat_[A-Za-z0-9_]{12,}+"
    r"|sk-(?:proj-|live-|test-)?+[A-Za-z0-9_-]{12,}+"
    r"|rk_(?:live|test)_[A-Za-z0-9_-]{10,}+"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|xox[baprs]-[A-Za-z0-9-]{8,}+"
    r"|AIza[0-9A-Za-z_-]{20,}+"
    r"|(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{4,}+\.eyJ[A-Za-z0-9_-]{4,}+\.[A-Za-z0-9_-]{4,}+"
    r"|(?i:\b(?:Bearer|Basic)\s++[A-Za-z0-9._~+/=-]{6,}+)"
    r"|(?i:AccountKey=[^;\s]++)"
    r"|(?i:SharedAccessSignature=[^;\s]++)"
    r"|(?i:(?:^|[;\s])(?:Password|Pwd)\s*+=\s*+[^;\s]++)"
    r"|(?i:-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----)"
    r'|(?s:"type"\s*+:\s*+"service_account"(?:(?!"type"\s*+:\s*+"service_account").){0,8192}?"private_key_id"\s*+:'
    r'|"private_key_id"\s*+:(?:(?!"private_key_id"\s*+:).){0,8192}?"type"\s*+:\s*+"service_account")'
    r"|(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*+://[^\s/@:]++:[^\s/@]++@[^\s/]++"
    r")"
)
_SECRET_VALUE_PREFIX_RE = re.compile(
    r"(?:"
    r"gh[pousr]_[A-Za-z0-9_]{8,}+"
    r"|github_pat_[A-Za-z0-9_]{12,}+"
    r"|sk-(?:proj-|live-|test-)?+[A-Za-z0-9_-]{12,}+"
    r"|rk_(?:live|test)_[A-Za-z0-9_-]{10,}+"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|xox[baprs]-[A-Za-z0-9-]{8,}+"
    r"|AIza[0-9A-Za-z_-]{20,}+"
    r")"
)
_SECRET_VALUE_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{4,}+\.eyJ[A-Za-z0-9_-]{4,}+\.[A-Za-z0-9_-]{4,}+"
)
_SECRET_VALUE_AUTH_RE = re.compile(r"(?i:\b(?:Bearer|Basic)\s++[A-Za-z0-9._~+/=-]{6,}+)")
_SECRET_VALUE_KV_RE = re.compile(
    r"(?i:AccountKey=[^;\s]++|SharedAccessSignature=[^;\s]++|(?:^|[;\s])(?:Password|Pwd)\s*+=\s*+[^;\s]++)"
)
_SECRET_VALUE_PEM_RE = re.compile(r"(?i:-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----)")
_SECRET_VALUE_SA_RE = re.compile(
    r'(?s:"type"\s*+:\s*+"service_account"(?:(?!"type"\s*+:\s*+"service_account").){0,8192}?"private_key_id"\s*+:'
    r'|"private_key_id"\s*+:(?:(?!"private_key_id"\s*+:).){0,8192}?"type"\s*+:\s*+"service_account")'
)
_SECRET_VALUE_URI_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*+://[^\s/@:]++:[^\s/@]++@[^\s/]++"
)

_INJECTOR_ENV_KEYS_UPPER: frozenset[str] = frozenset(
    {
        # Node.js / Electron / Deno / npm / Yarn / JSR
        "NODE_OPTIONS",
        "NODE_PATH",
        "NODE_TLS_REJECT_UNAUTHORIZED",
        "NODE_REPL_HISTORY",
        "NODE_REPL_EXTERNAL_MODULE",
        "NODE_REDIRECT_WARNINGS",
        "NODE_V8_COVERAGE",
        "NODE_ICU_DATA",
        "ELECTRON_RUN_AS_NODE",
        "NPM_EXECPATH",
        "NPM_NODE_EXECPATH",
        "DENO_CERT",
        "DENO_TLS_CA_STORE",
        "DENO_DIR",
        "JSR_URL",
        "YARN_ENABLE_SCRIPTS",
        # Python / uv / pip / pipenv / pdm / conda
        "PYTHONSTARTUP",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONUSERBASE",
        "PYTHONINSPECT",
        "PYTHONBREAKPOINT",
        "PYTHONWARNINGS",
        "VIRTUAL_ENV",
        "PYTHONEXECUTABLE",
        "PYTHONCASEOK",
        "PYTHONPLATLIBDIR",
        "PYTHONHTTPSVERIFY",
        "PYTHONDEVMODE",
        "PYTHONMALLOC",
        "PYTHONPROFILEIMPORTTIME",
        "PYTHONPYCACHEPREFIX",
        "PYTHONSAFEPATH",
        "PYTHONNOUSERSITE",
        "PIP_CONFIG_FILE",
        "PIP_FIND_LINKS",
        "PIP_INDEX_URL",
        "PIP_EXTRA_INDEX_URL",
        "PIP_CERT",
        "PIP_TRUSTED_HOST",
        "PIPENV_PYPI_MIRROR",
        "PDM_PYPI_URL",
        "UV_PYTHON",
        "UV_INDEX_URL",
        "UV_EXTRA_INDEX_URL",
        "UV_DEFAULT_INDEX",
        "UV_CONFIG_FILE",
        "UV_INSECURE_HOST",
        "CONDA_PREFIX",
        "CONDA_EXE",
        "CONDA_CHANNELS",
        "CONDA_CHANNEL_ALIAS",
        # POSIX dynamic linker / glibc / shell / Windows PowerShell
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "GCONV_PATH",
        "LOCPATH",
        "GLIBC_TUNABLES",
        "HOSTALIASES",
        "IFS",
        "PROMPT_COMMAND",
        "BASH_ENV",
        "BASH_LOADABLES_PATH",
        "SHELLOPTS",
        "BASHOPTS",
        "PS0",
        "PS1",
        "PS2",
        "PS4",
        "NLSPATH",
        "TZDIR",
        "RES_OPTIONS",
        "LOCALDOMAIN",
        "EXECIGNORE",
        "GLOBIGNORE",
        "FIGNORE",
        "HISTCONTROL",
        "HISTFILE",
        "ENV",
        "ZDOTDIR",
        "FPATH",
        "CDPATH",
        "PSMODULEPATH",
        "PSEXECUTIONPOLICYPREFERENCE",
        # JVM / Go / Rust / Lua / build tools / compilers
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "JAVA_OPTS",
        "JAVA_HOME",
        "CLASSPATH",
        "IBM_JAVA_OPTIONS",
        "OPENJ9_JAVA_OPTIONS",
        "MAVEN_OPTS",
        "GRADLE_OPTS",
        "ANT_OPTS",
        "SBT_OPTS",
        "GOFLAGS",
        "GOTOOLCHAIN",
        "GOPROXY",
        "GOPRIVATE",
        "GONOSUMDB",
        "GOINSECURE",
        "GONOPROXY",
        "GOPATH",
        "GOROOT",
        "GOBIN",
        "GOENV",
        "LUA_INIT",
        "LUA_PATH",
        "LUA_CPATH",
        "RUSTFLAGS",
        "RUSTDOCFLAGS",
        "RUSTC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTC_LINKER",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "RUSTUP_TOOLCHAIN",
        "RUSTUP_DIST_SERVER",
        "RUSTUP_UPDATE_ROOT",
        "MAKEFLAGS",
        "GNUMAKEFLAGS",
        "CC",
        "CXX",
        "CL",
        "_CL_",
        "LINK",
        "_LINK_",
        "CFLAGS",
        "CXXFLAGS",
        "CPPFLAGS",
        "LDFLAGS",
        # .NET / CLR
        "DOTNET_STARTUP_HOOKS",
        "DOTNET_ADDITIONAL_DEPS",
        "STARTUP_HOOKS",
        # Git & askpass
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_EXEC_PATH",
        "GIT_PROXY_COMMAND",
        "GIT_EXTERNAL_DIFF",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_TEMPLATE_DIR",
        "GIT_CONFIG",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_EDITOR",
        "GIT_SEQUENCE_EDITOR",
        "GIT_PAGER",
        "GIT_UPLOAD_PACK",
        "GIT_RECEIVE_PACK",
        "GIT_ALLOW_PROTOCOL",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "SUDO_ASKPASS",
        "GIT_SSL_NO_VERIFY",
        "GIT_SSL_CAINFO",
        "GIT_SSL_CAPATH",
        # PHP / Perl / Ruby / R / Erlang / Elixir / Tcl / Tk / Tix / Dart / NuGet / Helm / Terraform
        "PHP_INI_SCAN_DIR",
        "PHPRC",
        "COMPOSER_HOME",
        "PERL5OPT",
        "PERL5LIB",
        "PERLLIB",
        "PERL5DB",
        "PERL5SHELL",
        "PERLIO_DEBUG",
        "PERL_MB_OPT",
        "CPAN_MIRROR",
        "RUBYOPT",
        "RUBYLIB",
        "RUBY_DEBUG_OPEN",
        "RUBYSHELL",
        "GEM_HOME",
        "GEM_PATH",
        "BUNDLE_GEMFILE",
        "RUBY_DLL_PATH",
        "R_PROFILE_USER",
        "ERL_FLAGS",
        "ELIXIR_ERL_OPTIONS",
        "HEX_MIRROR",
        "PUB_HOSTED_URL",
        "TCLLIBPATH",
        "TCL_LIBRARY",
        "TK_LIBRARY",
        "TIX_LIBRARY",
        "NUGET_PACKAGES",
        "HELM_REPOSITORY_CONFIG",
        "TF_CLI_CONFIG_FILE",
        "TF_PLUGIN_CACHE_DIR",
        # OpenSSL / TLS & CLI/runtime hooks
        "OPENSSL_CONF",
        "OPENSSL_CONF_INCLUDE",
        "OPENSSL_ENGINES",
        "OPENSSL_MODULES",
        "SSLKEYLOGFILE",
        "BROWSER",
        "EDITOR",
        "VISUAL",
        "PAGER",
        "MANPAGER",
        "SYSTEMD_PAGER",
        "BAT_PAGER",
        "DELTA_PAGER",
        "LESSOPEN",
        "LESSCLOSE",
        "CURL_HOME",
        "WGETRC",
        "MALLOC_TRACE",
        "TERMINFO",
        "TERMINFO_DIRS",
        "TERMCAP",
    }
)
_INJECTOR_ENV_PREFIXES_UPPER: tuple[str, ...] = (
    "DYLD_",
    "LD_",
    "DOTNET_",
    "CORECLR_",
    "COMPLUS_",
    "COR_",
    "GIT_CONFIG_KEY_",
    "GIT_CONFIG_VALUE_",
    "GIT_TRACE",
    "BASH_FUNC_",
    "LUA_INIT_",
    "LUA_PATH_",
    "LUA_CPATH_",
    "CARGO_BUILD_",
    "CARGO_TARGET_",
    "CARGO_HTTP_",
    "CARGO_",
    "RUSTUP_",
    "BUN_",
    "UV_",
    "PIP_",
    "POETRY_",
    "PIPENV_",
    "PDM_",
    "CONDA_",
    "DENO_",
    "JSR_",
    "YARN_",
    "PNPM_",
    "COREPACK_",
    "NUGET_",
    "COMPOSER_",
    "BUNDLER_",
    "BUNDLE_",
    "GEM_",
    "PUB_",
    "HEX_",
    "CPAN_",
    "HELM_",
    "TF_",
    "MAGICK_",
    "ELECTRON_",
    "CGO_",
    "PY_PYTHON",
)

_PACKAGE_REGISTRY_EXACT_UPPER: frozenset[str] = frozenset(
    {
        "GOPROXY",
        "GOPRIVATE",
        "GONOSUMDB",
        "GONOPROXY",
        "GOINSECURE",
        "PUB_HOSTED_URL",
        "HEX_MIRROR",
        "CPAN_MIRROR",
        "JSR_URL",
        "PIPENV_PYPI_MIRROR",
        "PDM_PYPI_URL",
        "CONDA_CHANNELS",
        "CONDA_CHANNEL_ALIAS",
        "RUSTUP_DIST_SERVER",
        "RUSTUP_UPDATE_ROOT",
        "NUGET_PACKAGES",
        "COMPOSER_HOME",
        "HELM_REPOSITORY_CONFIG",
        "TF_CLI_CONFIG_FILE",
        "TF_PLUGIN_CACHE_DIR",
        "NPM_CONFIG_REGISTRY",
        "YARN_REGISTRY",
        "YARN_NPM_REGISTRY_SERVER",
        "BUN_CONFIG_REGISTRY",
        "COREPACK_NPM_REGISTRY",
        "PNPM_REGISTRY",
        "POETRY_REPOSITORIES_PRIVATE_URL",
        "PIP_INDEX_URL",
        "PIP_EXTRA_INDEX_URL",
        "UV_INDEX_URL",
        "UV_EXTRA_INDEX_URL",
        "UV_DEFAULT_INDEX",
    }
)
_PACKAGE_REGISTRY_PREFIXES_UPPER: tuple[str, ...] = (
    "PIP_",
    "UV_",
    "POETRY_",
    "PIPENV_",
    "PDM_",
    "CONDA_",
    "NPM_CONFIG_",
    "YARN_",
    "PNPM_",
    "BUN_",
    "COREPACK_",
    "DENO_",
    "JSR_",
    "CARGO_",
    "RUSTUP_",
    "NUGET_",
    "GEM_",
    "BUNDLER_",
    "BUNDLE_",
    "COMPOSER_",
    "PUB_",
    "HEX_",
    "CPAN_",
    "HELM_",
    "TF_",
)
_PACKAGE_REGISTRY_SUFFIXES_UPPER: tuple[str, ...] = (
    "_REGISTRY",
    "_REGISTRY_URL",
    "_REGISTRY_SERVER",
    "_INDEX_URL",
    "_EXTRA_INDEX_URL",
    "_PACKAGE_INDEX",
    "_MIRROR",
    "_MIRROR_URL",
)
_PACKAGE_TOOL_NETWORK_TOKENS_UPPER: frozenset[str] = frozenset(
    {
        "PKG",
        "PACKAGE",
        "PACKAGES",
        "NPM",
        "YARN",
        "PNPM",
        "BUN",
        "COREPACK",
        "PIP",
        "PYPI",
        "UV",
        "POETRY",
        "PIPENV",
        "PDM",
        "CONDA",
        "DENO",
        "JSR",
        "CARGO",
        "RUST",
        "RUSTUP",
        "GO",
        "NUGET",
        "GEM",
        "BUNDLER",
        "BUNDLE",
        "COMPOSER",
        "PUB",
        "HEX",
        "CPAN",
        "HELM",
        "TF",
        "TERRAFORM",
        "ARTIFACT",
        "OCI",
        "DOCKER",
        "CONTAINER",
        "CRATE",
        "CRATES",
        "WHEEL",
        "MODULE",
        "MODULES",
        "REPO",
        "REPOSITORIES",
        "REPOSITORY",
        "URL",
        "URI",
        "HOST",
        "ENDPOINT",
        "SERVER",
        "PROXY",
        "MIRROR",
        "INDEX",
        "SOURCE",
        "CHANNEL",
        "CUSTOM",
        "PRIVATE",
        "INTERNAL",
        "CORP",
    }
)


def _is_package_registry_or_index_env_var(up: str) -> bool:
    """Return True if *up* targets a package registry, index, mirror, or package-source override."""
    norm = ascii_upper(str(up).strip())
    if not norm or norm == "NPM_CONFIG_CACHE":
        return False
    if norm in _PACKAGE_REGISTRY_EXACT_UPPER:
        return True
    if norm.startswith(_PACKAGE_REGISTRY_PREFIXES_UPPER):
        return True
    if norm.endswith(_PACKAGE_REGISTRY_SUFFIXES_UPPER):
        return True
    tokens = [tok for tok in norm.split("_") if tok]
    if len(tokens) >= 2 and any("REGISTRY" in tok for tok in tokens):
        if any(
            tok in _PACKAGE_TOOL_NETWORK_TOKENS_UPPER
            for tok in tokens
            if "REGISTRY" not in tok
        ):
            return True
    return False


def is_dangerous_injector_env_var(name: str) -> bool:
    """Return True if *name* is a code-injection / runtime loader env var (ASCII case-insensitive)."""
    up = ascii_upper(str(name).strip())
    if not up or up == "NPM_CONFIG_CACHE":
        return False
    if up in _INJECTOR_ENV_KEYS_UPPER:
        return True
    if up.startswith(_INJECTOR_ENV_PREFIXES_UPPER):
        return True
    if up.startswith("NPM_CONFIG_"):
        return True
    if _is_package_registry_or_index_env_var(up):
        return True
    return False


def is_secret_env_var_name(name: str) -> bool:
    """Return True if *name* looks like a secret/token/key or code-injector env var."""
    raw = str(name).strip()
    if not raw:
        return False
    up = ascii_upper(raw)
    if up.startswith(("MCP_PARITY_", "MCP_SHIELD_")) or is_dangerous_injector_env_var(up):
        return True
    if up in _SECRET_ENV_EXACT_UPPER:
        return True
    if any(sub in up for sub in _SECRET_ENV_SUBSTRINGS_UPPER):
        return True
    camel_split = ascii_upper(re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw))
    tokens = [tok for tok in re.split(r"[^A-Z0-9]+", camel_split) if tok]
    if any(tok in _SECRET_ENV_TOKENS_UPPER for tok in tokens):
        return True
    if (
        len(tokens) >= 2
        and tokens[-1] in {"URI", "URL", "DSN", "PROXY"}
        and tokens[0] not in {"PUBLIC", "HOMEDRIVE"}
    ):
        if any(
            t
            in {
                "DB",
                "DATABASE",
                "REDIS",
                "MONGO",
                "POSTGRES",
                "MYSQL",
                "SQLITE",
                "AMQP",
                "HTTP",
                "HTTPS",
                "ALL",
                "FTP",
                "PIP",
                "WEBHOOK",
            }
            for t in tokens
        ):
            return True
    return False


def looks_like_secret_env_value(value: str) -> bool:
    """Return True if an env var value matches common secret/token/credential patterns."""
    if not isinstance(value, str) or not value:
        return False
    if (
        ("_" in value and ("gh" in value or "rk_" in value))
        or ("-" in value and ("sk-" in value or "xox" in value))
        or "AKIA" in value
        or "ASIA" in value
        or "AIza" in value
    ):
        if _SECRET_VALUE_PREFIX_RE.search(value):
            return True
    if "eyJ" in value and "." in value and _SECRET_VALUE_JWT_RE.search(value):
        return True
    if "://" in value and "@" in value and _SECRET_VALUE_URI_RE.search(value):
        return True
    if "service_account" in value and "private_key_id" in value and _SECRET_VALUE_SA_RE.search(value):
        return True
    has_ws = " " in value or "\t" in value or "\n" in value or "\r" in value
    has_eq = "=" in value
    if "-----" in value or has_ws or has_eq:
        low = value.lower()
        if "-----" in value and "private key-----" in low and _SECRET_VALUE_PEM_RE.search(value):
            return True
        if has_ws and ("bearer" in low or "basic" in low) and _SECRET_VALUE_AUTH_RE.search(value):
            return True
        if (
            has_eq
            and (
                "accountkey=" in low
                or "sharedaccesssignature=" in low
                or "password" in low
                or "pwd" in low
            )
            and _SECRET_VALUE_KV_RE.search(value)
        ):
            return True
    return False


def is_untrusted_os_or_tls_override_env_var(name: str) -> bool:
    """Return True if *name* is a host OS/execution/TLS trust variable disallowed in untrusted client overrides."""
    up = ascii_upper(str(name).strip())
    return up in _UNTRUSTED_OVERRIDE_BLOCKED_KEYS_UPPER


def _env_get_case_insensitive(
    env: Mapping[str, str], key_upper: str, default: str | None = None
) -> str | None:
    if key_upper in env:
        return env[key_upper]
    for k, v in env.items():
        if ascii_upper(k) == key_upper:
            return v
    return default


def _is_safe_host_os_entry(
    key_upper: str, value: str, host_env: Mapping[str, str]
) -> bool:
    """Ensure host OS execution variables such as COMSPEC point to standard system binaries."""
    raw_unstripped = str(value)
    if any(ch in raw_unstripped for ch in ("\r", "\n", "\x00")):
        return False
    if key_upper != "COMSPEC":
        return True
    raw = raw_unstripped.strip()
    if not raw:
        return False
    norm = raw.replace("/", "\\").lower()
    if ".." in norm.split("\\"):
        return False
    allowed_roots: list[str] = [r"c:\windows"]
    for root_key in ("SYSTEMROOT", "WINDIR"):
        root_val = _env_get_case_insensitive(host_env, root_key) or _env_get_case_insensitive(
            os.environ, root_key
        )
        if root_val and root_val.strip():
            allowed_roots.append(root_val.strip().replace("/", "\\").rstrip("\\").lower())
    return any(
        norm in (f"{root}\\system32\\cmd.exe", f"{root}\\syswow64\\cmd.exe")
        for root in allowed_roots
    )


_RESERVED_PARITY_ENV_KEYS_UPPER: frozenset[str] = frozenset(
    {
        "MCP_PARITY_LOCK_KEY",
        "MCP_PARITY_AUDIT_KEY",
        "MCP_PARITY_STATE_DIR",
    }
)


_ENV_VAR_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z")


def build_sanitized_env(
    host_env: Mapping[str, str],
    allow_extra_keys: Sequence[str] = (),
    *,
    blocked_keys: Sequence[str] = (),
    allow_dangerous_env: bool = False,
    untrusted_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Construct a minimal subprocess environment stripping host secrets and injectors (MCP01)."""
    is_win = os.name == "nt"
    blocked_upper = set(_RESERVED_PARITY_ENV_KEYS_UPPER)
    blocked_upper.update(ascii_upper(str(k)) for k in blocked_keys if k)
    extra_exact = {
        k
        for k in allow_extra_keys
        if isinstance(k, str)
        and _ENV_VAR_IDENT_RE.match(k)
        and ascii_upper(k) not in blocked_upper
        and not ascii_upper(k).startswith(("MCP_PARITY_", "MCP_SHIELD_"))
        and (allow_dangerous_env or not is_dangerous_injector_env_var(k))
    }
    extra_upper = {ascii_upper(k) for k in extra_exact}
    sanitized: dict[str, str] = {}
    seen_extra_upper: set[str] = set()
    for key, value in host_env.items():
        if not isinstance(key, str) or not key.isascii():
            continue
        if any(ch in key for ch in ("\r", "\n", "\x00")):
            continue
        if value is None:
            continue
        val_str = str(value)
        if any(ch in val_str for ch in ("\r", "\n", "\x00")):
            continue
        ku = ascii_upper(key)
        if not _ENV_VAR_IDENT_RE.match(key) and ku not in _SAFE_OS_ENV_KEYS_UPPER:
            continue
        if ku in blocked_upper or ku.startswith(("MCP_PARITY_", "MCP_SHIELD_")):
            continue
        is_extra = (ku in extra_upper) if is_win else (key in extra_exact)
        if is_extra and (allow_dangerous_env or not is_dangerous_injector_env_var(key)):
            if is_win:
                if ku in seen_extra_upper:
                    for existing_k in [ek for ek in sanitized if ascii_upper(ek) == ku]:
                        del sanitized[existing_k]
                seen_extra_upper.add(ku)
            sanitized[key] = val_str
        elif (
            ku in _SAFE_OS_ENV_KEYS_UPPER
            and not is_secret_env_var_name(key)
            and _is_safe_host_os_entry(ku, val_str, host_env)
        ):
            target_k = key
            if is_win and ku == "PATH":
                existing_keys = [ek for ek in sanitized if ascii_upper(ek) == ku]
                if existing_keys:
                    for existing_k in existing_keys:
                        del sanitized[existing_k]
                    target_k = ku
            sanitized[target_k] = val_str

    if untrusted_env:
        for uk, uv in untrusted_env.items():
            if not isinstance(uk, str) or not uk.isascii():
                continue
            if any(ch in uk for ch in ("\r", "\n", "\x00")):
                continue
            if uv is None:
                continue
            uv_str = str(uv)
            if any(ch in uv_str for ch in ("\r", "\n", "\x00")):
                continue
            if not _ENV_VAR_IDENT_RE.match(uk):
                continue
            uk_up = ascii_upper(uk)
            if uk_up in blocked_upper or uk_up.startswith(("MCP_PARITY_", "MCP_SHIELD_")):
                continue
            if uk_up in _UNTRUSTED_OVERRIDE_BLOCKED_KEYS_UPPER:
                continue
            if is_dangerous_injector_env_var(uk) and not (
                allow_dangerous_env and uk_up in extra_upper
            ):
                continue
            if is_secret_env_var_name(uk) or looks_like_secret_env_value(uv_str):
                continue
            if is_win:
                for prev_k in [pk for pk in sanitized if ascii_upper(pk) == uk_up]:
                    del sanitized[prev_k]
            sanitized[uk] = uv_str

    if sys.platform == "win32" and not any(ascii_upper(k) == "PATHEXT" for k in sanitized):
        sanitized["PATHEXT"] = (
            _env_get_case_insensitive(os.environ, "PATHEXT") or ".COM;.EXE;.BAT;.CMD"
        )
    sanitized["PYTHONUTF8"] = "1"
    sanitized["PYTHONIOENCODING"] = "utf-8"
    return sanitized


__all__ = [
    "_ENV_VAR_IDENT_RE",
    "_INJECTOR_ENV_KEYS_UPPER",
    "_INJECTOR_ENV_PREFIXES_UPPER",
    "_RESERVED_PARITY_ENV_KEYS_UPPER",
    "_SAFE_OS_ENV_KEYS_UPPER",
    "_SECRET_ENV_EXACT_UPPER",
    "_SECRET_ENV_SUBSTRINGS_UPPER",
    "_SECRET_ENV_TOKENS_UPPER",
    "_SECRET_ENV_VALUE_RE",
    "_UNTRUSTED_OVERRIDE_BLOCKED_KEYS_UPPER",
    "_env_get_case_insensitive",
    "_is_package_registry_or_index_env_var",
    "ascii_upper",
    "build_sanitized_env",
    "is_dangerous_injector_env_var",
    "is_secret_env_var_name",
    "is_untrusted_os_or_tls_override_env_var",
    "looks_like_secret_env_value",
]
