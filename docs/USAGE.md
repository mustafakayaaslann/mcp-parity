# Using mcp-parity

The full quickstart, the commands for each transport, and what to know before you rely on it. All options: `mcp-parity <command> --help` and [mcp-parity.example.toml](../mcp-parity.example.toml). More commands: [THREAT_MODEL.md](THREAT_MODEL.md#appendix-b-operator-reference).

## Quickstart (Windows 11, Python 3.12, PowerShell)

Install the released package from PyPI:

```powershell
pip install mcp-parity
mcp-parity --help
```

Or work from a clone:

```powershell
git clone https://github.com/mustafakayaaslann/mcp-parity
cd mcp-parity
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
$env:PYTHONUTF8 = "1"
pip install -e .
mcp-parity --help
```

Pin a stdio server, then run it through the wrapper:

```powershell
mcp-parity pin --stdio --server-id local-srv --lockfile "$PWD\mcp-parity.lock.json" -- python -m my_mcp_server
mcp-parity wrap --server-id local-srv --lockfile "$PWD\mcp-parity.lock.json" -- python -m my_mcp_server
```

Pin and proxy a Streamable HTTP server:

```powershell
mcp-parity pin --server-id remote-srv --lockfile "$PWD\mcp-parity.lock.json" https://mcp.example.com/mcp
mcp-parity proxy --upstream https://mcp.example.com/mcp --listen 127.0.0.1:8787 --server-id remote-srv --lockfile "$PWD\mcp-parity.lock.json"
```

Wrap the servers in an existing client config (a `.bak` backup is written first):

```powershell
mcp-parity config-guard --dry-run claude_desktop_config.json
mcp-parity config-guard --pin --per-server-lockfile --lockfile "$PWD\mcp-parity.lock.json" claude_desktop_config.json
```

Verify a lockfile and the audit chain:

```powershell
mcp-parity verify --lockfile-only --lockfile "$PWD\mcp-parity.lock.json" --require-lock-key --min-generation 1
mcp-parity audit --log-path mcp-parity-audit.jsonl --verify-chain
```

For anything beyond a local experiment, set operator keys of at least 32 bytes so the lockfile and audit log are not signed with a key file any local process can read:

```powershell
$env:MCP_PARITY_LOCK_KEY  = "<at least 32 random bytes>"
$env:MCP_PARITY_AUDIT_KEY = "<a different 32+ byte secret>"
```

See `mcp-parity <command> --help` and [mcp-parity.example.toml](https://github.com/mustafakayaaslann/mcp-parity/blob/main/mcp-parity.example.toml) for all options.

## Threat model in short

The full threat model, the enforcement details and the external dataset measurements are in [docs/THREAT_MODEL.md](https://github.com/mustafakayaaslann/mcp-parity/blob/main/docs/THREAT_MODEL.md).

- **In scope:** a malicious or compromised MCP server, poisoned tool output, schema changes after pinning, cross-server name collisions, secret exfiltration through tool traffic, and network attackers against the HTTP proxy.
- **Out of scope:** an attacker running as the same OS user. Such a process can read the local key file, edit the client config, or roll back state. Use operator keys from the environment and ship audit logs to an external system if this matters to you.
- **Without inbound auth** (`require_inbound_auth = false`) the HTTP proxy assumes a single local user. Do not expose it on a shared network.
- **Server-initiated sampling** (`sampling/createMessage`) is blocked by default. Servers listed in `[sanitizer] allow_sampling_servers` lose method-level sampling blocking (leaving only best-effort `params` content checks) and should only be trusted servers.
- An MCP server runs with your user's permissions. mcp-parity controls what passes through the protocol (including blocking standalone UTS #39 mixed-script tool names by default, configurable via `[schema_lock] allow_mixed_script_tool_names`); it is not a sandbox for what the server does on your disk or network, so code-only rug-pulls with unchanged schemas (`a2`) and plain-prose poisoning without trigger syntax (`b2`/`c2b`) remain out of reach.
