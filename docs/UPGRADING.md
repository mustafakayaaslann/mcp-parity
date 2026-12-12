# Upgrading mcp-parity

Only the latest `0.2.x` release receives fixes (see [`SECURITY.md`](../SECURITY.md)). This page lists what you need to know when you move to a newer version.

## How to upgrade

```bash
pip install --upgrade mcp-parity   # or: pipx upgrade mcp-parity
mcp-parity --help                  # confirm the new version starts
```

After upgrading, run `mcp-parity verify` against your lockfile once before you put the proxy back in front of your client.

## 0.1.x → 0.2.0

**No migration steps are needed for files.**

- **Lockfile:** the format version is still `1.0`; lockfiles written by 0.1.x are read by 0.2.0.
- **Configuration:** no settings were removed or renamed. 0.2.0 only adds settings (`[sanitizer] trust_static_shields_badges`, `[sanitizer] allow_sampling_servers`), both with defaults.
- **Python:** still 3.12 or newer.

**Behaviour that changed and may stop something that used to run:**

- **Strict mode also gates resources and prompts.** With `pin_mode = "strict"`, `resources/read`, `resources/list`, `resources/templates/list`, `resources/subscribe` and `prompts/get` are blocked when the server has no pinned catalog or one of its catalogs failed verification. Run `mcp-parity pin` for that server to fix it.
- **Problems with `integrity.key` now stop startup.** An unreadable or corrupt `~/.mcp-parity/integrity.key`, or a state directory that is not writable, stops `pin`, `wrap` and `proxy` instead of falling back to a temporary in-memory key. Fix the file permissions, or point `MCP_PARITY_STATE_DIR` at a writable directory.
- **The optional ONNX classifier fails closed.** If `enable_onnx_deep_path` is on and `onnxruntime` or the model cannot be loaded, startup stops. Install `mcp-parity[ml]` and check `onnx_model_path`, or turn the option off.
- **Audit anchor I/O errors stop traffic.** If the background writer cannot read or write the audit log's `.head` anchor, the log is marked degraded and traffic stops until `mcp-parity audit --rotate` is run.

The full list of changes is in [`CHANGELOG.md`](../CHANGELOG.md).

## 0.2.0 → 0.2.1

**No migration steps are needed for files.** The lockfile format is still `1.0`, and no settings were removed or renamed. 0.2.1 adds `[schema_lock] require_pinned_package_spec` (default `false`).

**Behaviour that changed and may stop something that used to run:**

- **Short keys and secrets are refused.** `auth.mrtr_hmac_secret` and `auth.jwt_hmac_secret` must be at least 16 UTF-8 bytes (32 or more recommended); a shorter value stops startup. An inbound `jwt_public_key` (or a JWKS key) that is RSA shorter than 2048 bits or EC on a curve shorter than 224 bits is no longer used, and tokens signed with it are rejected with `reason: "weak_jwt_key"`. Replace the key or secret.
- **`pin` and `verify` refuse unsupported protocol versions.** A server that answers `initialize` with a version mcp-parity does not support (for example `2025-03-26`) used to be pinned anyway and then failed in `wrap`. `pin` and `verify` now exit with code `4` and name the version.
- **New tool-description rules.** Descriptions that ask the agent to keep an action from the user, that fix a hidden bcc/cc recipient, or that hide AI-addressed instructions in an HTML comment are now flagged. A server whose descriptions trip these rules may no longer pin cleanly; check the findings before you re-pin.
- **Unpinned package specs warn.** `pin --stdio` and `wrap` print a warning for commands such as `npx pkg` or `uvx pkg@latest`. With `require_pinned_package_spec = true` they refuse to start (exit code `2`).

## 0.2.1 → 0.2.2

**Lockfile:** the format version is still `1.0`, and lockfiles written by 0.2.1 are read without changes.

- **The `initialize` pin is filled once.** For servers that use protocol `2025-11-25` or `2025-06-18`, the lockfile now also pins the server's `initialize` answer (`instructions`, `capabilities`, `serverInfo` except its `version`). A lockfile from 0.2.1 has no such pin, so the first session after the upgrade records it and writes a `SCHEMA_PIN` audit event with rule `INITIALIZE_PIN_ADDED`. Whatever the server sends in that first session is trusted, as with any first pin. To pin from a server you have just reviewed instead, run `mcp-parity pin --force` for it after upgrading.
- **A changed `instructions` text now stops the session.** If the server later changes its `instructions`, `capabilities` or `serverInfo.name`, `tofu` and `strict` modes close the session as schema drift and print the `pin --force` command to accept the change; `audit` mode relays the answer and logs `SCHEMA_DRIFT`. A server that only bumps `serverInfo.version` keeps working.
- **No way back without re-pinning.** Once the pin has been recorded, older versions of mcp-parity cannot read that lockfile (the new field is unknown to them). To go back to 0.2.1, re-run `mcp-parity pin --force` with 0.2.1.
- **`mcp-parity verify` does not check the `initialize` pin yet.** The check runs in `wrap` and `proxy`.
- **Calls that break the pinned `inputSchema` are now rejected.** Argument validation now enforces `pattern`, `$ref`, `anyOf` / `oneOf` / `allOf` and the array and object keywords. A client that used to send values its server's own schema forbids gets `-32090`. Fix the client, or re-pin if the server's schema is wrong.
- **`tools/call` with non-object `arguments` is rejected** with `-32090` (`reason: "invalid_tool_arguments"`). `null` or a missing `arguments` still works.
- **A symlinked audit log stops startup.** If `mcp-parity-audit.jsonl` (or its `.head` / `.lock` file) is a symbolic link, `wrap` and `proxy` refuse to start with `audit_path_symlink`. Point `audit_log_path` at a regular file.

## Future versions

When a release changes the lockfile or configuration format, this page will describe the steps before that release is published. Older versions will refuse files written by a newer version with a clear error rather than misreading them.
