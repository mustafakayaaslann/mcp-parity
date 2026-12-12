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

## Future versions

When a release changes the lockfile or configuration format, this page will describe the steps before that release is published. Older versions will refuse files written by a newer version with a clear error rather than misreading them.
