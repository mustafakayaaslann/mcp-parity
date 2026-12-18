# Known issues (0.2.4)

This list moved here from the README. Fixes are listed in [CHANGELOG.md](../CHANGELOG.md).

- `requestState` binding for multi-round-trip requests is enforced on the HTTP proxy, not on the stdio wrapper.
- The text scanner is best-effort. It misses paraphrased prompt injections (`b2`), plain-prose description steering (`c2b`), and anything outside English and Turkish (numbers below).
- Indirect prompt injection in tool output is only checked when `[sanitizer] indirect_injection_rules` is on, and even then a plain question or task aimed at the assistant ("What is the capital of France?", "Summarize this for a 5-year-old") is not caught.
- Code-only server rug-pulls that alter backend behavior without changing `tools/list` schemas or wire responses (`a2`) are outside protocol-boundary visibility.
- A canary token is not found when it is split across separate messages, or written one character per JSON key. A PEM private key body sent without its `BEGIN` line is not redacted.
- A PNG whose text metadata is a compression bomb still costs about 2 to 4 seconds of scan time before it is blocked (measured on an 8 KB image).
- Live detection of a same-size external edit to the audit log can miss the change on Windows when the edit lands within the filesystem's timestamp resolution. `mcp-parity audit --verify-chain` still detects it because every entry is HMAC-chained.

Limits of the prompt and template pins added in 0.2.3:

- A `prompts/get` body is matched with the request's own argument values masked. Values shorter than 3 characters are not masked, and a call that passes only some of a prompt's optional arguments matches neither recorded body, so these calls are refused in explicit-pin-only mode.
- A server that changes the argument values before putting them in the prompt (for example upper-casing them) does not match the recorded body.
- A prompt whose server rejects `pin`'s placeholder arguments gets no recorded body. `pin` lists it; it needs `[schema_lock] allow_runtime_prompt_pins = true`.
- `pin` reads the bodies of at most 100 prompts per server.
- A resource template that disappears from a listing is not reported; only changed and added templates are drift.
- A lockfile written by 0.2.2 gets its template pin filled once on first sight (audited as `TEMPLATES_PIN_ADDED`), so a template that was already changed before the upgrade is accepted.

Fixes that shipped in 0.2.0 (fail-closed key, ONNX and audit anchor handling, the strict-mode pin gate for resources and prompts, and the connect-time sampling race) are listed in [CHANGELOG.md](https://github.com/mustafakayaaslann/mcp-parity/blob/main/CHANGELOG.md). 0.2.1 adds detection of AI-addressed hidden HTML comments and concealment phrases in tool descriptions, makes `pin` and `wrap` agree on protocol versions, warns on unpinned `npx`/`uvx` package specs, and enforces minimum lengths for JWT keys and HMAC secrets. 0.2.2 fixes a kill-switch bypass through compressed HTTP 401 bodies, pins the 2025-era `initialize` answer (including `instructions`), enforces the full JSON Schema keyword set on tool arguments, and hardens the audit log against lone surrogates and symlinked paths. 0.2.3 pins resource templates and prompt bodies, stops runtime pins in explicit-pin-only mode, checks upstream servers for DNS rebinding, expires idle HTTP sessions after 30 minutes and accepts only real booleans for on/off settings. 0.2.4 makes `verify` check the `initialize` pin, caps the total inflated data per scan at 1 MiB, adds 13 prompt-injection rules on by default and an opt-in rule group for indirect injection in tool output; see [UPGRADING.md](https://github.com/mustafakayaaslann/mcp-parity/blob/main/docs/UPGRADING.md) before upgrading.

Found something else? Please report it privately through GitHub's "Report a vulnerability" (see [SECURITY.md](https://github.com/mustafakayaaslann/mcp-parity/blob/main/SECURITY.md)).

## Note for security scanners

`tests/` and `experiments/realworld/attacks/` (benign attack replicas) contain intentionally malicious MCP tool fixtures (e.g. descriptions mentioning `~/.ssh` or `<IMPORTANT>` coercion tags). They are attack samples mcp-parity must detect, not behavior of mcp-parity itself.
