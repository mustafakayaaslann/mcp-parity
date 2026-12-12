# mcp-parity Roadmap (2027)

This roadmap describes what the project intends to do and not do over the next year. Dates are targets, not promises, and items can move between releases.

Last updated: 2026-12-12 (current release: 0.2.2).

## Direction

`mcp-parity` aims to be the lockfile-and-enforcement layer for MCP: pin what a server offers, enforce it on live traffic, and keep an honest, verifiable record. Every detection claim is backed by a published measurement, and limits are documented as clearly as features.

## 0.2.x: fixes from the incident lab (December 2026 – January 2027)

- Treat HTML comments in untrusted text as hidden text and remove model-addressed instructions inside them. *(Shipped in 0.2.1.)*
- Detect tool descriptions that ask the model to hide actions from the user or that fix a hidden recipient. *(Shipped in 0.2.1.)*
- Make `pin`, `wrap` and `verify` agree on MCP `2025-03-26` servers and give a clear error instead of a silent mismatch. *(Shipped in 0.2.1.)*
- Warn on unpinned package specs (`npx pkg`, `uvx pkg`, `pkg@latest`) at `pin` and `wrap`. *(Shipped in 0.2.1.)*
- Update the threat model with what the incident lab showed, including what an egress allowlist would and would not stop.
- Minimum key lengths for inbound JWT verification keys and the JWT/MRTR HMAC secrets. *(Shipped in 0.2.1.)*
- Pin the 2025-era `initialize` result (`instructions`, `capabilities`, `serverInfo`) and enforce the full JSON Schema keyword set in argument validation. *(Shipped in 0.2.2.)*
- Let the JWT and MRTR HMAC secrets live in their own files instead of the TOML config. *(In the next 0.2.x release.)*

## 0.3: session and supply-chain controls (target February – April 2027)

- **Single scope per session** (opt-in): stop a session from moving data from one repository or scope to another.
- **Spotlight third-party text** from tools marked as returning it, even when nothing was found in it.
- **Artifact pinning:** pin the server package version and content hash, not only its schema (lockfile format `1.1`, with a clear error in older versions).
- **Cross-scope copy detection** in warn mode, switched to blocking only after false-positive measurements.
- **MCP `2025-03-26` support** (batching, era pin variant), if enough popular servers still need it.
- Explore pinning for newer MCP surfaces (tasks, `ui://` resources) and a policy file format.

## 0.4: detection quality (target May – July 2027)

- Evaluate an optional semantic classifier for the deep path, measured against the same public datasets and false-positive corpora as the current engine; ship it only as an opt-in with published numbers.
- Extend rules beyond English and Turkish where measurements justify it.
- A public, reproducible attack benchmark for MCP proxies.

## Towards 1.0 (target August – December 2027)

- Audit export to external systems (for example OpenTelemetry or syslog).
- Drift detection across sessions and machines.
- A container image for running the proxy.
- A stable configuration and lockfile format with a documented upgrade path.

## What the project does not intend to do

- **Be a sandbox.** `mcp-parity` controls what passes through the MCP protocol, not what a server does on the machine. An optional network sandbox for wrapped servers stays a design until users ask for it.
- **Defend against an attacker running as the same OS user.** This stays out of scope; operator keys and external audit storage are the documented mitigations.
- **Claim detection it has not measured.** No accuracy figures without a published measurement, and the best-effort text scanner is not presented as a security boundary.
- **Bundle a machine-learning model by default.** The default engine stays deterministic; any model is opt-in.
