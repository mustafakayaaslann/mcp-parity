# Security Policy (`mcp-parity`)

> **Early alpha warning:** `mcp-parity` (`0.2.x`) is in early alpha and should not be used in production. Most manual testing has been done on **Windows 11 + Python 3.12**; the test suite also runs in CI on Ubuntu and macOS.

---

## 1. Supported Versions

During the early alpha, security fixes are provided only for the current main development branch (`main` / `0.2.x`):

| Version | Support status | Note |
| :--- | :--- | :--- |
| `0.2.x` (`main`) | Supported | Manual testing on Windows 11 + Python 3.12; CI on Windows, Ubuntu and macOS |
| `< 0.2.0` | Not supported | — |

To move to a supported version, upgrade with `pip install --upgrade mcp-parity` (or `pipx upgrade mcp-parity`). What changes between versions, and what to do about it, is in [`docs/UPGRADING.md`](docs/UPGRADING.md).

---

## 2. How to Report a Vulnerability

**Do NOT report security vulnerabilities as a public GitHub Issue, Pull Request or Discussion.**

Please send security findings through the following channels:

- **Primary channel:** GitHub private vulnerability reporting (**"Security"** tab -> **"Report a vulnerability"**). Do **NOT** open vulnerabilities as public issues.
- **Fallback channel:** `mcpparity@gmail.com` (put `[SECURITY]` in the subject line).

If possible, include the following in your report:

1. The affected component (`wrap`, `proxy`, `schema_lock`, `auth`, `engine`, `telemetry`, `config-guard`, etc.) and the commit/version.
2. Operating system and Python version.
3. The TOML/CLI configuration you used (with sensitive keys removed).
4. Reproduction steps (PoC) that run only against local `127.0.0.1` and temporary files, plus the observed and expected behavior.
5. The security impact of the finding (bypass, fail-open, secret leak, DoS, etc.).

---

## 3. Response Time Expectations and Coordinated Disclosure

Target response times for reports:

- **Acknowledgement (first response):** within **72 hours (3 business days)**.
- **Initial assessment and severity classification (triage):** within **7 days**.
- **Status update and fix timeline:** within **14 days**.
- **Coordinated disclosure (embargo):** we ask that the finding be kept private until a fix is released or until at most **90 days** have passed since the report, whichever comes first.
- **Release notes:** every release that fixes a publicly known vulnerability lists it, with its CVE or GitHub Security Advisory (GHSA) ID, in [`CHANGELOG.md`](CHANGELOG.md).

### How a report is handled

1. **Acknowledge** the report and confirm which version and component are affected.
2. **Triage:** reproduce it locally (127.0.0.1 and temporary files only), decide whether it is in scope (§4) and assign a severity.
3. **Fix privately:** open a draft GitHub Security Advisory, write a regression test that fails first (the test-first rule in [`CONTRIBUTING.md`](CONTRIBUTING.md)), then the fix.
4. **Release:** publish a patch release through the normal release pipeline, request a CVE through the advisory where appropriate, and list the fix in [`CHANGELOG.md`](CHANGELOG.md).
5. **Disclose:** publish the advisory and keep the reporter informed at each step.

### Credit

We credit every reporter of a resolved vulnerability by name (or handle) in the advisory and in [`CHANGELOG.md`](CHANGELOG.md), unless the reporter asks to stay anonymous.

---

## 4. Scope

### In scope (security bugs we evaluate)

- **`stdio` (`wrap`) and `Streamable HTTP` / `SSE` (`proxy`, `proxy --stdio`) bypasses:** fail-open passes without scanning in responses, notifications, errors or chunked SSE streams; JSON-RPC framing / ID correlation bugs; or bypasses of `Host`/`Origin` (DNS rebinding) validation.
- **Authentication, SSRF and MRTR bypasses:** defeating the configured inbound JWT/JWKS signature and `aud`/`iss` checks, the `WWW-Authenticate` / CIMD / upstream URL SSRF protections, or the MRTR `requestState` HMAC/nonce anti-replay mechanism.
- **Schema lock and audit log integrity (with an operator key enabled):** bypassing the `mcp-parity.lock.json` schema lock, the `generation` rollback protection or the `mcp-parity-audit.jsonl` HMAC chain without leaving a trace while `MCP_PARITY_LOCK_KEY` or `MCP_PARITY_AUDIT_KEY` is enabled (especially with `--require-lock-key`).
- **Process and environment isolation:** operator HMAC keys or environment variables outside the allowlist leaking into the wrapped `stdio` child process, a canary kill-switch trigger getting lost, or a corrupted audit log (`audit_degraded`) failing to stop traffic fail-closed.
- **Denial of service (DoS):** quadratic-time ReDoS, unbounded JSON/SSE memory growth, or deadlock of the scan worker pool.
- **`config-guard` security:** corruption of the client JSON configuration, sensitive headers left exposed on the command line instead of `--header-env`, or unsafe file writes.

### Out of scope (known architectural limits)

The following cases are within the project's documented threat model limits and are not treated as vulnerabilities:

- **A local attacker with the same operating system (OS) user privileges:**
  - Reading the local `~/.mcp-parity/integrity.key` file and re-signing lock/audit anchors when no operator key (`MCP_PARITY_LOCK_KEY` / `MCP_PARITY_AUDIT_KEY`) is set;
  - Rolling the local lock, log and anchor directories back together to an older snapshot with the same user privileges;
  - Directly modifying the client configuration, process memory or the proxy binary.
- **Documented language, semantic and encoding limits of the rule-based sanitizer engine:**
  - Semantic paraphrase / indirect role-play attacks that contain no canonical English/Turkish imperative patterns or boundary tags (e.g. `0/60` on `deepset/prompt-injections`);
  - Attacks in languages other than English and Turkish;
  - Transformations that are deliberately left out of scope to avoid false positives (`ROT13`, `Base32`/`Base85`, reversed text, letter-by-letter spacing/hyphenation, space-separated hex, characters inserted into the middle of Base64, raw secrets split mid-line).
- **Vulnerabilities in the internal logic of unwrapped clients or upstream MCP servers.**

---

## 5. Verifying a Release

Release files on PyPI are built by the repository's [`release.yml`](.github/workflows/release.yml) workflow and signed with [Sigstore](https://www.sigstore.dev/) keyless signing. There is no long-lived private key: each signature uses a short-lived certificate tied to the workflow identity, and no signing key is stored on PyPI or GitHub. Two kinds of signed statements are published for every file:

- **PEP 740 attestations on PyPI.** Shown on `https://pypi.org/project/mcp-parity/<version>/#files`. The expected publisher is GitHub repository `mustafakayaaslann/mcp-parity`, workflow `release.yml`, environment `pypi`.
- **GitHub build provenance (SLSA).** Generated by `actions/attest-build-provenance`.

To verify a downloaded file with the GitHub CLI:

```bash
python -m pip download --no-deps --dest dist-verify mcp-parity==X.Y.Z
gh attestation verify dist-verify/mcp_parity-X.Y.Z-py3-none-any.whl --repo mustafakayaaslann/mcp-parity
gh attestation verify dist-verify/mcp_parity-X.Y.Z.tar.gz --repo mustafakayaaslann/mcp-parity
```

The verification succeeds only if the file was built by a workflow in `mustafakayaaslann/mcp-parity`. The release workflow also builds every file twice and stops if the SHA-256 digests differ; to compare a local rebuild with the published files, follow the reproducibility check in [`docs/RELEASING.md`](docs/RELEASING.md).
