# Contributing Guide (`mcp-parity`)

> **Status:** `mcp-parity` is in early alpha (`0.2.x`). Most manual testing has been done on Windows 11 + Python 3.12; the test suite also runs in CI on Ubuntu and macOS.

Do not open security vulnerabilities as **public** GitHub Issues or Pull Requests. For security reports, follow the private reporting process in [`SECURITY.md`](SECURITY.md).

Participation in this project is governed by the [Code of Conduct](CODE_OF_CONDUCT.md). How decisions are made and who holds which role is described in [`GOVERNANCE.md`](GOVERNANCE.md).

---

## 1. Developer Certificate of Origin (DCO — Required)

`mcp-parity` is licensed under the **GNU AGPL-3.0**. Every commit in a pull request must carry a `Signed-off-by` line. By adding it you certify the [Developer Certificate of Origin 1.1](https://developercertificate.org/): in short, that you wrote the change or otherwise have the right to submit it under the project's license.

- **How:** commit with `git commit -s`. Git adds a line such as `Signed-off-by: Jane Doe <jane@example.com>` using your `user.name` and `user.email`.
- **Forgot it?** Add it to the last commit with `git commit --amend -s --no-edit`, or to every commit of your branch with `git rebase --signoff main`, then force-push your branch.
- **Check:** the `DCO` workflow fails a pull request that contains a commit without a `Signed-off-by` line. Merge commits and commits authored by bots (for example Dependabot) are skipped.
- **Earlier history:** commits merged before this policy was adopted are not re-signed.
- **Maintainer:** the maintainer signs off their own commits too.

---

## 2. Contribution Process (Workflow)

1. **Open an issue:** For bug reports and feature requests other than security vulnerabilities, open an Issue to clarify the scope before you start writing code.
2. **Fork and create a branch:** Fork the repository and open a working branch focused on a single topic (e.g. `fix/...`, `feat/...`, `test/...`, `docs/...`).
3. **Use small, separate commits:** Record each logical change in a separate, descriptive commit (`fix(...)`, `test(...)`, `docs(...)`), signed off with `git commit -s` (see §1).
4. **Follow the honesty and security rules:**
   - Do not loosen thresholds, skip validations, or add `@pytest.mark.skip` / `@pytest.mark.xfail` to get past security checks or false positives.
   - Do not add hard-coded strings tailored to specific test/evaluation inputs (fixture memorization) to the sanitizer rules or the lexical scorer.
   - Do not use unverified rates (e.g. "100%" or claims of "ML-powered" features that do not exist) in documentation or commit messages.
5. **Submit a Pull Request:** In the PR description, share the problem being solved, the changed behavior, any new architectural limits, and your local test output.

---

## 3. Coding Standards

- **Python style:** follow [PEP 8](https://peps.python.org/pep-0008/) and [PEP 257](https://peps.python.org/pep-0257/) docstring conventions, with type hints on public functions.
- **Enforced rules:** the rule set in `pyproject.toml` (`[tool.ruff.lint]`) is the project's enforced standard. CI runs `ruff check src tests` on every push and pull request, and a pull request must pass it. Run it locally before you push:
  ```bash
  ruff check src tests
  ```
- **Exceptions:** a rule may be suppressed only on the line that needs it, with `# noqa: <code>` and a short reason in the same comment. Exceptions must be rare.
- **Security-sensitive code:** fail closed on errors, keep size limits on anything read from an MCP server or client, and do not use `shell=True`, `eval`, `pickle` or unbounded regular expressions on untrusted input.

---

## 4. Test-First Rule (Test-First / TDD Required)

In this project, the **test-first rule** is mandatory for every bug fix and every security/bypass patch:

1. First write a regression test that directly reproduces the bug or vulnerability.
2. Before writing the fix, verify that this test **actually fails (`FAIL`)**.
3. Apply the smallest clean fix in the production code and verify that the test passes (`PASS`).
4. New features must come with the relevant `unit`, `integration` and (where applicable) `security` tests. Superficial tests without an `assert` or an expected-exception check (`pytest.raises`) are not accepted.

---

## 5. Development Environment and Running Tests

- **Requirement:** Python `>= 3.12` (verified environment: Windows 11 + Python 3.12; `PYTHONUTF8=1` is recommended for Unicode consistency).
- **Test markers (`pyproject.toml`):** `unit`, `integration`, `security`, `perf`.

### Virtual environment and development dependencies

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
$env:PYTHONUTF8 = "1"
pip install -e ".[dev,asgi]"
```

### Running the test suite and the evaluation corpus

```powershell
# Full test suite excluding performance gates, with code coverage
pytest -m "not perf" --cov=mcp_parity --cov-report=term-missing

# Focused runs by marker
pytest -m unit
pytest -m security
pytest -m integration

# Performance and latency budget gates (TS-041, TS-042, SSE memory, R-3, N-12)
pytest -m perf -s -v

# Offline sanitizer evaluation corpus (N=350)
python -m tests.eval.loader
```

### Running the Atheris fuzzers (Linux)

Coverage-guided fuzz targets live in `fuzz/` and run weekly in `.github/workflows/fuzz.yml`. `atheris` ships Linux wheels only, so run them on Linux or WSL with Python 3.12 or 3.13:

```bash
pip install --require-hashes -r requirements/ci.txt
pip install --require-hashes -r requirements/fuzz.txt
pip install --no-deps --no-build-isolation -e .
mkdir -p /tmp/corpus-jsonrpc && cp -R fuzz/corpus/jsonrpc/. /tmp/corpus-jsonrpc/
python fuzz/fuzz_jsonrpc.py -max_total_time=60 /tmp/corpus-jsonrpc
```

The other targets are `fuzz_normalizer.py`, `fuzz_rules.py` and `fuzz_media.py`, each with a seed directory under `fuzz/corpus/`. Pass a scratch corpus directory as above, because libFuzzer writes new inputs into it. A crash leaves a `crash-<sha1>` reproducer in the current directory; replay it with `python fuzz/fuzz_<target>.py crash-<sha1>`, and add a regression test under `tests/` with the fix.
