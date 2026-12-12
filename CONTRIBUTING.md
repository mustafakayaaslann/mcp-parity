# Contributing Guide (`mcp-parity`)

> **Status:** `mcp-parity` is in early alpha (`0.2.x`). Most manual testing has been done on Windows 11 + Python 3.12; the test suite also runs in CI on Ubuntu and macOS.

Do not open security vulnerabilities as **public** GitHub Issues or Pull Requests. For security reports, follow the private reporting process in [`SECURITY.md`](SECURITY.md).

---

## 1. Contributor License Agreement (CLA — Required)

`mcp-parity` is distributed as open source under the **GNU AGPL-3.0** and also offers a parallel commercial licensing option (see the License section in `README.md`). For this reason, signing a **Contributor License Agreement (CLA)** is required for every contribution to the project (including code, tests, configuration and documentation).

- **How do I sign it?** It is signed online through the **GitHub CLA Assistant** comment when your first Pull Request (PR) is opened.
- **Setup status:** The GitHub CLA Assistant integration will be enabled when the repository is released publicly. PRs are not merged until CLA approval is complete.

---

## 2. Contribution Process (Workflow)

1. **Open an issue:** For bug reports and feature requests other than security vulnerabilities, open an Issue to clarify the scope before you start writing code.
2. **Fork and create a branch:** Fork the repository and open a working branch focused on a single topic (e.g. `fix/...`, `feat/...`, `test/...`, `docs/...`).
3. **Use small, separate commits:** Record each logical change in a separate, descriptive commit (`fix(...)`, `test(...)`, `docs(...)`).
4. **Follow the honesty and security rules:**
   - Do not loosen thresholds, skip validations, or add `@pytest.mark.skip` / `@pytest.mark.xfail` to get past security checks or false positives.
   - Do not add hard-coded strings tailored to specific test/evaluation inputs (fixture memorization) to the sanitizer rules or the lexical scorer.
   - Do not use unverified rates (e.g. "100%" or claims of "ML-powered" features that do not exist) in documentation or commit messages.
5. **Submit a Pull Request:** In the PR description, share the problem being solved, the changed behavior, any new architectural limits, and your local test output.

---

## 3. Test-First Rule (Test-First / TDD Required)

In this project, the **test-first rule** is mandatory for every bug fix and every security/bypass patch:

1. First write a regression test that directly reproduces the bug or vulnerability.
2. Before writing the fix, verify that this test **actually fails (`FAIL`)**.
3. Apply the smallest clean fix in the production code and verify that the test passes (`PASS`).
4. New features must come with the relevant `unit`, `integration` and (where applicable) `security` tests. Superficial tests without an `assert` or an expected-exception check (`pytest.raises`) are not accepted.

---

## 4. Development Environment and Running Tests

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
