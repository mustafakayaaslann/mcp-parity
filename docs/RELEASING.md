# Releasing `mcp-parity`

This guide documents the one-time PyPI/TestPyPI Trusted Publisher setup and the per-release checklist for `mcp-parity` (`github.com/mustafakayaaslann/mcp-parity`).

## Release Pipeline Overview

[`.github/workflows/release.yml`](../.github/workflows/release.yml) builds, verifies, attests, and publishes distributions without long-lived API tokens:

1. **`build` (`ubuntu-latest`, `permissions: contents: read`)**:
   - Fails closed if `pyproject.toml` `[project].version`, `src/mcp_parity/__init__.py` `__version__`, and (on tag pushes) the `v*` tag name do not match.
   - Pins `SOURCE_DATE_EPOCH` to the commit timestamp (`git log -1 --format=%ct`) and sets `PYTHONHASHSEED=0` alongside Hatchling `reproducible = true`.
   - Builds the sdist and wheel twice with `python -m build` and fails closed if their SHA-256 digests differ.
   - Runs `twine check --strict dist/*`, verifies every runtime Python module (including `schema_lock/_unicode_scripts.py`, `schema_lock/_filelock.py`, and `transport/_scan_worker.py`) and license files (`LICENSE`, `NOTICE`) are present without `tests/` or `experiments/`, and smoke-tests `mcp-parity --help` and `mcp-parity pin --help` in a fresh virtualenv.
2. **`attest` (`ubuntu-latest`, `permissions: contents: read, id-token: write, attestations: write`)**:
   - Generates GitHub SLSA build provenance attestations for `dist/*` via `actions/attest-build-provenance`.
3. **`publish-pypi` (`push` of tag `v*`, GitHub environment `pypi`, `permissions: id-token: write`)**:
   - Publishes to PyPI via OIDC Trusted Publishing (`pypa/gh-action-pypi-publish`) with PEP 740 digital attestations (`attestations: true`).
4. **`publish-testpypi` (`workflow_dispatch`, GitHub environment `testpypi`, `permissions: id-token: write`)**:
   - Publishes to TestPyPI (`https://test.pypi.org/legacy/`) via OIDC Trusted Publishing with PEP 740 digital attestations.

> [!NOTE]
> **Package name status:** As of initial packaging setup, `mcp-parity` is unregistered (`HTTP 404` on `/pypi/mcp-parity/json` and `/simple/mcp-parity/`) on both PyPI and TestPyPI, so the maintainer must register **Pending Trusted Publishers** before the first upload.

---

## One-Time Maintainer Setup

Complete these three steps once before running the release workflow for the first time. Two-factor authentication (2FA) is required on both PyPI and TestPyPI accounts.

### 1. Create GitHub Repository Environments

Open `https://github.com/mustafakayaaslann/mcp-parity/settings/environments` and create two environments:

1. **`pypi`** (production PyPI):
   - Under **Deployment protection rules**, enable **Required reviewers** and add `mustafakayaaslann`.
   - Under **Deployment branches and tags**, select **Selected branches and tags** and add tag rule `v*` (prevents non-tag refs from ever minting a `pypi` OIDC token).
2. **`testpypi`** (TestPyPI dry runs):
   - Optionally enable **Required reviewers** and add `mustafakayaaslann`.
   - Under **Deployment branches and tags**, select **Selected branches and tags** and allow branch `main` and tag pattern `v*`.

### 2. Register Pending Trusted Publisher on TestPyPI

1. Sign in to `https://test.pypi.org/` (TestPyPI accounts are separate from PyPI accounts) and open `https://test.pypi.org/manage/account/publishing/`.
2. Scroll to **Add a new pending publisher** -> **GitHub** and enter these exact values:
   - **PyPI Project Name:** `mcp-parity`
   - **Owner:** `mustafakayaaslann`
   - **Repository name:** `mcp-parity`
   - **Workflow name:** `release.yml`
   - **Environment name:** `testpypi`
3. Click **Add**. After the first successful TestPyPI upload, TestPyPI automatically converts the pending publisher into the project-level Trusted Publisher for `mcp-parity`.

### 3. Register Pending Trusted Publisher on PyPI

1. Sign in to `https://pypi.org/` and open `https://pypi.org/manage/account/publishing/`.
2. Scroll to **Add a new pending publisher** -> **GitHub** and enter these exact values:
   - **PyPI Project Name:** `mcp-parity`
   - **Owner:** `mustafakayaaslann`
   - **Repository name:** `mcp-parity`
   - **Workflow name:** `release.yml`
   - **Environment name:** `pypi`
3. Click **Add**. After the first successful PyPI upload, PyPI automatically converts the pending publisher into the project-level Trusted Publisher for `mcp-parity` and locks the name `mcp-parity` to your account.

> [!IMPORTANT]
> **Security hygiene:** Once the first publish succeeds, verify in project settings on both `pypi.org` and `test.pypi.org` that Trusted Publishing is the only active publishing method and that no legacy username/password or PyPI API tokens exist in GitHub repository secrets.

---

## Per-Release Checklist

### 1. Pre-Release Validation

- Confirm CI (`.github/workflows/ci.yml`) and OpenSSF Scorecard (`.github/workflows/scorecard.yml`) are green on `main`.
- Run the full suite locally with UTF-8 mode enabled:
  ```powershell
  $env:PYTHONUTF8 = "1"
  pytest -m "not perf"
  pytest -m perf -s -v
  ```
- Confirm OS and Python Trove classifiers in `pyproject.toml` match CI-enforced platform support (Windows, Ubuntu and macOS are required CI jobs, so `"Operating System :: OS Independent"`; Python versions match the CI matrix).

### 2. Version Bump and Release Notes PR

- Update `[project].version` in `pyproject.toml` and `__version__` in `src/mcp_parity/__init__.py` to the exact same PEP 440 version `X.Y.Z` (the release workflow fails closed if they differ).
- Update `CHANGELOG.md` (and any version/status callouts in `README.md`, `README.tr.md`, `SECURITY.md`, and `CONTRIBUTING.md`).
- On the first PyPI release, restore the commented-out PyPI badge in `README.md` and `README.tr.md` after the upload succeeds.
- Open a PR, wait for CI to pass, and merge into `main`.

### 3. Local Build and Fresh-Venv Smoke Check

```powershell
$env:PYTHONUTF8 = "1"
$env:PYTHONHASHSEED = "0"
$env:SOURCE_DATE_EPOCH = (git log -1 --format=%ct)
Remove-Item -Recurse -Force dist -ErrorAction SilentlyContinue
python -m build --sdist --wheel
twine check --strict dist/*
```

Install the built wheel in an isolated environment and verify the CLI entrypoint:

```powershell
$whl = (Get-Item dist\*.whl).FullName
pipx install --force $whl
mcp-parity --help
mcp-parity pin --help
```

### 4. TestPyPI Dry Run (`workflow_dispatch`)

- In GitHub -> **Actions** -> **Release** -> **Run workflow**, select branch `main` and trigger a manual run.
- Approve the `testpypi` environment deployment if required reviewers are enabled.
- Verify installation from TestPyPI in a fresh environment (dependencies come from PyPI via `--extra-index-url`):
  ```powershell
  pipx install --pip-args="--index-url https://test.pypi.org/simple/ --extra-index-url https://pypi.org/simple/" mcp-parity==X.Y.Z
  mcp-parity --help
  mcp-parity pin --help
  ```
- Note: PyPI and TestPyPI reject re-uploading an already-published filename/version. If you want to test on TestPyPI without burning `X.Y.Z`, test with a PEP 440 pre-release version such as `X.Y.Zrc1` first, then bump to `X.Y.Z` for the final tag.

### 5. Tag and Publish to PyPI

```powershell
git checkout main
git pull --ff-only origin main
git tag -s "vX.Y.Z" -m "release: vX.Y.Z"   # or git tag -a "vX.Y.Z" -m "release: vX.Y.Z"
git push origin "vX.Y.Z"
```

- Wait for `build` and `attest` in the **Release** workflow to complete.
- Approve the `pypi` environment deployment in GitHub Actions so `publish-pypi` uploads the signed distributions.

### 6. Post-Release Verification and GitHub Release

- Install from PyPI in a fresh `pipx` environment and verify CLI help:
  ```powershell
  pipx install mcp-parity==X.Y.Z
  mcp-parity --help
  mcp-parity pin --help
  ```
- Verify GitHub SLSA build provenance and PyPI PEP 740 digital attestations:
  ```powershell
  python -m pip download --no-deps --dest dist-verify mcp-parity==X.Y.Z
  gh attestation verify "dist-verify/mcp_parity-X.Y.Z-py3-none-any.whl" --repo mustafakayaaslann/mcp-parity
  gh attestation verify "dist-verify/mcp_parity-X.Y.Z.tar.gz" --repo mustafakayaaslann/mcp-parity
  ```
  Also inspect `https://pypi.org/project/mcp-parity/X.Y.Z/#files` to confirm the PyPI attestation badge/provenance is present.
- Optional reproducibility check: check out tag `vX.Y.Z`, export `SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)` and `PYTHONHASHSEED=0`, run `python -m build`, and confirm the local SHA-256 checksums match the published artifacts on PyPI.
- Create the GitHub Release for `vX.Y.Z` using the matching section from `CHANGELOG.md`.
