# Real-World Evaluation Scripts

Reproduction scripts for the three experiments in [`../REPORT.md`](../REPORT.md). All paths resolve relative to the repository root and place temporary environments, lockfiles, and state under ignored folders (`experiments/realworld/.venv`, `.npm`, `.state`, `.sandbox`, `.vm`).

---

## 1. Prerequisites (Fresh Clone — Windows 11)

- **OS & Shell:** Windows 11 with PowerShell 5.1+
- **Encoding:** `$env:PYTHONUTF8 = "1"`
- **Runtimes:**
  - Python `3.12+` (`py -3.12` launcher or `python` on `PATH`)
  - Node.js + `npm` (for npm reference MCP servers)
  - Git on `PATH`
  - Microsoft Edge (for `@playwright/mcp` headless browser checks in Experiment 1)

---

## 2. Running Experiments 1 & 2

Run from the repository root:

```powershell
$env:PYTHONUTF8 = "1"

# 1) Create isolated venv & install npm/PyPI reference MCP servers (--ignore-scripts for npm)
powershell -ExecutionPolicy Bypass -File experiments/realworld/scripts/setup_env.ps1

# 2) Experiment 1: Compatibility & 50-call latency overhead -> compat.md, compat_raw.csv
powershell -ExecutionPolicy Bypass -File experiments/realworld/scripts/run_exp1.ps1

# 3) Experiment 2: Benign local attack replicas -> attacks.md
powershell -ExecutionPolicy Bypass -File experiments/realworld/scripts/run_exp2.ps1

# Or run setup + Experiment 1 + Experiment 2 together (VM scan skipped by default):
powershell -ExecutionPolicy Bypass -File experiments/realworld/scripts/run_all.ps1
```

---

## 3. Experiment 3 — Mandatory Isolated-VM Requirement (`run_exp3.ps1`)

> [!WARNING]
> **Never run `vm_guest_scan.py` directly on your host OS.** Experiment 3 downloads, installs, and starts ~84 unvetted third-party npm and PyPI packages to inspect their `tools/list` output. Always run it exclusively via [`run_exp3.ps1`](run_exp3.ps1) inside an isolated VirtualBox VM.

### Additional Prerequisites for Experiment 3
- **VirtualBox 7.x** + matching **`VBoxGuestAdditions.iso`** (installed under `$env:VBOX_MSI_INSTALL_PATH` or `%ProgramFiles%\Oracle\VirtualBox`).
- **>= 10 GB free disk space** on the drive containing the repository (for the verified Ubuntu Server `24.04.5` LTS ISO and 25 GB dynamic VDI under `experiments/realworld/.vm/`).
- **Experiment 1/2 host venv** created via [`setup_env.ps1`](setup_env.ps1) (used to run [`download_ubuntu_iso.py`](download_ubuntu_iso.py) with `httpx`).

### Built-In Isolation & Safety Controls
[`run_exp3.ps1`](run_exp3.ps1) and [`vm_guest_scan.py`](vm_guest_scan.py) enforce:
1. Official Ubuntu Server `24.04.5` LTS ISO verified against its SHA-256 digest before boot, installed unattended with [`ubuntu24_autoinstall_template.yaml`](ubuntu24_autoinstall_template.yaml).
2. **Strict VM isolation:** NAT-only networking, **zero shared folders**, **clipboard disabled**, **drag-and-drop disabled**, audio/USB disabled.
3. **Cold `clean-base` snapshot** taken before any third-party MCP package is installed (subsequent runs restore `clean-base`).
4. **Passive scanning only:** `npm install --ignore-scripts`, synthetic non-secret placeholder environment variables, and **`initialize` + `tools/list` only** (**zero `tools/call` calls**).
5. Results are extracted solely via `VBoxManage guestcontrol copyfrom` (`scan.md`, `scan_raw.csv`, and an untracked `PRIVATE_disclosure_candidates.md` staging file for manual triage — never commit `PRIVATE_disclosure_candidates.md`).

To run Experiment 3 explicitly:

```powershell
$env:PYTHONUTF8 = "1"
powershell -ExecutionPolicy Bypass -File experiments/realworld/scripts/run_exp3.ps1
```
