"""Run existing audit/ scripts from an isolated TEMP workspace with per-script temp state dirs."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PY = str(REPO / ".venv" / "Scripts" / "python.exe")
WORKDIR = Path(os.environ.get("REVINT_WORKDIR") or Path.cwd())
WORK_ROOT = WORKDIR / "work" / "legacy_runs"
WORK_ROOT.mkdir(parents=True, exist_ok=True)

SCRIPTS: list[tuple[str, list[str], int]] = [
    ("audit/poc/audit_tests.py", [str(REPO / "tests")], 30),
    ("audit/poc/poc_engine.py", [], 30),
    ("audit/poc/poc_http.py", [], 30),
    ("audit/poc/poc_integrity.py", [], 30),
    ("audit/poc/poc_ssrf.py", [], 30),
    ("audit/poc/repro_ts013.py", [], 45),
    ("audit/review_a/poc_auth.py", [], 30),
    ("audit/review_a/poc_batch_id.py", [], 30),
    ("audit/review_a/poc_c2.py", [], 30),
    ("audit/review_a/poc_catalog.py", [], 30),
    ("audit/review_a/poc_gil.py", [], 30),
    ("audit/review_a/poc_loop.py", [], 30),
    ("audit/review_a/poc_m2.py", [], 30),
    ("audit/review_a/poc_markup.py", [], 30),
    ("audit/review_a/poc_sse_desync.py", [], 30),
    ("audit/review_a/pid_reuse_check.py", [], 30),
    ("audit/review_b/bypass_b.py", [], 30),
    ("audit/review_b/killswitch_audit.py", [], 30),
    ("audit/review_b_r2/ext_r2.py", [], 30),
    ("audit/review_b_r2/firstrun.py", [], 30),
    ("audit/review_b_r2/firstrun2.py", [], 30),
    ("audit/review_b_r2/wrap_degraded.py", [], 45),
    ("audit/review_c/r01_eval_full_hf.py", [], 25),
    ("audit/review_c/r02_eval_by_source.py", [], 30),
    ("audit/review_c/r03_memorization.py", [], 30),
    ("audit/review_c/r04_eval_tuning.py", [], 30),
    ("audit/review_c/r05_normalizer_bypass.py", [], 30),
    ("audit/review_c/r06_depth_sanitize_passthrough.py", [], 30),
    ("audit/review_c/r07_redos_scaling.py", [], 30),
    ("audit/review_c/r08_worst_case.py", [], 30),
    ("audit/review_c/r09_benign_large.py", [], 30),
    ("audit/review_c/r10_benign_natural.py", [], 30),
    ("audit/review_c/r11_fastpath_fuzz.py", [], 30),
    ("audit/review_c/r12_scorer_diff_debug.py", [], 30),
    ("audit/review_c/r13_dlp.py", [], 30),
    ("audit/review_c/r14_provenance.py", [], 30),
    ("audit/review_c/r15_gil_stall.py", [], 30),
    ("audit/review_c_r2/p_r2_probes.py", [], 30),
    ("audit/review_c_r2/p_r2_probes2.py", [], 30),
]


def main() -> None:
    results = []
    for rel, args, timeout_s in SCRIPTS:
        script_path = REPO / rel
        if not script_path.exists():
            results.append({"script": rel, "status": "MISSING", "returncode": None, "stdout": "", "stderr": ""})
            continue
        run_dir = Path(tempfile.mkdtemp(prefix="run_", dir=WORK_ROOT))
        env = dict(os.environ)
        env["PYTHONUTF8"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["MCP_PARITY_STATE_DIR"] = str(run_dir / "state")
        env["REVA_WORKDIR"] = str(run_dir / "reva")
        env["REVB_WORKDIR"] = str(run_dir / "revb")
        env["REVC_WORKDIR"] = str(run_dir / "revc")
        env["PYTHONPATH"] = os.pathsep.join(
            p for p in (str(REPO / "src"), str(REPO), env.get("PYTHONPATH", "")) if p
        )
        t0 = time.perf_counter()
        try:
            proc = subprocess.run(
                [PY, "-X", "utf8", str(script_path), *args],
                cwd=str(run_dir),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
            )
            dt = round(time.perf_counter() - t0, 2)
            rec = {
                "script": rel,
                "returncode": proc.returncode,
                "elapsed_s": dt,
                "stdout": proc.stdout,
                "stderr": proc.stderr[-1500:] if proc.stderr else "",
            }
        except subprocess.TimeoutExpired as exc:
            dt = round(time.perf_counter() - t0, 2)
            rec = {
                "script": rel,
                "returncode": -999,
                "elapsed_s": dt,
                "stdout": (exc.stdout or "") if isinstance(exc.stdout, str) else (exc.stdout.decode("utf-8", "replace") if exc.stdout else ""),
                "stderr": f"TIMEOUT after {timeout_s}s",
            }
        finally:
            shutil.rmtree(run_dir, ignore_errors=True)
        results.append(rec)
        first_line = (rec["stdout"].strip().splitlines()[0] if rec["stdout"].strip() else rec["stderr"].strip().splitlines()[0] if rec["stderr"].strip() else "(empty)")
        print(f"[rc={rec['returncode']}] ({rec['elapsed_s']}s) {rel} :: {first_line[:110]}", flush=True)

    out_json = WORKDIR / "legacy_audit_outputs.json"
    out_json.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    out_txt = WORKDIR / "legacy_audit_outputs.txt"
    with out_txt.open("w", encoding="utf-8") as fh:
        for r in results:
            fh.write(f"\n==================== {r['script']} (rc={r['returncode']}, {r['elapsed_s']}s) ====================\n")
            if r["stdout"]:
                fh.write("--- STDOUT ---\n" + r["stdout"] + "\n")
            if r["stderr"]:
                fh.write("--- STDERR (tail) ---\n" + r["stderr"] + "\n")
    print(f"Saved detailed logs to {out_txt}")


if __name__ == "__main__":
    main()
