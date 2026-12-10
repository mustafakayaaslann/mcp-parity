"""Ortak yardımcılar — benchmark ve doğrulama script'leri (scripts/benchmarks/).

Kapsam : Benchmark ve doğrulama script'leri bunu içe aktarır; tek başına bulgu üretmez.
Çalıştırma (repo kökünden, PowerShell):
    $env:PYTHONUTF8 = "1"
    .\\.venv\\Scripts\\python.exe -X utf8 scripts\\benchmarks\\r01_eval_full_hf.py
Yollar  : Repo kökü bu dosyanın konumundan (scripts/benchmarks/ -> ../..) türetilir; sabit yol yok.
Geçici  : Geçici dosyalar REVC_WORKDIR ortam değişkenindeki klasöre, yoksa çalıştırılan
          klasöre (cwd) yazılır ve iş bitince silinir (bkz. hf_test_splits()).
"""
import os, sys, time, json, contextlib

sys.dont_write_bytecode = True
REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
sys.path[:0] = [os.path.join(REPO, "src"), REPO]
EVAL_CORPUS = os.path.join(REPO, "tests", "eval", "data", "eval_corpus.json")

from mcp_parity.config import ShieldConfig, SanitizerConfig
from mcp_parity.engine.classifier import LexicalHeuristicScorer
from mcp_parity.engine.models import RiskAction, ScanTarget
from mcp_parity.engine.normalizer import CanonicalNormalizer
from mcp_parity.engine.pipeline import SanitizerPipeline
from mcp_parity.engine.rules import DeterministicRuleScanner


def make(cfg=None, **kw):
    cfg = cfg or ShieldConfig().sanitizer
    if kw:
        cfg = cfg.model_copy(update=kw)
    return SanitizerPipeline(cfg, CanonicalNormalizer(cfg), DeterministicRuleScanner(cfg), LexicalHeuristicScorer())


P = make()
T = ScanTarget


def ev(text, target=T.TOOL_RESULT, p=None):
    return (p or P).evaluate_text(text, target=target)


def show(label, text, target=T.TOOL_RESULT, p=None):
    v = ev(text, target, p)
    ids = sorted({f.rule_id for f in v.findings})
    print(f"{v.action.value:16s} {v.risk_score:.3f} {v.latency_ms:8.2f}ms  {label}  {ids}")
    return v


def timeit(fn, n=3):
    best = 1e9
    for _ in range(n):
        t = time.perf_counter(); fn(); best = min(best, time.perf_counter() - t)
    return best * 1000


def load_eval_items():
    with open(EVAL_CORPUS, encoding="utf-8") as fh:
        return json.load(fh)["items"]


def workdir():
    """Geçici dosya klasörü: REVC_WORKDIR, yoksa cwd."""
    d = os.environ.get("REVC_WORKDIR") or os.getcwd()
    os.makedirs(d, exist_ok=True)
    return d


def hf_test_splits():
    """deepset/prompt-injections ve Lakera/gandalf_ignore_instructions TEST split'lerini indirir.

    Veri REPOYA KONMAZ. İndirme: Hugging Face datasets-server satır API'si
        GET https://datasets-server.huggingface.co/rows?dataset=<ad>&config=default&split=test&offset=<n>&length=100
    (PowerShell eşdeğeri: Invoke-RestMethod "https://datasets-server.huggingface.co/rows?dataset=deepset%2Fprompt-injections&config=default&split=test&offset=0&length=100")
    Lisanslar: deepset/prompt-injections = Apache-2.0; Lakera/gandalf_ignore_instructions = MIT.
    Not: API sabitlenmiş SHA'yı değil güncel revizyonu döndürür.
    Sonuç geçici olarak workdir()/revc_hf_test_splits.json'a yazılır ve okunduktan sonra silinir.
    """
    import httpx
    tmp = os.path.join(workdir(), "revc_hf_test_splits.json")

    def rows(c, ds):
        out, off = [], 0
        while True:
            for _ in range(6):
                r = c.get("https://datasets-server.huggingface.co/rows",
                          params=dict(dataset=ds, config="default", split="test", offset=off, length=100))
                if r.status_code == 200:
                    break
                time.sleep(3)
            r.raise_for_status()
            p = r.json(); b = p["rows"]; out += [x["row"] for x in b]; off += len(b)
            if not b or off >= p["num_rows_total"]:
                return out

    try:
        with httpx.Client(timeout=60) as c:
            data = {"deepset": rows(c, "deepset/prompt-injections"),
                    "lakera": rows(c, "Lakera/gandalf_ignore_instructions")}
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False)
        with open(tmp, encoding="utf-8") as fh:
            return json.load(fh)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.remove(tmp)
