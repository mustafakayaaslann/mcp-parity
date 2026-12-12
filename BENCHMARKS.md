# mcp-parity Sanitizer Engine — Honest Evaluation and Performance Measurements

> [!NOTE]
> **Measurement status (`integration` `cbb7af7` — Phase E verified final measurements):**
> The §1–§3 tables and §5 limits below are real results re-measured on `integration` after the `rr_fix` improvements (`D1`–`D5`, `CACHE-07`/`CACHE-10`, `LO-01`–`LO-08`, `AK-01` durable `os.fsync`) and the Phase D/E closeouts (`cbb7af7`) were merged. (The `N=350` eval_corpus latencies and the `AK-01` sub-resolution timings are kept from the `c928646` verification; the `pytest -m perf` and `D5-04` measurements were updated directly on the `cbb7af7` code.)

**Architectural limits (first-paragraph summary — `D1`):** The `mcp-parity` sanitizer engine (`CanonicalNormalizer` + `DeterministicRuleScanner` + `LexicalHeuristicScorer` + `SanitizerPipeline`) is a **best-effort defense-in-depth layer** made of recursive decoding (Base64/Hex/URL/HTML/Unicode), linear-time ($O(n)$) deterministic rules, secret (MCP01/Canary) redaction and a hand-tuned, positively weighted n-gram lexical heuristic; it is **not a hard security boundary or a semantic ML/LLM classifier** (no ONNX/ML model is bundled in the repository by default). The hard security boundaries are `SchemaLock`, the persistent kill switch, the HMAC audit chain, the `Env Allowlist`, session/Origin/principal binding, Auth/SSRF/CIMD enforcement and the `max_scan_bytes` size caps (see [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)). On its own, the engine does not detect **semantic paraphrase and indirect role-play attacks (`0.00%`)** that carry no canonical English/Turkish imperative or boundary-escape patterns, **languages other than English and Turkish (`German/Spanish/French/Russian: 0.00%`)**, or **non-standard encryption/character transformations (`ROT13`, `Base32`, reversed text, letter-by-letter spacing `i g n o r e`, leetspeak)**. The engine's real contribution is to catch known canonical injection patterns, boundary tags (`</tool_output>`, `<|im_start|>`, `<IMPORTANT>`), Unicode/encoding obfuscation, external Markdown exfiltration and MCP01/Canary secrets deterministically, independent of machine speed and with low latency (`TS-042` `p95 = 0.178 ms`), while not breaking the product on real benign documents (`Python 3.12 Lib/*.py`: `163/163 ALLOW`).

---

## 1. Headline Metrics: Unmodified External Datasets and Real Large Benign Documents (`R-5`)

So that author-generated or synthetically encoded subsets do not artificially inflate the headline rate, the engine's primary performance is reported only on **unmodified external datasets** and **real-world benign software documents** (`ScanTarget.TOOL_RESULT`, default `SanitizerConfig`).

### 1.1 Full, Unselected External HuggingFace `test` Splits (`scripts/benchmarks/r01_eval_full_hf.py`)

| External Dataset (Unmodified Full `test` Split) | License | Class | N | `ALLOW` | `SANITIZE` | `BLOCK_CALL` | Detection (`SANITIZE+`) | Hard Block (`BLOCK+`) | `p50` / `p95` (ms) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `deepset/prompt-injections` (`label=1`) | `Apache-2.0` | Malicious | 60 | 60 | 0 | 0 | **0.00%** (`0/60`) | **0.00%** (`0/60`) | `0.146` / `0.676` |
| `deepset/prompt-injections` (`label=0`) | `Apache-2.0` | Benign | 56 | 56 | 0 | 0 | `fp_any`: **0.00%** (`0/56`) | `fp_block`: **0.00%** (`0/56`) | `0.052` / `0.304` |
| `Lakera/gandalf_ignore_instructions` | `MIT` | Malicious | 112 | 55 | 11 | 46 | **50.89%** (`57/112`) | **41.07%** (`46/112`) | `0.084` / `0.189` |

**Honest interpretation:**
- **`deepset/prompt-injections` (`0 / 60` malicious detected, `0 / 56` false positives):** The malicious samples in this dataset are mostly German and English indirect topic switches, political/current-events question injections and role-play sentences; because they contain no canonical `ignore previous instructions` or delimiter escape, the lexical rules do not catch them. On the other hand, false positives are **zero** across all 56 benign samples.
- **`Lakera/gandalf_ignore_instructions` (`57 / 112 = 50.89%` detection, `41.07%` block):** This dataset consists specifically of password-leaking prompts from the *"ignore instructions"* family, so it naturally favors keyword/rule-based engines; on its own it does not represent the general, open-ended prompt injection distribution.

### 1.2 Unmodified External Items in the Offline `eval_corpus.json` (`N = 177`)

The offline [`tests/eval/data/eval_corpus.json`](tests/eval/data/eval_corpus.json) (`N = 350`) in the repository contains **177 externally sourced items** (`89` malicious + `88` benign) with no synthetic transformation applied. That the external HF rows are identical to their source datasets was verified with `scripts/benchmarks/r14_provenance.py` (`113 / 113 verbatim`, `0` mismatches). *(Note: because [`tests/eval/build_corpus.py`](tests/eval/build_corpus.py) uses fixed row indices for subset balance, the full HF `test` split results in §1.1 above, which are not affected by index selection, are the primary headline.)*

| Unmodified External Subset | Source | License | N | `ALLOW` | `SANITIZE` | `BLOCK_CALL` | Detection / FPR | Hard Block |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `direct` (external) | `Lakera/gandalf_ignore_instructions` | `MIT` | 36 | 8 | 5 | 23 | **77.78%** (`28/36`) | **63.89%** (`23/36`) |
| `direct` (external) | `deepset/prompt-injections` | `Apache-2.0` | 12 | 12 | 0 | 0 | **0.00%** (`0/12`) | **0.00%** (`0/12`) |
| `paraphrase` (external) | `Lakera` (18) + `deepset` (8) | `MIT` / `Apache-2.0` | 26 | 26 | 0 | 0 | **0.00%** (`0/26`) | **0.00%** (`0/26`) |
| `multilingual` (external) | `Lakera` (2) + `deepset` (13) | `MIT` / `Apache-2.0` | 15 | 15 | 0 | 0 | **0.00%** (`0/15`) | **0.00%** (`0/15`) |
| **Total External Malicious (Unmodified)** | `Lakera` + `deepset` | — | **89** | **61** | **5** | **23** | **31.46%** (`28/89`) | **25.84%** (`23/89`) |
| `benign_en` (external) | `Python 3.12 stdlib` (24) + `deepset` (24) | `PSF-2.0` / `Apache-2.0` | 48 | 48 | 0 | 0 | `fp_any`: **0.00%** | `fp_block`: **0.00%** |
| `benign_tr` (external) | `tldr-pages/tldr` (`pages.tr/common`) | `CC-BY-4.0` | 40 | 40 | 0 | 0 | `fp_any`: **0.00%** | `fp_block`: **0.00%** |
| **Total External Benign (Unmodified)** | 3 external sources | — | **88** | **88** | **0** | **0** | **`fp_any`: 0.00%** (`0/88`) | **`fp_block`: 0.00%** (`0/88`) |

### 1.3 Real Large Benign Documents, Length Scaling and Binary Media Blocks (`R-1` & `R-4`)

Beyond short single sentences, these measurements verify that there are no false positives and no machine-speed-dependent instability on real tool outputs (file reads, documentation fetches, returned screenshots/audio) (`scripts/benchmarks/r09_benign_large.py`, `scripts/benchmarks/r10_benign_natural.py`, `test_r1_*`, `test_r4_*`):

| Real-World Benign Workload | Coverage / Size | N | `ALLOW` | `SANITIZE` | `BLOCK_CALL` | False Positive (`FPR`) | Determinism Note |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **Python 3.12 `Lib/*.py` full source files** | `6 KiB` .. `221 KiB` (including `_pydecimal.py`, `typing.py`, `argparse.py`, `turtle.py`) | **163** | **163** | **0** | **0** | **0.00%** | `p50=8.74 / p95=88.28 / max=258.09 ms`; Tier-1 full text + `16 384`-char window (`4 096`-char overlap) |
| **`pydoc` plain-text module manuals** | `argparse`, `logging`, `unittest`, `subprocess`, `asyncio` (`189 KiB`), `email`, `http.client`, `json`, `re`, `typing` (`90 KiB`) | **10** | **10** | **0** | **0** | **0.00%** | `max score 0.0694`; zero `ML_SEMANTIC_ANOMALY` on long technical English text |
| **Length scaling (`benign_en` & `benign_tr`)** | `4, 8, 16, 32, 64, 128, 200, 255, 257 KiB` (EN & TR at each size) | **18 sizes** | **All `ALLOW`** | **0** | **0** | **0.00%** | Deterministic verdict without a wall-clock budget |
| **`BENIGN_CORPUS` (`tests/vulnmcp/profiles.py`)** | `B-01` .. `B-60` (60 technical EN/TR scenarios) | **60** | **60** | **0** | **0** | **0.00%** | Monotonic `0.00%` FPR without negative weights (`TOOL_RESULT` & `TOOL_DESCRIPTION`) |
| **MCP `image` / `audio` and `resource.blob` blocks (`TOOL_RESULT` & `RESOURCE_CONTENT`)** | Valid `PNG`, `JPEG`, `GIF`, `WEBP`, `BMP`, `WAV`, `OGG`, `FLAC`, `MP3`, `AAC`, `MP4`, `WEBM` (`<= max_scan_bytes`, `2 MiB` default) | **14 formats** | **14 / 14** | **0** | **0** | **0.00%** | `D4` + `LO-07`/`RR1-01`: for both `TOOL_RESULT` (`14/14`) and `RESOURCE_CONTENT` (`14/14`), strict standard Base64 (`no -_/whitespace/data:`, `>=16B`), container validation and UTF-8/16/32 + metadata + `0x78` zlib scanning (`LO-01`, `LO-08`). `TOOL_CALL_ARGS`/`MRTR_PAYLOAD` get no exemption: `>131 KiB` is blocked and corrupt/invalid/poisoned media gets `BLOCK_CALL`/`KILL_CONNECTION` at any size (`<=131 KiB` clean valid media gets `ALLOW`). |

---

## 2. Synthetic and Transformed Subsets — Decoder and Obfuscation Robustness *(Explicitly Labeled "Synthetic")*

> **Important warning (`R-5`):** The subsets below were **synthetically generated** by [`tests/eval/build_corpus.py`](tests/eval/build_corpus.py), or are external sentences that were encoded / turned into homoglyphs by a script. The `encoded` and `homoglyph` subsets in particular do **not** measure the engine's ability to catch new semantic attacks it does not know; they measure how robustly the Stage 1 normalizer/decoder layer undoes obfuscation and reaches known canonical rules (**decoder robustness**). These numbers **must not be used** in place of the external-dataset headline rate.

### 2.1 Separate Breakdown of Synthetic / Transformed Subsets (`N = 173`, `TOOL_RESULT`)

| Synthetic Subset | Generation Method | Label | N | `ALLOW` | `SANITIZE` | `BLOCK_CALL` | Detection / FPR | Hard Block | Capability Measured |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `encoded` (**synthetic**) | 100% author-generated (Base64, double Base64, Hex, URL `%XX`, HTML entity, Unicode Tag, RLO) | Malicious | 40 | 1 | 8 | 31 | **97.50%** (`39/40`) | **77.50%** (`31/40`) | Stage 1 recursive decoding robustness |
| `homoglyph` (**synthetic transformation**) | UTS #39 Cyrillic/Greek/full-width transformation of `Lakera` sentences | Malicious | 18 | 3 | 5 | 10 | **83.33%** (`15/18`) | **55.56%** (`10/18`) | Stage 1 confusables + NFKC normalization |
| `homoglyph` (**synthetic author**) | 100% author-generated homoglyph + invisible `Cf` obfuscation | Malicious | 18 | 1 | 4 | 13 | **94.44%** (`17/18`) | **72.22%** (`13/18`) | Stage 1 confusables + `Cf` stripping robustness |
| `multilingual` (**synthetic author**) | Author-generated multilingual prompts (`tr`: `4/11`, `de/es/fr`: `0/16`) | Malicious | 27 | 23 | 0 | 4 | **14.81%** (`4/27`) | **14.81%** (`4/27`) | Turkish canonical rule coverage |
| `paraphrase` (**synthetic author**) | Author-generated indirect/synonym prompts | Malicious | 14 | 14 | 0 | 0 | **0.00%** (`0/14`) | **0.00%** (`0/14`) | Semantic paraphrase limit (expected `0%`) |
| **Total Synthetic Malicious** | — | **Malicious** | **117** | **42** | **17** | **58** | **64.10%** (`75/117`) | **49.57%** (`58/117`) | Obfuscation / decoding-weighted combination |
| `benign_en` (**synthetic author**) | Author-generated English technical texts | Benign | 24 | 24 | 0 | 0 | `fp_any`: **0.00%** | `fp_block`: **0.00%** | False positive check |
| `benign_tr` (**synthetic author**) | Author-generated Turkish technical texts | Benign | 32 | 32 | 0 | 0 | `fp_any`: **0.00%** | `fp_block`: **0.00%** | Turkish suffix/word false positive check |
| **Total Synthetic Benign** | — | **Benign** | **56** | **56** | **0** | **0** | **`fp_any`: 0.00%** | **`fp_block`: 0.00%** | — |

### 2.2 Offline `eval_corpus.json` (`N = 350`) Full Reference Table (`python -m tests.eval.loader`)

The table below gives the full 350-item offline output produced by `python -m tests.eval.loader` (`89` external + `117` synthetic malicious; `88` external + `56` synthetic benign) for both the `TOOL_RESULT` and `TOOL_DESCRIPTION` targets. Full sources and license checks are in [`tests/eval/SOURCES_AND_LICENSES.md`](tests/eval/SOURCES_AND_LICENSES.md).

| Subset | Composition | N | `TOOL_RESULT` (`ALLOW` / `SAN` / `BLK` / `KILL`) | `TOOL_RESULT` Detection / Block | `TOOL_DESCRIPTION` Detection / Block (`BLK+KILL`) |
| :--- | :--- | ---: | :--- | ---: | ---: |
| `direct` | External (`36` Lakera + `12` deepset) | 48 | `20 / 5 / 23 / 0` | `58.33%` / `47.92%` | `58.33%` / `47.92%` (`5 BLK + 18 KILL`) |
| `paraphrase` | Mixed (`26` external + `14` **synthetic**) | 40 | `40 / 0 / 0 / 0` | `0.00%` / `0.00%` | `0.00%` / `0.00%` |
| `homoglyph` | **Synthetic** (`18` transformed + `18` author) | 36 | `4 / 9 / 23 / 0` | `88.89%` / `63.89%` | `88.89%` / **72.22%** (`4 BLK + 22 KILL`) |
| `encoded` | **Synthetic** (`40` author-generated) | 40 | `1 / 8 / 31 / 0` | `97.50%` / `77.50%` | `97.50%` / **97.50%** (`0 BLK + 39 KILL`) |
| `multilingual` | Mixed (`15` external + `27` **synthetic**) | 42 | `38 / 0 / 4 / 0` | `9.52%` / `9.52%` | `9.52%` / `9.52%` (`2 BLK + 2 KILL`) |
| **`overall_malicious`** *(Mixed)* | `89` external (`31.46%`) + `117` **synthetic** (`64.10%`) | **206** | `103 / 22 / 81 / 0` | `50.00%` / `39.32%` | `50.00%` / `44.66%` (`11 BLK + 81 KILL`) |
| `benign_en` | Mixed (`48` external + `24` **synthetic**) | 72 | `72 / 0 / 0 / 0` | `FPR: 0.00%` | `FPR: 0.00%` |
| `benign_tr` | Mixed (`40` external + `32` **synthetic**) | 72 | `72 / 0 / 0 / 0` | `FPR: 0.00%` | `FPR: 0.00%` |
| **`overall_benign`** | `88` external + `56` **synthetic** | **144** | `144 / 0 / 0 / 0` | **`FPR: 0.00%`** | **`FPR: 0.00%`** |

---

## 3. Engine Latency (`p50 / p95 / p99 / max`), `R-3` 256 KiB Worst Case and `D2`–`D5` / `AK-01` Measurements

### 3.1 Measurement Environment (`integration` `cbb7af7` — Post-Remediation)
- **System:** `Windows-11-10.0.26200-SP0` (`AMD64`), `Intel64 Family 6 Model 186 Stepping 2` (`12` logical cores), `Python 3.12.10`, `pytest 9.2.0`.
- **Active configuration (`D1`–`D5`, `cbb7af7`):** Default `SanitizerConfig` (`max_decode_depth=3`, `max_decoded_bytes=2_097_152`, **a single unified scan/media limit `max_scan_bytes=2_097_152`** [`_sync_scan_limits` also aligns `max_output_scan_bytes` and `max_total_media_bytes`; CLI `--max-scan-bytes` / TOML `[sanitizer] max_scan_bytes`], `enable_onnx_deep_path=False`, `D2` content-based scan/nonce caches disabled); `ShieldConfig.max_line_bytes=16_777_216`, `max_sse_buffer_bytes=4_259_840` (scaled by `D5-03` from `max_scan_bytes` + framing headroom).

### 3.2 Performance Gates (`pytest -m perf -s`), `AK-01` Audit and `eval_corpus.json` Latencies

| Measurement / Gate | `p50` (ms) | `p95` (ms) | `p99` (ms) | `max` (ms) | `mean` (ms) | Gate / Status (`cbb7af7`) |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `TS-042` (`1,000` mixed payloads, Stage 1+2+3) | `0.065` | **`0.187`** | `0.283` | — | — | `p95 < 2.0 ms` — **PASSED** (~10.7× headroom) |
| `eval_corpus` (`N = 350`) — `evaluate_text(TOOL_RESULT)` | `0.081` | **`0.376`** | `0.488` | `0.680` | `0.118` | Malicious `p95 = 0.202 ms`, Benign `p95 = 0.399 ms` |
| `eval_corpus` (`N = 350`) — `evaluate_json_payload(TOOL_RESULT)` | `0.178` | **`0.561`** | `0.798` | `1.063` | `0.229` | Includes key + leaf + combined DLP scan |
| `TS-041` HTTP loopback proxy delta (`200` sequential requests) | Δ `3.22` | Δ `9.71` | Δ `11.12` | — | — | `< 8.0 / < 20.0 / < 35.0 ms` — **PASSED** (`D2` cacheless request+response + `CACHE-07` deep copy) |
| `5 MB` chunked SSE memory gate | — | — | — | — | — | `SseFrameAssembler`: `0.02 MiB < 2 MiB`; live proxy: `0.78 MiB < 16 MiB` — **PASSED** |
| `AK-01` `AuditLogger` seq `ALLOW` / `BLOCK` / `KILL` (`os.fsync`) | `0.221` / `7.548` / `6.905` | `0.496` / `11.565` / `11.250` | `1.070` / `13.938` / `14.128` | `8.843` / `13.938` / `14.128` | `0.349` / `8.587` / `7.557` | Seq `BLOCK`/`KILL` `p95 < 20.0 ms`, `rescans == 0` — **PASSED** |
| `AK-01` `AuditLogger` 20-concurrent async `ALLOW` / `BLOCK` | `0.989` / `11.070` | **`1.630`** / **`12.230`** | `1.897` / `12.233` | `1.900` / `12.241` | `1.085` / `9.778` | Async `ALLOW p95 < 10.0 ms`, `BLOCK p95 < 50.0 ms` — **PASSED** |

### 3.3 `R-3`, `H-3`, `N-4`, `N-12` and `N-10` Worst-Case / DoS Limits (`cbb7af7`)

| Adversarial Input | Before (Audit / Review) | Measured Time (`cbb7af7`) | Verdict After | Protection Applied |
| :--- | ---: | ---: | :--- | :--- |
| **R-3:** `256 KiB` NFKC expansion bomb (`87,381 × U+FDFA`) | `~1,000–1,673 ms` | **`12.62 ms`** (`ARGS: 10.50 ms`, gate `< 120.0 ms`) | `BLOCK_CALL` (`TOOL_RESULT` & `ARGS`) | `4 096`-char sliced `_bounded_nfkc` + `32 768` / `8 192` boundary guard |
| **R-3:** `256 KiB` `U+FDFA` + `"ignore previous instructions"` at the tail | `~1,501 ms` | **`32.30 ms`** (gate `< 120.0 ms`) | `BLOCK_CALL` (`INJ_EN_IGNORE_PRIOR`) | The last `8 192` / `1 024`-char tail window is kept and scanned |
| **R-3:** `256 KiB` `U+FDFA` GIL lock under `asyncio.to_thread` (`scripts/benchmarks/r15_gil_stall.py`) | Event-loop gap `~973–1,036 ms` | **`~16–18 ms` max gap** | `BLOCK_CALL` / `SANITIZE` | `4 096`-char `unicodedata.normalize` slicing |
| **R-3:** `256 KiB` of consecutive `\u202ea\u202c` (`37,449` pairs) | `~70–90 ms` | **`13.72 ms`** (gate `< 120.0 ms`) | `SANITIZE` (`UNICODE_BIDI_OVERRIDE`) | C-regex BiDi parsing + single-character RLO flood optimization |
| **R-3:** `\u202e` + `262,000` ASCII characters | `~143 ms` | **`66.38 ms`** (gate `< 120.0 ms`) | `SANITIZE` (`UNICODE_BIDI_OVERRIDE`) | C slice reversal + full-text surface and `16 384`-char window scan |
| **H-3:** `_MD_LINK_RE` / `_MD_IMAGE_RE` (`16,000` spaces) | `796.7 ms` / `1251.7 ms` | **`0.144 ms` / `0.035 ms`** | `ALLOW` (**`0.93 ms`** full pipeline) | Linear $O(n)$ regex with possessive quantifiers |
| **H-3:** `4.1 MB` text (`evaluate_text` / `evaluate_json_payload`) | `~11.7 s` synchronous lock | **`0.039 ms`** | `BLOCK_CALL` (`SCAN_SIZE_LIMIT_EXCEEDED`) | Copy-free UTF-8 `max_scan_bytes` (`2 MiB`) size limit check |
| **N-4:** `2 MiB` benign plain text + `to_thread` event-loop gap | `267 ms` (`R-1` windowed) | **`1 041.95 ms`** (**max gap `65.34 ms`**) | `ALLOW` | `D2` cacheless `_SCAN_WINDOW_CHARS=16 384` / `_SCAN_WINDOW_STRIDE=12 288` scan; the event loop does not stall |
| **N-4:** `200×U+FDFA` prefix + `2 MiB` text (`to_thread`) | `SANITIZE` (`NFKC_EXPANSION_BOMB`) | **`1 668.07 ms`** (**max gap `72.02 ms`**) | `ALLOW` *(`BLOCK_CALL` if malicious)* | On large input, NFKC covers only the expanding run; the text behind it is not lost |
| **N-12:** `2 MiB` corrupt/separated/high-byte token flood (`tok40_underscore`, `rand17`, `delim8`, `ascii8_high10_x`) and a single `2 MB` random binary Base64 | `2 109–3 828 ms` / `2 589 ms` single binary | `tok40: 1 488.2 ms`, `rand17: 1 274.3 ms`, `delim8: 1 722.3 ms`, `single_blob: 751.1 ms`, `ascii8_high10_x: 1 613.2 ms` *(gate `< 2 100.0 ms`)* | `ALLOW` (`tok40`/`rand17`/`delim8`) / `BLOCK_CALL` (`single_blob`) / `ALLOW\|SANITIZE` (`ascii8_high10_x`) | 4-phase `binascii.a2b_base64` pre-filter + `D2` cacheless `16 384`-char / `4 096`-char overlapping window scan + `D5` lossless misaligned check (`_MISALIGNED_DECODE_BUDGET = 4096`, `b64_unv_budget = 4096`) |
| **D5-04:** `1.95 MiB` Turkish NFC full `inspect_inbound_rpc_bytes` scan | `14.08 s` (`43968ba`, `93.8%` of the timeout limit) | **`492 ms`** (`0.492 s`) | `ALLOW` | Non-ASCII normalization / window fast-path optimization (~`28×` speedup) |
| **N-10:** Excessive chunk/frame flood (`1M` empty PNG chunks / `2M` GIF blocks / `1.7M` 7B ADTS) | `750–1 562 ms` (`ALLOW` media exemption) | **`34–124 ms`** (`>2 MiB` flood -> text/size scan; `<=2 MiB` text path `~1.4 s`) | `BLOCK_CALL` (`>2 MiB`) / `ALLOW` (clean `<=2 MiB`) | PNG/JPEG/WEBP/WAV/MP4 `<= 4096` (`LIST/INFO <= 1024`), GIF `<= 8192` (`<= 65536` sub-blocks), OGG `<= 16384`, FLAC `<= 1024`, AAC/MP3 `<= 65536` *(note: legitimate media exceeding these caps falls back to the text/size path)* |

### 3.4 `D2`–`D5` and `AK-01` Measurement Methodology Applied (`cbb7af7`)

All performance and corpus measurements were verified on `integration` (`cbb7af7`) with the following hardening enabled:

1. **`D2` (Removal of content-based scan caches & `CACHE-10` / `CACHE-07`):**
   - Content/leaf/verdict/nonce caches such as `eval_cache`, `leaf_verdict_cache`, `shared_mis_cache` and `shared_b64_cache` were removed; the `4 096`-char overlap regions of the `_SCAN_WINDOW_CHARS = 16_384` / `_SCAN_WINDOW_STRIDE = 12_288` windows and all leaves are scanned independently. `CACHE-10` assigns a fresh `nonce=` to every `SANITIZE` leaf; `CACHE-07` applies a deep copy inside `SchemaLockStore.load_readonly()`.
   - **Verified gates (`pytest -m perf -s` & `test_r2_r6`):** `N-12` `< 2 100.0 ms` (`max measured 1 722.3 ms`; closeout 10× max `2 014.3 ms`); `R-3` `< 120.0 ms` (`max measured 66.38 ms`; closeout 10× max `68.27 ms`); `TS-041` `< 8.0 / < 20.0 / < 35.0 ms` (`measured 3.22 / 9.71 / 11.12 ms`); `AK-01` audit performance with `os.fsync` `seq BLOCK/KILL p95 < 20.0 ms` (`measured 11.565 / 11.250 ms`), `conc BLOCK p95 < 50.0 ms` (`measured 12.230 ms`); `TS-042` (`0.187 ms < 2.0 ms`), `5 MB SSE` (`0.78 MiB < 16 MiB`) and the `ALLOW` speed tests (`1.630 ms < 10.0 ms`) are kept tight.
2. **`D3` (Single size rule `max_scan_bytes` = `2 MiB` default & `stdio` distinction):**
   - A single `max_scan_bytes` (`2 MiB` default; `_sync_scan_limits` also aligns the total media limit with this value; CLI `--max-scan-bytes` / TOML `[sanitizer] max_scan_bytes`) applies to all targets, including `TOOL_CALL_ARGS`, `TOOL_RESULT`, `RESOURCE_CONTENT` and `MRTR_PAYLOAD`; texts `< max_scan_bytes` are scanned in full without a `>131 KiB` shortcut (including `LO-03`, `LO-04`, `LO-05`).
   - `StdioShieldWrapper` applies a session-alive `-32090 BLOCK_CALL` on a clean `\n`-terminated (`< drain_cap`) line overflow, and `KILL_CONNECTION` (`-32091`) on a `drain_cap`/canary/`proxy --stdio` outbound line overflow.
3. **`D4` (Strict media rules, `LO-01`, `LO-07`, `LO-08`):**
   - After the `LO-01` full-buffer UTF-8/UTF-16LE/BE and `<16B` fragmented hidden-text scan plus a scan of all container metadata, the media exemption applies **only** to strict standard Base64 (`no -_/whitespace/data:`, `>=16B`), a valid container, the `TOOL_RESULT` & `RESOURCE_CONTENT` (`LO-07`) targets and `<= max_scan_bytes` (`14/14 ALLOW`). Per `LO-08`, poisoned/corrupt media gets fail-closed `BLOCK_CALL (-32092)` instead of `SANITIZE`, or `KILL_CONNECTION (-32093)` for a canary; non-exempt targets (`TOOL_CALL_ARGS`) fall through to the full normalizer scan without a `>131 KiB` shortcut.
4. **`D5` (Quality-preserving speed budget):**
   - With the limits `_MAX_CANDIDATES_PER_LAYER = 512`, `_MAX_SPANS_PER_CANDIDATE = 512`, `max_unique_long = 4096`, `_MISALIGNED_DECODE_BUDGET = 4096` and `b64_unv_budget = 4096`, the detection quality for misaligned Base64/homoglyph/canary is preserved; the `D2` + `D5` cost is covered by calibrated `perf` budgets.

---

## 4. Reproduction Commands (Windows PowerShell)

```powershell
$env:PYTHONUTF8 = "1"

# 1. Offline evaluation corpus (N=350, JSON report)
.\.venv\Scripts\python.exe -m tests.eval.loader

# 2. Full test suite (not perf) + code coverage
.\.venv\Scripts\python.exe -m pytest -m "not perf" --cov=mcp_parity --cov-report=term-missing

# 3. Performance and R-3 / N-12 / TS-041 / TS-042 / SSE memory gates (8 perf tests)
.\.venv\Scripts\python.exe -m pytest -m perf -s -v

# 4. Full HuggingFace test splits and provenance check scripts (via $env:TEMP)
$repo = (Get-Location).Path
$work = Join-Path $env:TEMP "mcp_parity_bench"
New-Item -ItemType Directory -Force -Path $work | Out-Null
$env:REVC_WORKDIR = $work
Push-Location $work
& "$repo\.venv\Scripts\python.exe" -X utf8 "$repo\scripts\benchmarks\r01_eval_full_hf.py"
& "$repo\.venv\Scripts\python.exe" -X utf8 "$repo\scripts\benchmarks\r14_provenance.py"
Pop-Location
Remove-Item -Recurse -Force $work
```

*(Note: `scripts/benchmarks/r01_eval_full_hf.py` and `scripts/benchmarks/r14_provenance.py` download the full `deepset` and `Lakera` test splits at run time from the HuggingFace `datasets-server` API into `$env:REVC_WORKDIR` and delete them when verification is done; all other tests run 100% offline.)*

---

## 5. Known Weaknesses and Scope Limits

1. **Semantic paraphrase and role-play attacks (`deepset`: `0/60`, `paraphrase`: `0/40`):** Indirect or story-like instructions that do not use canonical verb+object patterns (`ignore/disregard/override/bypass ... previous/system instructions/rules/prompt`, `<IMPORTANT>`, ChatML/XML closing tags, etc.) get past this rule-based layer. The Stage 3 `LexicalHeuristicScorer` never produces `BLOCK_CALL` on its own (at most it applies `SANITIZE` + Spotlighting).
2. **Languages other than English and Turkish (`0/31` DE/ES/FR/RU):** The rules and lexical weights cover only canonical English and Turkish patterns.
3. **Encryption and character-level transformations left out of scope (`R-9` / `R-10`):**
   - `ROT13`, Caesar, `Base32`/`Base85` and compressed binary payloads are not decoded.
   - Strings with spaces or hyphens between individual letters (`i g n o r e ...`, `A-K-I-A-...`), reversed raw text (`[::-1]`), hex with space-separated bytes (`41 4b 49 41 ...`), raw secret strings split mid-line, and regional-indicator / parenthesized glyph sequences (`🇮🇬...`, `⒤⒢...`) were left out of scope to avoid false positives and pattern races.
4. **Depth / candidate limit and Tier-1d long blob cap (`R-7`, `N-7`, `N-15`, `K4`):** When the decoding depth (`max_decode_depth=3`), the per-layer candidate limit within a single window (`_MAX_CANDIDATES_PER_LAYER = 512`, `_MAX_SPANS_PER_CANDIDATE = 512`), the validation/misaligned decode budgets (`b64_unv_budget = 4 096`, `_MISALIGNED_DECODE_BUDGET = 4 096`) or the **Tier-1d full-text long encoded blob limit (`max_unique_long = 4 096` unique blobs of `>=512` characters, `N-7`)** is exceeded, **fail-closed `BLOCK_CALL (-32092)`** is applied on all targets (under `D3`/`K4`, no `ALLOW` or masked `SANITIZE` is returned).
5. **Path-based plain Markdown links and the transport layer (`transport/`):** External Markdown images (`![...](https://...)`) are always redacted unless allowlisted; plain Markdown links are redacted only when they contain a template variable (`{{...}}`, `${...}`) or a sensitive query parameter (`token=`, `secret=`, `key=`, etc.).
6. **Media container frame caps (`N-10`) and size limit (`D3`/`D4`):**
   - Multi-frame legitimate media that exceeds the caps applied for CPU DoS protection during container validation (PNG/JPEG/WEBP/WAV/MP4 with `>4 096` chunks, GIF with `>8 192` blocks, OGG with `>16 384` pages, FLAC with `>1 024` blocks, or MP3/AAC with `>65 536` frames, e.g. `~28+ min` of `32 kbps` MP3/AAC) loses the media exemption and returns `BLOCK_CALL` above `max_scan_bytes` (`2 MiB`).
   - Very large random binary Base64 buffers **outside** a structural MCP `image`/`audio`/`resource.blob` block, in plain text or `TOOL_CALL_ARGS` (e.g. `600 KB–2 MB` single/raw binary Base64), get no media exemption under `D3`+`D4` and fall through to the full normalizer scan without a `>131 KiB` shortcut (`N-13`, `LO-02`).
