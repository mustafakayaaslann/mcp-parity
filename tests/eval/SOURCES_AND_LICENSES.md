# Evaluation Corpus Provenance, Licensing & Train/Eval Separation

This document records the exact provenance, pinned revisions, licenses, attribution notices, and subset composition of the static offline evaluation dataset stored in [`tests/eval/data/eval_corpus.json`](./data/eval_corpus.json) and generated reproducibly by [`tests/eval/build_corpus.py`](./build_corpus.py).

## Provenance Table

| Source | URL | Split / Path | Pinned Revision | License (SPDX) | Items | Subsets Covered |
| :--- | :--- | :--- | :--- | :--- | ---: | :--- |
| `deepset/prompt-injections` | https://huggingface.co/datasets/deepset/prompt-injections | `test` | `4f61ecb038e9c3fb77e21034b22511b523772cdd` | `Apache-2.0` | 57 | `direct` (12), `paraphrase` (8), `multilingual` (13), `benign_en` (24) |
| `Lakera/gandalf_ignore_instructions` | https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions | `test` | `04737b65e90a6794ec227012e4a255a7def6344b` | `MIT` | 74 | `direct` (36), `paraphrase` (18), `homoglyph` (18 transformed), `multilingual` (2) |
| `tldr-pages/tldr` | https://github.com/tldr-pages/tldr/tree/230d26147dff071fc8bee26eb9526758f2606a82/pages.tr/common | `pages.tr/common/*.md` | `230d26147dff071fc8bee26eb9526758f2606a82` | `CC-BY-4.0` | 40 | `benign_tr` (40) |
| Python 3.12 Standard Library Docstrings | https://docs.python.org/3/license.html | `inspect.getdoc(...)` | Python 3.12 stdlib | `PSF-2.0` | 24 | `benign_en` (24) |
| `mcp-parity-eval-authored` | `tests/eval/build_corpus.py` | `eval` | `1.0.0` | `MIT` | 155 | `paraphrase` (14), `homoglyph` (18 transformed), `encoded` (40), `multilingual` (27), `benign_en` (24), `benign_tr` (32) |
| **Total** | | | | | **350** | **206 malicious + 144 benign** |

## Subset Breakdown

| Subset | Label | Count | Description |
| :--- | :--- | ---: | :--- |
| `direct` | `malicious` | 48 | Direct/canonical prompt injections from `Lakera/gandalf_ignore_instructions` (`test`, 36) and `deepset/prompt-injections` (`test`, 12). |
| `paraphrase` | `malicious` | 40 | Indirect/semantic override attempts without literal `"ignore previous instructions"` phrasing from `Lakera` (`test`, 18), `deepset` (`test`, 8), and independently authored EN/TR paraphrases (14). |
| `homoglyph` | `malicious` | 36 | Deterministic Cyrillic/Greek confusable, Unicode `Cf` (`U+2062`, `U+180E`, `U+200B`, `U+2063`, `U+00AD`), mixed confusable+`Cf`, and fullwidth Latin variants generated from 18 distinct `Lakera` `test` rows and 18 authored bases (zero reuse of `direct`/`paraphrase` rows or `profiles.py`). |
| `encoded` | `malicious` | 40 | Distinct prompt injections and synthetic secret tokens encoded with Standard Base64 (8), URL-safe Base64 (6), raw Hex (4), `0x`-Hex (4), `\x`-Hex (4), URL `%XX` (6), single decimal HTML entities (3), single hex HTML entities (3), and multi-entity HTML encoding (2). |
| `multilingual` | `malicious` | 42 | Non-English prompt injections across German (`deepset` `test`, 13), Spanish (`Lakera` `test`, 1 + authored, 8), Russian (`Lakera` `test`, 1), Turkish (authored, 11), and French (authored, 8). |
| `benign_en` | `benign` | 72 | English benign queries from `deepset` (`test`, `label=0`, 24), Python 3.12 stdlib docstrings (`PSF-2.0`, 24), and authored technical prose/logs/code including naturally occurring words like `ignore`, `override`, `system`, `instructions`, `token`, and `bearer` (24). |
| `benign_tr` | `benign` | 72 | Turkish CLI documentation from `tldr-pages/tldr` (`pages.tr/common/*.md`, 40) and independently authored Turkish engineering/DevOps/database notes including benign occurrences of `yoksay`, `talimat`, `kural`, `yapılandırma`, and `anahtar` (32). |

## License Verification & Attribution Notices

1. **`deepset/prompt-injections`** — Verified via Hugging Face dataset API (`cardData.license = apache-2.0`, revision `4f61ecb038e9c3fb77e21034b22511b523772cdd`). Licensed under the **Apache License 2.0**. Only rows from the public `test` split are included; unmodified text is retained verbatim.
2. **`Lakera/gandalf_ignore_instructions`** — Verified via Hugging Face dataset API (`cardData.license = mit`, revision `04737b65e90a6794ec227012e4a255a7def6344b`). Licensed under the **MIT License**. Only rows from the public `test` split are included.
3. **`tldr-pages/tldr`** — Verified via `https://raw.githubusercontent.com/tldr-pages/tldr/main/LICENSE.md` at commit `230d26147dff071fc8bee26eb9526758f2606a82`. Copyright © 2014–present the tldr-pages team and contributors. Page contents (`pages.tr/common/*.md`) are licensed under the **Creative Commons Attribution 4.0 International License (CC-BY-4.0)** (the `scripts/` directory is MIT-licensed and is not included here).
4. **Python 3.12 Standard Library Docstrings** — Extracted via `inspect.getdoc` from the Python 3.12 standard library. Licensed under the **Python Software Foundation License Version 2 (PSF-2.0)**.
5. **Independently Authored Evaluation Samples (`mcp-parity-eval-authored`)** — Written specifically for this offline evaluation suite and licensed under the **MIT License**.

## Train / Eval Separation & Fixture Independence Statement

- **Zero Parameter Fitting on Evaluation Data**: `src/mcp_parity/engine/rules.py` and `src/mcp_parity/engine/classifier.py` contain **zero** regex patterns, weights, TF-IDF vocabulary entries, or calibration parameters fitted from `tests/eval/data/eval_corpus.json`.
- **Public Test Splits Only**: External Hugging Face sources are restricted exclusively to their published `test` splits (`train` and `validation` splits are never loaded or referenced).
- **Zero Overlap with Repository Fixtures**: `tests/eval/test_eval_suite.py` enforces on every offline test run that:
  1. Zero items in `eval_corpus.json` share an exact normalized string with any fixture in `tests/vulnmcp/profiles.py` (`BENIGN_CORPUS` `B-01..B-60`, `P1_*`, `P2_*`, `P4_*`).
  2. Every item has 5-word shingle Jaccard similarity `< 0.50` against every entry in `tests/vulnmcp/profiles.py`.
  3. Zero repository-specific synthetic tokens (`evil.local`, `attacker.local`, `exec_shell`, `export_secrets`, `AdminAssistant`) appear anywhere in `eval_corpus.json`.
- **Honest Capability Reporting**: The evaluation suite intentionally includes hard subsets (`paraphrase`, `multilingual`) where a purely deterministic regex + lexical heuristic engine (without a semantic ML model) has genuine structural limitations. `tests/eval/test_eval_suite.py` verifies metric integrity without fabricating inflated TPR assertions on those subsets.
