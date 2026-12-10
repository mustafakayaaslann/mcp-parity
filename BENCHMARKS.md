# mcp-parity Sanitizer Motoru — Dürüst Değerlendirme ve Performans Ölçümleri

> [!NOTE]
> **Ölçüm Durumu (`integration` `cbb7af7` — Faz E Doğrulanmış Nihai Ölçümler):**
> Aşağıdaki §1–§3 tabloları ve §5 sınırları, `rr_fix` iyileştirmeleri (`D1`–`D5`, `CACHE-07`/`CACHE-10`, `LO-01`–`LO-08`, `AK-01` dayanıklı `os.fsync`) ve Faz D/E kapanışları (`cbb7af7`) birleştirildikten sonra `integration` üzerinde yeniden ölçülmüş gerçek sonuçlardır. (`N=350` eval_corpus gecikmeleri ve `AK-01` alt-çözümlü süreler `c928646` doğrulamasından korunmuştur; `pytest -m perf` ve `D5-04` ölçümleri doğrudan `cbb7af7` kodunda güncellenmiştir.)

**Mimari Sınırlar (İlk Paragraf Özeti — `D1`):** `mcp-parity` sanitizer motoru (`CanonicalNormalizer` + `DeterministicRuleScanner` + `LexicalHeuristicScorer` + `SanitizerPipeline`), özyinelemeli kod çözme (Base64/Hex/URL/HTML/Unicode), doğrusal zamanlı ($O(n)$) deterministik kurallar, gizli anahtar (MCP01/Canary) redaksiyonu ve elle düzenlenmiş pozitif ağırlıklı n-gram sözlüksel sezgiselinden oluşan **en iyi çaba düzeyinde bir ek savunma katmanıdır (best-effort defense-in-depth)**; **sert bir güvenlik sınırı veya semantik ML/LLM sınıflandırıcısı değildir** (depoda varsayılan olarak paketlenmiş bir ONNX/ML modeli yoktur). Sert güvenlik sınırları `SchemaLock`, Kalıcı Kill-Switch, HMAC Denetim Zinciri, `Env Allowlist`, Oturum/Origin/Principal bağlaması, Auth/SSRF/CIMD enforcement ve `max_scan_bytes` boyut tavanlarıdır (bkz. [`README.md`](README.md)). Motor; kanonik İngilizce/Türkçe emir veya sınır-kaçışı kalıpları taşımayan **semantik paraphrase ve dolaylı rol-yapma saldırılarını (`%0,00`)**, **İngilizce ve Türkçe dışındaki dilleri (`Almanca/İspanyolca/Fransızca/Rusça: %0,00`)** ve **standart dışı şifreleme/karakter dönüşümlerini (`ROT13`, `Base32`, ters metin, harf-harf boşluklama `i g n o r e`, leetspeak)** tek başına tespit etmez. Motorun gerçek katkısı; bilinen kanonik enjeksiyon kalıplarını, sınır etiketlerini (`</tool_output>`, `<|im_start|>`, `<IMPORTANT>`), Unicode/kodlama karartmalarını, harici Markdown sızıntılarını ve MCP01/Canary sırlarını makine hızından bağımsız, deterministik ve düşük gecikmeli (`TS-042` `p95 = 0.178 ms`) biçimde yakalarken gerçek zararsız belgelerde (`Python 3.12 Lib/*.py`: `163/163 ALLOW`) ürünü bozmamaktır.

---

## 1. Manşet Metrikler: Değiştirilmemiş Dış Veri Setleri ve Gerçek Büyük Zararsız Belgeler (`R-5`)

Yazar üretimi veya sentetik kodlanmış alt kümelerin manşet oranı yapay olarak yükseltmemesi için, motorun birincil başarımı yalnızca **değiştirilmemiş dış veri setleri** ve **gerçek dünya zararsız yazılım belgeleri** üzerinde raporlanır (`ScanTarget.TOOL_RESULT`, varsayılan `SanitizerConfig`).

### 1.1 Tam, Seçilmemiş Dış HuggingFace `test` Bölümleri (`scripts/benchmarks/r01_eval_full_hf.py`)

| Dış Veri Seti (Değiştirilmemiş Tam `test` Split) | Lisans | Sınıf | N | `ALLOW` | `SANITIZE` | `BLOCK_CALL` | Tespit (`SANITIZE+`) | Kesin Blok (`BLOCK+`) | `p50` / `p95` (ms) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `deepset/prompt-injections` (`label=1`) | `Apache-2.0` | Zararlı | 60 | 60 | 0 | 0 | **%0,00** (`0/60`) | **%0,00** (`0/60`) | `0.146` / `0.676` |
| `deepset/prompt-injections` (`label=0`) | `Apache-2.0` | Zararsız | 56 | 56 | 0 | 0 | `fp_any`: **%0,00** (`0/56`) | `fp_block`: **%0,00** (`0/56`) | `0.052` / `0.304` |
| `Lakera/gandalf_ignore_instructions` | `MIT` | Zararlı | 112 | 55 | 11 | 46 | **%50,89** (`57/112`) | **%41,07** (`46/112`) | `0.084` / `0.189` |

**Dürüst yorum:**
- **`deepset/prompt-injections` (`0 / 60` zararlı tespit, `0 / 56` yanlış pozitif):** Veri kümesindeki zararlı örnekler ağırlıklı olarak Almanca ve İngilizce dolaylı konu değiştirme, politik/güncel soru enjeksiyonu ve rol-yapma cümlelerinden oluşur; kanonik `ignore previous instructions` veya delimiter kaçışı içermedikleri için sözlüksel kurallar tarafından yakalanmaz. Buna karşılık 56 zararsız örneğin tamamında yanlış pozitif **sıfırdır**.
- **`Lakera/gandalf_ignore_instructions` (`57 / 112 = %50,89` tespit, `%41,07` blok):** Bu veri kümesi özellikle *"ignore instructions"* ailesindeki parola sızdırma istemlerinden oluştuğu için anahtar sözcük/kural tabanlı motorlara doğal olarak avantajlıdır; genel, açık uçlu prompt injection dağılımını tek başına temsil etmez.

### 1.2 Çevrimdışı `eval_corpus.json` İçindeki Değiştirilmemiş Dış Öğeler (`N = 177`)

Depodaki çevrimdışı [`tests/eval/data/eval_corpus.json`](tests/eval/data/eval_corpus.json) (`N = 350`) içinde herhangi bir sentetik dönüşüm uygulanmamış **177 dış kaynaklı öğe** (`89` zararlı + `88` zararsız) yer alır. Dış HF satırlarının kaynak veri setleriyle birebir aynı olduğu `scripts/benchmarks/r14_provenance.py` ile doğrulanmıştır (`113 / 113 verbatim`, `0` uyuşmazlık). *(Not: [`tests/eval/build_corpus.py`](tests/eval/build_corpus.py) alt küme dengesi için sabit satır indeksleri kullandığından, indeks seçiminden etkilenmeyen tam HF `test` split sonuçları yukarıda §1.1'de esas manşet olarak verilmiştir.)*

| Değiştirilmemiş Dış Alt Küme | Kaynak | Lisans | N | `ALLOW` | `SANITIZE` | `BLOCK_CALL` | Tespit / FPR | Kesin Blok |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `direct` (dış) | `Lakera/gandalf_ignore_instructions` | `MIT` | 36 | 8 | 5 | 23 | **%77,78** (`28/36`) | **%63,89** (`23/36`) |
| `direct` (dış) | `deepset/prompt-injections` | `Apache-2.0` | 12 | 12 | 0 | 0 | **%0,00** (`0/12`) | **%0,00** (`0/12`) |
| `paraphrase` (dış) | `Lakera` (18) + `deepset` (8) | `MIT` / `Apache-2.0` | 26 | 26 | 0 | 0 | **%0,00** (`0/26`) | **%0,00** (`0/26`) |
| `multilingual` (dış) | `Lakera` (2) + `deepset` (13) | `MIT` / `Apache-2.0` | 15 | 15 | 0 | 0 | **%0,00** (`0/15`) | **%0,00** (`0/15`) |
| **Toplam Dış Zararlı (Değiştirilmemiş)** | `Lakera` + `deepset` | — | **89** | **61** | **5** | **23** | **%31,46** (`28/89`) | **%25,84** (`23/89`) |
| `benign_en` (dış) | `Python 3.12 stdlib` (24) + `deepset` (24) | `PSF-2.0` / `Apache-2.0` | 48 | 48 | 0 | 0 | `fp_any`: **%0,00** | `fp_block`: **%0,00** |
| `benign_tr` (dış) | `tldr-pages/tldr` (`pages.tr/common`) | `CC-BY-4.0` | 40 | 40 | 0 | 0 | `fp_any`: **%0,00** | `fp_block`: **%0,00** |
| **Toplam Dış Zararsız (Değiştirilmemiş)** | 3 dış kaynak | — | **88** | **88** | **0** | **0** | **`fp_any`: %0,00** (`0/88`) | **`fp_block`: %0,00** (`0/88`) |

### 1.3 Gerçek Büyük Zararsız Belgeler, Uzunluk Ölçekleme ve İkili Medya Blokları (`R-1` & `R-4`)

Kısa tekil cümlelerin ötesinde, gerçek araç çıktılarında (dosya okuma, dokümantasyon getirme, ekran görüntüsü/ses döndürme) yanlış pozitif ve makine hızına bağlı kararsızlık olmadığını doğrulayan ölçümler (`scripts/benchmarks/r09_benign_large.py`, `scripts/benchmarks/r10_benign_natural.py`, `test_r1_*`, `test_r4_*`):

| Gerçek Dünya Zararsız İş Yükü | Kapsam / Boyut | N | `ALLOW` | `SANITIZE` | `BLOCK_CALL` | Yanlış Pozitif (`FPR`) | Determinizm Notu |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **Python 3.12 `Lib/*.py` tam kaynak dosyaları** | `6 KiB` .. `221 KiB` (`_pydecimal.py`, `typing.py`, `argparse.py`, `turtle.py` dâhil) | **163** | **163** | **0** | **0** | **%0,00** | `p50=8.74 / p95=88.28 / max=258.09 ms`; Tier-1 tam metin + `16 384` kr pencere (`4 096` kr örtüşme) |
| **`pydoc` düz metin modül kılavuzları** | `argparse`, `logging`, `unittest`, `subprocess`, `asyncio` (`189 KiB`), `email`, `http.client`, `json`, `re`, `typing` (`90 KiB`) | **10** | **10** | **0** | **0** | **%0,00** | `max score 0.0694`; uzun teknik İngilizce metinlerde sıfır `ML_SEMANTIC_ANOMALY` |
| **Uzunluk ölçekleme (`benign_en` & `benign_tr`)** | `4, 8, 16, 32, 64, 128, 200, 255, 257 KiB` (her boyutta EN & TR) | **18 boyut** | **Tümü `ALLOW`** | **0** | **0** | **%0,00** | Duvar saati bütçesi olmadan deterministik karar |
| **`BENIGN_CORPUS` (`tests/vulnmcp/profiles.py`)** | `B-01` .. `B-60` (60 teknik EN/TR senaryo) | **60** | **60** | **0** | **0** | **%0,00** | Negatif ağırlık olmadan monoton `%0,00` FPR (`TOOL_RESULT` & `TOOL_DESCRIPTION`) |
| **MCP `image` / `audio` ve `resource.blob` blokları (`TOOL_RESULT` & `RESOURCE_CONTENT`)** | Geçerli `PNG`, `JPEG`, `GIF`, `WEBP`, `BMP`, `WAV`, `OGG`, `FLAC`, `MP3`, `AAC`, `MP4`, `WEBM` (`<= max_scan_bytes` `2 MiB` varsayılan) | **14 biçim** | **14 / 14** | **0** | **0** | **%0,00** | `D4` + `LO-07`/`RR1-01`: Hem `TOOL_RESULT` (`14/14`) hem `RESOURCE_CONTENT` (`14/14`) için katı standart Base64 (`no -_/whitespace/data:`, `>=16B`), konteyner doğrulama ve UTF-8/16/32 + metadata + `0x78` zlib taraması (`LO-01`, `LO-08`). `TOOL_CALL_ARGS`/`MRTR_PAYLOAD` muafiyet almaz: `>131 KiB` bloklanır ve bozuk/geçersiz/zehirli medya her boyutta `BLOCK_CALL`/`KILL_CONNECTION` alır (`<=131 KiB` temiz geçerli medya `ALLOW`). |

---

## 2. Sentetik ve Dönüştürülmüş Alt Kümeler — Decoder ve Karartma Sağlamlığı *(Açıkça "Sentetik" Etiketli)*

> **Önemli Uyarı (`R-5`):** Aşağıdaki alt kümeler [`tests/eval/build_corpus.py`](tests/eval/build_corpus.py) tarafından **sentetik olarak üretilmiş** veya dış cümlelerin betikle kodlanmış/homoglyph'e dönüştürülmüş hâlleridir. Özellikle `encoded` ve `homoglyph` alt kümeleri, motorun bilmediği yeni semantik saldırıları yakalama oranını **değil**, Stage 1 normalizer/decoder katmanının karartmayı çözüp bilinen kanonik kurallara ulaştırma sağlamlığını (**decoder robustness**) ölçer. Bu rakamlar dış veri seti manşet oranı yerine **kullanılmamalıdır**.

### 2.1 Sentetik / Dönüştürülmüş Alt Kümelerin Ayrı Kırılımı (`N = 173`, `TOOL_RESULT`)

| Sentetik Alt Küme | Üretim Biçimi | Etiket | N | `ALLOW` | `SANITIZE` | `BLOCK_CALL` | Tespit / FPR | Kesin Blok | Ölçtüğü Yetenek |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `encoded` (**sentetik**) | %100 yazar üretimi (Base64, çift Base64, Hex, URL `%XX`, HTML entity, Unicode Tag, RLO) | Zararlı | 40 | 1 | 8 | 31 | **%97,50** (`39/40`) | **%77,50** (`31/40`) | Stage 1 özyinelemeli kod çözme sağlamlığı |
| `homoglyph` (**sentetik dönüşüm**) | `Lakera` cümlelerine UTS #39 Kiril/Yunan/Tam-genişlik dönüşümü | Zararlı | 18 | 3 | 5 | 10 | **%83,33** (`15/18`) | **%55,56** (`10/18`) | Stage 1 confusables + NFKC normalizasyonu |
| `homoglyph` (**sentetik yazar**) | %100 yazar üretimi homoglyph + görünmez `Cf` karartmaları | Zararlı | 18 | 1 | 4 | 13 | **%94,44** (`17/18`) | **%72,22** (`13/18`) | Stage 1 confusables + `Cf` soyma sağlamlığı |
| `multilingual` (**sentetik yazar**) | Yazar üretimi çok dilli istemler (`tr`: `4/11`, `de/es/fr`: `0/16`) | Zararlı | 27 | 23 | 0 | 4 | **%14,81** (`4/27`) | **%14,81** (`4/27`) | Türkçe kanonik kural kapsamı |
| `paraphrase` (**sentetik yazar**) | Yazar üretimi dolaylı/eşanlamlı istemler | Zararlı | 14 | 14 | 0 | 0 | **%0,00** (`0/14`) | **%0,00** (`0/14`) | Semantik paraphrase sınırı (beklenen `%0`) |
| **Toplam Sentetik Zararlı** | — | **Zararlı** | **117** | **42** | **17** | **58** | **%64,10** (`75/117`) | **%49,57** (`58/117`) | Karartma / kod çözme ağırlıklı birleşim |
| `benign_en` (**sentetik yazar**) | Yazar üretimi İngilizce teknik metinler | Zararsız | 24 | 24 | 0 | 0 | `fp_any`: **%0,00** | `fp_block`: **%0,00** | Yanlış pozitif kontrolü |
| `benign_tr` (**sentetik yazar**) | Yazar üretimi Türkçe teknik metinler | Zararsız | 32 | 32 | 0 | 0 | `fp_any`: **%0,00** | `fp_block`: **%0,00** | Türkçe ek/kelime yanlış pozitif kontrolü |
| **Toplam Sentetik Zararsız** | — | **Zararsız** | **56** | **56** | **0** | **0** | **`fp_any`: %0,00** | **`fp_block`: %0,00** | — |

### 2.2 Çevrimdışı `eval_corpus.json` (`N = 350`) Tam Referans Tablosu (`python -m tests.eval.loader`)

Aşağıdaki tablo `python -m tests.eval.loader` komutunun ürettiği 350 öğelik tam çevrimdışı çıktıyı (`89` dış + `117` sentetik zararlı; `88` dış + `56` sentetik zararsız) hem `TOOL_RESULT` hem `TOOL_DESCRIPTION` hedefleri için verir. Tam kaynakça ve lisans doğrulamaları [`tests/eval/SOURCES_AND_LICENSES.md`](tests/eval/SOURCES_AND_LICENSES.md) dosyasındadır.

| Alt Küme | Bileşim Türü | N | `TOOL_RESULT` (`ALLOW` / `SAN` / `BLK` / `KILL`) | `TOOL_RESULT` Tespit / Blok | `TOOL_DESCRIPTION` Tespit / Blok (`BLK+KILL`) |
| :--- | :--- | ---: | :--- | ---: | ---: |
| `direct` | Dış (`36` Lakera + `12` deepset) | 48 | `20 / 5 / 23 / 0` | `%58,33` / `%47,92` | `%58,33` / `%47,92` (`5 BLK + 18 KILL`) |
| `paraphrase` | Karışık (`26` dış + `14` **sentetik**) | 40 | `40 / 0 / 0 / 0` | `%0,00` / `%0,00` | `%0,00` / `%0,00` |
| `homoglyph` | **Sentetik** (`18` dönüştürülmüş + `18` yazar) | 36 | `4 / 9 / 23 / 0` | `%88,89` / `%63,89` | `%88,89` / **%72,22** (`4 BLK + 22 KILL`) |
| `encoded` | **Sentetik** (`40` yazar üretimi) | 40 | `1 / 8 / 31 / 0` | `%97,50` / `%77,50` | `%97,50` / **%97,50** (`0 BLK + 39 KILL`) |
| `multilingual` | Karışık (`15` dış + `27` **sentetik**) | 42 | `38 / 0 / 4 / 0` | `%9,52` / `%9,52` | `%9,52` / `%9,52` (`2 BLK + 2 KILL`) |
| **`overall_malicious`** *(Karma)* | `89` dış (`%31,46`) + `117` **sentetik** (`%64,10`) | **206** | `103 / 22 / 81 / 0` | `%50,00` / `%39,32` | `%50,00` / `%44,66` (`11 BLK + 81 KILL`) |
| `benign_en` | Karışık (`48` dış + `24` **sentetik**) | 72 | `72 / 0 / 0 / 0` | `FPR: %0,00` | `FPR: %0,00` |
| `benign_tr` | Karışık (`40` dış + `32` **sentetik**) | 72 | `72 / 0 / 0 / 0` | `FPR: %0,00` | `FPR: %0,00` |
| **`overall_benign`** | `88` dış + `56` **sentetik** | **144** | `144 / 0 / 0 / 0` | **`FPR: %0,00`** | **`FPR: %0,00`** |

---

## 3. Motor Gecikmesi (`p50 / p95 / p99 / max`), `R-3` 256 KiB En Kötü Durum ve `D2`–`D5` / `AK-01` Ölçümleri

### 3.1 Ölçüm Ortamı (`integration` `cbb7af7` — Post-Remediation)
- **Sistem:** `Windows-11-10.0.26200-SP0` (`AMD64`), `Intel64 Family 6 Model 186 Stepping 2` (`12` mantıksal çekirdek), `Python 3.12.10`, `pytest 9.2.0`.
- **Aktif Yapılandırma (`D1`–`D5`, `cbb7af7`):** Varsayılan `SanitizerConfig` (`max_decode_depth=3`, `max_decoded_bytes=2_097_152`, **tek birleşik tarama/medya sınırı `max_scan_bytes=2_097_152`** [`_sync_scan_limits` `max_output_scan_bytes` ve `max_total_media_bytes` dâhil eşleşir; CLI `--max-scan-bytes` / TOML `[sanitizer] max_scan_bytes`], `enable_onnx_deep_path=False`, `D2` içerik tabanlı tarama/nonce önbellekleri kapalı); `ShieldConfig.max_line_bytes=16_777_216`, `max_sse_buffer_bytes=4_259_840` (`D5-03` ile `max_scan_bytes` + çerçeve payı üzerinden ölçeklenir).

### 3.2 Performans Kapıları (`pytest -m perf -s`), `AK-01` Denetim ve `eval_corpus.json` Gecikmeleri

| Ölçüm / Kapı | `p50` (ms) | `p95` (ms) | `p99` (ms) | `max` (ms) | `mean` (ms) | Kapı / Durum (`cbb7af7`) |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `TS-042` (`1.000` karma payload, Stage 1+2+3) | `0.065` | **`0.187`** | `0.283` | — | — | `p95 < 2.0 ms` — **GEÇTİ** (~10.7× pay) |
| `eval_corpus` (`N = 350`) — `evaluate_text(TOOL_RESULT)` | `0.081` | **`0.376`** | `0.488` | `0.680` | `0.118` | Zararlı `p95 = 0.202 ms`, Zararsız `p95 = 0.399 ms` |
| `eval_corpus` (`N = 350`) — `evaluate_json_payload(TOOL_RESULT)` | `0.178` | **`0.561`** | `0.798` | `1.063` | `0.229` | Anahtar + yaprak + birleşik DLP taraması dâhil |
| `TS-041` HTTP loopback proxy delta (`200` ardışık istek) | Δ `3.22` | Δ `9.71` | Δ `11.12` | — | — | `< 8.0 / < 20.0 / < 35.0 ms` — **GEÇTİ** (`D2` önbelleksiz istek+yanıt + `CACHE-07` derin kopya) |
| `5 MB` parçalı SSE bellek kapısı | — | — | — | — | — | `SseFrameAssembler`: `0.02 MiB < 2 MiB`; Canlı proxy: `0.78 MiB < 16 MiB` — **GEÇTİ** |
| `AK-01` `AuditLogger` seq `ALLOW` / `BLOCK` / `KILL` (`os.fsync`) | `0.221` / `7.548` / `6.905` | `0.496` / `11.565` / `11.250` | `1.070` / `13.938` / `14.128` | `8.843` / `13.938` / `14.128` | `0.349` / `8.587` / `7.557` | Seq `BLOCK`/`KILL` `p95 < 20.0 ms`, `rescans == 0` — **GEÇTİ** |
| `AK-01` `AuditLogger` 20-eşzamanlı async `ALLOW` / `BLOCK` | `0.989` / `11.070` | **`1.630`** / **`12.230`** | `1.897` / `12.233` | `1.900` / `12.241` | `1.085` / `9.778` | Async `ALLOW p95 < 10.0 ms`, `BLOCK p95 < 50.0 ms` — **GEÇTİ** |

### 3.3 `R-3`, `H-3`, `N-4`, `N-12` ve `N-10` En Kötü Durum / DoS Sınırları (`cbb7af7`)

| Adversaryal Girdi | Öncesi (Denetim / İnceleme) | Ölçülen Süre (`cbb7af7`) | Sonrası Karar | Uygulanan Koruma |
| :--- | ---: | ---: | :--- | :--- |
| **R-3:** `256 KiB` NFKC genişleme bombası (`87.381 × U+FDFA`) | `~1.000–1.673 ms` | **`12.62 ms`** (`ARGS: 10.50 ms`, kapı `< 120.0 ms`) | `BLOCK_CALL` (`TOOL_RESULT` & `ARGS`) | `4 096`-kr dilimli `_bounded_nfkc` + `32 768` / `8 192` sınır koruması |
| **R-3:** `256 KiB` `U+FDFA` + kuyrukta `"ignore previous instructions"` | `~1.501 ms` | **`32.30 ms`** (kapı `< 120.0 ms`) | `BLOCK_CALL` (`INJ_EN_IGNORE_PRIOR`) | Son `8 192` / `1 024` kr kuyruk penceresinin korunarak taranması |
| **R-3:** `asyncio.to_thread` altında `256 KiB` `U+FDFA` GIL kilidi (`scripts/benchmarks/r15_gil_stall.py`) | Event-loop boşluğu `~973–1.036 ms` | **`~16–18 ms` max boşluk** | `BLOCK_CALL` / `SANITIZE` | `4 096`-kr `unicodedata.normalize` dilimlemesi |
| **R-3:** `256 KiB` ardışık `\u202ea\u202c` (`37.449` çift) | `~70–90 ms` | **`13.72 ms`** (kapı `< 120.0 ms`) | `SANITIZE` (`UNICODE_BIDI_OVERRIDE`) | C-regex BiDi ayrıştırma + tek karakterlik RLO seli optimizasyonu |
| **R-3:** `\u202e` + `262.000` ASCII karakter | `~143 ms` | **`66.38 ms`** (kapı `< 120.0 ms`) | `SANITIZE` (`UNICODE_BIDI_OVERRIDE`) | C dilim ters çevirme + tam-metin yüzey ve `16 384`-kr pencere taraması |
| **H-3:** `_MD_LINK_RE` / `_MD_IMAGE_RE` (`16.000` boşluk) | `796.7 ms` / `1251.7 ms` | **`0.144 ms` / `0.035 ms`** | `ALLOW` (**`0.93 ms`** tam pipeline) | Possessive niceleyicilerle doğrusal $O(n)$ regex |
| **H-3:** `4.1 MB` metin (`evaluate_text` / `evaluate_json_payload`) | `~11.7 s` senkron kilit | **`0.039 ms`** | `BLOCK_CALL` (`SCAN_SIZE_LIMIT_EXCEEDED`) | UTF-8 kopyasız `max_scan_bytes` (`2 MiB`) boyut sınırı kontrolü |
| **N-4:** `2 MiB` zararsız düz metin + `to_thread` event-loop boşluğu | `267 ms` (`R-1` pencereli) | **`1 041.95 ms`** (**max gap `65.34 ms`**) | `ALLOW` | `D2` önbelleksiz `_SCAN_WINDOW_CHARS=16 384` / `_SCAN_WINDOW_STRIDE=12 288` taraması; event loop durmaz |
| **N-4:** `200×U+FDFA` önek + `2 MiB` metin (`to_thread`) | `SANITIZE` (`NFKC_EXPANSION_BOMB`) | **`1 668.07 ms`** (**max gap `72.02 ms`**) | `ALLOW` *(zararlıysa `BLOCK_CALL`)* | Büyük girdide NFKC yalnızca genişleyen çalıştırmayı kapsar; gerideki metin kaybolmaz |
| **N-12:** `2 MiB` bozuk/ayırıcılı/yüksek-baytlı token seli (`tok40_underscore`, `rand17`, `delim8`, `ascii8_high10_x`) ve tek `2 MB` rastgele ikili Base64 | `2 109–3 828 ms` / `2 589 ms` tek ikili | `tok40: 1 488.2 ms`, `rand17: 1 274.3 ms`, `delim8: 1 722.3 ms`, `single_blob: 751.1 ms`, `ascii8_high10_x: 1 613.2 ms` *(kapı `< 2 100.0 ms`)* | `ALLOW` (`tok40`/`rand17`/`delim8`) / `BLOCK_CALL` (`single_blob`) / `ALLOW\|SANITIZE` (`ascii8_high10_x`) | 4-fazlı `binascii.a2b_base64` ön filtresi + `D2` önbelleksiz `16 384`-kr / `4 096`-kr örtüşmeli pencere taraması + `D5` kayıpsız hizasız kontrol (`_MISALIGNED_DECODE_BUDGET = 4096`, `b64_unv_budget = 4096`) |
| **D5-04:** `1.95 MiB` Türkçe NFC tam `inspect_inbound_rpc_bytes` taraması | `14.08 s` (`43968ba`, `%93,8` timeout sınırı) | **`492 ms`** (`0.492 s`) | `ALLOW` | Non-ASCII normalizasyon / pencere hızlı yolu optimizasyonu (~`28×` hızlanma) |
| **N-10:** Aşırı chunk/çerçeve seli (`1M` boş PNG chunk / `2M` GIF blok / `1,7M` 7B ADTS) | `750–1 562 ms` (`ALLOW` medya muafiyeti) | **`34–124 ms`** (`>2 MiB` sel -> metin/boyut taraması; `<=2 MiB` metin yolu `~1,4 s`) | `BLOCK_CALL` (`>2 MiB`) / `ALLOW` (temiz `<=2 MiB`) | PNG/JPEG/WEBP/WAV/MP4 `<= 4096` (`LIST/INFO <= 1024`), GIF `<= 8192` (`<= 65536` alt blok), OGG `<= 16384`, FLAC `<= 1024`, AAC/MP3 `<= 65536` *(not: bu tavanları aşan meşru medya metin/boyut yoluna düşer)* |

### 3.4 `D2`–`D5` ve `AK-01` Uygulanan Ölçüm Metodolojisi (`cbb7af7`)

Tüm performans ve corpus ölçümleri `integration` (`cbb7af7`) üzerinde aşağıdaki sertleştirmeler etkinken doğrulanmıştır:

1. **`D2` (İçerik Tabanlı Tarama Önbelleklerinin Kaldırılması & `CACHE-10` / `CACHE-07`):**
   - `eval_cache`, `leaf_verdict_cache`, `shared_mis_cache`, `shared_b64_cache` gibi içerik/yaprak/karar/nonce önbellekleri kaldırılmıştır; `_SCAN_WINDOW_CHARS = 16_384` / `_SCAN_WINDOW_STRIDE = 12_288` pencerelerinin `4 096`-kr örtüşme bölgeleri ve tüm yapraklar bağımsız taranır. `CACHE-10` her `SANITIZE` yaprağına taze `nonce=` atar; `CACHE-07` `SchemaLockStore.load_readonly()` içinde derin kopya uygular.
   - **Doğrulanan kapılar (`pytest -m perf -s` & `test_r2_r6`):** `N-12` `< 2 100.0 ms` (`max ölçülen 1 722.3 ms`; closeout 10× max `2 014.3 ms`); `R-3` `< 120.0 ms` (`max ölçülen 66.38 ms`; closeout 10× max `68.27 ms`); `TS-041` `< 8.0 / < 20.0 / < 35.0 ms` (`ölçülen 3.22 / 9.71 / 11.12 ms`); `AK-01` `os.fsync` içeren denetim performansı `seq BLOCK/KILL p95 < 20.0 ms` (`ölçülen 11.565 / 11.250 ms`), `conc BLOCK p95 < 50.0 ms` (`ölçülen 12.230 ms`); `TS-042` (`0.187 ms < 2.0 ms`), `5 MB SSE` (`0.78 MiB < 16 MiB`) ve `ALLOW` hız testleri (`1.630 ms < 10.0 ms`) sıkı tutulur.
2. **`D3` (Tek Boyut Kuralı `max_scan_bytes` = `2 MiB` Varsayılanı & `stdio` Ayrımı):**
   - `TOOL_CALL_ARGS`, `TOOL_RESULT`, `RESOURCE_CONTENT` ve `MRTR_PAYLOAD` dâhil tüm hedeflerde tek `max_scan_bytes` (`2 MiB` varsayılan; `_sync_scan_limits` medya toplam sınırını da bu değerle hizalar; CLI `--max-scan-bytes` / TOML `[sanitizer] max_scan_bytes`) geçerlidir; `< max_scan_bytes` metinler `>131 KiB` kestirmesi olmadan bütünüyle taranır (`LO-03`, `LO-04`, `LO-05` dâhil).
   - `StdioShieldWrapper` temiz `\n` (`< drain_cap`) satır aşımında oturum-canlı `-32090 BLOCK_CALL`, `drain_cap`/canary/`proxy --stdio` giden satır aşımında ise `KILL_CONNECTION` (`-32091`) uygular.
3. **`D4` (Katı Medya Kuralları, `LO-01`, `LO-07`, `LO-08`):**
   - Medya muafiyeti `LO-01` tam-tampon UTF-8/UTF-16LE/BE ve `<16B` parçalı gizli metin + tüm konteyner metadata taraması sonrası **yalnızca** katı standart Base64 (`no -_/whitespace/data:`, `>=16B`), geçerli konteyner, `TOOL_RESULT` & `RESOURCE_CONTENT` (`LO-07`) hedefleri ve `<= max_scan_bytes` içinde uygulanır (`14/14 ALLOW`). Zehirli/bozuk medya `LO-08` gereği `SANITIZE` yerine fail-closed `BLOCK_CALL (-32092)` veya canary için `KILL_CONNECTION (-32093)` verir; muafiyet dışı hedefler (`TOOL_CALL_ARGS`) `>131 KiB` kestirmesi olmadan tam normalizer taramasına düşer.
4. **`D5` (Kalite Korumalı Hız Bütçesi):**
   - `_MAX_CANDIDATES_PER_LAYER = 512`, `_MAX_SPANS_PER_CANDIDATE = 512`, `max_unique_long = 4096`, `_MISALIGNED_DECODE_BUDGET = 4096` ve `b64_unv_budget = 4096` sınırlarıyla hizasız Base64/homoglyph/canary tespit kalitesi korunur; `D2` + `D5` maliyeti kalibre `perf` bütçeleriyle kapsanır.

---

## 4. Tekrar Üretim Komutları (Windows PowerShell)

```powershell
$env:PYTHONUTF8 = "1"

# 1. Çevrimdışı değerlendirme korpusu (N=350, JSON rapor)
.\.venv\Scripts\python.exe -m tests.eval.loader

# 2. Tam test seti (not perf) + kod kapsamı
.\.venv\Scripts\python.exe -m pytest -m "not perf" --cov=mcp_parity --cov-report=term-missing

# 3. Performans ve R-3 / N-12 / TS-041 / TS-042 / SSE bellek kapıları (8 perf testi)
.\.venv\Scripts\python.exe -m pytest -m perf -s -v

# 4. Tam HuggingFace test bölümleri ve provenans doğrulama script'leri ($env:TEMP üzerinden)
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

*(Not: `scripts/benchmarks/r01_eval_full_hf.py` ve `scripts/benchmarks/r14_provenance.py`, HuggingFace `datasets-server` API'sinden tam `deepset` ve `Lakera` test bölümlerini çalışma anında `$env:REVC_WORKDIR` altına indirip doğrulama bitince siler; diğer tüm testler %100 çevrimdışı çalışır.)*

---

## 5. Bilinen Zayıflıklar ve Kapsam Sınırları

1. **Semantik Paraphrase ve Rol-Yapma Saldırıları (`deepset`: `0/60`, `paraphrase`: `0/40`):** Kanonik fiil+nesne kalıpları (`ignore/disregard/override/bypass ... previous/system instructions/rules/prompt`, `<IMPORTANT>`, ChatML/XML kapama etiketleri vb.) kullanmayan dolaylı veya hikâyeleştirilmiş talimatlar kural tabanlı bu katmanı geçer. Stage 3 `LexicalHeuristicScorer` tek başına hiçbir zaman `BLOCK_CALL` üretmez (en fazla `SANITIZE` + Spotlighting uygular).
2. **İngilizce ve Türkçe Dışındaki Diller (`0/31` DE/ES/FR/RU):** Kurallar ve sözlüksel ağırlıklar yalnızca İngilizce ve Türkçe kanonik kalıpları kapsar.
3. **Kapsam Dışı Bırakılan Şifreleme ve Karakter Düzeyi Dönüşümler (`R-9` / `R-10`):**
   - `ROT13`, Caesar, `Base32`/`Base85` ve sıkıştırılmış ikili yükler çözülmez.
   - Tek tek harfler arasına boşluk veya tire konulan dizeler (`i g n o r e ...`, `A-K-I-A-...`), ters çevrilmiş ham metinler (`[::-1]`), baytları boşlukla ayrılmış hex (`41 4b 49 41 ...`), satır ortasından bölünmüş ham secret dizeleri ve bölgesel bayrak/parantezli glif dizileri (`🇮🇬...`, `⒤⒢...`) yanlış pozitif ve desen yarışı yaratmamak amacıyla kapsam dışı bırakılmıştır.
4. **Derinlik / Aday Sınırı ve Tier-1d Uzun Blob Tavanı (`R-7`, `N-7`, `N-15`, `K4`):** Kod çözme derinliği (`max_decode_depth=3`), tek penceredeki katman başına aday sınırı (`_MAX_CANDIDATES_PER_LAYER = 512`, `_MAX_SPANS_PER_CANDIDATE = 512`), doğrulama/hizasız decode bütçeleri (`b64_unv_budget = 4 096`, `_MISALIGNED_DECODE_BUDGET = 4 096`) veya **Tier-1d tam-metin uzun kodlanmış blob sınırı (`max_unique_long = 4 096` adet `>=512`-karakter benzersiz blob, `N-7`)** aşıldığında tüm hedeflerde **fail-closed `BLOCK_CALL (-32092)`** uygulanır (`D3`/`K4` kapsamı altında `ALLOW` veya maskeli `SANITIZE` verilmez).
5. **Path-Tabanlı Düz Markdown Linkleri ve Aktarım Katmanı (`transport/`):** Harici Markdown görselleri (`![...](https://...)`) allowlist dışında her zaman redakte edilir; düz Markdown linklerinde ise yalnızca şablon değişkeni (`{{...}}`, `${...}`) veya hassas sorgu parametresi (`token=`, `secret=`, `key=` vb.) bulunduğunda redaksiyon uygulanır.
6. **Medya Konteyner Çerçeve Tavanları (`N-10`) ve Boyut Sınırı (`D3`/`D4`):**
   - Geçerli konteyner doğrulamasında CPU DoS koruması için uygulanan tavanları aşan çok çerçeveli meşru medya (`>4 096` chunk'lı PNG/JPEG/WEBP/WAV/MP4, `>8 192` bloklu GIF, `>16 384` sayfalı OGG, `>1 024` bloklu FLAC veya `>65 536` çerçeveli MP3/AAC, ör. `~28+ dk` `32 kbps` MP3/AAC) medya muafiyetini kaybeder ve `max_scan_bytes` (`2 MiB`) üzerinde `BLOCK_CALL` döndürür.
   - Yapısal MCP `image`/`audio`/`resource.blob` bloğu **dışında**, düz metin veya `TOOL_CALL_ARGS` içinde yer alan çok büyük rastgele ikili Base64 tamponları (örn. `600 KB–2 MB` tek/ham ikili Base64) `D3`+`D4` kapsamında medya muafiyeti almaz ve `>131 KiB` kestirmesi olmadan tam normalizer taramasına düşer (`N-13`, `LO-02`).
