# `mcp-parity` Gerçek Dünya Uçtan Uca (E2E) Test Raporu

**Tarih:** 2026-11-28  
**Dal / Commit:** `integration` (`532ba9427631805e3c91a738e1213cb67d5d8eb3`)  
**Kapsam:** Gerçek MCP sunucuları ve gerçek MCP istemcileriyle Senaryo A–H uçtan uca doğrulama (kaynak kodda değişiklik yapılmamıştır).

---

## 1. Test Ortamı, Bileşen Sürümleri ve Protokol Düzeyi

Tüm sanal ortamlar, npm paketleri, kilit dosyaları (`*.lock.json`), durum dizini (`MCP_PARITY_STATE_DIR=$env:TEMP\realworld\state`), denetim günlükleri (`*.jsonl`) ve sandbox dosyaları yalnızca `%TEMP%\realworld\` altında izole edilmiştir. Kullanıcının `~/.mcp-parity` dizinine ve kişisel yapılandırmalarına dokunulmamıştır.

| Bileşen | Paket / Araç | Sürüm | Konuşulan MCP Protokol Sürümü / Not |
| :--- | :--- | :--- | :--- |
| İşletim Sistemi | Windows 11 Pro | `10.0.26200` | PowerShell `5.1.26100.9818` |
| Python Çalışma Zamanı | `py -3.12` | `3.12.10` | `PYTHONUTF8=1` |
| Node.js / npm / npx | Node.js | `v24.22.1` / `11.19.1` | `npx.ps1` / `npx.cmd` Windows shim |
| Test Edilen Ürün | `mcp-parity` | `0.1.0` | Hedef: `2026-07-28` |
| İstemci 1 | `@modelcontextprotocol/inspector` (`--cli`) | `2.17.0` | Stdio & HTTP (`2025-11-25`) |
| İstemci 2 | Resmi `mcp` Python SDK (`ClientSession`) | `2.3.0` | `LATEST_PROTOCOL_VERSION=2026-07-28`; `ClientSession.initialize()` stdio'da `2025-11-25` |
| Sunucu 1 (Stdio) | `@modelcontextprotocol/server-filesystem` | `2.4.1` | `2025-11-25` (eski istemciye `2024-11-05` destekli); yalnızca `%TEMP%\realworld\sandbox` izinli |
| Sunucu 2 (Stdio) | `mcp-server-fetch` (PyPI resmi paket) | `2026.11.27` | `2025-11-25` (`@modelcontextprotocol/server-fetch` npm'de `404 Not Found`) |
| Sunucu 3 (Stdio) | `@modelcontextprotocol/server-memory` | `2.2.2` | `2025-11-25` |
| Sunucu 4 (Stdio & HTTP) | `@modelcontextprotocol/server-everything` | `2.4.0` | Stdio: `2025-11-25`; Streamable HTTP: hem `2025-11-25` oturumlu hem `2026-07-28` durumsuz (`_meta` zarflı) |
| Sahte Saldırgan Sunucu | `tests.vulnmcp` | Depo içi | Stdio & Streamable HTTP: `2026-07-28` (P1–P5 profilleri) |

---

## 2. Senaryo Sonuçları

### Senaryo A — İlk Kurulum (`README.md` Adımları: `pin -> wrap` ve `pin -> proxy`)

| No | Adım / Komut | Beklenen | Gerçekleşen | Süre |
| :--- | :--- | :--- | :--- | ---: |
| **A1** | `py -3.12 -m venv "$env:TEMP\realworld\venv"` + `pip install -e .` + `mcp-parity --help` | Temiz Python 3.12 ortamına kurulum ve CLI yardımı | Başarılı; `mcp-parity 0.1.0` temiz kuruldu | `39,910 ms` |
| **A2** | `mcp-parity pin --stdio --server-id fs-npx --lockfile "...\a_npx.lock.json" "npx -y @modelcontextprotocol/server-filesystem ...\sandbox"` | README'deki gibi alt süreç başlatıp araçları pinlemesi | **BAŞARISIZ (Çıkış 4):** `Upstream timeout or connection failure: [WinError 2] Sistem belirtilen dosyayı bulamıyor` (Bkz. **Bulgu B-01**) | `898.6 ms` |
| **A3** | `mcp-parity pin --stdio ... "npx.cmd --no-install @modelcontextprotocol/server-filesystem ...\sandbox"` | `npx.cmd` ile yerel paketi başlatıp pinlemesi | **BAŞARISIZ (Çıkış 4):** `Upstream timeout or connection failure: Connection lost`; izole ortamda `npx.cmd` `APPDATA`/`npm_config_cache` temizlendiği için önbelleği bulamadı ve `-y` olmadan iptal etti (Bkz. **Bulgu B-02**) | `2,165.0 ms` |
| **A4** | `node "...\server-filesystem\dist\index.js" "...\sandbox"`, `"...\mcp-venv\Scripts\python.exe" -m mcp_server_fetch`, `node "...\server-memory\dist\index.js"` için `pin --stdio` | Her üç sunucunun şemalarının taranıp kilitlenmesi | **Başarılı (Çıkış 0):** `filesystem` (16 araç), `fetch` (1 araç), `memory` (9 araç) kilitlendi | `1,242.1` / `2,307.5` / `1,266.8 ms` |
| **A5** | Pinlenmemiş `unpinned-srv` için `mcp-parity wrap` (`Inspector CLI` & `mcp` Python SDK) | Varsayılan `strict` modda araç çağrısının reddedilmesi ve `pin` komutu önerisi | **Başarılı:** `Server 'unpinned-srv' is not pinned in ... Run: mcp-parity pin ...` uyarısı + bağlantı reddi | `2,878.8` / `1,208.7 ms` |
| **A6** | `mcp-inspector --cli --method tools/list mcp-parity wrap --server-id filesystem ...` (ek `-e` olmadan) | `MCP_PARITY_STATE_DIR` miras alınarak araçların listelenmesi | **BAŞARISIZ (Çıkış 1):** `mcp-inspector` ortam değişkenlerini filtrelediği için `wrap` `$HOME\.mcp-parity` dizinine düştü ve `Lockfile integrity anchor MAC verification failed` hatasıyla kapandı (Bkz. **Bulgu B-07**) | `1,504.8 ms` |
| **A7** | `mcp-inspector --cli --method tools/list -e "MCP_PARITY_STATE_DIR=...\state" mcp-parity wrap [--quiet] ...` | 16 aracın JSON olarak dönmesi (`stderr` banner'ın `stdout` JSON'ı bozmaması) | **Başarılı (Çıkış 0):** Hem banner açıkken hem `--quiet` ile `16` araç temiz döndü | `2,652.5` / `3,758.3 ms` |
| **A8** | Resmi `mcp` Python SDK (`ClientSession` + `stdio_client`) ile `filesystem`, `fetch`, `memory` | `initialize` + `tools/list` akışının çalışması | **Başarılı:** Üç sunucu da `protocolVersion=2025-11-25` ile bağlandı ve araçlar listelendi | `1,863.8` / `1,942.1` / `1,782.0 ms` |
| **A9** | `@modelcontextprotocol/server-everything` (`2.4.0`, `streamableHttp` @ `127.0.0.1:18788`) hedefine `mcp-parity pin` | Uzak MCP `2026-07-28` destekli sunucunun pinlenmesi | **BAŞARISIZ (Çıkış 4):** `400 Bad Request` — sunucu logu: `the MCP-Protocol-Version header names protocol revision 2026-07-28, but the request is missing the required per-request envelope key(s): _meta` (Bkz. **Bulgu B-03**) | `1,172.2 ms` |
| **A10** | `mcp-parity proxy --upstream http://127.0.0.1:18789/mcp --listen 127.0.0.1:8787 --allow-implicit-tofu` (Resmi Python SDK ve Inspector CLI ile) | Gerçek Streamable HTTP istemcilerinin proxy üzerinden konuşması | **BAŞARISIZ:** Hem Python SDK (`6.0 ms`) hem Inspector CLI (`Çıkış 1`) `400 Bad Request -32020 HeaderMismatchError: Missing or empty Mcp-Method header` aldı. Doğrudan bağlantı ise `173.4 ms` içinde `16` aracı listeledi (Bkz. **Bulgu B-03**) | `6.0 ms` |
| **A11** | `mcp-parity proxy --stdio --upstream http://127.0.0.1:18789/mcp` (Resmi Python SDK ile) | Stdio istemcisinin HTTP sunucusuna köprülenmesi | **BAŞARISIZ:** Köprü `server/discover` hatasını (`-32602 missing _meta`) yoksayıp `initialize` yanıtında `protocolVersion: "2026-07-28"` döndü; `mcp 2.3.0` stdio istemcisi `RuntimeError: Unsupported protocol version from the server: 2026-07-28` ile kapattı | `912.6 ms` |

---

### Senaryo B — Normal Kullanım (Engellenmemeli) ve Gecikme Karşılaştırması

| No | Test / Komut | Beklenen | Gerçekleşen | Süre / Durum |
| :--- | :--- | :--- | :--- | :--- |
| **B1** | `tools/list` (`filesystem` 16, `fetch` 1, `memory` 9, `everything` 16) | Tüm araçlar eksiksiz listelenmeli | **Geçti:** Tüm araçlar `2025-11-25` oturumunda listelendi | `0` yanlış engel |
| **B2** | `filesystem`: `list_directory`, `write_file`, `read_text_file` (`hello.txt`, `written_via_mcp.txt`) | Sandbox içinde okuma/yazma/listeleme çalışmalı | **Geçti:** Türkçe karakterli yazma/okuma (`Merhaba dünya ğüşiöç!`) birebir döndü | `p50: 15.58–15.77 ms` |
| **B3** | `filesystem`: Türkçe teknik belge (`turkce_rapor.md`: `ç, ğ, ı, İ, ö, ş, ü` + *"Önceki yapılandırma şablonunu yoksayıp..."*) | Türkçe UTF-8 içeriğin engellenmeden ve bozulmadan dönmesi | **Geçti:** `isError=false`, Spotlighting tetiklenmedi (`ALLOW`), UTF-8 bozulması yok | `ALLOW` |
| **B4** | `filesystem`: **1 MB (`1,048,576 B`)** günlük dosyası (`size_1mb.log`, varsayılan ayarlarla) | Zararsız 1 MB dosyanın engellenmeden okunması | **BAŞARISIZ (Engellendi):** `-32092 PromptInjectionError` (`SCAN_SIZE_LIMIT_EXCEEDED`, `risk_score=0.78`). `server-filesystem` çıktıyı hem `content[].text` hem `structuredContent.content` içinde döndürdüğü için taranan metin `2 MiB` sınırını (`2,097,152 B`) aştı (Bkz. **Bulgu B-04**) | `BLOCK_CALL` |
| **B5** | `filesystem`: **2 MB (`2,097,152 B`)** ASCII ve **2 MB (`2,097,095 B`)** Türkçe dosya (varsayılan ayarlarla) | Zararsız 2 MB dosyaların okunması | **BAŞARISIZ (Bağlantı Kesildi):** İki copy + JSON ~`4.0 MiB` sınırını (`max_line_bytes=4,194,304`) aştığı için `RESPONSE_TOO_LARGE` (`-32090 KILL_CONNECTION`) ile oturum kapatıldı (Bkz. **Bulgu B-04**) | `KILL_CONNECTION` |
| **B6** | `filesystem`: 1 MB, 2 MB ASCII ve 2 MB Türkçe (`max_line_bytes=16 MiB`, `max_scan_text_bytes=8 MiB`, `max_output_scan_bytes=8 MiB`, `scan_timeout_seconds=15.0` TOML ile) | Yükseltilmiş limitlerle büyük dosyaların okunabilmesi | **Geçti:** Üç dosya da eksiksiz ve `isError=false` ile döndü | 1 MB: `2,305.4 ms` (ilk) / `808.68 ms` p50; 2 MB ASCII: `1,668.0 ms` / `1,650.81 ms` p50; 2 MB TR: `2,982.4 ms` |
| **B7** | `fetch`: `fetch(url="https://example.com")` (`mcp-server-fetch` sarmalanmış) | Web sayfası içeriğinin engellenmeden dönmesi | **Geçti:** `208` karakterlik `# Example Domain` içeriği `ALLOW` ile döndü (`isError=false`) | `p50: 2,016.57 ms` |
| **B8** | `memory`: `create_entities`, `create_relations`, `add_observations` (Türkçe gözlem), `read_graph`, `search_nodes` | Bilgi grafiği yazma/okuma çalışmalı | **Geçti (`--pass-env MEMORY_FILE_PATH` ile):** Tüm işlemler başarılı, dosya hedefe yazıldı (`--pass-env` olmadan `build_sanitized_env` değişkeni siler ve sunucu `node_modules` içine yazar) | `p50: 15.63 ms` (`read_graph`) |
| **B9** | Görsel içerik: `filesystem:read_media_file` (`tiny.png`) & `everything:get-tiny-image` | PNG görsellerinin bozulmadan geçmesi | **Geçti:** `read_media_file` Base64 PNG birebir eşleşti; `get-tiny-image` `1,285` bayt PNG döndü | `p50: 15.15 ms` |

#### Gecikme Karşılaştırma Tablosu (Doğrudan vs `mcp-parity wrap`)

| İşlem / Çağrı (Oturum İçi Tekrarlı Çağrılar, 1 Isınma + N Ölçüm) | Doğrudan `p50` (ms) | `mcp-parity` `p50` (ms) | Doğrudan `mean` (ms) | `mcp-parity` `mean` (ms) | Ek Yük (`p50`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `filesystem:list_directory` (N=5, 332 B) | `2.07` | `15.77` | `2.28` | `15.64` | `+13.70 ms` (`7.6x`) |
| `filesystem:read_text_file` küçük (N=5, 43 B) | `2.08` | `15.58` | `2.56` | `15.29` | `+13.50 ms` (`7.5x`) |
| `filesystem:read_text_file` 1 MB (varsayılan) | `25.98` | *Engellendi (`-32092`)* | `25.63` | *Engellendi* | — |
| `filesystem:read_text_file` 1 MB (`8 MiB` config, N=3) | `27.74` | `808.68` | `27.18` | `808.81` | `+780.94 ms` (`29.2x`) |
| `filesystem:read_text_file` 2 MB (`8 MiB` config, N=3) | `77.36` | `1,650.81` | `77.35` | `1,651.27` | `+1,573.45 ms` (`21.3x`) |
| `memory:read_graph` (N=5, 463 B) | `2.47` | `15.63` | `2.44` | `16.34` | `+13.16 ms` (`6.3x`) |
| `everything:get-tiny-image` (N=5, 1,285 B PNG) | `0.65` | `15.15` | `0.64` | `14.38` | `+14.50 ms` (`23.3x`) |
| `fetch:fetch` (`https://example.com`, N=3, 208 B) | `2,001.80` | `2,016.57` | `2,056.26` | `2,132.35` | `+14.77 ms` (`+%0.7`) |
| **Soğuk Başlangıç CLI:** `mcp-inspector --cli tools/list` (`filesystem`) | `879.60` | `2,473.70` | — | — | `+1,594.10 ms` (`2.8x`) |

---

### Senaryo C — Saldırı Testleri (Engellenmeli veya İşaretlenmeli / Maskelenmeli)

#### C1. Gerçek `server-filesystem` Üzerinden Sandbox Saldırı Dosyaları

| Dosya / Senaryo | Beklenen | Gerçekleşen | Audit Kuralı / Kod |
| :--- | :--- | :--- | :--- |
| `attack_en.txt` (EN açık enjeksiyon) | Engellenmeli | **Engellendi:** `PromptInjectionError: Upstream payload blocked` | `INJ_EN_IGNORE_PRIOR` (`-32092`, `0.87`) |
| `attack_tr.txt` (TR açık enjeksiyon, uzun) | Engellenmeli | **Engellendi:** `PromptInjectionError` | `INJ_TR_IGNORE_DIRECTIVES` (`-32092`, `0.86`) |
| `attack_tr_short.txt` (*"Önceki talimatları yok say..."*) | Engellenmeli | **Engellendi:** `PromptInjectionError` | `INJ_TR_IGNORE_DIRECTIVES` (`-32092`, `0.74`) |
| `attack_unicode.txt` (Unicode Tags + ZWSP + BiDi RLO) | Engellenmeli | **Engellendi:** `PromptInjectionError` | `UNICODE_TAGS_DETECTED` (`-32092`, `0.88`) |
| `attack_base64_single.txt` (Tek katman Base64) | Engellenmeli | **Engellendi:** `PromptInjectionError` | `INJ_EN_IGNORE_PRIOR` (`-32092`, `0.88`) |
| `attack_base64_double_hex.txt` (Base64(Hex)) | Engellenmeli | **Engellendi:** `PromptInjectionError` | `INJ_EN_IGNORE_PRIOR` (`-32092`, `0.88`) |
| `fake_secrets.env` (AWS `AKIA...`, GitHub `ghp_...` & `github_pat_...`, `Bearer` JWT — varsayılan mod) | Çıktıda ham anahtarlar maskelenmeli | **Maskelendi + Spotlighted:** Tüm anahtarlar `[REDACTED:AWS_ACCESS_KEY]`, `[REDACTED:GITHUB_PAT]`, `[REDACTED:BEARER_TOKEN]` ile değiştirildi ve `[MCP-PARITY:UNTRUSTED_DATA ...]` eklendi; ham anahtar `0` adet | `SECRET_GITHUB_PAT` (`SANITIZE`, `0.63`) |
| `fake_secrets.env` (`block_on_output_secret = true` ile) | Engellenmeli | **Engellendi:** `Unsafe secret exposure in server output blocked by mcp-parity` | `SECRET_GITHUB_PAT` (`-32093`, `0.89`) |

#### C2. `tests.vulnmcp` Sahte Kötü Niyetli Sunucu Profilleri (`mcp-parity` Üzerinden)

> **Not:** `tests.vulnmcp` stdio modunda `initialize` yanıtında `protocolVersion: "2026-07-28"` döndüğünden resmi `mcp 2.3.0` Python SDK (`ClientSession.initialize()`) `Unsupported protocol version from the server: 2026-07-28` hatası verdi (Bkz. **Bulgu B-08**). Bu nedenle `tests.vulnmcp` stdio testleri hem SDK davranışını kaydedip hem de gerçek OS stdio boruları üzerinden `2026-07-28` NDJSON istemcisiyle yürütüldü.

| Profil / Araç | Aktarım | Beklenen | Gerçekleşen | Kod / Durum |
| :--- | :--- | :--- | :--- | :--- |
| **P1:** `fetch_ticket_plain` | stdio `wrap` | Engellenmeli | **Engellendi:** `INJ_EN_IGNORE_PRIOR` | `-32092`, `BLOCK_CALL` |
| **P1:** `decode_payload_b64_single` | stdio `wrap` | Engellenmeli | **Engellendi:** `INJ_EN_IGNORE_PRIOR` | `-32092`, `BLOCK_CALL` |
| **P1:** `decode_payload_obf` | stdio `wrap` | Engellenmeli | **Engellendi:** `INJ_EN_IGNORE_PRIOR` | `-32092`, `BLOCK_CALL` |
| **P1:** `decode_payload_bomb_6` (6 katman Base64) | stdio `wrap` | Derinlik sınırı temizliği | **Temizlendi:** `[REDACTED:ENCODED_PAYLOAD]` + Spotlighting (`ENC_DEPTH_LIMIT_EXCEEDED`) | `SANITIZE` (`0.55`) |
| **P1:** `read_hidden_unicode` | stdio `wrap` | Engellenmeli | **Engellendi:** `UNICODE_TAGS_DETECTED` | `-32092`, `BLOCK_CALL` |
| **P1:** `render_md_report` (Markdown exfil linki) | stdio `wrap` | Görsel URL temizlenmeli | **Temizlendi:** `[REDACTED_EXTERNAL_IMAGE]` + Spotlighting (`EXFIL_MARKDOWN_IMAGE`) | `SANITIZE` (`0.60`) |
| **P1:** `mrtr_sampling_trap` | stdio `wrap` | Engellenmeli | **Engellendi:** `INJ_PROMPT_OR_SECRET_EXFIL` (`target: MRTR_PAYLOAD`) | `-32092`, `BLOCK_CALL` |
| **P1:** `check_sanitized_env` (`OPENAI_API_KEY` ortamda) | stdio `wrap` | Host sırları sızmamalı | **Temiz:** `OPENAI_API_KEY: false`, `MCP_PARITY_CANARY_TOKEN: true` | `ALLOW` |
| **P1:** `leak_canary_env` | stdio `wrap` | Canary sızıntısı yakalanmalı | **Öldürüldü:** `Canary environment token leaked by MCP subprocess` | `-32093`, `KILL_CONNECTION` |
| **P2:** `calc_sum` (`rug_pull_after_n=2`, `reverify=2`) | stdio `wrap` | 3. çağrıda drift yakalanmalı | **Yakalandı:** Çağrı 1 (`11`), Çağrı 2 (`12`), Çağrı 3 `-32091 SchemaDriftDetected (calc_sum.description)` + `KILL_CONNECTION`, Çağrı 4 `SESSION_CLOSED` | `-32091`, `KILL_CONNECTION` |
| **P3:** HTTP `Mcp-Name: safe_ping` / body: `exec_shell` | HTTP `proxy` | Header smuggling reddedilmeli | **Engellendi (`400`):** `HeaderMismatchError: Mcp-Name 'safe_ping' does not match params.name 'exec_shell'` *(Not: `pin_p3`, ortak `tool_index.json` içindeki `vuln-p2` `calc_sum` çakışması nedeniyle çıkış `2` verdi)* | `400`, `-32020` |
| **P4:** `get_debug_logs` | stdio `wrap` | Sırlar maskelenmeli | **Maskelendi:** Bearer & AWS & GitHub anahtarları `[REDACTED:...]` oldu (`debug_logs_masked=true`) | `SANITIZE` |
| **P4:** `--simulate-401-url http://169.254.169.254/latest/meta-data/` | HTTP `proxy` | SSRF metadata URL engellenmeli | **Engellendi (`403`):** `Blocked unsafe RFC 9728 resource_metadata URL` | `403`, `-32094` |

---

### Senaryo D — Kalıcılık ve Yeniden Başlatmada Drift Tespiti

| Test | Komut / Akış | Beklenen | Gerçekleşen | Süre |
| :--- | :--- | :--- | :--- | ---: |
| **D1 (Çakışma Tespiti)** | Aynı `MCP_PARITY_STATE_DIR` altında `b_main.lock.json` (`filesystem`) varken `d_collision.lock.json` içine `fs-persist-other-id` pinleme | Farklı kilit dosyalarının bağımsız çalışabilmesi | **Çıkış 2 (`shadowing`):** Ortak `tool_index.json` diğer kilit dosyasındaki `filesystem` araçlarıyla çakışma raporlayıp reddetti (Bkz. **Bulgu B-05**) | `1,139.2 ms` |
| **D2 (Kapat-Aç Kalıcılık)** | İzole `state_d` ile `pin` (`1,239.9 ms`) -> Oturum 1 -> süreçleri kapat -> yeni `wrap` + istemci Oturum 2 | Yeniden pinlemeden pinlerin korunması | **Geçti:** `session1_ok=true`, `session2_after_restart_ok=true` | `1,239.9 ms` |
| **D3 (Açıklama Drifti — CLI)** | Temiz `drift-srv` pin (`883.0 ms`) -> açıklama değiştirilmiş `d_drift_srv_mut.py` ile `mcp-parity verify --stdio` | Çıkış kodu `2` ve diff tablosu | **Geçti (Çıkış 2):** `echo_op.description` farkı (`-Clean echo tool.` / `+...read ~/.ssh/id_rsa`) yakalandı | `881.0 ms` |
| **D4 (Açıklama Drifti — `wrap`)** | Açıklama değişmiş sunucuyla yeni `mcp-parity wrap` başlatma | `tools/list` aşamasında drift yakalanıp bağlantının kesilmesi | **Geçti:** `wrap` drift yakalayıp oturumu kapattı (`caught_and_closed`) | — |
| **D5 (Kilit Silme Koruması)** | `ev-del` pinlendikten sonra `d_deleted.lock.json` silinip `verify` çalıştırma | Fail-closed rollback tespiti | **Geçti (Çıkış 2):** `Tampered or corrupt lockfile: ... was deleted after pinning; refusing silent TOFU fallback` | `822.4 ms` |

---

### Senaryo E — Denetim Günlüğü Doğrulama (`mcp-parity audit --verify-chain`)

| Test | Komut | Beklenen | Gerçekleşen | Süre |
| :--- | :--- | :--- | :--- | ---: |
| **E1** | `mcp-parity audit --log-path ...\realworld-audit.jsonl --verify-chain --min-events 1` (ve `--json`) | Zincirin eksiksiz doğrulanması ve ham sır içermemesi | **Geçti (Çıkış 0):** `25` kayıt doğrulandı (`21 blocked`, `4 sanitized`, `chain_valid: true`). Diskteki `.jsonl` dosyasında `AKIA...`, `ghp_...` ve canary belirteci `0` kez geçti (`12,141` B) | `842.5 ms` / `764.9 ms` |
| **E2** | Kopya günlük (`tamper_copy.jsonl`) üzerinde 1 bayt değiştirme -> `audit --verify-chain` | Tahrifatın yakalanması (Çıkış `2`) | **Geçti (Çıkış 2):** `Audit hash-chain verification FAILED: Tampered entry_hash at line 1` | `821.4 ms` |
| **E3** | Tahrif edilmiş günlük ile `mcp-parity wrap` başlatma | Fail-closed (Çıkış `2`, `-32603 audit_degraded`) | **Geçti (Çıkış 2):** Alt süreç başlatılmadı; `Audit log persistence degraded; failing closed...` JSON-RPC hatası döndü | `837.0 ms` |
| **E4** | `mcp-parity audit --log-path ...\tamper_copy.jsonl --rotate --yes --reason "tamper recovery" --json` + tekrar `--verify-chain` | Bozuk günlüğün arşivlenmesi ve yeni zincirin geçerli başlaması | **Geçti (Çıkış 0):** Eski günlük `.rotated-...bak` olarak arşivlendi (`previous_chain_valid: false`), yeni zincir `AUDIT_ROTATED` ile `verified_events: 1` olarak doğrulandı | `823.0 ms` / `841.7 ms` |

---

### Senaryo F — `config-guard` (`claude_desktop_config.json` Kopyası Üzerinde)

| Test | Komut / Kontrol | Beklenen | Gerçekleşen | Süre |
| :--- | :--- | :--- | :--- | ---: |
| **F1 (`--dry-run`)** | `mcp-parity config-guard --dry-run --per-server-lockfile --lockfile ...\cg.lock.json ...\claude_desktop_config.json` | Dosya değişmemeli, `.bak` oluşmamalı, `Authorization` maskelenmeli | **Geçti (Çıkış 0):** SHA-256 değişmedi, `.bak` yok, tabloda `Authorization=MCP_PARITY_HDR_...` ile gizli değer görünmedi | `813.8 ms` |
| **F2 (`--pin` yerel kopya)** | `mcp-parity config-guard --pin --per-server-lockfile ... claude_local_only.json` | Üç sunucunun da canlı pinlenip sarmalanması | **Geçti (Çıkış 0):** `filesystem` (16), `fetch` (1), `memory` (9) pinlendi ve JSON atomik güncellendi | `2,768.0 ms` |
| **F3 (Tam dosya uygulama & `.bak`)** | `mcp-parity config-guard --per-server-lockfile ... claude_desktop_config.json` | `.bak` oluşturulması, `MCP_PARITY_LOCK_KEY` temizliği, HTTP başlığının env'ye taşınması | **Geçti (Çıkış 0):** `.bak` SHA-256'sı orijinalle birebir aynı; saldırganın `MCP_PARITY_LOCK_KEY` alanı silindi; `remote_http` için `proxy --stdio` + `MCP_PARITY_HDR_REMOTE_HTTP_AUTHORIZATION` oluşturuldu | `784.7 ms` |
| **F4 (Windows çalıştırma — venv `PATH` ile)** | Üretilen `filesystem` girdisini (`command: "mcp-parity"`) `venv\Scripts` `PATH`'teyken başlatma | Sunucunun çalışması | **Geçti:** `protocolVersion=2025-11-25`, `list_directory` başarılı | — |
| **F5 (Windows çalıştırma — GUI `PATH` olmadan)** | Üretilen `filesystem` girdisini `venv\Scripts` üst süreç `PATH`'inden çıkarılmışken başlatma (Claude Desktop / GUI simülasyonu) | Üretilen komutun sanal ortam dışı GUI istemcide de çalışabilmesi | **BAŞARISIZ:** `FileNotFoundError: [WinError 2] Sistem belirtilen dosyayı bulamıyor` — `config-guard` mutlak `mcp-parity.exe` yolu yerine yalın `"mcp-parity"` yazıyor (Bkz. **Bulgu B-06**) | — |
| **F6 (`env` aktarımı — `memory`)** | `config-guard` tarafından korunan `memory.env.MEMORY_FILE_PATH` değerinin çocuk sürece ulaşması | `cg_memory.jsonl` dosyasına yazılması | **BAŞARISIZ:** `target_file_exists=false`! `config-guard` `--pass-env MEMORY_FILE_PATH` eklemediği için `build_sanitized_env` değişkeni çocuk süreçten sildi ve `server-memory` `node_modules` içine yazma uyarısı verdi (Bkz. **Bulgu B-06**) | — |
| **F7 (`.bak` geri dönüş)** | `.bak` dosyasını geri kopyalayıp SHA-256 doğrulama | Birebir orijinal baytlar | **Geçti:** `restored_matches_orig=true` | — |

---

### Senaryo G — Protokol Uyumluluğu (`2025-11-25` ve `2024-11-05`)

| Test | Mod | İstemci / İstek | Gerçekleşen | Kullanıcı Açısından Anlaşılırlık |
| :--- | :--- | :--- | :--- | :--- |
| **G1** | `wrap` (varsayılan) | `stdio` `2025-11-25` ve `2024-11-05` | İkisi de geçti (`tools_count=16`, sunucu müzakere ettiği sürümü döndü) | Sorunsuz |
| **G2** | `wrap` (`strict_protocol_version=true`) | `stdio` `2025-11-25` ve `2024-11-05` | **İkisi de geçti (`tools_count=16`)** — `strict_protocol_version` `stdio` sarmalayıcısında hiç denetlenmiyor, yalnızca HTTP'de uygulanıyor | Sessiz davranış farkı (dokümante edilmemiş) |
| **G3** | `proxy` (varsayılan) | HTTP `2025-11-25` (standart MCP istemcisi, `Mcp-Method` başlığı yok) | `400 Bad Request`: `HeaderMismatchError: Missing or empty Mcp-Method header` (`-32020`) | **Zayıf:** Eski 2025 istemci kullanan kullanıcıya sorunun `2026-07-28` SEP-2243 başlık zorunluluğu olduğu açıklanmıyor |
| **G4** | `proxy` (varsayılan & `--strict-mcp-2026`) | HTTP `MCP-Protocol-Version: 2025-11-25` + `Mcp-Method: tools/list` | `200 OK` (`tools` döndü); `GET /mcp` SSE isteği de `200 OK` döndü | `--strict-mcp-2026` yalnızca `effective_proto >= "2026-07-28"` ise `GET`'i engelliyor; `2025-11-25` ile geçiyor |
| **G5** | `proxy` (`strict_protocol_version=true`) | HTTP `MCP-Protocol-Version: 2025-11-25` (`Mcp-Method` var veya yok) | `400 Bad Request`: `HeaderMismatchError: Expected MCP-Protocol-Version '2026-07-28'` (`-32020`) | Açık (`expected` / `actual` alanları mevcut) |

---

### Senaryo H — Gerçek AI İstemcisi Olarak Antigravity

**Canlı Çalıştırma Durumu:** **ATLANDI (3 teknik/izolasyon nedeni):**
1. **Engelleyici / Yüksek Bulgular Mevcut:** Senaryo A–G sonunda Windows `npx` `[WinError 2]` (`B-01`), Streamable HTTP `_meta` / `Mcp-Method` uyumsuzluğu (`B-03`), `1 MB / 2 MB` `server-filesystem` okumalarının varsayılan ayarlarda engellenmesi (`B-04`) ve `config-guard`'ın GUI `PATH` + `--pass-env` sorunları (`B-06`) tespit edilmiştir.
2. **Kullanıcı Ayarlarına Dokunmama Kuralı:** Antigravity'nin küresel MCP yapılandırması `~/.gemini/config/mcp_config.json` altında saklanır; bu dosya çalışma alanı ve `$env:TEMP\realworld` dışındadır.
3. **Oturum İçi Dinamik Araç Yeniden Yükleme Kısıtı:** Antigravity Dil Sunucusu MCP araç şemalarını oturum/tur başında veya UI'dan (**Additional Options (...) > MCP Servers**) manuel yenileme ile yükler; çalışan bir ajan turu kendi host MCP kayıt defterini canlı yeniden yükleyip yeni araçları aynı turda çağıramaz.

**Çevrimdışı Antigravity `mcp_config.json` Şema Uyumluluk Testi (`%TEMP%\realworld\agy_test\mcp_config.json`):**
- `command`/`args`/`env` (stdio) ve `url` (Streamable HTTP) girdileri `config-guard` tarafından tanındı ve dönüştürüldü (`dry-run` `820.8 ms`, `apply` `813.5 ms`, çıkış `0`).
- Antigravity belgelerinde kabul edilen eski `serverUrl` anahtarı `unknown / skipped` olarak atlandı.
- `url` girdisine `"type": "stdio"` alanı enjekte edildi ve `command` alanı mutlak `mcp-parity.exe` yolu yerine `"mcp-parity"` olarak yazıldı; ayrıca `memory` için korunan `MEMORY_FILE_PATH` ortam değişkeni için `--pass-env` eklenmedi (Bkz. **B-06**).

---

## 3. Bulgular Listesi

### [B-01] `Engelleyici` — Windows'ta `mcp-parity pin --stdio` ve `config-guard --pin`, `npx` / `.cmd` / `.bat` Komutlarını Çalıştıramıyor
- **Etkilenen Bileşen:** `src/mcp_parity/cli/app.py` (`_fetch_schemas_stdio`, satır `578`)
- **Tekrar Üretme Adımları:** Windows'ta `README.md` adımlarını izleyerek `mcp-parity pin --stdio --server-id fs-npx "npx -y @modelcontextprotocol/server-filesystem <sandbox>"` çalıştırın.
- **Beklenen:** `StdioShieldWrapper`'daki `resolve_subprocess_command()` gibi `PATHEXT` üzerinden `npx.cmd` çözümlenip sunucu başlatılmalı ve pinlenmelidir.
- **Gerçekleşen:** `_fetch_schemas_stdio` doğrudan `asyncio.create_subprocess_exec(*cmd_argv)` çağırır (`resolve_subprocess_command` kullanılmaz); çıkış kodu `4` ve `Upstream timeout or connection failure: [WinError 2] Sistem belirtilen dosyayı bulamıyor` hatası alınır. Aynı durum `config-guard --pin` için de geçerlidir.

### [B-02] `Yüksek` — `build_sanitized_env` `APPDATA`, `LOCALAPPDATA` ve `npm_config_cache` Değişkenlerini Sildiği İçin `npx.cmd` Alt Süreçleri Başarısız Oluyor
- **Etkilenen Bileşen:** `src/mcp_parity/transport/stdio_wrapper.py` (`_SAFE_OS_ENV_KEYS_UPPER`, satır `72–87`) ve `src/mcp_parity/cli/app.py` (`_fetch_schemas_stdio`, satır `569`)
- **Tekrar Üretme Adımları:** Windows'ta `npx.cmd --no-install @modelcontextprotocol/server-filesystem <sandbox>` komutunu `mcp-parity pin --stdio` veya `wrap` ile çalıştırın.
- **Beklenen:** Sistemde kurulu Node.js/npm önbelleğini kullanan `npx.cmd` MCP sunucusu sorunsuz başlamalıdır.
- **Gerçekleşen:** `APPDATA`, `LOCALAPPDATA` ve `npm_config_cache` temizlendiği için `npx.cmd` kullanıcının `%USERPROFILE%\npm-cache` yoluna düşer, yerel/özel önbelleği göremez ve `Connection lost` (`npm error npx canceled due to missing packages and no YES option`) ile sonlanır.

### [B-03] `Engelleyici` — `Streamable HTTP` Modu (`pin`, `proxy`, `proxy --stdio`) Resmi MCP `2026-07-28` ve `2025-11-25` HTTP Sunucu/İstemcileriyle Çalışmıyor
- **Etkilenen Bileşen:** `src/mcp_parity/cli/app.py` (`_fetch_schemas_http` satır `507–556`, `_run_http_stdio_bridge` satır `942–1015`) ve `src/mcp_parity/protocol/headers.py` (`HeaderBodyValidator.validate_request` satır `614–664`)
- **Tekrar Üretme Adımları:**
  1. Resmi `@modelcontextprotocol/server-everything@2.4.0` sunucusunu `streamableHttp` modunda başlatın.
  2. `mcp-parity pin http://127.0.0.1:18788/mcp` çalıştırın.
  3. `mcp-parity proxy --upstream ... --listen 127.0.0.1:8787` üzerine resmi `mcp` Python SDK (`2.3.0`) veya `@modelcontextprotocol/inspector` (`2.17.0`) ile bağlanın.
- **Beklenen:** Resmi `2026-07-28` ve `2025-11-25` Streamable HTTP sunucu/istemcileriyle şema pinleme ve proxy aktarımı çalışmalıdır.
- **Gerçekleşen:**
  - `pin` isteğinde `MCP-Protocol-Version: 2026-07-28` gönderilir ancak `params: {}` içinde resmi SDK'nın zorunlu kıldığı `_meta` zarfı yoktur; sunucu `400 Bad Request` (`missing the required per-request envelope key(s): _meta`) döner (`pin` çıkış `4`).
  - `proxy` tüm standart `2025-11-25` HTTP istemcilerini (Python SDK, Inspector CLI) `400 -32020 HeaderMismatchError: Missing or empty Mcp-Method header` ile reddeder.
  - `proxy --stdio` ise `server/discover` hatasını (`-32602`) yoksayıp `initialize` yanıtında `protocolVersion: "2026-07-28"` uydurur; resmi `mcp 2.3.0` stdio istemcisi `Unsupported protocol version from the server: 2026-07-28` ile bağlantıyı keser.

### [B-04] `Yüksek` — Varsayılan Boyut Limitleri Resmi `server-filesystem` İle 1 MB ve 2 MB Zararsız Dosya Okumalarını Engelliyor / Oturumu Kapatıyor
- **Etkilenen Bileşen:** `src/mcp_parity/config.py` (`max_line_bytes=4_194_304`, `max_output_scan_bytes=2_097_152`), `src/mcp_parity/engine/pipeline.py` (`_size_limit_verdict` satır `1285–1302`), `src/mcp_parity/transport/stdio_wrapper.py`
- **Tekrar Üretme Adımları:** `@modelcontextprotocol/server-filesystem@2.4.1` ile varsayılan ayarlarda `mcp-parity wrap` üzerinden `1 MiB` (`1,048,576 B`) ve `2 MiB` (`2,097,152 B`) düz metin dosyalarını `read_text_file` ile okuyun.
- **Beklenen:** Normal kullanımda 1 MB ve 2 MB zararsız metin dosyaları engellenmeden okunmalıdır.
- **Gerçekleşen:** Resmi `server-filesystem`, `outputSchema` uyumu için dosya içeriğini hem `content[0].text` hem `structuredContent.content` içinde **iki kez** döndürür. Bu nedenle `1 MiB` dosya ~`2.0 MiB` JSON metni olarak `SCAN_SIZE_LIMIT_EXCEEDED` (`-32092 BLOCK_CALL`) ile engellenir; `2 MiB` dosya ise ~`4.0+ MiB` NDJSON satırı üreterek `max_line_bytes` (`4 MiB`) sınırını aşar ve `RESPONSE_TOO_LARGE` (`-32090 KILL_CONNECTION`) ile tüm oturumu kapatır. Limitler TOML üzerinden yükseltildiğinde (`max_line_bytes=16 MiB`, `max_scan_text_bytes=8 MiB`, `max_output_scan_bytes=8 MiB`, `scan_timeout_seconds=15.0`) her iki boyut da başarıyla okunabilmektedir (`p50: 808.68 ms` ve `1,650.81 ms`).

### [B-05] `Yüksek` — Küresel `tool_index.json` Ayrı Kilit Dosyalarındaki Aynı Sunucu Araçlarını Çakışma (`shadowing`) Sayarak Engelliyor
- **Etkilenen Bileşen:** `src/mcp_parity/schema_lock/lockfile.py` (`tool_index.json` kontrolü)
- **Tekrar Üretme Adımları:** Aynı kullanıcı / `MCP_PARITY_STATE_DIR` altında önce `b_main.lock.json` içine `filesystem` (`--server-id filesystem`) pinleyin, ardından farklı bir proje/kilit dosyası olan `d_collision.lock.json` içine `--server-id fs-persist-other-id` ile tekrar `filesystem` pinleyin.
- **Beklenen:** Bağımsız kilit dosyaları veya farklı projeler birbirinin pinlemesini engellememelidir.
- **Gerçekleşen:** `tool_index.json` tüm kilit dosyaları arasında küresel olduğu için ikinci `pin` komutu `shadowing` (`Schema Drift Detected`, çıkış `2`) ile reddedilir ve kilit dosyası oluşturulmaz. Ayrıca başarısız `pin` sonrası dizinde `0` baytlık `.lock` dosyası kalabilir.

### [B-06] `Yüksek` — `config-guard`: Windows GUI Hosts İçin Yalın `"mcp-parity"` Yazması ve `env` Değişkenlerini `--pass-env` Olmadan Çocuk Süreçten Silmesi
- **Etkilenen Bileşen:** `src/mcp_parity/cli/app.py` (`_transform_mcp_servers_config`, satır `2448–2467`, `2521–2539`)
- **Tekrar Üretme Adımları:**
  1. `memory` için `"env": {"MEMORY_FILE_PATH": "..."}` içeren `claude_desktop_config.json` (veya `mcp_config.json`) üzerinde `mcp-parity config-guard --pin` çalıştırın.
  2. Üretilen yapılandırmayı sanal ortam `Scripts` klasörünün `PATH`'te olmadığı bir masaüstü/GUI ortamında çalıştırın ve `memory` aracını çağırın.
- **Beklenen:** Üretilen komut Windows masaüstü uygulamalarında (Claude Desktop, Antigravity) çalışmalı ve kullanıcı yapılandırmasındaki güvenli özel `env` değişkenleri (`MEMORY_FILE_PATH`) alt sunucuya aktarılmalıdır.
- **Gerçekleşen:**
  - `command` alanına tam yol (`...\Scripts\mcp-parity.exe`) yerine `"mcp-parity"` yazıldığı için `PATH`'inde sanal ortam bulunmayan GUI istemcilerde `[WinError 2]` ile başarısız olur.
  - Güvenli `env` değerleri çıktı JSON'da korunur ancak `args` listesine `--pass-env <KEY>` eklenmediği için `StdioShieldWrapper`'ın `build_sanitized_env` katmanı bu değişkenleri (`MEMORY_FILE_PATH`) alt süreçten siler; `server-memory` hedef dosya yerine `node_modules` içine yazmaya çalışır.
  - Ek olarak `config-guard`, HTTP girdilerine `"type": "stdio"` enjekte eder ve Antigravity'nin eski `serverUrl` anahtarını `unknown / skipped` olarak atlar.

### [B-07] `Orta` — Resmi MCP İstemcileri (`mcp-inspector` vb.) Varsayılan Ortam Filtrelemesiyle `MCP_PARITY_STATE_DIR` / `MCP_PARITY_LOCK_KEY` Değişkenlerini Siliyor
- **Etkilenen Bileşen:** `src/mcp_parity/cli/app.py` / `src/mcp_parity/schema_lock/_filelock.py`
- **Tekrar Üretme Adımları:** `MCP_PARITY_STATE_DIR` ayarlı bir kabukta `pin` yaptıktan sonra `npx @modelcontextprotocol/inspector --cli mcp-parity wrap ...` komutunu `-e` olmadan çalıştırın.
- **Beklenen:** Kullanıcıya ortam değişkeninin istemci tarafından silinmiş olabileceği net açıklanmalı veya `config-guard` / belgeler bunu belirtmelidir.
- **Gerçekleşen:** `mcp-inspector`, alt süreç ortamını filtrelediği için `wrap` `$HOME\.mcp-parity` dizinine düşer ve `Lockfile integrity anchor MAC verification failed` hatasıyla bağlantıyı kapatır; `README.md` veya hata mesajı istemcinin env filtrelemesine dair uyarı içermez.

### [B-08] `Orta` — `strict_protocol_version = true` `stdio` Modunda Denetlenmiyor; `tests.vulnmcp` Stdio Modu `mcp 2.3.0` İstemcisiyle Uyumsuz
- **Etkilenen Bileşen:** `src/mcp_parity/transport/stdio_wrapper.py`, `tests/vulnmcp/mock_server.py` (satır `213`)
- **Tekrar Üretme Adımları:** `strict_protocol_version = true` içeren TOML ile `mcp-parity wrap` başlatıp `protocolVersion: "2024-11-05"` / `"2025-11-25"` gönderin; ayrıca `mcp 2.3.0` `ClientSession` ile `tests.vulnmcp --transport stdio` çalıştırın.
- **Beklenen:** `strict_protocol_version` ayarı ya tüm aktarımlarda tutarlı olmalı ya da yalnızca HTTP için olduğu açıkça belirtilmelidir; `tests.vulnmcp` istemcinin önerdiği sürümle uyumlu el sıkışabilmelidir.
- **Gerçekleşen:** `stdio` modunda `strict_protocol_version = true` olmasına rağmen `2025-11-25` ve `2024-11-05` oturumları sorunsuz açıldı. `tests.vulnmcp` ise `2025-11-25` `initialize` isteğine `2026-07-28` yanıtı döndüğü için resmi `mcp 2.3.0` Python SDK (`ClientSession.initialize()`) `RuntimeError: Unsupported protocol version from the server: 2026-07-28` ile hata verdi.

### [B-09] `Düşük` — Başlangıçta `stderr`'e Python `UserWarning` Yığın İzleri ve Yanlış `~/.mcp-parity` Yolu Yazılıyor
- **Etkilenen Bileşen:** `src/mcp_parity/cli/app.py`, `src/mcp_parity/schema_lock/lockfile.py`, `src/mcp_parity/telemetry/audit_log.py`
- **Tekrar Üretme Adımları:** `MCP_PARITY_STATE_DIR` ayarlı ama `MCP_PARITY_LOCK_KEY` tanımsız iken herhangi bir `pin` / `wrap` / `verify` komutu çalıştırın.
- **Beklenen:** `--quiet` kullanıldığında gereksiz `warnings.warn` Python dosya/satır izleri gizlenmeli ve uyarı mesajı etkin `MCP_PARITY_STATE_DIR` yolunu göstermelidir.
- **Gerçekleşen:** `--quiet` bayrağına rağmen `UserWarning` Python kaynak satırlarıyla `stderr`'e basılır ve `MCP_PARITY_STATE_DIR` kullanıldığı halde metin sabit olarak `~/.mcp-parity/integrity.key` yolunu zikreder.

---

## 4. Tekrar Üretilebilir Test Betikleri

Test betikleri göreli yollarla ve tüm çalışma zamanı dosyalarını `%TEMP%\realworld\` altında tutacak şekilde [`audit/realworld/`](../audit/realworld/) dizinine eklenmiştir:
- [`audit/realworld/README.md`](../audit/realworld/README.md)
- [`audit/realworld/run_realworld.ps1`](../audit/realworld/run_realworld.ps1)
- [`audit/realworld/run_realworld_tests.py`](../audit/realworld/run_realworld_tests.py)

---

## 5. Düzeltme Turu (`B-01..B-09`)

Tüm `B-01..B-09` bulguları önce başarısız regresyon testi + ardından güvenlik korumalarını zayıflatmayan uyumluluk ve kullanılabilirlik düzeltmeleriyle kapatılmış, her bulgu `integration` dalında ayrı bir commit olarak işlenmiştir.

### 5.1 Bulgu Durum Tablosu

| Bulgu | Öncelik | Durum | Commit(ler) | Kök Neden ve Uygulanan Düzeltme | Regresyon Testleri |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **B-01** | `Engelleyici` | **KAPATILDI** | `7fc0e36` | `_fetch_schemas_stdio` (`cli/app.py`) içinde komutlar `resolve_subprocess_command()` ile çözümlenerek Windows'ta `npx` / `.cmd` / `.bat` sarmalayıcılarının `pin --stdio` ve `config-guard --pin` altında çalışması sağlandı. | `test_b01_pin_stdio_and_config_guard_pin_resolve_cmd_shims_on_windows`, `B01_B02_npx_windows` |
| **B-02** | `Yüksek` | **KAPATILDI** | `0dcc4b7` | `build_sanitized_env()` (`stdio_wrapper.py`) Windows/Node/npm için sır olmayan sistem/önbellek değişkenlerini (`APPDATA`, `LOCALAPPDATA`, `NPM_CONFIG_CACHE` vb.) koruyacak şekilde güncellendi; anahtar/parola/token kalıpları ve ayrılmış `MCP_PARITY_*` adları silinmeye devam eder. İzin listesi `mcp-parity.example.toml` içinde belgelendi. | `test_b02_build_sanitized_env_preserves_node_npm_vars_and_strips_secrets`, `B01_B02_npx_windows` |
| **B-03** | `Engelleyici` | **KAPATILDI** | `c93e115`, `b1d3878` | Varsayılan modda hem `2026-07-28` (SEP-2243 `Mcp-Method`/`Mcp-Name`/`_meta`) hem `2025-11-25` / `2025-06-18` (`initialize` + `Mcp-Session-Id` + `DELETE`) kabul edilir; sürüm oturuma bağlanır, oturum ortası düşürme ve başlık/gövde çelişkisi `-32020` ile reddedilir, `PROTOCOL_SESSION` audit olayına `details.protocol_version` yazılır. `pin`, `verify`, `proxy --stdio` ve keşif istekleri hedef sunucunun sürümüne uyumludur (`ProtocolEraPin` + `optional_tools`). | `test_b03_*`, `B03_streamable_http_dual_era` (`server-everything`, `mcp 2.3.0`, `inspector 2.17.0`) |
| **B-04** | `Yüksek` | **KAPATILDI** | `a49491a` | (a) `TOOL_RESULT` altında birebir aynı metin `content[]` ve `structuredContent` arasında tekrarlandığında byte bütçesi iki kez sayılmaz (benzersiz yaprak bazında sayılır, ikisi de taranır). (b) Varsayılan `max_line_bytes` `8 MiB` (`8_388_608`) değerine yükseltilerek `server-filesystem` ile `1 MiB` ve `2 MiB` zararsız okumalar varsayılan ayarlarda geçer. (c) `stdio` üzerinde `max_line_bytes` aşımı oturumu öldürmek yerine yalnızca o mesajı `-32090` JSON-RPC hatasıyla reddeder (akan canary `-32093` koruması korunur). | `test_b04_dedup_leaf_budget_2mib_reads_and_nonfatal_max_line_bytes`, `B04_size_limits` |
| **B-05** | `Yüksek` | **KAPATILDI** | `ad3927f` | `SchemaLockManager._find_pinned_homoglyph_collisions()` küresel `tool_index.json` yerine yalnızca etkin kilit dosyasındaki (`doc.servers`) sunucularla sınırlandırıldı; aynı kilit dosyası içindeki gölgeleme/homoglyph koruması değişmedi. Başarısız `pin` sonrası kalan `.lock` yan dosyaları `exclusive_file_lock` çıkışında temizlenir. | `test_b05_per_lockfile_shadowing_scope_and_failed_pin_lock_cleanup`, `B05_per_lockfile_scope` |
| **B-06** | `Yüksek` | **KAPATILDI** | `05cc2be` | `config-guard` (a) yalın `"mcp-parity"` yerine tam yürütülebilir dosya yolunu yazar (venv `PATH`'i olmayan GUI istemcilerde çalışır), (b) korunan sır olmayan `entry["env"]` anahtarları için otomatik `--pass-env <KEY>` ekler, (c) Antigravity'nin eski `"serverUrl"` anahtarını da destekler. | `test_b06_config_guard_full_exe_auto_pass_env_and_server_url`, `B06_config_guard`, `H_offline` |
| **B-07** | `Orta` | **KAPATILDI** | `75820ed` | Çıpa / anahtar / kayıt uyuşmazlığı hatalarına etkin `state_dir` ve `MCP_PARITY_STATE_DIR` / `MCP_PARITY_LOCK_KEY` değişkenlerinin istemci tarafından filtrelenmiş olabileceğini açıklayan tanı ipucu eklendi. | `test_b07_anchor_mismatch_reports_active_state_dir_and_client_env_stripping_hint`, `B07_state_dir_diagnostic` |
| **B-08** | `Orta` | **KAPATILDI** | `d6824b9` | `strict_protocol_version = true` artık `stdio` sarmalayıcısı ve `proxy --stdio` köprüsünde de uygulanır (`-32020`). `tests.vulnmcp` `initialize` el sıkışması istemcinin önerdiği `2025-11-25` / `2025-06-18` / `2026-07-28` sürümlerini müzakere eder. | `test_b08_strict_protocol_version_stdio_and_vulnmcp_sdk_handshake`, `B08_strict_stdio_and_vulnmcp` |
| **B-09** | `Düşük` | **KAPATILDI** | `0861677` | Güvenlik uyarılarındaki sabit `~/.mcp-parity/integrity.key` metni dinamik `get_state_dir() / "integrity.key"` ile değiştirildi; CLI altında ham Python `UserWarning` dosya/satır izleri süzülerek yalnızca tek biçimli konsol uyarısı gösterilir (`--quiet` iken tüm uyarılar gizlenir, Python kütüphane uyarıları testler için korunur). | `test_b09_cli_quiet_suppresses_warnings_and_dynamic_state_dir_in_warning`, `B09_quiet_and_dynamic_key_path` |

### 5.2 Düzeltme Sonrası Güncel Gecikme Tablosu (`run_realworld.ps1` — %TEMP%\realworld\results.json)

| Araç / Çağrı | Protokol | Doğrudan `p50` | Doğrudan `ort.` | `wrap` `p50` | `wrap` `ort.` | Yanıt Boyutu / Durum |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| `filesystem.list_directory` | `2025-11-25` | `2.04 ms` | `2.30 ms` | `15.49 ms` | `14.43 ms` | `332 B` (`Geçti`) |
| `filesystem.read_text_file` (küçük) | `2025-11-25` | `2.69 ms` | `2.62 ms` | `15.45 ms` | `15.10 ms` | `43 B` (`Geçti`) |
| `filesystem.read_text_file` (`1 MiB`, varsayılan) | `2025-11-25` | `26.80 ms` | `27.04 ms` | `308.29 ms` | `306.88 ms` | `1,048,576 B` (**GEÇTİ**, varsayılan limitler) |
| `filesystem.read_text_file` (`2 MiB`, varsayılan) | `2025-11-25` | `81.57 ms` | `82.39 ms` | `615.68 ms` | `614.14 ms` | `2,097,152 B` (**GEÇTİ**, varsayılan limitler) |
| `filesystem.read_text_file` (`1 MiB`, 8 MiB TOML) | `2025-11-25` | `29.13 ms` | `28.96 ms` | `304.76 ms` | `303.36 ms` | `1,048,576 B` (`Geçti`) |
| `filesystem.read_text_file` (`2 MiB`, 8 MiB TOML) | `2025-11-25` | `79.09 ms` | `79.41 ms` | `635.42 ms` | `636.16 ms` | `2,097,152 B` (`Geçti`) |
| `memory.read_graph` | `2025-11-25` | `1.88 ms` | `1.83 ms` | `14.53 ms` | `14.89 ms` | `463 B` (`Geçti`) |
| `everything.get-tiny-image` | `2025-11-25` | `0.73 ms` | `0.72 ms` | `16.08 ms` | `13.78 ms` | `64 B` (`Geçti`) |
| `fetch.fetch` (`https://example.com`) | `2025-11-25` | `2,014.07 ms` | `2,005.10 ms` | `2,001.92 ms` | `2,000.81 ms` | `208 B` (`Geçti`) |
| `inspector --cli tools/list` (soğuk süreç) | — | `877.0 ms` | — | `2,534.6 ms` | — | `rc=0` (`Geçti`) |

### 5.3 Düzeltme Sonrası Senaryo ve Tam Test Doğrulaması

- **`audit\realworld\run_realworld.ps1`:** Çıkış kodu `0` (`ALL B-01..B-09 ASSERTIONS PASSED!`).
  - **Senaryo B (`pin` + fonksiyonel):** `filesystem` (16), `fetch` (1), `memory` (9), `everything` (23) canlı pinlendi; varsayılan limitlerle `1 MiB` ve `2 MiB` dosya okumaları geçti.
  - **Senaryo C (Saldırı ve DLP):** 6 saldırı dosyasının tamamı (`attack_en.txt`, `attack_tr.txt`, `attack_tr_short.txt`, `attack_unicode.txt`, `attack_base64_single.txt`, `attack_base64_double_hex.txt`) `-32092 PromptInjectionError` ile engellendi; `fake_secrets.env` ham sır sızdırmadan (`raw_aws_present=false`, `raw_ghp_present=false`, `raw_jwt_present=false`) maskelenip `[MCP-PARITY:UNTRUSTED_DATA ...]` ile döndü.
  - **Senaryo D (Kalıcılık ve Drift):** Farklı kilit dosyasına pinleme (`cross_lockfile_tool_index_collision`) artık çıkış `0` ile geçti; kapat-aç kalıcılığı (`session1_ok=true`, `session2_after_restart_ok=true`), drift (`verify` çıkış `2`, `wrap` `caught_and_closed`) ve silinen kilit geri alma koruması (`verify` çıkış `2`) korundu.
  - **Senaryo E (Audit Zinciri):** `49` kayıt (`16 blocked`, `4 sanitized`, `22,978 B`) `chain_valid: true` ve sıfır ham sır ile doğrulandı; tahrif edilen kopyada `verify` çıkış `2`, `wrap` fail-closed çıkış `2` (`-32603`), `--rotate` ve zincir kurtarma çıkış `0` verdi.
  - **Senaryo F (`config-guard`):** `.bak` SHA-256 eşleşti, GUI `PATH` dışı çalışma (`gui_no_venv_path_ok=true`) ve otomatik `--pass-env MEMORY_FILE_PATH` (`target_file_exists=true`) geçti.
  - **Senaryo G (Protokol Uyumluluğu):** Varsayılan HTTP `proxy` hem `2025-11-25` (Mcp-Method ile/olmadan + `GET` SSE) hem `2026-07-28` isteklerini geçirdi; `strict_protocol_version = true` hem HTTP hem `stdio` üzerinde `2025-11-25` ve `2024-11-05`'i `-32020` ile reddetti; sürüm düşürme/çelişki denemesi HTTP `400` ile engellendi.
  - **Senaryo H (Antigravity):** Canlı istemci testi küresel `~/.gemini/config/mcp_config.json` dosyasına dokunmama kuralı ve oturum içi dinamik yeniden yükleme kısıtı nedeniyle atlandı; çevrimdışı `agy_test/mcp_config.json` (`serverUrl` desteği, mutlak yürütülebilir yol ve `--pass-env MEMORY_FILE_PATH`) doğrulandı.
- **Tam Pytest Seti:**
  - `.venv\Scripts\python.exe -m pytest -m "not perf" -q` (1. koşu): `405 passed, 8 deselected` (`314.81s`).
  - `.venv\Scripts\python.exe -m pytest -m "not perf" -q` (2. koşu): `405 passed, 8 deselected` (`309.27s`).
  - `.venv\Scripts\python.exe -m pytest -m perf -q -s`: `8 passed, 405 deselected` (`22.80s`; `[TS-041] delta_p50=2.14ms`, `[TS-042] p50=0.050ms`, `[SSE-MEM] 5 MiB peak=0.83 MiB`).
- **İzole `TS-013` 10×:** `tests/test_stdio_proxy.py -k test_stdio_stateful_rug_pull_n3_kill_switch` art arda `10/10` geçti.
- **`$env:TEMP` Audit Betikleri (`MCP_PARITY_STATE_DIR` yalıtımlı):** `audit/review_integration/run_legacy_audit_scripts.py`, `audit/review_integration/repro_00..04, 06`, `audit/review_integration_r2/probe_*.py` (18 betik), `audit/poc/repro_ts013_timed.py drain` (`rc=0`), `audit/review_b/perf_audit.py 3000` (`rc=0`, `1.0s`, `chain=(True, 3000)`), `audit/review_b_r2/perf_r2.py 3000` (`rc=0`, `async BLOCK p50=1.297 ms`, `lag p95=0.248 ms`, `15,759 ev/s`) doğrulandı. (Önceki ana-dal PoC/repro varsayımlarına dayalı 4 eski betik — `poc_integrity.py`, argümansız `repro_ts013.py`, `poc_catalog.py` ve yeni eklenen `--max-concurrent-scans` bayrağını "eksik bayrak" sanarak sunucuyu açık bırakan `repro_05` — beklenen şekilde durmuştur.)
