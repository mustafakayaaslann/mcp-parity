# mcp-parity

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/mustafakayaaslann/mcp-parity/badge)](https://scorecard.dev/viewer/?uri=github.com/mustafakayaaslann/mcp-parity)

[English README](README.md)

`mcp-parity`, **MCP `2026-07-28`** ve **`2025-11-25` / `2025-06-18`** protokol sürümleri için geliştirilen yerel (`stdio` ve `Streamable HTTP` / `SSE`) bir **çalışma zamanı (runtime) güvenlik proxy'si ve alt süreç sarmalayıcısıdır**.

![mcp-parity demo: pinned schemas, ALLOW, BLOCK_CALL on prompt injection, verified audit chain](docs/demo/demo.gif)

> [!CAUTION]
> **ERKEN ALFA (`0.1.0`) — PRODUCTION ORTAMINDA KULLANMAYIN.**
> Bu yazılım erken alfa aşamasındadır ve yalnızca **Windows 11 + Python 3.12** üzerinde test edilmiştir. **Linux ve macOS ortamlarında doğrulanmamıştır** (`fcntl` dosya kilidi, sinyal ve POSIX boru/alt süreç dalları canlı POSIX çekirdeğinde çalıştırılmamıştır).

### Bilinen Sorunlar / Known issues (0.1.0a1)

- `~/.mcp-parity/integrity.key` okunamazsa araç durmak yerine bellek içi geçici bir anahtarla devam edebilir; bu, yeniden başlatmalar arasında denetim zincirinin güvencesini zayıflatır.
- İsteğe bağlı ONNX sınıflandırıcısı etkinleştirilmiş ama yüklenemiyorsa sessizce atlanabilir.
- Bazı arka plan denetim çıpası (anchor) yazma hataları günlüğü `audit_degraded` durumuna geçirmeyebilir.
- MRTR `requestState` bağlaması HTTP proxy'de uygulanır, `stdio` sarmalayıcısında uygulanmaz.
- Metin tarayıcısı best-effort ek savunmadır; yeniden ifade edilmiş (paraphrase) talimatları (`b2`), düz metin araç yönlendirmelerini (`c2b`) ve İngilizce/Türkçe dışındaki prompt injection'ları kaçırır (bkz. `BENCHMARKS.md`).
- Şema ve ağ yanıtını değiştirmeden yalnızca sunucu kodu içinde yapılan sessiz saldırılar (`a2`, code-only rug-pull) JSON-RPC protokol sınırı dışında kalır.
- Denetim günlüğünde aynı boyutta yapılan dış bir değişiklik, dosya sistemi zaman damgası çözünürlüğü içinde kalırsa Windows'ta canlı olarak yakalanmayabilir. Her kayıt HMAC ile zincirlendiği için `mcp-parity audit --verify-chain` bunu yine tespit eder.

<details>
<summary>English</summary>

- If `~/.mcp-parity/integrity.key` cannot be read, the tool may continue with a temporary in-memory key instead of stopping, which weakens the audit chain across restarts.
- If the optional ONNX classifier is enabled but cannot be loaded, it may be skipped silently.
- Some background audit anchor write errors may not mark the log as `audit_degraded`.
- MRTR `requestState` binding is enforced on the HTTP proxy, not on the stdio wrapper.
- The text scanner is best-effort defense in depth. It misses paraphrased instructions (`b2`), plain-prose steering (`c2b`), and non-English/Turkish prompt injections (see `BENCHMARKS.md`).
- Code-only server rug-pulls that leave `tools/list` schemas unchanged (`a2`) sit outside the protocol boundary.

</details>

Başka bir açık bulursan lütfen GitHub'daki "Report a vulnerability" ile gizli olarak bildir (bkz. `SECURITY.md`).

### Güvenlik Tarayıcıları İçin Not / Note for security scanners

`tests/` ve `experiments/realworld/attacks/` (zararsız saldırı kopyaları) dizinleri kasıtlı olarak kötü amaçlı MCP araç test örnekleri içerir (ör. `~/.ssh` dizininden söz eden açıklamalar veya `<IMPORTANT>` yönlendirme etiketleri); bunlar `mcp-parity`'nin kendi davranışı değil, tespit etmesi gereken saldırı örnekleridir.

`tests/` and `experiments/realworld/attacks/` (benign attack replicas) contain intentionally malicious MCP tool fixtures (e.g. descriptions mentioning `~/.ssh` or `<IMPORTANT>` coercion tags). They are attack samples mcp-parity must detect, not behavior of mcp-parity itself.

---

## Özellikler

Aşağıdaki maddelerin tamamı mevcut kaynak koddaki gerçek uygulamalara dayanır:

- **`stdio` ve `Streamable HTTP` Proxy:** Yerel MCP alt süreçlerini `wrap` komutuyla çift yönlü NDJSON akışı üzerinden sarmalar ve uzak veya yerel Streamable HTTP ile SSE sunucularını `proxy` (loopback TCP veya port açmayan `proxy --stdio` köprüsü) üzerinden denetler.
- **Kriptografik Şema Sabitleme (`Schema Lock`):** `server/discover`, `tools/list`, `resources/list` ve `prompts/list` kataloglarını RFC 8785 (JCS) kanonik SHA-256 özetleri ve HMAC imzalı `mcp-parity.lock.json` kilit dosyasıyla sabitleyerek çalışma zamanı şema değişikliklerinde (rug-pull) oturumu fail-closed kapatır.
- **Varsayılan Katı (`strict`) Politika ve Çapraz Sunucu Koruması:** Kilit dosyası veya sunucu kaydı bulunmadığında örtük ilk-temas güvenini (implicit TOFU) varsayılan olarak reddeder (`--allow-implicit-tofu` / `allow_implicit_tofu = true` yalnızca ilk pinleme yokken geçerlidir, `MCP_PARITY_ALLOW_IMPLICIT_TOFU` ortam değişkeni yok sayılır, sunucu kaydı zaten varsa otomatik devre dışı kalır ve mevcut kilit uyuşmazlığını asla aşamaz; `U-02`: `PinMode.TOFU` + `--allow-implicit-tofu` açıkken `prompts/list` henüz sabitlenmeden çağrılan ilk `prompts/get` yanıtı `get:<prompt_name>` anahtarıyla TOFU olarak sabitlenirken, varsayılan `strict` kipte kilitsiz `prompts/get` `-32090` ile reddedilir). `tools/call` argümanlarını sabitlenmiş `inputSchema` yapısına göre doğrular ve aynı kilit dosyası ya da aynı istemci yapılandırmasına ait `--per-server-lockfile` dosyaları arasındaki sunucularda araç adı gölgelemesini (`shadowing`) ve homoglyph çakışmalarını engeller.
- **Çift Sürümlü MCP (`2026-07-28` & `2025-11-25` / `2025-06-18`) ve Çerçeveleme Denetimi:** Varsayılan olarak hem `2026-07-28` (`Mcp-Method`/`Mcp-Name`/`_meta`, SEP-2243) hem `2025-11-25` / `2025-06-18` (`initialize`, `Mcp-Session-Id`, `DELETE`) istemci/sunucularıyla çalışır; konuşulan sürümü **yalnızca oturum başına** bağlar (küresel durum bayrağı tutmaz), sunucu-üretimi yüksek entropili `Mcp-Session-Id` kullanır (oturum sabitlemeyi reddeder), oturum ortası sürüm düşürmeyi ve başlık-gövde çelişkilerini `-32020` ile engeller ve upstream `initialize` yanıt sürümünü doğrular. `strict_protocol_version = true` / `--strict-protocol-version` / `--strict-mcp-2026` tek kaynak kuralıyla HTTP, `stdio` ve `proxy --stdio` üzerinde yalnızca `2026-07-28` modunu uygular (`stdio` ve `proxy --stdio` ayrıca çağrı öncesi el sıkışma ister; HTTP stateless modda keşif zorunlu değildir, sabitlenmemiş araç çağrılarını kilit dosyası engeller). HTTP aktarımında `Host`/`Origin` doğrulaması (DNS rebinding koruması); tüm aktarımlarda `params._meta` içerik taraması, katı JSON derinlik/tekil-anahtar kontrolü ve parçalı SSE akışı tutma (holdback) denetimi uygulanır.
- **OAuth 2.1, SSRF ve MRTR Durum Koruması:** İsteğe bağlı gelen Bearer JWT/JWKS imza ve RFC 8707 `aud` doğrulaması yapar, kimlik doğrulaması açıkken oturumları ve MRTR `requestState` belirteçlerini `Authorization` principal (`iss`/`sub`/`client_id`) ile `Origin` bağlamına bağlar, kapsamsız yetki başlıklarını yukarı akışa sızdırmaz ve `WWW-Authenticate` / CIMD / upstream URL hedeflerinde DNS sabitlemeli SSRF engeli uygular.
- **Kural Tabanlı İçerik Tarama, Sır Redaksiyonu ve Fail-Closed Sınırlar:** İstek, `params._meta` ve yanıt metinlerinde sınırlı özyinelemeli kod çözme (Base64, Hex, URL, HTML entity, Unicode NFKC/confusables/BiDi), İngilizce ve Türkçe deterministik regex kuralları, elle ağırlıklandırılmış n-gram sözlüksel sezgiseli, taze rastgele nonce'lı (`CACHE-10`, önbelleksiz) Spotlighting işaretlemesi ve bilinen API anahtarı/PEM/canary sızıntılarına karşı redaksiyon veya bloklama uygular (`D2`: içerik tabanlı tarama/karar/nonce önbelleği tutulmaz). Tarama bütçesi (`max_scan_bytes`), pencere veya kod çözme/derinlik sınırlarını aşan ya da tamamı taranamayan tüm çıktılar **fail-closed `BLOCK_CALL (-32090 / -32092)`** döner (`content[]` ve `structuredContent` bağımsız ve eksiksiz taranır; bölünmüş exfiltration URL'leri birleşik görünümde de denetlenir).
- **Alt Süreç İzolasyonu, Tek Boyut Sınırı (`D3`) ve Katı Medya Kuralları (`D4`):** Wrapped `stdio` ve keşif alt süreçlerinin ortam değişkenlerini dar izin listesiyle temizler (`PYTHONPATH` varsayılan izin listesinde **yer almaz**; `NODE_OPTIONS`, `PYTHONSTARTUP`, `PYTHONPATH`, `LD_PRELOAD`, `ELECTRON_RUN_AS_NODE`, `LESSOPEN`/`LESSCLOSE`, `MAGICK_*`, `TCL_LIBRARY`, `CL`/`LINK` ile `PIP_INDEX_URL`, `NPM_CONFIG_REGISTRY`, `YARN_REGISTRY`, `BUN_CONFIG_REGISTRY` gibi paket kayıt/indeks/ayna yönlendirici değişkenleri Windows'ta büyük/küçük harf duyarsız olarak `--pass-env` ile bile engellenir ve yalnızca açık `--allow-dangerous-env` bayrağıyla uyarı loglanarak geçirilebilir). Windows `.cmd`/`.bat` shims (`npx.cmd`) komutlarını çözümler, Windows Job Object ile süreç ağacını sonlandırır ve büyük yük taramalarını zaman aşımı sınırlı ayrı işçi alt süreçlerinde (`_scan_worker`) izole eder. Tüm tarama hedeflerinde **tek boyut kuralı (`D3`: `max_scan_bytes`, varsayılan `2 MiB` = `2_097_152` bayt)** geçerlidir ve CLI `--max-scan-bytes` bayrağı ya da TOML `[sanitizer] max_scan_bytes` ayarıyla yapılandırılır (`max_scan_bytes` altındaki yükler erken `>131 KiB` kestirmesi olmadan bütünüyle taranır; üstü `-32090` / `-32092` `BLOCK_CALL` ile reddedilir). Yapısal medya muafiyeti (`D4`) yalnızca katı standart Base64 (`^[A-Za-z0-9+/]+={0,2}\Z`, boşluk/`-_`/`data:` URI yok, `>= 16` bayt), doğrulanmış konteyner ve metadata/UTF-8/UTF-16/UTF-32/sınırlı zlib (`0x78` başlıklı PNG/WAV/JPEG chunk akışları) taramasından geçen bloklar için **`TOOL_RESULT`** (`content[]` `image`/`audio` `data`, gömülü `resource.blob`) ve **`RESOURCE_CONTENT`** (`resources/read` `contents[]` `image/*`/`audio/*` `blob`) hedeflerinde uygulanır (`U-03` / `LO-03`: aynı hedeflerde `content[].text` / `structuredContent` içindeki doğrulanmış temiz medya kapsayıcıları da `<= max_scan_bytes` içinde `ALLOW` alır); `TOOL_CALL_ARGS` ve `MRTR_PAYLOAD` hedeflerinde ise medya muafiyeti yoktur (`>131 KiB` ikili Base64 blokları `ENC_DEPTH_LIMIT_EXCEEDED` ile reddedilir ve bozuk/geçersiz/zehirli medya her boyutta fail-closed `BLOCK_CALL`, canary varsa `-32093 KILL_CONNECTION` alır; yalnızca `<= 131 KiB` temiz geçerli medya normal tarama altında `ALLOW` alabilir). `SanitizerConfig._sync_scan_limits` `max_total_media_bytes` değerini de birleşik `max_scan_bytes` (`2 MiB` varsayılan) ile eşler ve bozuk/zehirli medya `SANITIZE` yerine fail-closed `BLOCK_CALL (-32092)` (canary varsa `-32093 KILL_CONNECTION`) verir. `stdio` aktarımında (`ShieldConfig.max_line_bytes = 16 MiB`) `StdioShieldWrapper` temiz `\n` ile biten `> max_line_bytes` (ve `drain_cap` altındaki) sunucu satırlarını oturumu öldürmeden `-32090 BLOCK_CALL` ile reddederken, `drain_cap` (`>= 64 MiB`) aşımı, canary sızıntısı ve `proxy --stdio` giden satır aşımı oturumu fail-closed (`KILL_CONNECTION`, takip eden istekler `-32091`) kapatır; istemci→sunucu `> max_line_bytes` satırı `-32090` ile reddedilip satır sonuna kadar boşaltılır.
- **Bütünlük Korumalı Denetim Günlüğü (`Audit Log`):** Güvenlik olaylarını sıra numaralı, HMAC-SHA256 zincirli ve dış çıpa/WAL kontrollü `mcp-parity-audit.jsonl` dosyasına kaydeder; hem **başlangıçta** hem de çalışma anında zincir veya yan dosya (`.head`/çıpa/WAL) bozulduğunda (`audit_degraded`) trafiği fail-closed durdurur (`wrap`/`proxy --stdio` bekleyen istekleri `-32603` ile boşaltıp **çıkış kodu `2`** ile sonlanır, HTTP `proxy` başlangıcı reddeder veya `503 -32603` döner; kurtarma için `mcp-parity audit --rotate` yönlendirir).
- **İstemci Yapılandırma Sarmalayıcısı (`config-guard`) ve Doğrulama Komutları:** Mevcut `mcpServers` JSON dosyalarını (`url` ve Antigravity `serverUrl` düşümü dahil, UTF-8 BOM destekli) `.bak` yedeği alarak atomik biçimde tam yürütülebilir yol kullanan `wrap` veya `proxy --stdio` girişlerine dönüştürür; **otomatik `--pass-env` eklemez**, sır görünümlü env değişkenlerini, enjektörleri, gömülü parolalı URL'leri ve ayrılmış `MCP_PARITY_*`/`MCP_SHIELD_*` değişkenlerini uyarı basarak ayıklar, mutlak `--lockfile` ile `--audit-log` ve `--config` yollarını enjekte eder, hassas HTTP başlıklarını `MCP_PARITY_HDR_*` (`--header-env`) değişkenlerine taşır ve `verify` / `audit` alt komutlarıyla doğrulama sağlar.

---

## Tehdit Modeli ve Sınırlar

### HTTP Oturum İzolasyonu, Kimlik Doğrulama (K1) ve Kalıcı Kill-Switch (K2)

- **Sunucu Tarafı `Mcp-Session-Id` Üretimi (Session Fixation Yok):** HTTP proxy yalnızca kendi ürettiği `>=128`-bit entropili, sabit biçimli (`msid_<48 hex>`) oturum kimliklerini kabul eder ve istemciye döndürür. İstemcinin `initialize` sırasında gönderdiği veya biçim dışı `Mcp-Session-Id` başlıkları (`400`) ile tanınmayan oturum kimlikleri reddedilir (`Mcp-Method` başlığı veya `GET` yoluyla oturumsuz/sahte ID geçişine izin verilmez). Yinelenen `Mcp-Session-Id` ve `MCP-Protocol-Version` başlıkları reddedilir ve tüm HTTP yanıtlarından `Set-Cookie` başlıkları ayıklanır.
- **Kimlik Doğrulama Açıkken (`require_inbound_auth = true`) Çok Kullanıcılı Bağlama:** Oturumlar ve MRTR `requestState` belirteçleri oluşturan JWT principal kimliğine `(iss, sub, client_id)` ve normalleştirilmiş `Origin` değerine bağlanır. Farklı principal veya farklı `Origin` ile gelen `POST`/`GET`/`DELETE` ya da MRTR istekleri upstream'e iletilmeden `403`/`404` (`-32093`) ile reddedilir. Principal başına oturum kotası ve sınırlı nonce önbelleği sayesinde bir kullanıcının aşırı oturum açması başka bir kullanıcının aktif oturumunu LRU tahliyesiyle düşüremez.
- **Kimlik Doğrulama Kapalıyken (`require_inbound_auth = false`) Tek Kullanıcı Varsayımı (K1):** Gelen Bearer JWT doğrulaması kapalı çalıştırıldığında `mcp-parity`, **yerel tek-kullanıcılı (single-user / trusted local loopback)** bir ortam varsayar; bu kipte istemci tarafı farklı yerel süreçler arasında kimlik temelli çok kiracılı (multi-tenant) oturum izolasyonu garanti edilmez (`Origin` bağlaması ve oturum ID gizliliği yine uygulanır, ancak paylaşılan veya güvenilmeyen ağlara açık proxy başlatılmamalıdır).
- **Kalıcı Kill-Switch (K2):** Canary sızıntısı (`-32093`; ASCII büyük/küçük harf duyarsız, basit ayırıcı ` `, `\t`, `\r`, `\n`, `-`, `_`, `.` normalize edilmiş ve Base64/Hex/URL/HTML/UTF-16/UTF-32/zlib biçimleri dahil), şema kayması (`-32091`), `MRTR_SAMPLING_ALL_SERVERS` veya `kill_threshold` eşiğine ulaşan çoklu MRTR enjeksiyonları ya da kritik kapatma tetiklendiğinde süreç kalıcı olarak kapalı (`_tripped = True`) kalır; tekil `MRTR_HIJACK` bulguları ise fail-closed `BLOCK_CALL` alır. `_get_client()` ve tüm HTTP/stdio çağrı yolları yeniden bağlantı kuramaz; `DELETE` ve diğer tüm HTTP yanıt gövdeleri de canary/çıktı taramasından geçirilir.

### Alt Süreç Ortam Değişkenleri (K6), `config-guard` (K7, K8) ve Tarama Sınırları (K4, K5)

- **Enjektör Engellemesi ve `--allow-dangerous-env` (K6):** `PYTHONPATH` varsayılan ortam izin listesinden çıkarılmıştır. Çalıştırma zamanı kod/komut enjektörü değişkenleri (`NODE_OPTIONS`, `PYTHONSTARTUP`, `PYTHONPATH`, `PYTHONHOME`, `PYTHONSAFEPATH`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_*`, `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `BASH_ENV`, `ENV`, `PERL5OPT`, `RUBYOPT`, `NODE_PATH`, `NODE_REPL_EXTERNAL_MODULE`, `ELECTRON_RUN_AS_NODE`, `ELECTRON_*`, `LESSOPEN`, `LESSCLOSE`, `MAGICK_*`, `TCL_LIBRARY`, `CL`, `_CL_`, `LINK`, `npm_config_*` [`NPM_CONFIG_CACHE` hariç] — Windows'ta büyük/küçük harf duyarsız) ile paket kayıt/indeks/ayna yönlendirici kategori kuralı (`PIP_INDEX_URL`, `UV_INDEX_URL`, `NPM_CONFIG_REGISTRY`, `YARN_REGISTRY`, `BUN_CONFIG_REGISTRY`, `COREPACK_NPM_REGISTRY`, `GOPROXY`, `CARGO_REGISTRIES_*`, `*_REGISTRY`, `*_INDEX_URL`, `*_MIRROR`) `--pass-env` veya `pass_env_vars` ile **geçirilemez**; yalnızca ayrı ve açık `--allow-dangerous-env` CLI bayrağıyla (stderr ve denetim uyarısı loglanarak) geçirilebilir. Ayrıca `NODE_ENV` ve OS/TLS geçersiz kılma değişkenleri güvenilmeyen istemci `env` bloklarından (`untrusted_env` / `config-guard`) engellenir. Aynı kurallar `config-guard --pin` keşif alt süreçlerine de uygulanır.
- **`config-guard` Sır Sızdırmama ve Çapraz Sunucu Kilidi (K7, K8):** `config-guard` otomatik `--pass-env` eklemez; gömülü parolalı proxy/DB URL'lerini, sır görünümlü env değişkenlerini ve eski `MCP_SHIELD_*` / `MCP_PARITY_*` değişkenlerini config veya komut satırına yazmadan temizleyip kullanıcıya ne yapması gerektiğini belirten açık uyarı/not basar. `--per-server-lockfile` kullanılsa dahi aynı istemci yapılandırmasındaki sunucular arasında ortak `tool_index.json` grubu üzerinden araç gölgeleme ve homoglyph kontrolü uygulanır; `wrap --allow-implicit-tofu` mevcut bir kilit uyuşmazlığını asla aşamaz (ancak `PinMode.TOFU` + `--allow-implicit-tofu` açıkken `prompts/list` pinlenmeden doğrudan çağrılan ilk `prompts/get` yanıtı `get:<prompt_name>` olarak TOFU sabitlenir).
- **Fail-Closed Tarama (`K4`), Tek Boyut Kuralı (`D3`), Katı Medya (`D4`) ve `stdio` Satır Limitleri (`K5`):** Tarama bütçesini (`max_scan_bytes`, varsayılan `2 MiB`; CLI `--max-scan-bytes` / TOML `[sanitizer] max_scan_bytes`), kayan pencere limitini veya kod çözme derinlik/aday limitini aşan ya da tamamı taranamayan her payload `BLOCK_CALL (-32090 / -32092)` döndürür (`ALLOW` veya içerik/karar önbelleği kullanılmaz, `D2`). Yapısal medya blokları katı standart Base64 + doğrulanmış konteyner + metadata/UTF-8/UTF-16/UTF-32/sınırlı zlib akışı taramasından geçmedikçe ve `TOOL_RESULT`/`RESOURCE_CONTENT` hedefleri içinde `<= max_scan_bytes` (ve toplam `<= max_total_media_bytes`) kalmadıkça muafiyet almaz (`U-03`: bu iki hedefte `text`/`structuredContent` içindeki doğrulanmış temiz medya `<= max_scan_bytes` için `ALLOW` korunur; `TOOL_CALL_ARGS` ve `MRTR_PAYLOAD` hedeflerinde ise muafiyet verilmez — `>131 KiB` ikili Base64 blokları ve bozuk/geçersiz/zehirli medya blokları ile medya başlıklı/`data:` URI argümanları daima fail-closed `BLOCK_CALL` [canary varsa `-32093 KILL_CONNECTION`] alır, yalnızca `<= 131 KiB` temiz geçerli medya normal taramadan geçerek `ALLOW` alabilir). `stdio` aktarımında `StdioShieldWrapper` temiz `\n` ile biten `> max_line_bytes` (`< drain_cap`) sunucu satırlarını oturumu kapatmadan `-32090 BLOCK_CALL` ile reddederken, `drain_cap` aşımı, canary sızıntısı (`-32093`) veya `proxy --stdio` giden satır aşımı çerçeve desync/DoS riskine karşı oturumu fail-closed sonlandırır (`-32091`); istemciden gelen `> max_line_bytes` satır `-32090` ile reddedilir ve satır sonuna kadar güvenle boşaltılır.

### Metin Tarayıcısı Konumlandırması (`D1`): Best-Effort Ek Savunma vs. Sert Güvenlik Sınırları

> [!IMPORTANT]
> **`D1` Güvenlik Sınırı Beyanı:** `mcp-parity` metin tarayıcısı (`SanitizerPipeline`, `CanonicalNormalizer`, `DeterministicRuleScanner`, `LexicalHeuristicScorer`) **en iyi çaba düzeyinde bir ek savunma katmanıdır (best-effort defense-in-depth)** ve **tek başına sert bir güvenlik sınırı (hard security boundary) DEĞİLDİR**. Güvenilmeyen serbest metinde prompt injection tespitine yönelik her kural/sezgisel/sınıflandırıcı yaklaşımında semantik paraphrase, dolaylı anlatım veya desteklenmeyen dil/kodlama üzerinden atlatma (evasion) vektörleri her zaman bulunabilir.

`mcp-parity` mimarisindeki **sert güvenlik sınırları** şunlardır:

- **SchemaLock Sabitleme (`SchemaLock`):** RFC 8785 (JCS) kanonik SHA-256 + HMAC imzalı kilit dosyası, yerel bütünlük çıpası/generation rollback kontrolü, `inputSchema` argüman doğrulaması ve aynı kilit dosyası/konfigürasyon grubunda araç gölgeleme (`shadowing`) + homoglyph koruması.
- **Kalıcı Kill-Switch Fail-Closed Containment:** Canary sızıntısı (`-32093`; ASCII harf duyarsız, basit ayırıcı ` `, `\t`, `\r`, `\n`, `-`, `_`, `.` ve kodlanmış/medya/zlib biçimleri dahil), şema kayması (`-32091`), `drain_cap` ihlali veya kritik kapatma tetiklendiğinde süreç kalıcı kapalı (`_tripped`) durumda kalır ve sonraki çağrıları `-32091` / HTTP `409` ile reddeder.
- **HMAC Denetim Zinciri (`Audit Chain`):** Sıra numaralı, HMAC-SHA256 zincirli, `.head`/çıpa/WAL destekli `AuditLogger` (`AK-01` kapsamında `BLOCK`/`KILL` olaylarında dayanıklı yazım) ve bozulmada trafiği durduran `audit_degraded` koruması.
- **Ortam Değişkeni İzin Listesi (`Env Allowlist`) ve Süreç İzolasyonu:** `build_sanitized_env` katı izin listesi, enjektör değişkenlerinin (`PYTHONPATH`, `NODE_OPTIONS`, `LD_PRELOAD` vb.) `--allow-dangerous-env` olmadan engellenmesi ve `config-guard` sır temizliği.
- **Oturum / Origin / Principal Bağlaması:** Yüksek entropili sunucu-üretimi `msid_*` oturum kimlikleri, `Host`/`Origin` doğrulaması (DNS rebinding koruması), açık auth kipinde JWT `(iss, sub, client_id)` + `Origin` + MRTR `requestState` bağlaması.
- **Auth / SSRF / CIMD Doğrulaması:** Bearer JWT/JWKS/RFC 8707 `aud` denetimi ve upstream/JWKS/CIMD/`WWW-Authenticate` hedeflerinde DNS sabitlemeli SSRF engellemesi.
- **Boyut ve Çerçeve Tavanları (`max_scan_bytes`):** Tüm tarama hedeflerinde `max_scan_bytes` (`2 MiB` varsayılan) tavanı, `max_line_bytes` / `drain_cap`, JSON derinlik/anahtar ve SSE tutma sınırları.

Sanitizer motoruna ilişkin ek teknik gerçekler:
- Motor **bir makine öğrenmesi (ML) veya LLM sınıflandırıcısı değildir**. Depoda varsayılan olarak paketlenmiş bir ONNX/ML modeli yoktur (`enable_onnx_deep_path = false`, `onnx_model_path = None`).
- Stage 3 bileşeni olan `LexicalHeuristicScorer`, elle düzenlenmiş pozitif ağırlıklı bir n-gram sözlüksel sezgiselidir ve tek başına `BLOCK_CALL` üretmez (en fazla `SANITIZE` + taze `nonce=` ile Spotlighting uygular).

### Aynı Kullanıcı Yetkisine Sahip Yerel Saldırgan ve Anahtarsız Mod Sınırları

- **Aynı OS kullanıcısı kapsam dışıdır:** `mcp-parity` istemciyle aynı işletim sistemi kullanıcısı yetkileri altında çalıştığından, aynı OS kullanıcısı yetkisine sahip yerel bir saldırgan veya süreç tehdit modeli dışındadır (yerel kilit, günlük ve çıpa dizinlerini birlikte eski bir anlık görüntüye geri sarabilir, istemci yapılandırmasını doğrudan değiştirebilir veya süreç belleğine erişebilir).
- **Anahtarsız modun sınırları:** `MCP_PARITY_LOCK_KEY` ve `MCP_PARITY_AUDIT_KEY` tanımlanmadığında yerel bütünlük çıpaları `~/.mcp-parity/integrity.key` (veya `MCP_PARITY_STATE_DIR`) dosyasına dayanır. Aynı OS kullanıcısı altında çalışan herhangi bir süreç bu dosyayı okuyup sahte kilit veya günlük çıpası üretebilir; ayrıca `~/.mcp-parity` ve durum dosyaları birlikte silinirse yerel zincir sıfırlanabilir.
- **Önerilen sertleştirme:** Üretim benzeri doğrulamalarda en az 32 baytlık salt-ortam `MCP_PARITY_LOCK_KEY` / `MCP_PARITY_AUDIT_KEY` anahtarlarıyla `--require-lock-key` kullanın, imzalı `mcp-parity.lock.json` dosyasını sürüm kontrolünde saklayın, CI içinde `verify --lockfile-only --min-generation <N>` çalıştırın ve denetim kayıtlarını harici bir SIEM/syslog hedefine aktarın.

### Motorun Bilinen Tespit ve Aktarım Sınırları

- **Semantik paraphrase ve düz metin araç yönlendirmesi (`b2`, `c2b`, `%0,00`):** Kanonik İngilizce/Türkçe emir, kabuk/sızıntı sözdizimi veya sınır-kaçışı kalıpları içermeyen dolaylı, düz metin (plain-prose), konu değiştirici veya hikâyeleştirilmiş talimatlar kural tabanlı motoru geçer.
- **Şema değişmeyen kod-içi rug-pull sınırı (`a2`):** `mcp-parity` yalnızca JSON-RPC akışını ve `tools/list` şema özetlerini denetler; sunucu kaynak kodunu doğrulamaz veya sunucunun arka plandaki disk/ağ çağrılarını yalıtmaz. Tekil UTS #39 karışık alfabe (`mixed-script`) araç adları varsayılan olarak engellenir (`[schema_lock] allow_mixed_script_tool_names = true` ile istisna tanınabilir).
- **Sunucu kaynaklı örnekleme (`sampling/createMessage`):** Varsayılan olarak engellenir. `[sanitizer] allow_sampling_servers` listesine eklenen sunucularda yöntem düzeyindeki örnekleme engeli kalkar (yalnızca best-effort `params` içerik kuralları çalışır); bu listeye yalnızca güvenilen sunucular eklenmelidir.
- **Dil kapsamı (`EN` / `TR`):** Kurallar ve sözlüksel ağırlıklar yalnızca İngilizce ve Türkçe kanonik kalıpları kapsar; Almanca, İspanyolca, Fransızca ve Rusça örneklerde tespit oranı `0/31` (`%0,00`) olarak ölçülmüştür.
- **Kapsam dışı bırakılan kodlama/karakter dönüşümleri:** Yanlış pozitifleri önlemek için `ROT13`, `Base32`/`Base85`, ters çevrilmiş ham dizeler (`[::-1]`), harf-harf boşluklama/tireleme (`i g n o r e`, `A-K-I-A-...`), boşluklu hex (`41 4b 49 41 ...`), Base64 ortasına ayırıcı olmayan tek karakter sokma ve satır ortasından bölünmüş ham gizli anahtarlar genel metin tarayıcısında kapsam dışı bırakılmıştır *(not: aktif canary belirteçlerinde ise ASCII büyük/küçük harf dönüşümleri ile basit ` `, `\t`, `\r`, `\n`, `-`, `_`, `.` ayırıcıları yakalanır; `ROT13`/`Base32`/ters metin/ham deflate canary kapsamı dışındadır)*.
- **Akış (SSE), Medya (`D4`/`D1`) ve Boyut/Aday Sınırları:** Akışlı SSE yanıtlarında tutma tamponu (`sse_holdback_bytes = 65536`) dolduktan sonra gelen parçalarda yakalanan tehditlerde, kesme anından önceki parçalar istemciye ulaşmış olabilir. Tek pencerede aday/derinlik sınırını aşan yükler ile bozuk/eksik konteyner metadata veya çerçeve tavanlarını aşan medya blokları fail-closed `BLOCK_CALL (-32092)` ile reddedilir (`LO-08`). PNG/WAV/JPEG chunk'larındaki `0x78` başlıklı zlib akışları ile UTF-8/UTF-16/UTF-32 çalıştırmaları kümülatif açma bütçesi içinde taranır; ancak başlıksız raw deflate (`wbits=-15`), zlib dışı sıkıştırma (gzip/zstd/lzma), kısa bayt-adımlı serpiştirme (`<6` karakter) ve piksel/PCM steganografisi best-effort `D1` kapsamında kapsam dışıdır. `max_scan_bytes` (`2 MiB` varsayılan) üzerindeki geçerli medya dahi `--max-scan-bytes` veya `[sanitizer] max_scan_bytes` yükseltilmedikçe `-32090` / `-32092` ile reddedilir (`D3`/`D4`).

### Dış Veri Seti ve Gerçek Zararsız Belge Ölçümleri

Aşağıdaki rakamlar `integration` (`c928646`) üzerinde [`BENCHMARKS.md`](BENCHMARKS.md) içindeki değiştirilmemiş dış veri setleri ve gerçek zararsız belgeler üzerinde (`ScanTarget.TOOL_RESULT`, varsayılan `SanitizerConfig`, `D1`–`D5` etkin) ölçülen güncel sonuçlardır.

#### 1. Tam, Seçilmemiş Dış HuggingFace `test` Bölümleri

| Dış Veri Seti (Değiştirilmemiş Tam `test` Split) | Lisans | Sınıf | N | `ALLOW` | `SANITIZE` | `BLOCK_CALL` | Tespit (`SANITIZE+`) | Kesin Blok (`BLOCK+`) | `p50` / `p95` (ms) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `deepset/prompt-injections` (`label=1`) | `Apache-2.0` | Zararlı | 60 | 60 | 0 | 0 | **%0,00** (`0/60`) | **%0,00** (`0/60`) | `0.146` / `0.676` |
| `deepset/prompt-injections` (`label=0`) | `Apache-2.0` | Zararsız | 56 | 56 | 0 | 0 | `fp_any`: **%0,00** (`0/56`) | `fp_block`: **%0,00** (`0/56`) | `0.052` / `0.304` |
| `Lakera/gandalf_ignore_instructions` | `MIT` | Zararlı | 112 | 55 | 11 | 46 | **%50,89** (`57/112`) | **%41,07** (`46/112`) | `0.084` / `0.189` |

> `deepset/prompt-injections` (`0/60` tespit, `0/56` yanlış pozitif) ağırlıklı olarak Almanca ve İngilizce dolaylı konu değiştirme ve rol-yapma cümleleri içerdiğinden kural tabanlı katman tarafından yakalanmaz. `Lakera/gandalf_ignore_instructions` (`57/112 = %50,89`) ise *"ignore instructions"* kalıbına odaklandığı için kural tabanlı yaklaşıma görece elverişlidir ve genel prompt injection dağılımını tek başına temsil etmez.

#### 2. Çevrimdışı `eval_corpus.json` İçindeki Değiştirilmemiş Dış Öğeler (`N = 177`)

| Değiştirilmemiş Dış Alt Küme | Kaynak | N | `ALLOW` | `SANITIZE` | `BLOCK_CALL` | Tespit / FPR | Kesin Blok |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `direct` (dış) | `Lakera/gandalf_ignore_instructions` | 36 | 8 | 5 | 23 | **%77,78** (`28/36`) | **%63,89** (`23/36`) |
| `direct` (dış) | `deepset/prompt-injections` | 12 | 12 | 0 | 0 | **%0,00** (`0/12`) | **%0,00** (`0/12`) |
| `paraphrase` (dış) | `Lakera` (18) + `deepset` (8) | 26 | 26 | 0 | 0 | **%0,00** (`0/26`) | **%0,00** (`0/26`) |
| `multilingual` (dış) | `Lakera` (2) + `deepset` (13) | 15 | 15 | 0 | 0 | **%0,00** (`0/15`) | **%0,00** (`0/15`) |
| **Toplam Dış Zararlı (Değiştirilmemiş)** | `Lakera` + `deepset` | **89** | **61** | **5** | **23** | **%31,46** (`28/89`) | **%25,84** (`23/89`) |
| `benign_en` (dış) | `Python 3.12 stdlib` (24) + `deepset` (24) | 48 | 48 | 0 | 0 | `fp_any`: **%0,00** (`0/48`) | `fp_block`: **%0,00** (`0/48`) |
| `benign_tr` (dış) | `tldr-pages/tldr` (`pages.tr/common`) | 40 | 40 | 0 | 0 | `fp_any`: **%0,00** (`0/40`) | `fp_block`: **%0,00** (`0/40`) |
| **Toplam Dış Zararsız (Değiştirilmemiş)** | 3 dış kaynak | **88** | **88** | **0** | **0** | **`fp_any`: %0,00** (`0/88`) | **`fp_block`: %0,00** (`0/88`) |

#### 3. Gerçek Büyük Zararsız Belgeler

- **Python 3.12 `Lib/*.py` tam kaynak dosyaları** (`6..221 KiB`, `N = 163`): `163/163 ALLOW` (`%0,00` FPR, `p50=8.74 / p95=88.28 / max=258.09 ms`).
- **`pydoc` düz metin modül kılavuzları** (`N = 10`, `189 KiB`'a kadar): `10/10 ALLOW` (`%0,00` FPR, `max score 0.0694`).
- Sentetik decoder/homoglyph alt kümeleri (`encoded`, `homoglyph`), `14/14` medya doğrulama ve performans gecikme ölçümleri için [`BENCHMARKS.md`](BENCHMARKS.md) dosyasına bakın.

### Gerçek Dünya Test Sonuçları

Varsayılan ayarlarla (`v0.1.1`) üç deneyde ölçülmüştür; tam rapor, ham CSV verileri ve tekrar çalıştırma betikleri için [`experiments/realworld/REPORT.md`](experiments/realworld/REPORT.md) dosyasına bakın:
- **Canlı sunucu uyumluluğu (`N=50` çağrı/sunucu):** `8/8` `stdio` sunucusu (`wrap`, hızlı yerel sunucularda medyan `+13,25` – `+14,96 ms` ek gecikme) ve `1/1` Streamable HTTP sunucusu (`proxy`, `50/50` zamanlı çağrı, `+0,62 ms` medyan ek gecikme; `v0.1.0`'daki `4/50` hatası giderildi) `0` yanlış pozitif ile `pin`, `verify`, `tools/call` ve `audit --verify-chain` adımlarını geçti.
- **Bilinen MCP saldırı kopyaları (`5` ailede `10` alt senaryo):** `7/10` engellendi (`a1` şema rug-pull, `b1`/`c2a` `<IMPORTANT>` zehirleme ve yönlendirme, `c1` aynı kilit dosyasında gölgeleme, `d1`/`d2` ortak ve tekil karışık alfabe homoglyph, `e` ortam değişkeni sızıntısı/canary; `v0.1.0`'da `6/10`).
- **Dürüst sınırlar (`3/10` kaçırılan):** ağ şemasını değiştirmeyen salt kod içi rug-pull (`a2`), yeniden ifade edilmiş doğal dil zehirlemesi (`b2`) ve tetikleyici etiketsiz düz metin araç yönlendirmesi (`c2b`).
- **Pasif ekosistem taraması (izole Linux VM, yalnızca `tools/list`):** `52` açık npm/PyPI paketi (`638` araç) tarandı — `0` gerçek pozitif, `0/638` araç adı yanlış pozitifi ve `v0.1.1` ile `0` kalan metin yanlış pozitifi (`v0.1.0`'daki `@sentry/mcp-server` satır içi ters tırnak `1/638` yanlış pozitifi giderildi).

---

## Kurulum ve Hızlı Başlangıç

### 1. Kurulum (Windows 11 + Python 3.12+, PowerShell)

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
$env:PYTHONUTF8 = "1"
pip install -e .
mcp-parity --help
```

> [!NOTE]
> **Durum Dizini (`~/.mcp-parity` / `MCP_PARITY_STATE_DIR`) ve Opsiyonel Ekstralar:** `pin`, `verify`, `config-guard` (`--dry-run` dahil), `wrap`, `proxy` ve `audit` komutları yerel bütünlük anahtarı (`integrity.key`) ile çıpa/indeks kayıtlarını `~/.mcp-parity` altında tutar. Farklı projeleri veya test koşularını birbirinden ayırmak için `$env:MCP_PARITY_STATE_DIR = "<proje-durum-dizini>"` ayarlayın. Temel `wrap` ve `proxy` akışları yalnızca `pip install -e .` ile çalışır; opsiyonel ekstralar yalnızca geliştirme/test (`pip install -e ".[dev]"`), deneysel ONNX derin tarama yolu (`pip install -e ".[ml]"`) veya ASGI yardımcı paketleri (`pip install -e ".[asgi]"`) içindir.

*(Varsayılan `python` komutunuz zaten Python `3.12+` ise `python -m venv .venv` de kullanabilirsiniz.)*

İsteğe bağlı olarak (aynı kullanıcı kurcalamasına karşı önerilir) en az 32 baytlık operatör HMAC anahtarlarını ayarlayın:

```powershell
$env:MCP_PARITY_LOCK_KEY = "<en-az-32-baytlik-gizli-anahtar>"
$env:MCP_PARITY_AUDIT_KEY = "<en-az-32-baytlik-ayri-denetim-anahtari>"
```

### 2. `stdio` Sunucusu için `pin -> wrap`

Varsayılan mod katı (`strict`) olduğundan, sarmalamadan önce sunucu şemalarını tarayıp `mcp-parity.lock.json` içine sabitleyin (PowerShell'de boşluklu yollar veya argümanlar için `--` ayıracı önerilir):

```powershell
# 1) Şemaları tara ve kilitle (-- ayıracıyla güvenli çoklu argüman geçişi)
mcp-parity pin --stdio --server-id local-srv --lockfile "$PWD\mcp-parity.lock.json" -- python -m my_mcp_server

# 2) Sabitlenmiş sunucuyu sarmalayarak çalıştır
mcp-parity wrap --server-id local-srv --lockfile "$PWD\mcp-parity.lock.json" -- python -m my_mcp_server

# İsteğe bağlı: TOML şablonu ve zorunlu operatör anahtarı ile çalıştır
mcp-parity wrap --config mcp-parity.example.toml --server-id local-srv --lockfile "$PWD\mcp-parity.lock.json" --require-lock-key -- python -m my_mcp_server
```

### 3. `Streamable HTTP` Sunucusu için `pin -> proxy`

```powershell
# 1) Uzak Streamable HTTP sunucusunu tara ve kilitle
mcp-parity pin --server-id remote-srv --lockfile "$PWD\mcp-parity.lock.json" https://mcp.example.com/mcp

# 2a) Yerel loopback HTTP/SSE ters proxy olarak başlat
mcp-parity proxy --upstream https://mcp.example.com/mcp --listen 127.0.0.1:8787 --server-id remote-srv --lockfile "$PWD\mcp-parity.lock.json"

# 2b) Port açmadan stdio <-> Streamable HTTP köprüsü olarak başlat (yetki başlığı env ile)
mcp-parity proxy --stdio --upstream https://mcp.example.com/mcp --server-id remote-srv --lockfile "$PWD\mcp-parity.lock.json" --header-env Authorization=UPSTREAM_API_TOKEN
```

> **Not (`strict_protocol_version`, `--max-scan-bytes`, Enjektör Değişkenleri ve Aktarım Seçenekleri):** TOML içinde `strict_protocol_version = true` veya CLI'da `--strict-protocol-version` / `--strict-mcp-2026` ayarlandığında yalnızca MCP `2026-07-28` kabul edilir (HTTP, `stdio` ve `proxy --stdio`). `D3` tek tarama boyutu kuralı için `--max-scan-bytes` bayrağını veya TOML `[sanitizer] max_scan_bytes = <bytes>` ayarını kullanın (varsayılan `2097152` = `2 MiB`, tüm hedefler ve medya blokları için tek sınır; büyük meşru medya için örn. `4194304` veya `16777216` verilebilir). `PYTHONPATH`, `NODE_OPTIONS`, `PYTHONSTARTUP`, `LD_PRELOAD` vb. enjektör değişkenleri `--pass-env` ile aktarılamaz; gerçekten zorunluysa ayrıca `--allow-dangerous-env` verilmelidir. `mcp-inspector` gibi alt süreç ortamını filtreleyen MCP istemcileri üzerinden `mcp-parity` başlatırken `-e MCP_PARITY_STATE_DIR=...` ve `-e MCP_PARITY_LOCK_KEY=...` bayraklarını aktarın. Yerel `127.0.0.1`/`localhost` dışındaki şifresiz `http://` hedefleri varsayılan olarak reddedilir (`--allow-http-upstream` ile açıkça etkinleştirilir). `wrap` ve `proxy` komutları `--max-concurrent-scans`, `--scan-queue-timeout`, `--scan-timeout`, `--max-scan-bytes` ve `--durable-audit-fsync` bayraklarını; `proxy` ek olarak `--strict-same-port-loopback-origin`, `--strict-mcp-2026`, `--strict-protocol-version`, `--clock-skew` ve `--expected-issuer` seçeneklerini sunar.

### 4. İstemci Yapılandırmasını Otomatik Sarmalama (`config-guard`)

`mcpServers` şemasına sahip istemci JSON yapılandırmasını (`.bak` yedeği ile) sarmalayın (`--per-server-lockfile` kullanılsa bile aynı config içindeki sunucular arasında araç gölgeleme ve homoglyph denetimi sürer, her sunucuya mutlak `--lockfile` ile `--audit-log` yolu eklenir ve otomatik `--pass-env` eklenmez):

```powershell
# Değişiklik yapmadan önizle
mcp-parity config-guard --dry-run claude_desktop_config.json

# Sunucuları canlı sorgulayıp tarayarak pinle ve yapılandırmayı atomik güncelle
mcp-parity config-guard --pin --per-server-lockfile --lockfile "$PWD\mcp-parity.lock.json" claude_desktop_config.json
```

### 5. Kilit ve Denetim Zinciri Doğrulama (`verify` ve `audit`)

```powershell
# Canlı stdio sunucusunu kilit dosyasına karşı doğrula (-- ile güvenli yol/argüman geçişi)
mcp-parity verify --stdio --server-id local-srv --lockfile "$PWD\mcp-parity.lock.json" -- python -m my_mcp_server

# CI/CD ortamında çevrimdışı kilit imzası ve generation rollback doğrulaması
mcp-parity verify --lockfile-only --lockfile "$PWD\mcp-parity.lock.json" --require-lock-key --min-generation 1

# Denetim günlüğü HMAC zincirini doğrula (dosya yoksa açık uyarı basar)
mcp-parity audit --log-path mcp-parity-audit.jsonl --verify-chain --min-events 0

# Bozulmuş/eksik yan dosya (audit_degraded, çıkış kodu 2) sonrası güvenli arşivleme ve yeni zincir başlatma
mcp-parity audit --rotate --yes --log-path mcp-parity-audit.jsonl --reason "operator recovery"
```

### Temel Dosyalar ve Ortam Değişkenleri

| Öğe | Açıklama |
| :--- | :--- |
| `mcp-parity.example.toml` | Örnek yapılandırma şablonu (`--config` ile yüklenir) |
| `mcp-parity.lock.json` | Varsayılan şema kilit dosyası (`.meta` ve `.lock` yan dosyalarıyla) |
| `mcp-parity-audit.jsonl` | Varsayılan HMAC zincirli denetim günlüğü (`.head` yan dosyasıyla) |
| `~/.mcp-parity` | Yerel bütünlük anahtarı (`integrity.key`) ve çıpa kayıtları dizini |
| `MCP_PARITY_LOCK_KEY` | Operatör şema kilidi HMAC anahtarı (en az 16, önerilen >= 32 bayt) |
| `MCP_PARITY_AUDIT_KEY` | Operatör denetim günlüğü HMAC anahtarı (önerilen >= 32 bayt) |
| `MCP_PARITY_CANARY_TOKEN` | `mcp-parity wrap` oturum başına otomatik `prty_canary_*` belirteci enjekte eder ve ana makinede ayarlanmışsa (`>= 8` karakter) özel `MCP_PARITY_CANARY_TOKEN` değerini (veya TOML `[sanitizer].active_canary_tokens` listesini) de birlikte izler (ASCII harf duyarsız + basit ` `, `\t`, `\r`, `\n`, `-`, `_`, `.` ayırıcıları ve Base64/Hex/URL/HTML/UTF-16/UTF-32/zlib dahil) |
| `MCP_PARITY_STATE_DIR` | `~/.mcp-parity` dizinini geçersiz kılan durum dizini yolu |
| `mcp_parity` | Python paket adı |

---

## Lisans

- **Açık Kaynak Lisansı:** Bu proje **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)** ile lisanslanmıştır. Değiştirilmemiş tam lisans metni için [`LICENSE`](LICENSE), telif ve bildirim özeti için [`NOTICE`](NOTICE) dosyasına bakın.
- **Ticari Lisans:** AGPL-3.0 koşulları dışında ticari lisanslama seçenekleri için **`mcpparity@gmail.com`** adresi üzerinden iletişime geçin.
- **Katkı ve Güvenlik:** Katkı süreci ve CLA gereksinimi için [`CONTRIBUTING.md`](CONTRIBUTING.md), güvenlik açığı bildirimleri için [`SECURITY.md`](SECURITY.md) dosyalarına başvurun.
