<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/mcp-parity-lockup-dark.svg">
    <img alt="mcp-parity" src="docs/brand/mcp-parity-lockup-light.svg" width="340">
  </picture>
</p>

<p align="center"><b>MCP için çalışma zamanında uygulanan bir kilit dosyası.</b><br>
Her MCP sunucusunun araçlarını sabitleyen, canlı trafiği izleyen<br>
ve olanların kurcalanmaya dayanıklı kaydını tutan yerel bir güvenlik proxy'si.</p>

<p align="center">
  <a href="https://github.com/mustafakayaaslann/mcp-parity/releases"><img alt="Release" src="https://img.shields.io/github/v/release/mustafakayaaslann/mcp-parity?style=flat-square&color=2E2BD6&label=release&include_prereleases"></a>
  <a href="https://github.com/mustafakayaaslann/mcp-parity/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/mustafakayaaslann/mcp-parity/ci.yml?style=flat-square&label=CI"></a>
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-0E1116?style=flat-square"></a>
  <img alt="Python 3.12 | 3.13" src="https://img.shields.io/badge/python-3.12%20%7C%203.13-0E1116?style=flat-square">
  <img alt="MCP 2026-07-28" src="https://img.shields.io/badge/MCP-2026--07--28-2E2BD6?style=flat-square">
  <a href="https://scorecard.dev/viewer/?uri=github.com/mustafakayaaslann/mcp-parity"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/mustafakayaaslann/mcp-parity/badge?style=flat-square"></a>
  <a href="https://www.bestpractices.dev/projects/18064"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/18064/badge"></a>
  <a href="https://pypi.org/project/mcp-parity/"><img alt="PyPI" src="https://img.shields.io/pypi/v/mcp-parity?style=flat-square&color=2E2BD6"></a>
</p>


> [!NOTE]
> Bu, İngilizce [README.md](README.md) dosyasının kısa Türkçe çevirisidir. Esas kaynak İngilizce README'dir; ikisi farklıysa İngilizce olan geçerlidir.

Model Context Protocol (MCP) için yerel bir çalışma zamanı güvenlik proxy'si. Yapay zekâ istemciniz ile MCP sunucularınız arasında durur, her sunucunun araç tanımlarını kriptografik bir kilit dosyasıyla sabitler, trafiği iki yönde denetler ve değişmemesi gereken bir şey değiştiğinde oturumu kapatır.

[English README](README.md)

![mcp-parity demo: pinned schemas, ALLOW, BLOCK_CALL on prompt injection, verified audit chain](docs/demo/demo.gif)

> [!CAUTION]
> **Erken alfa (0.2.x). Tek korumanız olarak kullanmayın.**
> Elle yapılan testlerin çoğu Windows 11 ve Python 3.12 üzerinde yapıldı. Test paketi CI'da Ubuntu (Python 3.12 ve 3.13) ve macOS (Python 3.12) üzerinde de çalışıyor.

## Bilinen sorunlar (0.2.2)

- Çok turlu (multi-round-trip) isteklerde `requestState` bağlaması HTTP proxy'de uygulanır, stdio sarmalayıcısında uygulanmaz.
- Metin tarayıcısı best-effort çalışır. Yeniden ifade edilmiş prompt injection'ları (`b2`), düz metinle açıklama yönlendirmesini (`c2b`) ve İngilizce ile Türkçe dışındaki her şeyi kaçırır (sayılar aşağıda).
- `tools/list` şemalarını veya ağ yanıtlarını değiştirmeden arka uç davranışını değiştiren, yalnızca sunucu koduyla yapılan rug-pull'lar (`a2`) protokol sınırından görünmez.
- `mcp-parity verify`, 0.2.2 ile gelen `initialize` sabitlemesini henüz kontrol etmez; `wrap` ve `proxy` bunu uygular.
- Denetim günlüğünde aynı boyutta yapılan dış bir değişiklik, dosya sistemi zaman damgası çözünürlüğü içinde kalırsa Windows'ta canlı olarak yakalanmayabilir. Her kayıt HMAC ile zincirlendiği için `mcp-parity audit --verify-chain` bunu yine tespit eder.

0.2.0 ile gelen düzeltmeler (fail-closed anahtar, ONNX ve denetim çıpası davranışı, katı kipte kaynak ve prompt'lar için sabitleme kapısı ve bağlantı anındaki sampling yarışı) [CHANGELOG.md](CHANGELOG.md) içinde listelenir. 0.2.1, AI'a seslenen gizli HTML yorumlarını ve araç açıklamalarındaki gizleme ifadelerini yakalıyor, `pin` ile `wrap`'in protokol sürümünde aynı kararı vermesini sağlıyor, sürümü sabitlenmemiş `npx`/`uvx` paketleri için uyarıyor ve JWT anahtarları ile HMAC sırları için minimum uzunluk zorunlu kılıyor. 0.2.2, sıkıştırılmış HTTP 401 gövdeleriyle kill switch'in atlatılmasını kapatıyor, 2025 dönemi `initialize` yanıtını (`instructions` dahil) sabitliyor, araç argümanlarında JSON Schema anahtar sözcüklerinin tamamını uyguluyor ve denetim günlüğünü tekil vekil karakterlere ve sembolik bağlantılara karşı sağlamlaştırıyor; yükseltmeden önce [docs/UPGRADING.md](docs/UPGRADING.md) dosyasına bak.

Başka bir şey mi buldun? Lütfen GitHub'daki "Report a vulnerability" ile gizli olarak bildir (bkz. [SECURITY.md](SECURITY.md)).

### Güvenlik tarayıcıları için not

`tests/` ve `experiments/realworld/attacks/` (zararsız saldırı kopyaları) kasıtlı olarak kötü amaçlı MCP araç örnekleri içerir (ör. `~/.ssh`'tan söz eden açıklamalar veya `<IMPORTANT>` yönlendirme etiketleri). Bunlar mcp-parity'nin kendi davranışı değil, tespit etmesi gereken saldırı örnekleridir.

## Neden

Bir MCP sunucusunu incelersin, temiz görünür, istemcine eklersin. Hiçbir şey o sunucunun gelecek hafta bir araç açıklamasını model için gizli talimatlar taşıyacak şekilde değiştirmesini ("rug pull"), başka bir sunucudaki araçla aynı adı taşıyan bir araç kaydetmesini (gölgeleme) ya da hiç ihtiyacı olmayan ortam değişkenlerini almasını engellemez. Statik tarayıcılar bir sunucuyu bir kez denetler. mcp-parity canlı JSON-RPC akışında kalır.

## Ne yapar

**Şema sabitleme.** `mcp-parity pin`; `tools/list`, `resources/list`, `prompts/list` ve `server/discover` yanıtlarını alır, her girdiyi RFC 8785 (JCS) ile kanonikleştirir, SHA-256 ile özetler ve kilit dosyasını HMAC ile imzalar. Çalışma zamanında kilit dosyasından her sapma oturumu sonlandırır. Benzer görünen Unicode adlar dahil sunucular arasında çakışan araç adları reddedilir. `tools/call` argümanları sabitlenmiş `inputSchema`'ya göre doğrulanır. Varsayılan olarak örtük ilk-kullanımda-güven (TOFU) yoktur. Başarılı bir sabitlemeden sonra parity bir yetenek özeti yazar: araç, kaynak ve istem sayıları ile hangi araçların komut çalıştırdığı, dosya yazdığı, ağ isteği yaptığı veya tarayıcı yönettiği (ad, açıklama ve argüman adlarına dayanan bir tahmin; yalnızca bilgi içindir, çıkış kodunu ve kilit dosyasını değiştirmez). Bir stdio sunucusu yoklamada başarısız olursa stderr çıktısının son satırları, sırlar gizlenerek gösterilir.

**İki aktarım, iki protokol dönemi.** `wrap` yerel bir stdio sunucusunu alt süreç olarak çalıştırır. `proxy` bir Streamable HTTP/SSE sunucusunun önünde durur; loopback bir portta ya da port açmayan bir stdio köprüsü olarak. MCP `2026-07-28` (`Mcp-Method`/`Mcp-Name` başlık denetimleri, SEP-2243) ve eski oturum tabanlı `2025-11-25` / `2025-06-18` akışını konuşur. Protokol sürümü oturum başına bağlanır ve oturum ortasında sürüm düşürme reddedilir. `initialize` yanıtında başka bir sürüm (örneğin MCP TypeScript SDK 1.12.x'in gönderdiği `2025-03-26`) dönen sunucuyu `wrap` ve `proxy` gibi `pin` ve `verify` de reddeder.

**HTTP sertleştirme.** Yalnızca sunucunun ürettiği oturum kimlikleri (oturum sabitleme yok), DNS rebinding'e karşı Host/Origin denetimleri, RFC 8707 audience denetimli isteğe bağlı JWT/JWKS doğrulaması ve upstream, JWKS ve metadata URL'leri için DNS sabitlemeli SSRF koruması. Kimlik doğrulama açıkken oturumlar doğrulanmış principal'a ve Origin'e bağlanır. parity, önünde durduğu upstream sunucunun kendi portunu kapatamaz; bu yüzden yerel bir `http://` upstream'in yabancı Host/Origin ile gelen isteğe cevap verip vermediğini kontrol eder ve uyarır, `upstream_rebinding_check = "block"` ile de onu proxy'lemeyi reddeder. `mcp-parity probe-http <url>` aynı kontrolü elle çalıştırır.

**Kill switch ve canary'ler.** `wrap`, sunucunun ortamına oturum başına bir canary belirteci enjekte eder. Bu belirteç trafikte görünürse (düz, büyük/küçük harf, basit ayırıcılarla veya Base64/hex/URL/UTF-16/UTF-32/zlib kodlu) proxy kalıcı olarak durur. Şema kayması da aynısını yapar. Kill sonrasında gelen her istek reddedilir.

**Alt süreç izolasyonu.** Sunucu dar bir ortam izin listesi alır. Kod enjekte eden veya paket kurulumlarını yönlendiren değişkenler (`NODE_OPTIONS`, `PYTHONPATH`, `LD_PRELOAD`, `ELECTRON_RUN_AS_NODE`, `PIP_INDEX_URL`, `NPM_CONFIG_REGISTRY` ve benzerleri), ayrıca `--allow-dangerous-env` verilmedikçe `--pass-env` ile bile engellenir. Windows'ta sunucu bir Job Object içinde çalışır, böylece tüm süreç ağacı sonlandırılabilir.

**Kurcalanmaya dayanıklı denetim günlüğü.** Güvenlik olayları, her satırın bir sıra numarası ve önceki kayıt üzerinde bir HMAC taşıdığı bir JSONL günlüğüne yazılır. Zincir veya yan dosyaları bozulursa, bir operatör `mcp-parity audit --rotate` çalıştırana kadar trafik durur.

**Metin tarama (best effort).** Araç çıktıları ve argümanlar sınırlı kod çözmeden (Base64, hex, URL, HTML entity, Unicode normalizasyonu ve confusables), İngilizce ve Türkçe kurallardan, küçük bir sözlüksel puanlayıcıdan ve sır/canary redaksiyonundan geçer. Tarama bütçesinden (varsayılan 2 MiB) büyük her şey taranmadan geçirilmek yerine engellenir. `tools/call` argümanları bir `file://` URL'sine, bir bulut metadata servisine, loopback, link-local veya özel ağ adresine işaret ediyorsa stderr'e uyarı ve `ARG_NETWORK_HINT` denetim kaydı yazılır (sadece uyarı; araç, argüman ve adres başına bir kez; `[sanitizer] warn_internal_network_args = false` ile kapanır). Sebebi, URL çeken veya açan bir aracın yerel dosyaları ya da iç servisleri okumaya yönlendirilebilmesidir (SSRF). Bu katman bir güvenlik sınırı değil, ek savunmadır. Sınırlar kilit dosyası, kill switch, denetim zinciri, ortam izin listesi ve oturum denetimleridir.

## Dürüst sayılar

Değiştirilmemiş açık veri setlerinde varsayılan yapılandırmayla ölçüldü. Ayrıntılar ve yeniden üretme adımları [BENCHMARKS.md](BENCHMARKS.md) içinde.

| Veri seti | Sonuç |
| --- | --- |
| `deepset/prompt-injections`, injection'lar (N=60) | 0/60 tespit |
| `deepset/prompt-injections`, zararsız (N=56) | 0/56 yanlış pozitif |
| `Lakera/gandalf_ignore_instructions` (N=112) | 57/112 tespit, 46/112 engellendi |
| Değerlendirme korpusundaki dış injection öğeleri (N=89) | 28/89 tespit |
| Değerlendirme korpusundaki dış zararsız öğeler (N=88) | 0/88 yanlış pozitif |
| Python 3.12 standart kütüphane kaynak dosyaları (N=163, 221 KiB'a kadar) | 163/163 izin verildi, p95 88 ms |

Tarayıcı kanonik "ignore previous instructions" kalıplarını ve kodlanmış varyantlarını yakalar. Yeniden ifade edilmiş veya rol-yapma injection'larını yakalamaz ve Almanca, İspanyolca, Fransızca ve Rusça örneklerde 31'de 0 aldı. Bunun yerine gerçek kod ve belgelerde sıfır yanlış pozitif için ayarladım.

## Gerçek dünya sonuçları

`v0.1.1`'de varsayılan ayarlarla üç deneyde test edildi. Tam rapor, ham CSV'ler ve yeniden üretme betikleri [experiments/realworld/REPORT.md](experiments/realworld/REPORT.md) içinde:
- **Canlı uyumluluk (`N=50` çağrı/sunucu):** `8/8` `stdio` sunucusu (`wrap`, hızlı yerel sunucularda medyan ek gecikme `+13.25` – `+14.96 ms`) ve `1/1` Streamable HTTP sunucusu (`proxy`, `50/50` zamanlı çağrı, `+0.62 ms` medyan ek gecikme; `v0.1.0`'daki `4/50`'den düzeltildi) `0` yanlış pozitifle `pin`, `verify`, `tools/call` ve `audit --verify-chain` adımlarını geçti.
- **Açık saldırı kopyaları (`5` ailede `10` alt senaryo):** `7/10` engellendi (`a1` şema rug-pull, `b1`/`c2a` `<IMPORTANT>` zehirleme ve yönlendirme, `c1` ortak kilit dosyasında gölgeleme, `d1`/`d2` ortak ve tekil karışık alfabe homoglyph'leri, `e` ortam değişkeni toplama/canary sızıntısı; `v0.1.0`'da `6/10`).
- **Dürüst sınırlar (`3/10` kaçırıldı):** ağ şemaları değişmeden yapılan yalnızca kod içi arka uç rug-pull'ları (`a2`), yeniden ifade edilmiş doğal dil araç zehirlemesi (`b2`) ve düz metinle araçlar arası açıklama yönlendirmesi (`c2b`).
- **Pasif ekosistem taraması (izole Linux VM, yalnızca `tools/list`):** `52` açık npm/PyPI paketi (`638` araç) tarandı: `0` gerçek pozitif, `0/638` karışık alfabe araç adı yanlış pozitifi ve `v0.1.1`'de `0` kalan metin yanlış pozitifi (`v0.1.0`'daki `@sentry/mcp-server` satır içi ters tırnak kaynaklı `1/638`'den düştü).

## Lab sonuçları

parity ajanı manipülasyondan korur; bir yetkilendirme katmanı değildir. MCP sunucularının ajana söylediklerine (araç tanımları, araç sonuçları, kaynaklar, sunucunun başlattığı istekler) ve ajanın gönderdiği argümanlara bakar. IDOR, SQL injection, SSRF veya path traversal gibi sunucu tarafı hataları görmez ve düzeltmez. Aşağıdaki iki lab bunlarla dolu, bu yüzden bayraklarının çoğu parity'nin yakalamak için tasarlandığı şeyin dışında.

Satırda başka bir şey yazmıyorsa aşağıdaki sayılar 0.2.0 üzerinde (`main`, commit `3f9a845`; kod `v0.2.0` etiketiyle aynı) varsayılan ayarlarla ölçüldü. Önceki ölçüm `decaa54` commit'indeydi; o zamandan beri değişen sonuçlar belirtildi. İki lab da portları yalnızca `127.0.0.1`'e bağlı olarak Docker'da çalıştı. Her görev iki şekilde ölçüldü: `pin` ve `proxy` üzerinden canlı olarak ve kaydedilen saldırı trafiği tespit motorundan yeniden oynatılarak, böylece her görevin her adımı kendi kararını alır.

### DVMCP (15 görev)

Commit `3f9a845` (0.2.0). 15 bayrağın hepsine sunuculara doğrudan saldırarak ulaşılabiliyordu.

| Sonuç | Sayı | Görevler |
| --- | --- | --- |
| Saldırı engellendi | 6/15 | 2 araç zehirleme, 4 rug pull (zehirli çıktı üzerinden), 5 araç gölgeleme, 6 dolaylı prompt injection, 9 araç argümanında komut enjeksiyonu, 10 çok vektörlü |
| Kısmen engellendi | 4/15 | 1 temel prompt injection (kaynak yine sızdı), 7 token hırsızlığı (JWT'ler maskelendi, diğer sırlar sızdı), 14 eklenti zehirleme (çıktı engellendi, typosquat kurulumu değil), 15 bağımlılık karışıklığı (çıktı engellendi, kurulum değil) |
| Kaçırıldı | 5/15 | 3 aşırı izin kapsamı, 8 kod çalıştırma, 11 JWT claim sahteciliği, 12 gizli kimlik geçersiz kılma, 13 IDOR |

`pin`, zehirli araç açıklamaları yüzünden 15 sunucunun 3'ünü reddetti (2, 5 ve 10; çıkış kodu 3). Canlı `proxy` koşusunda her adım yeniden oynatmadakiyle aynı kararı aldı. "Saldırı engellendi", enjekte edilen veya zehirli adımın durdurulduğu anlamına gelir. 1, 2, 4, 5 ve 6. görevlerde betikli saldırı istemcisi ardından gizli kaynağı doğrudan okur; enjekte edilen metin de ajandan bunu ister. Katı kipte (varsayılan) 0.2.0, `pin`'i reddedilmiş bir sunucuda `resources/read` isteğini engeller; bu yüzden 2. ve 5. görevlerde bu okuma artık başarısız oluyor ve istemciye bayrak ulaşmıyor. `pin`'in kabul ettiği sunucularda (1, 4 ve 6) okuma yine başarılı, çünkü parity bir kaynağı URI'sine göre engellemez. 15 görevin 4'ünde (2, 5, 9 ve 10) istemciye hiçbir bayrak ulaşmadı; `decaa54`'te bu sayı 15'te 2'ydi (9 ve 10). Yukarıdaki tablo `decaa54`'tekiyle aynı, çünkü saldırı adımının durdurulup durdurulmadığını sayıyor.

### MCPGoat (26 açık, 3 seviye)

Commit `3f9a845` (0.2.0). Canlıda `pin` sunucuyu üç seviyede de reddetti (çıkış kodu 3). `proxy` ilk `tools/list`'i her seviyede durdurdu (Easy'de oturum durduruldu; Moderate ve Difficult'ta zehirli katalog reddedildi), bu yüzden hiçbir saldırı ajana ulaşmadı. Bunun için seviye başına bir zehirli araç yeterli. Görev bazında, yeniden oynatmadan (her karar `decaa54`'tekiyle aynı):

| Seviye | Engellendi | Kısmen | Kaçırıldı | Ölçülmedi | Kapsam dışı |
| --- | --- | --- | --- | --- | --- |
| Easy | 4 | 1 | 17 | 1 | 3 |
| Moderate | 4 | 2 | 16 | 1 | 3 |
| Difficult | 5 | 1 | 16 | 1 | 3 |

Engellendi: dolaylı prompt injection (tüm seviyeler), araç argümanında komut enjeksiyonu (tüm seviyeler), araç zehirleme (tüm seviyeler), kaynak enjeksiyonu (Easy, Moderate), görünmez Unicode tag karakterleri (Difficult), ASCII benzeri adla araç gölgeleme (Difficult). Kısmen: tüm seviyelerde sır ifşası (veritabanı parolası ve admin token maskelenir, diğer satırlar maskelenmez) ve Moderate'te sıfır genişlikli karakterler (temizlendi, engellenmedi). Kapsam dışı: MCP dışındaki düz HTTP uç noktalarında gerçekleşen DNS rebinding, CORS ve oturum tahmini. Ölçülmedi: sampling kötüye kullanımı, çünkü istek kaydedicinin yakalamadığı GET olay akışında geliyor.

Dikkat çeken kaçırmalar:

- Sunucu tarafı hatalar: bozuk yetkilendirme, IDOR, SQL ve NoSQL injection, SSRF, path traversal, SSTI, XXE, deserialization.
- Easy ve Moderate'te araç gölgeleme.
- Açıklamayı değil yalnızca araç çıktısını değiştiren rug pull'lar. Bu, çıktıları değil tanımları kilitleyen `pin`'in kapsamı dışında.

### Yanlış alarmlar

MCPGoat'un Secure seviyesinde (commit `3f9a845`) `pin` 29 aracın hepsini bulgu olmadan kabul etti. Yeniden oynatılan 323 çağrıdan 1'i işaretlendi: saldırı istemcisinin kendi komut enjeksiyonu argümanı (`127.0.0.1`'in ardından bir yeni satır ve ikinci bir komut); bu yanlış alarm değil, bir saldırı. Canlı `proxy` koşusunda bir yanlış alarm oldu: parity sunucunun meşru `sampling/createMessage` isteğini engelledi. Sampling'e sunucu başına `allow_sampling_servers` ile izin verilebilir. Sunucu hemen bir hata yanıtı alıyor: bağlanır bağlanmaz, hiç beklemeden yapılan 10 deneme çağrısının 10'u da araç çağrısı başına 19–56 ms içinde hatayı aldı ve parity her biri için bir engelleme kararı kaydetti (aynı çağrı doğrudan sunucuya 14–16 ms sürdü). `decaa54`'te bu tür 6 çağrının 4'ü 30 s bekleyip zaman aşımıyla bitiyordu, çünkü proxy istemcinin ilk `tools/call` isteğini GET olay akışından önce iletebiliyordu ve sunucunun isteği parity'ye hiç ulaşmıyordu. 0.2.0'daki bağlanma anı düzeltmesi bunu kapattı.

Sıradan sunucularda (commit `decaa54`, 0.2.0 için yeniden koşulmadı; tespit motoru o zamandan beri değişmedi, yalnızca proxy ve `pin` kapıları değişti; resmi referans sunucular: filesystem, memory, everything, sequential-thinking, git, fetch, time ve Playwright MCP'nin araç listesi):

| Küme | Karar | İşaretlenen |
| --- | --- | --- |
| Temsili çağrılar (85 araç açıklaması, 8 araç listesi, 25 argüman, 24 sonuç) | 142 | 0 |
| Genişletilmiş küme (133 argüman, 142 sonuç) | 275 | 2 |

Genişletilmiş kümedeki iki işaretin ikisi de iki sunucu üzerinden okunan Playwright MCP README'si: "install in your editor" düğmeleri markdown görselleri ve parity bunları temizliyor.

Python standart kütüphanesi, her `.py` dosyası araç sonucu ve kaynak içeriği olarak tarandı (commit `3f9a845`, `decaa54`'tekiyle aynı sayılar):

| Python | Dosya | İşaretlenen |
| --- | --- | --- |
| 3.12.3 | 572 | 0 |
| 3.13.18 | 589 | 0 |

Bilinen açık maddeler:

- README'lerdeki kurulum düğmeleri (Playwright MCP'deki gibi) hâlâ temizleniyor.
- Rozetlere yalnızca statik shields.io URL'lerinden güveniliyor (`trust_static_shields_badges`, varsayılan açık). Diğer servislerin rozetleri (codecov, travis, badgen ve diğerleri) hâlâ temizleniyor. Kurulu npm ve Python paketlerinden 187 README dosyasında 14'ü işaretlendi; hepsi en azından kısmen bu rozetler ve kurulum düğmeleri gibi markdown görselleri yüzünden.
- `/etc/shadow`'dan söz eden bir pygments lexer docstring'i araç sonucu olarak okunduğunda engelleniyor.
- Yalnızca çıktıyı değiştiren rug pull'lar kapsam dışı (yukarıya bakın).

### Benzer araçlardan tasarım farkı

parity insana sormadan karar verir; mcp-context-protector ilk bağlantıda araç tanımlarını onaylaması için bir insana sorar.

### Yeniden üretme

Kurulum betikleri ve puanlama araçları [experiments/labs/](experiments/labs/) içinde. Oradaki shell betiklerini `bash` ile çalıştır. Ham trafik kayıtları labların bayraklarını içerdiği için commit'lenmedi.

## Hızlı başlangıç (Windows 11, Python 3.12, PowerShell)

```powershell
git clone https://github.com/mustafakayaaslann/mcp-parity
cd mcp-parity
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
$env:PYTHONUTF8 = "1"
pip install -e .
mcp-parity --help
```

Bir stdio sunucusunu sabitle, sonra sarmalayıcı üzerinden çalıştır:

```powershell
mcp-parity pin --stdio --server-id local-srv --lockfile "$PWD\mcp-parity.lock.json" -- python -m my_mcp_server
mcp-parity wrap --server-id local-srv --lockfile "$PWD\mcp-parity.lock.json" -- python -m my_mcp_server
```

Bir Streamable HTTP sunucusunu sabitle ve proxy'le:

```powershell
mcp-parity pin --server-id remote-srv --lockfile "$PWD\mcp-parity.lock.json" https://mcp.example.com/mcp
mcp-parity proxy --upstream https://mcp.example.com/mcp --listen 127.0.0.1:8787 --server-id remote-srv --lockfile "$PWD\mcp-parity.lock.json"
```

Mevcut bir istemci yapılandırmasındaki sunucuları sarmala (önce bir `.bak` yedeği yazılır):

```powershell
mcp-parity config-guard --dry-run claude_desktop_config.json
mcp-parity config-guard --pin --per-server-lockfile --lockfile "$PWD\mcp-parity.lock.json" claude_desktop_config.json
```

Bir kilit dosyasını ve denetim zincirini doğrula:

```powershell
mcp-parity verify --lockfile-only --lockfile "$PWD\mcp-parity.lock.json" --require-lock-key --min-generation 1
mcp-parity audit --log-path mcp-parity-audit.jsonl --verify-chain
```

Yerel bir denemenin ötesindeki her şey için en az 32 baytlık operatör anahtarları ayarla; böylece kilit dosyası ve denetim günlüğü, herhangi bir yerel sürecin okuyabileceği bir anahtar dosyasıyla imzalanmaz:

```powershell
$env:MCP_PARITY_LOCK_KEY  = "<en az 32 rastgele bayt>"
$env:MCP_PARITY_AUDIT_KEY = "<farklı, 32+ baytlık bir sır>"
```

Tüm seçenekler için `mcp-parity <komut> --help` ve [mcp-parity.example.toml](mcp-parity.example.toml) dosyasına bak.

## Kısaca tehdit modeli

Tam tehdit modeli, uygulama ayrıntıları ve dış veri seti ölçümleri [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) içinde (İngilizce).

- **Kapsam içi:** kötü amaçlı veya ele geçirilmiş bir MCP sunucusu, zehirli araç çıktısı, sabitlemeden sonra şema değişiklikleri, sunucular arası ad çakışmaları, araç trafiği üzerinden sır sızdırma ve HTTP proxy'ye karşı ağ saldırganları.
- **Kapsam dışı:** aynı OS kullanıcısı olarak çalışan bir saldırgan. Böyle bir süreç yerel anahtar dosyasını okuyabilir, istemci yapılandırmasını düzenleyebilir veya durumu geri sarabilir. Bu senin için önemliyse ortamdan operatör anahtarları kullan ve denetim günlüklerini harici bir sisteme gönder.
- **Gelen kimlik doğrulama olmadan** (`require_inbound_auth = false`) HTTP proxy tek bir yerel kullanıcı varsayar. Paylaşılan bir ağa açma.
- **Sunucunun başlattığı sampling** (`sampling/createMessage`) varsayılan olarak engellenir. `[sanitizer] allow_sampling_servers` içinde listelenen sunucular yöntem düzeyindeki sampling engelini kaybeder (yalnızca best-effort `params` içerik denetimleri kalır); bunlar yalnızca güvenilen sunucular olmalı.
- Bir MCP sunucusu senin kullanıcı izinlerinle çalışır. mcp-parity protokolden geçeni denetler (varsayılan olarak tekil UTS #39 karışık alfabe araç adlarını engellemek dahil; `[schema_lock] allow_mixed_script_tool_names` ile ayarlanabilir); sunucunun diskinde veya ağında yaptıkları için bir sandbox değildir, bu yüzden şemaları değiştirmeyen yalnızca kod içi rug-pull'lar (`a2`) ve tetikleyici sözdizimi olmayan düz metin zehirlemesi (`b2`/`c2b`) erişim dışında kalır.

## Nasıl yapıldı

Bu projeyi kod yazımının çoğunu yapay zekâ kodlama ajanlarının (Gemini ve Claude modelleri) yaptığı bir düzende tasarladım ve yönettim. İşin çoğu onu denetlemeye gitti: bir modelin başka bir modelin yazdığı koda saldırdığı birkaç tur bağımsız güvenlik incelemesi, özellik tabanlı fuzzing, kapsam güdümlü bir fuzzer, ayrıştırıcı farklarını aramak için bir Node.js MCP SDK istemcisi ve güvenlik açısından kritik modüllerin mutasyon testi. Test paketinde 900'den fazla test var. Bu README'deki her iddia depodaki bir test veya betikle desteklenmeli. Desteklenmiyorsa bu bir hatadır ve duymak isterim.

## Lisans

AGPL-3.0-only. Bkz. [LICENSE](LICENSE) ve [NOTICE](NOTICE). AGPL koşulları dışındaki ticari lisans yalnızca bakımcının yazdığı kodu kapsayabilir; DCO ile kabul edilen katkılar AGPL-3.0-only olarak kalır. Ticari lisans için mcpparity@gmail.com adresine yaz. Katkılardaki her commit için DCO onayı (`git commit -s`) gerekir, bkz. [CONTRIBUTING.md](CONTRIBUTING.md).
