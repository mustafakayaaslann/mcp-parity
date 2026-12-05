# Güvenlik Politikası (`mcp-parity`)

> **Erken Alfa Uyarısı:** `mcp-parity` (`0.1.x`) erken alfa aşamasındadır; production (üretim) ortamlarında kullanılmamalıdır. Mevcut sürüm yalnızca **Windows 11 + Python 3.12** üzerinde test edilmiştir; Linux ve macOS platformlarında henüz doğrulanmamıştır.

---

## 1. Desteklenen Sürümler

Erken alfa döneminde güvenlik düzeltmeleri yalnızca güncel ana geliştirme dalı (`main` / `0.1.x`) için sağlanır:

| Sürüm | Destek Durumu | Not |
| :--- | :--- | :--- |
| `0.1.x` (`main`) | Destekleniyor | Yalnızca Windows 11 + Python 3.12 üzerinde test edildi |
| `< 0.1.0` | Desteklenmiyor | — |

---

## 2. Güvenlik Açığı Bildirme Yolu

Güvenlik açıklarını **herkese açık GitHub Issue, Pull Request veya Discussion olarak AÇMAYIN**.

Lütfen güvenlik bulgularınızı aşağıdaki kanallardan iletin:

- **Birincil yol:** GitHub'ın gizli açık bildirimi (**"Security"** sekmesi -> **"Report a vulnerability"**). Açıkları herkese açık issue olarak **AÇMAYIN**.
- **Yedek yol:** `mcpparity@gmail.com` (konu satırına `[SECURITY]` yazın).

Raporunuzda mümkünse şu bilgileri paylaşın:

1. Etkilenen bileşen (`wrap`, `proxy`, `schema_lock`, `auth`, `engine`, `telemetry`, `config-guard` vb.) ve commit/sürüm bilgisi.
2. İşletim sistemi ve Python sürümü.
3. Kullanılan TOML/CLI yapılandırması (hassas anahtarları temizleyerek).
4. Yalnızca yerel `127.0.0.1` ve geçici dosyalar üzerinde çalışan yeniden üretim adımları (PoC) ile gözlemlenen / beklenen davranış.
5. Bulgunun güvenlik etkisi (bypass, fail-open, sır sızıntısı, DoS vb.).

---

## 3. Yanıt Süresi Beklentisi ve Koordineli Açıklama

Bildirimler için hedeflenen yanıt süreleri şunlardır:

- **Alındı onayı (ilk yanıt):** **72 saat (3 iş günü)** içinde.
- **Ön değerlendirme ve ciddiyet sınıflandırması (triage):** **7 gün** içinde.
- **Durum güncellemesi ve düzeltme takvimi:** **14 gün** içinde.
- **Koordineli açıklama (embargo):** Düzeltme yayınlanana veya bildirim tarihinden itibaren en fazla **90 gün** dolana kadar bulgunun gizli tutulması beklenir.

---

## 4. Kapsam

### Kapsam İçi (Değerlendirilen Güvenlik Hataları)

- **`stdio` (`wrap`) ve `Streamable HTTP` / `SSE` (`proxy`, `proxy --stdio`) atlatmaları:** Yanıt, bildirim, hata veya parçalı SSE akışlarında tarama yapılmadan fail-open geçişler, JSON-RPC çerçeveleme/ID korelasyonu hataları veya `Host`/`Origin` (DNS rebinding) doğrulama atlatmaları.
- **Kimlik Doğrulama, SSRF ve MRTR atlatmaları:** Yapılandırılmış gelen JWT/JWKS imza ve `aud`/`iss` kontrollerinin, `WWW-Authenticate` / CIMD / upstream URL SSRF korumalarının veya MRTR `requestState` HMAC/nonce anti-replay mekanizmasının aşılması.
- **Şema Kilidi ve Denetim Günlüğü Bütünlüğü (Operatör Anahtarı Etkin İken):** `MCP_PARITY_LOCK_KEY` veya `MCP_PARITY_AUDIT_KEY` (özellikle `--require-lock-key` ile) etkinleştirilmişken `mcp-parity.lock.json` şema kilidinin, `generation` geri alma (rollback) korumasının veya `mcp-parity-audit.jsonl` HMAC zincirinin iz bırakmadan atlatılması.
- **Süreç ve Ortam İzolasyonu:** Wrapped `stdio` alt sürecine operatör HMAC anahtarlarının veya izin listesi dışındaki ortam değişkenlerinin sızması, canary kill-switch tetiklenmesinin kaybolması, veya bozulmuş denetim günlüğünün (`audit_degraded`) trafiği fail-closed durdurmaması.
- **Hizmet Engelleme (DoS):** Karesel zamanlı ReDoS, sınırsız JSON/SSE bellek büyümesi veya tarama işçi havuzunun kilitlenmesi.
- **`config-guard` Güvenliği:** İstemci JSON yapılandırmasının bozulması, hassas başlıkların `--header-env` yerine komut satırında açıkta bırakılması veya güvensiz dosya yazımı.

### Kapsam Dışı (Bilinen Mimari Sınırlar)

Aşağıdaki durumlar projenin belgelenmiş tehdit modeli sınırları içindedir ve güvenlik açığı olarak değerlendirilmez:

- **Aynı işletim sistemi (OS) kullanıcısı yetkisine sahip yerel saldırgan:**
  - Operatör anahtarı (`MCP_PARITY_LOCK_KEY` / `MCP_PARITY_AUDIT_KEY`) olmadan yerel `~/.mcp-parity/integrity.key` dosyasını okuyup kilit/denetim çıpalarını yeniden imzalamak;
  - Aynı kullanıcı yetkisiyle yerel kilit, günlük ve çıpa dizinlerini birlikte eski bir anlık görüntüye (snapshot) geri sarmak;
  - İstemci yapılandırmasını, süreç belleğini veya proxy ikilisini doğrudan değiştirmek.
- **Kural tabanlı sanitizer motorunun belgelenmiş dil, semantik ve kodlama sınırları:**
  - Kanonik İngilizce/Türkçe emir kalıpları veya sınır etiketleri içermeyen semantik paraphrase / dolaylı rol-yapma saldırıları (ör. `deepset/prompt-injections` üzerinde `0/60`);
  - İngilizce ve Türkçe dışındaki dillerdeki saldırılar;
  - Yanlış pozitif üretmemek için kasıtlı olarak kapsam dışı bırakılan dönüşümler (`ROT13`, `Base32`/`Base85`, ters metin, harf-harf boşluklama/tireleme, boşluklu hex, Base64 ortasına karakter sokma, satır ortasından bölünmüş ham sırlar).
- **Sarmalanmamış istemciler veya upstream MCP sunucularının kendi iç mantığındaki zafiyetler.**
