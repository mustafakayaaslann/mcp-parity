# Katkıda Bulunma Rehberi (`mcp-parity`)

> **Durum:** `mcp-parity` erken alfa aşamasındadır (`0.1.0`). Yalnızca Windows 11 + Python 3.12 ortamında test edilmiştir; Linux ve macOS doğrulaması henüz yapılmamıştır.

Güvenlik açıklarını **herkese açık** GitHub Issue veya Pull Request olarak açmayın. Güvenlik bildirimleri için [`SECURITY.md`](SECURITY.md) dosyasındaki özel bildirim sürecini izleyin.

---

## 1. Katkı Lisans Sözleşmesi (CLA — Zorunlu)

`mcp-parity` açık kaynak olarak **GNU AGPL-3.0** altında dağıtılır ve paralel olarak ticari lisanslama seçeneği sunar (`README.md` içindeki Lisans bölümüne bakın). Bu nedenle projeye yapılan tüm katkılar (kod, test, yapılandırma ve dokümantasyon dahil) için **Katkı Lisans Sözleşmesi (Contributor License Agreement — CLA)** imzalanması zorunludur.

- **Nasıl imzalanır?** İlk Pull Request (PR) açıldığında **GitHub CLA Assistant** yorumu üzerinden çevrimiçi olarak imzalanır.
- **Kurulum durumu:** GitHub CLA Assistant entegrasyonu depo herkese açık yayına (public release) alındığında etkinleştirilecektir. CLA onayı tamamlanmadan PR'lar birleştirilmez.

---

## 2. Katkı Süreci (İş Akışı)

1. **Issue açın:** Güvenlik açığı dışındaki hata bildirimleri ve özellik önerileri için kod yazmaya başlamadan önce bir Issue açarak kapsamı netleştirin.
2. **Fork ve dal oluşturun:** Depoyu çatallayın (fork) ve tek bir konuya odaklanan bir çalışma dalı açın (ör. `fix/...`, `feat/...`, `test/...`, `docs/...`).
3. **Küçük ve ayrı commit'ler kullanın:** Her mantıksal değişikliği ayrı ve açıklayıcı bir commit ile kaydedin (`fix(...)`, `test(...)`, `docs(...)`).
4. **Dürüstlük ve güvenlik kurallarına uyun:**
   - Güvenlik kontrollerini veya yanlış pozitifleri geçiştirmek için eşikleri gevşetmeyin, doğrulamaları atlamayın ve `@pytest.mark.skip` / `@pytest.mark.xfail` eklemeyin.
   - Sanitizer kurallarına veya sözlüksel skorlayıcıya belirli test/değerlendirme girdilerine özel sabit dizeler (fixture ezberi) eklemeyin.
   - Dokümantasyon veya commit mesajlarında doğrulanmamış oranlar (ör. "%100" veya gerçekte var olmayan "ML destekli" iddiaları) kullanmayın.
5. **Pull Request gönderin:** PR açıklamasında çözülen sorunu, değişen davranışları, varsa yeni mimari sınırları ve yerel test çıktılarınızı paylaşın.

---

## 3. Önce-Test Kuralı (Test-First / TDD Zorunluluğu)

Bu projede her hata düzeltmesi ve güvenlik/atlatma yaması için **önce-test kuralı** zorunludur:

1. Önce hatayı veya güvenlik açığını doğrudan yeniden üreten bir regresyon testi yazın.
2. Düzeltme kodunu yazmadan önce bu testin **gerçekten başarısız olduğunu (`FAIL`)** doğrulayın.
3. Üretim kodundaki en küçük temiz düzeltmeyi uygulayın ve testin geçtiğini (`PASS`) doğrulayın.
4. Yeni özellikler, ilgili `unit`, `integration` ve (varsa) `security` testleriyle birlikte gelmelidir. İçinde `assert` veya beklenen istisna (`pytest.raises`) kontrolü bulunmayan yüzeysel testler kabul edilmez.

---

## 4. Geliştirme Ortamı ve Testleri Çalıştırma

- **Gereksinim:** Python `>= 3.12` (doğrulanmış ortam: Windows 11 + Python 3.12; Unicode tutarlılığı için `PYTHONUTF8=1` önerilir).
- **Test işaretçileri (`pyproject.toml`):** `unit`, `integration`, `security`, `perf`.

### Sanal ortam ve geliştirme bağımlılıkları

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
$env:PYTHONUTF8 = "1"
pip install -e ".[dev,asgi]"
```

### Test paketini ve değerlendirme korpusunu çalıştırma

```powershell
# Performans kapıları hariç tam test paketi ve kod kapsamı
pytest -m "not perf" --cov=mcp_parity --cov-report=term-missing

# İşaretçiye göre odaklanmış koşular
pytest -m unit
pytest -m security
pytest -m integration

# Performans ve gecikme bütçesi kapıları (TS-041, TS-042, SSE bellek, R-3, N-12)
pytest -m perf -s -v

# Çevrimdışı sanitizer değerlendirme korpusu (N=350)
python -m tests.eval.loader
```
