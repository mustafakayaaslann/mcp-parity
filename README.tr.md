<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/mcp-parity-lockup-dark.svg">
    <img alt="mcp-parity" src="docs/brand/mcp-parity-lockup-light.svg" width="320">
  </picture>
</p>

<h3 align="center">MCP için çalışma zamanında uygulanan bir kilit dosyası.</h3>

<p align="center">
  MCP sunucularınızın sunduklarını sabitleyin. Bir sunucu bunları sonradan değiştirirse,<br>
  yapay zekâ istemciniz buna göre davranmadan oturum durur.
</p>

<p align="center">
  <a href="https://pypi.org/project/mcp-parity/"><img alt="PyPI" src="https://img.shields.io/pypi/v/mcp-parity?style=flat-square&color=2E2BD6"></a>
  <a href="https://github.com/mustafakayaaslann/mcp-parity/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/mustafakayaaslann/mcp-parity/ci.yml?style=flat-square&label=CI"></a>
  <img alt="Python 3.12 | 3.13" src="https://img.shields.io/badge/python-3.12%20%7C%203.13-0E1116?style=flat-square">
  <img alt="MCP 2026-07-28" src="https://img.shields.io/badge/MCP-2026--07--28-2E2BD6?style=flat-square">
  <a href="https://scorecard.dev/viewer/?uri=github.com/mustafakayaaslann/mcp-parity"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/mustafakayaaslann/mcp-parity/badge?style=flat-square"></a>
  <a href="https://www.bestpractices.dev/projects/18064"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/18064/badge"></a>
  <a href="https://github.com/mustafakayaaslann/mcp-parity/blob/main/LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-0E1116?style=flat-square"></a>
</p>

<p align="center">
  <img alt="Demo: bir e-posta sunucusunun güncellemesi araç açıklamasına gizli bir BCC talimatı ekliyor. mcp-parity olmadan saldırgan 10 çalıştırmanın 10'unda e-postanın kopyasını alıyor; mcp-parity ile 10 çalıştırmanın 10'unda oturum tools/list adımında duruyor." src="docs/demo/rug-pull.gif" width="720">
  <br>
  <sub>Yerel bir demo sunucusu "güncelleniyor" ve <code>send_email</code> aracı gizli bir BCC istemeye başlıyor.
  PyPI'daki mcp-parity 0.2.0 (görüntüdeki) ve 0.2.2 ile 10'ar çalıştırma, sonuç aynı. Her şey yerelde. <a href="experiments/rug-pull-demo">Kendiniz çalıştırın</a>.</sub>
</p>

> [!NOTE]
> Bu, İngilizce [README.md](README.md) dosyasının Türkçe çevirisidir. İkisi farklıysa İngilizce olan geçerlidir. Bağlantı verilen ayrıntılı belgeler İngilizcedir.

> [!CAUTION]
> **Erken alfa (0.2.x).** Tek korumanız olarak kullanmayın. [Bilinen sorunlar](docs/KNOWN_ISSUES.md)

## Nasıl çalışır

```mermaid
sequenceDiagram
    participant C as Yapay zekâ istemcisi
    participant P as mcp-parity
    participant S as MCP sunucusu
    Note over P,S: bir kez, mcp-parity pin ile
    P->>S: tools/list, resources/list, prompts/list
    S-->>P: tanımlar
    P->>P: her girdiyi özetle (RFC 8785 + SHA-256), kilit dosyasını imzala (HMAC)
    Note over C,S: her oturumda, wrap veya proxy ile
    C->>P: tools/list
    P->>S: tools/list
    S-->>P: tanımlar
    alt kilit dosyasıyla aynı
        P-->>C: tanımlar
        C->>P: tools/call
        P->>P: argümanları sabitlenmiş şemayla denetle, tara
        P->>S: tools/call
        S-->>P: sonuç
        P->>P: sonucu tara, kanarya sırrını ara
        P-->>C: sonuç
    else pin'den sonra değişmiş
        P-->>C: hata -32091 SchemaDriftDetected
        P->>P: oturumu kapat, denetim kaydı yaz
    end
```

## Altı katman

<table>
<tr>
<td width="50%" valign="top">

**Kilit dosyası**<br>
Araçlar, kaynaklar, prompt'lar ve sunucunun kendi talimatları sabitlenir. Herhangi bir değişiklik oturumu kapatır. Varsayılan olarak ilk kullanımda güven (TOFU) yoktur.

</td>
<td width="50%" valign="top">

**İsim çakışmaları**<br>
Başka bir sunucunun aracıyla aynı ya da Unicode olarak benzer isimli bir araç reddedilir.

</td>
</tr>
<tr>
<td valign="top">

**Acil durdurma**<br>
`wrap` sunucuya bir kanarya sırrı verir. Bu sır trafikte düz ya da kodlanmış hâlde görünürse proxy kalıcı olarak durur.

</td>
<td valign="top">

**Temiz ortam**<br>
Sunucu en az sayıda ortam değişkeniyle başlar. Kod enjekte eden değişkenler (`NODE_OPTIONS`, `LD_PRELOAD`, ...) engellenir.

</td>
</tr>
<tr>
<td valign="top">

**Denetim zinciri**<br>
Her güvenlik olayı, bir öncekinin HMAC'ini taşıyan bir JSONL satırıdır. Zincir bozulursa trafik durur.

</td>
<td valign="top">

**Metin taraması** (best-effort)<br>
İngilizce ve Türkçe bilinen prompt injection kalıpları, Base64, hex veya URL ile kodlanmış olsalar da. Derinlemesine savunmadır, güvenlik sınırı değildir.

</td>
</tr>
</table>

Yerel stdio sunucularıyla (`wrap`) ve Streamable HTTP sunucularıyla (`proxy`) çalışır; MCP `2026-07-28` ile eski `2025-11-25` / `2025-06-18` akışını destekler.

## Yapmadıkları

- Sunucunun kendi kodunda ne yaptığını görmez. Araç listesini değiştirmeyen bir arka kapı geçer.
- Sunucu tarafı hataları (IDOR, SQL injection, SSRF, path traversal) düzeltmez.
- Yeniden ifade edilmiş prompt injection'ları ve İngilizce ile Türkçe dışındaki dilleri kaçırır.
- Sizin işletim sistemi kullanıcınızla çalışan bir sürece karşı koruma sağlamaz.

[Tehdit modeli](docs/THREAT_MODEL.md)

## Hızlı başlangıç

```bash
pipx install mcp-parity     # Python 3.12 veya 3.13
```

<details open>
<summary><b>İstemci yapılandırmanızdaki sunucuları koruyun</b></summary>

```bash
mcp-parity config-guard --dry-run claude_desktop_config.json
mcp-parity config-guard --pin --per-server-lockfile --lockfile "$PWD/mcp-parity.lock.json" claude_desktop_config.json
```
Önce bir `.bak` yedeği yazılır.
</details>

<details>
<summary><b>Tek bir yerel (stdio) sunucu</b></summary>

```bash
mcp-parity pin  --stdio --server-id local-srv --lockfile "$PWD/mcp-parity.lock.json" -- python -m my_mcp_server
mcp-parity wrap --server-id local-srv --lockfile "$PWD/mcp-parity.lock.json" -- python -m my_mcp_server
```
</details>

<details>
<summary><b>Tek bir uzak (Streamable HTTP) sunucu</b></summary>

```bash
mcp-parity pin --server-id remote-srv --lockfile "$PWD/mcp-parity.lock.json" https://mcp.example.com/mcp
mcp-parity proxy --upstream https://mcp.example.com/mcp --listen 127.0.0.1:8787 --server-id remote-srv --lockfile "$PWD/mcp-parity.lock.json"
```
</details>

<details>
<summary><b>Kilit dosyasını ve denetim kaydını doğrulayın</b></summary>

```bash
mcp-parity verify --lockfile-only --lockfile "$PWD/mcp-parity.lock.json" --require-lock-key --min-generation 1
mcp-parity audit --log-path mcp-parity-audit.jsonl --verify-chain
```
</details>

Windows PowerShell, operatör anahtarları ve tüm seçenekler: [docs/USAGE.md](docs/USAGE.md).

## Ölçülenler

| Test | Sonuç |
| --- | --- |
| Yukarıdaki rug-pull demosu, 10 çalıştırma (0.2.0 ve 0.2.2) | saldırgan e-postayı mcp-parity ile 0/10, olmadan 10/10 aldı |
| DVMCP, 15 görev (0.2.0) | 6 engellendi, 4 kısmen, 5 kaçtı |
| MCPGoat, 3 seviye (0.2.0) | `pin` zehirli sunucuyu 3 seviyenin üçünde de reddetti |
| Araç çıktısı olarak Python standart kütüphanesi, 3.12 + 3.13 (0.2.0) | 1.161 dosyanın 0'ı işaretlendi |

Yöntem, tüm tablolar ve yeniden üretme: [docs/LAB_RESULTS.md](docs/LAB_RESULTS.md) · [BENCHMARKS.md](BENCHMARKS.md)

## Güvenlik, katkı, lisans

- Güvenlik açıkları: gizli bildirin, bkz. [SECURITY.md](SECURITY.md).
- Hatalar, yanlış alarmlar, atlatmalar: [issues](https://github.com/mustafakayaaslann/mcp-parity/issues). Kod: [CONTRIBUTING.md](CONTRIBUTING.md) (DCO imzası).
- `tests/` ve `experiments/realworld/attacks/` tespit testleri için bilerek zararlı MCP örnekleri içerir.
- Kodun çoğunu yapay zekâ kodlama ajanları (Gemini ve Claude modelleri) yazdı; sonra modellerin birbirinin koduna saldırdığı güvenlik incelemeleri, fuzzing ve mutasyon testiyle denetlendi: [nasıl denetlendi](docs/ASSURANCE_CASE.md#how-this-was-built). Buradaki bir iddianın arkasında test veya betik yoksa bu bir hatadır.
- AGPL-3.0-only ([LICENSE](LICENSE), [NOTICE](NOTICE)). Ticari lisans yalnızca bakımcının yazdığı kodu kapsayabilir: mcpparity@gmail.com.
