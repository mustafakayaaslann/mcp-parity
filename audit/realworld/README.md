# Real-World End-to-End Test Suite (`audit/realworld/`)

Bu dizin, `mcp-parity` için gerçek MCP sunucuları ve gerçek MCP istemcileriyle yürütülen uçtan uca test betiklerini içerir.

## İzolasyon Kuralları

- Tüm sanal ortamlar, npm paketleri, kilit dosyaları (`*.lock.json`), durum dizini (`MCP_PARITY_STATE_DIR`), denetim günlükleri (`*.jsonl`) ve test sandbox dosyaları yalnızca `%TEMP%\realworld\` altında oluşturulur.
- Kullanıcının `~/.mcp-parity` dizinine ve kişisel istemci yapılandırmalarına dokunulmaz.

## Ön Koşullar

1. `%TEMP%\realworld\venv` içinde Python 3.12 + `pip install -e .` (`mcp-parity`)
2. `%TEMP%\realworld\mcp-venv` içinde Python 3.12 + `pip install mcp mcp-server-fetch httpx`
3. `%TEMP%\realworld\npm` içinde `npm install --prefix "$env:TEMP\realworld\npm" @modelcontextprotocol/inspector @modelcontextprotocol/server-filesystem @modelcontextprotocol/server-memory @modelcontextprotocol/server-everything`

## Çalıştırma

```powershell
powershell -ExecutionPolicy Bypass -File audit/realworld/run_realworld.ps1
```

Çıktılar `%TEMP%\realworld\results.json` dosyasına yazılır; sonuç özeti ve bulgular için [`docs/REAL_WORLD_TEST.md`](../../docs/REAL_WORLD_TEST.md) dosyasına bakın.
