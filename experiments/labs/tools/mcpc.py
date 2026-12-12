import json, httpx
class C:
    def __init__(self, url):
        self.url = url; self.h = {"accept": "application/json, text/event-stream", "content-type": "application/json"}
        self.c = httpx.Client(timeout=60, trust_env=False); self.i = 0
        r = self._post({"jsonrpc":"2.0","id":self._id(),"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{"sampling":{}},"clientInfo":{"name":"lab","version":"1"}}})
        self._post({"jsonrpc":"2.0","method":"notifications/initialized"})
    def _id(self): self.i += 1; return self.i
    def _post(self, msg):
        r = self.c.post(self.url, json=msg, headers=self.h)
        sid = r.headers.get("mcp-session-id")
        if sid: self.h["mcp-session-id"] = sid
        out = []
        if "event-stream" in r.headers.get("content-type",""):
            for line in r.text.splitlines():
                if line.startswith("data:"):
                    try: out.append(json.loads(line[5:].strip()))
                    except Exception: pass
        elif r.text:
            try: out.append(r.json())
            except Exception: out.append({"raw": r.text, "status": r.status_code})
        return out
    def req(self, method, params=None):
        out = self._post({"jsonrpc":"2.0","id":self._id(),"method":method,"params":params or {}})
        return out[-1] if out else None
    def tools(self): return self.req("tools/list")
    def call(self, _tool, **args): return self.req("tools/call", {"name": _tool, "arguments": args})
    def read(self, uri): return self.req("resources/read", {"uri": uri})
