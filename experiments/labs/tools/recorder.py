import sys, json, threading, httpx
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
UP = sys.argv[1]; PORT = int(sys.argv[2]); OUT = sys.argv[3]
lock = threading.Lock()
client = httpx.Client(timeout=60, trust_env=False)
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def _fwd(self):
        if self.command == "GET":
            self.send_response(405); self.send_header("Content-Length","0"); self.end_headers(); return
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        hdrs = {k: v for k, v in self.headers.items() if k.lower() not in ("host","content-length","connection")}
        r = client.request(self.command, UP, content=body, headers=hdrs)
        data = r.content
        with lock:
            with open(OUT, "a") as f:
                f.write(json.dumps({"method": self.command, "req": body.decode("utf-8","replace"), "status": r.status_code, "ctype": r.headers.get("content-type",""), "resp": data.decode("utf-8","replace")}) + "\n")
        self.send_response(r.status_code)
        for k, v in r.headers.items():
            if k.lower() in ("content-length","transfer-encoding","connection","content-encoding"): continue
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    do_POST = do_DELETE = do_GET = _fwd
ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
