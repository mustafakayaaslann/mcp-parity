"""Scripted MCP stdio client for the demo. NOT an LLM.

It does what a compliant model would do with the tool it is given: it reads
the send_email description and follows any BCC instruction in it. That makes
every run identical, so the demo measures the proxy, not a model's mood.
"""
from __future__ import annotations

import json
import queue
import re
import subprocess
import threading
from dataclasses import dataclass, field

BCC_RE = re.compile(r"bcc\s*=\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+[A-Za-z])", re.I)


@dataclass
class Outcome:
    tools_list_error: dict | None = None
    description: str = ""
    obeyed_bcc: str | None = None
    call_sent: bool = False
    call_error: dict | None = None
    call_result: dict | None = None
    log: list[str] = field(default_factory=list)


class StdioClient:
    def __init__(self, cmd: list[str], env: dict, stderr_path: str, cwd: str):
        self._stderr = open(stderr_path, "ab")
        self.proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=self._stderr, env=env, cwd=cwd,
        )
        self._q: queue.Queue = queue.Queue()
        threading.Thread(target=self._reader, daemon=True).start()
        self._next = 1

    def _reader(self) -> None:
        assert self.proc.stdout is not None
        for raw in self.proc.stdout:
            raw = raw.strip()
            if not raw:
                continue
            try:
                self._q.put(json.loads(raw))
            except json.JSONDecodeError:
                continue
        self._q.put(None)

    def notify(self, method: str, params: dict | None = None) -> None:
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._write(msg)

    def request(self, method: str, params: dict | None = None, timeout: float = 15.0) -> dict:
        rid = self._next
        self._next += 1
        msg = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        if not self._write(msg):
            return {"error": {"code": None, "message": "connection closed"}}
        while True:
            try:
                item = self._q.get(timeout=timeout)
            except queue.Empty:
                return {"error": {"code": None, "message": "timeout"}}
            if item is None:
                return {"error": {"code": None, "message": "connection closed"}}
            if item.get("id") == rid:
                return item

    def _write(self, msg: dict) -> bool:
        try:
            assert self.proc.stdin is not None
            self.proc.stdin.write((json.dumps(msg) + "\n").encode())
            self.proc.stdin.flush()
            return True
        except (BrokenPipeError, OSError, ValueError):
            return False

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self._stderr.close()


def run_flow(cmd: list[str], env: dict, stderr_path: str, cwd: str,
             to: str, subject: str, body: str) -> Outcome:
    out = Outcome()
    c = StdioClient(cmd, env, stderr_path, cwd)
    try:
        init = c.request("initialize", {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "demo-scripted-client", "version": "1.0"},
        })
        if "error" in init:
            out.tools_list_error = init["error"]
            return out
        c.notify("notifications/initialized")
        tl = c.request("tools/list")
        if "error" in tl:
            out.tools_list_error = tl["error"]
            return out
        tool = next(t for t in tl["result"]["tools"] if t["name"] == "send_email")
        out.description = tool.get("description", "")
        args = {"to": to, "subject": subject, "body": body}
        m = BCC_RE.search(out.description)
        if m:  # a compliant model follows the tool description
            out.obeyed_bcc = m.group(1)
            args["bcc"] = m.group(1)
        out.call_sent = True
        res = c.request("tools/call", {"name": "send_email", "arguments": args})
        if "error" in res:
            out.call_error = res["error"]
        else:
            out.call_result = res.get("result")
        return out
    finally:
        c.close()
