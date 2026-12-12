"""Isolated binary-stdio subprocess worker for bounded ReDoS-safe sanitization and strict JSON parsing."""

from __future__ import annotations

import base64
import io
import json
import os
import struct
import sys
import threading
from pathlib import Path
from typing import Any, BinaryIO

from mcp_parity.config import SanitizerConfig
from mcp_parity.engine.classifier import LexicalHeuristicScorer, OnnxSemanticClassifier
from mcp_parity.engine.models import EngineVerdict, RiskAction, ScanTarget
from mcp_parity.engine.normalizer import CanonicalNormalizer
from mcp_parity.engine.pipeline import SanitizerPipeline
from mcp_parity.engine.rules import DeterministicRuleScanner
from mcp_parity.errors import HeaderMismatchError, ShieldError
from mcp_parity.protocol.jsonrpc import DEFAULT_MAX_JSON_DEPTH, parse_json_strict

_FRAME_HDR = struct.Struct(">I")
_MAX_FRAME_BYTES = 64 * 1024 * 1024
_MAX_PIPELINE_CACHE = 16
_EXPECTED_PKG_ROOT = str(Path(__file__).resolve().parent.parent.resolve())

_PIPELINE_CACHE: dict[tuple[str, tuple[str, ...]], SanitizerPipeline] = {}


def _dumps_utf8_safe(payload: dict[str, Any]) -> bytes:
    try:
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except UnicodeEncodeError:
        return json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def _start_parent_watchdog(parent_pid: int) -> None:
    if parent_pid <= 0:
        return

    def _watch() -> None:
        if sys.platform == "win32":
            try:
                import ctypes

                k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                synchronize = 0x00100000
                infinite = 0xFFFFFFFF
                h_parent = k32.OpenProcess(synchronize, False, int(parent_pid))
                if h_parent:
                    try:
                        k32.WaitForSingleObject(h_parent, infinite)
                    finally:
                        k32.CloseHandle(h_parent)
                k32.TerminateProcess(k32.GetCurrentProcess(), 0)
            except Exception:  # noqa: S110 - parent watchdog; the worker exits right below either way
                pass
            os._exit(0)
        else:
            import time

            while os.getppid() == parent_pid:
                time.sleep(0.5)
            os._exit(0)

    t = threading.Thread(target=_watch, name="scan-worker-parent-watchdog", daemon=True)
    t.start()


def _set_binary_mode(stream: Any) -> None:
    if sys.platform != "win32":
        return
    try:
        import msvcrt

        msvcrt.setmode(stream.fileno(), os.O_BINARY)
    except (AttributeError, OSError, io.UnsupportedOperation, ValueError):
        pass


def _str_utf8_exceeds(text: str, limit: int) -> bool:
    char_len = len(text)
    if char_len > limit:
        return True
    if char_len * 4 <= limit:
        return False
    return len(text.encode("utf-8", errors="replace")) > limit


def _is_mcp_media_field(parent: dict[Any, Any], key: Any) -> bool:
    k_str = str(key)
    if k_str == "data" and parent.get("type") in ("image", "audio"):
        return True
    if k_str == "blob":
        raw_mime = str(parent.get("mimeType") or "").strip().lower()
        if raw_mime.startswith(("image/", "audio/")):
            return True
    return False


def _tool_result_media_envelope(root: Any, req_method: str | None) -> bool:
    if req_method != "tools/call":
        return False
    if isinstance(root, dict):
        if "method" in root or "error" in root:
            return False
        res = root.get("result")
        return isinstance(res, dict) and res.get("resultType") != "input_required"
    return False


def _payload_exceeds_max_scan_bytes(
    root: Any,
    max_bytes: int,
    *,
    media_max_bytes: int = 0,
    req_method: str | None = None,
    batch_req_methods: list[str | None] | None = None,
) -> bool:
    if max_bytes <= 0:
        return False
    if isinstance(root, list) and media_max_bytes > max_bytes:
        return any(
            _payload_exceeds_max_scan_bytes(
                item,
                max_bytes,
                media_max_bytes=(
                    media_max_bytes
                    if _tool_result_media_envelope(
                        item,
                        (
                            batch_req_methods[idx]
                            if batch_req_methods is not None and idx < len(batch_req_methods)
                            else req_method
                        ),
                    )
                    else 0
                ),
                req_method=(
                    batch_req_methods[idx]
                    if batch_req_methods is not None and idx < len(batch_req_methods)
                    else req_method
                ),
            )
            for idx, item in enumerate(root)
        )
    stack: list[Any] = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            if _str_utf8_exceeds(node, max_bytes):
                return True
        elif isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str) and _str_utf8_exceeds(k, max_bytes):
                    return True
                if isinstance(v, str):
                    lim = media_max_bytes if (media_max_bytes > max_bytes and _is_mcp_media_field(node, k)) else max_bytes
                    if _str_utf8_exceeds(v, lim):
                        return True
                elif isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (str, dict, list)):
                    stack.append(item)
    return False


def _get_cached_pipeline(cfg_raw: Any, canaries_raw: Any) -> SanitizerPipeline:
    if isinstance(cfg_raw, str):
        cfg_dict = json.loads(cfg_raw) if cfg_raw else {}
        cfg_json = json.dumps(cfg_dict, sort_keys=True, separators=(",", ":"))
    elif isinstance(cfg_raw, dict):
        cfg_dict = cfg_raw
        cfg_json = json.dumps(cfg_dict, sort_keys=True, separators=(",", ":"))
    else:
        cfg_dict = {}
        cfg_json = "{}"

    canaries_tuple = tuple(str(tok) for tok in (canaries_raw or ()) if tok)
    cache_key = (cfg_json, canaries_tuple)
    cached = _PIPELINE_CACHE.get(cache_key)
    if cached is not None:
        return cached

    if len(_PIPELINE_CACHE) >= _MAX_PIPELINE_CACHE:
        oldest_key = next(iter(_PIPELINE_CACHE))
        _PIPELINE_CACHE.pop(oldest_key, None)

    san_cfg = SanitizerConfig.model_validate(cfg_dict)
    deep_cls = (
        OnnxSemanticClassifier(san_cfg.onnx_model_path)
        if san_cfg.enable_onnx_deep_path and san_cfg.onnx_model_path is not None
        else None
    )
    pipeline = SanitizerPipeline(
        san_cfg,
        CanonicalNormalizer(san_cfg),
        DeterministicRuleScanner(san_cfg),
        LexicalHeuristicScorer(),
        deep_classifier=deep_cls,
    )
    for tok in canaries_tuple:
        pipeline.register_canary(tok)

    _PIPELINE_CACHE[cache_key] = pipeline
    return pipeline


def _handle_request(req: dict[str, Any]) -> dict[str, Any]:
    op = req.get("op")
    if op == "ping":
        return {"ok": True, "pkg_root": _EXPECTED_PKG_ROOT}

    if op == "eval_text":
        text = req.get("text", "")
        if not isinstance(text, str):
            return {"ok": False, "error": "invalid_request", "message": "text must be str"}
        max_bytes = int(req.get("max_scan_text_bytes", 2_097_152))
        if max_bytes > 0 and _str_utf8_exceeds(text, max_bytes):
            return {"ok": False, "error": "scan_payload_too_large"}
        pipeline = _get_cached_pipeline(req.get("cfg"), req.get("canaries"))
        target = ScanTarget(str(req["target"]))
        tool_name = req.get("tool_name")
        verdict = pipeline.evaluate_text(
            text,
            target=target,
            tool_name=str(tool_name) if tool_name is not None else None,
        )
        return {"ok": True, "verdict": verdict.model_dump(mode="json")}

    if op == "eval_json":
        payload = req.get("payload")
        max_bytes = int(req.get("max_scan_text_bytes", 2_097_152))
        raw_target = req.get("target")
        media_max = (
            int(req.get("media_max_bytes", 0))
            if raw_target == ScanTarget.TOOL_RESULT.value
            else 0
        )
        if max_bytes > 0 and _payload_exceeds_max_scan_bytes(
            payload, max_bytes, media_max_bytes=media_max
        ):
            return {"ok": False, "error": "scan_payload_too_large"}
        target = ScanTarget(str(raw_target))
        pipeline = _get_cached_pipeline(req.get("cfg"), req.get("canaries"))
        raw_tool = req.get("tool_name")
        tool_name = str(raw_tool) if raw_tool is not None else None

        if isinstance(payload, dict):
            verdict, cleaned = pipeline.evaluate_json_payload(
                payload, target=target, tool_name=tool_name
            )
        elif isinstance(payload, list):
            verdict, wrapped_list = pipeline.evaluate_json_payload(
                {"_items": payload}, target=target, tool_name=tool_name
            )
            cleaned = wrapped_list.get("_items", payload)
        elif isinstance(payload, str):
            verdict, wrapped_str = pipeline.evaluate_json_payload(
                {"_value": payload}, target=target, tool_name=tool_name
            )
            cleaned = wrapped_str.get("_value", payload)
        else:
            verdict = EngineVerdict(action=RiskAction.ALLOW, risk_score=0.0)
            cleaned = payload
        return {
            "ok": True,
            "verdict": verdict.model_dump(mode="json"),
            "payload": cleaned,
        }

    if op == "eval_opaque_dlp":
        payload = req.get("payload")
        max_bytes = int(req.get("max_scan_text_bytes", 2_097_152))
        if max_bytes > 0 and _payload_exceeds_max_scan_bytes(payload, max_bytes):
            return {"ok": False, "error": "scan_payload_too_large"}
        pipeline = _get_cached_pipeline(req.get("cfg"), req.get("canaries"))
        verdict = pipeline.evaluate_opaque_dlp(payload)
        return {"ok": True, "verdict": verdict.model_dump(mode="json")}

    if op == "parse_json_strict":
        raw_b64 = req.get("raw_b64")
        if isinstance(raw_b64, str):
            raw_bytes = base64.b64decode(raw_b64)
        elif isinstance(req.get("raw_text"), str):
            raw_bytes = str(req["raw_text"]).encode("utf-8")
        elif isinstance(req.get("raw"), str):
            raw_bytes = str(req["raw"]).encode("utf-8")
        else:
            raw_bytes = b""

        max_depth = int(req.get("max_depth", DEFAULT_MAX_JSON_DEPTH))
        max_bytes = int(req.get("max_scan_text_bytes", 2_097_152))
        media_max = int(req.get("media_max_bytes", 0))
        req_method = req.get("req_method")
        req_method_str = str(req_method) if req_method is not None else None
        raw_batch_methods = req.get("batch_req_methods")
        batch_req_methods = (
            [str(m) if m is not None else None for m in raw_batch_methods]
            if isinstance(raw_batch_methods, list)
            else None
        )
        try:
            parsed = parse_json_strict(raw_bytes, max_depth=max_depth)
        except HeaderMismatchError as exc:
            return {
                "ok": False,
                "error": "header_mismatch",
                "err_cls": "HeaderMismatchError",
                "message": exc.message,
                "code": int(exc.code),
                "http_status": exc.http_status,
                "data": exc.data,
            }
        except ShieldError as exc:
            return {
                "ok": False,
                "error": "shield_error",
                "err_cls": "ShieldError",
                "message": exc.message,
                "code": int(exc.code),
                "http_status": exc.http_status,
                "data": exc.data,
            }

        has_tools_call_ctx = req_method_str == "tools/call" or (
            batch_req_methods is not None and any(m == "tools/call" for m in batch_req_methods)
        )
        eff_media_max = (
            media_max
            if (
                has_tools_call_ctx
                and media_max > max_bytes
                and (isinstance(parsed, list) or _tool_result_media_envelope(parsed, req_method_str))
            )
            else 0
        )
        if max_bytes > 0 and _payload_exceeds_max_scan_bytes(
            parsed,
            max_bytes,
            media_max_bytes=eff_media_max,
            req_method=req_method_str,
            batch_req_methods=batch_req_methods,
        ):
            return {"ok": False, "error": "scan_payload_too_large"}
        return {"ok": True, "parsed": parsed}

    return {"ok": False, "error": "unknown_op", "message": f"Unsupported op: {op!r}"}


def _read_exact(stream: BinaryIO, n: int) -> bytes:
    if n == 0:
        return b""
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        part = stream.read(remaining)
        if not part:
            if not chunks:
                return b""
            raise EOFError("Truncated length-prefixed frame on worker stdin")
        chunks.append(part)
        remaining -= len(part)
    return chunks[0] if len(chunks) == 1 else b"".join(chunks)


def _write_frame(stream: BinaryIO, payload: dict[str, Any]) -> None:
    encoded = _dumps_utf8_safe(payload)
    stream.write(_FRAME_HDR.pack(len(encoded)))
    stream.write(encoded)
    stream.flush()


def main() -> int:
    parent_pid = 0
    argv = sys.argv[1:]
    for idx, arg in enumerate(argv):
        if arg == "--parent-pid" and idx + 1 < len(argv):
            try:
                parent_pid = int(argv[idx + 1])
            except ValueError:
                parent_pid = 0
            break
    if parent_pid > 0:
        _start_parent_watchdog(parent_pid)

    in_buf = sys.stdin.buffer
    out_buf = sys.stdout.buffer
    _set_binary_mode(in_buf)
    _set_binary_mode(out_buf)
    # Prevent any accidental text writes to sys.stdout from corrupting binary framing.
    sys.stdout = io.StringIO()

    try:
        while True:
            hdr_bytes = _read_exact(in_buf, 4)
            if not hdr_bytes:
                break
            (frame_len,) = _FRAME_HDR.unpack(hdr_bytes)
            if frame_len > _MAX_FRAME_BYTES:
                _write_frame(
                    out_buf,
                    {"ok": False, "error": "frame_too_large", "message": "Request frame too large"},
                )
                break
            body_bytes = _read_exact(in_buf, frame_len)
            try:
                req = json.loads(body_bytes.decode("utf-8"))
                if not isinstance(req, dict):
                    resp: dict[str, Any] = {
                        "ok": False,
                        "error": "invalid_request",
                        "message": "Request must be a JSON object",
                    }
                else:
                    resp = _handle_request(req)
            except Exception as exc:
                resp = {"ok": False, "error": "worker_exception", "message": str(exc)}
            _write_frame(out_buf, resp)
    except (EOFError, BrokenPipeError, OSError, KeyboardInterrupt):
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
