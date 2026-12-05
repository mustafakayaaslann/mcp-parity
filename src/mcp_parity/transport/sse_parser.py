"""Incremental SSE (text/event-stream) parser, frame boundary guard, and sliding-window assembler."""

from __future__ import annotations

from dataclasses import dataclass, field

from mcp_parity.errors import JsonRpcErrorCode, PolicyViolationError, ShieldErrorAction


@dataclass(slots=True)
class SseEvent:
    """Parsed Server-Sent Events frame including all standard, comment, and unknown fields."""

    event: str = "message"
    data: str = ""
    event_id: str | None = None
    retry: int | None = None
    comments: tuple[str, ...] = ()
    extra_fields: tuple[tuple[str, str], ...] = ()
    raw_id: str | None = None
    raw_retry: str | None = None
    all_events: tuple[str, ...] = ()
    all_ids: tuple[str, ...] = ()
    all_retries: tuple[str, ...] = ()
    has_data_field: bool = False
    is_meta_only: bool = False


@dataclass(slots=True)
class SseFrameAssembler:
    """Bounded SSE frame parser, blank-line boundary guard, and O(1)-memory sliding-window assembler."""

    rolling_window_chars: int = 4096
    max_buffer_bytes: int = 4_259_840
    _overlap_chars: int = 512
    _current_lines: list[str] = field(default_factory=list)
    _buffered_line_bytes: int = 0
    _byte_buf: bytearray = field(default_factory=bytearray)
    _trailing_cr: bool = False
    _accumulated_text: str = ""

    def _check_buffer_limit(self, pending_total: int) -> None:
        if pending_total > self.max_buffer_bytes:
            self._current_lines.clear()
            self._buffered_line_bytes = 0
            self._byte_buf.clear()
            self._trailing_cr = False
            raise PolicyViolationError(
                f"SSE frame buffer exceeded maximum limit ({self.max_buffer_bytes} bytes). "
                "Increase [transport] max_sse_buffer_bytes or [sanitizer] max_scan_bytes in your config TOML, "
                "or pass --max-scan-bytes.",
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "sse_buffer_overflow",
                    "maxBytes": self.max_buffer_bytes,
                },
            )

    def feed_line(self, line: str) -> SseEvent | None:
        """Feed one raw SSE line (with or without trailing newline).

        Returns an SseEvent when an empty boundary line completes a standard SSE frame.
        """
        if line.endswith("\r\n"):
            clean = line[:-2]
        elif line.endswith(("\n", "\r")):
            clean = line[:-1]
        else:
            clean = line
        if "\r" in clean or "\n" in clean:
            raise PolicyViolationError(
                "Embedded CR/LF character detected inside SSE line",
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "invalid_sse_line_ending",
                },
            )
        if clean == "":
            return self._dispatch_current_lines(emit_meta_only=False)
        try:
            encoded_len = len(clean.encode("utf-8")) + 1
        except UnicodeEncodeError as exc:
            self._current_lines.clear()
            self._buffered_line_bytes = 0
            self._byte_buf.clear()
            self._trailing_cr = False
            raise PolicyViolationError(
                "Invalid UTF-8 surrogate in SSE stream",
                code=JsonRpcErrorCode.POLICY_VIOLATION,
                http_status=502,
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "invalid_sse_utf8",
                },
            ) from exc
        self._check_buffer_limit(self._buffered_line_bytes + len(self._byte_buf) + encoded_len)
        self._current_lines.append(clean)
        self._buffered_line_bytes += encoded_len
        return None

    def feed_chunk(self, raw_chunk: bytes) -> list[SseEvent]:
        """Feed raw SSE wire bytes and drain ONLY frames completed by a WHATWG blank-line boundary."""
        if not raw_chunk:
            return []

        if self._trailing_cr:
            self._trailing_cr = False
            if raw_chunk.startswith(b"\n"):
                raw_chunk = raw_chunk[1:]
                if not raw_chunk:
                    return []

        self._check_buffer_limit(self._buffered_line_bytes + len(self._byte_buf) + len(raw_chunk))
        self._byte_buf.extend(raw_chunk)

        completed: list[SseEvent] = []
        while True:
            nl_idx = self._byte_buf.find(b"\n")
            cr_idx = self._byte_buf.find(b"\r")
            if nl_idx == -1 and cr_idx == -1:
                break
            if cr_idx != -1 and (nl_idx == -1 or cr_idx < nl_idx):
                sep_idx = cr_idx
                is_cr = True
            else:
                sep_idx = nl_idx
                is_cr = False

            raw_line_bytes = bytes(self._byte_buf[:sep_idx])
            if is_cr:
                if sep_idx + 1 < len(self._byte_buf):
                    consume = 2 if self._byte_buf[sep_idx + 1] == 10 else 1
                else:
                    consume = 1
                    self._trailing_cr = True
            else:
                consume = 1
            del self._byte_buf[: sep_idx + consume]

            try:
                clean_line = raw_line_bytes.decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                self._current_lines.clear()
                self._buffered_line_bytes = 0
                self._byte_buf.clear()
                self._trailing_cr = False
                raise PolicyViolationError(
                    "Invalid UTF-8 byte sequence in upstream SSE stream",
                    data={
                        "action": ShieldErrorAction.BLOCK_CALL.value,
                        "reason": "invalid_sse_utf8",
                    },
                ) from exc

            if clean_line == "":
                ev = self._dispatch_current_lines(emit_meta_only=True)
                if ev is not None:
                    completed.append(ev)
            else:
                line_cost = len(raw_line_bytes) + 1
                self._check_buffer_limit(self._buffered_line_bytes + len(self._byte_buf) + line_cost)
                self._current_lines.append(clean_line)
                self._buffered_line_bytes += line_cost

        return completed

    def has_unterminated_data(self) -> bool:
        """Return True if non-terminated lines or partial bytes remain at stream EOF."""
        return bool(self._current_lines) or bool(self._byte_buf)

    def finalize(self) -> None:
        """Verify clean blank-line termination at EOF; raise PolicyViolationError if trailing data exists."""
        self._trailing_cr = False
        if self.has_unterminated_data():
            self._current_lines.clear()
            self._buffered_line_bytes = 0
            self._byte_buf.clear()
            raise PolicyViolationError(
                "Unterminated SSE frame or trailing data at stream EOF",
                data={
                    "action": ShieldErrorAction.BLOCK_CALL.value,
                    "reason": "unterminated_sse_eof",
                },
            )

    def flush(self) -> SseEvent | None:
        """Flush any buffered incomplete frame explicitly (legacy/unit helper)."""
        return self._dispatch_current_lines(emit_meta_only=False)

    def _dispatch_current_lines(self, *, emit_meta_only: bool) -> SseEvent | None:
        if not self._current_lines:
            self._buffered_line_bytes = 0
            return None

        event_name = "message"
        data_lines: list[str] = []
        event_id: str | None = None
        retry: int | None = None
        raw_id: str | None = None
        raw_retry: str | None = None
        all_events: list[str] = []
        all_ids: list[str] = []
        all_retries: list[str] = []
        comments: list[str] = []
        extra_fields: list[tuple[str, str]] = []
        has_standard_field = False
        has_data_field = False

        for raw_line in self._current_lines:
            if raw_line.startswith(":"):
                comment_body = raw_line[1:]
                if comment_body.startswith(" "):
                    comment_body = comment_body[1:]
                comments.append(comment_body)
                continue

            if ":" in raw_line:
                field_name, field_value = raw_line.split(":", 1)
                if field_value.startswith(" "):
                    field_value = field_value[1:]
            else:
                field_name, field_value = raw_line, ""

            if field_name == "event":
                all_events.append(field_value)
                event_name = field_value or "message"
                has_standard_field = True
            elif field_name == "data":
                data_lines.append(field_value)
                has_standard_field = True
                has_data_field = True
            elif field_name == "id":
                all_ids.append(field_value)
                raw_id = field_value
                if "\x00" not in field_value:
                    event_id = field_value
                    has_standard_field = True
                else:
                    event_id = None
            elif field_name == "retry":
                all_retries.append(field_value)
                raw_retry = field_value
                if field_value.isascii() and field_value.isdigit() and len(field_value) <= 18:
                    retry = int(field_value)
                    has_standard_field = True
                else:
                    retry = None
            else:
                extra_fields.append((field_name, field_value))

        self._current_lines.clear()
        self._buffered_line_bytes = 0

        is_standard_dispatchable = has_standard_field and not (
            not data_lines
            and event_name == "message"
            and event_id is None
            and retry is None
            and raw_id is None
            and raw_retry is None
        )

        if not is_standard_dispatchable:
            if emit_meta_only and (comments or extra_fields or all_events or all_ids or all_retries):
                return SseEvent(
                    event=event_name,
                    data="",
                    event_id=event_id,
                    retry=retry,
                    comments=tuple(comments),
                    extra_fields=tuple(extra_fields),
                    raw_id=raw_id,
                    raw_retry=raw_retry,
                    all_events=tuple(all_events),
                    all_ids=tuple(all_ids),
                    all_retries=tuple(all_retries),
                    has_data_field=False,
                    is_meta_only=True,
                )
            return None

        return SseEvent(
            event=event_name,
            data="\n".join(data_lines),
            event_id=event_id,
            retry=retry,
            comments=tuple(comments),
            extra_fields=tuple(extra_fields),
            raw_id=raw_id,
            raw_retry=raw_retry,
            all_events=tuple(all_events),
            all_ids=tuple(all_ids),
            all_retries=tuple(all_retries),
            has_data_field=has_data_field,
            is_meta_only=False,
        )

    def append_and_window_text(self, delta_text: str) -> str:
        """Append delta text and return an overlap-preserving sliding window.

        Prepends up to 512 trailing characters from prior chunks so split-chunk
        injections are caught in O(1) memory per chunk without O(N^2) rescanning.
        """
        if not delta_text:
            return ""

        cap = max(0, self.rolling_window_chars)
        overlap = min(self._overlap_chars, cap) if cap > 0 else 0
        prev_tail = (
            self._accumulated_text[-overlap:]
            if overlap > 0 and self._accumulated_text
            else ""
        )
        window = prev_tail + delta_text

        if cap > 0:
            self._accumulated_text = (self._accumulated_text + delta_text)[-cap:]
            if len(window) > cap and len(delta_text) <= cap:
                window = window[-cap:]
        else:
            self._accumulated_text = ""
        return window

    def replace_window_tail(self, tail_text: str) -> None:
        """Replace accumulated sliding-window text with sanitized/redacted tail bounded by rolling_window_chars."""
        cap = max(0, self.rolling_window_chars)
        if cap > 0 and tail_text:
            self._accumulated_text = tail_text[-cap:]
        else:
            self._accumulated_text = ""

    def reset_text_window(self) -> None:
        """Clear accumulated sliding-window text between independent streams."""
        self._accumulated_text = ""


__all__ = ["SseEvent", "SseFrameAssembler"]
