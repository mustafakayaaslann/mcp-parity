"""Parallel HTTP range downloader for official Ubuntu 24.04.5 Server ISO.

Downloads strictly from https://releases.ubuntu.com/24.04/ubuntu-24.04.5-live-server-amd64.iso
and verifies SHA256 against the official SHA256SUMS digest.
"""

from __future__ import annotations

import asyncio
import hashlib
import threading
import time
from pathlib import Path

import httpx

ISO_URL = "https://releases.ubuntu.com/24.04/ubuntu-24.04.5-live-server-amd64.iso"
EXPECTED_SHA256 = "97f3d7ffb032c3eb3b23d2c8be9cc76e60c2c1f2c0146ba5ba9fe01cafae0fd8"
CHUNK_SIZE = 8 * 1024 * 1024  # 8 MiB
WORKERS = 16

RW_ROOT = Path(__file__).resolve().parents[1]
VM_DIR = RW_ROOT / ".vm"
ISO_PATH = VM_DIR / "ubuntu-24.04.5-live-server-amd64.iso"


def verify_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            buf = fh.read(4 * 1024 * 1024)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest().lower()


async def main() -> None:
    VM_DIR.mkdir(parents=True, exist_ok=True)
    if ISO_PATH.exists():
        if ISO_PATH.stat().st_size == 4080486400:
            print("Existing ISO matches expected size; verifying SHA256...", flush=True)
            actual = verify_sha256(ISO_PATH)
            if actual == EXPECTED_SHA256:
                print("SHA256 VERIFIED OK", flush=True)
                return
        ISO_PATH.unlink(missing_ok=True)

    limits = httpx.Limits(max_connections=WORKERS + 8, max_keepalive_connections=WORKERS + 8)
    timeout = httpx.Timeout(connect=15.0, read=60.0, write=30.0, pool=30.0)
    async with httpx.AsyncClient(limits=limits, timeout=timeout, follow_redirects=True, http2=False) as client:
        head = await client.head(ISO_URL)
        head.raise_for_status()
        total_size = int(head.headers["Content-Length"])
        print(f"Downloading {ISO_URL} ({total_size} bytes) across {WORKERS} workers...", flush=True)

        # Fast sparse/EOF pre-allocation without writing 4 GB of zeros synchronously
        with ISO_PATH.open("wb") as fh:
            fh.seek(total_size - 1)
            fh.write(b"\x00")

        ranges: list[tuple[int, int]] = []
        offset = 0
        while offset < total_size:
            end = min(offset + CHUNK_SIZE - 1, total_size - 1)
            ranges.append((offset, end))
            offset = end + 1

        queue: asyncio.Queue[tuple[int, int]] = asyncio.Queue()
        for r in ranges:
            queue.put_nowait(r)

        done_bytes = 0
        last_pct_printed = 0
        last_log_t = time.perf_counter()
        file_lock = threading.Lock()
        t0 = time.perf_counter()

        async def worker() -> None:
            nonlocal done_bytes, last_pct_printed, last_log_t
            with ISO_PATH.open("r+b") as fh:
                while True:
                    try:
                        start, end = queue.get_nowait()
                    except asyncio.QueueEmpty:
                        return
                    expected_len = end - start + 1
                    for attempt in range(1, 7):
                        written = 0
                        try:
                            async with client.stream(
                                "GET", ISO_URL, headers={"Range": f"bytes={start}-{end}"}
                            ) as resp:
                                if resp.status_code not in (200, 206):
                                    raise RuntimeError(f"Unexpected HTTP {resp.status_code}")
                                pos = start
                                async for chunk in resp.aiter_bytes(131072):
                                    with file_lock:
                                        fh.seek(pos)
                                        fh.write(chunk)
                                    pos += len(chunk)
                                    written += len(chunk)
                                    done_bytes += len(chunk)
                                    now = time.perf_counter()
                                    pct = int((done_bytes * 100) / total_size)
                                    if pct >= last_pct_printed + 2 or (now - last_log_t) >= 20.0:
                                        last_pct_printed = pct
                                        last_log_t = now
                                        elapsed = max(0.1, now - t0)
                                        mb_s = (done_bytes / (1024 * 1024)) / elapsed
                                        print(f"Progress: {pct}% ({done_bytes // (1024*1024)}/{total_size // (1024*1024)} MiB, {mb_s:.2f} MB/s)", flush=True)
                                if written != expected_len:
                                    raise RuntimeError(f"Short range write {written} != {expected_len}")
                            break
                        except Exception as exc:
                            done_bytes -= written
                            if attempt == 6:
                                raise RuntimeError(f"Range {start}-{end} failed after 6 retries: {exc}") from exc
                            await asyncio.sleep(0.5 * attempt)
                    queue.task_done()

        await asyncio.gather(*(worker() for _ in range(WORKERS)))

    print("Download finished; verifying SHA256...", flush=True)
    actual_sha = verify_sha256(ISO_PATH)
    print(f"Expected: {EXPECTED_SHA256}", flush=True)
    print(f"Actual:   {actual_sha}", flush=True)
    if actual_sha != EXPECTED_SHA256:
        raise SystemExit("SHA256 mismatch!")
    print("SHA256 VERIFIED OK", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
