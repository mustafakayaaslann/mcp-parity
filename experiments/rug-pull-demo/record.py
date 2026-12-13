#!/usr/bin/env python3
"""Record demo.py and render it to demo.gif (and demo.mp4 if ffmpeg exists).

The terminal text in the GIF is the real output of a real `demo.py` run,
captured with its real timing (pauses are the ones demo.py itself makes).
Only the typed prompt line and the closing card are drawn by this script; the
closing card's numbers come from a `demo.py --runs N --json` results file.

    python record.py --results results/runs-10-pypi-0.2.0.json
Needs: pip install pillow   (mp4 also needs ffmpeg on PATH)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
W, H = 1280, 720
PAD_X, PAD_Y, BAR = 44, 26, 44
FONT_SIZE = 26
LINE_H = 35
MAX_GAP = 2.5  # never hold a recorded pause longer than this (seconds)

BG = (13, 17, 23)
BAR_BG = (30, 36, 46)
FG = (220, 226, 235)
COLORS = {
    "91": (255, 95, 95), "92": (74, 222, 128), "93": (250, 204, 21),
    "96": (103, 232, 249), "90": (125, 135, 150),
}
DIM_FG = (140, 150, 165)

FONT_CANDIDATES = [
    ("DejaVuSansMono.ttf", "DejaVuSansMono-Bold.ttf"),
    ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
     "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"),
    ("C:/Windows/Fonts/consola.ttf", "C:/Windows/Fonts/consolab.ttf"),
    ("/System/Library/Fonts/Menlo.ttc", "/System/Library/Fonts/Menlo.ttc"),
]


def load_fonts(size: int):
    for reg, bold in FONT_CANDIDATES:
        try:
            return ImageFont.truetype(reg, size), ImageFont.truetype(bold, size)
        except OSError:
            continue
    raise SystemExit("no monospace TTF found (DejaVu Sans Mono or Consolas)")


FONT, FONT_B = load_fonts(FONT_SIZE)
CW = FONT.getlength("M")
COLS = int((W - 2 * PAD_X) // CW)
ROWS = int((H - BAR - 2 * PAD_Y) // LINE_H)

ESC = re.compile(r"\x1b\[([0-9;]*)([A-Za-z])")


class Screen:
    def __init__(self) -> None:
        self.lines: list[list[tuple[str, dict]]] = []
        self.style = {"fg": None, "bold": False, "dim": False}

    def clear(self) -> None:
        self.lines = []

    def feed_line(self, raw: str) -> None:
        spans: list[tuple[str, dict]] = []
        pos = 0
        for m in ESC.finditer(raw):
            if m.start() > pos:
                spans.append((raw[pos:m.start()], dict(self.style)))
            params, cmd = m.group(1), m.group(2)
            if cmd == "J" and params == "2":
                self.clear()
                spans = []
            elif cmd == "m":
                for code in (params or "0").split(";"):
                    if code in ("", "0"):
                        self.style = {"fg": None, "bold": False, "dim": False}
                    elif code == "1":
                        self.style["bold"] = True
                    elif code == "2":
                        self.style["dim"] = True
                    elif code in COLORS:
                        self.style["fg"] = code
            pos = m.end()
        if pos < len(raw):
            spans.append((raw[pos:], dict(self.style)))
        text_len = sum(len(t) for t, _ in spans)
        if text_len > COLS:
            print(f"warning: line is {text_len} cols, screen has {COLS}: {raw!r}", file=sys.stderr)
        self.lines.append(spans)
        if len(self.lines) > ROWS:
            self.lines = self.lines[-ROWS:]

    def snapshot(self):
        return [list(l) for l in self.lines]


def chrome(title: str) -> Image.Image:
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, BAR], fill=BAR_BG)
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        cx = 24 + i * 24
        d.ellipse([cx - 7, BAR // 2 - 7, cx + 7, BAR // 2 + 7], fill=c)
    tf = ImageFont.truetype(FONT.path, 18)
    tw = d.textlength(title, font=tf)
    d.text(((W - tw) / 2, BAR // 2 - 11), title, font=tf, fill=(170, 178, 190))
    return img


def draw_screen(lines, cursor_after: str | None = None, title="mcp-parity demo") -> Image.Image:
    img = chrome(title)
    d = ImageDraw.Draw(img)
    y = BAR + PAD_Y
    for spans in lines:
        x = PAD_X
        for text, st in spans:
            if not text:
                continue
            color = COLORS.get(st["fg"], FG) if st["fg"] else (DIM_FG if st["dim"] else FG)
            f = FONT_B if st["bold"] else FONT
            d.text((x, y), text, font=f, fill=color)
            x += CW * len(text)
        y += LINE_H
    if cursor_after is not None:
        x = PAD_X + CW * len(cursor_after)
        d.rectangle([x + 2, y - LINE_H + 6, x + CW - 2, y - 6], fill=FG)
    return img


def end_card(res: dict) -> Image.Image:
    img = chrome("mcp-parity demo")
    d = ImageDraw.Draw(img)
    big = ImageFont.truetype(FONT_B.path, 44)
    mid = ImageFont.truetype(FONT.path, 30)
    small = ImageFont.truetype(FONT.path, 22)
    n = res["runs"]

    def center(y, text, font, fill):
        tw = d.textlength(text, font=font)
        d.text(((W - tw) / 2, y), text, font=font, fill=fill)

    center(BAR + 60, "Attacker got a copy of the e-mail", mid, FG)
    a = f"{res['leaked_without']}/{n}"
    b = f"{res['leaked_with']}/{n}"
    width = max(len(a), len(b))
    center(BAR + 130, f"without mcp-parity  {a:>{width}}", big, COLORS["91"])
    center(BAR + 200, f"with mcp-parity     {b:>{width}}", big, COLORS["92"])
    src = res.get("label") or f"mcp-parity {res['mcp_parity_version']}"
    center(BAR + 285, f"this demo, {n} runs each, {src}, all local", small, COLORS["90"])
    center(BAR + 345, "Catches tool description/schema changes after a pin.", small, FG)
    center(BAR + 380, "Does not catch backdoors hidden in server code (like the real postmark-mcp).", small, FG)
    center(BAR + 470, "github.com/mustafakayaaslann/mcp-parity", mid, COLORS["96"])
    return img


def record_demo(python: str, pace: float) -> list[tuple[float, str]]:
    env = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8")
    p = subprocess.Popen([python, str(HERE / "demo.py"), "--pace", str(pace)],
                         stdout=subprocess.PIPE, env=env, cwd=str(HERE))
    t0 = time.monotonic()
    events = []
    assert p.stdout is not None
    for raw in p.stdout:
        events.append((time.monotonic() - t0, raw.decode("utf-8").rstrip("\n")))
    end = time.monotonic() - t0
    if p.wait() != 0:
        raise SystemExit("demo.py failed")
    events.append((end, None))  # marks the end of the run
    return events


def build_frames(events, res, prompt="python demo.py"):
    frames: list[tuple[Image.Image, float]] = []
    # 1) typed prompt
    typed = ""
    frames.append((draw_screen([[("$ ", {"fg": "92", "bold": True, "dim": False})]], cursor_after="$ "), 0.6))
    for ch in prompt:
        typed += ch
        line = [("$ ", {"fg": "92", "bold": True, "dim": False}), (typed, {"fg": None, "bold": False, "dim": False})]
        frames.append((draw_screen([line], cursor_after="$ " + typed), 0.06))
    frames.append((frames[-1][0], 0.45))
    # 2) the recorded run
    scr = Screen()
    for i, (t, raw) in enumerate(events):
        if raw is None:
            break
        scr.feed_line(raw)
        nxt = events[i + 1][0]
        hold = min(max(nxt - t, 0.04), MAX_GAP)
        frames.append((draw_screen(scr.snapshot()), hold))
    # 3) closing card
    frames.append((end_card(res), 5.0))
    return frames


def merge_holds(frames):
    out = []
    for img, d in frames:
        if out and out[-1][0].tobytes() == img.tobytes():
            out[-1] = (out[-1][0], out[-1][1] + d)
        else:
            out.append((img, d))
    return out


def save_gif(frames, path: Path) -> None:
    # one shared palette built from distinct frames so colours never flicker
    keys = [f for f, _ in frames[:: max(1, len(frames) // 8)]] + [frames[-1][0], frames[-2][0]]
    strip = Image.new("RGB", (W, H * len(keys)))
    for i, k in enumerate(keys):
        strip.paste(k, (0, H * i))
    pal = strip.quantize(colors=64, method=Image.Quantize.MEDIANCUT)
    imgs = [f.quantize(palette=pal, dither=Image.Dither.NONE) for f, _ in frames]
    durs = [max(20, int(round(d * 1000))) for _, d in frames]
    imgs[0].save(path, save_all=True, append_images=imgs[1:], duration=durs,
                 loop=0, optimize=True, disposal=1)


def save_mp4(frames, path: Path) -> bool:
    ff = shutil.which("ffmpeg")
    if not ff:
        print("ffmpeg not found, skipping mp4")
        return False
    with tempfile.TemporaryDirectory() as td:
        lst = []
        for i, (img, d) in enumerate(frames):
            p = Path(td) / f"f{i:04d}.png"
            img.save(p)
            lst.append(f"file '{p.as_posix()}'\nduration {d:.3f}")
        lst.append(f"file '{(Path(td) / f'f{len(frames) - 1:04d}.png').as_posix()}'")
        (Path(td) / "list.txt").write_text("\n".join(lst) + "\n")
        r = subprocess.run([ff, "-y", "-loglevel", "error", "-f", "concat", "-safe", "0",
                            "-i", str(Path(td) / "list.txt"), "-vf", "fps=30,format=yuv420p",
                            "-c:v", "libx264", "-crf", "18", "-movflags", "+faststart", str(path)])
        return r.returncode == 0


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True, help="JSON from demo.py --runs N --json FILE")
    ap.add_argument("--label", help="source label for the closing card, e.g. 'mcp-parity 0.2.0 (PyPI)'")
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--pace", type=float, default=1.0)
    ap.add_argument("--out", default=str(HERE / "demo.gif"))
    ap.add_argument("--mp4", default=str(HERE / "demo.mp4"))
    ap.add_argument("--frames-dir", help="also write every frame as PNG here (for checking)")
    a = ap.parse_args()
    res = json.loads(Path(a.results).read_text(encoding="utf-8"))
    if a.label:
        res["label"] = a.label
    events = record_demo(a.python, a.pace)
    frames = merge_holds(build_frames(events, res))
    total = sum(d for _, d in frames)
    save_gif(frames, Path(a.out))
    print(f"{a.out}: {len(frames)} frames, {total:.1f} s, {Path(a.out).stat().st_size / 1e6:.2f} MB")
    if a.mp4 and save_mp4(frames, Path(a.mp4)):
        print(f"{a.mp4}: {Path(a.mp4).stat().st_size / 1e6:.2f} MB")
    if a.frames_dir:
        fd = Path(a.frames_dir)
        fd.mkdir(parents=True, exist_ok=True)
        for i, (img, d) in enumerate(frames):
            img.save(fd / f"{i:03d}_{int(d * 1000)}ms.png")


if __name__ == "__main__":
    main()
