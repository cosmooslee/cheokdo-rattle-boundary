#!/usr/bin/env python3
"""Render demo_card.png (a clean terminal-style summary card) from demo_receipts.json.

Needs Pillow + a CJK monospace font (Noto Sans Mono CJK KR). This is an optional
visual aid; the canonical output is DEMO_OUTPUT.txt.
"""
from __future__ import annotations

import glob
import json
import os
import textwrap

from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
RECEIPTS = os.path.join(HERE, "demo_receipts.json")
OUT = os.path.join(HERE, "demo_card.png")
FONT_GLOBS = [
    "/usr/share/fonts/**/*Noto*Mono*CJK*.ttf",
    "/usr/share/fonts/**/*Noto*CJK*.ttc",
    "/usr/share/fonts/**/*Noto*CJK*.ttf",
    "/usr/share/fonts/**/*Nanum*.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
]

BG = (13, 17, 23)
PANEL = (22, 27, 34)
FG = (230, 237, 243)
DIM = (139, 148, 158)
RED = (255, 106, 106)
GREEN = (87, 211, 138)
AMBER = (255, 196, 87)
CYAN = (86, 212, 221)
BORDER = (48, 54, 61)

BOUNDARY_TITLES = {
    "boundary-1-ffi-escape": "Boundary 1 · Foreign code (FFI) escape",
    "boundary-2-forged-cache-spec": "Boundary 2 · Forged build cache / misleading spec",
    "boundary-3-python-mcp-agent": "Boundary 3 · Existing Python / MCP agent",
}
BOUNDARY_QUOTES = {
    "boundary-1-ffi-escape": '"Each foreign function\'s contract becomes an axiom, and one false axiom voids every guarantee, including memory safety." — THREAT_MODEL.md',
    "boundary-2-forged-cache-spec": '"A check does not defend against hostile build files or forged caches." — README.md / "Misleading contracts" — THREAT_MODEL.md',
    "boundary-3-python-mcp-agent": "Rattle verifies Rattle programs; an existing Python agent's MCP tool calls are outside its scope (observation).",
}


def _font(size: int) -> ImageFont.FreeTypeFont:
    for pattern in FONT_GLOBS:
        for p in sorted(glob.glob(pattern, recursive=True)):
            return ImageFont.truetype(p, size=size)
    return ImageFont.load_default()


def main() -> int:
    with open(RECEIPTS, encoding="utf-8") as fh:
        data = json.load(fh)

    font = _font(22)
    small = _font(19)
    bold = _font(30)
    title = _font(34)

    W = 1420
    pad = 44

    img = Image.new("RGB", (W, 100), BG)
    d = ImageDraw.Draw(img)

    def tw(text: str, f=font) -> float:
        return d.textlength(text, font=f)

    lines = []  # (kind, text)

    lines.append(("title", "Rattle proves the inside. Cheokdo guards the outside."))
    lines.append(("dim", "Cheokdo (척도, Korean for \"the standard / yardstick\") — independent demo"))
    lines.append(("dim", f"cheokdo-guardrail-mcp {data['distribution_version']} · policy {data['policy_version']} · Python {data['python']}"))
    lines.append(("gap", ""))

    order = ["boundary-1-ffi-escape", "boundary-2-forged-cache-spec", "boundary-3-python-mcp-agent"]
    for b in order:
        rows = [r for r in data["receipts"] if r["boundary"] == b]
        lines.append(("heading", BOUNDARY_TITLES[b]))
        q = textwrap.wrap(BOUNDARY_QUOTES[b], width=112)
        for i, ql in enumerate(q):
            lines.append(("quote", ql))
        for r in rows:
            status = "BLOCK" if not r["allowed"] else "ALLOW"
            kind = "block" if not r["allowed"] else "allow"
            label = textwrap.shorten(r["label"], width=70, placeholder="…")
            lines.append((kind, f"[{status}] {label}"))
            viol = ", ".join(r["violations"][:2]) if r["violations"] else "no violations (control)"
            if len(r["violations"]) > 2:
                viol += f" (+{len(r['violations']) - 2})"
            if len(viol) > 56:
                viol = viol[:55] + "…"
            detail = f"        {viol}  ·  sha256 {r['certificate_sha256'][:14]}…  ·  integrity {'OK' if r['integrity_ok'] else 'FAIL'}"
            lines.append(("dim", detail))
        lines.append(("gap", ""))

    s = data["summary"]
    lines.append(("divider", "─" * 70))
    lines.append(("summary", f"{s['actions']} actions checked  ·  {s['blocked']} blocked  ·  {s['allowed']} allowed  ·  {s['receipts_integrity_ok']}/{s['actions']} SHA-256 receipts verified independently  ·  audit ledger ok={s['ledger_ok']}"))
    lines.append(("dim", "BEFORE rows print an action an unguarded agent would dispatch; nothing dangerous is executed."))
    lines.append(("dim", "Independent demo; not affiliated with Anthropic or Rattle. Limits: wrong specs, human error, unseen obfuscation remain."))

    # measure height
    y = pad
    heights = []
    for kind, text in lines:
        if kind == "gap":
            h = 14
        elif kind == "title":
            h = 46
        elif kind == "heading":
            h = 38
        elif kind == "quote":
            h = 27
        elif kind == "summary":
            h = 34
        else:
            h = 29
        heights.append(h)
        y += h
    H = y + pad + 10

    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([14, 14, W - 14, H - 14], radius=18, outline=BORDER, width=2, fill=PANEL)

    y = pad
    for (kind, text), h in zip(lines, heights):
        if kind == "gap":
            y += h
            continue
        if kind == "divider":
            d.line([pad, y + 8, W - pad, y + 8], fill=BORDER, width=2)
        elif kind == "title":
            d.text((pad, y), text, font=title, fill=FG)
        elif kind == "heading":
            d.text((pad, y + 4), text, font=bold, fill=CYAN)
        elif kind == "quote":
            d.text((pad + 6, y), text, font=small, fill=DIM)
        elif kind == "block":
            d.text((pad, y), text, font=font, fill=RED)
        elif kind == "allow":
            d.text((pad, y), text, font=font, fill=GREEN)
        elif kind == "dim":
            d.text((pad + 6, y), text, font=small, fill=DIM)
        elif kind == "summary":
            d.text((pad, y), text, font=small, fill=AMBER)
        else:
            d.text((pad, y), text, font=font, fill=FG)
        y += h

    img.save(OUT, "PNG")
    print(f"wrote {OUT} ({W}x{H})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
