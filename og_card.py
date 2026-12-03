"""
Zero-dependency share card generator (1200x630 PNG + SVG).

X, Slack, Discord and LinkedIn need a raster PNG/JPEG for `og:image`, so the PNG
is rendered in pure Python (zlib + struct). Text is drawn from a pre-rendered,
anti-aliased IBM Plex glyph atlas (`og_font_atlas.bin`, zlib-compressed JSON of
8-bit alpha masks), so cards get real typography without Pillow or system fonts.
If the atlas is missing, a crude 5x7 bitmap font is used as a fallback.

Visual style matches the site's light theme: warm paper, ink text, one muted
pass/warn/fail colour, hairline rules, no gradients.
"""

from __future__ import annotations

import base64
import html
import json
import os
import struct
import zlib
from typing import Any

W, H = 1200, 630
PAD = 64

RGB = tuple[int, int, int]

PALETTE: dict[str, RGB] = {
    "bg": (245, 244, 239),
    "surface": (252, 251, 248),
    "border": (224, 221, 211),
    "border_strong": (201, 197, 184),
    "text": (24, 24, 26),
    "secondary": (79, 78, 85),
    "muted": (125, 123, 131),
    "pass": (23, 102, 63),
    "pass_bg": (228, 240, 231),
    "pass_border": (168, 205, 180),
    "warn": (143, 88, 0),
    "warn_bg": (246, 235, 213),
    "warn_border": (223, 193, 138),
    "fail": (180, 35, 24),
    "fail_bg": (251, 231, 227),
    "fail_border": (236, 177, 168),
}


def _hex(rgb: RGB) -> str:
    return "#%02x%02x%02x" % rgb


def _tone(scan: dict[str, Any]) -> str:
    grade = scan["grade"]
    if grade.startswith("A"):
        return "pass"
    if grade in {"B", "C"}:
        return "warn"
    return "fail"


# ---------------------------------------------------------------------------
# Card content (shared by PNG and SVG so they always say the same thing)
# ---------------------------------------------------------------------------

def _content(scan: dict[str, Any]) -> dict[str, Any]:
    hs = scan["handshake"]
    edge = scan["edge"]
    tone = _tone(scan)
    if scan["pqc_ready"]:
        status = "Post-quantum ready"
        plain = "Uses hybrid post-quantum key exchange. Traffic recorded today stays private later."
    else:
        status = "Not post-quantum yet"
        plain = "Classical key exchange only. Traffic recorded today could be decrypted later."
    # TLS_AES_256_GCM_SHA384 -> AES-256-GCM, TLS_CHACHA20_POLY1305_SHA256 -> CHACHA20-POLY1305
    cipher = hs["cipher"].replace("TLS_", "")
    if cipher.rsplit("_", 1)[-1].startswith("SHA"):
        cipher = cipher.rsplit("_", 1)[0]
    cipher = cipher.replace("_", "-")
    return {
        "tone": tone,
        "status": status,
        "domain": scan["domain"].lower(),
        "plain": plain,
        "grade": scan["grade"],
        "score": f"{scan['score']} / 100",
        "cols": [
            ("Key exchange", str(hs["group"]), True),
            ("Cipher", cipher, False),
            ("Served by", str(edge["provider"]), False),
        ],
        "footer": f"Checked {scan['scanned_at']} with one live {hs['tls_version']} handshake",
    }


# ---------------------------------------------------------------------------
# Glyph atlas
# ---------------------------------------------------------------------------

_ATLAS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "og_font_atlas.bin")
_ATLAS: dict[str, Any] | None = None
_ATLAS_FAILED = False
_GLYPH_CACHE: dict[tuple[str, str], tuple[float, int, int, int, int, bytes]] = {}


def _atlas() -> dict[str, Any] | None:
    global _ATLAS, _ATLAS_FAILED
    if _ATLAS is None and not _ATLAS_FAILED:
        try:
            with open(_ATLAS_PATH, "rb") as f:
                _ATLAS = json.loads(zlib.decompress(f.read()))
        except (OSError, ValueError, zlib.error):
            _ATLAS_FAILED = True
    return _ATLAS


def _glyph(face: str, ch: str) -> tuple[float, int, int, int, int, bytes] | None:
    key = (face, ch)
    if key in _GLYPH_CACHE:
        return _GLYPH_CACHE[key]
    atlas = _atlas()
    if atlas is None:
        return None
    glyphs = atlas[face]["glyphs"]
    entry = glyphs.get(ch) or glyphs.get(ch.lower()) or glyphs.get("?") or glyphs.get(".")
    if entry is None:
        return None
    adv, gw, gh, xoff, yoff, b64 = entry
    g = (float(adv), int(gw), int(gh), int(xoff), int(yoff), base64.b64decode(b64) if b64 else b"")
    _GLYPH_CACHE[key] = g
    return g


def _measure(face: str, text: str) -> float:
    total = 0.0
    for ch in text:
        g = _glyph(face, ch)
        total += g[0] if g else 0.0
    return total


def _fit(face: str, text: str, max_w: float) -> str:
    """Truncate with an ellipsis so the text fits in max_w pixels."""
    if _measure(face, text) <= max_w:
        return text
    atlas = _atlas()
    ell = "…" if atlas and "…" in atlas[face]["glyphs"] else "..."
    while text and _measure(face, text + ell) > max_w:
        text = text[:-1]
    return text.rstrip() + ell


def _wrap(face: str, text: str, max_w: float, max_lines: int) -> list[str]:
    lines: list[str] = []
    cur = ""
    for word in text.split():
        trial = f"{cur} {word}".strip()
        if _measure(face, trial) <= max_w or not cur:
            cur = trial
        else:
            lines.append(cur)
            cur = word
    if cur:
        lines.append(cur)
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        lines[-1] = _fit(face, lines[-1] + " …", max_w)
    return lines


def _domain_face(domain: str, max_w: float) -> tuple[str, str]:
    for face in ("mono600_76", "mono600_60", "mono600_46"):
        if _measure(face, domain) <= max_w:
            return face, domain
    return "mono600_46", _fit("mono600_46", domain, max_w)


# ---------------------------------------------------------------------------
# Raster primitives
# ---------------------------------------------------------------------------

_STRIDE = 1 + W * 3


def _fill_rect(buf: bytearray, x0: int, y0: int, w: int, h: int, rgb: RGB) -> None:
    x1, y1 = max(0, min(W, x0 + w)), max(0, min(H, y0 + h))
    x0, y0 = max(0, min(W, x0)), max(0, min(H, y0))
    if x1 <= x0 or y1 <= y0:
        return
    row = bytes(rgb) * (x1 - x0)
    for y in range(y0, y1):
        base = y * _STRIDE + 1
        buf[base + x0 * 3 : base + x1 * 3] = row


def _stroke_rect(buf: bytearray, x0: int, y0: int, w: int, h: int, t: int, rgb: RGB) -> None:
    _fill_rect(buf, x0, y0, w, t, rgb)
    _fill_rect(buf, x0, y0 + h - t, w, t, rgb)
    _fill_rect(buf, x0, y0, t, h, rgb)
    _fill_rect(buf, x0 + w - t, y0, t, h, rgb)


def _draw(buf: bytearray, face: str, x: float, baseline: int, text: str, rgb: RGB) -> float:
    """Alpha-blend text from the atlas; returns the x after the last glyph."""
    r, g_, b = rgb
    solid = bytes(rgb)
    cursor = x
    for ch in text:
        glyph = _glyph(face, ch)
        if glyph is None:
            continue
        adv, gw, gh, xoff, yoff, alpha = glyph
        if gw:
            left = int(round(cursor)) + xoff
            top = baseline + yoff
            for gy in range(gh):
                py = top + gy
                if py < 0 or py >= H:
                    continue
                row = py * _STRIDE + 1
                arow = gy * gw
                for gx in range(gw):
                    a = alpha[arow + gx]
                    if not a:
                        continue
                    px = left + gx
                    if px < 0 or px >= W:
                        continue
                    i = row + px * 3
                    if a == 255:
                        buf[i : i + 3] = solid
                    else:
                        inv = 255 - a
                        buf[i] = (buf[i] * inv + r * a) // 255
                        buf[i + 1] = (buf[i + 1] * inv + g_ * a) // 255
                        buf[i + 2] = (buf[i + 2] * inv + b * a) // 255
        cursor += adv
    return cursor


# ---------------------------------------------------------------------------
# Layout (coordinates shared by PNG and SVG)
# ---------------------------------------------------------------------------

GRADE_BOX = (900, 148, 236, 236)  # x, y, w, h
LEFT_W = GRADE_BOX[0] - PAD - 40
COL_X = (PAD, PAD + 358, PAD + 716)
COL_W = 330


def render_og_png(scan: dict[str, Any]) -> bytes:
    """Render the 1200x630 PNG share card."""
    if _atlas() is None:
        return _render_og_png_fallback(scan)

    c = _content(scan)
    tone = c["tone"]
    fg, tone_bg, tone_border = PALETTE[tone], PALETTE[f"{tone}_bg"], PALETTE[f"{tone}_border"]

    buf = bytearray((b"\x00" + bytes(PALETTE["bg"]) * W) * H)

    # Header: mark, name, status pill
    _fill_rect(buf, PAD, 50, 34, 34, PALETTE["text"])
    pq_w = _measure("mono500_22", "PQ")
    _draw(buf, "mono500_22", PAD + (34 - pq_w) / 2, 75, "PQ", PALETTE["surface"])
    x = _draw(buf, "sans600_26", PAD + 48, 77, "pqc.scan", PALETTE["text"])
    _draw(buf, "sans400_24", x + 14, 77, "post-quantum TLS check", PALETTE["muted"])

    pill_w = int(_measure("sans600_22", c["status"])) + 32
    pill_x = W - PAD - pill_w
    _fill_rect(buf, pill_x, 48, pill_w, 38, tone_bg)
    _stroke_rect(buf, pill_x, 48, pill_w, 38, 2, tone_border)
    _draw(buf, "sans600_22", pill_x + 16, 74, c["status"], fg)

    _fill_rect(buf, PAD, 116, W - 2 * PAD, 2, PALETTE["border"])

    # Domain + plain-English verdict
    dface, dom = _domain_face(c["domain"], LEFT_W)
    _draw(buf, dface, PAD, 232, dom, PALETTE["text"])
    for i, line in enumerate(_wrap("sans400_30", c["plain"], LEFT_W, 2)):
        _draw(buf, "sans400_30", PAD, 292 + i * 42, line, PALETTE["secondary"])

    # Grade stamp
    gx, gy, gw, gh = GRADE_BOX
    _fill_rect(buf, gx, gy, gw, gh, PALETTE["surface"])
    _stroke_rect(buf, gx, gy, gw, gh, 3, fg)
    lbl_w = _measure("sans500_20", "Grade")
    _draw(buf, "sans500_20", gx + (gw - lbl_w) / 2, gy + 38, "Grade", PALETTE["muted"])
    g_w = _measure("sans700_170", c["grade"])
    _draw(buf, "sans700_170", gx + (gw - g_w) / 2, gy + 180, c["grade"], fg)
    s_w = _measure("mono500_22", c["score"])
    _draw(buf, "mono500_22", gx + (gw - s_w) / 2, gy + 218, c["score"], PALETTE["muted"])

    # Detail columns
    _fill_rect(buf, PAD, 430, W - 2 * PAD, 2, PALETTE["border"])
    for (label, value, toned), cx in zip(c["cols"], COL_X):
        _draw(buf, "sans500_20", cx, 474, label, PALETTE["muted"])
        _draw(buf, "mono500_26", cx, 514, _fit("mono500_26", value, COL_W), fg if toned else PALETTE["text"])

    # Footer + tone strip
    _draw(buf, "sans400_20", PAD, 580, _fit("sans400_20", c["footer"], W - 2 * PAD), PALETTE["muted"])
    _fill_rect(buf, 0, H - 8, W, 8, fg)

    return _encode_png(buf)


def render_og_svg(scan: dict[str, Any]) -> bytes:
    """Render the same card as SVG (used for in-page previews)."""
    c = _content(scan)
    tone = c["tone"]
    fg, tone_bg, tone_border = (_hex(PALETTE[k]) for k in (tone, f"{tone}_bg", f"{tone}_border"))
    p = {k: _hex(v) for k, v in PALETTE.items()}
    e = html.escape
    sans = "IBM Plex Sans, -apple-system, Segoe UI, sans-serif"
    mono = "IBM Plex Mono, ui-monospace, SFMono-Regular, Consolas, monospace"

    have_atlas = _atlas() is not None
    if have_atlas:
        dface, dom = _domain_face(c["domain"], LEFT_W)
        dsize = int(dface.rsplit("_", 1)[1])
        plain_lines = _wrap("sans400_30", c["plain"], LEFT_W, 2)
        pill_w = int(_measure("sans600_22", c["status"])) + 32
        cols = [(lbl, _fit("mono500_26", val, COL_W), toned) for lbl, val, toned in c["cols"]]
        footer = _fit("sans400_20", c["footer"], W - 2 * PAD)
    else:
        dom, dsize = c["domain"], 60
        plain_lines = [c["plain"]]
        pill_w = len(c["status"]) * 12 + 32
        cols = c["cols"]
        footer = c["footer"]

    pill_x = W - PAD - pill_w
    gx, gy, gw, gh = GRADE_BOX
    plain_svg = "".join(
        f'<text x="{PAD}" y="{292 + i * 42}" fill="{p["secondary"]}" font-family="{sans}" font-size="30">{e(line)}</text>'
        for i, line in enumerate(plain_lines)
    )
    cols_svg = "".join(
        f'<text x="{cx}" y="474" fill="{p["muted"]}" font-family="{sans}" font-size="20" font-weight="500">{e(lbl)}</text>'
        f'<text x="{cx}" y="514" fill="{fg if toned else p["text"]}" font-family="{mono}" font-size="26" font-weight="500">{e(val)}</text>'
        for (lbl, val, toned), cx in zip(cols, COL_X)
    )

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">
  <rect width="{W}" height="{H}" fill="{p['bg']}"/>
  <rect x="{PAD}" y="50" width="34" height="34" fill="{p['text']}"/>
  <text x="{PAD + 17}" y="75" text-anchor="middle" fill="{p['surface']}" font-family="{mono}" font-size="22" font-weight="500">PQ</text>
  <text x="{PAD + 48}" y="77" font-family="{sans}" font-size="26"><tspan fill="{p['text']}" font-weight="600">pqc.scan</tspan><tspan fill="{p['muted']}" font-size="24" dx="14">post-quantum TLS check</tspan></text>
  <rect x="{pill_x + 1}" y="49" width="{pill_w - 2}" height="36" fill="{tone_bg}" stroke="{tone_border}" stroke-width="2"/>
  <text x="{pill_x + 16}" y="74" fill="{fg}" font-family="{sans}" font-size="22" font-weight="600">{e(c['status'])}</text>
  <rect x="{PAD}" y="116" width="{W - 2 * PAD}" height="2" fill="{p['border']}"/>
  <text x="{PAD}" y="232" fill="{p['text']}" font-family="{mono}" font-size="{dsize}" font-weight="600">{e(dom)}</text>
  {plain_svg}
  <rect x="{gx + 1.5}" y="{gy + 1.5}" width="{gw - 3}" height="{gh - 3}" fill="{p['surface']}" stroke="{fg}" stroke-width="3"/>
  <text x="{gx + gw / 2}" y="{gy + 38}" text-anchor="middle" fill="{p['muted']}" font-family="{sans}" font-size="20" font-weight="500">Grade</text>
  <text x="{gx + gw / 2}" y="{gy + 180}" text-anchor="middle" fill="{fg}" font-family="{sans}" font-size="170" font-weight="700">{e(c['grade'])}</text>
  <text x="{gx + gw / 2}" y="{gy + 218}" text-anchor="middle" fill="{p['muted']}" font-family="{mono}" font-size="22" font-weight="500">{e(c['score'])}</text>
  <rect x="{PAD}" y="430" width="{W - 2 * PAD}" height="2" fill="{p['border']}"/>
  {cols_svg}
  <text x="{PAD}" y="580" fill="{p['muted']}" font-family="{sans}" font-size="20">{e(footer)}</text>
  <rect x="0" y="{H - 8}" width="{W}" height="8" fill="{fg}"/>
</svg>"""
    return svg.encode("utf-8")


# ---------------------------------------------------------------------------
# PNG encoding
# ---------------------------------------------------------------------------

def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(data, zlib.crc32(chunk_type)) & 0xFFFFFFFF
    return struct.pack("!I", len(data)) + chunk_type + data + struct.pack("!I", crc)


def _encode_png(buf: bytearray) -> bytes:
    ihdr = struct.pack("!IIBBBBB", W, H, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", zlib.compress(bytes(buf), level=6))
        + _png_chunk(b"IEND", b"")
    )


# ---------------------------------------------------------------------------
# Fallback: 5x7 bitmap font, only used if og_font_atlas.bin is missing
# ---------------------------------------------------------------------------

_FONT_5X7: dict[str, list[int]] = {
    " ": [0, 0, 0, 0, 0, 0, 0],
    "A": [14, 17, 17, 31, 17, 17, 17], "B": [30, 17, 17, 30, 17, 17, 30],
    "C": [14, 17, 16, 16, 16, 17, 14], "D": [28, 18, 17, 17, 17, 18, 28],
    "E": [31, 16, 16, 30, 16, 16, 31], "F": [31, 16, 16, 30, 16, 16, 16],
    "G": [14, 17, 16, 23, 17, 17, 14], "H": [17, 17, 17, 31, 17, 17, 17],
    "I": [14, 4, 4, 4, 4, 4, 14], "J": [7, 2, 2, 2, 18, 18, 12],
    "K": [17, 18, 20, 24, 20, 18, 17], "L": [16, 16, 16, 16, 16, 16, 31],
    "M": [17, 27, 21, 21, 17, 17, 17], "N": [17, 25, 21, 19, 17, 17, 17],
    "O": [14, 17, 17, 17, 17, 17, 14], "P": [30, 17, 17, 30, 16, 16, 16],
    "Q": [14, 17, 17, 17, 21, 18, 13], "R": [30, 17, 17, 30, 20, 18, 17],
    "S": [15, 16, 16, 14, 1, 1, 30], "T": [31, 4, 4, 4, 4, 4, 4],
    "U": [17, 17, 17, 17, 17, 17, 14], "V": [17, 17, 17, 17, 17, 10, 4],
    "W": [17, 17, 17, 21, 21, 27, 17], "X": [17, 17, 10, 4, 10, 17, 17],
    "Y": [17, 17, 10, 4, 4, 4, 4], "Z": [31, 1, 2, 4, 8, 16, 31],
    "0": [14, 17, 19, 21, 25, 17, 14], "1": [4, 12, 4, 4, 4, 4, 14],
    "2": [14, 17, 1, 2, 4, 8, 31], "3": [30, 1, 1, 14, 1, 1, 30],
    "4": [2, 6, 10, 18, 31, 2, 2], "5": [31, 16, 16, 30, 1, 1, 30],
    "6": [14, 16, 16, 30, 17, 17, 14], "7": [31, 1, 2, 4, 8, 8, 8],
    "8": [14, 17, 17, 14, 17, 17, 14], "9": [14, 17, 17, 15, 1, 1, 14],
    "+": [0, 4, 4, 31, 4, 4, 0], "-": [0, 0, 0, 31, 0, 0, 0],
    ".": [0, 0, 0, 0, 0, 12, 12], "/": [1, 2, 2, 4, 8, 8, 16],
    "(": [2, 4, 8, 8, 8, 4, 2], ")": [8, 4, 2, 2, 2, 4, 8],
}


def _draw_bitmap(buf: bytearray, x: int, y: int, text: str, scale: int, rgb: RGB) -> None:
    for ch in text.upper():
        for r, bits in enumerate(_FONT_5X7.get(ch, _FONT_5X7[" "])):
            for col in range(5):
                if bits & (1 << (4 - col)):
                    _fill_rect(buf, x + col * scale, y + r * scale, scale, scale, rgb)
        x += 6 * scale


def _render_og_png_fallback(scan: dict[str, Any]) -> bytes:
    c = _content(scan)
    fg = PALETTE[c["tone"]]
    buf = bytearray((b"\x00" + bytes(PALETTE["bg"]) * W) * H)
    _draw_bitmap(buf, PAD, 60, "PQC.SCAN", 3, PALETTE["text"])
    _draw_bitmap(buf, PAD, 150, c["domain"][:22], 6, PALETTE["text"])
    _draw_bitmap(buf, PAD, 240, c["status"], 3, fg)
    gx, gy, gw, gh = GRADE_BOX
    _stroke_rect(buf, gx, gy, gw, gh, 3, fg)
    _draw_bitmap(buf, gx + 60, gy + 60, c["grade"], 14, fg)
    _draw_bitmap(buf, PAD, 470, c["cols"][0][1][:30], 3, fg)
    _fill_rect(buf, 0, H - 8, W, 8, fg)
    return _encode_png(buf)
