#!/usr/bin/env python3
"""
Draw static SVG versions of the page's main charts, for the README.

GitHub does not run JavaScript inside a README, so the interactive page
(docs/index.html) cannot be embedded there. This script reads the same data
(docs/data/results.json and docs/data/tls.json) and writes plain SVG files to
docs/img/, each in a light and a dark variant; the README picks the right one
with <picture>. Standard library only, so it also runs in CI after every
benchmark.

    python scripts/readme_charts.py
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "docs" / "data"
OUT = ROOT / "docs" / "img"

FONT = "-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif"
W = 880  # every chart is drawn at this width and scales down in the README

# Same colour roles as docs/style.css. The three group colours were checked for
# colour-vision deficiency; every bar also carries a text label.
THEMES = {
    "light": dict(
        bg="#ffffff", border="#d1d9e0", t1="#191919", t2="#5f6368", grid="#e7e7e7", axis="#c2c2c2",
        classical="#f47230", pq="#257de0", hybrid="#00b894",
        ramp=["#0f4a96", "#2370cd", "#519ced", "#9dc8f7"], ramp_ink=["#ffffff", "#ffffff", "#0b0b0b", "#0b0b0b"],
        warn="#e09b00",
    ),
    "dark": dict(
        bg="#0d1117", border="#3d444d", t1="#e6edf3", t2="#9198a1", grid="#262c33", axis="#3d444d",
        classical="#e76624", pq="#338ced", hybrid="#00a888",
        ramp=["#1b64be", "#338ced", "#6aabf1", "#b6d5f8"], ramp_ink=["#ffffff", "#ffffff", "#0b0b0b", "#0b0b0b"],
        warn="#fbb315",
    ),
}
GROUP_LABEL = {"classical": "Classical (broken by Shor's algorithm)", "hybrid": "Hybrid", "pq": "Post-quantum"}


# ---------------------------------------------------------------------------
# Formatting
# ---------------------------------------------------------------------------
def fmt_int(n: float) -> str:
    return f"{round(n):,}"


def fmt_bytes(b: float) -> str:
    return f"{fmt_int(b)} B"


def fmt_time(us: float) -> str:
    if us < 10:
        return f"{us:.1f} µs"
    if us < 1000:
        return f"{round(us)} µs"
    if us < 10000:
        return f"{us / 1000:.2f} ms"
    if us < 1e6:
        return f"{us / 1000:.1f} ms"
    return f"{us / 1e6:.2f} s"


def fmt_ratio(x: float) -> str:
    if x >= 100:
        return f"{fmt_int(x)}×"
    if x >= 10:
        return f"{round(x)}×"
    return f"{x:.1f}".rstrip("0").rstrip(".") + "×"


def text_width(s: str, size: float) -> float:
    """Rough width of a string in the system sans, good enough for layout."""
    narrow = sum(1 for ch in s if ch in "il.,:;|'!()[] 1")
    return (len(s) - narrow) * size * 0.62 + narrow * size * 0.32


# ---------------------------------------------------------------------------
# A tiny SVG writer
# ---------------------------------------------------------------------------
class Svg:
    def __init__(self, theme: dict):
        self.th = theme
        self.parts: list[str] = []

    def add(self, s: str) -> None:
        self.parts.append(s)

    def text(self, x, y, s, size=13, fill=None, anchor="start", weight=None, extra=""):
        w = f' font-weight="{weight}"' if weight else ""
        self.add(
            f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" fill="{fill or self.th["t1"]}" '
            f'text-anchor="{anchor}"{w}{extra}>{escape(s)}</text>'
        )

    def rect(self, x, y, w, h, fill, rx=0):
        self.add(f'<rect x="{x:.1f}" y="{y:.1f}" width="{max(w, 0):.1f}" height="{h:.1f}" rx="{rx}" fill="{fill}"/>')

    def line(self, x1, y1, x2, y2, stroke, width=1):
        self.add(f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="{stroke}" stroke-width="{width}"/>')

    def bar(self, x0, x1, y, h, fill, r=4):
        """Bar growing from x0, square at the baseline, rounded at the data end."""
        w = x1 - x0
        if w <= 0.6:
            self.rect(x0, y, 0.6, h, fill)
            return
        r = min(r, w, h / 2)
        d = f"M{x0:.1f},{y:.1f}H{x1 - r:.1f}A{r},{r} 0 0 1 {x1:.1f},{y + r:.1f}V{y + h - r:.1f}A{r},{r} 0 0 1 {x1 - r:.1f},{y + h:.1f}H{x0:.1f}Z"
        self.add(f'<path d="{d}" fill="{fill}"/>')

    def render(self, height: float, title: str) -> str:
        th = self.th
        head = (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{math.ceil(height)}" '
            f'viewBox="0 0 {W} {math.ceil(height)}" font-family="{FONT}" role="img" aria-label="{escape(title)}">'
            f"<title>{escape(title)}</title>"
            f'<rect x="0.5" y="0.5" width="{W - 1}" height="{math.ceil(height) - 1}" rx="12" fill="{th["bg"]}" stroke="{th["border"]}"/>'
        )
        return head + "".join(self.parts) + "</svg>\n"


def legend(svg: Svg, x: float, y: float, items: list[tuple[str, str]]) -> None:
    """items: (colour, label). Swatches match the bar marks."""
    for colour, label in items:
        svg.rect(x, y - 10, 12, 12, colour, rx=3)
        svg.text(x + 18, y, label, 12, svg.th["t2"])
        x += 18 + text_width(label, 12) + 22


# ---------------------------------------------------------------------------
# Scales
# ---------------------------------------------------------------------------
def nice_ticks(vmax: float, count: int = 5) -> list[float]:
    raw = vmax / count
    p = 10 ** math.floor(math.log10(raw))
    e = raw / p
    step = (10 if e >= 7.5 else 5 if e >= 3.5 else 2 if e >= 1.5 else 1) * p
    ticks, v = [], 0.0
    while v < vmax + step * 0.999:
        ticks.append(round(v, 10))
        v += step
    return ticks


class Linear:
    def __init__(self, vmax: float, count: int = 5):
        self.ticks = nice_ticks(vmax, count)
        self.lo, self.hi = 0, self.ticks[-1]

    def __call__(self, v: float) -> float:
        return v / self.hi


class Log:
    def __init__(self, vmin: float, vmax: float):
        self.lo = 10 ** math.floor(math.log10(vmin))
        self.hi = 10 ** math.ceil(math.log10(vmax))
        n = round(math.log10(self.hi / self.lo))
        self.ticks = [self.lo * 10**i for i in range(n + 1)]

    def __call__(self, v: float) -> float:
        return (math.log10(max(v, self.lo)) - math.log10(self.lo)) / (math.log10(self.hi) - math.log10(self.lo))


def tick_bytes(v: float) -> str:
    return f"{v / 1000:g}K" if v >= 1000 else fmt_int(v)


def tick_time(v: float) -> str:
    if v >= 1e6:
        return f"{v / 1e6:g} s"
    if v >= 1000:
        return f"{v / 1000:g} ms"
    return f"{v:g} µs"


# ---------------------------------------------------------------------------
# Horizontal bar panel
# ---------------------------------------------------------------------------
def bar_panel(svg: Svg, y: float, title: str, rows: list[dict], scale, tick_fmt, label_w=200, value_w=150, row_h=30, bar_h=14) -> float:
    """Draw one titled panel of horizontal bars starting at y; return the y below it."""
    th = svg.th
    svg.text(24, y + 14, title, 14, weight="600")
    top = y + 30
    plot_x, plot_w = label_w, W - label_w - value_w
    ys, cur = [], top
    for i, r in enumerate(rows):
        if i and r.get("group") != rows[i - 1].get("group"):
            cur += 8
        ys.append(cur)
        cur += row_h
    bottom = cur
    X = lambda v: plot_x + scale(v) * plot_w  # noqa: E731
    for t in scale.ticks:
        x = X(t)
        if t != scale.lo:
            svg.line(x, top - 2, x, bottom, th["grid"])
        svg.text(x, bottom + 16, tick_fmt(t), 11, th["t2"], "start" if t == scale.lo else "middle")
    svg.line(plot_x, top - 2, plot_x, bottom, th["axis"])
    for r, y0 in zip(rows, ys):
        cy = y0 + row_h / 2
        svg.text(plot_x - 10, cy + 4.5, r["label"], 13, th["t1"], "end")
        x1 = X(r["value"])
        svg.bar(plot_x, x1, cy - bar_h / 2, bar_h, r["color"])
        svg.text(x1 + 6, cy + 4.5, r["value_text"], 12, th["t1"])
        if r.get("note"):
            svg.text(x1 + 14 + text_width(r["value_text"], 12), cy + 4.5, r["note"], 12, th["t2"])
    return bottom + 26


def group_rows(rows: list[dict]) -> list[dict]:
    order = {"classical": 0, "hybrid": 1, "pq": 2}
    return sorted(rows, key=lambda r: (order[r["group"]], r["_i"]))


# ---------------------------------------------------------------------------
# Charts
# ---------------------------------------------------------------------------
def chart_squares(th: dict, res: dict) -> str:
    svg = Svg(th)
    find = lambda kind, name: next(r for r in res[kind] if r["name"] == name)  # noqa: E731
    pairs = [
        ("Key-exchange public key", find("kem", "X25519"), find("kem", "ML-KEM-768"), "public_key"),
        ("Signature", find("sig", "ECDSA P-256"), find("sig", "ML-DSA-65"), "signature"),
    ]
    svg.text(24, 34, "Every square is 32 bytes", 17, weight="650")
    svg.text(24, 54, "the size of one X25519 public key", 13, th["t2"])
    legend(svg, W - 330, 34, [(th["classical"], "Classical"), (th["pq"], "Post-quantum")])
    s, pitch, cols = 11, 14, 36
    y = 84
    for title, a, b, key in pairs:
        svg.line(24, y, W - 24, y, th["grid"])
        svg.text(24, y + 26, title, 14, weight="600")
        ratio = b["sizes"][key] / a["sizes"][key]
        svg.text(W - 24, y + 30, f"{fmt_ratio(ratio)} larger", 22, anchor="end", weight="650")
        y += 50
        # classical block
        svg.text(24, y, a["name"], 13)
        svg.text(24, y + 17, fmt_bytes(a["sizes"][key]), 12, th["t2"])
        # post-quantum block
        bx = 230
        svg.text(bx, y, b["name"], 13)
        svg.text(bx, y + 17, fmt_bytes(b["sizes"][key]), 12, th["t2"])
        gy = y + 28
        for x0, row, colour, ncols in ((24, a, th["classical"], 12), (bx, b, th["pq"], cols)):
            count = row["sizes"][key] / 32
            full, frac = int(count), count - int(count)
            for i in range(full):
                svg.rect(x0 + (i % ncols) * pitch, gy + (i // ncols) * pitch, s, s, colour, rx=2)
            if frac > 0.02:
                svg.rect(x0 + (full % ncols) * pitch, gy + (full // ncols) * pitch, s * frac, s, colour, rx=1.5)
        rows_used = math.ceil(b["sizes"][key] / 32 / cols)
        y = gy + rows_used * pitch + 22
    return svg.render(y + 4, "Key and signature sizes drawn as 32-byte squares")


def chart_sizes(th: dict, res: dict) -> str:
    svg = Svg(th)
    svg.text(24, 34, "How many bytes go over the wire", 17, weight="650")
    legend(svg, 24, 60, [(th["classical"], GROUP_LABEL["classical"]), (th["hybrid"], "Hybrid"), (th["pq"], "Post-quantum")])
    kem_names = ["RSA-2048", "ECDH P-256", "ECDH P-384", "X25519", "X25519 + ML-KEM-768", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
    sig_names = ["RSA-2048", "ECDSA P-256", "ECDSA P-384", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "Falcon-512", "SLH-DSA-SHA2-128s"]
    y = 80
    for kind, names, base_name, title, second in (
        ("kem", kem_names, "X25519", "Key exchange: public key + ciphertext", "ciphertext"),
        ("sig", sig_names, "ECDSA P-256", "Signatures: public key + signature", "signature"),
    ):
        rows = []
        base = next(r for r in res[kind] if r["name"] == base_name)
        base_v = base["sizes"]["public_key"] + base["sizes"][second]
        for i, r in enumerate(res[kind]):
            if r["name"] not in names:
                continue
            v = r["sizes"]["public_key"] + r["sizes"][second]
            rows.append(dict(_i=i, label=r["name"], group=r["group"], value=v, color=th[r["group"]],
                             value_text=fmt_bytes(v), note="baseline" if r["name"] == base_name else fmt_ratio(v / base_v)))
        rows = group_rows(rows)
        y = bar_panel(svg, y, title, rows, Linear(max(r["value"] for r in rows)), tick_bytes)
        y += 10
    svg.text(24, y, "Classic McEliece (a 261 KB public key) is left out to keep the scale readable; it is on the interactive page.", 11, th["t2"])
    return svg.render(y + 18, "Bytes sent for key exchange and signatures, classical vs post-quantum")


def chart_speed(th: dict, res: dict) -> str:
    svg = Svg(th)
    svg.text(24, 34, "How fast they are (median time, log scale, lower is better)", 17, weight="650")
    legend(svg, 24, 60, [(th["classical"], GROUP_LABEL["classical"]), (th["hybrid"], "Hybrid"), (th["pq"], "Post-quantum")])
    t = lambda r, op: r["timings"][op]["median_us"]  # noqa: E731
    panels = [
        ("kem", "Full key exchange: key generation + encapsulate + decapsulate", "X25519",
         ["RSA-2048", "ECDH P-256", "ECDH P-384", "X25519", "X25519 + ML-KEM-768", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"],
         lambda r: t(r, "keygen") + t(r, "encaps") + t(r, "decaps")),
        ("sig", "Signing one message", "Ed25519",
         ["RSA-2048", "ECDSA P-256", "ECDSA P-384", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "Falcon-512", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128s"],
         lambda r: t(r, "sign")),
        ("sig", "Verifying a signature", "Ed25519",
         ["RSA-2048", "ECDSA P-256", "ECDSA P-384", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "Falcon-512", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128s"],
         lambda r: t(r, "verify")),
    ]
    y = 80
    for kind, title, base_name, names, get in panels:
        base_v = get(next(r for r in res[kind] if r["name"] == base_name))
        rows = []
        for i, r in enumerate(res[kind]):
            if r["name"] not in names:
                continue
            v = get(r)
            if r["name"] == base_name:
                note = "baseline"
            elif v < base_v:
                note = f"{fmt_ratio(base_v / v)} faster"
            else:
                note = f"{fmt_ratio(v / base_v)} slower"
            rows.append(dict(_i=i, label=r["name"], group=r["group"], value=v, color=th[r["group"]], value_text=fmt_time(v), note=note))
        rows = group_rows(rows)
        vals = [r["value"] for r in rows]
        y = bar_panel(svg, y, title, rows, Log(min(vals), max(vals)), tick_time, value_w=170, row_h=26, bar_h=13)
        y += 8
    env = res["environment"]
    svg.text(24, y, f"Median of many runs on {env['cpu']} ({env.get('note', '')}); liboqs {env['liboqs']}, OpenSSL via Python.", 11, th["t2"])
    return svg.render(y + 18, "Speed of classical and post-quantum algorithms")


def chart_handshake(th: dict, tls: dict) -> str:
    svg = Svg(th)
    svg.text(24, 34, "A real TLS 1.3 handshake, measured on the wire", 17, weight="650")
    svg.text(24, 54, "OpenSSL 3.5 s_server and s_client, leaf + issuing-CA certificates, all bytes in both directions", 13, th["t2"])
    parts = [("key_exchange", "Key shares"), ("keys_signatures", "Certificate keys and signatures"),
             ("certificate_fields", "Other certificate fields"), ("tls_framing", "TLS messages and framing")]
    legend(svg, 24, 82, [(th["ramp"][i], name) for i, (_, name) in enumerate(parts)])
    configs = tls["configs"]
    label_w, value_w, row_h, bar_h = 230, 210, 44, 18
    plot_x, plot_w = label_w, W - label_w - value_w
    top = 104
    scale = Linear(max(c["bytes"]["total"] for c in configs), 4)
    bottom = top + row_h * len(configs)
    X = lambda v: plot_x + scale(v) * plot_w  # noqa: E731
    for tk in scale.ticks:
        if tk:
            svg.line(X(tk), top - 2, X(tk), bottom, th["grid"])
        svg.text(X(tk), bottom + 16, tick_bytes(tk), 11, th["t2"], "start" if tk == 0 else "middle")
    svg.line(plot_x, top - 2, plot_x, bottom, th["axis"])
    for k, c in enumerate(configs):
        cy = top + k * row_h + row_h / 2
        svg.text(plot_x - 10, cy - 2, c["label"], 13, th["t1"], "end")
        svg.text(plot_x - 10, cy + 13, c["role"], 11, th["t2"], "end")
        x = plot_x
        for i, (key, _) in enumerate(parts):
            w = scale(c["parts"][key]) * plot_w
            last = i == len(parts) - 1
            if last:
                svg.bar(x, x + w, cy - bar_h / 2, bar_h, th["ramp"][i])
            else:
                svg.rect(x, cy - bar_h / 2, max(w - 2, 0.6), bar_h, th["ramp"][i])  # 2px gap between parts
            x += w
        total = c["bytes"]["total"]
        svg.text(x + 8, cy - 1, fmt_bytes(total), 12, th["t1"], weight="600")
        rtt = c.get("latency", {}).get("rtt", {})
        trips = round(rtt.get("round_trips", 1))
        pk = c["segments"]["server_flight"]
        if trips >= 2:
            # warning triangle: the server's first flight did not fit in TCP's initial window
            svg.add(f'<path d="M{x + 14:.1f},{cy + 4:.1f} l6,11 h-12 z" fill="{th["warn"]}"/>')
            svg.text(x + 14, cy + 14, "!", 9, "#0b0b0b", "middle", weight="700")
            svg.text(x + 24, cy + 15, f"{pk} packets: +1 round trip", 11, th["t1"], weight="600")
        else:
            svg.text(x + 8, cy + 15, f"{pk} packets: 1 round trip", 11, th["t2"])
    y = bottom + 40
    svg.text(24, y, "Packets = the server's first flight. TCP's initial congestion window is 10 packets; a bigger first flight costs an extra round trip.", 11, th["t2"])
    return svg.render(y + 18, "Measured TLS 1.3 handshake sizes for classical and post-quantum certificates")


def chart_anatomy(th: dict, res: dict) -> str:
    """Where ML-KEM-768 and ML-DSA-65 bytes come from (FIPS 203 / 204 parameter sets)."""
    find = lambda kind, name: next(r for r in res[kind] if r["name"] == name)  # noqa: E731
    items = [
        ("ML-KEM-768 public key", find("kem", "ML-KEM-768")["sizes"]["public_key"], [
            ("t̂", 3 * 256 * 12 // 8, "3 polynomials × 256 coefficients × 12 bits"),
            ("ρ", 32, "seed both sides expand into the matrix A")]),
        ("ML-KEM-768 ciphertext", find("kem", "ML-KEM-768")["sizes"]["ciphertext"], [
            ("u", 3 * 256 * 10 // 8, "3 polynomials compressed to 10 bits per coefficient"),
            ("v", 256 * 4 // 8, "1 polynomial compressed to 4 bits")]),
        ("ML-DSA-65 public key", find("sig", "ML-DSA-65")["sizes"]["public_key"], [
            ("ρ", 32, "seed for the matrix A"),
            ("t₁", 6 * 256 * 10 // 8, "6 polynomials, top 10 bits of each coefficient")]),
        ("ML-DSA-65 signature", find("sig", "ML-DSA-65")["sizes"]["signature"], [
            ("c̃", 48, "challenge hash"),
            ("z", 5 * 256 * 20 // 8, "5 polynomials × 256 coefficients × 20 bits"),
            ("h", 55 + 6, "hint bits")]),
    ]
    for name, measured, parts in items:
        assert sum(p[1] for p in parts) == measured, (name, measured)

    svg = Svg(th)
    svg.text(24, 34, "Why lattice keys are big: every byte, accounted for", 17, weight="650")
    svg.text(24, 54, "Sizes derived from the FIPS 203 / 204 parameter sets; each total matches the bytes measured from liboqs.", 13, th["t2"])
    plot_x, plot_w = 24, W - 48
    vmax = max(m for _, m, _ in items)
    y = 82
    for name, measured, parts in items:
        svg.text(24, y + 12, name, 14, weight="600")
        svg.text(W - 24, y + 12, fmt_bytes(measured), 13, th["t2"], "end")
        by = y + 22
        x = plot_x
        for i, (sym, b, _) in enumerate(parts):
            w = b / vmax * plot_w
            last = i == len(parts) - 1
            svg.rect(x, by, max((w if last else w - 2), 1), 26, th["ramp"][i], rx=4)
            label = f"{sym}  {fmt_int(b)} B"
            if text_width(label, 12) + 14 < w:
                svg.text(x + 8, by + 17.5, label, 12, th["ramp_ink"][i], weight="600")
            elif text_width(sym, 12) + 10 < w:
                svg.text(x + 5, by + 17.5, sym, 12, th["ramp_ink"][i], weight="600")
            x += w
        ly = by + 46
        lx = 24
        for i, (sym, b, desc) in enumerate(parts):
            piece = f"{sym} = {desc} ({fmt_int(b)} B)"
            if lx + 18 + text_width(piece, 12) > W - 24:
                lx, ly = 24, ly + 18
            svg.rect(lx, ly - 10, 11, 11, th["ramp"][i], rx=3)
            svg.text(lx + 17, ly, piece, 12, th["t2"])
            lx += 17 + text_width(piece, 12) + 24
        y = ly + 26
    svg.text(24, y, "An X25519 public key, for comparison, is a single 32-byte number.", 12, th["t2"])
    return svg.render(y + 18, "Byte-by-byte breakdown of ML-KEM-768 and ML-DSA-65 keys, ciphertext and signature")


CDNS = {"Cloudflare", "Amazon CloudFront", "Akamai", "Imperva", "Fastly", "Azure Front Door", "Google", "Vercel", "Netlify"}


def chart_australia(th: dict, au: dict) -> str:
    """Australian websites negotiating hybrid ML-KEM, by sector and by hosting provider (scan/scan_au.mjs)."""
    sites = [s for s in au["sites"] if s.get("reachable")]
    yes = [s for s in sites if s["pq"]]
    date = au["generated_at"][:10]
    svg = Svg(th)
    svg.text(24, 34, f"{len(yes)} of {len(sites)} well-known Australian websites already use hybrid ML-KEM", 17, weight="650")
    svg.text(24, 54, f"One TLS 1.3 handshake each, offering only X25519MLKEM768 (tested {date})", 13, th["t2"])
    legend(svg, 24, 80, [(th["pq"], "Negotiates hybrid ML-KEM"), (th["classical"], "Classical key exchange only")])

    def prov(s):
        if s["provider"].startswith("Own servers"):
            return "Own servers"
        return "Not identified" if s["provider"] == "Unknown" else s["provider"]

    def groups(key):
        out = {}
        for s in sites:
            out.setdefault(key(s), []).append(s)
        return out

    sector_order = list(dict.fromkeys(s["sector"] for s in au["sites"]))
    panels = [
        ("By sector", sorted(groups(lambda s: s["sector"]).items(), key=lambda kv: sector_order.index(kv[0]))),
        ("By who hosts the site", sorted(groups(prov).items(), key=lambda kv: (-len(kv[1]), kv[0]))),
    ]
    col_w = (W - 72) / 2
    top = 100
    bottoms = []
    for k, (title, rows) in enumerate(panels):
        x0 = 24 + k * (col_w + 24)
        svg.text(x0, top + 12, title, 14, weight="600")
        label_w, value_w, row_h, bar_h = 150, 54, 26, 13
        plot_x = x0 + label_w
        plot_w = col_w - label_w - value_w
        vmax = max(len(v) for _, v in rows)
        scale = Linear(vmax, 4)
        y0 = top + 26
        bottom = y0 + row_h * len(rows)
        for tk in scale.ticks:
            if tk != int(tk):
                continue
            x = plot_x + scale(tk) * plot_w
            if tk:
                svg.line(x, y0 - 2, x, bottom, th["grid"])
            svg.text(x, bottom + 15, str(int(tk)), 11, th["t2"], "start" if tk == 0 else "middle")
        svg.line(plot_x, y0 - 2, plot_x, bottom, th["axis"])
        for i, (label, items) in enumerate(rows):
            cy = y0 + i * row_h + row_h / 2
            n_yes = sum(1 for s in items if s["pq"])
            n = len(items)
            svg.text(plot_x - 10, cy + 4.5, label, 12.5, th["t1"], "end")
            x_yes = plot_x + scale(n_yes) * plot_w
            x_all = plot_x + scale(n) * plot_w
            if n_yes == n:
                svg.bar(plot_x, x_yes, cy - bar_h / 2, bar_h, th["pq"])
            else:
                if n_yes:
                    svg.rect(plot_x, cy - bar_h / 2, max(x_yes - plot_x - 2, 0.6), bar_h, th["pq"])
                svg.bar(x_yes if n_yes else plot_x, x_all, cy - bar_h / 2, bar_h, th["classical"])
            svg.text(x_all + 6, cy + 4.5, f"{n_yes} / {n}", 12, th["t1"])
        bottoms.append(bottom)
    y = max(bottoms) + 42
    cdn = [s for s in sites if s["provider"] in CDNS]
    note = (f"Support follows the hosting provider: {sum(s['pq'] for s in cdn)} of {len(cdn)} CDN-hosted sites negotiate it, "
            f"{sum(s['pq'] for s in sites if s['provider'].startswith('Own servers'))} of "
            f"{sum(1 for s in sites if s['provider'].startswith('Own servers'))} self-hosted ones do.")
    svg.text(24, y, note, 12, th["t2"])
    ready = sum(bool(s.get("pq1024")) for s in sites)
    svg.text(24, y + 18, f"Offered only ML-KEM-1024, alone or paired with P-384: {ready or 'none'} of the {len(sites)} sites accepted.", 12, th["t2"])
    return svg.render(y + 36, "Australian websites negotiating hybrid ML-KEM, by sector and hosting provider")


def fmt_qubits(n: float) -> str:
    if n >= 1e6:
        return f"{n / 1e6:g}M"
    if n >= 1000:
        return f"{round(n / 1000)}K"
    return str(int(n))


def chart_threat(th: dict, d: dict) -> str:
    """Physical qubits needed to break RSA-2048 / ECC-256 by year of estimate (docs/data/threat.json)."""
    svg = Svg(th)
    svg.text(24, 34, "The estimates keep falling: physical qubits needed to break today's public-key cryptography", 16, weight="650")
    svg.text(24, 54, "Published resource estimates (log scale) against today's largest error-correction experiments", 13, th["t2"])
    # legend: filled circle RSA, diamond ECC, hollow = reported, band = today
    x = 24
    svg.add(f'<circle cx="{x + 6}" cy="75" r="5" fill="{th["classical"]}"/>'); svg.text(x + 16, 79.5, "RSA-2048", 12, th["t2"]); x += 16 + text_width("RSA-2048", 12) + 22
    svg.add(f'<path d="M{x + 6} 69 L{x + 12} 75 L{x + 6} 81 L{x} 75 Z" fill="{th["classical"]}"/>'); svg.text(x + 18, 79.5, "256-bit elliptic curve", 12, th["t2"]); x += 18 + text_width("256-bit elliptic curve", 12) + 22
    svg.add(f'<circle cx="{x + 6}" cy="75" r="5" fill="{th["bg"]}" stroke="{th["classical"]}" stroke-width="2"/>'); svg.text(x + 16, 79.5, "Reported, not yet published", 12, th["t2"])
    left, right, top, h = 70, 40, 100, 300
    plot_w = W - left - right
    yr0, yr1 = 2018.5, 2028.6  # extra room on the right for labels
    lo, hi = 1, 8
    X = lambda yr: left + (yr - yr0) / (yr1 - yr0) * plot_w  # noqa: E731
    Y = lambda q: top + (1 - (math.log10(q) - lo) / (hi - lo)) * h  # noqa: E731
    for p_ in range(lo, hi + 1):
        y = Y(10 ** p_)
        svg.line(left, y, W - right, y, th["axis"] if p_ == lo else th["grid"])
        svg.text(left - 8, y + 4, fmt_qubits(10 ** p_), 11, th["t2"], "end")
    for yr in range(2019, 2028):
        svg.text(X(yr), top + h + 18, str(yr), 11, th["t2"], "middle")
    t = d["today"]
    svg.rect(left, Y(t["max"]), plot_w, max(2, Y(t["min"]) - Y(t["max"])), th["grid"])
    svg.text(left + 8, Y(t["max"]) - 6, f"{t['label']}: {t['min']}-{t['max']} qubits (Google Willow, Quantinuum Helios, Harvard/MIT/QuEra)", 11, th["t2"])
    est = d["estimates"]
    rsa = sorted([e for e in est if e["target"] == "RSA-2048" and not e.get("reported")], key=lambda e: e["year"])
    pts = " ".join(f"{X(e['year']):.1f},{Y(e['qubits']):.1f}" for e in rsa)
    svg.add(f'<polyline points="{pts}" fill="none" stroke="{th["classical"]}" stroke-width="1.5" opacity="0.45"/>')
    short = {"about 8 hours": "8 h", "under a week": "<1 week", "minutes": "minutes", "about 3.7 days (expected)": "3.7 days"}
    for e in est:
        cx, cy = X(e["year"]), Y(e["qubits"])
        fill = th["bg"] if e.get("reported") else th["classical"]
        stroke = f' stroke="{th["classical"]}" stroke-width="2"' if e.get("reported") else ""
        if e["target"] == "RSA-2048":
            svg.add(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="6" fill="{fill}"{stroke}/>')
        else:
            svg.add(f'<path d="M{cx:.1f} {cy - 7.5:.1f} L{cx + 7.5:.1f} {cy:.1f} L{cx:.1f} {cy + 7.5:.1f} L{cx - 7.5:.1f} {cy:.1f} Z" fill="{fill}"{stroke}/>')
        sign = {"under": "<", "about": "~"}.get(e.get("bound"), "")
        rt = short.get(e["runtime"], "")
        who = e["who"].split(",")[0].replace(" (Google)", "").replace(" (Sydney)", "")
        line1 = f"{sign}{fmt_qubits(e['qubits'])}{' · ' + rt if rt else ''}"
        line2 = f"{who} {e['date'][:4]}{' (reported)' if e.get('reported') else ''}"
        right_side = e.get("label_side") != "left"
        lx, anchor_ = (cx + 12, "start") if right_side else (cx - 12, "end")
        svg.text(lx, cy + 1, line1, 12, th["t1"], anchor_, weight="600")
        svg.text(lx, cy + 15, line2, 11, th["t2"], anchor_)
    y = top + h + 44
    sv = d["survey"]
    svg.text(24, y, f"Experts surveyed by the Global Risk Institute (published {sv['published']}): {sv['within_10_years']} likely within 10 years, {sv['within_15_years']} within 15.", 12, th["t2"])
    svg.text(24, y + 18, "All estimates assume a 0.1% error rate and a 1-microsecond error-correction cycle. Sources: docs/data/threat.json.", 11, th["t2"])
    return svg.render(y + 34, "Estimated physical qubits needed to break RSA-2048 and 256-bit elliptic curves, by year")


def main() -> None:
    res = json.loads((DATA / "results.json").read_text(encoding="utf-8"))
    tls_path = DATA / "tls.json"
    tls = json.loads(tls_path.read_text(encoding="utf-8")) if tls_path.exists() else None
    au_path = DATA / "au-scan.json"
    au = json.loads(au_path.read_text(encoding="utf-8")) if au_path.exists() else None
    threat_path = DATA / "threat.json"
    threat = json.loads(threat_path.read_text(encoding="utf-8")) if threat_path.exists() else None
    OUT.mkdir(parents=True, exist_ok=True)
    charts = {"squares": chart_squares, "sizes": chart_sizes, "speed": chart_speed, "anatomy": chart_anatomy}
    for mode, th in THEMES.items():
        for name, fn in charts.items():
            (OUT / f"{name}-{mode}.svg").write_text(fn(th, res), encoding="utf-8")
        if tls:
            (OUT / f"handshake-{mode}.svg").write_text(chart_handshake(th, tls), encoding="utf-8")
        if au:
            (OUT / f"australia-{mode}.svg").write_text(chart_australia(th, au), encoding="utf-8")
        if threat:
            (OUT / f"threat-{mode}.svg").write_text(chart_threat(th, threat), encoding="utf-8")
    print(f"wrote {len(list(OUT.glob('*.svg')))} SVG files to {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
