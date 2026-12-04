"""Renders the charts of the README as HTML with inline SVG.

Every number is typed here once and drawn deterministically.

    python3 tool/build_charts.py

writes <name>-dark.html into doc/images. Turn each one into a PNG with a
headless browser, 1600 x 900 at scale factor 2, for example:

    chrome --headless=new --hide-scrollbars --force-device-scale-factor=2 \\
        --window-size=1600,900 --screenshot=doc/images/speed-dark.png \\
        doc/images/speed-dark.html

The HTML files are intermediate and are not committed.
"""

import math
import os
from html import escape

OUT = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "doc", "images"
)
W, H = 1600, 900
LEFT, RIGHT = 64, 1536

THEMES = {
    "dark": {
        "surface": "#191919",
        "text": "#efefef",
        "muted": "#9c9c9c",
        "grid": "#343434",
        "tile": "#242424",
        "band": "#338ced",
        "s1": "#338ced",
        "s2": "#e76624",
        "s3": "#00a888",
    },
}

SANS = "Inter, 'SF Pro Text', -apple-system, 'Helvetica Neue', Arial, sans-serif"
MONO = "'JetBrains Mono', 'SF Mono', Menlo, monospace"

MACHINE = "Apple M2 Max · macOS 27.2.1 · Dart 3.12.0, compiled ahead of time · 2026-12-04"
RUNNERS = "GitHub Actions shared x64 runners · Dart 3.14.2, compiled ahead of time · 2026-12-04"

# The code the numbers were measured on. A release sets this to its version.
VERSION = "purepq main after 0.1.0-dev.1"
SOURCE = "github.com/EduardoYamauchi/purepq"


def text(x, y, content, size=15, fill="text", weight=400, anchor="start", mono=False):
    family = MONO if mono else SANS
    return (
        f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" font-weight="{weight}" '
        f'fill="var(--{fill})" text-anchor="{anchor}" font-family="{family}">'
        f"{escape(content)}</text>"
    )


def frame(title, subtitle, body, footer_left, footer_right=SOURCE):
    parts = [
        text(LEFT, 84, title, 34, weight=700),
        text(LEFT, 120, subtitle, 18, fill="muted"),
        text(RIGHT, 84, VERSION, 16, fill="muted", anchor="end", mono=True),
        body,
        f'<line x1="{LEFT}" y1="846" x2="{RIGHT}" y2="846" stroke="var(--grid)" stroke-width="1"/>',
        text(LEFT, 874, footer_left, 13.5, fill="muted"),
        text(RIGHT, 874, footer_right, 13.5, fill="muted", anchor="end", mono=True),
    ]
    return "\n".join(parts)


def page(theme, svg):
    variables = "".join(f"--{k}:{v};" for k, v in THEMES[theme].items())
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><style>
html,body{{margin:0;background:{THEMES[theme]['surface']};}}
svg{{display:block;{variables}font-variant-numeric:tabular-nums;}}
</style></head><body>
<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">
<rect width="{W}" height="{H}" fill="var(--surface)"/>
{svg}
</svg></body></html>"""


def legend(items, y=160):
    out, x = [], LEFT
    for color, label in items:
        out.append(f'<circle cx="{x + 7}" cy="{y - 5}" r="7" fill="var(--{color})"/>')
        out.append(text(x + 22, y, label, 15))
        x += 22 + len(label) * 7.9 + 34
    return "\n".join(out)


def axis(x0, x1, lo, hi, ticks, y_top, y_bottom, fmt, log):
    """Vertical grid lines with tick labels. Returns the scale and the SVG."""
    if log:
        span = math.log10(hi) - math.log10(lo)

        def scale(value):
            return x0 + (math.log10(value) - math.log10(lo)) / span * (x1 - x0)
    else:

        def scale(value):
            return x0 + (value - lo) / (hi - lo) * (x1 - x0)

    out = []
    for tick in ticks:
        x = scale(tick)
        out.append(
            f'<line x1="{x:.1f}" y1="{y_top}" x2="{x:.1f}" y2="{y_bottom}" '
            f'stroke="var(--grid)" stroke-width="1"/>'
        )
        out.append(text(x, y_bottom + 22, fmt(tick), 13.5, fill="muted", anchor="middle"))
    return scale, "\n".join(out)


def rows(groups, scale, y_top, row_h, gap, label_x, value_fmt, bars=False):
    """groups: [(group name, [(label, color, value, low, high)])].

    Draws a dot with an optional range, or a bar from the left edge of the
    scale when [bars] is set.
    """
    out, y = [], y_top
    for name, items in groups:
        middle = y + row_h * len(items) / 2
        out.append(text(LEFT, middle + 5, name, 16, weight=650))
        for label, color, value, low, high in items:
            cy = y + row_h / 2
            out.append(text(label_x, cy + 5, label, 14.5, fill="muted", anchor="end"))
            cx = scale(value)
            end = cx
            if bars:
                x0, half, r = scale(0), 7, 4
                out.append(
                    f'<path d="M{x0:.1f} {cy - half} H{cx - r:.1f} '
                    f"Q{cx:.1f} {cy - half} {cx:.1f} {cy - half + r} V{cy + half - r} "
                    f'Q{cx:.1f} {cy + half} {cx - r:.1f} {cy + half} H{x0:.1f} Z" '
                    f'fill="var(--{color})"/>'
                )
            else:
                if low is not None:
                    xl, xh = scale(low), scale(high)
                    out.append(
                        f'<line x1="{xl:.1f}" y1="{cy}" x2="{xh:.1f}" y2="{cy}" '
                        f'stroke="var(--{color})" stroke-width="2"/>'
                    )
                    for x in (xl, xh):
                        out.append(
                            f'<line x1="{x:.1f}" y1="{cy - 6}" x2="{x:.1f}" y2="{cy + 6}" '
                            f'stroke="var(--{color})" stroke-width="2"/>'
                        )
                    end = max(cx, xh)
                out.append(
                    f'<circle cx="{cx:.1f}" cy="{cy}" r="7" fill="var(--{color})" '
                    f'stroke="var(--surface)" stroke-width="2"/>'
                )
            out.append(text(end + 14, cy + 5, value_fmt(value), 14.5, weight=600))
            y += row_h
        y += gap
    return "\n".join(out)


LEVELS = [
    ("s1", "ML-KEM-512, ML-DSA-44"),
    ("s2", "ML-KEM-768, ML-DSA-65"),
    ("s3", "ML-KEM-1024, ML-DSA-87"),
    ("muted", "hybrid with ECDH on P-384"),
]

# --------------------------------------------------------------------------
# 1. Speed. Milliseconds: median, 5th percentile, 95th percentile, from
# `tool/benchmark.dart --json`.

SPEED = [
    ("ML-KEM key generation", [
        ("ML-KEM-512", "s1", 0.195, 0.194, 0.200),
        ("ML-KEM-768", "s2", 0.306, 0.305, 0.313),
        ("ML-KEM-1024", "s3", 0.482, 0.481, 0.495),
    ]),
    ("ML-KEM encapsulate", [
        ("ML-KEM-512", "s1", 0.193, 0.193, 0.197),
        ("ML-KEM-768", "s2", 0.317, 0.317, 0.325),
        ("ML-KEM-1024", "s3", 0.493, 0.493, 0.517),
    ]),
    ("ML-KEM decapsulate", [
        ("ML-KEM-512", "s1", 0.241, 0.241, 0.248),
        ("ML-KEM-768", "s2", 0.388, 0.388, 0.400),
        ("ML-KEM-1024", "s3", 0.588, 0.587, 0.606),
    ]),
    ("ML-DSA key generation", [
        ("ML-DSA-44", "s1", 0.716, 0.700, 0.733),
        ("ML-DSA-65", "s2", 1.285, 1.281, 1.304),
        ("ML-DSA-87", "s3", 2.163, 2.137, 2.238),
    ]),
    ("ML-DSA sign", [
        ("ML-DSA-44", "s1", 1.544, 0.968, 3.978),
        ("ML-DSA-65", "s2", 2.512, 1.526, 6.322),
        ("ML-DSA-87", "s3", 3.489, 2.526, 7.063),
    ]),
    ("ML-DSA verify", [
        ("ML-DSA-44", "s1", 0.759, 0.758, 0.773),
        ("ML-DSA-65", "s2", 1.264, 1.261, 1.283),
        ("ML-DSA-87", "s3", 2.165, 2.160, 2.245),
    ]),
    ("SecP384r1MLKEM1024", [
        ("client key share", "muted", 5.361, 5.345, 5.414),
        ("server response", "muted", 10.228, 10.219, 10.321),
        ("client finish", "muted", 5.382, 5.375, 5.414),
    ]),
]


def ms(value):
    if value >= 10:
        return f"{value:.1f} ms"
    return f"{value:.2f} ms"


def speed():
    top, row_h, gap = 190, 25, 12
    bottom = top + 21 * row_h + 6 * gap
    scale, grid = axis(
        560, 1400, 0.1, 30, [0.1, 0.3, 1, 3, 10, 30], top - 8, bottom + 8,
        lambda t: f"{t:g} ms", log=True,
    )
    body = rows(SPEED, scale, top, row_h, gap, 540, ms)
    note = text(RIGHT, 160, "dot: median · bar: 5th to 95th percentile · log scale · lower is better", 14, fill="muted", anchor="end")
    return frame(
        "Time per operation",
        "Every parameter set on one machine. The highest level costs 2.3 to 3 times the lowest. Signing time varies by design.",
        "\n".join([legend(LEVELS), note, grid, body]),
        MACHINE + " · tool/benchmark.dart · each operation timed call by call for about 1 s",
    )


# --------------------------------------------------------------------------
# 2. Sizes, in bytes. What crosses the wire: public keys, ciphertexts,
# signatures and the two shares of the hybrid.

SIZES = [
    ("ML-KEM encapsulation key", [
        ("ML-KEM-512", "s1", 800, None, None),
        ("ML-KEM-768", "s2", 1184, None, None),
        ("ML-KEM-1024", "s3", 1568, None, None),
    ]),
    ("ML-KEM ciphertext", [
        ("ML-KEM-512", "s1", 768, None, None),
        ("ML-KEM-768", "s2", 1088, None, None),
        ("ML-KEM-1024", "s3", 1568, None, None),
    ]),
    ("ML-DSA public key", [
        ("ML-DSA-44", "s1", 1312, None, None),
        ("ML-DSA-65", "s2", 1952, None, None),
        ("ML-DSA-87", "s3", 2592, None, None),
    ]),
    ("ML-DSA signature", [
        ("ML-DSA-44", "s1", 2420, None, None),
        ("ML-DSA-65", "s2", 3309, None, None),
        ("ML-DSA-87", "s3", 4627, None, None),
    ]),
    ("SecP384r1MLKEM1024", [
        ("client share, 97 + 1,568", "muted", 1665, None, None),
        ("server share, 97 + 1,568", "muted", 1665, None, None),
    ]),
]


def sizes():
    top, row_h, gap = 196, 36, 26
    bottom = top + 14 * row_h + 4 * gap
    scale, grid = axis(
        600, 1400, 0, 5000, [0, 1000, 2000, 3000, 4000, 5000], top - 8, bottom + 8,
        lambda t: f"{t:,}", log=False,
    )
    body = rows(SIZES, scale, top, row_h, gap, 580, lambda v: f"{v:,} bytes", bars=True)
    note = text(RIGHT, 160, "bytes · linear scale from zero · smaller is better", 14, fill="muted", anchor="end")
    return frame(
        "Bytes on the wire",
        "Public keys, ciphertexts and signatures of every parameter set. The highest level is about twice the size of the lowest.",
        "\n".join([legend(LEVELS), note, grid, body]),
        "Sizes from table 3 of FIPS 203 and table 2 of FIPS 204. A hybrid share is an uncompressed P-384 point followed by the ML-KEM-1024 part.",
    )


# --------------------------------------------------------------------------
# 3. Timing check. t of the eight CI runs after the change to masks, taken
# from the logs of the timing job. A row that groups several cases lists
# the eight runs of each one after the other.

TIMING = [
    ("ML-KEM decapsulate, each parameter set", "valid against tampered ciphertext", "secret", [
        0.95, -0.48, -0.44, 0.47, -0.17, 0.26, 0.87, 0.32,
        0.66, -1.14, 1.46, -0.43, -0.22, -0.17, -0.12, 0.42,
        0.41, 0.07, -0.06, -0.81, 2.03, 1.34, 2.22, 1.46,
    ]),
    ("ML-KEM decryption, each parameter set", "one fixed key against random keys", "secret", [
        -1.80, -1.97, 1.19, 0.91, -2.94, -0.95, -0.94, -3.56,
        0.40, 1.17, -1.34, 0.99, -0.61, -1.09, 0.07, -0.63,
        -0.55, -0.77, -2.38, -0.30, 1.13, -1.44, -0.26, -0.01,
    ]),
    ("ML-KEM encryption, each parameter set", "one fixed message and randomness against random ones", "secret", [
        -1.67, 1.46, 1.08, -0.38, 1.87, 0.64, -0.73, -0.06,
        -0.05, 0.24, -0.12, 1.69, 1.88, 0.89, 0.01, 2.33,
        0.85, 0.79, 0.71, 0.78, 0.23, 2.00, -0.26, -1.29,
    ]),
    ("ML-KEM reduction modulo q", "zero against random", "reduction", [
        1.21, -0.42, 0.44, 1.13, 0.95, -0.20, 1.84, 0.97,
    ]),
    ("ML-KEM forward NTT", "small against uniform coefficients", "secret", [
        0.79, -2.11, -1.70, -0.83, -0.13, 1.04, 0.23, -0.08,
    ]),
    ("ML-DSA reduction and forward NTT", "zero or small against random", "secret", [
        1.57, 1.63, -0.20, 1.65, 1.54, -0.63, -0.45, 1.30,
        -0.85, -1.05, 0.21, -0.44, 0.18, -1.57, -0.10, -2.19,
    ]),
    ("ML-DSA high and low bits, each parameter set", "zero against random residues", "secret", [
        0.97, 0.96, -0.73, 1.95, -1.10, -0.49, -0.67, 1.25,
        -0.69, 0.13, -1.59, -1.15, -0.57, 0.00, 0.37, 0.05,
        -0.25, 1.35, 0.03, 3.18, 1.61, 0.26, 0.67, 0.77,
    ]),
    ("P-384 field multiplication and squaring", "zero against random elements", "flagged", [
        1.98, 38.12, 0.21, -0.99, -0.52, -2.36, 6.58, 1.90,
    ]),
    ("P-384 field addition and subtraction", "zero against random elements", "secret", [
        1.39, 1.14, -1.82, -0.76, -1.51, -1.04, 2.87, 3.25,
    ]),
    ("P-384 ECDH shared secret", "one fixed key, and the key 1, against random keys", "secret", [
        -2.21, 1.05, -1.41, -1.47, -0.68, 0.80, -1.98, 0.67,
        -0.97, -0.43, 0.16, -0.29, -0.69, -3.03, -0.94, 0.04,
    ]),
    ("P-384 private key range check", "first byte against last byte different from n", "secret", [
        -0.40, 1.19, -1.09, -0.38, -1.14, 0.54, 1.62, -0.63,
    ]),
    ("Comparison of byte strings", "first byte wrong against last byte wrong", "secret", [
        -2.57, -1.73, -0.97, -1.00, -2.18, -1.57, -0.31, 0.59,
    ]),
    ("Four cases on public data", "ML-KEM encapsulate, and the outcome of a comparison", "public", [
        -11.53, -15.59, -5.17, -12.01, -5.58, -12.02, -6.92, -7.40,
        -28.67, -26.21, 44.51, -20.32, -20.67, -20.75, -20.71, -20.83,
        -36.61, -37.67, 27.64, -50.12, -32.22, -36.90, -31.70, -35.69,
        286.46, -1.50, 10.01, 9.37, -54.61, -12.16, 0.69, -34.17,
    ]),
    ("Control: comparison with early exit", "same classes as the comparison above", "control", [
        -1224.70, -20103.33, -12162.24, -12853.30, -7848.65, -2030.92, -14218.32, -9450.47,
    ]),
]

FLOOR = 0.01


def timing():
    top, row_h = 196, 42
    bottom = top + len(TIMING) * row_h
    scale, grid = axis(
        520, 1150, FLOOR, 100000, [0.01, 0.1, 1, 10, 100, 1000, 10000, 100000],
        top - 8, bottom + 8, lambda t: "0.01 or less" if t == FLOOR else f"{t:,g}",
        log=True,
    )
    out = []
    x_threshold = scale(4.5)
    out.append(
        f'<rect x="{scale(FLOOR):.1f}" y="{top - 8}" width="{x_threshold - scale(FLOOR):.1f}" '
        f'height="{bottom - top + 16}" fill="var(--band)" opacity="0.08"/>'
    )
    out.append(grid)
    out.append(
        f'<line x1="{x_threshold:.1f}" y1="{top - 8}" x2="{x_threshold:.1f}" y2="{bottom + 8}" '
        f'stroke="var(--text)" stroke-width="1.5" stroke-dasharray="5 4"/>'
    )
    out.append(text(x_threshold + 8, top + 6, "threshold |t| = 4.5", 13.5))
    out.append(text(scale(FLOOR) + 10, top + 6, "classes cannot be told apart", 13.5, fill="muted"))
    y = top
    for name, classes, kind, values in TIMING:
        cy = y + row_h / 2
        out.append(text(LEFT, cy - 2, name, 15.5, weight=650))
        out.append(text(LEFT, cy + 16, classes, 13, fill="muted"))
        color = {"secret": "s1", "reduction": "s1", "flagged": "s1", "public": "s3", "control": "s2"}[kind]
        magnitudes = [abs(value) for value in values]
        for value in magnitudes:
            out.append(
                f'<circle cx="{scale(max(value, FLOOR)):.1f}" cy="{cy}" r="6.5" fill="var(--{color})" '
                f'fill-opacity="0.8" stroke="var(--surface)" stroke-width="1.5"/>'
            )
        worst = max(magnitudes)
        flagged = sum(1 for value in magnitudes if value >= 4.5)
        verdict = {
            "secret": f"max |t| {worst:.2f} · no difference found",
            "reduction": f"max |t| {worst:.2f} · flagged once on the M2 · open",
            "flagged": f"max |t| {worst:.2f} · flagged in {flagged} of 8 runs · open",
            "public": f"max |t| {worst:.0f} · no secret involved",
            "control": f"max |t| {worst:,.0f} · flagged, as it must be",
        }[kind]
        weight = 600 if kind in ("control", "flagged", "reduction") else 400
        out.append(text(1180, cy + 5, verdict, 14, weight=weight))
        y += row_h
    key = legend([
        ("s1", "classes differ only in secret data"),
        ("s3", "classes differ in public data"),
        ("s2", "control with a real leak"),
    ])
    note = text(RIGHT, 160, "each dot is one run of one case · |t| of Welch's t-test · log scale", 14, fill="muted", anchor="end")
    return frame(
        "Does the running time depend on a secret?",
        "A statistical timing test in the style of dudect. Eight CI runs of 22 secret-dependent cases, four cases on public data and one control.",
        "\n".join([key, note] + out),
        RUNNERS + " · tool/timing_check.dart · evidence, not proof",
    )


# --------------------------------------------------------------------------
# 4. Evidence card.

TILES = [
    ("720", "NIST ACVP cases pass"),
    ("2,863", "Wycheproof cases pass"),
    ("99.9%", "line coverage, CI fails below 99%"),
    ("0", "runtime dependencies"),
]

CHECKED = [
    "ML-KEM and ML-DSA in all six parameter sets, one code path each",
    "Same tests on the Dart VM, JavaScript and WebAssembly",
    "OpenSSL 3.6 agrees on every parameter set and on the hybrid",
    "ECDH on P-384: 1,580 Wycheproof runs and the RFC 5903 answer",
    "Timing measured on 22 secret-dependent operations",
    "Decoders fuzzed with 9,400 damaged inputs on every commit",
    "No division on secrets and no BigInt, enforced by tests",
]

NOT_YET = [
    "Independent review",
    "FIPS 140-3 validation",
    "A TLS handshake with the hybrid",
    "Two timing findings are open",
    "Timing in JavaScript and WebAssembly",
    "Phones, other browsers, a second maintainer",
]


def evidence():
    out = []
    tile_w, tile_gap, tile_y, tile_h = 350, 24, 164, 168
    for i, (number, label) in enumerate(TILES):
        x = LEFT + i * (tile_w + tile_gap)
        out.append(
            f'<rect x="{x}" y="{tile_y}" width="{tile_w}" height="{tile_h}" rx="10" fill="var(--tile)"/>'
        )
        out.append(text(x + 28, tile_y + 88, number, 62, weight=700))
        out.append(text(x + 28, tile_y + 130, label, 17, fill="muted"))

    col_y, step = 396, 56
    columns = [
        (LEFT, "Checked", CHECKED, True),
        (LEFT + 2 * (tile_w + tile_gap), "Not yet", NOT_YET, False),
    ]
    for x, heading, items, done in columns:
        out.append(text(x, col_y, heading, 22, weight=700))
        out.append(
            f'<line x1="{x}" y1="{col_y + 16}" x2="{x + 2 * tile_w + tile_gap - 24}" y2="{col_y + 16}" '
            f'stroke="var(--grid)" stroke-width="1"/>'
        )
        y = col_y + 56
        for item in items:
            if done:
                out.append(
                    f'<circle cx="{x + 12}" cy="{y - 6}" r="12" fill="var(--s1)"/>'
                    f'<path d="M{x + 6} {y - 6} l4.5 4.5 l8 -9" fill="none" stroke="var(--surface)" '
                    f'stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>'
                )
            else:
                out.append(
                    f'<circle cx="{x + 12}" cy="{y - 6}" r="11" fill="none" stroke="var(--muted)" '
                    f'stroke-width="2" stroke-dasharray="4 3"/>'
                )
            out.append(text(x + 40, y, item, 17.5, fill="text" if done else "muted"))
            y += step
    return frame(
        "What is verified, and what is not",
        "Post-quantum cryptography in pure Dart: ML-KEM (FIPS 203) and ML-DSA (FIPS 204), and one experimental hybrid.",
        "\n".join(out),
        "2026-12-04 · the README and doc/SECURITY_REVIEW.md hold the evidence",
    )


CHARTS = {"speed": speed, "sizes": sizes, "timing": timing, "evidence": evidence}

if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    for name, build in CHARTS.items():
        svg = build()
        for theme in THEMES:
            path = os.path.join(OUT, f"{name}-{theme}.html")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(page(theme, svg))
            print(path)
