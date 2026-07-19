# Generates profile.svg — neofetch-style profile card (skull ASCII + info panel).
# Run: python gen_profile_svg.py   (writes profile.svg next to this file)
import html
import io
import os

SKULL = [
    '                 uuuuuuu',
    '             uu$$$$$$$$$$$uu',
    '          uu$$$$$$$$$$$$$$$$$uu',
    '         u$$$$$$$$$$$$$$$$$$$$$u',
    '        u$$$$$$$$$$$$$$$$$$$$$$$u',
    '       u$$$$$$$$$$$$$$$$$$$$$$$$$u',
    '       u$$$$$$$$$$$$$$$$$$$$$$$$$u',
    '       u$$$$$$"   "$$$"   "$$$$$$u',
    '       "$$$$"      u$u       $$$$"',
    '        $$$u       u$u       u$$$',
    '        $$$u      u$$$u      u$$$',
    '         "$$$$uu$$$   $$$uu$$$$"',
    '          "$$$$$$$"   "$$$$$$$"',
    '            u$$$$$$$u$$$$$$$u',
    '             u$"$"$"$"$"$"$u',
    '  uuu        $$u$ $ $ $ $u$$       uuu',
    ' u$$$$        $$$$$u$u$u$$$       u$$$$',
    '  $$$$$uu      "$$$$$$$$$"     uu$$$$$$',
    'u$$$$$$$$$$$uu    """""    uuuu$$$$$$$$$$',
    '$$$$"""$$$$$$$$$$uuu   uu$$$$$$$$$"""$$$"',
    ' """      ""$$$$$$$$$$$uu ""$"""',
    '           uuuu ""$$$$$$$$$$uuu',
    '  u$$$uuu$$$$$$$$$uu ""$$$$$$$$$$$uuu$$$',
    '  $$$$$$$$$$""""           ""$$$$$$$$$$$"',
    '   "$$$$$"                      ""$$$$""',
    '     $$$"                         $$$$"',
]

PANEL_WIDTH = 58  # characters, key + dot leaders + value

# (key, value) info rows; None = blank line; ("#", title) = section header
ROWS = [
    ("@", "mr.akuma@github"),
    ("Name", "Amar"),
    ("Role", "Security Engineer & Researcher"),
    ("OS", "Windows 11, Kali Linux"),
    ("Shell", "PowerShell, Bash"),
    ("IDE", "VS Code, Claude Code"),
    None,
    ("Languages.Programming", "Python, JavaScript"),
    ("Languages.Markup", "HTML, CSS, LaTeX, YAML"),
    None,
    ("Focus.Security", "AI Red Teaming, LLM Security"),
    ("Focus.Engineering", "Threat Modeling, SAST Tooling"),
    ("Focus.Research", "Agent Security, Prompt Injection"),
    None,
    ("#", "Contact"),
    ("Email", "mr.akuma007@gmail.com"),
    ("GitHub", "Mr-Akuma"),
    None,
    ("#", "GitHub Stats"),
    ("Member.Since", "April 2018"),
    ("Repos", "32 public"),
    ("Live.Stats", "auto-updating cards below"),
]

BG = "#0d1117"
BORDER = "#30363d"
C_SKULL = "#c9d1d9"
C_KEY = "#ffa657"
C_VAL = "#e6edf3"
C_DIM = "#484f58"
C_HEAD = "#e6edf3"

FONT = 'font-family="\'Cascadia Code\', \'Fira Code\', Consolas, Menlo, monospace"'
FS = 13          # font size
LH = 17          # line height
CW = 7.8         # approx monospace char advance at 13px


def esc(text):
    # NBSP keeps alignment: renderers collapse runs of ordinary spaces even
    # with xml:space="preserve" set only on an ancestor group.
    return html.escape(text).replace(" ", " ")


def tspan(text, color, bold=False):
    w = ' font-weight="bold"' if bold else ""
    return f'<tspan fill="{color}"{w}>{esc(text)}</tspan>'


def panel_line(row):
    if row is None:
        return ""
    key, val = row
    if key == "@":
        dashes = "─" * (PANEL_WIDTH - len(val) - 1)
        return tspan(val, C_HEAD, bold=True) + tspan(" " + dashes, C_DIM)
    if key == "#":
        dashes = "─" * (PANEL_WIDTH - len(val) - 3)
        return tspan("- " + val + " ", C_HEAD, bold=True) + tspan(dashes, C_DIM)
    body = f". {key}: "
    ndots = PANEL_WIDTH - len(body) - len(val) - 2
    dots = "." * max(ndots, 2)
    return (
        tspan(". ", C_DIM)
        + tspan(key + ":", C_KEY)
        + tspan(" " + dots + " ", C_DIM)
        + tspan(val, C_VAL)
    )


def main():
    pad_top = 34
    skull_x = 28
    panel_x = skull_x + int(44 * CW) + 24
    width = panel_x + int(PANEL_WIDTH * CW) + 28
    height = pad_top + max(len(SKULL), len(ROWS)) * LH + 26

    out = io.StringIO()
    out.write(
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}">\n'
    )
    out.write(
        f'<rect x="0.5" y="0.5" width="{width - 1}" height="{height - 1}" rx="8" '
        f'fill="{BG}" stroke="{BORDER}"/>\n'
    )
    out.write(f'<g {FONT} font-size="{FS}" xml:space="preserve">\n')

    for i, line in enumerate(SKULL):
        y = pad_top + i * LH
        out.write(
            f'<text x="{skull_x}" y="{y}" fill="{C_SKULL}">{esc(line)}</text>\n'
        )

    for i, row in enumerate(ROWS):
        y = pad_top + i * LH
        content = panel_line(row)
        if content:
            out.write(f'<text x="{panel_x}" y="{y}">{content}</text>\n')

    out.write("</g>\n</svg>\n")

    dest = os.path.join(os.path.dirname(os.path.abspath(__file__)), "profile.svg")
    with open(dest, "w", encoding="utf-8", newline="\n") as f:
        f.write(out.getvalue())
    print(f"wrote {dest} ({width}x{height})")


if __name__ == "__main__":
    main()
