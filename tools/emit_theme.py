#!/usr/bin/env python3
"""emit_theme.py — generate platform theme artifacts from theme.json.

theme.json (repo root) is the single source of truth for the Pulse design
language. This tool never touches the sibling repos; it writes ready-to-
paste artifacts into build/ so a human can adopt them:

  report   human-readable token/threshold dump (theme-report.txt)
  css      GTK3 CSS for the Linux GUI (pulse-dark.css, pulse-light.css)
  swift    PulsePalette dark/light blocks for pulse-ios AppTheme.swift
  slint    pal-* properties + StatCard accents for pulse-win app.slint

Usage:
  python3 tools/emit_theme.py [--format report|css|swift|slint|all]
                              [--out DIR] [--theme PATH]
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)

PAL_TO_SLINT = [
    ("background", "pal-bg"),
    ("card", "pal-card"),
    ("primaryText", "pal-text"),
    ("secondaryText", "pal-text-2"),
    ("warning", "pal-warn"),
]

CARD_TO_SLINT = [
    ("cpuAccent", "CPU"),
    ("gpuAccent", "GPU"),
    ("memoryAccent", "Memory"),
    ("diskAccent", "Disk"),
    ("networkAccent", "Network"),
]


def hex_to_floats(h):
    h = h.lstrip("#")
    r, g, b = (int(h[i:i + 2], 16) for i in (0, 2, 4))
    return r / 255.0, g / 255.0, b / 255.0


def fmt_float(v):
    s = ("%.3f" % v).rstrip("0")
    return s if "." in s else s + ".0"


# ---------------------------------------------------------------- report

def emit_report(spec, out_path):
    lines = []
    lines.append("Pulse theme spec: theme.json")
    lines.append("")
    lines.append("%-16s %-10s %-10s" % ("TOKEN", "DARK", "LIGHT"))
    lines.append("-" * 38)
    dark = spec["schemes"]["dark"]
    light = spec["schemes"]["light"]
    for tok in dark:
        lines.append("%-16s %-10s %-10s" % (tok, dark[tok],
                                            light.get(tok, "-")))
    lines.append("")
    for key in ("usage", "temperature"):
        lines.append("thresholds.%s:" % key)
        for step in spec["thresholds"].get(key, []):
            lines.append("  < %-4s -> %s" % (step.get("max"), step.get("token", "")))
        lines.append("  else -> %s" % spec["thresholds"].get(key + "Default", "danger"))
        lines.append("")
    text = "\n".join(lines)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(text + "\n")
    return text


# ---------------------------------------------------------------- css

def emit_css(spec, theme_path, out_dir):
    gui_dir = os.path.join(REPO, "gui")
    sys.path.insert(0, gui_dir)
    try:
        import pulse_core as core
        from pulse_ui import build_css
    except ImportError as exc:
        print("css format skipped (cannot import pulse_ui.build_css: %s)" % exc)
        return []
    theme = core.Theme.load(theme_path)
    written = []
    for scheme in ("dark", "light"):
        path = os.path.join(out_dir, "pulse-%s.css" % scheme)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("/* Generated from theme.json — do not edit by hand. */\n")
            fh.write(build_css(theme, scheme))
        written.append(path)
    return written


# ---------------------------------------------------------------- swift

def emit_swift(spec, out_path):
    def block(scheme):
        pal = spec["schemes"][scheme]
        rows = []
        for tok, value in pal.items():
            if value == "#000000":
                rows.append("        %s: Color.black," % tok)
            elif value == "#FFFFFF":
                rows.append("        %s: Color.white," % tok)
            else:
                r, g, b = hex_to_floats(value)
                rows.append("        %s: Color(red: %s, green: %s, blue: %s),"
                            % (tok, fmt_float(r), fmt_float(g), fmt_float(b)))
        return "    static let %s = PulsePalette(\n%s\n    )" % (
            scheme, "\n".join(rows).rstrip(","))

    text = ("// Generated from theme.json by tools/emit_theme.py — do not edit.\n"
            "// Replace the `static let dark` / `static let light` blocks in\n"
            "// pulse-ios/Pulse/Models/AppTheme.swift with these.\n\n"
            + block("dark") + "\n\n" + block("light") + "\n")
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return out_path


# ---------------------------------------------------------------- slint

def emit_slint(spec, out_path):
    dark = spec["schemes"]["dark"]
    light = spec["schemes"]["light"]
    lines = ["// Generated from theme.json by tools/emit_theme.py — do not edit.",
             "// Replace the pal-* properties (and StatCard accents) in",
             "// pulse-win/ui/app.slint with these.", ""]
    for tok, prop in PAL_TO_SLINT:
        lines.append("    property <color> %s: root.light-theme ? %s : %s;"
                     % (prop, light.get(tok, "#FFFFFF"), dark.get(tok, "#000000")))
    lines.append("")
    lines.append("    // StatCard accents:")
    for tok, title in CARD_TO_SLINT:
        lines.append("    // %s: root.light-theme ? %s : %s;"
                     % (title, light.get(tok, "#FFFFFF"), dark.get(tok, "#000000")))
    lines.append("")
    lines.append("    // conn-color success/danger:")
    lines.append("    // success: light %s / dark %s"
                 % (light.get("success", "-"), dark.get("success", "-")))
    lines.append("    // danger:  light %s / dark %s"
                 % (light.get("danger", "-"), dark.get("danger", "-")))
    text = "\n".join(lines) + "\n"
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return out_path


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--theme", default=os.path.join(REPO, "theme.json"))
    ap.add_argument("--out", default=os.path.join(REPO, "build"))
    ap.add_argument("--format", default="all",
                    choices=("report", "css", "swift", "slint", "all"))
    args = ap.parse_args()

    with open(args.theme, encoding="utf-8") as fh:
        spec = json.load(fh)
    os.makedirs(args.out, exist_ok=True)

    formats = ("report", "css", "swift", "slint") if args.format == "all" \
        else (args.format,)
    for fmt in formats:
        if fmt == "report":
            path = os.path.join(args.out, "theme-report.txt")
            emit_report(spec, path)
            print("report ->", path)
        elif fmt == "css":
            for path in emit_css(spec, args.theme, args.out):
                print("css    ->", path)
        elif fmt == "swift":
            path = os.path.join(args.out, "PulseTheme.generated.swift")
            emit_swift(spec, path)
            print("swift  ->", path)
        elif fmt == "slint":
            path = os.path.join(args.out, "pulse-theme.generated.slint")
            emit_slint(spec, path)
            print("slint  ->", path)


if __name__ == "__main__":
    main()
