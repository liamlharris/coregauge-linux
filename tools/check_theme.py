#!/usr/bin/env python3
"""check_theme.py — drift checker for the shared Pulse theme spec.

Compares theme.json (the single source of truth) against each platform's
theme source and reports MATCH / DRIFT / MISSING per token:

  iOS      pulse-ios/Pulse/Models/AppTheme.swift   (PulsePalette)
  Windows  pulse-win/ui/app.slint                  (pal-* + StatCard accents)
  macOS    pulse-mac/Sources/**                    (custom palettes only)
  Linux    reads theme.json at runtime, so it is always in sync by design.

Usage:
  python3 tools/check_theme.py [--root DIR] [--strict] [--json]

--root defaults to the parent directory of this repo (the folder holding
the sibling pulse-* checkouts). --strict makes the exit code 1 when any
drift is found (useful in CI). Default exit code is always 0.
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)

# ---------------------------------------------------------------- helpers

def hex6(r, g, b):
    return "#%02X%02X%02X" % (
        max(0, min(255, int(round(r)))),
        max(0, min(255, int(round(g)))),
        max(0, min(255, int(round(b)))),
    )


def rgb_from_floats(r, g, b):
    return hex6(r * 255.0, g * 255.0, b * 255.0)


def norm(h):
    h = h.strip().upper()
    if len(h) == 9 and h.startswith("#"):   # strip alpha (#RRGGBBAA)
        h = h[:7]
    return h


# ---------------------------------------------------------------- iOS

def parse_ios(path):
    """-> (dark: {token: (hex, lineno)}, light: {...}, thresholds, problems)"""
    schemes = {"dark": {}, "light": {}}
    thresholds = {"usage": [], "temperature": []}
    problems = []
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError as exc:
        return None, None, None, [str(exc)]

    current = None
    for i, line in enumerate(lines, 1):
        if "static let dark" in line:
            current = "dark"
        elif "static let light" in line:
            current = "light"
        elif current and line.strip().startswith(")"):
            current = None
        if current is None:
            continue
        m = re.search(r"(\w+):\s*Color\.black", line)
        if m:
            schemes[current][m.group(1)] = ("#000000", i)
            continue
        m = re.search(r"(\w+):\s*Color\.white", line)
        if m:
            schemes[current][m.group(1)] = ("#FFFFFF", i)
            continue
        m = re.search(
            r"(\w+):\s*Color\(red:\s*([\d.]+),\s*green:\s*([\d.]+),\s*blue:\s*([\d.]+)\)",
            line)
        if m:
            name = m.group(1)
            schemes[current][name] = (
                rgb_from_floats(float(m.group(2)), float(m.group(3)),
                                 float(m.group(4))), i)

    # thresholds: "if celsius < 55 { return palette.success }" style
    text = "\n".join(lines)
    for key, var in (("temperature", "celsius"), ("usage", "usage")):
        pat = re.compile(
            r"if\s+" + var + r"\s*<\s*(\d+)\s*\)?\s*\{?\s*return\s+palette\.(\w+)",
            re.IGNORECASE)
        for m in pat.finditer(text):
            thresholds[key].append({"max": int(m.group(1)),
                                    "token": m.group(2)})
        # the final else branch
        m = re.search(r"\}\s*else\s*\{?\s*return\s+palette\.(\w+)", text)
    return schemes["dark"], schemes["light"], thresholds, problems


# ---------------------------------------------------------------- Windows

SLINT_PAL_MAP = {
    "pal-bg": "background",
    "pal-card": "card",
    "pal-text": "primaryText",
    "pal-text-2": "secondaryText",
    "pal-warn": "warning",
}

SLINT_CARD_MAP = {
    "CPU": "cpuAccent",
    "GPU": "gpuAccent",
    "Memory": "memoryAccent",
    "Disk": "diskAccent",
    "Network": "networkAccent",
}


def parse_slint(path):
    """-> (found: {token: {"dark": hex, "light": hex, "line": n}}, unmapped)"""
    found = {}
    unmapped = []
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError as exc:
        return None, [str(exc)]

    tern = re.compile(r"root\.light-theme\s*\?\s*(#[0-9a-fA-F]{6,8})\s*:\s*(#[0-9a-fA-F]{6,8})")

    for i, line in enumerate(lines, 1):
        if "conn-color" in line:
            t = re.findall(r"(#[0-9a-fA-F]{6})", line)
            if len(t) >= 4:
                found.setdefault("success", {"dark": norm(t[1]),
                                             "light": norm(t[0]), "line": i})
                found.setdefault("danger", {"dark": norm(t[3]),
                                            "light": norm(t[2]), "line": i})
            continue
        m = re.search(r"property\s+<color>\s+([\w-]+):\s*(.+);", line)
        if m:
            name, expr = m.group(1), m.group(2)
            t = tern.search(expr)
            if not t:
                continue
            light, dark = norm(t.group(1)), norm(t.group(2))
            token = SLINT_PAL_MAP.get(name)
            if token:
                found[token] = {"dark": dark, "light": light, "line": i}
            elif name in ("pal-scrim", "pal-text-3", "pal-text-4",
                          "pal-row-num", "pal-teal"):
                unmapped.append((name, i, light, dark))
            continue
        m = re.search(r'StatCard\s*\{\s*title:\s*"(\w+)".*?accent:\s*(.+);', line)
        if m:
            title, expr = m.group(1), m.group(2)
            t = tern.search(expr)
            token = SLINT_CARD_MAP.get(title)
            if token and t:
                found[token] = {"dark": norm(t.group(2)),
                                "light": norm(t.group(1)), "line": i}
    return found, unmapped


# ---------------------------------------------------------------- macOS

def parse_mac(root_dir):
    """-> (custom_palettes: list of (file, lineno, hex), note)"""
    src_dir = os.path.join(root_dir, "pulse-mac", "Sources")
    hits = []
    note = None
    if not os.path.isdir(src_dir):
        return None, "pulse-mac/Sources not found"
    pat = re.compile(r"#([0-9a-fA-F]{6})\b|Color\(red:\s*([\d.]+),\s*green:\s*([\d.]+),\s*blue:\s*([\d.]+)\)")
    for dirpath, _dirs, files in os.walk(src_dir):
        for fn in files:
            if not fn.endswith(".swift"):
                continue
            fp = os.path.join(dirpath, fn)
            with open(fp, encoding="utf-8") as fh:
                for i, line in enumerate(fh, 1):
                    for m in pat.finditer(line):
                        if m.group(1):
                            hits.append((os.path.relpath(fp, root_dir), i,
                                         "#" + m.group(1).upper()))
                        else:
                            hits.append((os.path.relpath(fp, root_dir), i,
                                         rgb_from_floats(float(m.group(2)),
                                                         float(m.group(3)),
                                                         float(m.group(4)))))
    if not hits:
        note = "no custom palette — uses system colors (nothing to check)"
    return hits, note


# ---------------------------------------------------------------- report

def cmp_hex(spec_hex, plat_hex):
    """MATCH / DRIFT / MISSING / NO-SPEC for one hex pair."""
    if not plat_hex:
        return "MISSING"
    if not spec_hex:
        return "NO-SPEC"
    return "MATCH" if norm(plat_hex) == norm(spec_hex) else "DRIFT"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=os.path.dirname(REPO),
                    help="parent dir holding the sibling pulse-* repos")
    ap.add_argument("--theme", default=os.path.join(REPO, "theme.json"))
    ap.add_argument("--strict", action="store_true",
                    help="exit 1 when drift is found")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args()

    with open(args.theme, encoding="utf-8") as fh:
        spec = json.load(fh)
    tokens = list(spec["schemes"]["dark"].keys())

    report = {"spec": os.path.relpath(args.theme, args.root), "platforms": []}

    # iOS
    ios_dark, ios_light, ios_thr, ios_problems = parse_ios(
        os.path.join(args.root, "pulse-ios", "Pulse", "Models", "AppTheme.swift"))
    ios_rows = []
    if ios_dark is None:
        ios_rows.append(("AppTheme.swift", "-", "-", "-", "-",
                         " | ".join(ios_problems) or "not found"))
    else:
        for tok in tokens:
            for scheme, pal in (("dark", ios_dark), ("light", ios_light)):
                plat = pal.get(tok)
                spec_hex = norm(spec["schemes"][scheme].get(tok, ""))
                plat_hex = plat[0] if plat else ""
                status = cmp_hex(spec_hex, plat_hex)
                if status != "MATCH":
                    ios_rows.append(("AppTheme.swift", tok, scheme, spec_hex,
                                     plat_hex or "-", status,
                                     "line %d" % plat[1] if plat else "-"))
        # thresholds
        thr_ok = True
        for key in ("usage", "temperature"):
            spec_steps = spec["thresholds"].get(key, [])
            plat_steps = ios_thr.get(key, []) if ios_thr else []
            spec_cmp = [(s["max"], s["token"]) for s in spec_steps]
            plat_cmp = [(s["max"], s["token"]) for s in plat_steps]
            if spec_cmp != plat_cmp:
                thr_ok = False
                ios_rows.append(("AppTheme.swift", "thresholds." + key,
                                 "-", str(spec_cmp), str(plat_cmp),
                                 "DRIFT", "-"))
        if thr_ok:
            ios_rows.append(("AppTheme.swift", "thresholds", "-", "-",
                             "-", "MATCH", "-"))
    report["platforms"].append({"name": "iOS (AppTheme.swift)",
                                "rows": ios_rows})

    # Windows
    slint_found, slint_unmapped = parse_slint(
        os.path.join(args.root, "pulse-win", "ui", "app.slint"))
    win_rows = []
    if slint_found is None:
        win_rows.append(("app.slint", "-", "-", "-", "-",
                         "not found", "-"))
    else:
        for tok in tokens:
            plat = slint_found.get(tok)
            if plat is None:
                continue
            for scheme in ("dark", "light"):
                spec_hex = norm(spec["schemes"][scheme].get(tok, ""))
                plat_hex = norm(plat.get(scheme, ""))
                status = cmp_hex(spec_hex, plat_hex)
                if status != "MATCH":
                    win_rows.append(("app.slint", tok, scheme, spec_hex,
                                     plat_hex or "-", status,
                                     "line %d" % plat["line"]))
        for name, lineno, light, dark in slint_unmapped:
            win_rows.append(("app.slint", name, "-", "-", "-",
                             "UNMAPPED", "line %d (light %s / dark %s)"
                             % (lineno, light, dark)))
    report["platforms"].append({"name": "Windows (app.slint)",
                                "rows": win_rows})

    # macOS
    mac_hits, mac_note = parse_mac(args.root)
    mac_rows = []
    if mac_hits is None:
        mac_rows.append(("-", "-", "-", "-", "-", mac_note or "not found", "-"))
    elif not mac_hits:
        mac_rows.append(("-", "-", "-", "-", "-",
                         mac_note or "no custom palette", "-"))
    else:
        for fp, lineno, hx in mac_hits:
            mac_rows.append((fp, "-", "-", "-", hx, "REVIEW", "line %d" % lineno))
    report["platforms"].append({"name": "macOS (pulse-mac)", "rows": mac_rows})

    # Linux
    report["platforms"].append({
        "name": "Linux (gui)",
        "rows": [("theme.json", "-", "-", "-", "-",
                  "runtime consumer — always in sync", "-")]})

    # ---------------------------------------------------------------- print
    drift_total = 0
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("Pulse theme drift report")
        print("spec: %s   (%d tokens x 2 schemes)"
              % (report["spec"], len(tokens)))
        print("=" * 78)
        for plat in report["platforms"]:
            print("\n%s" % plat["name"])
            shown = 0
            for row in plat["rows"]:
                fp, tok, scheme, spec_hex, plat_hex, status, where = row
                if status == "MATCH" and tok != "thresholds":
                    shown += 1
                    continue
                drift_total += 1 if status in ("DRIFT", "MISSING", "REVIEW") else 0
                print("  %-14s %-8s %-6s spec=%-8s plat=%-8s %s (%s)"
                      % (tok, scheme, "", spec_hex, plat_hex, status, where))
            if shown and not any(r[5] not in ("MATCH",) for r in plat["rows"]):
                print("  all %d tokens MATCH" % shown)
            elif shown:
                print("  (%d tokens MATCH, rest listed above)" % shown)
        print("\n" + "=" * 78)
        print("drift/missing/review items: %d" % drift_total)

    if args.strict and drift_total:
        sys.exit(1)


if __name__ == "__main__":
    main()
