# Theming — one spec, every platform

All CoreGauge clients share one design language. It is defined **once**, in
[`theme.json`](theme.json) at the repo root, and propagated to each
platform with the two tools in [`tools/`](tools/). Never hard-code a
CoreGauge color, radius, or threshold in platform code.

## The spec: `theme.json`

```
theme.json
├── schemes.dark / schemes.light   17 semantic tokens each
│     background, card, cardBorder, track,
│     primaryText, secondaryText,
│     cpuAccent, cpuAccent2, gpuAccent, gpuAccent2,
│     memoryAccent, diskAccent, networkAccent,
│     danger, warning, success, hot
├── thresholds.usage               <15 secondaryText, <40 memoryAccent,
│                                  <70 diskAccent, else danger
├── thresholds.temperature         <55 success, <72 warning, <82 hot,
│                                  else danger
└── components / typography        radii, ring widths, sparkline height,
                                   font sizes/weights (advisory)
```

Token names are identical on every platform (the iOS `CoreGaugePalette`
fields use the same names — that is deliberate).

## Who consumes what

| Platform | Consumes | Mechanism |
|---|---|---|
| Linux GUI | `theme.json` directly | `gui/pulse_core.py` loads it at runtime; `gui/pulse_ui.py` builds GTK3 CSS from it. No codegen needed. |
| iOS | `AppTheme.swift` | paste the generated `static let dark/light` blocks (token names are 1:1) |
| Windows | `ui/app.slint` | paste the generated `pal-*` properties + StatCard accents |
| macOS | — | menu-bar app uses system colors by design; nothing to propagate |

## Updating the theme (the whole workflow)

```bash
# 1. edit theme.json (the only file you hand-edit for a color change)

# 2. regenerate platform artifacts into build/
python3 tools/emit_theme.py            # or --format report|css|swift|slint

# 3. adopt the artifacts
#    iOS:     build/CoreGaugeTheme.generated.swift  -> replace the two
#             `static let` blocks in coregauge-ios/CoreGauge/Models/AppTheme.swift
#    Windows: build/coregauge-theme.generated.slint -> replace the pal-* lines
#             and StatCard accents in coregauge-win/ui/app.slint
#    Linux:   nothing — it reads theme.json at runtime

# 4. verify: every platform must agree with the spec
python3 tools/check_theme.py           # human report
python3 tools/check_theme.py --strict  # exit 1 on any drift (CI-ready)
```

Commit `theme.json` and the adopted platform files **in the same change** —
the checker compares them, so a half-applied theme update shows up as drift.

## The tools

- **`tools/emit_theme.py`** — reads the spec, writes to `build/` (never
  touches sibling repos):
  - `report` → `theme-report.txt` (token/threshold dump)
  - `css` → `coregauge-dark.css` / `coregauge-light.css` (GTK3, same builder the
    GUI uses at runtime)
  - `swift` → `CoreGaugeTheme.generated.swift` (drop-in palette blocks)
  - `slint` → `coregauge-theme.generated.slint` (drop-in property lines)
- **`tools/check_theme.py`** — parses the spec + each platform source and
  prints MATCH/DRIFT/MISSING per token with file+line numbers:
  - iOS: `Color(red:green:blue:)` constants + threshold `if` chains
  - Windows: `pal-*` ternaries, StatCard accents, conn-color success/danger
  - macOS: flags any custom `Color(...)`/hex literals it finds
  - `--root DIR` if the sibling repos are not checked out next to this one;
    `--json` for machine-readable output; `--strict` for CI exit codes.

Slint properties with no spec token (`pal-scrim`, `pal-text-3/4`,
`pal-row-num`, `pal-teal`) are listed as UNMAPPED — either map them in
`SLINT_PAL_MAP`/add spec tokens, or leave them as Windows-only extras.

## Rules

1. **Spec first.** A color that is not in `theme.json` does not exist.
2. **No literals in platform code.** Platform files only contain values
   that came out of `emit_theme.py`.
3. **Thresholds are shared behavior.** `thresholds.usage` /
   `thresholds.temperature` must stay equal to iOS `UsageColor` /
   `TemperatureColor` — the checker enforces it.
4. **One change, all platforms.** Adopt generated artifacts in the same
   commit as the spec edit; `check_theme.py --strict` is the gate.
5. **Dark is the default scheme.** Light must remain readable (the iOS
   light palette is the reference; do not invent per-platform variants).
