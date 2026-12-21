#!/usr/bin/env python3
"""CoreGauge for Linux — entry point.

A lightweight GTK3 companion for CoreGauge agents (PROTOCOL.md v1 — the same
wire protocol the Windows agent, the Mac menu-bar app and the iPhone app
speak). The look is the iPhone app's look, driven by theme.json at the
repo root — the single source of truth shared by every platform.

Usage:
  pulse_gui.py                  dashboard window (the normal way)
  pulse_gui.py --setup          open with the Setup dialog
  pulse_gui.py --smoke          headless: /health + strict /snapshot decode
  pulse_gui.py --scan           headless: LAN sweep for agents on :8770
  pulse_gui.py --poll-only      headless: minimal poller, no GTK at all
                                (the lightest background mode; --once for
                                a single fetch)
  pulse_gui.py --host H --port P --token ***
                                seed the connection for this run
                                (override saved connection settings)

Lightweight contract: the window is the client — there is no daemon.
Polling is one deadline-based thread that PAUSES completely while the
window is iconified and resumes (with an immediate poll) when it is
shown again. The resident monitor for your phone is the agent itself
(pulse-agent.service), which idles on its own when no client is active.
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pulse_core as core  # noqa: E402


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="coregauge",
        description="CoreGauge for Linux — monitor a CoreGauge agent "
                    "with the iPhone app's look.")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--smoke", action="store_true",
                      help="headless: /health + strict /snapshot decode, exit")
    mode.add_argument("--scan", action="store_true",
                      help="headless: LAN sweep for agents, then exit")
    mode.add_argument("--poll-only", action="store_true",
                      help="headless: minimal poller (no GTK)")
    mode.add_argument("--version", action="store_true")
    ap.add_argument("--host", help="seed the connection host (this run only)")
    ap.add_argument("--port", type=int, help="seed the connection port")
    ap.add_argument("--token", help="seed the agent token")
    ap.add_argument("--interval", type=float, help="poll interval, seconds")
    ap.add_argument("--theme", choices=("dark", "light"),
                    help="start in this colour scheme")
    ap.add_argument("--once", action="store_true",
                    help="with --poll-only: fetch once and exit")
    ap.add_argument("--setup", action="store_true",
                    help="open the Setup dialog on launch")
    ap.add_argument("--screenshot", metavar="PATH",
                    help="save a PNG of the window after --shot-delay seconds")
    ap.add_argument("--shot-delay", type=float, default=3.0,
                    help="seconds to wait before --screenshot (default 3)")
    ap.add_argument("--shot-full", action="store_true",
                    help="with --screenshot: capture the whole screen "
                         "(needed for the Setup dialog, a separate window)")
    ap.add_argument("--tab", choices=("dashboard", "processes", "power"),
                    help="start on this tab (diagnostics)")
    ap.add_argument("--shot-exit", action="store_true",
                    help="quit after taking --screenshot")
    ap.add_argument("--start-minimized", action="store_true",
                    help="start hidden in the system tray "
                         "(the window opens if there is no tray)")
    ap.add_argument("--no-tray", action="store_true",
                    help="disable system tray icon (closing window quits)")
    args = ap.parse_args(argv)

    if args.version:
        print(f"{core.APP_NAME} v{core.VERSION} "
              f"(protocol v{core.PROTOCOL_VERSION})")
        return 0
    if args.smoke:
        return core.cmd_smoke(args.host, args.port, args.token)
    if args.scan:
        return core.cmd_scan(args.port or core.DEFAULT_CONFIG["port"])
    if args.poll_only:
        return core.cmd_poll_only(args.host, args.port, args.token,
                                  once=args.once, interval=args.interval)
    import pulse_ui  # GTK — imported only in GUI mode
    return pulse_ui.run(args)


if __name__ == "__main__":
    sys.exit(main())
