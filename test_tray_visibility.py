#!/usr/bin/env python3
"""A-5: tray hide/restore (_toggle_window) must not re-show hidden widgets.

Drives the real CoreGaugeUI._toggle_window on a minimal window (no config,
poller or network). Skips with exit 0 when GTK or a display is unavailable.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "gui"))

try:
    import gi
    gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk
    if not Gtk.init_check(sys.argv)[0]:
        raise ImportError("no display")
    import pulse_ui
except (ImportError, ValueError) as exc:
    print(f"test_tray_visibility: skipped ({exc})")
    sys.exit(0)


class _Poller:
    def pause(self):
        pass

    def resume(self):
        pass


ui = pulse_ui.CoreGaugeUI.__new__(pulse_ui.CoreGaugeUI)
ui.win = Gtk.Window()
box = Gtk.Box()
ui.toast_box = Gtk.Box()
box.pack_start(ui.toast_box, False, False, 0)
ui.win.add(box)
ui.poller = _Poller()
ui._refresh_visibility = lambda: None
ui.win.show_all()
ui.toast_box.hide()

ui._toggle_window()  # hide to tray
assert not ui.win.get_visible(), "FAIL: window not hidden"
ui._toggle_window()  # restore
assert ui.win.get_visible(), "FAIL: window not restored"
assert not ui.toast_box.get_visible(), "FAIL: restore re-showed hidden toast_box"
print("test_tray_visibility: 1 passed")

# --- start hidden at login: never leave the app running with no way to open it
import tempfile
import time


class _Sni:
    def stop(self):
        pass


def late_sni():
    ui._tray = _Sni()
    return True


ui._quitting = False
for name, tray, start_sni, wait, again, visible in (
        ("tray present", _Sni(), lambda: False, 9, False, False),
        ("no tray yet: keep waiting", Gtk.StatusIcon(), lambda: False, 9, True, False),
        ("tray appears late", Gtk.StatusIcon(), late_sni, 9, False, False),
        ("no tray at all: window opens", Gtk.StatusIcon(), lambda: False, -1, False, True)):
    ui.win.hide()
    ui._tray, ui._start_sni = tray, start_sni
    ui._tray_deadline = time.monotonic() + wait
    assert ui._await_tray() is again, f"FAIL: {name}"
    assert ui.win.get_visible() is visible, f"FAIL: {name}"
ui._tray = Gtk.StatusIcon()
assert ui._on_delete_event(None, None) is False, "FAIL: close hid the app with no tray"
ui._tray = _Sni()
assert ui._on_delete_event(None, None) is True, "FAIL: close quit despite a tray"

core = pulse_ui.core
with tempfile.TemporaryDirectory() as d:
    core.AUTOSTART_DIR, core.AUTOSTART_PATH = d, os.path.join(d, "coregauge.desktop")
    assert core.set_autostart(True)
    line = next(x for x in open(core.AUTOSTART_PATH) if x.startswith("Exec="))
    assert line.rstrip().endswith('pulse_gui.py" --start-minimized'), f"FAIL: {line}"
    assert not core.set_autostart(False)
print("test_tray_visibility: start hidden, close and autostart passed")
