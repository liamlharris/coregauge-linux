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
