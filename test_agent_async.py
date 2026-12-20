#!/usr/bin/env python3
"""A-8: agent start/stop, firewall probe and QR render run off the GTK main
loop and report back via GLib.idle_add. Skips (exit 0) without GTK/display.
"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "gui"))

try:
    import gi
    gi.require_version("Gtk", "3.0")
    from gi.repository import GLib, Gtk
    if not Gtk.init_check(sys.argv)[0]:
        raise ImportError("no display")
    import pulse_ui
except (ImportError, ValueError) as exc:
    print(f"test_agent_async: skipped ({exc})")
    sys.exit(0)

core = pulse_ui.core


def pump(pred, timeout=5.0):
    end = time.monotonic() + timeout
    ctx = GLib.MainContext.default()
    while not pred() and time.monotonic() < end:
        ctx.iteration(False)
        time.sleep(0.01)
    return pred()


class _Theme:
    def color(self, scheme, key):
        return key


ui = pulse_ui.CoreGaugeUI.__new__(pulse_ui.CoreGaugeUI)
ui.theme, ui.scheme = _Theme(), "dark"
toasts = []
ui._toast = lambda msg, err=False: toasts.append((msg, err))
ui._label = lambda text, cls: Gtk.Label(label=text)
pulse_ui._set_colored_text = lambda lbl, text, col: lbl.set_text(text)

# 1. slow systemctl must not block the caller
core.set_agent_running = lambda want: (time.sleep(1.0), (False, "boom"))[1]
t0 = time.monotonic()
ui._agent_set(False)
assert time.monotonic() - t0 < 0.2, "FAIL: _agent_set blocked the main loop"
assert pump(lambda: toasts), "FAIL: no toast after worker finished"
assert toasts[0] == ("Could not stop the agent: boom", True), toasts

# 2. firewall result lands on the label
core.firewall_status = lambda port: ("ufw", "sudo ufw allow 8770/tcp")
box = Gtk.Box()
lbl = Gtk.Label(label="Checking")
box.add(lbl)
ui._fw_worker(lbl, 8770)
assert pump(lambda: "ufw" in lbl.get_text()), "FAIL: firewall text not set"

# 3. QR slot gets the fallback hint; an orphaned slot is left alone
box2, slot = Gtk.Box(), Gtk.Box()
box2.add(slot)
ui._fill_qr(slot, None)
assert "QR unavailable" in slot.get_children()[0].get_text()
orphan = Gtk.Box()
ui._fill_qr(orphan, None)
assert not orphan.get_children(), "FAIL: filled a slot whose dialog closed"
print("test_agent_async: 3 passed")
