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

# 4. browser link: the agent is asked off the main loop, a reason lands under the button
class _Client:
    host, port = "10.0.0.5", 8770

    def view_key(self, renew=False):
        time.sleep(1.0)
        if self.fail:
            raise core.AgentError(409, "off", "turned off")
        return "new" if renew else "old"


ui._view_status_lbl = Gtk.Label()
ui._qr_png = lambda url: None
client, box3, slot3 = _Client(), Gtk.Box(), Gtk.Box()
box3.add(slot3)
btn = Gtk.Button(label="Show link")
slot3.add(btn)
client.fail = True
t0 = time.monotonic()
ui._view_link(slot3, client, btn)
assert time.monotonic() - t0 < 0.2, "FAIL: _view_link blocked the main loop"
assert not btn.get_sensitive(), "FAIL: a second click could start a second request"
assert pump(lambda: "turned off" in ui._view_status_lbl.get_text()), "FAIL: no reason shown"
assert btn.get_sensitive(), "FAIL: the button stayed off after a failure"


def labels(widget):
    if isinstance(widget, Gtk.Label):
        return [widget.get_text()]
    return [t for c in widget.get_children() for t in labels(c)] if isinstance(widget, Gtk.Container) else []


client.fail = False
ui._view_link(slot3, client, btn)
assert pump(lambda: "http://10.0.0.5:8770/#k=old" in labels(slot3)), labels(slot3)
assert "Make a new link" in labels(slot3) and "Show link" not in labels(slot3)
ui._fill_view_link(Gtk.Box(), client, "http://x", None, False)  # settings closed: no crash
print("test_agent_async: 4 passed")
