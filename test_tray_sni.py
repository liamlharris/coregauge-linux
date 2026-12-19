#!/usr/bin/env python3
"""Headless tests for gui/tray_sni.py (native SNI + DBusMenu tray).

No GTK and no desktop session needed: the D-Bus checks run against a
private dbus-daemon with a fake StatusNotifierWatcher in a subprocess
(a same-process watcher would deadlock start()'s synchronous register
call). Under an interpreter without gi (e.g. a venv) the file skips
cleanly with exit 0.
"""
import os
import subprocess
import sys
import tempfile
import time

REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(REPO_ROOT, "gui"))

try:
    import gi
    gi.require_version("GdkPixbuf", "2.0")
    from gi.repository import GLib, Gio
except ImportError as exc:  # e.g. venv python without python3-gi
    print(f"test_tray_sni: skipped ({exc})")
    sys.exit(0)

import tray_sni  # noqa: E402  — must exist; a missing module is a RED failure

passed = 0


def check(name, cond):
    global passed
    assert cond, f"FAIL: {name}"
    passed += 1
    print(f"  ok: {name}")


def pump_until(pred, timeout=3.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        GLib.MainContext.default().iteration(False)
        time.sleep(0.005)
    return bool(pred())


def node(v):
    """Unwrap a (ia{sv}av) menu node into (id, {name: native}, [child nodes])."""
    if isinstance(v, GLib.Variant):
        v = v.unpack()
    lid, props, kids = v
    props = {k: (p.unpack() if isinstance(p, GLib.Variant) else p)
             for k, p in props.items()}
    return lid, props, [node(c) for c in kids]


ICON = os.path.join(REPO_ROOT, "gui", "icon.png")

# --- pure logic: RGBA/RGB -> ARGB32 conversion ----------------------------
data = bytes([10, 20, 30, 200, 40, 50, 60, 255, 7, 7, 7, 7,
              70, 80, 90, 100, 10, 10, 10, 100, 7, 7, 7, 7])
out = tray_sni.argb32(data, 2, 2, 4, rowstride=12)
check("argb32: RGBA -> [A,R,G,B] per pixel (rowstride honoured)",
      out == bytes([200, 10, 20, 30, 255, 40, 50, 60,
                    100, 70, 80, 90, 100, 10, 10, 10]))
out = tray_sni.argb32(bytes([1, 2, 3, 4, 5, 6]), 2, 1, 3)
check("argb32: RGB pixels get opaque alpha", out ==
      bytes([255, 1, 2, 3, 255, 4, 5, 6]))

# --- pure logic: menu tree + event dispatch --------------------------------
fired = []
tray = tray_sni.SNITray("coregauge", "CoreGauge", ICON,
                        lambda: fired.append("a"), lambda: fired.append("q"))

rev, root = tray._menu_layout(0, -1, [])
check("GetLayout: revision 1", rev == 1)
lid, props, kids = node(root)
check("GetLayout: root id 0 / children-display submenu",
      lid == 0 and props.get("children-display") == "submenu")
check("GetLayout: 3 children, ids 1..3", [k[0] for k in kids] == [1, 2, 3])
check("GetLayout: Show/Hide item",
      kids[0][1].get("label") == "Show / Hide CoreGauge"
      and kids[0][1].get("enabled") is True)
check("GetLayout: separator item", kids[1][1].get("type") == "separator")
check("GetLayout: Quit item", kids[2][1].get("label") == "Quit CoreGauge")
rev, root = tray._menu_layout(0, -1, ["label"])
_, _, kids = node(root)
check("GetLayout: propertyNames filter", all(set(k[1]) <= {"label"} for k in kids))
rev, root = tray._menu_layout(0, 0, [])
_, _, kids = node(root)
check("GetLayout: recursionDepth 0 -> no children", kids == [])
rev, root = tray._menu_layout(2, -1, [])
check("GetLayout: parentId 2 -> that item", node(root)[0] == 2)


class _FakeInv:
    def __init__(self):
        self.value = "unset"

    def return_value(self, v):
        self.value = v


def menu_call(method, params):
    inv = _FakeInv()
    tray._menu_method(None, ":1.1", "/MenuBar", "com.canonical.dbusmenu",
                      method, params, inv)
    return inv.value


items = menu_call("GetGroupProperties",
                  GLib.Variant("(aias)", ([0, 1, 2, 3], []))).unpack()[0]
check("GetGroupProperties: one entry per requested id",
      [i for i, _p in items] == [0, 1, 2, 3])
check("GetProperty: Quit label",
      menu_call("GetProperty", GLib.Variant("(is)", (3, "label"))).unpack()[0]
      == "Quit CoreGauge")
check("AboutToShow: no update needed",
      menu_call("AboutToShow", GLib.Variant("(i)", (1,))).unpack()[0] is False)
check("EventGroup: empty idErrors",
      menu_call("EventGroup", GLib.Variant("(a(isvu))", ([],))).unpack()[0] == [])

tray._menu_event(1, "clicked")
tray._menu_event(1, "hovered")  # non-clicked events must not fire anything
tray._menu_event(3, "clicked")
tray._menu_event(2, "clicked")  # separator: must not fire anything
check("Event clicked: 1->activate, 3->quit, separator ignored",
      pump_until(lambda: fired == ["a", "q"]))

tray.set_tooltip("New title", "body")
check("set_tooltip updates ToolTip", tray._tooltip == ("", [], "New title", "body"))
tray.set_icon(ICON)
check("set_icon: 16/22/32/48 ARGB pixmaps cached",
      {w for w, _h, _d in tray._pixmap} == {16, 22, 32, 48}
      and all(len(d) == w * h * 4 for w, h, d in tray._pixmap)
      and all(b == 255 for _w, _h, d in tray._pixmap for b in d[0::4]))

# --- D-Bus behaviour on a private session bus ------------------------------
WATCHER_SRC = """\
import sys, time
import gi
from gi.repository import Gio, GLib

regs_path = sys.argv[1]
bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
XML = \"\"\"<node><interface name='org.kde.StatusNotifierWatcher'>
<method name='RegisterStatusNotifierItem'><arg type='s' name='service' direction='in'/></method>
</interface></node>\"\"\"
iface = Gio.DBusNodeInfo.new_for_xml(XML).lookup_interface("org.kde.StatusNotifierWatcher")

def mcall(conn, sender, op, intf, member, params, inv):
    with open(regs_path, "a") as fh:
        fh.write(params.unpack()[0] + "\\n")
    inv.return_value(None)

for args in (("/StatusNotifierWatcher", iface, mcall, None),
             ("/StatusNotifierWatcher", iface, mcall, None, None),
             ("/StatusNotifierWatcher", iface, mcall)):
    try:
        bus.register_object(*args)
        break
    except TypeError:
        continue

name = "org.kde.StatusNotifierWatcher"
for _ in range(20):
    try:
        reply = bus.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus",
                              "org.freedesktop.DBus", "RequestName",
                              GLib.Variant("(su)", (name, 0)), None,
                              Gio.DBusCallFlags.NONE, 2000, None)
    except TypeError:
        reply = bus.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus",
                              "org.freedesktop.DBus", "RequestName",
                              GLib.Variant("(su)", (name, 0)),
                              Gio.DBusCallFlags.NONE, 2000, None)
    if reply is not None and reply.unpack()[0] == 1:
        break
    time.sleep(0.15)

GLib.MainLoop().run()
"""

daemon = None
daemon_pid = None
tmpdir = tempfile.mkdtemp(prefix="tray_sni_test_")
regs_path = os.path.join(tmpdir, "registrations.txt")
script_path = os.path.join(tmpdir, "fake_watcher.py")
with open(script_path, "w") as fh:
    fh.write(WATCHER_SRC)

try:
    daemon = subprocess.Popen(
        ["dbus-daemon", "--session", "--print-address=1", "--print-pid=2", "--fork"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    addr = daemon.stdout.readline().strip().decode()
    addr = addr if isinstance(addr, str) else addr.decode()
    daemon_pid = int(daemon.stderr.readline().strip().decode())
    if not addr.startswith("unix:"):
        raise RuntimeError(f"unexpected bus address: {addr!r}")
except Exception as exc:
    print(f"  (bus checks skipped: {exc})")
    daemon = None
else:
    os.environ["DBUS_SESSION_BUS_ADDRESS"] = addr
    bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)

    # 1. no watcher yet -> graceful False
    tray2 = tray_sni.SNITray("coregauge", "T", "", lambda: None, lambda: None)
    check("start() False when no StatusNotifierWatcher", tray2.start() is False)
    tray2.stop()  # must not raise

    # 2. fake watcher in a subprocess -> full registration path
    def launch_watcher():
        return subprocess.Popen(
            [sys.executable, script_path, regs_path],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    proc = launch_watcher()
    deadline = time.monotonic() + 8
    while True:  # wait until the fake watcher owns its name
        try:
            r = bus.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus",
                              "org.freedesktop.DBus", "NameHasOwner",
                              GLib.Variant("(s)", ("org.kde.StatusNotifierWatcher",)),
                              None, Gio.DBusCallFlags.NONE, 2000, None)
        except TypeError:
            r = bus.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus",
                              "org.freedesktop.DBus", "NameHasOwner",
                              GLib.Variant("(s)", ("org.kde.StatusNotifierWatcher",)),
                              Gio.DBusCallFlags.NONE, 2000, None)
        if r is not None and r.unpack()[0]:
            break
        if time.monotonic() > deadline:
            raise RuntimeError("fake watcher never came up")
        time.sleep(0.1)

    svc = f"org.kde.StatusNotifierItem-{os.getpid()}-1"
    fired2 = []
    tray3 = tray_sni.SNITray("coregauge", "CoreGauge", ICON,
                             lambda: fired2.append("a"), lambda: fired2.append("q"))
    check("start() True when a watcher is present", tray3.start() is True)
    check("watcher received RegisterStatusNotifierItem(service)",
          open(regs_path).read().split() == [svc])

    # 3. properties + menu served over real D-Bus (self-calls: async + pump)
    def rpc(method, params, path, iface):
        box = []
        def cb(conn, res, *_):
            try:
                box.append(("ok", conn.call_finish(res)))
            except Exception as e:
                box.append(("err", str(e)))
        try:
            bus.call(bus.get_unique_name(), path, iface, method, params, None,
                     Gio.DBusCallFlags.NONE, -1, None, cb, None)
        except TypeError:
            bus.call(bus.get_unique_name(), path, iface, method, params,
                     Gio.DBusCallFlags.NONE, -1, None, cb, None)
        end = time.monotonic() + 3
        while not box and time.monotonic() < end:
            GLib.MainContext.default().iteration(False)
            time.sleep(0.005)
        return box[0] if box else ("timeout", None)

    r = rpc("GetAll", GLib.Variant("(s)", ("org.kde.StatusNotifierItem",)),
            "/StatusNotifierItem", "org.freedesktop.DBus.Properties")
    check("bus: SNI GetAll ok", r[0] == "ok")
    props = r[1].unpack()[0]  # a{sv} unpacks recursively to native values
    check("bus: Title/Status/Id/Category",
          props["Title"] == "CoreGauge"
          and props["Status"] == "Active"
          and props["Id"] == "coregauge"
          and props["Category"] == "ApplicationStatus")
    check("bus: Menu + ItemIsMenu",
          props["Menu"] == "/MenuBar" and props["ItemIsMenu"] is False)
    pixmap = props["IconPixmap"]
    check("bus: IconPixmap a(iiay) 16/22/32/48, ARGB bytes",
          {w for w, _h, _d in pixmap} == {16, 22, 32, 48}
          and all(len(bytes(d)) == w * h * 4 for w, h, d in pixmap)
          and all(bytes(d)[0] == 255 for _w, _h, d in pixmap))
    check("bus: ToolTip tuple", props["ToolTip"] == ("", [], "CoreGauge", ""))

    r = rpc("GetAll", GLib.Variant("(s)", ("com.canonical.dbusmenu",)),
            "/MenuBar", "org.freedesktop.DBus.Properties")
    mprops = r[1].unpack()[0]
    check("bus: dbusmenu props",
          r[0] == "ok" and mprops["Version"] == 3
          and mprops["TextDirection"] == "ltr" and mprops["Status"] == "normal")

    r = rpc("GetLayout", GLib.Variant("(iias)", (0, -1, [])),
            "/MenuBar", "com.canonical.dbusmenu")
    check("bus: GetLayout over D-Bus",
          r[0] == "ok" and r[1].unpack()[0] == 1 and node(r[1].unpack()[1])[0] == 0)

    r = rpc("Event", GLib.Variant("(isvu)", (1, "clicked", GLib.Variant("i", 0), 0)),
            "/MenuBar", "com.canonical.dbusmenu")
    check("bus: Event reply", r[0] == "ok")
    check("bus: Event(1,clicked) -> on_activate",
          pump_until(lambda: fired2 == ["a"], 2.0))

    # 4. watcher restart -> automatic re-registration
    proc.terminate()
    proc.wait(timeout=5)
    pump_until(lambda: False, 0.3)  # let the loss event arrive
    proc = launch_watcher()
    ok = pump_until(lambda: len(open(regs_path).read().split()) >= 2, 8.0)
    check("re-registers after watcher restart",
          ok and open(regs_path).read().split() == [svc, svc])

    # 5. stop() unregisters cleanly + is idempotent
    tray3.stop()
    tray3.stop()  # idempotent — must not raise
    r = rpc("GetAll", GLib.Variant("(s)", ("org.kde.StatusNotifierItem",)),
            "/StatusNotifierItem", "org.freedesktop.DBus.Properties")
    check("stop() unregisters the SNI object", r[0] == "err")

finally:
    if daemon_pid:
        subprocess.run(["kill", str(daemon_pid)], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if daemon is not None:
        try:
            daemon.wait(timeout=5)
        except Exception:
            pass

print(f"test_tray_sni: {passed} passed")