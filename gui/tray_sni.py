#!/usr/bin/env python3
"""Native StatusNotifierItem + DBusMenu system tray over Gio D-Bus.

Replaces the deprecated libayatana-appindicator stack with a
zero-dependency implementation (PyGObject's Gio only — no libayatana, no
libdbusmenu-gtk3, no pip packages). Works wherever a
StatusNotifierWatcher lives: KDE Plasma 6 (Wayland), GNOME (AppIndicator
extension), Waybar, Hyprland/Sway, XFCE, Cinnamon, MATE. pulse_ui.py
keeps a Gtk.StatusIcon fallback for X11 window managers without a watcher.

Specs:
  https://www.freedesktop.org/wiki/Specifications/StatusNotifierItem/
  com.canonical.dbusmenu (as implemented by libdbusmenu / libdbusmenuqt)
"""

import os

import gi

gi.require_version("GdkPixbuf", "2.0")
from gi.repository import GdkPixbuf, Gio, GLib  # noqa: E402

WATCHER = "org.kde.StatusNotifierWatcher"
SNI_IFACE = "org.kde.StatusNotifierItem"
MENU_IFACE = "com.canonical.dbusmenu"
DBUS = "org.freedesktop.DBus"
DBUS_PATH = "/org/freedesktop/DBus"

PIXMAP_SIZES = (16, 22, 32, 48)

SNI_XML = """<node>
  <interface name='org.kde.StatusNotifierItem'>
    <property name='Category' type='s' access='read'/>
    <property name='Id' type='s' access='read'/>
    <property name='Title' type='s' access='read'/>
    <property name='Status' type='s' access='read'/>
    <property name='IconName' type='s' access='read'/>
    <property name='IconThemePath' type='as' access='read'/>
    <property name='IconPixmap' type='a(iiay)' access='read'/>
    <property name='ToolTip' type='(sa(iiay)ss)' access='read'/>
    <property name='Menu' type='o' access='read'/>
    <property name='ItemIsMenu' type='b' access='read'/>
    <method name='Activate'>
      <arg type='i' name='x' direction='in'/>
      <arg type='i' name='y' direction='in'/>
    </method>
    <method name='SecondaryActivate'>
      <arg type='i' name='x' direction='in'/>
      <arg type='i' name='y' direction='in'/>
    </method>
    <method name='ContextMenu'>
      <arg type='i' name='x' direction='in'/>
      <arg type='i' name='y' direction='in'/>
    </method>
    <method name='Scroll'>
      <arg type='i' name='delta' direction='in'/>
      <arg type='s' name='orientation' direction='in'/>
    </method>
    <signal name='NewTitle'/>
    <signal name='NewIcon'/>
    <signal name='NewAttentionIcon'/>
    <signal name='NewOverlayIcon'/>
    <signal name='NewToolTip'/>
    <signal name='NewStatus'>
      <arg type='s' name='status'/>
    </signal>
  </interface>
</node>"""

MENU_XML = """<node>
  <interface name='com.canonical.dbusmenu'>
    <property name='Version' type='u' access='read'/>
    <property name='TextDirection' type='s' access='read'/>
    <property name='Status' type='s' access='read'/>
    <method name='GetLayout'>
      <arg type='i' name='parentId' direction='in'/>
      <arg type='i' name='recursionDepth' direction='in'/>
      <arg type='as' name='propertyNames' direction='in'/>
      <arg type='u' name='revision' direction='out'/>
      <arg type='(ia{sv}av)' name='layout' direction='out'/>
    </method>
    <method name='GetGroupProperties'>
      <arg type='ai' name='ids' direction='in'/>
      <arg type='as' name='propertyNames' direction='in'/>
      <arg type='a(ia{sv})' name='properties' direction='out'/>
    </method>
    <method name='GetProperty'>
      <arg type='i' name='id' direction='in'/>
      <arg type='s' name='name' direction='in'/>
      <arg type='v' name='value' direction='out'/>
    </method>
    <method name='Event'>
      <arg type='i' name='id' direction='in'/>
      <arg type='s' name='eventId' direction='in'/>
      <arg type='v' name='data' direction='in'/>
      <arg type='u' name='timestamp' direction='in'/>
    </method>
    <method name='EventGroup'>
      <arg type='a(isvu)' name='events' direction='in'/>
      <arg type='ai' name='idErrors' direction='out'/>
    </method>
    <method name='AboutToShow'>
      <arg type='i' name='id' direction='in'/>
      <arg type='b' name='needUpdate' direction='out'/>
    </method>
    <method name='AboutToShowGroup'>
      <arg type='ai' name='ids' direction='in'/>
      <arg type='ai' name='needUpdate' direction='out'/>
      <arg type='ai' name='idErrors' direction='out'/>
    </method>
  </interface>
</node>"""


def argb32(data, width, height, channels, rowstride=None):
    """GdkPixbuf RGBA/RGB bytes -> SNI IconPixmap ARGB32 (network byte order).

    Each pixel becomes [A, R, G, B]; RGB input gets opaque alpha. Row
    padding (rowstride > width * channels) is skipped.
    """
    if rowstride is None:
        rowstride = width * channels
    out = bytearray(width * height * 4)
    for y in range(height):
        row = y * rowstride
        for x in range(width):
            src = row + x * channels
            dst = (y * width + x) * 4
            out[dst] = data[src + 3] if channels == 4 else 255
            out[dst + 1] = data[src]
            out[dst + 2] = data[src + 1]
            out[dst + 3] = data[src + 2]
    return bytes(out)


def _invocation(args):
    """The DBusMethodInvocation among a method closure's args, if any."""
    return next((a for a in args if hasattr(a, "return_value")), None)


def _named_arg(args, known):
    """First string arg matching one of `known` (method or property name)."""
    return next((a for a in args if isinstance(a, str) and a in known), None)


def _call_sync(bus, dest, path, iface, method, params=None, timeout=2000):
    """call_sync across PyGObject versions (the new binding inserts reply_type)."""
    try:
        return bus.call_sync(dest, path, iface, method, params, None,
                             Gio.DBusCallFlags.NONE, timeout, None)
    except TypeError:  # older binding without the reply_type parameter
        return bus.call_sync(dest, path, iface, method, params,
                             Gio.DBusCallFlags.NONE, timeout, None)


def _register(bus, path, iface, mcall, getprop):
    """register_object across PyGObject versions (closure arity varies)."""
    for args in ((path, iface, mcall, getprop),
                 (path, iface, mcall, getprop, None),
                 (path, iface, mcall)):
        try:
            return bus.register_object(*args)
        except TypeError:
            continue
    raise RuntimeError("register_object: unsupported PyGObject signature")


class SNITray:
    """A StatusNotifierItem + DBusMenu tray icon on the session bus.

    `icon_path` is served as IconPixmap (16/22/32/48 ARGB32). IconName is
    left empty so hosts render that pixmap — KDE prefers an icon *name*
    over a pixmap, so a generic fallback name would win and hide the logo.
    `on_activate` fires on
    left-click and on the Show/Hide item, `on_quit` on Quit. `menu_items`
    optionally overrides the default [(label, callback), ...] menu
    (label None = separator).
    """

    def __init__(self, app_id, title, icon_path, on_activate, on_quit,
                 menu_items=None):
        self._app_id = app_id
        self._title = title
        self._icon_path = icon_path
        self._on_activate = on_activate
        self._on_quit = on_quit
        if menu_items is None:
            menu_items = [(f"Show / Hide {title}", on_activate),
                          (None, None),
                          (f"Quit {title}", on_quit)]
        self._menu_items = menu_items
        self._service = f"org.kde.StatusNotifierItem-{os.getpid()}-1"
        self._bus = None
        self._rids = []
        self._sub = None
        self._pixmap = []
        self._tooltip = ("", [], title, "")

    # -- public API -------------------------------------------------------

    def start(self):
        """Register on the session bus. False if there is no bus or no watcher."""
        self._load_pixmap()
        try:
            bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
            self._bus = bus
            reply = _call_sync(bus, DBUS, DBUS_PATH, DBUS, "NameHasOwner",
                               GLib.Variant("(s)", (WATCHER,)))
            if reply is None or not reply.unpack()[0]:
                return False
            reply = _call_sync(bus, DBUS, DBUS_PATH, DBUS, "RequestName",
                               GLib.Variant("(su)", (self._service, 0)))
            if reply is None or reply.unpack()[0] not in (1, 2):
                return False
            sni_node = Gio.DBusNodeInfo.new_for_xml(SNI_XML)
            menu_node = Gio.DBusNodeInfo.new_for_xml(MENU_XML)
            self._rids = [
                _register(bus, "/StatusNotifierItem",
                          sni_node.lookup_interface(SNI_IFACE),
                          self._sni_method, self._sni_getprop),
                _register(bus, "/MenuBar", menu_node.lookup_interface(MENU_IFACE),
                          self._menu_method, self._menu_getprop),
            ]
            _call_sync(bus, WATCHER, "/StatusNotifierWatcher", WATCHER,
                       "RegisterStatusNotifierItem",
                       GLib.Variant("(s)", (self._service,)))
            self._sub = bus.signal_subscribe(
                sender=DBUS, interface_name=DBUS, member="NameOwnerChanged",
                object_path=DBUS_PATH, arg0=WATCHER,
                flags=Gio.DBusSignalFlags.NONE,
                callback=self._watcher_changed)
            return True
        except Exception:
            self._cleanup()
            return False

    def stop(self):
        """Unregister objects, release the bus name, unsubscribe. Idempotent."""
        self._cleanup()

    def set_icon(self, icon_path):
        """Swap the icon at runtime; hosts re-read it via NewIcon."""
        self._icon_path = icon_path
        self._load_pixmap()
        self._emit("NewIcon")

    def set_tooltip(self, title, body=""):
        """Update the hover tooltip; hosts re-read it via NewToolTip."""
        self._tooltip = ("", [], title, body)
        self._emit("NewToolTip")

    # -- internals ---------------------------------------------------------

    def _cleanup(self):
        bus, rids, sub = self._bus, self._rids, self._sub
        self._bus, self._rids, self._sub = None, [], None
        if bus is None:
            return
        try:
            if sub is not None:
                bus.signal_unsubscribe(sub)
            for rid in rids:
                bus.unregister_object(rid)
            _call_sync(bus, DBUS, DBUS_PATH, DBUS, "ReleaseName",
                       GLib.Variant("(s)", (self._service,)))
        except Exception:
            pass

    def _load_pixmap(self):
        """Scale the icon PNG to the tray sizes and convert to ARGB32 bytes."""
        self._pixmap = []
        if not (self._icon_path and os.path.isfile(self._icon_path)):
            return
        try:
            pb = GdkPixbuf.Pixbuf.new_from_file(self._icon_path)
            for size in PIXMAP_SIZES:
                scaled = pb.scale_simple(size, size, GdkPixbuf.InterpType.BILINEAR)
                self._pixmap.append((
                    size, size,
                    argb32(scaled.get_pixels(), size, size,
                           scaled.get_n_channels(), scaled.get_rowstride())))
        except Exception:
            self._pixmap = []

    def _emit(self, name):
        if self._bus is not None:
            try:
                self._bus.emit_signal(None, "/StatusNotifierItem", SNI_IFACE,
                                      name, None)
            except Exception:
                pass

    def _watcher_changed(self, *args):
        """NameOwnerChanged(watcher): re-register when it (re)appears —
        e.g. after a Waybar reload or GNOME Shell restart."""
        params = next((a for a in args if isinstance(a, GLib.Variant)), None)
        if params is None:
            return
        name, _old, new = params.unpack()
        if name == WATCHER and new and self._bus is not None:
            try:
                _call_sync(self._bus, WATCHER, "/StatusNotifierWatcher", WATCHER,
                           "RegisterStatusNotifierItem",
                           GLib.Variant("(s)", (self._service,)))
            except Exception:
                pass

    # -- org.kde.StatusNotifierItem ----------------------------------------

    def _sni_props(self):
        theme_path = [os.path.dirname(self._icon_path)] if self._icon_path else []
        return {
            "Category": GLib.Variant("s", "ApplicationStatus"),
            "Id": GLib.Variant("s", self._app_id),
            "Title": GLib.Variant("s", self._title),
            "Status": GLib.Variant("s", "Active"),
            # Empty on purpose: KDE's tray (and the SNI spec) prefer IconName
            # over IconPixmap, so a generic theme name would override our
            # colorful logo. Empty -> hosts render the IconPixmap instead.
            "IconName": GLib.Variant("s", ""),
            "IconThemePath": GLib.Variant("as", theme_path),
            "IconPixmap": GLib.Variant("a(iiay)", self._pixmap),
            "ToolTip": GLib.Variant("(sa(iiay)ss)", self._tooltip),
            "Menu": GLib.Variant("o", "/MenuBar"),
            "ItemIsMenu": GLib.Variant("b", False),
        }

    def _sni_getprop(self, *args):
        # Property closures receive (connection, sender, path, iface, name)
        # and must RETURN the value variant (None omits the property).
        props = self._sni_props()
        return props.get(_named_arg(args, tuple(props)))

    def _sni_method(self, *args):
        inv = _invocation(args)
        if _named_arg(args, ("Activate",)) == "Activate":
            # idle_add: let the host finish dismissing any menu first
            GLib.idle_add(self._on_activate)
        # SecondaryActivate / ContextMenu / Scroll: hosts read /MenuBar
        # directly, so these stay no-ops.
        if inv is not None:
            inv.return_value(None)

    # -- com.canonical.dbusmenu ---------------------------------------------

    def _menu_getprop(self, *args):
        name = _named_arg(args, ("Version", "TextDirection", "Status"))
        if name == "Version":
            return GLib.Variant("u", 3)
        if name == "TextDirection":
            return GLib.Variant("s", "ltr")
        if name == "Status":
            return GLib.Variant("s", "normal")
        return None

    def _item_props(self, item_id, names=()):
        """{name: GLib.Variant} for menu item `item_id` (0 = root)."""
        if item_id == 0:
            props = {"children-display": GLib.Variant("s", "submenu")}
        else:
            label, _cb = self._menu_items[item_id - 1]
            if label is None:
                props = {"type": GLib.Variant("s", "separator")}
            else:
                props = {"label": GLib.Variant("s", label),
                         "enabled": GLib.Variant("b", True),
                         "visible": GLib.Variant("b", True)}
        if names:
            props = {k: v for k, v in props.items() if k in names}
        return props

    def _menu_layout(self, parent_id=0, recursion_depth=-1, property_names=()):
        """(revision, root node) — the flat Show/Hide, separator, Quit tree.

        The node is a raw (id, {name: GLib.Variant}, [child Variants]) tuple:
        GI's Variant constructor wants raw structures for compound slots but
        GLib.Variant objects for 'v' slots (a{sv} values, av elements).
        """
        if parent_id != 0:
            if 1 <= parent_id <= len(self._menu_items):
                return 1, (parent_id,
                           self._item_props(parent_id, property_names), [])
            return 1, (parent_id, {}, [])
        children = []
        if recursion_depth != 0:
            children = [GLib.Variant("(ia{sv}av)",
                                     (i, self._item_props(i, property_names), []))
                        for i in range(1, len(self._menu_items) + 1)]
        return 1, (0, self._item_props(0, property_names), children)

    def _menu_event(self, item_id, event_id):
        """DBusMenu Event: "clicked" runs the item's callback on the main loop."""
        if event_id == "clicked" and 1 <= item_id <= len(self._menu_items):
            cb = self._menu_items[item_id - 1][1]
            if cb is not None:
                GLib.idle_add(cb)

    def _menu_method(self, *args):
        inv = _invocation(args)
        name = _named_arg(args, ("GetLayout", "GetGroupProperties", "GetProperty",
                                 "Event", "EventGroup", "AboutToShow",
                                 "AboutToShowGroup"))
        params = next((a for a in args if isinstance(a, GLib.Variant)), None)
        vals = params.unpack() if params is not None else ()
        if name == "GetLayout":
            rev, layout = self._menu_layout(vals[0], vals[1], list(vals[2]))
            inv.return_value(GLib.Variant("(u(ia{sv}av))", (rev, layout)))
        elif name == "GetGroupProperties":
            items = [(i, self._item_props(i, list(vals[1])))
                     for i in vals[0]
                     if i == 0 or 1 <= i <= len(self._menu_items)]
            inv.return_value(GLib.Variant("(a(ia{sv}))", (items,)))
        elif name == "GetProperty":
            val = GLib.Variant("s", "")
            if vals[0] == 0 or 1 <= vals[0] <= len(self._menu_items):
                val = self._item_props(vals[0], (vals[1],)).get(vals[1], val)
            inv.return_value(GLib.Variant("(v)", (val,)))
        elif name == "Event":
            self._menu_event(vals[0], vals[1])
            inv.return_value(None)
        elif name == "EventGroup":
            inv.return_value(GLib.Variant("(ai)", ([],)))
        elif name == "AboutToShow":
            inv.return_value(GLib.Variant("(b)", (False,)))
        elif name == "AboutToShowGroup":
            inv.return_value(GLib.Variant("(aiai)", ([], [])))
        elif inv is not None:
            inv.return_value(None)