#!/usr/bin/env python3
"""CoreGauge for Linux — GTK3 UI.

Imported by pulse_gui.py only in GUI mode, so the headless modes
(--smoke/--scan/--poll-only) never load GTK.

The look is the iPhone app's look: same palette, same radii, same
component geometry — all read at runtime from theme.json (the single
source of truth shared by every CoreGauge platform; see tools/emit_theme.py).

Lightweight contract (the background-monitor promise):
  * polling lives in ONE deadline-based thread (pulse_core.Poller),
    two GETs per tick: /snapshot + the light /health (relay state);
  * the window iconified -> polling pauses completely (zero network,
    ~zero CPU); de-iconified -> it resumes and polls immediately;
  * the process list only rebuilds while its page is visible;
  * no busy loops anywhere — sleeps until the next deadline.
"""

import math
import os
import socket
import sys
import threading
import time
import webbrowser
from collections import deque
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pulse_core as core  # noqa: E402

import cairo  # noqa: E402  (pycairo — the DrawingArea contexts are cairo contexts)
import gi  # noqa: E402

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, Gio, Gtk, GLib, Pango  # noqa: E402

NORMAL = Gtk.StateFlags.NORMAL
_conn_state = {
    "none": ("warning", "Not set"),
    "connecting": ("warning", "Connecting"),
    "connected": ("success", "Connected"),
    "offline": ("danger", "Offline"),
}


# ------------------------------------------------------------------- CSS ----

def _rgba(hexstr, alpha):
    h = hexstr.lstrip("#")
    return "rgba(%d, %d, %d, %s)" % (int(h[0:2], 16), int(h[2:4], 16),
                                     int(h[4:6], 16), alpha)


def _gdk_rgba(theme, scheme, token_key, alpha=1.0):
    rgba = Gdk.RGBA()
    rgba.parse(theme.color(scheme, token_key))
    rgba.alpha = alpha
    return rgba


def build_css(theme, scheme):
    """Generate the full GTK3 stylesheet from theme.json tokens."""
    p = theme.palette(scheme)
    comp = theme.comp()
    fam = theme.data.get("typography", {}).get("family", "Sans")
    r_card = comp.get("cardRadius", 20)
    r_small = comp.get("cardRadiusSmall", 16)
    pad = comp.get("cardPadding", 14)
    r_pow = comp.get("powerButtonRadius", 20)
    pa = comp.get("powerButtonA", ["#FA8C29", "#F5660F"])
    pb = comp.get("powerButtonB", ["#F05252", "#D92626"])
    return f"""
    window, dialog.app-root {{ background-color: {p['background']}; }}
    * {{ font-family: {fam}; }}
    .app-root button {{
        background-image: none; background-color: transparent;
        border: none; box-shadow: none; text-shadow: none; outline: none;
    }}
    .card {{
        background-color: {p['card']};
        border: 1px solid {p['cardBorder']};
        border-radius: {r_card}px; padding: {pad}px;
    }}
    .card-title {{ font-size: 12px; font-weight: 700; color: {p['primaryText']}; }}
    .value {{ font-size: 19px; font-weight: 800; color: {p['primaryText']}; }}
    .detail {{ font-size: 11px; color: {p['secondaryText']}; }}
    .caption {{ font-size: 11px; color: {p['secondaryText']}; }}
    .app-root .btn {{
        background-color: {p['card']}; border: 1px solid {p['cardBorder']};
        border-radius: 10px; padding: 6px 12px;
        color: {p['primaryText']}; font-size: 12px; font-weight: 600;
    }}
    .app-root .btn:hover {{ border-color: {p['track']}; }}
    .app-root .btn-accent {{ color: {p['cpuAccent']}; }}
    .app-root .seg button {{
        border-radius: 999px; padding: 5px 14px;
        color: {p['secondaryText']}; font-size: 12px; font-weight: 600;
    }}
    .app-root .seg button:checked {{
        background-color: {p['track']}; color: {p['primaryText']};
    }}
    .pill {{ border-radius: 999px; padding: 3px 8px; font-size: 10px; font-weight: 700; }}
    .ready-pill {{
        background-color: {_rgba(p['success'], 0.14)};
        color: {p['success']};
        border-radius: 999px; padding: 3px 8px;
        font-size: 10px; font-weight: 700;
    }}
    .warn-pill {{
        background-color: {_rgba(p['warning'], 0.16)};
        color: {p['warning']};
        border-radius: 999px; padding: 3px 8px;
        font-size: 10px; font-weight: 700;
    }}
    expander title {{ color: {p['secondaryText']}; font-size: 12px; font-weight: 600; }}
    expander arrow {{ color: {p['secondaryText']}; }}
    .conn-pill {{ border-radius: 999px; padding: 3px 9px; }}
    .conn-dot {{ min-width: 7px; min-height: 7px; border-radius: 999px; }}
    .conn-text {{ font-size: 10px; font-weight: 600; }}
    .stale {{ background-color: {_rgba(p['danger'], 0.12)}; border-radius: 14px; padding: 12px; }}
    .stale-title {{ font-size: 11px; font-weight: 700; color: {p['primaryText']}; }}
    .stale-err {{ font-size: 11px; color: {p['secondaryText']}; }}
    .proc {{
        background-color: {p['card']}; border: 1px solid {p['cardBorder']};
        border-radius: {r_small}px; padding: 12px;
    }}
    .proc-name {{ font-size: 13px; font-weight: 600; color: {p['primaryText']}; }}
    .sys-badge {{
        background-color: {p['track']}; color: {p['secondaryText']};
        border-radius: 999px; padding: 1px 5px; font-size: 9px; font-weight: 700;
    }}
    .metric {{ font-size: 13px; font-weight: 700; }}
    .badge {{
        min-width: 38px; min-height: 38px; border-radius: 999px;
        font-size: 13px; font-weight: 700;
    }}
    .toast {{
        background-color: {p['card']}; border: 1px solid {p['cardBorder']};
        border-radius: 999px; padding: 8px 16px;
        font-size: 12px; font-weight: 600;
    }}
    .app-root .power-restart {{
        background-image: linear-gradient(to bottom right, {pa[0]}, {pa[1]});
        color: white; border-radius: {r_pow}px; padding: 14px;
        font-size: 14px; font-weight: 700;
    }}
    .app-root .power-shutdown {{
        background-image: linear-gradient(to bottom right, {pb[0]}, {pb[1]});
        color: white; border-radius: {r_pow}px; padding: 14px;
        font-size: 14px; font-weight: 700;
    }}
    .count-big {{ font-size: 30px; font-weight: 800; color: {p['primaryText']}; }}
    .app-root .cancel-btn {{
        color: {p['cpuAccent2']}; font-weight: 700; font-size: 12px;
    }}
    .dimmed {{ opacity: 0.6; }}
    entry {{
        background-color: {p['card']}; border: 1px solid {p['cardBorder']};
        border-radius: 10px; padding: 7px 10px;
        color: {p['primaryText']}; font-size: 12px;
    }}
    entry:focus {{ border-color: {p['cpuAccent']}; }}
    entry selection {{ background-color: {p['cpuAccent']}; color: {p['background']}; }}
    dialog button {{
        background-color: {p['card']}; border: 1px solid {p['cardBorder']};
        border-radius: 8px; padding: 6px 12px; color: {p['primaryText']};
    }}
    menu {{ background-color: {p['card']}; }}
    menuitem {{ color: {p['primaryText']}; font-size: 12px; }}
    menuitem:hover {{ background-color: {p['track']}; }}
    scrollbar {{ background-color: transparent; }}
    scrollbar slider {{
        background-color: {p['track']}; border-radius: 999px; min-width: 7px;
    }}
    """


# ------------------------------------------------------------- draw widgets ----

def _rounded_rect(cr, x, y, w, h, r):
    r = min(r, w / 2.0, h / 2.0)
    cr.new_sub_path()
    cr.arc(x + w - r, y + r, r, -math.pi / 2, 0)
    cr.arc(x + w - r, y + h - r, r, 0, math.pi / 2)
    cr.arc(x + r, y + h - r, r, math.pi / 2, math.pi)
    cr.arc(x + r, y + r, r, math.pi, 3 * math.pi / 2)
    cr.close_path()


class UsageRing(Gtk.DrawingArea):
    """The iOS UsageRing: track circle + round-capped gradient arc with a
    soft glow, percent + caption centred. Geometry from theme.json."""

    def __init__(self, theme, scheme, accent_token, accent2_token,
                 size=None, line_width=None):
        super().__init__()
        comp = theme.comp()
        self._size = size or comp.get("ringSize", 118)
        self._line = line_width or comp.get("ringWidth", 11)
        self.set_size_request(self._size, self._size)
        self._theme = theme
        self._scheme = scheme
        self._accent = accent_token
        self._accent2 = accent2_token
        self.value = 0.0
        self.caption = "usage"
        self.connect("draw", self._draw)

    def set_ring(self, value, caption=None):
        self.value = value
        if caption is not None:
            self.caption = caption
        self.queue_draw()

    def _draw(self, widget, cr):
        t, scheme = self._theme, self._scheme
        s, lw = self._size, self._line
        c = s / 2.0
        rad = (s - lw) / 2.0
        # track
        cr.set_source_rgb(*t.rgb01(scheme, "track"))
        cr.set_line_width(lw)
        cr.arc(c, c, rad, 0, 2 * math.pi)
        cr.stroke()
        frac = max(0.0, min(100.0, self.value)) / 100.0
        if frac > 0.002:
            start = -math.pi / 2
            stop = start + 2 * math.pi * frac
            glow = t.comp().get("ringGlowOpacity", {}).get(scheme, 0.4)
            # glow pass (soft accent halo under the arc)
            cr.save()
            cr.set_line_width(lw)
            cr.set_line_cap(cairo.LINE_CAP_ROUND)
            cr.arc(c, c, rad, start, stop)
            cr.set_source_rgba(*t.rgb01(scheme, self._accent), glow)
            cr.stroke()
            cr.restore()
            # crisp pass: linear gradient topLeading -> bottomTrailing
            grad = cairo.LinearGradient(0, 0, s, s)
            grad.add_color_stop_rgb(0, *t.rgb01(scheme, self._accent2))
            grad.add_color_stop_rgb(1, *t.rgb01(scheme, self._accent))
            cr.set_source(grad)
            cr.set_line_width(lw)
            cr.set_line_cap(cairo.LINE_CAP_ROUND)
            cr.arc(c, c, rad, start, stop)
            cr.stroke()
        fam = t.font_family()
        # percent (title, bold, rounded in the iOS original)
        cr.select_font_face(fam, cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_BOLD)
        cr.set_font_size(s * 0.165)
        txt = core.fmt_percent(self.value)
        ext = cr.text_extents(txt)
        cr.set_source_rgb(*t.rgb01(scheme, "primaryText"))
        cr.move_to(c - ext.width / 2.0 - ext.x_bearing, c - 3.0)
        cr.show_text(txt)
        # caption (caption2, semibold, secondary)
        cr.select_font_face(fam, cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_NORMAL)
        cr.set_font_size(s * 0.082)
        ext2 = cr.text_extents(self.caption)
        cr.set_source_rgb(*t.rgb01(scheme, "secondaryText"))
        cr.move_to(c - ext2.width / 2.0 - ext2.x_bearing, c + s * 0.135)
        cr.show_text(self.caption)
        return False


class Sparkline(Gtk.DrawingArea):
    """The iOS Sparkline: 0-100 scale so a quiet PC looks quiet, gradient
    fill under a round-capped polyline."""

    def __init__(self, theme, scheme, color_token, height=None):
        super().__init__()
        h = height or theme.comp().get("sparklineHeight", 26)
        self.set_size_request(-1, h)
        self._h = h
        self._theme = theme
        self._scheme = scheme
        self._tok = color_token
        self.values = deque(maxlen=theme.comp().get("historyLimit", 60))
        self.connect("draw", self._draw)

    def push(self, value):
        self.values.append(max(0.0, min(100.0, value)))
        self.queue_draw()

    def _draw(self, widget, cr):
        vals = list(self.values)
        if len(vals) < 2:
            return False
        w = widget.get_allocated_width()
        h = self._h
        n = len(vals)
        pts = [(w * i / (n - 1), h - (v / 100.0) * (h - 3) - 1.5)
               for i, v in enumerate(vals)]
        rgb = self._theme.rgb01(self._scheme, self._tok)
        # gradient fill (0.25 -> 0.02 top to bottom, like the iOS Canvas)
        cr.move_to(*pts[0])
        for pt in pts[1:]:
            cr.line_to(*pt)
        cr.line_to(w, h)
        cr.line_to(0, h)
        cr.close_path()
        grad = cairo.LinearGradient(0, 0, 0, h)
        grad.add_color_stop_rgba(0, *rgb, 0.25)
        grad.add_color_stop_rgba(1, *rgb, 0.02)
        cr.set_source(grad)
        cr.fill()
        # line
        cr.move_to(*pts[0])
        for pt in pts[1:]:
            cr.line_to(*pt)
        cr.set_source_rgb(*rgb)
        cr.set_line_width(1.6)
        cr.set_line_cap(cairo.LINE_CAP_ROUND)
        cr.set_line_join(cairo.LINE_JOIN_ROUND)
        cr.stroke()
        return False


class MiniBar(Gtk.DrawingArea):
    """The iOS MiniBar: 6 px capsule track with a proportional fill."""

    def __init__(self, theme, scheme, color_token="cpuAccent"):
        super().__init__()
        h = theme.comp().get("miniBarHeight", 6)
        self.set_size_request(-1, h)
        self._h = h
        self._theme = theme
        self._scheme = scheme
        self._tok = color_token
        self.value = 0.0
        self.connect("draw", self._draw)

    def set_bar(self, value, token_key=None):
        self.value = max(0.0, min(100.0, value))
        if token_key:
            self._tok = token_key
        self.queue_draw()

    def _draw(self, widget, cr):
        w = widget.get_allocated_width()
        h = self._h
        _rounded_rect(cr, 0, 0, w, h, h / 2.0)
        cr.set_source_rgb(*self._theme.rgb01(self._scheme, "track"))
        cr.fill()
        fw = w * self.value / 100.0
        if fw > 0.5:
            _rounded_rect(cr, 0, 0, max(fw, h), h, h / 2.0)
            cr.set_source_rgb(*self._theme.rgb01(self._scheme, self._tok))
            cr.fill()
        return False


# ------------------------------------------------------------------- UI ----
TRAY_WAIT_SECONDS = 15  # --start-minimized: how long to wait for a tray
UPDATE_TICK_SECONDS = 900  # how often to see if an update is due or installed


class CoreGaugeUI:
    def __init__(self, args, theme):
        self.args = args
        self.theme = theme
        self.cfg = core.load_config()
        # CLI seed overrides (this run only, like the Mac app's launch args)
        if args.host:
            self.cfg["host"] = args.host.strip()
        if args.port:
            self.cfg["port"] = int(args.port)
        if args.token is not None:
            self.cfg["token"] = args.token
        if args.interval:
            self.cfg["interval"] = float(args.interval)
        if args.theme in ("dark", "light"):
            self.cfg["theme"] = args.theme
        self.scheme = "light" if self.cfg.get("theme") == "light" else "dark"

        self.snap = None
        self.state = "none"          # none | connecting | connected | offline
        self.last_updated = None
        self.sort = self.cfg.get("sort", "cpu")
        if self.sort not in ("cpu", "memory", "gpu"):
            self.sort = "cpu"
        self.query = ""
        self._pend = None
        self._pend_src = None
        self._host_pair = None
        self._client_pair = None
        self._toast_src = None
        self._dlg = None
        self._conn_pills = []
        self._relay_state = None
        self._stale_banners = []
        self._proc_key = None
        self._css_provider = None
        self._set = {}               # settings-dialog field refs
        self._update = ("current", None)  # last core.update_app() result
        self.restart_argv = None     # set to start again after the main loop
        self._update_status_lbl = None
        self._update_check_btn = None
        self._tray = None
        self._quitting = False

        self._build_window()
        self._apply_css()
        self._build_header()
        self._build_tabs()
        self._build_dashboard()
        self._build_processes()
        self._build_power()
        self._build_toast()
        if not getattr(self.args, "no_tray", False):
            self._build_tray()

        self.poller = core.Poller(
            get_target=self._poll_target,
            fetch=self._poll_fetch,
            on_snapshot=lambda s: GLib.idle_add(self._on_snapshot, s),
            on_error=lambda e: GLib.idle_add(self._on_error, e),
            get_interval=lambda: float(self.cfg.get("interval", 3.0)),
        )
        self.poller.start()

        self.win.connect("delete-event", self._on_delete_event)
        self.win.connect("destroy", self._on_destroy)
        self.win.connect("window-state-event", self._on_window_state)
        self.win.show_all()
        # show_all() reveals EVERYTHING — re-hide the conditional pieces
        self._refresh_visibility()
        self._set_conn(self.state)
        self._set_stale(False)
        self.toast_box.hide()
        self.pend_card.hide()
        self.gpu_note.hide()
        self.no_procs_label.hide()
        self.power_note.hide()
        if self.state != "connected":
            self.power_note.show()

        tab = getattr(self.args, "tab", None)
        if tab in ("processes", "power"):
            labels = {"processes": "Processes", "power": "Power"}
            self.stack.set_visible_child_name(tab)
            bar = self._find_seg_bar()
            if bar:
                for btn in bar.get_children():
                    if (isinstance(btn, Gtk.ToggleButton)
                            and btn.get_label() == labels[tab]):
                        btn.set_active(True)

        if self.args.setup:
            GLib.idle_add(self._open_settings)
        if self.args.screenshot:
            GLib.timeout_add(int(self.args.shot_delay * 1000), self._take_shot)
        if self.cfg.get("host"):
            self.state = "connecting"
            self._set_conn("connecting")
            self.poller.poll_now()
        self._update_tick()
        GLib.timeout_add_seconds(UPDATE_TICK_SECONDS, self._update_tick)
        if (getattr(self.args, "start_minimized", False)
                and not getattr(self.args, "no_tray", False)):
            self.win.hide()
            self.poller.pause()
            # At login the panel may still be starting: give the tray icon a
            # moment, and show the window if there is no tray to open it from.
            self._tray_deadline = time.monotonic() + TRAY_WAIT_SECONDS
            GLib.timeout_add(500, self._await_tray)

    # ------------------------------------------------------------ shell ----

    def _build_window(self):
        self.win = Gtk.Window()
        self.win.set_title("CoreGauge")
        self.win.set_default_size(560, 820)
        self.win.set_size_request(340, 480)
        self.win.get_style_context().add_class("app-root")
        self._layout_mode = None
        self.win.connect("configure-event", self._on_win_configure)
        icon_path = os.path.join(core.HERE, "icon.png")
        if os.path.isfile(icon_path):
            try:
                from gi.repository import GdkPixbuf
                pb = GdkPixbuf.Pixbuf.new_from_file_at_size(icon_path, 64, 64)
                self.win.set_icon_list([pb])
            except Exception:
                pass
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        root.get_style_context().add_class("root")
        self.win.add(root)
        self.root = root

    def _apply_css(self):
        screen = Gdk.Screen.get_default()
        if self._css_provider is not None:
            Gtk.StyleContext.remove_provider_for_screen(
                screen, self._css_provider)
        provider = Gtk.CssProvider()
        provider.load_from_data(build_css(self.theme, self.scheme).encode("utf-8"))
        Gtk.StyleContext.add_provider_for_screen(
            screen, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION + 10)
        self._css_provider = provider

    def _build_header(self):
        header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        header.set_margin_start(16)
        header.set_margin_end(16)
        header.set_margin_top(12)
        header.set_margin_bottom(4)
        self.conn_pill = self._make_conn_pill()
        header.pack_start(self.conn_pill[0], False, False, 0)
        # Relay-state pill — driven by _set_relay_pill, not the conn loop.
        self.relay_pill = self._make_conn_pill(register=False)
        self.relay_pill[0].set_no_show_all(True)
        self.relay_pill[0].hide()
        header.pack_start(self.relay_pill[0], False, False, 0)
        self.plan_badge = Gtk.Label(label="Free")
        self.plan_badge.get_style_context().add_class("sys-badge")
        # Driven by /health relay.premium (pushed by the relay when a paired
        # phone buys, renews or lapses) — see _set_plan_badge.
        header.pack_start(self.plan_badge, False, False, 0)
        self.pc_label = Gtk.Label(label="CoreGauge")
        self.pc_label.get_style_context().add_class("card-title")
        self.pc_label.set_ellipsize(Pango.EllipsizeMode.END)
        header.pack_start(self.pc_label, False, False, 0)
        spacer = Gtk.Box()
        spacer.set_hexpand(True)
        header.pack_start(spacer, True, True, 0)
        self.update_btn = Gtk.Button(label="")
        self.update_btn.get_style_context().add_class("btn")
        self.update_btn.get_style_context().add_class("btn-accent")
        self.update_btn.connect("clicked", self._on_update_clicked)
        self.update_btn.set_no_show_all(True)
        self.update_btn.hide()
        header.pack_start(self.update_btn, False, False, 0)
        setup_btn = Gtk.Button(label="Setup")
        setup_btn.get_style_context().add_class("btn")
        setup_btn.connect("clicked", lambda b: self._open_settings())
        header.pack_start(setup_btn, False, False, 0)
        self.root.pack_start(header, False, False, 0)

    def _build_tabs(self):
        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        bar.set_halign(Gtk.Align.CENTER)
        bar.set_margin_top(4)
        bar.set_margin_bottom(8)
        bar.get_style_context().add_class("seg")
        self.stack = Gtk.Stack()
        self.stack.set_vexpand(True)
        self.stack.set_transition_type(Gtk.StackTransitionType.NONE)
        tabs = [("dashboard", "Dashboard"), ("processes", "Processes"),
                ("power", "Power")]
        self._make_seg(bar, tabs, self._on_tab, active_key="dashboard")
        self.root.pack_start(bar, False, False, 0)
        self._overlay = Gtk.Overlay()
        self._overlay.add(self.stack)
        self.root.pack_start(self._overlay, True, True, 0)

    def _on_win_configure(self, widget, event):
        self._apply_layout(event.width)
        return False

    def _apply_layout(self, width):
        if not hasattr(self, "gauge_grid"):
            return
        side = max(16, (width - 920) // 2)
        self.dash_page.set_margin_start(side)
        self.dash_page.set_margin_end(side)
        mode = "narrow" if width < 480 else ("wide" if width >= 720 else "medium")
        if mode == self._layout_mode:
            return
        self._layout_mode = mode
        for g in (self.gauge_grid, self.small_grid):
            for child in g.get_children():
                g.remove(child)
        if mode == "wide":
            self.gauge_grid.attach(self.cpu_card, 0, 0, 1, 1)
            self.gauge_grid.attach(self.gpu_card, 1, 0, 1, 1)
        else:
            self.gauge_grid.attach(self.cpu_card, 0, 0, 1, 1)
            self.gauge_grid.attach(self.gpu_card, 0, 1, 1, 1)
        if mode == "narrow":
            self.small_grid.attach(self.mem_card, 0, 0, 1, 1)
            self.small_grid.attach(self.disk_card, 0, 1, 1, 1)
            self.small_grid.attach(self.net_card, 0, 2, 1, 1)
            self.small_grid.attach(self.upt_card, 0, 3, 1, 1)
        else:
            self.small_grid.attach(self.mem_card, 0, 0, 1, 1)
            self.small_grid.attach(self.disk_card, 1, 0, 1, 1)
            self.small_grid.attach(self.net_card, 0, 1, 1, 1)
            self.small_grid.attach(self.upt_card, 1, 1, 1, 1)
        self.gauge_grid.show_all()
        self.small_grid.show_all()

    def _on_tab(self, key):
        self.stack.set_visible_child_name(key)
        if key == "processes":
            self._rebuild_proc_rows(force=True)

    def _build_toast(self):
        self.toast_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=0)
        self.toast_box.get_style_context().add_class("toast")
        self.toast_box.set_halign(Gtk.Align.CENTER)
        self.toast_box.set_valign(Gtk.Align.END)
        self.toast_box.set_margin_bottom(14)
        self.toast_lbl = Gtk.Label(label="")
        self.toast_lbl.set_line_wrap(True)  # a reason from the agent can be long
        self.toast_lbl.set_max_width_chars(44)
        self.toast_box.pack_start(self.toast_lbl, False, False, 0)
        self.toast_box.hide()
        self._overlay.add_overlay(self.toast_box)

    # ------------------------------------------------------- small parts ----

    def _make_conn_pill(self, register=True):
        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=5)
        box.get_style_context().add_class("conn-pill")
        dot = Gtk.Box()
        dot.get_style_context().add_class("conn-dot")
        dot.set_valign(Gtk.Align.CENTER)
        lbl = Gtk.Label(label="")
        lbl.get_style_context().add_class("conn-text")
        box.pack_start(dot, False, False, 0)
        box.pack_start(lbl, False, False, 0)
        pill = (box, dot, lbl)
        if register:
            self._conn_pills.append(pill)
        return pill

    def _set_conn(self, state):
        self.state = state
        tok_key, text = _conn_state.get(state, _conn_state["none"])
        for box, dot, lbl in self._conn_pills:
            box.override_background_color(
                NORMAL, _gdk_rgba(self.theme, self.scheme, tok_key, 0.13))
            dot.override_background_color(
                NORMAL, _gdk_rgba(self.theme, self.scheme, tok_key, 1.0))
            lbl.override_color(NORMAL, _gdk_rgba(self.theme, self.scheme, tok_key, 1.0))
            lbl.set_text(text)

    def _set_plan_badge(self, relay):
        self.plan_badge.set_text(core.plan_label(relay))

    def _set_relay_pill(self, relay):
        """relay: None = off/unknown (pill hidden) or {"connected": bool}."""
        box, dot, lbl = self.relay_pill
        if not relay:
            box.hide()
            return
        tok_key, text = (("success", "Relay on") if relay.get("connected")
                         else ("warning", "Relay \u2026"))
        box.override_background_color(
            NORMAL, _gdk_rgba(self.theme, self.scheme, tok_key, 0.13))
        dot.override_background_color(
            NORMAL, _gdk_rgba(self.theme, self.scheme, tok_key, 1.0))
        lbl.override_color(NORMAL, _gdk_rgba(self.theme, self.scheme, tok_key, 1.0))
        lbl.set_text(text)
        # The box is no_show_all (so window show_all skips it) — plain
        # box.show() would leave the dot/label children hidden: empty capsule.
        box.show_all()

    def _make_temp_pill(self):
        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=0)
        box.get_style_context().add_class("pill")
        lbl = Gtk.Label(label="n/a")
        box.pack_start(lbl, False, False, 0)
        return box, lbl

    def _set_temp_pill(self, pill, value):
        box, lbl = pill
        if value is None:
            tok_key, text = "secondaryText", "n/a"
        else:
            tok_key = self.theme.temp_token(value)
            text = core.fmt_celsius(value)
        box.override_background_color(
            NORMAL, _gdk_rgba(self.theme, self.scheme, tok_key,
                              self.theme.comp().get("pillOpacity", 0.14)))
        lbl.override_color(NORMAL, _gdk_rgba(self.theme, self.scheme, tok_key, 1.0))
        lbl.set_text(text)

    def _make_stale_banner(self):
        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=0)
        box.get_style_context().add_class("stale")
        vb = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        title = Gtk.Label(label="", xalign=0)
        title.get_style_context().add_class("stale-title")
        err = Gtk.Label(label="", xalign=0)
        err.get_style_context().add_class("stale-err")
        err.set_line_wrap(True)
        vb.pack_start(title, False, False, 0)
        vb.pack_start(err, False, False, 0)
        box.pack_start(vb, True, True, 0)
        banner = (box, title, err)
        self._stale_banners.append(banner)
        box.hide()
        return banner

    def _set_stale(self, show, error=None):
        for box, title, err in self._stale_banners:
            if show:
                title.set_text(
                    f"Not live · last update {self.last_updated or '?'}")
                if error:
                    err.set_text(error)
                    err.show()
                else:
                    err.hide()
                box.show()
            else:
                box.hide()

    def _make_badge(self, letter, col_hex, alpha=0.15, size=38):
        lbl = Gtk.Label(label=letter)
        lbl.get_style_context().add_class("badge")
        lbl.set_size_request(size, size)
        lbl.set_halign(Gtk.Align.CENTER)
        lbl.set_valign(Gtk.Align.CENTER)
        rgba = Gdk.RGBA()
        rgba.parse(col_hex)
        rgba.alpha = alpha
        lbl.override_background_color(NORMAL, rgba)
        fg = Gdk.RGBA()
        fg.parse(col_hex)
        fg.alpha = 1.0
        lbl.override_color(NORMAL, fg)
        return lbl

    def _card(self, orientation=Gtk.Orientation.VERTICAL, spacing=6):
        box = Gtk.Box(orientation=orientation, spacing=spacing)
        box.get_style_context().add_class("card")
        return box

    def _show_more_gpus(self, gpus):
        """One line per GPU after the main one, at the foot of the GPU card."""
        while len(self.more_gpus) < len(gpus):
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            name, readings = self._label("", "detail"), self._label("", "detail")
            name.set_ellipsize(Pango.EllipsizeMode.END)
            row.pack_start(name, True, True, 0)
            row.pack_end(readings, False, False, 0)
            self.gpu_card.pack_start(row, False, False, 0)
            row.show_all()
            self.more_gpus.append((row, name, readings))
        for i, (row, name, readings) in enumerate(self.more_gpus):
            row.set_visible(i < len(gpus))
            if i < len(gpus):
                name.set_text(str(gpus[i].get("name", "GPU")))
                readings.set_text(core.fmt_gpu_line(gpus[i]))

    def _label(self, text, cls="detail", xalign=0):
        lbl = Gtk.Label(label=text, xalign=xalign)
        lbl.get_style_context().add_class(cls)
        return lbl

    # -------------------------------------------------------- dashboard ----

    def _build_dashboard(self):
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_vexpand(True)
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        page.set_margin_start(16)
        page.set_margin_end(16)
        page.set_margin_top(4)
        page.set_margin_bottom(16)
        scroll.add(page)
        self.stack.add_named(scroll, "dashboard")

        self.dash_stale = self._make_stale_banner()
        page.pack_start(self.dash_stale[0], False, False, 0)

        # connect-your-PC card (no host configured yet)
        self.connect_card = Gtk.EventBox()
        cc_inner = self._card(Gtk.Orientation.HORIZONTAL, spacing=12)
        cc_icon = self._make_badge("\u21e9", self.theme.color(self.scheme, "cpuAccent"),
                                   alpha=0.15, size=38)
        cc_vb = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        cc_title = self._label("Connect your PC", "card-title")
        cc_msg = self._label(
            "No PC configured yet. Set one up — or start the local agent — "
            "to see live stats.", "detail")
        cc_msg.set_line_wrap(True)
        cc_vb.pack_start(cc_title, False, False, 0)
        cc_vb.pack_start(cc_msg, False, False, 0)
        cc_inner.pack_start(cc_icon, False, False, 0)
        cc_inner.pack_start(cc_vb, True, True, 0)
        self.connect_card.add(cc_inner)
        self.connect_card.connect("button-press-event",
                                  lambda w, e: self._open_settings())
        page.pack_start(self.connect_card, False, False, 0)

        # placeholder (connecting / can't connect)
        self.placeholder = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.placeholder.set_margin_top(24)
        self.ph_label = self._label("Connecting\u2026", "card-title", xalign=0.5)
        self.ph_label.set_halign(Gtk.Align.CENTER)
        self.placeholder.pack_start(self.ph_label, False, False, 0)
        self.ph_btn = Gtk.Button(label="Connection settings")
        self.ph_btn.get_style_context().add_class("btn")
        self.ph_btn.set_halign(Gtk.Align.CENTER)
        self.ph_btn.connect("clicked", lambda b: self._open_settings())
        self.placeholder.pack_start(self.ph_btn, False, False, 0)
        self.placeholder.hide()
        page.pack_start(self.placeholder, False, False, 0)

        # live content
        self.dash_content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        page.pack_start(self.dash_content, False, False, 0)

        # CPU & GPU cards in responsive homogeneous grid
        self.ring_cpu = UsageRing(self.theme, self.scheme, "cpuAccent", "cpuAccent2")
        self.temp_cpu = self._make_temp_pill()
        self.cpu_detail = self._label("\u2014", "detail")
        self.cpu_detail.set_ellipsize(Pango.EllipsizeMode.END)
        self.spark_cpu = Sparkline(self.theme, self.scheme, "cpuAccent")
        self.cpu_card = self._card(spacing=10)
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        info = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        info.set_valign(Gtk.Align.CENTER)
        titlerow = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        titlerow.pack_start(self._label("CPU", "card-title"), False, False, 0)
        titlerow.pack_start(self.temp_cpu[0], False, False, 0)
        info.pack_start(titlerow, False, False, 0)
        info.pack_start(self.cpu_detail, False, False, 0)
        row.pack_start(self.ring_cpu, False, False, 0)
        row.pack_start(info, True, True, 0)
        self.cpu_card.pack_start(row, False, False, 0)
        self.cpu_card.pack_start(self.spark_cpu, False, False, 0)

        self.ring_gpu = UsageRing(self.theme, self.scheme, "gpuAccent", "gpuAccent2")
        self.temp_gpu = self._make_temp_pill()
        self.gpu_name = self._label("No GPU sensor", "detail")
        self.gpu_name.set_ellipsize(Pango.EllipsizeMode.END)
        self.gpu_vram = self._label("", "detail")
        self.gpu_vram.set_ellipsize(Pango.EllipsizeMode.END)
        self.spark_gpu = Sparkline(self.theme, self.scheme, "gpuAccent")
        self.gpu_card = self._card(spacing=10)
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        info = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        info.set_valign(Gtk.Align.CENTER)
        titlerow = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        titlerow.pack_start(self._label("GPU", "card-title"), False, False, 0)
        titlerow.pack_start(self.temp_gpu[0], False, False, 0)
        info.pack_start(titlerow, False, False, 0)
        info.pack_start(self.gpu_name, False, False, 0)
        info.pack_start(self.gpu_vram, False, False, 0)
        row.pack_start(self.ring_gpu, False, False, 0)
        row.pack_start(info, True, True, 0)
        self.gpu_card.pack_start(row, False, False, 0)
        self.gpu_card.pack_start(self.spark_gpu, False, False, 0)
        # Further GPUs: one line each, [(row, name label, readings label)]
        self.more_gpus = []

        self.gauge_grid = Gtk.Grid()
        self.gauge_grid.set_column_spacing(12)
        self.gauge_grid.set_row_spacing(12)
        self.gauge_grid.set_column_homogeneous(True)
        self.gauge_grid.set_row_homogeneous(True)
        self.dash_content.pack_start(self.gauge_grid, False, False, 0)

        # 2x2 small cards (switches to 1-col when narrow)
        self.small_grid = Gtk.Grid()
        self.small_grid.set_column_spacing(12)
        self.small_grid.set_row_spacing(12)
        self.small_grid.set_column_homogeneous(True)
        self.small_grid.set_row_homogeneous(True)

        self.mem_bar = MiniBar(self.theme, self.scheme)
        self.mem_detail = self._label("\u2014", "detail")
        self.mem_detail.set_ellipsize(Pango.EllipsizeMode.END)
        self.mem_card = self._small_card("Memory", [self.mem_bar, self.mem_detail])

        self.disk_rates = self._label("\u2014", "detail")
        self.disk_rates.set_ellipsize(Pango.EllipsizeMode.END)
        self.disk_bar = MiniBar(self.theme, self.scheme)
        self.disk_detail = self._label("\u2014", "detail")
        self.disk_detail.set_ellipsize(Pango.EllipsizeMode.END)
        self.disk_card = self._small_card("Disk", [self.disk_rates, self.disk_bar,
                                                   self.disk_detail])

        self.net_down = self._label("\u2014", "detail")
        self.net_down.set_ellipsize(Pango.EllipsizeMode.END)
        self.net_up = self._label("\u2014", "detail")
        self.net_up.set_ellipsize(Pango.EllipsizeMode.END)
        self.net_card = self._small_card("Network", [self.net_down, self.net_up])

        self.uptime_value = self._label("\u2014", "value")
        self.os_detail = self._label("\u2014", "detail")
        self.os_detail.set_ellipsize(Pango.EllipsizeMode.END)
        self.upt_card = self._card(spacing=6)
        self.upt_card.pack_start(self._label("Uptime", "card-title"), False, False, 0)
        self.upt_card.pack_start(self.uptime_value, False, False, 0)
        self.upt_card.pack_start(self.os_detail, False, False, 0)

        self.dash_page = page
        self._apply_layout(560)
        self.dash_content.pack_start(self.small_grid, False, False, 0)

        # top processes preview
        top_card = self._card(spacing=8)
        titlerow = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        titlerow.pack_start(self._label("Top processes", "card-title"),
                            False, False, 0)
        spacer = Gtk.Box()
        spacer.set_hexpand(True)
        titlerow.pack_start(spacer, True, True, 0)
        view_all = Gtk.Button(label="View all")
        view_all.get_style_context().add_class("btn")
        view_all.get_style_context().add_class("btn-accent")
        view_all.connect("clicked", lambda b: self._goto_processes())
        titlerow.pack_start(view_all, False, False, 0)
        top_card.pack_start(titlerow, False, False, 0)
        self.top_rows = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        top_card.pack_start(self.top_rows, False, False, 0)
        self.dash_content.pack_start(top_card, False, False, 0)

        self.dash_content.hide()

    def _small_card(self, title, children):
        card = self._card(spacing=6)
        card.pack_start(self._label(title, "card-title"), False, False, 0)
        for child in children:
            card.pack_start(child, False, False, 0)
        return card

    def _goto_processes(self):
        self.stack.set_visible_child_name("processes")
        self._rebuild_proc_rows(force=True)
        # keep the tab indicator in sync
        bar = self._find_seg_bar()
        if bar:
            for btn in bar.get_children():
                if isinstance(btn, Gtk.ToggleButton) and btn.get_label() == "Processes":
                    btn.set_active(True)

    def _make_seg(self, container, items, on_toggle, active_key=None):
        """A segmented-control row of ToggleButtons. GTK3 has no join_group
        for ToggleButton, so exclusivity is manual; re-clicking the active
        segment keeps it active (segmented controls never deselect)."""
        btns = {}
        sync = {"on": False}

        def handler(btn, key):
            if sync["on"]:
                return
            if not btn.get_active():
                sync["on"] = True
                btn.set_active(True)
                sync["on"] = False
                return
            sync["on"] = True
            for k, b in btns.items():
                if k != key and b.get_active():
                    b.set_active(False)
            sync["on"] = False
            on_toggle(key)

        for key, label in items:
            btn = Gtk.ToggleButton(label=label)
            btn.set_mode(False)
            btn.connect("toggled", handler, key)
            container.pack_start(btn, True, True, 0)
            btns[key] = btn
        if active_key in btns:
            # initial activation must NOT fire on_toggle (pages may not
            # exist yet); the caller sets the initial visible page.
            sync["on"] = True
            btns[active_key].set_active(True)
            sync["on"] = False
        return btns

    def _find_seg_bar(self):
        for child in self.root.get_children():
            if isinstance(child, Gtk.Box):
                ctx = child.get_style_context()
                if ctx.has_class("seg"):
                    return child
        return None

    # -------------------------------------------------------- processes ----

    def _build_processes(self):
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_vexpand(True)
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        page.set_margin_start(16)
        page.set_margin_end(16)
        page.set_margin_top(4)
        page.set_margin_bottom(16)
        scroll.add(page)
        self.stack.add_named(scroll, "processes")

        seg = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        seg.set_halign(Gtk.Align.FILL)
        seg.get_style_context().add_class("seg")
        self._make_seg(seg, (("cpu", "CPU"), ("memory", "Memory"),
                             ("gpu", "GPU")), self._on_sort,
                       active_key=self.sort)
        page.pack_start(seg, False, False, 0)

        self.proc_stale = self._make_stale_banner()
        page.pack_start(self.proc_stale[0], False, False, 0)

        self.search = Gtk.Entry()
        self.search.set_placeholder_text("Name or PID")
        self.search.connect("changed", self._on_search)
        page.pack_start(self.search, False, False, 0)

        self.count_label = self._label("", "caption")
        page.pack_start(self.count_label, False, False, 0)

        gpu_note_text = ("Your PC's agent doesn't report GPU use per process, "
                         "so this list is in CPU order.")
        self.gpu_note = self._label(gpu_note_text, "caption")
        self.gpu_note.get_style_context().add_class("detail")
        _set_colored_text(self.gpu_note, gpu_note_text,
                          self.theme.color(self.scheme, "warning"))
        self.gpu_note.set_line_wrap(True)
        self.gpu_note.hide()
        page.pack_start(self.gpu_note, False, False, 0)

        self.rows_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        page.pack_start(self.rows_box, False, False, 0)

        self.no_procs_label = self._label(
            "Your PC didn't report any processes.", "caption")
        self.no_procs_label.hide()
        page.pack_start(self.no_procs_label, False, False, 0)

    def _on_sort(self, key):
        if self.sort != key:
            self.sort = key
            self.cfg["sort"] = key
            try:
                core.save_config(self.cfg)
            except OSError:
                pass
            self._rebuild_proc_rows(force=True)

    def _on_search(self, entry):
        self.query = entry.get_text()
        self._rebuild_proc_rows(force=True)

    def _matching_procs(self):
        procs = (self.snap or {}).get("processes", []) or []
        needle = self.query.strip().lower()
        hits = procs if not needle else [
            p for p in procs
            if needle in str(p.get("name", "")).lower()
            or str(p.get("pid")) == needle
        ]
        if self.sort == "memory":
            return sorted(hits, key=lambda p: p.get("memoryMB") or 0.0,
                          reverse=True)
        if self.sort == "gpu":
            return sorted(
                hits,
                key=lambda p: (p.get("gpuUtilPercent") or 0.0,
                               p.get("cpuUsage") or 0.0),
                reverse=True)
        return sorted(hits, key=lambda p: p.get("cpuUsage") or 0.0, reverse=True)

    def _rebuild_proc_rows(self, force=False):
        if self.stack.get_visible_child_name() != "processes" and not force:
            return
        key = (id(self.snap), self.sort, self.query)
        if key == self._proc_key and not force:
            return
        self._proc_key = key
        for child in self.rows_box.get_children():
            self.rows_box.remove(child)
        procs = (self.snap or {}).get("processes", []) or []
        if not procs:
            self.count_label.set_text("")
            self.no_procs_label.show()
            self.gpu_note.hide()
            return
        self.no_procs_label.hide()
        matching = self._matching_procs()
        n = len(matching)
        if not self.query.strip():
            word = "process" if n == 1 else "processes"
            self.count_label.set_text(f"{n} {word} · click one to end it")
        else:
            self.count_label.set_text(f"{n} matching \u201c{self.query.strip()}\u201d")
        all_null_gpu = self.sort == "gpu" and all(
            p.get("gpuUtilPercent") is None for p in procs)
        if all_null_gpu:
            self.gpu_note.show()
        else:
            self.gpu_note.hide()
        for p in matching:
            self.rows_box.pack_start(self._proc_row(p), False, False, 0)
        self.rows_box.show_all()

    def _proc_metric(self, p):
        """(value, token) for the row's right-hand number — mirrors iOS."""
        total_gb = ((self.snap or {}).get("memory") or {}).get("totalGB") or 0
        if self.sort == "memory":
            if total_gb > 0:
                return (p.get("memoryMB") or 0.0) / (total_gb * 1024) * 100
            return 0.0
        if self.sort == "gpu":
            return p.get("gpuUtilPercent")
        return p.get("cpuUsage")

    def _proc_row(self, p):
        ev = Gtk.EventBox()
        ev.connect("button-press-event", lambda w, e, pr=p: self._kill_prompt(pr))
        inner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        inner.get_style_context().add_class("proc")
        val = self._proc_metric(p)
        tok_key = self.theme.usage_token(val if val is not None else 0.0)
        col = self.theme.color(self.scheme, tok_key)
        letter = str(p.get("name", "?"))[:1].upper()
        inner.pack_start(self._make_badge(letter, col), False, False, 0)
        mid = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        titlerow = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        name = self._label(str(p.get("name", "?")), "proc-name")
        name.set_ellipsize(Pango.EllipsizeMode.END)
        titlerow.pack_start(name, False, False, 0)
        if p.get("isSystem"):
            syslbl = Gtk.Label(label="SYS")
            syslbl.get_style_context().add_class("sys-badge")
            titlerow.pack_start(syslbl, False, False, 0)
        mid.pack_start(titlerow, False, False, 0)
        sub = self._label(
            f"PID {p.get('pid')} · {core.fmt_process_mem(p.get('memoryMB') or 0.0)}",
            "caption")
        mid.pack_start(sub, False, False, 0)
        inner.pack_start(mid, True, True, 0)
        metric = Gtk.Label(label=core.fmt_percent(val) if val is not None else "\u2013")
        metric.get_style_context().add_class("metric")
        metric.override_color(NORMAL, _gdk_rgba(self.theme, self.scheme, tok_key))
        inner.pack_start(metric, False, False, 0)
        xmark = Gtk.Label(label="\u00d7")
        xmark.set_size_request(18, -1)
        fg = Gdk.RGBA()
        fg.parse(self.theme.color(self.scheme, "secondaryText"))
        xmark.override_color(NORMAL, fg)
        inner.pack_start(xmark, False, False, 0)
        ev.add(inner)
        return ev

    def _kill_prompt(self, proc):
        name = str(proc.get("name", "?"))
        if proc.get("isSystem"):
            body = ("This is a system process. Ending it can freeze or "
                    "restart your PC.")
        else:
            body = (f"PID {proc.get('pid')} will be force-closed. "
                    "Unsaved work in it will be lost.")
        dlg = Gtk.MessageDialog(
            transient_for=self.win, modal=True,
            message_type=Gtk.MessageType.QUESTION,
            text=f"End {name}?", secondary_text=body,
            buttons=Gtk.ButtonsType.NONE)
        dlg.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dlg.add_button("End Process", Gtk.ResponseType.OK)
        dlg.set_default_response(Gtk.ResponseType.CANCEL)
        resp = dlg.run()
        dlg.destroy()
        if resp == Gtk.ResponseType.OK:
            threading.Thread(target=self._kill_worker, args=(proc,),
                             daemon=True).start()

    def _kill_worker(self, proc):
        client = self._client()
        if client is None:
            GLib.idle_add(self._toast, "No PC configured.", True)
            return
        try:
            res = client.kill(proc.get("pid"))
        except core.AgentError as exc:
            if exc.code == 404:
                GLib.idle_add(self._toast, "That process is already gone.")
            else:
                GLib.idle_add(self._toast, exc.friendly, True)
            return
        killed = res.get("killed") or {}
        GLib.idle_add(self._toast,
                      f"Ended {killed.get('name', proc.get('name', '?'))}")
        self.poller.poll_now()

    # ------------------------------------------------------------ power ----

    def _build_power(self):
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        page.set_margin_start(16)
        page.set_margin_end(16)
        page.set_margin_top(4)
        page.set_margin_bottom(16)
        self.stack.add_named(page, "power")

        info = self._card(Gtk.Orientation.HORIZONTAL, spacing=12)
        self.power_badge = self._make_badge("P",
                                            self.theme.color(self.scheme, "cpuAccent"),
                                            alpha=0.15, size=48)
        info.pack_start(self.power_badge, False, False, 0)
        vb = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        vb.set_valign(Gtk.Align.CENTER)
        self.power_pc = self._label("CoreGauge", "card-title")
        self.power_os = self._label("\u2014", "caption")
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.power_conn = self._make_conn_pill()
        row.pack_start(self.power_conn[0], False, False, 0)
        self.power_uptime = self._label("\u2014", "caption")
        row.pack_start(self.power_uptime, False, False, 0)
        vb.pack_start(self.power_pc, False, False, 0)
        vb.pack_start(self.power_os, False, False, 0)
        vb.pack_start(row, False, False, 0)
        info.pack_start(vb, True, True, 0)
        page.pack_start(info, False, False, 0)

        self.pend_card = self._card(spacing=8)
        self.pend_count = Gtk.Label(label="0")
        self.pend_count.get_style_context().add_class("count-big")
        self.pend_count.set_halign(Gtk.Align.CENTER)
        self.pend_caption = self._label("", "caption", xalign=0.5)
        self.pend_caption.set_halign(Gtk.Align.CENTER)
        cancel_btn = Gtk.Button(label="Cancel")
        cancel_btn.get_style_context().add_class("cancel-btn")
        cancel_btn.set_halign(Gtk.Align.CENTER)
        cancel_btn.connect("clicked", lambda b: self._power_send("cancel"))
        self.pend_card.pack_start(self.pend_count, False, False, 0)
        self.pend_card.pack_start(self.pend_caption, False, False, 0)
        self.pend_card.pack_start(cancel_btn, False, False, 0)
        self.pend_card.hide()
        page.pack_start(self.pend_card, False, False, 0)

        self.btn_restart = Gtk.Button(label="Restart PC")
        self.btn_restart.get_style_context().add_class("power-restart")
        self.btn_restart.connect("clicked", lambda b: self._power_prompt("restart"))
        page.pack_start(self.btn_restart, False, False, 0)

        self.btn_off = Gtk.Button(label="Shut Down")
        self.btn_off.get_style_context().add_class("power-shutdown")
        self.btn_off.connect("clicked", lambda b: self._power_prompt("shutdown"))
        page.pack_start(self.btn_off, False, False, 0)

        self.power_note = self._label("Power control needs a live connection.",
                                      "caption", xalign=0.5)
        self.power_note.set_halign(Gtk.Align.CENTER)
        self.power_note.hide()
        page.pack_start(self.power_note, False, False, 0)

    def _power_prompt(self, action):
        if self.state != "connected":
            self._toast("Power control needs a live connection.", True)
            return
        pc = (self.snap or {}).get("pcName") or "your PC"
        if action == "restart":
            title = f"Restart {pc}?"
            body = ("It reboots and unsaved work is lost. "
                    "You have a few seconds to cancel.")
            confirm = "Restart PC"
        else:
            title = f"Shut down {pc}?"
            body = ("It powers off completely and unsaved work is lost. "
                    "You have a few seconds to cancel.")
            confirm = "Shut Down"
        dlg = Gtk.MessageDialog(
            transient_for=self.win, modal=True,
            message_type=Gtk.MessageType.QUESTION,
            text=title, secondary_text=body, buttons=Gtk.ButtonsType.NONE)
        dlg.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dlg.add_button(confirm, Gtk.ResponseType.OK)
        dlg.set_default_response(Gtk.ResponseType.CANCEL)
        resp = dlg.run()
        dlg.destroy()
        if resp == Gtk.ResponseType.OK:
            self._power_send(action)

    def _power_send(self, action):
        threading.Thread(target=self._power_worker, args=(action,),
                         daemon=True).start()

    def _power_worker(self, action):
        client = self._client()
        if client is None:
            GLib.idle_add(self._toast, "No PC configured.", True)
            return
        try:
            res = client.power(action)
        except core.AgentError as exc:
            GLib.idle_add(self._toast, exc.friendly, True)
            return
        GLib.idle_add(self._power_response, action, res)

    def _power_response(self, action, res):
        if not res.get("ok", False):
            detail = res.get("detail") or ""
            rc = res.get("returncode")
            if action == "cancel" and (rc == 1116 or "no pending" in detail.lower()):
                self._hide_pending()
                self._toast("Nothing to cancel.")
            elif detail:
                self._toast(f"Agent reported: {detail}", True)
            else:
                self._toast(f"Agent reported failure (exit {rc})", True)
            return
        if action == "cancel":
            self._hide_pending()
            self._toast("Power action cancelled.")
            return
        delay = res.get("delaySeconds") or 0
        if delay > 0:
            self._pend = {"action": action, "deadline": time.time() + delay}
            verb = "Restart" if action == "restart" else "Shut down"
            self.pend_caption.set_text(f"until {verb} this PC")
            self.pend_card.show()
            if self._pend_src:
                GLib.source_remove(self._pend_src)
            self._pend_src = GLib.timeout_add(250, self._power_tick)
        else:
            self._toast("Power action sent.")

    def _power_tick(self):
        if not self._pend:
            self._pend_src = None
            return False
        rem = self._pend["deadline"] - time.time()
        if rem <= 0:
            self._hide_pending()
            self._pend_src = None
            return False
        self.pend_count.set_text(str(max(1, math.ceil(rem))))
        return True

    def _hide_pending(self):
        self._pend = None
        if self._pend_src:
            GLib.source_remove(self._pend_src)
            self._pend_src = None
        self.pend_card.hide()

    # -------------------------------------------------------- settings ----

    def _open_settings(self):
        dlg = Gtk.Dialog(title="Setup", transient_for=self.win, modal=True)
        self._dlg = dlg
        dlg.get_style_context().add_class("app-root")  # themed buttons, as in the window
        dlg.set_default_size(460, 780)
        content = dlg.get_content_area()
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_vexpand(True)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        box.set_margin_start(16)
        box.set_margin_end(16)
        box.set_margin_top(14)
        box.set_margin_bottom(14)
        scroll.add(box)
        content.pack_start(scroll, True, True, 0)

        # --- Monitor a PC ---
        box.pack_start(self._settings_section(
            "Monitor a PC", self._build_conn_section), False, False, 0)
        # --- This PC (agent) ---
        box.pack_start(self._settings_section(
            "This PC — agent", self._build_agent_section), False, False, 0)
        # --- Browser page ---
        box.pack_start(self._settings_section(
            "View in a browser", self._build_view_section), False, False, 0)
        # --- Polling + appearance + system ---
        box.pack_start(self._settings_section(
            "Polling & appearance", self._build_prefs_section), False, False, 0)

        about = self._label(
            f"{core.APP_NAME} v{core.VERSION} · protocol v{core.PROTOCOL_VERSION} "
            f"· theme.json v{self.theme.version}", "caption", xalign=0.5)
        about.set_halign(Gtk.Align.CENTER)
        box.pack_start(about, False, False, 0)

        done = dlg.add_button("Done", Gtk.ResponseType.OK)
        done.get_style_context().add_class("btn")
        dlg.set_default_response(Gtk.ResponseType.OK)
        dlg.connect("delete-event", lambda w, e: (dlg.response(Gtk.ResponseType.OK), True)[1])
        dlg.show_all()
        resp = dlg.run()
        if resp == Gtk.ResponseType.OK:
            self._save_settings()
        self._stop_client_pairing()
        self._stop_host_pairing()
        dlg.destroy()
        self._dlg = None
        self._update_status_lbl = None
        self._update_check_btn = None
        return False

    def _save_settings(self):
        """Read the dialog fields back into cfg and persist (0600)."""
        host_w = self._set.get("host")
        port_w = self._set.get("port")
        tok_w = self._set.get("token")
        interval_w = self._set.get("interval")
        old_host = str(self.cfg.get("host", "")).strip()
        old_port = int(self.cfg.get("port", 8770))
        old_token = self.cfg.get("token", "")
        new_host = host_w.get_text().strip() if host_w is not None else old_host
        try:
            new_port = (int(port_w.get_text().strip() or 8770)
                        if port_w is not None else old_port)
        except ValueError:
            new_port = old_port
        if not 1 <= new_port <= 65535:
            new_port = old_port
        if tok_w is not None:
            self.cfg["token"] = tok_w.get_text()
        if interval_w is not None:
            vals = (1, 2, 3, 5, 10)
            idx = interval_w.get_active()
            if idx is not None and 0 <= idx < len(vals):
                self.cfg["interval"] = float(vals[idx])
        self.cfg["host"] = new_host
        self.cfg["port"] = new_port
        try:
            core.save_config(self.cfg)
        except OSError as exc:
            self._toast(f"Could not save settings: {exc}", True)
            return
        if (new_host, new_port, self.cfg.get("token", "")) != (old_host, old_port, old_token):
            self.snap = None
            self.last_updated = None
            self.state = "connecting" if new_host else "none"
            self._set_conn(self.state)
            self._set_stale(False)
        self._refresh_visibility()
        self.poller.poll_now()
        self._toast("Saved.")

    def _settings_section(self, title, builder):
        card = self._card(spacing=10)
        card.pack_start(self._label(title, "card-title"), False, False, 0)
        builder(card)
        return card

    def _field_row(self, parent, grid, row, label_text, widget):
        lbl = self._label(label_text, "caption")
        lbl.set_valign(Gtk.Align.CENTER)
        grid.attach(lbl, 0, row, 1, 1)
        grid.attach(widget, 1, row, 1, 1)

    def _build_conn_section(self, card):
        self._stop_client_pairing()

        cur_host = str(self.cfg.get("host", "")).strip()
        cur_port = int(self.cfg.get("port", 8770) or 8770)
        cur_text = (f"Currently monitoring {cur_host}:{cur_port}"
                    if cur_host else "Not connected to a PC yet.")
        current_lbl = self._label(cur_text, "caption")
        current_lbl.set_line_wrap(True)
        card.pack_start(current_lbl, False, False, 0)

        # --- Primary path 1: Scan LAN (/pair/discover + legacy fallback) ---
        scan_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        scan_btn = Gtk.Button(label="Scan LAN")
        scan_btn.get_style_context().add_class("btn")
        scan_btn.get_style_context().add_class("btn-accent")
        scan_hint = self._label(
            "Find CoreGauge PCs on your local network.", "caption")
        scan_hint.set_valign(Gtk.Align.CENTER)
        scan_hint.set_line_wrap(True)
        scan_row.pack_start(scan_btn, False, False, 0)
        scan_row.pack_start(scan_hint, True, True, 0)
        card.pack_start(scan_row, False, False, 0)

        self._scan_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        card.pack_start(self._scan_box, False, False, 0)

        # --- Primary path 2: Add PC by IP + 4-digit code ---
        card.pack_start(
            self._label("Add PC by IP + 4-digit code", "card-title"),
            False, False, 0)

        pair_grid = Gtk.Grid()
        pair_grid.set_column_spacing(10)
        pair_grid.set_row_spacing(8)
        pair_grid.set_column_homogeneous(False)
        pair_grid.set_row_homogeneous(False)

        # Leave pair_host empty until the user explicitly picks a scanned row
        # or types a host IP/name (never auto-pair or broadcast a code).
        pair_host = Gtk.Entry()
        pair_host.set_placeholder_text("Pick a PC above or enter IP (e.g. 192.168.1.100)")
        pair_port = Gtk.Entry()
        pair_port.set_placeholder_text("8770")
        pair_port.set_text(str(cur_port))
        pair_port.set_max_length(5)

        pair_code = Gtk.Entry()
        pair_code.set_placeholder_text("4-digit code (e.g. 0482)")
        pair_code.set_max_length(16)
        pair_btn = Gtk.Button(label="Pair")
        pair_btn.get_style_context().add_class("btn")
        pair_btn.get_style_context().add_class("btn-accent")
        code_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        code_row.pack_start(pair_code, True, True, 0)
        code_row.pack_start(pair_btn, False, False, 0)

        self._field_row(card, pair_grid, 0, "Host", pair_host)
        self._field_row(card, pair_grid, 1, "Port", pair_port)
        self._field_row(card, pair_grid, 2, "Code", code_row)
        card.pack_start(pair_grid, False, False, 0)

        pair_status_lbl = self._label("", "caption")
        pair_status_lbl.set_line_wrap(True)
        card.pack_start(pair_status_lbl, False, False, 0)

        # --- Secondary path: QR/pair-link & manual token inside disclosure ---
        expander = Gtk.Expander(label="Other ways to connect")
        expander.set_expanded(False)
        exp_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        exp_box.set_margin_top(8)

        exp_box.pack_start(self._label("QR / pairing link", "caption"), False, False, 0)
        pair_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        pair_entry = Gtk.Entry()
        pair_entry.set_placeholder_text("Paste coregauge://pair?v=1&... link")
        pair_apply = Gtk.Button(label="Apply")
        pair_apply.get_style_context().add_class("btn")
        pair_match = self._label("", "detail")
        pair_match.set_line_wrap(True)

        exp_box.pack_start(pair_box, False, False, 0)
        exp_box.pack_start(pair_match, False, False, 0)

        exp_box.pack_start(self._label("Manual connection", "caption"), False, False, 0)
        grid = Gtk.Grid()
        grid.set_column_spacing(10)
        grid.set_row_spacing(8)
        grid.set_column_homogeneous(False)
        grid.set_row_homogeneous(False)

        host = Gtk.Entry()
        host.set_placeholder_text("e.g. 192.168.1.100")
        host.set_text(cur_host)
        port = Gtk.Entry()
        port.set_placeholder_text("8770")
        port.set_text(str(cur_port))
        port.set_max_length(5)
        tok = Gtk.Entry()
        tok.set_placeholder_text("From the agent's config.json")
        tok.set_text(str(self.cfg.get("token", "")))
        tok.set_visibility(False)

        def toggle_visibility(btn):
            showing = tok.get_visibility()
            tok.set_visibility(not showing)
            btn.set_label("Hide" if not showing else "Show")

        show_btn = Gtk.Button(label="Show")
        show_btn.get_style_context().add_class("btn")
        show_btn.connect("clicked", toggle_visibility)
        tokrow = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        tokrow.pack_start(tok, True, True, 0)
        tokrow.pack_start(show_btn, False, False, 0)

        self._field_row(exp_box, grid, 0, "Host", host)
        self._field_row(exp_box, grid, 1, "Port", port)
        self._field_row(exp_box, grid, 2, "Token", tokrow)
        exp_box.pack_start(grid, False, False, 0)

        def _apply_pair(_b):
            try:
                info = core.parse_pair_uri(pair_entry.get_text())
            except ValueError as exc:
                pair_match.set_text(str(exc))
                return
            host.set_text(info["host"])
            port.set_text(str(info["port"]))
            tok.set_text(info["token"])
            if info["code"]:
                pair_match.set_text(
                    f"Match code: {core.format_pair_code(info['code'])} — confirm both screens match")
            else:
                pair_match.set_text("Link applied — press Done to save and connect.")

        pair_apply.connect("clicked", _apply_pair)
        pair_box.pack_start(pair_entry, True, True, 0)
        pair_box.pack_start(pair_apply, False, False, 0)

        btnrow = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        test_btn = Gtk.Button(label="Test connection")
        test_btn.get_style_context().add_class("btn")
        test_btn.connect("clicked", lambda b: self._test_connection(host, port, tok))
        btnrow.pack_start(test_btn, False, False, 0)
        exp_box.pack_start(btnrow, False, False, 0)

        self._test_result = self._label("", "caption")
        self._test_result.set_line_wrap(True)
        exp_box.pack_start(self._test_result, False, False, 0)

        expander.add(exp_box)
        card.pack_start(expander, False, False, 0)

        client_state = {
            "alive": True,
            "req_seq": 0,
            "scan_seq": 0,
            "scan_btn": scan_btn,
            "scan_box": self._scan_box,
            "scan_results": [],
            "selected_host": "",
            "selected_port": None,
            "selected_pc": "",
            "selected_agent_id": "",
            "current_lbl": current_lbl,
            "host_entry": pair_host,
            "port_entry": pair_port,
            "code_entry": pair_code,
            "pair_btn": pair_btn,
            "status_lbl": pair_status_lbl,
            "expander": expander,
            "pair_link_entry": pair_entry,
            "manual_host_entry": host,
            "manual_port_entry": port,
            "manual_token_entry": tok,
        }
        self._client_pair = client_state
        card.connect("destroy", lambda _w, st=client_state: self._stop_client_pairing(st))

        scan_btn.connect("clicked", lambda b, st=client_state: self._scan_lan(b, pair_port, st))
        pair_btn.connect("clicked", lambda b, st=client_state: self._client_pair_submit(st))
        pair_code.connect("activate", lambda w, st=client_state: self._client_pair_submit(st))

        self._set.update(host=host, port=port, token=tok, other_expander=expander)

    @staticmethod
    def _qr_png(data):
        """QR PNG bytes via qrencode CLI or qrcode module, else None. Blocking:
        call from a worker thread."""
        import io
        import shutil
        import subprocess
        png_bytes = None
        if shutil.which("qrencode"):
            try:
                res = subprocess.run(
                    ["qrencode", "-t", "PNG", "-m", "2", "-s", "4", "-o", "-"],
                    input=data.encode(), capture_output=True, timeout=3, check=True)
                png_bytes = res.stdout
            except Exception:
                png_bytes = None
        if png_bytes is None:
            try:
                import qrcode
                img = qrcode.make(data)
                buf = io.BytesIO()
                img.save(buf, format="PNG")
                png_bytes = buf.getvalue()
            except Exception:
                return None
        return png_bytes

    def _make_qr_widget(self, png_bytes, size=128):
        """Gtk.Image from _qr_png() bytes (main thread), or None."""
        from gi.repository import GdkPixbuf
        if png_bytes is None:
            return None
        try:
            loader = GdkPixbuf.PixbufLoader.new_with_type("png")
            loader.write(png_bytes)
            loader.close()
            pb = loader.get_pixbuf().scale_simple(
                size, size, GdkPixbuf.InterpType.NEAREST)
            return Gtk.Image.new_from_pixbuf(pb)
        except Exception:
            return None

    def _build_agent_section(self, card):
        self._stop_host_pairing()
        ag = core.local_agent_status()
        self._agent_status_lbl = self._label("", "caption")
        self._agent_status_lbl.set_line_wrap(True)
        card.pack_start(self._agent_status_lbl, False, False, 0)

        if ag.get("installed"):
            lan = core.lan_ip()
            host_for_url = lan or "127.0.0.1"
            ts_ip = core.tailscale_ip()
            addresses = [(f"http://{host_for_url}:{ag.get('port')}", "", "LAN address")]
            if ts_ip:
                addresses.append((f"http://{ts_ip}:{ag.get('port')}", "Tailscale  ",
                                  "Tailscale address"))
            for url, prefix, what in addresses:
                url_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
                url_lbl = self._label(prefix + url, "detail")
                url_lbl.set_selectable(True)
                url_lbl.set_ellipsize(Pango.EllipsizeMode.END)
                copy_url = Gtk.Button(label="Copy")
                copy_url.get_style_context().add_class("btn")
                copy_url.connect("clicked",
                                 lambda b, t=url, w=what: self._copy(t, w))
                url_row.pack_start(url_lbl, True, True, 0)
                url_row.pack_start(copy_url, False, False, 0)
                card.pack_start(url_row, False, False, 0)

            full_tok = str(ag.get("token", ""))
            masked = "\u2022" * 8 + (full_tok[-4:] if full_tok else "")
            tok_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
            tok_lbl = self._label(f"Token  {masked}", "detail")
            tok_state = {"shown": False}
            show_btn = Gtk.Button(label="Show")
            show_btn.get_style_context().add_class("btn")

            def _toggle_tok():
                tok_state["shown"] = not tok_state["shown"]
                tok_lbl.set_text("Token  " + (full_tok if tok_state["shown"]
                                              else masked))
                show_btn.set_label("Hide" if tok_state["shown"] else "Show")
            show_btn.connect("clicked", lambda b: _toggle_tok())

            copy_tok = Gtk.Button(label="Copy")
            copy_tok.get_style_context().add_class("btn")
            copy_tok.connect("clicked", lambda b, t=full_tok:
                             self._copy(t, "Token"))
            tok_row.pack_start(tok_lbl, True, True, 0)
            tok_row.pack_start(show_btn, False, False, 0)
            tok_row.pack_start(copy_tok, False, False, 0)
            card.pack_start(tok_row, False, False, 0)

            pair_state = {
                "alive": True,
                "timer_src": None,
                "deadline": 0.0,
                "last_shown_sec": None,
                "req_seq": 0,
                "qr_seq": 0,
                "host_for_url": host_for_url,
                "hostname": socket.gethostname(),
                "port": int(ag.get("port") or core.DEFAULT_CONFIG["port"]),
                "token": full_tok,
                "active_code": None,
                "pair_uri": "",
                "qr_slot": None,
                "store_path": None,
                "pin_lbl": None,
                "countdown_lbl": None,
                "new_btn": None,
                "devices_box": None,
                "devices_status_lbl": None,
            }
            self._host_pair = pair_state
            card.connect("destroy", lambda _w, st=pair_state: self._stop_host_pairing(st))

            if full_tok:
                pair_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
                qr_slot = Gtk.Box()
                qr_slot.set_size_request(128, 128)
                pair_row.pack_start(qr_slot, False, False, 0)
                pv = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
                pv.set_valign(Gtk.Align.CENTER)
                pv.pack_start(self._label("PAIRING CODE", "caption"), False, False, 0)
                pin_lbl = self._label("\u2014 \u2014 \u2014 \u2014", "value")
                pv.pack_start(pin_lbl, False, False, 0)
                countdown_lbl = self._label("", "caption")
                countdown_lbl.set_line_wrap(True)
                pv.pack_start(countdown_lbl, False, False, 0)
                new_btn = Gtk.Button(label="New code")
                new_btn.get_style_context().add_class("btn")
                new_btn.get_style_context().add_class("btn-accent")
                new_btn.connect("clicked", lambda b, st=pair_state: self._host_pair_start(st))
                pv.pack_start(new_btn, False, False, 0)
                copy_pair = Gtk.Button(label="Copy pairing link")
                copy_pair.get_style_context().add_class("btn")
                copy_pair.connect("clicked", lambda b, st=pair_state:
                                  self._copy(st.get("pair_uri", ""), "Pairing link"))
                pv.pack_start(copy_pair, False, False, 0)
                pair_row.pack_start(pv, True, True, 0)
                card.pack_start(pair_row, False, False, 0)

                pair_state["qr_slot"] = qr_slot
                pair_state["pin_lbl"] = pin_lbl
                pair_state["countdown_lbl"] = countdown_lbl
                pair_state["new_btn"] = new_btn
                pair_state["pair_uri"] = core.pair_uri(
                    host_for_url, pair_state["port"], full_tok,
                    pair_state["hostname"], code=None,
                )
                if ag.get("running"):
                    self._host_pair_start(pair_state)
                else:
                    self._host_pair_update_qr(pair_state, None)
                    _set_colored_text(
                        countdown_lbl,
                        "Start the agent, then press New code.",
                        self.theme.color(self.scheme, "secondaryText"),
                    )

            dev_hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
            dev_hdr.pack_start(self._label("Paired devices", "card-title"), True, True, 0)
            refresh_btn = Gtk.Button(label="Refresh")
            refresh_btn.get_style_context().add_class("btn")
            refresh_btn.connect(
                "clicked",
                lambda b, st=pair_state: self._refresh_paired_devices(st, clear_status=True),
            )
            dev_hdr.pack_start(refresh_btn, False, False, 0)
            card.pack_start(dev_hdr, False, False, 0)

            devices_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            card.pack_start(devices_box, False, False, 0)
            devices_status_lbl = self._label("", "caption")
            devices_status_lbl.set_line_wrap(True)
            card.pack_start(devices_status_lbl, False, False, 0)
            pair_state["devices_box"] = devices_box
            pair_state["devices_status_lbl"] = devices_status_lbl
            self._refresh_paired_devices(pair_state)

            flags = (f"Kill: {'on' if ag.get('enableKill') else 'off'} · "
                     f"Power: {'on' if ag.get('enablePower') else 'off'} · "
                     f"delay {ag.get('powerDelaySeconds')}s")
            card.pack_start(self._label(flags, "caption"), False, False, 0)

            svc_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            if ag.get("running"):
                stop_btn = Gtk.Button(label="Stop agent")
                stop_btn.get_style_context().add_class("btn")
                stop_btn.connect("clicked", lambda b: self._agent_set(False))
                svc_row.pack_start(stop_btn, False, False, 0)
            else:
                start_btn = Gtk.Button(label="Start agent")
                start_btn.get_style_context().add_class("btn")
                start_btn.connect("clicked", lambda b: self._agent_set(True))
                svc_row.pack_start(start_btn, False, False, 0)
            mono_btn = Gtk.Button(label="Monitor this PC")
            mono_btn.get_style_context().add_class("btn")
            mono_btn.get_style_context().add_class("btn-accent")
            mono_btn.connect("clicked", lambda b: self._monitor_this_pc(ag))
            svc_row.pack_start(mono_btn, False, False, 0)
            card.pack_start(svc_row, False, False, 0)
            phone = ("On your phone or another PC: Scan LAN or enter "
                     f"{host_for_url}:{ag.get('port')} with the 4-digit code "
                     "above, or scan the QR code.")
            phone_lbl = self._label(phone, "caption")
            phone_lbl.set_line_wrap(True)
            card.pack_start(phone_lbl, False, False, 0)

            fw_lbl = self._label("Checking firewall\u2026", "caption")
            fw_lbl.set_line_wrap(True)
            card.pack_start(fw_lbl, False, False, 0)
            threading.Thread(target=self._fw_worker,
                             args=(fw_lbl, ag.get("port")), daemon=True).start()
        else:
            hint = ("Run ./install.sh from the coregauge-linux repo, then "
                    "reopen Setup.")
            hint_lbl = self._label(hint, "caption")
            hint_lbl.set_line_wrap(True)
            card.pack_start(hint_lbl, False, False, 0)

        if ag.get("installed"):
            dot_col = (self.theme.color(self.scheme, "success")
                       if ag.get("running")
                       else self.theme.color(self.scheme, "warning"))
            state = "running" if ag.get("running") else "installed, stopped"
            _set_colored_text(
                self._agent_status_lbl,
                f"Agent {state} on port {ag.get('port')}", dot_col)
        else:
            self._agent_status_lbl.set_text("Agent not installed on this PC.")

    def _host_pair_cancel_timer(self, state):
        src = state.get("timer_src")
        if src is not None:
            state["timer_src"] = None
            try:
                GLib.source_remove(src)
            except Exception:
                pass

    def _stop_host_pairing(self, state=None):
        st = state if state is not None else getattr(self, "_host_pair", None)
        if st is None:
            return
        st["alive"] = False
        self._host_pair_cancel_timer(st)
        if getattr(self, "_host_pair", None) is st:
            self._host_pair = None

    def _host_pair_client(self, state):
        return core.AgentClient("127.0.0.1", state["port"], state["token"])

    def _host_pair_start(self, state):
        if not state.get("alive") or state.get("pin_lbl") is None:
            return
        self._host_pair_cancel_timer(state)
        state["req_seq"] = state.get("req_seq", 0) + 1
        seq = state["req_seq"]
        state["deadline"] = 0.0
        state["last_shown_sec"] = None
        if state.get("new_btn") is not None:
            state["new_btn"].set_sensitive(False)
        _set_colored_text(
            state["countdown_lbl"],
            "Starting pairing\u2026",
            self.theme.color(self.scheme, "secondaryText"),
        )
        threading.Thread(
            target=self._host_pair_start_worker,
            args=(state, seq),
            daemon=True,
            name="coregauge-pair-start",
        ).start()

    def _host_pair_start_worker(self, state, seq):
        try:
            res = self._host_pair_client(state).pair_start()
        except core.AgentError as exc:
            msg = ("Update the agent to use 4-digit PIN pairing."
                   if exc.code == 404 else exc.friendly)
            GLib.idle_add(self._host_pair_started, state, seq, None, 0.0, msg)
            return
        except Exception as exc:
            GLib.idle_add(self._host_pair_started, state, seq, None, 0.0, str(exc))
            return
        code = core.normalize_code(res.get("code"))
        raw_exp = res.get("expiresIn", 120)
        exp = (float(raw_exp)
               if isinstance(raw_exp, (int, float)) and not isinstance(raw_exp, bool) and raw_exp > 0
               else 120.0)
        if code is None:
            GLib.idle_add(
                self._host_pair_started,
                state,
                seq,
                None,
                0.0,
                "Agent returned an invalid pairing code.",
            )
            return
        nonce = self._host_pair_session(state)
        GLib.idle_add(self._host_pair_started, state, seq, code, exp, None)
        # The agent drops the PIN once it is used, locked or replaced (another
        # window, `agent.py --pair`). Showing it past that point only earns
        # the other device a "wrong code", so follow the agent's view of it.
        end = time.monotonic() + exp
        while nonce and time.monotonic() < end - 2:
            time.sleep(1.5)
            if not state.get("alive") or seq != state.get("req_seq"):
                return
            now = self._host_pair_session(state)
            if now is not None and now != nonce and time.monotonic() < end - 2:
                GLib.idle_add(self._host_pair_gone, state, seq, bool(now))
                return

    def _host_pair_session(self, state):
        """The agent's current pairNonce, "" when no PIN is active, None when
        the agent did not answer."""
        try:
            res = self._host_pair_client(state).pair_discover(timeout=3)
        except Exception:
            return None
        return str(res.get("pairNonce") or "") if res.get("pairing") else ""

    def _host_pair_gone(self, state, seq, replaced):
        if not state.get("alive") or seq != state.get("req_seq"):
            return False
        self._host_pair_clear(state, (
            "A newer code was started on this PC \u2014 press New code to show one here"
            if replaced else
            "That code was used or locked \u2014 press New code for another"))
        self._refresh_paired_devices(state)
        return False

    def _host_pair_clear(self, state, text):
        """Take the PIN off the screen and out of the QR code; say why."""
        self._host_pair_cancel_timer(state)
        state["deadline"] = 0.0
        state["last_shown_sec"] = 0
        state["pin_lbl"].set_text("\u2014 \u2014 \u2014 \u2014")
        self._host_pair_update_qr(state, None)
        _set_colored_text(state["countdown_lbl"], text,
                          self.theme.color(self.scheme, "warning"))

    def _host_pair_update_qr(self, state, code):
        """Sync host pairing URI and QR code with the active /pair/start PIN
        (or omit code= when inactive/expired)."""
        state["active_code"] = code
        uri = core.pair_uri(
            state["host_for_url"],
            state["port"],
            state["token"],
            state.get("hostname", ""),
            code=code,
        )
        state["pair_uri"] = uri
        qr_slot = state.get("qr_slot")
        if qr_slot is None or qr_slot.get_parent() is None:
            return
        state["qr_seq"] = state.get("qr_seq", 0) + 1
        qr_slot._qr_seq = state["qr_seq"]
        threading.Thread(target=self._qr_worker, args=(qr_slot, uri),
                         daemon=True).start()

    def _host_pair_started(self, state, seq, code, expires_in, error):
        pin_lbl = state.get("pin_lbl")
        if (not state.get("alive")
                or seq != state.get("req_seq")
                or pin_lbl is None
                or pin_lbl.get_parent() is None):
            return False
        if state.get("new_btn") is not None:
            state["new_btn"].set_sensitive(True)
        self._host_pair_cancel_timer(state)
        if error is not None or not code:
            state["deadline"] = 0.0
            state["last_shown_sec"] = None
            pin_lbl.set_text("\u2014 \u2014 \u2014 \u2014")
            self._host_pair_update_qr(state, None)
            _set_colored_text(
                state["countdown_lbl"],
                error or "Could not start pairing.",
                self.theme.color(self.scheme, "danger"),
            )
            return False
        pin_lbl.set_text(core.format_pair_code(code))
        self._host_pair_update_qr(state, code)
        state["deadline"] = time.monotonic() + float(expires_in)
        state["last_shown_sec"] = None
        self._host_pair_tick(state)
        if state.get("alive") and state["deadline"] > time.monotonic():
            state["timer_src"] = GLib.timeout_add(250, self._host_pair_tick, state)
        self._refresh_paired_devices(state)
        return False

    def _host_pair_tick(self, state):
        pin_lbl = state.get("pin_lbl")
        if not state.get("alive") or pin_lbl is None or pin_lbl.get_parent() is None:
            state["timer_src"] = None
            return False
        rem_float = state.get("deadline", 0.0) - time.monotonic()
        if rem_float <= 0:
            state["timer_src"] = None  # this call is the timer: returning False ends it
            self._host_pair_clear(state, "Code expired \u2014 press New code")
            return False
        rem = max(1, math.ceil(rem_float))
        if rem != state.get("last_shown_sec"):
            state["last_shown_sec"] = rem
            col_tok = "warning" if rem <= 15 else "secondaryText"
            _set_colored_text(
                state["countdown_lbl"],
                f"Expires in {rem}s",
                self.theme.color(self.scheme, col_tok),
            )
        return True

    def _refresh_paired_devices(self, state, clear_status=False):
        box = state.get("devices_box")
        if not state.get("alive") or box is None or box.get_parent() is None:
            return
        if clear_status and state.get("devices_status_lbl") is not None:
            state["devices_status_lbl"].set_text("")
        for child in box.get_children():
            box.remove(child)
        devices = core.list_paired_devices(path=state.get("store_path"))
        if not devices:
            box.pack_start(self._label("No paired devices yet.", "caption"),
                           False, False, 0)
        else:
            for dev in devices:
                box.pack_start(self._make_paired_device_row(state, dev),
                               False, False, 0)
        box.show_all()

    def _make_paired_device_row(self, state, dev):
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        row.get_style_context().add_class("proc")
        info = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        dev_id = str(dev.get("id") or "")
        dev_label = str(dev.get("label") or "Paired Device")
        name_lbl = self._label(dev_label, "proc-name")
        name_lbl.set_ellipsize(Pango.EllipsizeMode.END)
        info.pack_start(name_lbl, False, False, 0)

        parts = []
        ip = str(dev.get("ip") or "").strip()
        if ip:
            parts.append(ip)
        parts.append(f"Paired {_fmt_pair_timestamp(dev.get('createdAt'))}")
        parts.append(f"Last used {_fmt_pair_timestamp(dev.get('lastUsedAt'))}")
        meta_lbl = self._label(" \u00b7 ".join(parts), "caption")
        meta_lbl.set_line_wrap(True)
        info.pack_start(meta_lbl, False, False, 0)
        row.pack_start(info, True, True, 0)

        rev_btn = Gtk.Button(label="Revoke")
        rev_btn.get_style_context().add_class("btn")
        rev_btn.set_valign(Gtk.Align.CENTER)
        rev_btn.connect(
            "clicked",
            lambda b, did=dev_id, dlab=dev_label: self._host_pair_revoke(state, did, dlab, b),
        )
        row.pack_start(rev_btn, False, False, 0)
        return row

    def _host_pair_revoke(self, state, device_id, device_label, button):
        if not state.get("alive") or not device_id:
            return
        button.set_sensitive(False)
        button.set_label("Revoking\u2026")
        threading.Thread(
            target=self._host_pair_revoke_worker,
            args=(state, device_id, device_label, button),
            daemon=True,
            name="coregauge-pair-revoke",
        ).start()

    def _host_pair_revoke_worker(self, state, device_id, device_label, button):
        try:
            revoked = core.revoke_paired_device(
                device_id,
                host="127.0.0.1",
                port=state["port"],
                token=state["token"],
                path=state.get("store_path"),
            )
        except core.AgentError as exc:
            GLib.idle_add(self._host_pair_revoked, state, device_label, button, False, exc.friendly)
            return
        except Exception as exc:
            GLib.idle_add(self._host_pair_revoked, state, device_label, button, False, str(exc))
            return
        GLib.idle_add(self._host_pair_revoked, state, device_label, button, bool(revoked), None)

    def _host_pair_revoked(self, state, device_label, button, revoked, error):
        box = state.get("devices_box")
        if not state.get("alive") or box is None or box.get_parent() is None:
            return False
        status_lbl = state.get("devices_status_lbl")
        if error is not None:
            button.set_sensitive(True)
            button.set_label("Revoke")
            msg = f"Could not revoke {device_label}: {error}"
            if status_lbl is not None:
                _set_colored_text(status_lbl, msg, self.theme.color(self.scheme, "danger"))
            if hasattr(self, "_toast"):
                self._toast(msg, True)
            return False
        self._refresh_paired_devices(state)
        msg = (f"Revoked {device_label}."
               if revoked else f"{device_label} was already revoked.")
        if status_lbl is not None:
            _set_colored_text(status_lbl, msg, self.theme.color(self.scheme, "success"))
        if hasattr(self, "_toast"):
            self._toast(msg)
        return False

    def _build_view_section(self, card):
        """Link and QR code of this PC's view-only page. The agent makes the
        key on the first click, so nobody has a link nobody asked for."""
        ag = core.local_agent_status()
        lan = core.lan_ip()
        about = self._label(
            "Opens this PC's readings and programs on any device on your network, without an "
            "app. It can't end programs, restart or shut down. Whoever has the link can see "
            "them, and a new link ends the old one.", "caption")
        about.set_line_wrap(True)
        card.pack_start(about, False, False, 0)
        slot = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        card.pack_start(slot, False, False, 0)
        if not ag.get("running") or not ag.get("token") or not lan:
            why = ("Start this PC's agent to get a link." if lan or not ag.get("running")
                   else "Connect this PC to a network to get a link.")
            slot.pack_start(self._label(why, "caption"), False, False, 0)
            return
        client = core.AgentClient(lan, ag.get("port"), ag.get("token"))
        show = Gtk.Button(label="Show link")
        show.get_style_context().add_class("btn")
        show.set_halign(Gtk.Align.START)
        show.connect("clicked", lambda b: self._view_link(slot, client, b))
        slot.pack_start(show, False, False, 0)
        self._view_status_lbl = self._label("", "caption")
        self._view_status_lbl.set_line_wrap(True)
        card.pack_start(self._view_status_lbl, False, False, 0)

    def _view_link(self, slot, client, button, renew=False):
        button.set_sensitive(False)
        threading.Thread(target=self._view_link_worker, args=(slot, client, button, renew),
                         daemon=True).start()

    def _view_link_worker(self, slot, client, button, renew):
        try:
            url = core.view_url(client.host, client.port, client.view_key(renew))
        except core.AgentError as exc:
            GLib.idle_add(self._view_link_failed, button, exc.friendly)
        else:
            GLib.idle_add(self._fill_view_link, slot, client, url, self._qr_png(url), renew)

    def _view_link_failed(self, button, message):
        if button.get_parent() is None:  # settings closed before the agent answered
            return False
        button.set_sensitive(True)
        _set_colored_text(self._view_status_lbl, f"No link: {message}",
                          self.theme.color(self.scheme, "danger"))
        return False

    def _fill_view_link(self, slot, client, url, png_bytes, renewed):
        if slot.get_parent() is None:  # settings closed before the agent answered
            return False
        for child in slot.get_children():
            slot.remove(child)
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        qr_slot = Gtk.Box()
        qr_slot.set_size_request(128, 128)
        row.pack_start(qr_slot, False, False, 0)
        col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        col.set_valign(Gtk.Align.CENTER)
        link = self._label(url, "detail")
        link.set_selectable(True)
        link.set_ellipsize(Pango.EllipsizeMode.END)
        col.pack_start(link, False, False, 0)
        for text, action in (
                ("Copy link", lambda b: self._copy(url, "Browser link")),
                ("Open here", lambda b: webbrowser.open(url)),
                ("Make a new link", lambda b: self._view_link(slot, client, b, renew=True))):
            btn = Gtk.Button(label=text)
            btn.get_style_context().add_class("btn")
            btn.connect("clicked", action)
            col.pack_start(btn, False, False, 0)
        row.pack_start(col, True, True, 0)
        slot.pack_start(row, False, False, 0)
        slot.show_all()
        self._fill_qr(qr_slot, png_bytes)
        _set_colored_text(self._view_status_lbl,
                          "New link made. The old one no longer works." if renewed else "",
                          self.theme.color(self.scheme, "success"))
        return False

    def _build_prefs_section(self, card):
        grid = Gtk.Grid()
        grid.set_column_spacing(10)
        grid.set_row_spacing(8)

        interval = Gtk.ComboBoxText()
        for val in (1, 2, 3, 5, 10):
            interval.append_text(f"{val} s")
        try:
            idx = (1, 2, 3, 5, 10).index(int(self.cfg.get("interval", 3)))
        except ValueError:
            idx = 2
        interval.set_active(idx)
        self._set["interval"] = interval
        self._field_row(card, grid, 0, "Poll every", interval)

        theme_seg = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        theme_seg.get_style_context().add_class("seg")
        self._make_seg(theme_seg, (("dark", "Dark"), ("light", "Light")),
                       self._on_theme, active_key=self.scheme)
        self._field_row(card, grid, 1, "Theme", theme_seg)

        autostart = Gtk.Switch()
        autostart.set_active(bool(self.cfg.get("launchAtLogin"))
                             or core.autostart_enabled())
        autostart.set_halign(Gtk.Align.END)
        autostart.connect("state-set", self._on_autostart)
        self._field_row(card, grid, 2, "Launch at login", autostart)

        ver_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        ver_lbl = self._label(f"v{core.VERSION}", "detail")
        check_btn = Gtk.Button(label="Check for updates")
        check_btn.get_style_context().add_class("btn")
        check_btn.connect("clicked", lambda b: self._start_update_check(manual=True))
        ver_row.pack_start(ver_lbl, False, False, 0)
        ver_row.pack_start(check_btn, False, False, 0)
        self._field_row(card, grid, 3, "Version", ver_row)
        card.pack_start(grid, False, False, 0)

        self._update_check_btn = check_btn
        self._update_status_lbl = self._label("", "caption")
        self._update_status_lbl.set_line_wrap(True)
        if self._update[0] in ("ready", "available"):
            self._show_update_status(*self._update)
        card.pack_start(self._update_status_lbl, False, False, 0)

        note = self._label(
            "The agent samples at 1 Hz no matter what; polling faster only "
            "shows it sooner. Polling pauses completely while the window is "
            "minimised.", "caption")
        note.set_line_wrap(True)
        card.pack_start(note, False, False, 0)

    def _on_theme(self, key):
        if self.scheme != key:
            self.scheme = key
            self.cfg["theme"] = key
            self._apply_css()
            # re-render dynamic colours for the new scheme
            for pill in self._conn_pills:
                pill[0].override_background_color(NORMAL, Gdk.RGBA())
            if self.snap:
                self._on_snapshot(self.snap)
            else:
                self._set_conn(self.state)
            for w in self._stale_widgets():
                w.queue_draw()
            hp = getattr(self, "_host_pair", None)
            if hp is not None and hp.get("alive") and hp.get("deadline", 0.0) > time.monotonic():
                hp["last_shown_sec"] = None
                self._host_pair_tick(hp)

    def _stale_widgets(self):
        out = [self.ring_cpu, self.ring_gpu, self.spark_cpu, self.spark_gpu,
               self.mem_bar, self.disk_bar]
        return out

    def _on_autostart(self, switch, state):
        ok = core.set_autostart(state)
        self.cfg["launchAtLogin"] = ok
        try:
            core.save_config(self.cfg)
        except OSError:
            pass

    def _copy(self, text, what):
        if not text:
            self._toast(f"Nothing to copy ({what}).", True)
            return
        clipboard = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
        clipboard.set_text(text, -1)
        clipboard.store()
        self._toast(f"Copied {what}.")

    def _monitor_this_pc(self, ag):
        host = self._set.get("host")
        port = self._set.get("port")
        tok = self._set.get("token")
        if host is None:
            return
        host.set_text("127.0.0.1")
        port.set_text(str(ag.get("port", 8770)))
        if ag.get("token"):
            tok.set_text(str(ag.get("token")))
        exp = self._set.get("other_expander")
        if exp is not None:
            exp.set_expanded(True)
        self._set_test_result("Filled in from the local agent — press Save "
                              "(Done) to apply.", False)

    def _agent_set(self, want):
        threading.Thread(target=self._agent_set_worker, args=(want,),
                         daemon=True).start()

    def _agent_set_worker(self, want):
        ok, msg = core.set_agent_running(want)
        verb = "start" if want else "stop"
        if ok:
            GLib.idle_add(self._toast, f"Agent {verb}ed.")
        else:
            GLib.idle_add(self._toast, f"Could not {verb} the agent: {msg}", True)

    def _qr_worker(self, slot, uri):
        seq = getattr(slot, "_qr_seq", None)
        GLib.idle_add(self._fill_qr, slot, self._qr_png(uri), seq)

    def _fill_qr(self, slot, png_bytes, seq=None):
        if slot.get_parent() is None:  # settings closed before QR was ready
            return False
        if seq is not None and getattr(slot, "_qr_seq", None) != seq:
            return False
        for child in slot.get_children():
            slot.remove(child)
        qr_widget = self._make_qr_widget(png_bytes, 128)
        if qr_widget is None:
            import shutil
            if shutil.which("pacman"):
                qr_cmd = "sudo pacman -S qrencode"
            elif shutil.which("apt-get") or shutil.which("apt"):
                qr_cmd = "sudo apt install qrencode"
            elif shutil.which("dnf"):
                qr_cmd = "sudo dnf install qrencode"
            elif shutil.which("zypper"):
                qr_cmd = "sudo zypper install qrencode"
            elif shutil.which("apk"):
                qr_cmd = "sudo apk add libqrencode-tools"
            else:
                qr_cmd = "install qrencode"
            qr_hint = self._label(f"QR unavailable\n({qr_cmd})", "caption")
            qr_hint.set_justify(Gtk.Justification.CENTER)
            qr_hint.set_valign(Gtk.Align.CENTER)
            slot.pack_start(qr_hint, True, True, 0)
        else:
            slot.pack_start(qr_widget, False, False, 0)
        slot.show_all()
        return False

    def _fw_worker(self, fw_lbl, port):
        GLib.idle_add(self._fill_fw, fw_lbl, *core.firewall_status(port))

    def _fill_fw(self, fw_lbl, fw_name, fw_hint):
        if fw_lbl.get_parent() is None:
            return False
        if fw_hint:
            fw_text = (f"Firewall detected ({fw_name}) \u2014 if your "
                       f"phone can't connect, allow the port:  {fw_hint}")
            fw_col = self.theme.color(self.scheme, "warning")
        else:
            fw_text = ("No active host firewall detected \u2014 the agent "
                       "should be reachable on your LAN.")
            fw_col = self.theme.color(self.scheme, "secondaryText")
        _set_colored_text(fw_lbl, fw_text, fw_col)
        return False

    def _set_test_result(self, text, failed):
        col = self.theme.color(self.scheme, "danger" if failed else "success")
        _set_colored_text(self._test_result, text, col)

    def _update_tick(self):
        """At launch and every UPDATE_TICK_SECONDS. A failed check is still due,
        so it is tried again on the next tick."""
        version = core.installed_update()
        if version:
            self._set_update("ready", version)
        elif core.is_update_check_due(self.cfg) and core.update_checks_enabled():
            self._start_update_check()
        return True

    def _start_update_check(self, manual=False, install=None):
        if manual and self._update_check_btn is not None:
            self._update_check_btn.set_sensitive(False)
        if manual and self._update_status_lbl is not None:
            self._update_status_lbl.set_text("Checking for updates\u2026")

        def worker():
            state, payload = core.update_app(install=install)
            GLib.idle_add(self._on_update_checked, state, payload, manual, install)

        threading.Thread(target=worker, daemon=True,
                         name="coregauge-gui-update-check").start()

    def _on_update_checked(self, state, payload, manual=False, install=None):
        if state != "error":
            core.record_update_check(self.cfg)
        if state in ("ready", "available"):
            self._set_update(state, payload)
        if install:
            self.update_btn.set_sensitive(True)
            if state != "ready":  # could not install it here: offer the download
                self._set_update(*self._update)
                self._open_release_page()
        if self._update_check_btn is not None:
            self._update_check_btn.set_sensitive(True)
        if manual and self._update_status_lbl is not None:
            self._show_update_status(state, payload)
        return False

    def _set_update(self, state, payload):
        self._update = (state, payload)
        self.update_btn.set_label("Relaunch to update" if state == "ready"
                                  else f"Update v{payload['version']}")
        self.update_btn.show()
        # Nobody is looking at the tray copy, so it can switch over by itself.
        # An open window waits for the button.
        if (state == "ready" and not self.win.get_visible() and not self._pend
                and not any(isinstance(w, Gtk.Dialog) and w.get_visible()
                            for w in Gtk.Window.list_toplevels())):
            self._restart_app()

    def _show_update_status(self, state, payload):
        color = "success"
        if state == "ready":
            text = f"v{payload} is installed. Press Done, then Relaunch to update."
        elif state == "available":
            text = f"Update available: v{payload['version']}"
        elif state == "current":
            text = f"Up to date (v{core.VERSION})."
        else:
            text, color = "Could not check for updates.", "warning"
        _set_colored_text(self._update_status_lbl, text,
                          self.theme.color(self.scheme, color))

    def _on_update_clicked(self, _btn=None):
        if self._update[0] == "ready":
            self._restart_app()
        elif core.can_install_update():
            self.update_btn.set_label("Updating\u2026")
            self.update_btn.set_sensitive(False)
            self._start_update_check(install=True)
        else:
            self._open_release_page()

    def _open_release_page(self):
        info = self._update[1]
        raw = info.get("url") if isinstance(info, dict) else None
        safe_url = core.validated_release_url(raw)
        try:
            Gio.AppInfo.launch_default_for_uri(safe_url, None)
        except Exception:
            try:
                webbrowser.open(safe_url)
            except Exception:
                pass

    def _restart_app(self):
        """Quit, then let run() start the version that is on disk now."""
        self.restart_argv = restart_argv(sys.argv[1:], hidden=not self.win.get_visible())
        self._quit_app()

    def _test_connection(self, host_e, port_e, tok_e):
        host = host_e.get_text().strip()
        try:
            port = int(port_e.get_text().strip() or 8770)
        except ValueError:
            self._set_test_result("Port must be a number.", True)
            return
        token = tok_e.get_text()
        self._set_test_result("Testing\u2026", False)

        def worker():
            client = core.AgentClient(host or "127.0.0.1", port, token)
            try:
                health = client.health()
                snap = client.snapshot()
            except core.AgentError as exc:
                GLib.idle_add(self._set_test_result, exc.friendly, True)
                return
            pc = health.get("pcName", "?")
            ver = health.get("version")
            procs = len(snap.get("processes", []) or [])
            GLib.idle_add(self._set_test_result,
                          f"Connected — {pc} (protocol v{ver}, "
                          f"{procs} processes)", False)

        threading.Thread(target=worker, daemon=True).start()

    def _stop_client_pairing(self, state=None):
        st = state if state is not None else getattr(self, "_client_pair", None)
        if st is None:
            return
        st["alive"] = False
        if getattr(self, "_client_pair", None) is st:
            self._client_pair = None

    def _client_pair_label(self):
        try:
            name = (socket.gethostname() or "").strip()
        except OSError:
            name = ""
        return f"{name} (Linux)" if name else "CoreGauge Linux"

    def _client_pair_client(self, host, port):
        return core.AgentClient(host, port)

    def _set_client_pair_status(self, state, text, color_token="secondaryText"):
        lbl = state.get("status_lbl") if state else None
        if lbl is None:
            return
        if not text:
            lbl.set_text("")
            return
        _set_colored_text(lbl, text, self.theme.color(self.scheme, color_token))

    def _select_scanned_host(self, record, state=None):
        """Explicitly pick a discovered PC to populate the PIN pairing form."""
        st = state if state is not None else getattr(self, "_client_pair", None)
        if st is None or not st.get("alive"):
            return
        host = str(record.get("host") or "").strip()
        port = int(record.get("port") or 8770)
        pc_name = str(record.get("pcName") or host or "?")
        agent_id = str(record.get("agentId") or "").strip()
        st["selected_host"] = host
        st["selected_port"] = port
        st["selected_pc"] = pc_name
        st["selected_agent_id"] = agent_id
        host_e = st.get("host_entry")
        port_e = st.get("port_entry")
        code_e = st.get("code_entry")
        if host_e is not None:
            host_e.set_text(host)
        if port_e is not None:
            port_e.set_text(str(port))
        dup_warn = (" Warning: another IP reported the same PC ID \u2014 verify "
                    "this IP on your PC screen before entering the code."
                    if record.get("duplicateAgentId") else "")
        if record.get("pairing"):
            self._set_client_pair_status(
                st,
                f"Selected {pc_name} ({host}:{port}) \u2014 enter its 4-digit code and press Pair.{dup_warn}",
                "warning" if dup_warn else "secondaryText",
            )
            if code_e is not None:
                code_e.grab_focus()
        elif record.get("legacy"):
            self._set_client_pair_status(
                st,
                f"Selected {pc_name} ({host}:{port}) \u2014 this older agent doesn't support PIN pairing. Expand Other ways to connect.{dup_warn}",
                "warning",
            )
        else:
            self._set_client_pair_status(
                st,
                f"Selected {pc_name} ({host}:{port}) \u2014 open Pairing on that PC first, then enter its 4-digit code.{dup_warn}",
                "warning",
            )
            if code_e is not None:
                code_e.grab_focus()

    def _client_pair_submit(self, state=None):
        """Redeem a 4-digit PIN against one explicitly chosen or typed LAN host."""
        st = state if state is not None else getattr(self, "_client_pair", None)
        if st is None or not st.get("alive"):
            return
        host_e = st.get("host_entry")
        port_e = st.get("port_entry")
        code_e = st.get("code_entry")
        host = host_e.get_text().strip() if host_e is not None else ""
        if not host:
            self._set_client_pair_status(
                st, "Pick a PC from Scan LAN or enter a host IP first.", "danger")
            return
        raw_port = port_e.get_text().strip() if port_e is not None else ""
        try:
            port = int(raw_port or 8770)
            if not (1 <= port <= 65535):
                raise ValueError()
        except ValueError:
            self._set_client_pair_status(
                st, "Port must be a number between 1 and 65535.", "danger")
            return
        if not core.is_lan_host(host):
            self._set_client_pair_status(
                st, "PIN pairing is only allowed for hosts on your local network.", "danger")
            return
        raw_code = code_e.get_text() if code_e is not None else ""
        norm_code = core.normalize_code(raw_code)
        if norm_code is None:
            self._set_client_pair_status(st, "Enter a 4-digit pairing code.", "danger")
            return

        expected_agent_id = None
        sel_host = str(st.get("selected_host") or "").strip()
        sel_port = st.get("selected_port")
        sel_aid = str(st.get("selected_agent_id") or "").strip()
        if (sel_aid and sel_host and sel_port == port
                and core.normalize_pair_ip(host) == core.normalize_pair_ip(sel_host)):
            expected_agent_id = sel_aid

        st["req_seq"] = st.get("req_seq", 0) + 1
        seq = st["req_seq"]
        pair_btn = st.get("pair_btn")
        if pair_btn is not None:
            pair_btn.set_sensitive(False)
            pair_btn.set_label("Pairing\u2026")
        self._set_client_pair_status(st, f"Pairing with {host}:{port}\u2026", "secondaryText")
        label = self._client_pair_label()
        threading.Thread(
            target=self._client_pair_worker,
            args=(st, seq, host, port, norm_code, label, expected_agent_id),
            daemon=True,
            name="coregauge-client-pair",
        ).start()

    def _client_pair_worker(self, state, seq, host, port, norm_code, label,
                            expected_agent_id=None):
        try:
            res = self._client_pair_client(host, port).pair(
                norm_code, label=label, expected_agent_id=expected_agent_id,
            )
        except core.AgentError as exc:
            GLib.idle_add(self._client_pair_done, state, seq, host, port, None, exc)
            return
        except Exception as exc:
            GLib.idle_add(
                self._client_pair_done,
                state,
                seq,
                host,
                port,
                None,
                core.AgentError(0, str(exc), str(exc)),
            )
            return
        GLib.idle_add(self._client_pair_done, state, seq, host, port, res, None)

    @staticmethod
    def _format_client_pair_error(exc):
        """Friendly user message for POST /pair errors (401/429/403/400/network)."""
        if isinstance(exc, core.AgentError):
            if exc.code == 401:
                rem = exc.remaining_attempts
                if rem == 1:
                    return "Wrong pairing code \u2014 1 attempt remaining."
                if rem is not None and rem > 1:
                    return f"Wrong pairing code \u2014 {rem} attempts remaining."
                return exc.friendly
            if exc.code == 429:
                wait = exc.retry_after
                if wait is not None and wait > 0:
                    return f"Too many wrong attempts \u2014 try again in {wait}s."
                return exc.friendly
            if exc.code == 403 and "not active" in exc.message.lower():
                return "Pairing is not active on this PC \u2014 open Pairing on the host first."
            return exc.friendly or exc.message
        return str(exc)

    def _client_pair_done(self, state, seq, host, port, res, error):
        pair_btn = state.get("pair_btn")
        if (not state.get("alive")
                or seq != state.get("req_seq")
                or pair_btn is None
                or pair_btn.get_parent() is None):
            return False
        pair_btn.set_sensitive(True)
        pair_btn.set_label("Pair")
        if error is not None:
            msg = self._format_client_pair_error(error)
            self._set_client_pair_status(state, msg, "danger")
            return False

        token = res.get("token") if isinstance(res, dict) else None
        if not isinstance(token, str) or not token.strip():
            self._set_client_pair_status(
                state, "Agent returned an invalid pairing response.", "danger")
            return False
        token = token.strip()
        pc_name = str(res.get("pcName") or host)
        agent_id = res.get("agentId") if isinstance(res.get("agentId"), str) else ""
        relay_url = res.get("relayUrl") if isinstance(res.get("relayUrl"), str) else ""
        dev_tok = res.get("deviceToken") if isinstance(res.get("deviceToken"), str) else ""
        has_relay = bool(relay_url.strip() and dev_tok.strip())

        self.cfg["host"] = host
        self.cfg["port"] = int(port)
        self.cfg["token"] = token
        self.cfg["agentId"] = agent_id
        self.cfg["relayUrl"] = relay_url.strip() if has_relay else ""
        self.cfg["deviceToken"] = dev_tok.strip() if has_relay else ""
        try:
            core.save_config(self.cfg)
        except OSError as exc:
            self._set_client_pair_status(
                state, f"Paired, but could not save settings: {exc}", "danger")
            return False

        # Keep the manual fields in sync so pressing Done preserves the paired config.
        for key, val in (("host", host), ("port", str(port)), ("token", token)):
            w = self._set.get(key)
            if w is not None:
                w.set_text(val)
        code_e = state.get("code_entry")
        if code_e is not None:
            code_e.set_text("")
        cur_lbl = state.get("current_lbl")
        if cur_lbl is not None:
            cur_lbl.set_text(f"Currently monitoring {pc_name} ({host}:{port})")

        msg = (f"Paired with {pc_name} ({host}:{port}) \u2014 LAN and relay saved."
               if has_relay else f"Paired with {pc_name} ({host}:{port}) \u2014 saved.")
        self._set_client_pair_status(state, msg, "success")

        self.snap = None
        self.last_updated = None
        self.state = "connecting"
        if hasattr(self, "_set_conn"):
            self._set_conn("connecting")
        if hasattr(self, "_set_stale"):
            self._set_stale(False)
        if hasattr(self, "_refresh_visibility"):
            self._refresh_visibility()
        if getattr(self, "poller", None) is not None:
            self.poller.poll_now()
        hp = getattr(self, "_host_pair", None)
        if hp is not None and hp.get("alive"):
            self._refresh_paired_devices(hp)
        if hasattr(self, "_toast"):
            self._toast(msg)
        return False

    def _scan_lan(self, scan_btn, port_e, state=None):
        st = state if state is not None else getattr(self, "_client_pair", None)
        try:
            port = int(port_e.get_text().strip() or 8770)
            if not (1 <= port <= 65535):
                port = 8770
        except (ValueError, AttributeError):
            port = 8770
        seq = None
        if st is not None:
            st["scan_seq"] = st.get("scan_seq", 0) + 1
            seq = st["scan_seq"]
        scan_btn.set_sensitive(False)
        scan_btn.set_label("Scanning\u2026")

        saved_host = str((getattr(self, "cfg", None) or {}).get("host") or "").strip()
        extra_hosts = [saved_host] if saved_host else None

        def worker():
            found = core.scan_lan_pairable(port, extra_hosts=extra_hosts)
            GLib.idle_add(self._scan_done, scan_btn, found, port, st, seq)

        threading.Thread(target=worker, daemon=True, name="coregauge-lan-scan").start()

    def _scan_done(self, scan_btn, found, port=8770, state=None, seq=None):
        st = state if state is not None else getattr(self, "_client_pair", None)
        if st is not None and (not st.get("alive")
                               or (seq is not None and seq != st.get("scan_seq"))):
            return False
        if scan_btn.get_parent() is None or self._scan_box.get_parent() is None:
            return False
        scan_btn.set_sensitive(True)
        scan_btn.set_label("Scan LAN")
        results = list(found or [])
        if st is not None:
            st["scan_results"] = results
        for child in self._scan_box.get_children():
            self._scan_box.remove(child)
        if not results:
            lbl = self._label("No agents found on the local networks.",
                              "caption")
            self._scan_box.pack_start(lbl, False, False, 0)
        else:
            hdr = self._label(f"{len(results)} PC(s) found \u2014 pick one to pair:",
                              "caption")
            self._scan_box.pack_start(hdr, False, False, 0)
            if any(r.get("duplicateAgentId") for r in results):
                dup_lbl = self._label("", "caption")
                dup_lbl.set_line_wrap(True)
                _set_colored_text(
                    dup_lbl,
                    "Warning: Multiple IP addresses reported the same PC ID. "
                    "Verify your PC's IP address on its screen before pairing.",
                    self.theme.color(self.scheme, "warning"),
                )
                self._scan_box.pack_start(dup_lbl, False, False, 0)
            for r in results:
                rec = dict(r)
                rec.setdefault("port", port)
                ev = Gtk.EventBox()
                inner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
                inner.get_style_context().add_class("proc")

                info = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
                name_lbl = self._label(str(rec.get("pcName") or "?"), "proc-name")
                name_lbl.set_ellipsize(Pango.EllipsizeMode.END)
                info.pack_start(name_lbl, False, False, 0)

                addr = f"{rec['host']}:{rec['port']}"
                if rec.get("pairing"):
                    exp = rec.get("expiresIn", 0)
                    sub = (f"{addr} \u00b7 code expires in {exp}s"
                           if isinstance(exp, int) and exp > 0 else addr)
                elif rec.get("legacy"):
                    sub = f"{addr} \u00b7 older agent (manual setup)"
                else:
                    sub = f"{addr} \u00b7 not pairing right now"
                sub_lbl = self._label(sub, "caption")
                sub_lbl.set_ellipsize(Pango.EllipsizeMode.END)
                info.pack_start(sub_lbl, False, False, 0)
                inner.pack_start(info, True, True, 0)

                if rec.get("duplicateAgentId"):
                    dup_badge = Gtk.Label(label="Duplicate ID")
                    dup_badge.get_style_context().add_class("warn-pill")
                    dup_badge.set_valign(Gtk.Align.CENTER)
                    inner.pack_start(dup_badge, False, False, 0)

                if rec.get("pairing"):
                    badge = Gtk.Label(label="Ready to pair")
                    badge.get_style_context().add_class("ready-pill")
                    badge.set_valign(Gtk.Align.CENTER)
                    inner.pack_start(badge, False, False, 0)

                pick_btn = Gtk.Button(label="Pair" if rec.get("pairing") else "Select")
                pick_btn.get_style_context().add_class("btn")
                if rec.get("pairing"):
                    pick_btn.get_style_context().add_class("btn-accent")
                pick_btn.set_valign(Gtk.Align.CENTER)
                pick_btn.connect(
                    "clicked",
                    lambda b, item=rec, s=st: self._select_scanned_host(item, s),
                )
                inner.pack_start(pick_btn, False, False, 0)
                ev.add(inner)

                def _pick_row(w, e, item=rec, s=st):
                    self._select_scanned_host(item, s)
                    return False

                ev.connect("button-press-event", _pick_row)
                self._scan_box.pack_start(ev, False, False, 0)
        self._scan_box.show_all()
        return False

    # ---------------------------------------------------------- updates ----

    def _client(self):
        host = str(self.cfg.get("host", "")).strip()
        if not host:
            return None
        return core.AgentClient(host, int(self.cfg.get("port", 8770)),
                                str(self.cfg.get("token", "")))

    def _poll_target(self):
        host = str(self.cfg.get("host", "")).strip()
        if not host:
            return None
        return {"host": host, "port": int(self.cfg.get("port", 8770)),
                "token": str(self.cfg.get("token", ""))}

    def _poll_fetch(self, host, port, token):
        client = core.AgentClient(host, port, token)
        snap = client.snapshot()
        try:
            # /health is the lightest route and the only carrier for the
            # additive relay key (the snapshot shape is schema-pinned).
            self._relay_state = client.health().get("relay")
        except Exception:
            pass  # keep the last known relay state; snapshot is what matters
        return snap

    def _refresh_visibility(self):
        has_host = bool(str(self.cfg.get("host", "")).strip())
        if not has_host:
            self.connect_card.show()
            self.placeholder.hide()
            self.dash_content.hide()
        elif self.snap is None:
            self.connect_card.hide()
            self.placeholder.show()
            if self.state == "offline":
                self.ph_label.set_text("Can't connect")
                self.ph_btn.show()
                if getattr(self, "_ph_err", None) is not None:
                    self._ph_err.show()
            else:
                self.ph_label.set_text("Connecting\u2026")
                self.ph_btn.hide()
                if getattr(self, "_ph_err", None) is not None:
                    self._ph_err.hide()
            self.dash_content.hide()
        else:
            self.connect_card.hide()
            self.placeholder.hide()
            self.dash_content.show()

    def _on_snapshot(self, snap):
        self.snap = snap
        self.last_updated = time.strftime("%H:%M:%S")
        if self.state != "connected":
            self.state = "connected"
        self._set_conn("connected")
        self._set_relay_pill(self._relay_state)
        self._set_plan_badge(self._relay_state)
        self._set_stale(False)
        ctx = self.dash_content.get_style_context()
        if ctx.has_class("dimmed"):
            ctx.remove_class("dimmed")
        self._refresh_visibility()

        pc = str(snap.get("pcName", "CoreGauge"))
        self.pc_label.set_text(pc)
        self.power_pc.set_text(pc)
        self.power_os.set_text(str(snap.get("osVersion", "")))
        self.power_uptime.set_text(
            f"Uptime {core.fmt_uptime(snap.get('uptime', 0))}")
        letter = pc[:1].upper() or "P"
        col = self.theme.color(self.scheme, "cpuAccent")
        self.power_badge.set_text(letter)
        fg = Gdk.RGBA()
        fg.parse(col)
        self.power_badge.override_color(NORMAL, fg)
        bg = Gdk.RGBA()
        bg.parse(col)
        bg.alpha = 0.15
        self.power_badge.override_background_color(NORMAL, bg)

        cpu = snap.get("cpu") or {}
        usage = cpu.get("usage") or 0.0
        self.ring_cpu.set_ring(usage)
        self._set_temp_pill(self.temp_cpu, cpu.get("temperature"))
        parts = []
        if cpu.get("clockSpeed"):
            parts.append(core.fmt_ghz(cpu["clockSpeed"]))
        if cpu.get("cores"):
            parts.append(f"{cpu['cores']} cores")
        self.cpu_detail.set_text(" · ".join(parts) if parts else "\u2014")
        self.spark_cpu.push(usage)

        gpus = core.gpu_list(snap)
        self._show_more_gpus(gpus[1:])
        if gpus:
            gpu = gpus[0]
            gusage = gpu.get("usage") or 0.0
            self.ring_gpu.set_ring(gusage)
            self._set_temp_pill(self.temp_gpu, gpu.get("temperature"))
            self.gpu_name.set_text(str(gpu.get("name", "GPU")))
            self.gpu_vram.set_text(core.fmt_vram(
                gpu.get("memoryUsedGB") or 0.0, gpu.get("memoryTotalGB") or 0.0))
            self.spark_gpu.push(gusage)
        else:
            self.ring_gpu.set_ring(0.0)
            self._set_temp_pill(self.temp_gpu, None)
            self.gpu_name.set_text("No GPU sensor")
            self.gpu_vram.set_text("")

        mem = snap.get("memory") or {}
        used, total = mem.get("usedGB") or 0.0, mem.get("totalGB") or 0.0
        mem_pct = (used / total * 100.0) if total > 0 else 0.0
        tok_key = self.theme.usage_token(mem_pct)
        if tok_key == "secondaryText":
            tok_key = "cpuAccent"
        self.mem_bar.set_bar(mem_pct, tok_key)
        self.mem_detail.set_text(core.fmt_mem_string(used, total))

        dsk = snap.get("disk") or {}
        self.disk_rates.set_text(
            f"R {core.fmt_mb_s(dsk.get('readMBs') or 0.0)} · "
            f"W {core.fmt_mb_s(dsk.get('writeMBs') or 0.0)}")
        d_used, d_total = dsk.get("usedGB") or 0.0, dsk.get("totalGB") or 0.0
        d_pct = (d_used / d_total * 100.0) if d_total > 0 else 0.0
        tok_key = self.theme.usage_token(d_pct)
        if tok_key == "secondaryText":
            tok_key = "cpuAccent"
        self.disk_bar.set_bar(d_pct, tok_key)
        self.disk_detail.set_text(core.fmt_disk_size(d_used, d_total))

        net = snap.get("network") or {}
        self.net_down.set_text(
            f"\u2193 {core.fmt_kb_s(net.get('downloadKBs') or 0.0)}")
        self.net_up.set_text(
            f"\u2191 {core.fmt_kb_s(net.get('uploadKBs') or 0.0)}")

        self.uptime_value.set_text(core.fmt_uptime(snap.get("uptime") or 0.0))
        self.os_detail.set_text(str(snap.get("osVersion", "")))

        # top-3 preview (by CPU)
        procs = sorted(snap.get("processes", []) or [],
                       key=lambda p: p.get("cpuUsage") or 0.0, reverse=True)
        for child in self.top_rows.get_children():
            self.top_rows.remove(child)
        for p in procs[:3]:
            self.top_rows.pack_start(self._top_row(p), False, False, 0)
        self.top_rows.show_all()

        connected = self.state == "connected"
        self.btn_restart.set_sensitive(connected)
        self.btn_off.set_sensitive(connected)
        if connected:
            self.power_note.hide()
        else:
            self.power_note.show()

        self._rebuild_proc_rows()

    def _top_row(self, p):
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        name = self._label(str(p.get("name", "?")), "detail")
        name.set_ellipsize(Pango.EllipsizeMode.END)
        row.pack_start(name, True, True, 0)
        val = p.get("cpuUsage") or 0.0
        tok_key = self.theme.usage_token(val)
        metric = Gtk.Label(label=core.fmt_percent(val))
        metric.get_style_context().add_class("metric")
        metric.override_color(NORMAL, _gdk_rgba(self.theme, self.scheme, tok_key))
        row.pack_start(metric, False, False, 0)
        mem = Gtk.Label(label=core.fmt_process_mem(p.get("memoryMB") or 0.0))
        mem.get_style_context().add_class("caption")
        mem.set_size_request(58, -1)
        mem.set_halign(Gtk.Align.END)
        row.pack_start(mem, False, False, 0)
        return row

    def _on_error(self, exc):
        # Agent unreachable: its last relay state is no longer known.
        self._relay_state = None
        self._set_relay_pill(None)
        if self.snap is not None:
            self._set_conn("offline")
            self._set_stale(True, exc.friendly)
            ctx = self.dash_content.get_style_context()
            ctx.add_class("dimmed")
            return
        self._set_conn("offline")
        self.power_note.show()
        if str(self.cfg.get("host", "")).strip():
            if not hasattr(self, "_ph_err"):
                self._ph_err = self._label("", "caption")
                self._ph_err.set_halign(Gtk.Align.CENTER)
                self._ph_err.set_line_wrap(True)
                self.placeholder.pack_start(self._ph_err, False, False, 0)
            self._ph_err.set_text(exc.friendly)
        self._refresh_visibility()

    # ----------------------------------------------------------- toast ----

    def _toast(self, msg, failed=False):
        self.toast_lbl.set_text(msg)
        tok_key = "danger" if failed else "success"
        self.toast_lbl.override_color(
            NORMAL, _gdk_rgba(self.theme, self.scheme, tok_key))
        self.toast_box.show()
        if self._toast_src:
            GLib.source_remove(self._toast_src)
        self._toast_src = GLib.timeout_add(
            8000 if failed else 2600, self._toast_hide)

    def _toast_hide(self):
        self.toast_box.hide()
        self._toast_src = None
        return False

    # ------------------------------------------------------- lifecycle ----

    def _start_sni(self):
        """Native SNI tray; False when no panel offers one (yet)."""
        try:
            import tray_sni
            tray = tray_sni.SNITray(
                "coregauge", "CoreGauge", os.path.join(core.HERE, "icon.png"),
                self._toggle_window, self._quit_app)
            if not tray.start():
                return False
        except Exception:
            return False
        if isinstance(self._tray, Gtk.StatusIcon):
            self._tray.set_visible(False)
        self._tray = tray
        return True

    def _tray_usable(self):
        """True when the user can really see our icon. A Gtk.StatusIcon can be
        created on any desktop; without a tray it is just never embedded."""
        if isinstance(self._tray, Gtk.StatusIcon):
            return self._tray.is_embedded()
        return self._tray is not None

    def _await_tray(self):
        if self._quitting or self.win.get_visible():
            return False
        if self._tray_usable() or self._start_sni():
            return False
        if time.monotonic() < self._tray_deadline:
            return True
        self._toggle_window()
        return False

    def _build_tray(self):
        """Create a system tray indicator (native SNI tray, else Gtk.StatusIcon)."""
        icon_path = os.path.join(core.HERE, "icon.png")
        if self._start_sni():
            return

        # legacy X11 fallback: Gtk.StatusIcon (XEmbed systray, no watcher needed)
        menu = Gtk.Menu()
        show_item = Gtk.MenuItem(label="Show / Hide CoreGauge")
        show_item.connect("activate", lambda *_: self._toggle_window())
        quit_item = Gtk.MenuItem(label="Quit CoreGauge")
        quit_item.connect("activate", lambda *_: self._quit_app())
        menu.append(show_item)
        menu.append(Gtk.SeparatorMenuItem())
        menu.append(quit_item)
        menu.show_all()
        self._tray_menu = menu

        try:
            if os.path.isfile(icon_path):
                si = Gtk.StatusIcon.new_from_file(icon_path)
            else:
                si = Gtk.StatusIcon.new_from_icon_name("utilities-system-monitor")
            si.set_tooltip_text("CoreGauge")
            si.set_visible(True)
            si.connect("activate", lambda *_: self._toggle_window())
            si.connect("popup-menu", self._on_tray_popup)
            self._tray = si
        except Exception:
            self._tray = None

    def _on_tray_popup(self, icon, button, activate_time):
        self._tray_menu.popup(None, None, Gtk.StatusIcon.position_menu,
                              icon, button, activate_time)

    def _toggle_window(self):
        if self.win.get_visible():
            self.win.hide()
            self.poller.pause()
        else:
            self.win.show()  # not show_all(): that re-reveals hidden toast/notes (A-5)
            self._refresh_visibility()
            self.win.present()
            self.poller.resume()

    def _on_delete_event(self, window, event):
        if self._tray_usable() and not self._quitting:
            self.win.hide()
            self.poller.pause()
            return True
        return False

    def _quit_app(self):
        self._quitting = True
        self.poller.stop()
        self._stop_tray()
        self.win.destroy()

    def _stop_tray(self):
        tray, self._tray = self._tray, None
        if tray is not None and hasattr(tray, "stop"):
            try:
                tray.stop()  # unregister SNI objects so panels drop the icon
            except Exception:
                pass

    def _on_window_state(self, window, event):
        hidden = bool(event.new_window_state
                      & (Gdk.WindowState.ICONIFIED | Gdk.WindowState.WITHDRAWN))
        if hidden:
            # the light-weight promise: no polling at all while hidden
            self.poller.pause()
        else:
            self.poller.resume()

    def _on_destroy(self, window):
        self._stop_client_pairing()
        self._stop_host_pairing()
        self.poller.stop()
        self._stop_tray()
        Gtk.main_quit()

    def _take_shot(self):
        try:
            dlg = getattr(self, "_dlg", None)
            if (getattr(self.args, "shot_full", False)
                    and dlg is not None and dlg.get_window() is not None):
                # the Setup dialog is its own window — capture it directly
                # (the X root window grabs black under XWayland)
                root = dlg.get_window()
                alloc = dlg.get_allocation()
                w, h = alloc.width, alloc.height
            elif getattr(self.args, "shot_full", False):
                root = Gdk.get_default_root_window()
                w, h = root.get_width(), root.get_height()
            else:
                root = self.win.get_window()
                alloc = self.win.get_allocation()
                w, h = alloc.width, alloc.height
            pb = Gdk.pixbuf_get_from_window(root, 0, 0, w, h)
            if pb is not None:
                pb.savev(self.args.screenshot, "png", [], [])
                print(f"screenshot saved: {self.args.screenshot}")
            else:
                print("screenshot failed (no window pixbuf)")
        except Exception as exc:
            print(f"screenshot error: {exc}")
        if self.args.shot_exit:
            if getattr(self, "_dlg", None) is not None:
                # wake the dialog's nested run() loop, or the process hangs
                self._dlg.response(Gtk.ResponseType.CANCEL)
            self._on_destroy(None)
            return False
        return False


def _fmt_pair_timestamp(raw):
    """Format an RFC3339 timestamp for the paired-devices list (local time)."""
    text = str(raw or "").strip()
    if not text:
        return "\u2014"
    try:
        iso = text[:-1] + "+00:00" if text.endswith("Z") else text
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is not None:
            dt = dt.astimezone()
        return dt.strftime("%Y-%m-%d %H:%M")
    except (ValueError, OSError):
        return text


def _set_colored_text(label, text, color_hex):
    """Set a label's text with a Pango span color.

    GTK3: a CSS class that defines `color` beats the deprecated
    gtk_widget_override_color, so markup is the reliable route for
    dynamically colored labels (status lines, test results, notes).
    """
    esc = (str(text).replace("&", "&amp;")
           .replace("<", "&lt;").replace(">", "&gt;"))
    label.set_markup(f'<span foreground="{color_hex}">{esc}</span>')


def restart_argv(args, hidden):
    """Command line that starts this app again the way it is now."""
    keep = [a for a in args if a not in ("--setup", "--start-minimized")]
    return [sys.executable, os.path.join(core.HERE, "pulse_gui.py"), *keep,
            *(["--start-minimized"] if hidden else [])]


def run(args):
    theme = core.Theme.load()
    ui = CoreGaugeUI(args, theme)
    Gtk.main()
    if ui.restart_argv:
        os.execv(ui.restart_argv[0], ui.restart_argv)
    return 0
