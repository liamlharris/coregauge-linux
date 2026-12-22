#!/usr/bin/env python3
"""The desktop app updates its installed copy from GitHub Releases.

Installs the app with install.sh into a temporary HOME and serves a newer
release from loopback; never touches the real install or the internet. The
window part is skipped when GTK or a display is unavailable.
"""
import hashlib
import http.server
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading

REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [REPO_ROOT, os.path.join(REPO_ROOT, "gui")]

import agent  # noqa: E402
import pulse_core as core  # noqa: E402

passed = 0


def check(name, cond):
    global passed
    assert cond, f"FAIL: {name}"
    passed += 1
    print(f"  ok: {name}")


routes = {}


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = routes.get(self.path)
        self.send_response(200 if body is not None else 404)
        self.end_headers()
        self.wfile.write(body or b"")

    def log_message(self, fmt, *args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
base = f"http://127.0.0.1:{server.server_address[1]}"
threading.Thread(target=server.serve_forever, daemon=True).start()


def publish(version):
    """Serve this repository as release *version*."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel in ["agent.py", "supervise_agent.py", "theme.json"] + [
                f"gui/{n}" for n in os.listdir(os.path.join(REPO_ROOT, "gui"))
                if n.endswith((".py", ".png"))]:
            with open(os.path.join(REPO_ROOT, rel), "rb") as fh:
                data = fh.read()
            if rel in ("agent.py", "gui/pulse_core.py"):
                data = re.sub(rb'(?m)^((?:APP_)?VERSION) = ".*"',
                              rb'\1 = "' + version.encode() + rb'"', data)
            info = tarfile.TarInfo(f"coregauge-linux-{version}/{rel}")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    tar, name = buf.getvalue(), f"coregauge-linux-v{version}.tar.gz"
    routes["/tar"] = tar
    routes["/sums"] = f"{hashlib.sha256(tar).hexdigest()}  {name}\n".encode()
    routes["/latest"] = json.dumps({
        "tag_name": f"v{version}", "draft": False, "prerelease": False,
        "assets": [{"name": name, "browser_download_url": f"{base}/tar"},
                   {"name": "SHA256SUMS", "browser_download_url": f"{base}/sums"}]}).encode()


tmp = tempfile.mkdtemp(prefix="pulse_gui_upd_")
dest = os.path.join(tmp, ".local", "share", "pulse-agent")
agent.LOG_PATH = os.path.join(tmp, "test-agent.log")
env = {k: v for k, v in os.environ.items() if k != "PULSE_INSTALL_DIR"}
for name in ("PULSE_NO_UPDATE_CHECK", "PULSE_NO_AUTO_UPDATE"):
    os.environ.pop(name, None)
os.environ["PULSE_UPDATE_URL"] = f"{base}/latest"


def install():
    shutil.rmtree(dest, ignore_errors=True)
    subprocess.run(["bash", os.path.join(REPO_ROOT, "install.sh"), "--no-service"],
                   env={**env, "HOME": tmp}, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, check=True)


def set_config(**changes):
    path = os.path.join(dest, "config.json")
    with open(path, encoding="utf-8") as fh:
        cfg = json.load(fh)
    cfg.update(changes)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh)


try:
    # 1. A fresh install has everything the window needs to open
    install()
    r = subprocess.run([sys.executable, "-c", "import pulse_core; pulse_core.Theme.load()"],
                       cwd=os.path.join(dest, "gui"), capture_output=True, text=True)
    check("a fresh install finds its theme", r.returncode == 0)

    # 2. The installed copy updates itself
    core.REPO_ROOT = dest
    publish(core.VERSION)
    check("same version: nothing to do", core.update_app() == ("current", None))
    check("no newer version on disk yet", core.installed_update() is None)
    with open(os.path.join(dest, "config.json"), encoding="utf-8") as fh:
        config_before = fh.read()
    publish("99.0.0")
    check("newer release is installed", core.update_app() == ("ready", "99.0.0"))
    check("agent and desktop app are both new",
          agent.desktop_app_version(dest) == "99.0.0"
          and agent._declared_version(os.path.join(dest, "agent.py"), "APP_VERSION") == "99.0.0")
    with open(os.path.join(dest, "config.json"), encoding="utf-8") as fh:
        check("settings and token kept", fh.read() == config_before)
    routes.clear()
    check("an update the agent installed is noticed without the network",
          core.installed_update() == "99.0.0" and core.update_app() == ("ready", "99.0.0"))

    # 3. Settings
    install()
    publish("99.0.0")
    set_config(autoUpdate=False)
    state, info = core.update_app()
    check("autoUpdate off: offered, not installed",
          state == "available" and info["version"] == "99.0.0" and core.installed_update() is None)
    check("autoUpdate off: installed when asked", core.update_app(install=True) == ("ready", "99.0.0"))
    check("checks are on", core.update_checks_enabled())
    set_config(checkUpdates=False)
    check("checkUpdates off", not core.update_checks_enabled())

    # 4. Failures
    install()
    routes["/sums"] = b"0" * 64 + b"  coregauge-linux-v99.0.0.tar.gz\n"
    state, info = core.update_app()
    check("bad checksum: offered, not installed",
          state == "available" and core.installed_update() is None)
    routes.clear()
    check("GitHub unreachable: error", core.update_app()[0] == "error")

    # 5. A git checkout is never overwritten
    publish("99.0.0")
    os.mkdir(os.path.join(dest, ".git"))
    check("git checkout: offered, not installed, even when asked",
          core.update_app(install=True)[0] == "available" and not core.can_install_update()
          and agent._declared_version(os.path.join(dest, "gui", "pulse_core.py"), "VERSION") == core.VERSION)
    os.rmdir(os.path.join(dest, ".git"))

    # 6. The window
    try:
        import gi
        gi.require_version("Gtk", "3.0")
        from gi.repository import Gtk
        if not Gtk.init_check(sys.argv)[0]:
            raise ImportError("no display")
        import pulse_ui
    except (ImportError, ValueError) as exc:
        print(f"  window checks skipped ({exc})")
    else:
        ui = pulse_ui.CoreGaugeUI.__new__(pulse_ui.CoreGaugeUI)
        ui.cfg, ui.scheme, ui.theme = {}, "dark", core.Theme.load()
        ui.win, ui.update_btn = Gtk.Window(), Gtk.Button()
        ui._pend = ui._update_status_lbl = ui._update_check_btn = None
        ui._update = ("current", None)
        restarts, opened, recorded = [], [], []
        ui._restart_app = lambda: restarts.append(ui.win.get_visible())
        ui._open_release_page = lambda: opened.append(1)
        core.record_update_check = lambda cfg: recorded.append(1)

        ui.win.show()
        ui._on_update_checked("error", "offline")
        check("failed check: no button, tried again later",
              not ui.update_btn.get_visible() and not recorded)
        ui._on_update_checked("available", {"version": "99.0.0"})
        check("offered in the header", ui.update_btn.get_visible()
              and ui.update_btn.get_label() == "Update v99.0.0" and recorded)
        ui._on_update_checked("ready", "99.0.0")
        check("installed: the open window is left alone",
              ui.update_btn.get_label() == "Relaunch to update" and not restarts)
        ui._on_update_checked("error", "offline")
        check("a later failed check keeps the button",
              ui.update_btn.get_label() == "Relaunch to update")
        ui._on_update_clicked()
        check("the button restarts", restarts == [True])
        core.installed_update = lambda: "99.0.0"
        ui.win.hide()
        ui._pend = {"action": "shutdown"}
        ui._update_tick()
        check("hidden during a shutdown countdown: waits", len(restarts) == 1)
        ui._pend = None
        dlg = Gtk.Dialog()
        dlg.show()
        ui._update_tick()
        check("hidden with a dialog open: waits", len(restarts) == 1)
        dlg.destroy()
        ui._update_tick()
        check("hidden in the tray: restarts by itself", restarts == [True, False])
        ui._update = ("available", {"version": "99.0.0"})
        core.can_install_update = lambda: False
        ui._on_update_clicked()
        check("git checkout: the button opens the release page", opened == [1])

        check("restart keeps the arguments and the hidden state",
              pulse_ui.restart_argv(["--host", "pc", "--setup"], hidden=True)[1:]
              == [os.path.join(core.HERE, "pulse_gui.py"), "--host", "pc", "--start-minimized"]
              and pulse_ui.restart_argv(["--start-minimized"], hidden=False)[2:] == [])
finally:
    server.shutdown()
    shutil.rmtree(tmp, ignore_errors=True)

print(f"test_gui_update: {passed} passed")
