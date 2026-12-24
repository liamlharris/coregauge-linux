"""Unit tests for GitHub Releases update checker (agent.py + gui/pulse_core.py).

Uses a local ThreadingHTTPServer via PULSE_UPDATE_URL; never touches the real
config.json or agent.log, and never reaches out to the public internet.
"""
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time

REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, REPO_ROOT)
sys.path.insert(0, os.path.join(REPO_ROOT, "gui"))

import agent
import pulse_core as core

_tmpdir = tempfile.mkdtemp(prefix="pulse_upd_test_")
agent.LOG_PATH = os.path.join(_tmpdir, "test-agent.log")
core.CONFIG_DIR = os.path.join(_tmpdir, "gui-cfg")
core.CONFIG_PATH = os.path.join(core.CONFIG_DIR, "config.json")
# load_config() falls back to the legacy path when CONFIG_PATH is absent —
# isolate that too, or a real ~/.config/pulse-gui/config.json leaks in.
core.LEGACY_CONFIG_PATH = os.path.join(_tmpdir, "gui-cfg-legacy", "config.json")

PASS = 0


def check(name, cond):
    global PASS
    assert cond, f"FAIL: {name}"
    PASS += 1
    print(f"  ok: {name}")


class _MockState:
    status = 200
    body = b"{}"
    delay = 0.0
    last_headers = {}


class _MockHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        _MockState.last_headers = {k.lower(): v for k, v in self.headers.items()}
        if _MockState.delay > 0:
            time.sleep(_MockState.delay)
        self.send_response(_MockState.status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        try:
            self.wfile.write(_MockState.body)
        except OSError:
            pass

    def log_message(self, format, *args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
port = server.server_address[1]
base_url = f"http://127.0.0.1:{port}/repos/liamlharris/coregauge-linux/releases/latest"
srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
srv_thread.start()

old_env_url = os.environ.get("PULSE_UPDATE_URL")

try:
    # 1. Semver parsing and comparison
    check("parse v1.2.3", agent.parse_semver("v1.2.3") == (1, 2, 3))
    check("parse 1.0", agent.parse_semver("1.0") == (1, 0, 0))
    check("parse V2.10.4-rc1", agent.parse_semver("V2.10.4-rc1") == (2, 10, 4))
    check("parse invalid returns None", agent.parse_semver("latest") is None)
    check("parse empty/None returns None",
          agent.parse_semver("") is None and agent.parse_semver(None) is None)

    check("newer patch", agent.is_newer_version("1.0.0", "v1.0.1") is True)
    check("newer minor", agent.is_newer_version("1.0.0", "1.1.0") is True)
    check("newer major", agent.is_newer_version("1.9.9", "v2.0.0") is True)
    check("same version", agent.is_newer_version("1.0.0", "v1.0.0") is False)
    check("same 1.0 vs 1.0.0", agent.is_newer_version("1.0", "v1.0.0") is False)
    check("older version", agent.is_newer_version("1.2.0", "v1.1.9") is False)
    check("invalid latest", agent.is_newer_version("1.0.0", "bad") is False)

    # 2. Config sanitization for checkUpdates
    check("default checkUpdates True", agent.DEFAULT_CONFIG["checkUpdates"] is True)
    check("sanitize checkUpdates 'false' -> False",
          agent._sanitize_config({"checkUpdates": "false"})["checkUpdates"] is False)
    check("sanitize checkUpdates 0 -> False",
          agent._sanitize_config({"checkUpdates": 0})["checkUpdates"] is False)

    # 3. Mock HTTP server via PULSE_UPDATE_URL
    os.environ["PULSE_UPDATE_URL"] = base_url

    # 3a. Newer release + trusted URL + headers check
    _MockState.status = 200
    _MockState.delay = 0.0
    _MockState.body = json.dumps({
        "tag_name": "v1.2.0",
        "draft": False,
        "prerelease": False,
        "html_url": "https://github.com/liamlharris/coregauge-linux/releases/tag/v1.2.0",
    }).encode("utf-8")
    res = agent.check_for_update(current="1.0.0", timeout=2.0)
    check("newer release returned",
          res is not None
          and res["version"] == "1.2.0"
          and res["url"] == "https://github.com/liamlharris/coregauge-linux/releases/tag/v1.2.0")
    check("Accept header set",
          _MockState.last_headers.get("accept") == "application/vnd.github+json")
    check("User-Agent header set",
          _MockState.last_headers.get("user-agent") == "CoreGaugeLinux/1.0.0")

    # 3b. Untrusted html_url falls back to releases/latest
    _MockState.body = json.dumps({
        "tag_name": "v1.2.0",
        "draft": False,
        "prerelease": False,
        "html_url": "https://evil.example.com/malware.sh",
    }).encode("utf-8")
    res = agent.check_for_update(current="1.0.0", timeout=2.0)
    check("untrusted html_url fallback",
          res is not None
          and res["url"] == "https://github.com/liamlharris/coregauge-linux/releases/latest")

    # 3c. Same and older releases -> None
    for tag in ("v1.0.0", "v0.9.5"):
        _MockState.body = json.dumps({
            "tag_name": tag,
            "draft": False,
            "prerelease": False,
            "html_url": f"https://github.com/liamlharris/coregauge-linux/releases/tag/{tag}",
        }).encode("utf-8")
        check(f"{tag} -> None", agent.check_for_update(current="1.0.0", timeout=2.0) is None)

    # 3d. Draft and prerelease ignored -> None
    for flag in ("draft", "prerelease"):
        payload = {
            "tag_name": "v9.9.9",
            "draft": False,
            "prerelease": False,
            "html_url": "https://github.com/liamlharris/coregauge-linux/releases/tag/v9.9.9",
        }
        payload[flag] = True
        _MockState.body = json.dumps(payload).encode("utf-8")
        check(f"{flag}=True ignored",
              agent.check_for_update(current="1.0.0", timeout=2.0) is None)

    # 3e. 404, malformed JSON, and timeout fail silently -> None
    _MockState.status = 404
    _MockState.body = b'{"message": "Not Found"}'
    check("404 silent None", agent.check_for_update(current="1.0.0", timeout=2.0) is None)

    _MockState.status = 200
    _MockState.body = b"not-json"
    check("malformed JSON silent None",
          agent.check_for_update(current="1.0.0", timeout=2.0) is None)

    _MockState.body = json.dumps({"tag_name": "v2.0.0"}).encode("utf-8")
    _MockState.delay = 0.6
    check("timeout silent None", agent.check_for_update(current="1.0.0", timeout=0.15) is None)
    _MockState.delay = 0.0

    # 4. CLI --check-update prints status and exits 0
    _MockState.status = 200
    _MockState.body = json.dumps({
        "tag_name": "v99.0.0",
        "draft": False,
        "prerelease": False,
        "html_url": "https://github.com/liamlharris/coregauge-linux/releases/tag/v99.0.0",
    }).encode("utf-8")
    proc = subprocess.run(
        [sys.executable, os.path.join(REPO_ROOT, "agent.py"), "--check-update"],
        capture_output=True, text=True, timeout=5,
    )
    check("--check-update exits 0 and reports update",
          proc.returncode == 0 and "99.0.0" in proc.stdout)

    _MockState.status = 404
    proc_err = subprocess.run(
        [sys.executable, os.path.join(REPO_ROOT, "agent.py"), "--check-update"],
        capture_output=True, text=True, timeout=5,
    )
    check("--check-update exits 0 on 404", proc_err.returncode == 0)

    # 5. GUI pulse_core reuse + 24h cadence persistence
    _MockState.status = 200
    _MockState.body = json.dumps({
        "tag_name": "v99.0.0",
        "draft": False,
        "prerelease": False,
        "html_url": "https://github.com/liamlharris/coregauge-linux/releases/tag/v99.0.0",
    }).encode("utf-8")
    gui_res = core.check_for_update(timeout=2.0)
    check("pulse_core.check_for_update delegates to agent",
          gui_res is not None and gui_res["version"] == "99.0.0")

    cfg = core.load_config()
    check("fresh config is due for update check", core.is_update_check_due(cfg, now=100000.0))
    core.record_update_check(cfg, now=100000.0)
    cfg2 = core.load_config()
    check("last_update_check persisted", cfg2["last_update_check"] == 100000.0)
    check("not due within 24h",
          not core.is_update_check_due(cfg2, now=100000.0 + 3600))
    check("due after 24h",
          core.is_update_check_due(cfg2, now=100000.0 + 24 * 3600 + 1))

finally:
    if old_env_url is None:
        os.environ.pop("PULSE_UPDATE_URL", None)
    else:
        os.environ["PULSE_UPDATE_URL"] = old_env_url
    server.shutdown()
    server.server_close()
    shutil.rmtree(_tmpdir, ignore_errors=True)

print(f"test_update_check: {PASS} passed")
