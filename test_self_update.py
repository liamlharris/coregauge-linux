#!/usr/bin/env python3
"""Unit tests for agent.py self-update logic (loopback mock only, no network)."""
import hashlib
import http.server
import io
import json
import os
import sys
import tarfile
import tempfile
import threading

REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, REPO_ROOT)

import agent  # noqa: E402

passed = 0


def check(name, cond):
    global passed
    assert cond, f"FAIL: {name}"
    passed += 1
    print(f"  ok: {name}")


def make_tar(files: dict, prefix: str = "coregauge-linux-v1.1.0") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, content in files.items():
            data = content.encode("utf-8") if isinstance(content, str) else content
            name = f"{prefix}/{rel}" if prefix else rel
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class _State:
    routes = {}


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        entry = _State.routes.get(self.path)
        if entry is None:
            self.send_response(404)
            self.end_headers()
            return
        ctype, body = entry
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
port = server.server_address[1]
base = f"http://127.0.0.1:{port}"
t = threading.Thread(target=server.serve_forever, daemon=True)
t.start()

try:
    # 1. Valid release with matching SHA256SUMS preserves config.json
    new_agent = 'APP_VERSION = "1.1.0"\n'
    new_sup = '# supervisor v1.1.0\n'
    tar_bytes = make_tar({
        "agent.py": new_agent,
        "supervise_agent.py": new_sup,
        "config.json": '{"token": "SHOULD_NEVER_OVERWRITE"}\n',
    })
    digest = hashlib.sha256(tar_bytes).hexdigest()
    sums_txt = f"{digest}  coregauge-linux-v1.1.0.tar.gz\n".encode("utf-8")
    _State.routes = {
        "/latest": ("application/json", json.dumps({
            "tag_name": "v1.1.0",
            "draft": False,
            "prerelease": False,
            "html_url": "https://github.com/liamlharris/coregauge-linux/releases/tag/v1.1.0",
            "assets": [
                {"name": "coregauge-linux-v1.1.0.tar.gz",
                 "browser_download_url": f"{base}/dl/v1.1.0.tar.gz"},
                {"name": "SHA256SUMS",
                 "browser_download_url": f"{base}/dl/SHA256SUMS"},
            ],
        }).encode("utf-8")),
        "/dl/v1.1.0.tar.gz": ("application/gzip", tar_bytes),
        "/dl/SHA256SUMS": ("text/plain", sums_txt),
    }

    with tempfile.TemporaryDirectory() as tmp:
        cfg_path = os.path.join(tmp, "config.json")
        with open(cfg_path, "w", encoding="utf-8") as f:
            f.write('{"token": "KEEP_ME"}\n')
        status, info = agent.perform_self_update(
            current="1.0.0", target_dir=tmp, api_url=f"{base}/latest", timeout=5.0)
        check("verified update succeeds", status == "updated")
        check("checksumVerified is True", info["checksumVerified"] is True)
        check("agent.py replaced", open(os.path.join(tmp, "agent.py")).read() == new_agent)
        check("supervise_agent.py replaced", open(os.path.join(tmp, "supervise_agent.py")).read() == new_sup)
        check("config.json untouched", open(cfg_path).read() == '{"token": "KEEP_ME"}\n')

    # 2. Checksum mismatch aborts without modifying files
    bad_sums = f"{'0' * 64}  coregauge-linux-v1.1.0.tar.gz\n".encode("utf-8")
    _State.routes["/dl/SHA256SUMS"] = ("text/plain", bad_sums)
    with tempfile.TemporaryDirectory() as tmp:
        agent_path = os.path.join(tmp, "agent.py")
        with open(agent_path, "w", encoding="utf-8") as f:
            f.write('APP_VERSION = "1.0.0"\n')
        status, err = agent.perform_self_update(
            current="1.0.0", target_dir=tmp, api_url=f"{base}/latest", timeout=5.0)
        check("mismatch rejected", status == "error" and "mismatch" in err.lower())
        check("agent.py unchanged on mismatch", open(agent_path).read() == 'APP_VERSION = "1.0.0"\n')

    # 3. Path traversal in archive is rejected
    evil_tar = make_tar({"../evil.py": "print('pwn')\n", "agent.py": new_agent}, prefix="")
    evil_sums = f"{hashlib.sha256(evil_tar).hexdigest()}  coregauge-linux-v1.1.0.tar.gz\n".encode("utf-8")
    _State.routes["/dl/v1.1.0.tar.gz"] = ("application/gzip", evil_tar)
    _State.routes["/dl/SHA256SUMS"] = ("text/plain", evil_sums)
    with tempfile.TemporaryDirectory() as tmp:
        status, err = agent.perform_self_update(
            current="1.0.0", target_dir=tmp, api_url=f"{base}/latest", timeout=5.0)
        check("path traversal rejected", status == "error" and "traversal" in err.lower())

    # 4. Syntax error in agent.py aborts before replacing
    bad_py_tar = make_tar({"agent.py": "def broken(:\n"})
    bad_py_sums = f"{hashlib.sha256(bad_py_tar).hexdigest()}  coregauge-linux-v1.1.0.tar.gz\n".encode("utf-8")
    _State.routes["/dl/v1.1.0.tar.gz"] = ("application/gzip", bad_py_tar)
    _State.routes["/dl/SHA256SUMS"] = ("text/plain", bad_py_sums)
    with tempfile.TemporaryDirectory() as tmp:
        agent_path = os.path.join(tmp, "agent.py")
        with open(agent_path, "w", encoding="utf-8") as f:
            f.write('APP_VERSION = "1.0.0"\n')
        status, err = agent.perform_self_update(
            current="1.0.0", target_dir=tmp, api_url=f"{base}/latest", timeout=5.0)
        check("syntax error rejected", status == "error" and "syntax" in err.lower())
        check("agent.py unchanged on syntax error", open(agent_path).read() == 'APP_VERSION = "1.0.0"\n')

    # 5. Release without SHA256SUMS is refused (no tarball_url fallback) and nothing is written
    _State.routes["/latest"] = ("application/json", json.dumps({
        "tag_name": "v1.1.0", "draft": False, "prerelease": False,
        "html_url": "https://github.com/liamlharris/coregauge-linux/releases/tag/v1.1.0",
        "tarball_url": f"{base}/dl/v1.1.0.tar.gz",
        "assets": [{"name": "coregauge-linux-v1.1.0.tar.gz",
                    "browser_download_url": f"{base}/dl/v1.1.0.tar.gz"}],
    }).encode("utf-8"))
    _State.routes["/dl/v1.1.0.tar.gz"] = ("application/gzip", tar_bytes)
    with tempfile.TemporaryDirectory() as tmp:
        agent_path = os.path.join(tmp, "agent.py")
        with open(agent_path, "w", encoding="utf-8") as f:
            f.write('APP_VERSION = "1.0.0"\n')
        status, err = agent.perform_self_update(
            current="1.0.0", target_dir=tmp, api_url=f"{base}/latest", timeout=5.0)
        check("release without SHA256SUMS refused, agent.py unchanged",
              status == "error" and "SHA256SUMS" in err
              and open(agent_path).read() == 'APP_VERSION = "1.0.0"\n'
              and sorted(os.listdir(tmp)) == ["agent.py"])

    # 6. Same version returns ("current", None)
    status, payload = agent.perform_self_update(
        current="1.1.0", target_dir=tempfile.gettempdir(), api_url=f"{base}/latest", timeout=5.0)
    check("same version is current", status == "current" and payload is None)

    # 7. The startup check retries a failure: at boot the agent often runs before
    # the network is up, and one skipped check left it outdated until the next boot.
    real = agent.perform_self_update
    outcomes, calls, waits, restarted = [], [], [], []

    def scripted(current):
        calls.append(current)
        return outcomes[min(len(calls), len(outcomes)) - 1]

    def startup():
        calls.clear(), waits.clear(), restarted.clear()
        agent._startup_update_check("1.0.0", True, restarted.append, wait=waits.append)

    offline = ("error", "<urlopen error [Errno -3] Temporary failure in name resolution>")
    release = {"version": "1.1.0", "tag": "v1.1.0", "files": ["agent.py"], "checksumVerified": True}
    agent.perform_self_update = scripted
    try:
        outcomes[:] = [offline, offline, ("updated", release)]
        startup()
        check("no network at boot: retried until the update applies",
              len(calls) == 3 and restarted == [release] and waits == list(agent._UPDATE_RETRY_DELAYS[:2]))
        outcomes[:] = [("current", None)]
        startup()
        check("up to date: checked once", len(calls) == 1 and not waits and not restarted)
        outcomes[:] = [offline]
        startup()
        check("still failing: gives up after the last delay",
              len(calls) == len(agent._UPDATE_RETRY_DELAYS) + 1 and not restarted)
    finally:
        agent.perform_self_update = real

    print(f"test_self_update: {passed} passed")
finally:
    server.shutdown()
