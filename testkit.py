"""Shared isolated-agent launcher and cleanup helpers for test batteries."""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def start_agent(agent_src, port, token, *, prefix="pulse_test_", config=None,
                patch_timeout=None, env=None, wait_snapshot=False,
                startup_timeout=20.0):
    """Copy agent_src into a fresh temp dir, write config.json, start it, and
    wait for /health (and optionally /snapshot) 200. Returns (tmp_dir, proc)."""
    tmp = tempfile.mkdtemp(prefix=prefix)
    dst = os.path.join(tmp, "agent.py")
    shutil.copyfile(agent_src, dst)
    if patch_timeout is not None:
        with open(dst, encoding="utf-8") as f:
            src = f.read()
        old = "timeout = 30"
        if src.count(old) != 1:
            shutil.rmtree(tmp, ignore_errors=True)
            raise RuntimeError("expected exactly one 'timeout = 30' in agent.py")
        with open(dst, "w", encoding="utf-8") as f:
            f.write(src.replace(old, f"timeout = {patch_timeout}"))
    cfg = {
        "port": port,
        "token": token,
        "enableKill": False,
        "enablePower": False,
        "sampleIntervalSeconds": 0.5,
        "relayEnabled": False, "discoveryEnabled": False,  # explicit: prod default is ON — tests must
                                # never ride the real relay by accident
    }
    if config:
        cfg.update(config)
    with open(os.path.join(tmp, "config.json"), "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
        shutil.rmtree(tmp, ignore_errors=True)
        raise RuntimeError(f"port {port} already in use — aborting")
    except (ConnectionRefusedError, socket.timeout, TimeoutError, OSError):
        pass
    proc_env = None
    if env is not None:
        proc_env = os.environ.copy()
        proc_env.update(env)
    proc = subprocess.Popen(
        [sys.executable, dst], cwd=tmp, env=proc_env,
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
    )
    deadline = time.time() + startup_timeout
    healthy = False
    while time.time() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read()
            proc.stderr.close()
            shutil.rmtree(tmp, ignore_errors=True)
            raise RuntimeError(
                f"agent exited early rc={proc.returncode}: {err[-400:]}")
        try:
            with _NO_PROXY_OPENER.open(
                f"http://127.0.0.1:{port}/health", timeout=1
            ) as r:
                if r.status == 200:
                    healthy = True
                    break
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(0.25)
    if not healthy:
        stop_agent(tmp, proc)
        raise RuntimeError(f"agent never became healthy on port {port}")
    if wait_snapshot:
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/snapshot",
            headers={"X-Pulse-Token": token},
        )
        snap_deadline = time.time() + startup_timeout
        ready = False
        while time.time() < snap_deadline:
            if proc.poll() is not None:
                err = proc.stderr.read()
                proc.stderr.close()
                shutil.rmtree(tmp, ignore_errors=True)
                raise RuntimeError(
                    f"agent exited before snapshot rc={proc.returncode}: {err[-400:]}")
            try:
                with _NO_PROXY_OPENER.open(req, timeout=1) as r:
                    if r.status == 200:
                        ready = True
                        break
            except (OSError, urllib.error.URLError):
                pass
            time.sleep(0.2)
        if not ready:
            stop_agent(tmp, proc)
            raise RuntimeError(f"agent healthy but /snapshot never ready on {port}")
    return tmp, proc


def stop_agent(tmp, proc):
    """Terminate proc, capture & close stderr, and remove tmp. Returns stderr."""
    err = ""
    if proc is not None:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        if proc.stderr is not None:
            try:
                raw = proc.stderr.read()
                err = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else (raw or "")
            except Exception:
                pass
            try:
                proc.stderr.close()
            except OSError:
                pass
    if tmp:
        shutil.rmtree(tmp, ignore_errors=True)
    return err
