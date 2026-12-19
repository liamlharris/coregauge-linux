"""Audit-log coverage for the Pulse agent.

PROTOCOL.md ("Security notes") promises that every security-relevant event is
audit-logged to agent.log with an AUDIT prefix and the source IP:
401 rejections, every kill (ok / self-refused / supervision-chain denied /
denylist denied) and every power action. Nothing tested that promise.

This suite spins up its OWN test instance (port 8872, test-only token,
enableKill+enablePower ON) in a temp dir — the deployed agent on :8770 is
never touched. The only real process killed is one this test spawned itself;
every other kill target (the instance, its parent, services.exe) is REFUSED
by the agent by design — the 403 IS the expected outcome. Power uses the
harmless "cancel" action only — never shutdown/restart.

Usage:  python test_audit_log.py [--agent PATH]
        --agent defaults to agent.py next to this file; pass a mutated copy
        for red/green mutation verification.
"""
import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

import testkit

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 8872
AUTH_VALUE = "unit-test-token-123"
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

PASS = FAIL = 0


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print("PASS  %s" % name)
    else:
        FAIL += 1
        print("FAIL  %s  %s" % (name, detail))


def req(path, tok=None, body=None, timeout=5):
    """Return (status, parsed-json-or-raw-bytes)."""
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request("http://127.0.0.1:%d%s" % (PORT, path), data=data,
                               method="POST" if data is not None else "GET")
    if tok:
        r.add_header("X-Pulse-Token", tok)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw) if raw else None
        except ValueError:
            return e.code, raw


def start_instance(agent_src):
    return testkit.start_agent(
        agent_src, PORT, AUTH_VALUE, prefix="pulse_audit_",
        config={"enableKill": True, "enablePower": True})


def log_text(tmp):
    p = os.path.join(tmp, "agent.log")
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def wait_for_log(tmp, needle, timeout=3.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if needle in log_text(tmp):
            return True
        time.sleep(0.1)
    return needle in log_text(tmp)


def spawn_dummy():
    """A process we own and may kill: python sleeping 300 s."""
    return subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(300)"],
        creationflags=CREATE_NO_WINDOW,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def find_denylisted_pid():
    """First running process whose name is on the agent's kill denylist."""
    import psutil
    if os.name == "nt":
        deny = {"system idle process", "system", "registry", "memory compression",
                "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe",
                "winlogon.exe", "searchindexer.exe", "spoolsv.exe", "svchost.exe",
                "conhost.exe", "dllhost.exe", "explorer.exe"}
    else:
        # Single source of truth: the agent's own Linux denylist (truncated
        # comm forms — exactly what psutil reports as "name" on POSIX).
        if HERE not in sys.path:
            sys.path.insert(0, HERE)
        import agent as _agent_mod
        deny = {n.lower() for n in _agent_mod.KILL_DENYLIST}
    for p in psutil.process_iter(["name"]):
        try:
            if (p.info["name"] or "").lower() in deny and p.pid > 4:
                return p.pid, p.info["name"]
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return None, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--agent", default=os.path.join(HERE, "agent.py"))
    args = ap.parse_args()

    tmp, proc = start_instance(args.agent)
    dummy = None
    try:
        # 1. unauthenticated GET /snapshot -> 401, audited
        st, _ = req("/snapshot")
        check("unauth GET /snapshot -> 401", st == 401, st)
        check("401 GET audited with source ip",
              wait_for_log(tmp, "AUDIT 401 unauthorized GET /snapshot from 127.0.0.1"))

        # 2. unauthenticated POST with body -> 401, audited
        st, _ = req("/processes/kill", body={"pid": 999999})
        check("unauth POST /processes/kill -> 401", st == 401, st)
        check("401 POST audited with source ip",
              wait_for_log(tmp, "AUDIT 401 unauthorized POST /processes/kill from 127.0.0.1"))

        # 3. kill of our own dummy -> 200, audited, process really gone
        dummy = spawn_dummy()
        time.sleep(0.5)
        st, res = req("/processes/kill", tok=AUTH_VALUE, body={"pid": dummy.pid})
        check("kill own dummy -> 200", st == 200 and res.get("ok") is True, (st, res))
        check("kill ok audited with pid+name+ip",
              wait_for_log(tmp, "AUDIT KILL ok: pid=%d" % dummy.pid)
              and "from 127.0.0.1" in log_text(tmp).split("AUDIT KILL ok")[-1][:200])
        try:
            dummy.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        check("dummy actually terminated", dummy.returncode is not None
              and dummy.returncode != 0, dummy.returncode)

        # 4. kill the agent itself -> refused, audited
        st, _ = req("/processes/kill", tok=AUTH_VALUE, body={"pid": proc.pid})
        check("kill agent's own pid -> 403", st == 403, st)
        check("self-kill refusal audited",
              wait_for_log(tmp, "AUDIT KILL self-refused pid=%d from 127.0.0.1" % proc.pid))

        # 5. kill the agent's direct parent -> supervision-chain denial, audited
        import psutil
        parent_pid = psutil.Process(proc.pid).ppid()
        st, _ = req("/processes/kill", tok=AUTH_VALUE, body={"pid": parent_pid})
        check("kill agent's parent -> 403", st == 403, st)
        check("supervision-chain denial audited",
              wait_for_log(tmp, "AUDIT KILL DENIED (supervision chain): pid=%d" % parent_pid))

        # 6. kill a denylisted system process -> refused, audited
        dpid, dname = find_denylisted_pid()
        if dpid is None:
            check("denylist target found", False, "no denylisted process running")
        else:
            st, _ = req("/processes/kill", tok=AUTH_VALUE, body={"pid": dpid})
            check("kill denylisted (%s) -> 403" % dname, st == 403, st)
            check("denylist denial audited",
                  wait_for_log(tmp, "AUDIT KILL DENIED (denylist): pid=%d" % dpid))

        # 7. power cancel (harmless) -> 200, audited
        st, res = req("/power", tok=AUTH_VALUE, body={"action": "cancel"})
        check("power cancel -> 200", st == 200, (st, res))
        check("power cancel audited with source ip",
              wait_for_log(tmp, "AUDIT POWER cancel from 127.0.0.1"))
    finally:
        if dummy is not None and dummy.poll() is None:
            dummy.kill()
            try:
                dummy.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        testkit.stop_agent(tmp, proc)

    print("\n%d/%d checks passed" % (PASS, PASS + FAIL))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()