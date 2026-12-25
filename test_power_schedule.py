"""Isolated stub-based tests for /power scheduling, fallback sleeper & double request.

Uses PULSE_SHUTDOWN_BIN / PULSE_SYSTEMD_RUN_BIN / PULSE_SYSTEMCTL_BIN /
PULSE_BUSCTL_BIN stubs so real OS power commands can never execute.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

import psutil

import testkit

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 8878
TOKEN = "power-sched-test-tok"
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("  PASS ", name)
    else:
        FAIL += 1
        print("  FAIL ", name, ("-> " + str(detail)) if detail != "" else "")


def post_power(action):
    req = urllib.request.Request(
        f"http://127.0.0.1:{PORT}/power",
        data=json.dumps({"action": action}).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Pulse-Token": TOKEN},
        method="POST",
    )
    try:
        with _OPENER.open(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


def _write_stub(path, body):
    with open(path, "w", encoding="utf-8") as f:
        f.write("#!/usr/bin/env python3\n" + body)
    os.chmod(path, 0o755)


def busctl_stub(path, log_path, answer):
    """logind's reply to CanPowerOff/CanReboot; None = it can't be asked."""
    reply = "sys.exit(1)\n" if answer is None else f"print('s \"{answer}\"')\n"
    _write_stub(path,
                f"import json, sys\n"
                f"open({log_path!r}, 'a').write(json.dumps(['busctl'] + sys.argv[1:]) + '\\n')\n"
                + reply)


def make_stubs(stub_dir, log_path, systemd_ok=True):
    sd_bin = os.path.join(stub_dir, "shutdown")
    sr_bin = os.path.join(stub_dir, "systemd-run")
    sc_bin = os.path.join(stub_dir, "systemctl")
    bc_bin = os.path.join(stub_dir, "busctl")

    busctl_stub(bc_bin, log_path, "yes")
    _write_stub(
        sd_bin,
        f"import json, sys\n"
        f"open({log_path!r}, 'a').write(json.dumps(['shutdown'] + sys.argv[1:]) + '\\n')\n"
        f"sys.exit(1 if '-c' in sys.argv[1:] else 0)\n",
    )
    _write_stub(
        sr_bin,
        f"import json, sys\n"
        f"open({log_path!r}, 'a').write(json.dumps(['systemd-run'] + sys.argv[1:]) + '\\n')\n"
        f"sys.exit({0 if systemd_ok else 1})\n",
    )
    if systemd_ok:
        _write_stub(
            sc_bin,
            f"import json, sys\n"
            f"open({log_path!r}, 'a').write(json.dumps(['systemctl'] + sys.argv[1:]) + '\\n')\n"
            f"if len(sys.argv) > 1 and sys.argv[1] == 'show':\n"
            f"    print('loaded')\n"
            f"sys.exit(0)\n",
        )
    else:
        _write_stub(
            sc_bin,
            f"import json, sys\n"
            f"open({log_path!r}, 'a').write(json.dumps(['systemctl'] + sys.argv[1:]) + '\\n')\n"
            f"if len(sys.argv) > 1 and sys.argv[1] == 'show':\n"
            f"    print('not-found')\n"
            f"sys.exit(0)\n",
        )
    return {
        "PULSE_SHUTDOWN_BIN": sd_bin,
        "PULSE_SYSTEMD_RUN_BIN": sr_bin,
        "PULSE_SYSTEMCTL_BIN": sc_bin,
        "PULSE_BUSCTL_BIN": bc_bin,
    }


def read_calls(log_path):
    if not os.path.exists(log_path):
        return []
    with open(log_path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def pid_alive(pid):
    try:
        p = psutil.Process(pid)
        return p.is_running() and p.status() != psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--agent", default=os.path.join(HERE, "agent.py"))
    args = ap.parse_args()

    # ---- Part 1: systemd-run path (exact argv + cancel via systemctl) ----
    stub_dir = tempfile.mkdtemp(prefix="pulse_pwrstub1_")
    log1 = os.path.join(stub_dir, "calls.jsonl")
    env1 = make_stubs(stub_dir, log1, systemd_ok=True)
    tmp, proc = testkit.start_agent(
        args.agent, PORT, TOKEN, prefix="pulse_pwrs1_",
        config={"enablePower": True, "powerDelaySeconds": 30},
        env=env1,
    )
    try:
        st, b = post_power("shutdown")
        check("systemd-run shutdown -> 200",
              st == 200 and b == {"ok": True, "action": "shutdown", "delaySeconds": 30},
              (st, b))
        st, b = post_power("restart")
        check("systemd-run restart -> 200",
              st == 200 and b == {"ok": True, "action": "restart", "delaySeconds": 30},
              (st, b))
        st, b = post_power("cancel")
        check("systemd-run cancel -> 200 delaySeconds=0",
              st == 200 and b == {"ok": True, "action": "cancel", "delaySeconds": 0},
              (st, b))
        calls = read_calls(log1)
        sd_bin = env1["PULSE_SHUTDOWN_BIN"]
        check("systemd-run shutdown argv exact",
              ["systemd-run", "--no-ask-password", "--unit", "coregauge-power-shutdown",
               "--on-active=30s", "--timer-property=AccuracySec=1s",
               sd_bin, "-h", "now"] in calls,
              calls)
        check("systemd-run restart argv exact",
              ["systemd-run", "--no-ask-password", "--unit", "coregauge-power-restart",
               "--on-active=30s", "--timer-property=AccuracySec=1s",
               sd_bin, "-r", "now"] in calls,
              calls)
        check("systemctl stop invoked on cancel",
              any(c[0] == "systemctl" and "stop" in c for c in calls),
              calls)
        run_at = [i for i, c in enumerate(calls) if c[0] == "systemd-run"]
        check("a new request stops the timer already pending",
              any(c[0] == "systemctl" and "stop" in c
                  for c in calls[run_at[0]:run_at[1]]), calls)
        check("shutdown -c invoked on cancel",
              ["shutdown", "-c"] in calls, calls)
        check("a timer the system accepted needs no permission check",
              not any(c[0] == "busctl" for c in calls), calls)
    finally:
        testkit.stop_agent(tmp, proc)
        shutil.rmtree(stub_dir, ignore_errors=True)

    # ---- Part 2: fallback sleeper + double-request kill + cancel ----
    stub_dir2 = tempfile.mkdtemp(prefix="pulse_pwrstub2_")
    log2 = os.path.join(stub_dir2, "calls.jsonl")
    env2 = make_stubs(stub_dir2, log2, systemd_ok=False)
    tmp2, proc2 = testkit.start_agent(
        args.agent, PORT, TOKEN, prefix="pulse_pwrs2_",
        config={"enablePower": True, "powerDelaySeconds": 30},
        env=env2,
    )
    try:
        state_path = os.path.join(tmp2, "power_state.json")
        st, b = post_power("shutdown")
        check("fallback shutdown -> 200",
              st == 200 and b == {"ok": True, "action": "shutdown", "delaySeconds": 30},
              (st, b))
        st1 = json.load(open(state_path, encoding="utf-8"))
        pid1 = st1["pid"]
        check("fallback shutdown sleeper pid1 alive", pid_alive(pid1), pid1)

        # Double request: second power action kills pid1 before spawning pid2
        st, b = post_power("restart")
        check("fallback double-request restart -> 200",
              st == 200 and b == {"ok": True, "action": "restart", "delaySeconds": 30},
              (st, b))
        st2 = json.load(open(state_path, encoding="utf-8"))
        pid2 = st2["pid"]
        check("double-request spawned new pid2 != pid1", pid2 != pid1, (pid1, pid2))
        deadline = time.time() + 2.0
        while pid_alive(pid1) and time.time() < deadline:
            time.sleep(0.05)
        check("double-request killed & reaped prior sleeper pid1", not pid_alive(pid1), pid1)
        check("double-request sleeper pid2 alive", pid_alive(pid2), pid2)

        # Cancel kills pid2 and clears power_state.json
        st, b = post_power("cancel")
        check("fallback cancel -> 200 delaySeconds=0",
              st == 200 and b == {"ok": True, "action": "cancel", "delaySeconds": 0},
              (st, b))
        deadline = time.time() + 2.0
        while pid_alive(pid2) and time.time() < deadline:
            time.sleep(0.05)
        check("fallback cancel killed pid2", not pid_alive(pid2), pid2)
        check("fallback cancel cleared power_state.json", not os.path.exists(state_path))

        # Second cancel with nothing pending -> ok:False, no delaySeconds
        st, b = post_power("cancel")
        check("cancel with nothing pending -> 1116, as the apps expect",
              st == 200 and b == {"ok": False, "action": "cancel", "returncode": 1116,
                                  "detail": "no pending shutdown"}, (st, b))

        calls2 = read_calls(log2)
        check("stub shutdown never fired -h/-r",
              not any(c[0] == "shutdown" and ("-h" in c or "-r" in c) for c in calls2),
              calls2)
    finally:
        testkit.stop_agent(tmp2, proc2)
        shutil.rmtree(stub_dir2, ignore_errors=True)

    # ---- Part 3: sleeper runs out; its shutdown is refused; stop fails ----
    stub_dir3 = tempfile.mkdtemp(prefix="pulse_pwrstub3_")
    log3 = os.path.join(stub_dir3, "calls.jsonl")
    env3 = make_stubs(stub_dir3, log3, systemd_ok=False)
    _write_stub(env3["PULSE_SHUTDOWN_BIN"],
                f"import json, sys\n"
                f"open({log3!r}, 'a').write(json.dumps(['shutdown'] + sys.argv[1:]) + '\\n')\n"
                f"sys.stderr.write('access denied\\n')\nsys.exit(1)\n")
    tmp3, proc3 = testkit.start_agent(
        args.agent, PORT, TOKEN, prefix="pulse_pwrs3_",
        config={"enablePower": True, "powerDelaySeconds": 1}, env=env3)
    try:
        post_power("shutdown")
        agent_log = os.path.join(tmp3, "agent.log")
        text, deadline = "", time.time() + 10
        while "shutdown FAILED rc=1" not in text and time.time() < deadline:
            time.sleep(0.1)
            text = open(agent_log, encoding="utf-8").read()
        check("refused fallback shutdown is logged with its reason",
              "access denied" in text and "shutdown FAILED rc=1" in text, text[-400:])
        time.sleep(0.2)
        st, b = post_power("cancel")
        check("cancel after the sleeper ran out does not claim success",
              st == 200 and b.get("returncode") == 1116, (st, b))

        # systemd timer pending, but we are not allowed to stop it.
        _write_stub(env3["PULSE_SYSTEMCTL_BIN"],
                    "import sys\n"
                    "if 'show' in sys.argv:\n    print('loaded')\n    sys.exit(0)\n"
                    "sys.stderr.write('Access denied')\nsys.exit(4)\n")
        st, b = post_power("cancel")
        check("failed cancel reports the real reason, not 1116",
              st == 200 and b == {"ok": False, "action": "cancel", "returncode": 4,
                                  "detail": "Access denied"}, (st, b))

        # A sleeper left by an earlier run whose pid now belongs to another process.
        bystander = subprocess.Popen(["sleep", "30"], start_new_session=True)
        with open(os.path.join(tmp3, "power_state.json"), "w", encoding="utf-8") as f:
            json.dump({"action": "shutdown", "pid": bystander.pid, "startTicks": 1,
                       "firedAt": time.time() + 60}, f)
        post_power("cancel")
        check("cancel never kills a reused pid", bystander.poll() is None)
        bystander.kill()
        bystander.wait()
    finally:
        testkit.stop_agent(tmp3, proc3)
        shutil.rmtree(stub_dir3, ignore_errors=True)

    # ---- Part 4: cancel succeeds even when `shutdown` itself is missing ----
    stub_dir4 = tempfile.mkdtemp(prefix="pulse_pwrstub4_")
    env4 = make_stubs(stub_dir4, os.path.join(stub_dir4, "calls.jsonl"), systemd_ok=False)
    env4["PULSE_SHUTDOWN_BIN"] = os.path.join(stub_dir4, "missing")
    tmp4, proc4 = testkit.start_agent(
        args.agent, PORT, TOKEN, prefix="pulse_pwrs4_",
        config={"enablePower": True, "powerDelaySeconds": 30}, env=env4)
    try:
        post_power("restart")
        st, b = post_power("cancel")
        check("cancelled sleeper + missing shutdown binary -> ok",
              st == 200 and b == {"ok": True, "action": "cancel", "delaySeconds": 0}, (st, b))
        st, b = post_power("cancel")
        check("nothing cancelled + missing shutdown binary -> 500", st == 500, (st, b))
    finally:
        testkit.stop_agent(tmp4, proc4)
        shutil.rmtree(stub_dir4, ignore_errors=True)

    # ---- Part 5: the system would refuse (a server where nobody is signed in) ----
    stub_dir5 = tempfile.mkdtemp(prefix="pulse_pwrstub5_")
    log5 = os.path.join(stub_dir5, "calls.jsonl")
    env5 = make_stubs(stub_dir5, log5, systemd_ok=False)
    tmp5, proc5 = testkit.start_agent(
        args.agent, PORT, TOKEN, prefix="pulse_pwrs5_",
        config={"enablePower": True, "powerDelaySeconds": 1}, env=env5)
    try:
        state_path = os.path.join(tmp5, "power_state.json")
        os.makedirs(os.path.join(tmp5, "history"), exist_ok=True)
        asked_path = os.path.join(tmp5, "history", "power-asked")
        for answer in ("challenge", "no", "na", "inhibitor-blocked"):
            for action, method in (("shutdown", "CanPowerOff"), ("restart", "CanReboot")):
                open(log5, "w").close()
                busctl_stub(env5["PULSE_BUSCTL_BIN"], log5, answer)
                st, b = post_power(action)
                check(f"{action} refused ({answer}) -> ok:false with a reason",
                      st == 200 and b.get("ok") is False and b.get("action") == action
                      and b.get("returncode") == 1 and b.get("detail")
                      and "delaySeconds" not in b, (st, b))
                check(f"{action} asks {method}",
                      [c[-1] for c in read_calls(log5) if c[0] == "busctl"] == [method],
                      read_calls(log5))
                check(f"{action} refused ({answer}): nothing is scheduled",
                      not os.path.exists(state_path))
        busctl_stub(env5["PULSE_BUSCTL_BIN"], log5, "challenge")
        st, b = post_power("shutdown")
        check("the reason says when this is normal",
              "nobody is signed in" in b.get("detail", ""), b)
        time.sleep(1.5)  # past powerDelaySeconds
        check("a refused shutdown never runs",
              not any(c[0] == "shutdown" and "-h" in c for c in read_calls(log5)),
              read_calls(log5))
        check("a refused shutdown doesn't excuse the next unexpected restart",
              not os.path.exists(asked_path))
        text = open(os.path.join(tmp5, "agent.log"), encoding="utf-8").read()
        check("a refusal is in the audit log with its reason",
              "AUDIT POWER shutdown from 127.0.0.1: REFUSED" in text
              and "CanPowerOff=challenge" in text, text[-400:])

        # logind can't be asked: schedule as before, a refusal is then only logged.
        busctl_stub(env5["PULSE_BUSCTL_BIN"], log5, None)
        st, b = post_power("shutdown")
        check("no answer from logind -> scheduled",
              st == 200 and b == {"ok": True, "action": "shutdown", "delaySeconds": 1}, (st, b))
        check("an accepted shutdown is remembered as asked for", os.path.exists(asked_path))
        post_power("cancel")
        os.remove(env5["PULSE_BUSCTL_BIN"])
        st, b = post_power("restart")
        check("no busctl -> scheduled",
              st == 200 and b == {"ok": True, "action": "restart", "delaySeconds": 1}, (st, b))
        post_power("cancel")
    finally:
        testkit.stop_agent(tmp5, proc5)
        shutil.rmtree(stub_dir5, ignore_errors=True)

    print(f"\n{PASS}/{PASS + FAIL} checks passed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
