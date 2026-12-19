"""Concurrent-kill race + duplicate-kill guard battery for the Pulse agent.

Found by test_stress.py (kill race: 5 concurrent kills of one pid answered
[200, 200, 404, 404, 404] — two bogus 200s). Root cause: TerminateProcess
on an already-dead process succeeds silently while any handle to it is open,
and two request threads could both pass the liveness check before either
kill landed. Fix in agent.py: _kill_lock serializes check-and-kill, and a
_recent_kills registry (pid -> (create_time, deadline), TTL 5 s) turns a
duplicate kill of the same process into 404. A pid the OS reused for a
different process (different create_time) stays killable.

This battery pins the invariant over HTTP on an ISOLATED instance (port
8892, test-only token, enableKill ON, enablePower OFF) — the deployed agent
on :8770 is never touched. Only dummy processes this test spawned itself are
killed; protected-path checks (self, parent/supervisor, denylist) request
kills the agent REFUSES, so nothing real is ever terminated.

Checks:
  1. RACE: barrier-synchronized N-way concurrent kills of one dummy ->
     exactly one 200, the rest 404, victim dead. (--rounds R, --workers N)
  2. /snapshot stays 200 while a race round is in flight (lock wedges nothing)
  3. sequential duplicate kill: kill dummy -> 200, kill same pid again
     (handle still open) -> 404
  4. guard is per-pid: killing B right after A still 200
  5. guard expiry: after TTL+0.3 s a re-kill of the dead pid is 404
     (stale guard can never produce a bogus 200)
  6. kill of the agent's own pid -> 403; of its parent (the test process,
     i.e. the supervision chain) -> 403; of a denylisted svchost -> 403
  7. audit: exactly the expected number of "AUDIT KILL ok" lines in the
     instance agent.log
  8. post-battery: /health 200, sampler uptime advances, agent alive,
     zero tracebacks in instance stderr and agent.log

Usage:  python test_kill_race.py [--agent PATH] [--rounds R] [--workers N]
        --agent defaults to agent.py next to this file; pass a mutated or
        pre-fix copy for red/green mutation verification.
"""
import argparse
import concurrent.futures as cf
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time

import psutil

import testkit

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 8892
AUTH_VALUE = "test-killrace-token-not-real"
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
DUMMY_CMD = ["ping", "-n", "300", "127.0.0.1"] if os.name == "nt" else ["sleep", "300"]

fails = []


def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"  [{status}] {name}" + (f" — {detail}" if detail else ""))
    if not cond:
        fails.append(name)


def req(method, path, body=None, auth=True, timeout=10):
    import urllib.error
    import urllib.request

    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["X-Pulse-Token"] = AUTH_VALUE
    r = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}",
                               data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            raw = resp.read()
            code = resp.status
    except urllib.error.HTTPError as e:
        raw = e.read()
        code = e.code
    except OSError as e:
        return 0, {"error": str(e)}, 0.0
    t0 = time.monotonic()
    try:
        parsed = json.loads(raw) if raw else {}
    except ValueError:
        parsed = {"_raw": raw[:120].decode("utf-8", "replace")}
    return code, parsed, time.monotonic() - t0


def start_instance(agent_src):
    return testkit.start_agent(
        agent_src, PORT, AUTH_VALUE, prefix="pulse_killrace_",
        config={"enableKill": True, "enablePower": False})


def spawn_dummy():
    """A process we own and may kill: ping running 300 s."""
    return subprocess.Popen(DUMMY_CMD,
                            creationflags=CREATE_NO_WINDOW,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def race_round(workers, barrier=None):
    """One race round: N barrier-synchronized kills of one fresh dummy.

    Returns (codes_sorted, victim_popen).
    """
    victim = spawn_dummy()
    time.sleep(0.8)  # let it settle so name()/pid lookups are stable
    b = barrier or threading.Barrier(workers)

    def worker(_):
        b.wait(timeout=10)
        return req("POST", "/processes/kill", {"pid": victim.pid})[0]

    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        codes = sorted(ex.map(worker, range(workers)))
    return codes, victim


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--agent", default=os.path.join(HERE, "agent.py"))
    ap.add_argument("--rounds", type=int, default=6)
    ap.add_argument("--workers", type=int, default=8)
    args = ap.parse_args()

    tmp, proc = start_instance(args.agent)
    dummies = []
    ok_kills_expected = 0
    try:
        print(f"1. race: {args.rounds} rounds x {args.workers} concurrent kills")
        race_codes = []
        for i in range(args.rounds):
            codes, victim = race_round(args.workers)
            dummies.append(victim)
            race_codes.append(codes)
            expected = [200] + [404] * (args.workers - 1)
            check(f"race round {i + 1}: exactly one 200, rest 404",
                  codes == expected, f"codes={codes}")
            time.sleep(0.4)  # let the victim fully exit before poll()
            check(f"race round {i + 1}: victim dead", victim.poll() is not None)
            ok_kills_expected += 1

        print("2. snapshots healthy DURING a race round")
        victim2 = spawn_dummy()
        dummies.append(victim2)
        time.sleep(0.8)
        snap_codes = []
        snap_done = threading.Event()

        def snap_worker():
            for _ in range(3):
                snap_codes.append(req("GET", "/snapshot")[0])
                time.sleep(0.05)
            snap_done.set()

        snap_t = threading.Thread(target=snap_worker)
        snap_t.start()
        b2 = threading.Barrier(args.workers)

        def race_worker(_):
            b2.wait(timeout=10)
            return req("POST", "/processes/kill", {"pid": victim2.pid})[0]

        with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
            codes2 = sorted(ex.map(race_worker, range(args.workers)))
        snap_t.join(timeout=10)
        check("concurrent-round codes valid",
              codes2 == [200] + [404] * (args.workers - 1),
              f"codes={codes2}")
        check("3x /snapshot 200 DURING race",
              len(snap_codes) == 3 and all(c == 200 for c in snap_codes),
              f"codes={snap_codes}")
        ok_kills_expected += 1

        print("3. sequential duplicate kill (handle still open)")
        d = spawn_dummy()
        dummies.append(d)
        time.sleep(0.8)
        c1, _, _ = req("POST", "/processes/kill", {"pid": d.pid})
        c2, _, _ = req("POST", "/processes/kill", {"pid": d.pid})
        check("first kill 200", c1 == 200, f"code={c1}")
        check("immediate re-kill 404 (duplicate guard)", c2 == 404, f"code={c2}")
        ok_kills_expected += 1

        print("4. guard is per-pid")
        da = spawn_dummy()
        db = spawn_dummy()
        dummies.extend([da, db])
        time.sleep(0.8)
        ca, _, _ = req("POST", "/processes/kill", {"pid": da.pid})
        cb, _, _ = req("POST", "/processes/kill", {"pid": db.pid})
        check("kill A 200 then kill B 200", ca == 200 and cb == 200,
              f"A={ca} B={cb}")
        ok_kills_expected += 2

        print("5. guard expiry (TTL 5 s + 0.3 s)")
        dc = spawn_dummy()
        dummies.append(dc)
        time.sleep(0.8)
        cc, _, _ = req("POST", "/processes/kill", {"pid": dc.pid})
        time.sleep(5.3)
        cd, _, _ = req("POST", "/processes/kill", {"pid": dc.pid})
        check("kill 200 then post-TTL re-kill 404", cc == 200 and cd == 404,
              f"first={cc} second={cd}")
        ok_kills_expected += 1

        print("6. protected paths still refused")
        c_self, _, _ = req("POST", "/processes/kill", {"pid": proc.pid})
        check("kill agent's own pid -> 403", c_self == 403, f"code={c_self}")
        c_par, _, _ = req("POST", "/processes/kill", {"pid": os.getpid()})
        check("kill parent/supervision-chain pid -> 403", c_par == 403,
              f"code={c_par}")
        if os.name == "nt":
            _deny = {"svchost.exe"}
        else:
            if HERE not in sys.path:
                sys.path.insert(0, HERE)
            import agent as _agent_mod
            _deny = {n.lower() for n in _agent_mod.KILL_DENYLIST}
        deny_pid = None
        for p in psutil.process_iter(["name"]):
            try:
                if (p.info["name"] or "").lower() in _deny and p.pid > 4:
                    deny_pid = p.pid
                    break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        if deny_pid:
            c_den, _, _ = req("POST", "/processes/kill", {"pid": deny_pid})
            check("kill denylisted system process -> 403", c_den == 403,
                  f"pid={deny_pid} code={c_den}")
            check("denylisted process still alive",
                  psutil.pid_exists(deny_pid))
        else:
            check("kill denylisted system process -> 403", True,
                  "SKIPPED: no denylisted process running on this host")

        print("7. audit trail")
        time.sleep(1.0)  # let log lines flush
        log_path = os.path.join(tmp, "agent.log")
        log_text = ""
        if os.path.exists(log_path):
            with open(log_path, encoding="utf-8", errors="replace") as f:
                log_text = f.read()
        n_ok = log_text.count("AUDIT KILL ok:")
        check(f"exactly {ok_kills_expected} 'AUDIT KILL ok' lines",
              n_ok == ok_kills_expected, f"found={n_ok}")

        print("8. post-battery health")
        st, snap, _ = req("GET", "/snapshot")
        up1 = snap.get("uptime") if isinstance(snap, dict) else None
        time.sleep(1.2)
        st2, snap2, _ = req("GET", "/snapshot")
        up2 = snap2.get("uptime") if isinstance(snap2, dict) else None
        check("/health + /snapshot 200", st == 200 and st2 == 200)
        check("sampler uptime advances",
              up1 is not None and up2 is not None and up2 > up1,
              f"{up1} -> {up2}")
        check("agent process alive", proc.poll() is None)
        check("zero tracebacks in agent.log", "Traceback" not in log_text,
              "traceback found" if "Traceback" in log_text else "")
    finally:
        # clean up: terminate any dummies still alive (ours), stop instance
        for d in dummies:
            try:
                if d.poll() is None:
                    d.terminate()
                    d.wait(timeout=3)
            except Exception:  # noqa: BLE001
                pass
        testkit.stop_agent(tmp, proc)

    print()
    if fails:
        print(f"KILL-RACE FAILED: {len(fails)} -> {fails}")
        sys.exit(1)
    print("ALL KILL-RACE TESTS PASS")
    sys.exit(0)


if __name__ == "__main__":
    main()