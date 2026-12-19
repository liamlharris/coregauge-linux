"""Kill/power payload + routing edge-case coverage for the Pulse agent.

Complements test_conformance.py (happy paths + framing), test_adversarial.py
(malformed HTTP) and test_audit_log.py (audit trail). This battery probes the
VALIDATION and ROUTING seams the others do not touch:

  * /processes/kill payload validation — missing/wrong-typed pid, the Python
    bool-is-int gotcha (JSON `true` passes isinstance(pid, int) and is caught
    only by the `pid <= 4` guard — if that guard ever loosens, check #4 fails),
    out-of-range pids (psutil raises NoSuchProcess "out of range" -> clean 404),
    extra unknown fields (must be ignored), Content-Type leniency.
  * /power payload validation — missing/wrong-typed action, case sensitivity,
    idempotent double-cancel (cancel with nothing pending is 200 ok=False
    rc=1116, by design — never crash, never schedule anything).
  * routing strictness — exact path match: trailing slash, case, query
    strings stripped, GET-only vs POST-only routes, HEAD -> 501.
  * header handling — duplicate X-Pulse-Token: email.message returns the
    FIRST occurrence, so a wrong-first duplicate must 401.
  * concurrency — killing live dummies WHILE snapshots stream: the sampler's
    process cache must not corrupt or crash; all requests must succeed.

Runs on its OWN test instance (port 8873, test-only token, enableKill+
enablePower ON) in a temp dir — the deployed agent on :8770 is never touched.
The only real processes killed are dummies this test spawned itself. Power
uses the harmless "cancel" action only — never shutdown/restart.

Usage:  python test_kill_edge.py [--agent PATH]
        --agent defaults to agent.py next to this file; pass a mutated copy
        for red/green mutation verification.
"""
import argparse
import concurrent.futures
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import testkit

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 8873
AUTH_VALUE = "***"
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


def base():
    return "http://127.0.0.1:%d" % PORT


def req(path, tok=AUTH_VALUE, body=None, timeout=5, method=None,
        content_type="application/json"):
    """urllib-based helper. Returns (status, parsed-json-or-raw-bytes)."""
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(base() + path, data=data,
                               method=method or ("POST" if data is not None else "GET"))
    if tok:
        r.add_header("X-Pulse-Token", tok)
    if data is not None:
        r.add_header("Content-Type", content_type)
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
    except Exception as e:  # mutant may reset the connection (no HTTP response)
        return 0, "%s: %s" % (type(e).__name__, e)


def raw_conn_requests(requests, timeout=5):
    """Send a list of (method, path, headers-list, body-bytes-or-None) over ONE
    http.client connection. Returns list of (status, body-bytes). headers may
    contain duplicate keys (list-of-tuples form)."""
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=timeout)
    out = []
    try:
        for method, path, headers, body in requests:
            # putrequest/putheader form (NOT request()) — it is the only way
            # to send DUPLICATE header names (list-of-tuples rejected by
            # http.client.request).
            conn.putrequest(method, path, skip_accept_encoding=True)
            for k, v in headers or []:
                conn.putheader(k, v)
            if body is not None:
                conn.putheader("Content-Length", str(len(body)))
            conn.endheaders()  # NB: 3.14 http.client spelling (no end_headers)
            if body is not None:
                conn.send(body)
            resp = conn.getresponse()
            data = resp.read()
            out.append((resp.status, data))
    finally:
        conn.close()
    return out


def start_instance(agent_src):
    return testkit.start_agent(
        agent_src, PORT, AUTH_VALUE, prefix="pulse_killedge_",
        config={"enableKill": True, "enablePower": True})


def spawn_dummy():
    """A process we own and may kill: python sleeping 300 s."""
    return subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(300)"],
        creationflags=CREATE_NO_WINDOW,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait_gone(p, timeout=5):
    try:
        p.wait(timeout=timeout)
        return True
    except subprocess.TimeoutExpired:
        return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--agent", default=os.path.join(HERE, "agent.py"))
    args = ap.parse_args()

    tmp, proc = start_instance(args.agent)
    dummies = []
    try:
        # ---- /processes/kill payload validation --------------------------
        st, res = req("/processes/kill", body={})
        check("kill missing pid -> 400", st == 400 and "invalid pid" in str(res), (st, res))

        st, res = req("/processes/kill", body={"pid": "999999"})
        check("kill pid as string -> 400", st == 400, (st, res))

        st, res = req("/processes/kill", body={"pid": 999999.0})
        check("kill pid as float -> 400", st == 400, (st, res))

        # Python gotcha: isinstance(True, int) is True, so JSON `true` passes
        # the type check and is refused ONLY by the pid<=4 guard (True==1).
        # This check pins the observable 400; if the guard ever loosens,
        # bool pids would reach psutil and this fails.
        st, res = req("/processes/kill", body={"pid": True})
        check("kill pid true (bool-is-int gotcha) -> 400", st == 400, (st, res))

        st, res = req("/processes/kill", body={"pid": -1})
        check("kill pid -1 -> 400 (before psutil ValueError)", st == 400, (st, res))

        st, res = req("/processes/kill", body={"pid": 0})
        check("kill pid 0 -> 400", st == 400, (st, res))

        st, res = req("/processes/kill", body={"pid": 4})
        check("kill pid 4 (boundary) -> 400", st == 400, (st, res))

        st, res = req("/processes/kill", body={"pid": 2 ** 40})
        check("kill pid 2**40 -> 404 no such process (out-of-range)",
              st == 404 and res.get("error") == "no such process", (st, res))

        d = spawn_dummy()
        dummies.append(d)
        time.sleep(0.5)
        st, res = req("/processes/kill",
                      body={"pid": d.pid, "force": True, "reason": "test-extra"})
        check("kill dummy w/ extra fields -> 200, extras ignored",
              st == 200 and res.get("ok") is True
              and res.get("killed", {}).get("pid") == d.pid, (st, res))
        check("dummy with extras actually terminated", wait_gone(d))

        st, _ = req("/processes/kill", body={"pid": d.pid}, content_type="text/plain")
        check("kill with text/plain Content-Type -> 404 (body consumed, pid gone)",
              st == 404, st)

        # Content-Type leniency: agent parses JSON regardless of CT.
        d = spawn_dummy()
        dummies.append(d)
        time.sleep(0.5)
        st, res = req("/processes/kill", body={"pid": d.pid},
                      content_type="text/plain")
        check("kill valid JSON w/ text/plain CT -> 200 (lenient parse)",
              st == 200 and res.get("ok") is True, (st, res))
        check("lenient-CT dummy terminated", wait_gone(d))

        # ---- /power payload validation -----------------------------------
        st, res = req("/power", body={})
        check("power missing action -> 400", st == 400, (st, res))

        st, res = req("/power", body={"action": "CANCEL"})
        check("power action 'CANCEL' (case) -> 400", st == 400, (st, res))

        st, res = req("/power", body={"action": 42})
        check("power action 42 -> 400", st == 400, (st, res))

        st, res = req("/power", body={"action": None})
        check("power action null -> 400", st == 400, (st, res))

        st1, r1 = req("/power", body={"action": "cancel"})
        st2, r2 = req("/power", body={"action": "cancel"})
        # cancel with nothing pending: shutdown.exe rc=1116 -> 200 ok=False by
        # design. Second cancel MUST be ok=False (whatever the first did,
        # nothing is pending anymore). Never shutdown/restart — cancel only.
        check("power cancel x2 -> both 200", st1 == 200 and st2 == 200, (st1, st2))
        check("second cancel ok=False (nothing pending)",
              st2 == 200 and r2.get("ok") is False, (st2, r2))

        # ---- routing strictness ------------------------------------------
        st, _ = req("/snapshot/")
        check("GET /snapshot/ (trailing slash) -> 404", st == 404, st)

        st, _ = req("/health/")
        check("GET /health/ (trailing slash) -> 404 w/ token", st == 404, st)

        st, _ = req("/snapshot?x=1&y=2")
        check("GET /snapshot?query -> 200 (query stripped)", st == 200, st)

        st, _ = req("/health?x=1", tok=None)
        check("GET /health?query -> 200 no auth needed", st == 200, st)

        st, _ = req("/SNAPSHOT")
        check("GET /SNAPSHOT (case) -> 404 w/ token", st == 404, st)

        st, _ = req("/processes/kill", method="GET")
        check("GET /processes/kill (POST-only route) -> 404", st == 404, st)

        # HEAD: no do_HEAD handler -> http.server answers 501.
        conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=5)
        conn.request("HEAD", "/health")
        hr = conn.getresponse()
        hr.read()
        check("HEAD /health -> 501", hr.status == 501, hr.status)
        conn.close()

        # POST /health: GET-only route -> 404, but the body must be consumed
        # so keep-alive framing survives (next request on same connection ok).
        replies = raw_conn_requests([
            ("POST", "/health", [("X-Pulse-Token", AUTH_VALUE),
                                 ("Content-Type", "application/json")], b"{}"),
            ("GET", "/health", [], None),
        ])
        check("POST /health -> 404", replies[0][0] == 404, replies[0][0])
        check("keep-alive survives POST /health (GET 200 after)",
              replies[1][0] == 200, replies[1][0])

        # ---- duplicate token header: email.message returns the FIRST ------
        replies = raw_conn_requests([
            ("GET", "/snapshot",
             [("X-Pulse-Token", "wrong-token"), ("X-Pulse-Token", AUTH_VALUE)],
             None),
        ])
        check("duplicate token header: wrong-first wins -> 401",
              replies[0][0] == 401, replies[0][0])

        # ---- concurrency: kill live dummies WHILE snapshots stream --------
        race_dummies = [spawn_dummy() for _ in range(3)]
        dummies.extend(race_dummies)
        time.sleep(0.7)
        results = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            futs = {}
            for i in range(4):
                futs[ex.submit(req, "/snapshot")] = "snap%d" % i
            for i, d in enumerate(race_dummies):
                futs[ex.submit(req, "/processes/kill", body={"pid": d.pid})] = "kill%d" % i
            futs[ex.submit(req, "/health", None)] = "health"
            for f in concurrent.futures.as_completed(futs):
                results[futs[f]] = f.result()
        snap_ok = all(results["snap%d" % i][0] == 200
                      and isinstance(results["snap%d" % i][1], dict)
                      and "processes" in results["snap%d" % i][1]
                      for i in range(4))
        kill_ok = all(results["kill%d" % i][0] == 200 for i in range(3))
        check("race: 4 concurrent snapshots all 200+valid", snap_ok,
              {k: v[0] for k, v in results.items()})
        check("race: 3 concurrent kills all 200", kill_ok,
              {k: v[0] for k, v in results.items()})
        check("race: health 200 mid-race", results["health"][0] == 200)
        gone = all(wait_gone(d, timeout=8) for d in race_dummies)
        check("race: all 3 dummies terminated", gone)

        # ---- final functional sanity after the whole battery --------------
        st, snap = req("/snapshot")
        good = (st == 200 and isinstance(snap, dict)
                and set(snap) >= {"timestamp", "cpu", "memory", "disk",
                                  "network", "processes"})
        check("snapshot still valid after full battery", good, (st, type(snap)))
    finally:
        for d in dummies:
            if d.poll() is None:
                d.kill()
                try:
                    d.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        testkit.stop_agent(tmp, proc)

    print("\n%d/%d checks passed" % (PASS, PASS + FAIL))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()