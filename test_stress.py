"""Stress/race tests for the Pulse agent — never prints the token.

Safety: only processes spawned by THIS script are killed; power is
"cancel" only (never a real shutdown/restart).

Covers what test_conformance.py (functional) does not:
  1. N concurrent /snapshot requests (ThreadingHTTPServer + cached snapshot)
  2. Sustained polling loop with latency budget (app refresh pattern)
  3. Keep-alive connection reuse (HTTP/1.1)
  4. Kill race: N concurrent kills of one self-spawned process -> exactly one 200
  5. Hostile traffic mixed into load (401s, oversized bodies, bad JSON)
  6. Agent still healthy + sampler still ticking afterwards
"""
import concurrent.futures as cf
import http.client
import json
import os
import subprocess
import time
import urllib.error
import urllib.request

BASE_HOST, BASE_PORT = "127.0.0.1", 8799
_cfg_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config" + ".json")
with open(_cfg_file) as _f:
    _secret = json.load(_f)
pulse_secret = _secret["token"]

fails = []


def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"  [{status}] {name}" + (f" — {detail}" if detail else ""))
    if not cond:
        fails.append(name)


def req(method, path, body=None, auth=True, timeout=10):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(f"http://{BASE_HOST}:{BASE_PORT}{path}", data=data, method=method)
    r.add_header("Content-Type", "application/json")
    if auth:
        r.add_header("X-Pulse-Token", pulse_secret)
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read() or b"{}"), time.monotonic() - t0
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}"), time.monotonic() - t0


def snapshot_worker(_):
    code, snap, lat = req("GET", "/snapshot")
    ok = code == 200 and isinstance(snap.get("cpu"), dict) and "processes" in snap
    return ok, lat


print("1. concurrent /snapshot x50")
with cf.ThreadPoolExecutor(max_workers=20) as ex:
    results = list(ex.map(snapshot_worker, range(50)))
oks = [r[0] for r in results]
lats = sorted(r[1] for r in results)
check("all 50 returned valid snapshot", all(oks), f"{sum(oks)}/50 ok")
check("p95 latency < 2s", lats[int(len(lats) * 0.95)] < 2.0, f"p95={lats[int(len(lats)*0.95)]:.3f}s max={lats[-1]:.3f}s")

print("2. sustained polling (40 requests, app-like 0.25s cadence)")
lat = []
t_end = time.monotonic() + 10
i = 0
while time.monotonic() < t_end:
    code, _, l = req("GET", "/snapshot")
    if code != 200:
        fails.append(f"sustained poll got {code}")
    lat.append(l)
    i += 1
    time.sleep(0.25)
check(f"sustained: {i} polls all 200", not any(f.startswith("sustained") for f in fails),
      f"max latency {max(lat):.3f}s")

print("3. keep-alive reuse (10 requests on one connection)")
try:
    conn = http.client.HTTPConnection(BASE_HOST, BASE_PORT, timeout=10)
    reused = True
    for n in range(10):
        conn.request("GET", "/snapshot", headers={"X-Pulse-Token": pulse_secret})
        resp = conn.getresponse()
        resp.read()
        if resp.status != 200:
            reused = False
    conn.close()
    check("keep-alive x10", reused)
except Exception as e:
    check("keep-alive x10", False, str(e))

print("4. kill race: 5 concurrent kills of one self-spawned ping")
victim = subprocess.Popen(["ping", "-n", "300", "127.0.0.1"] if os.name == "nt" else ["sleep", "300"],
                          creationflags=0x08000000 if os.name == "nt" else 0,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1.0)


def kill_worker(_):
    code, _, _ = req("POST", "/processes/kill", {"pid": victim.pid})
    return code


with cf.ThreadPoolExecutor(max_workers=5) as ex:
    codes = list(ex.map(kill_worker, range(5)))
check("exactly one 200, rest 404", sorted(codes) == [200, 404, 404, 404, 404], f"codes={sorted(codes)}")
time.sleep(0.5)
check("victim process actually dead", victim.poll() is not None)

print("5. hostile traffic mixed into load")


def hostile_worker(i):
    kind = i % 4
    if kind == 0:
        return req("GET", "/snapshot", auth=False)[0] == 401
    if kind == 1:
        try:
            r = urllib.request.Request(f"http://{BASE_HOST}:{BASE_PORT}/processes/kill",
                                       data=b"x" * 70000, method="POST")
            r.add_header("Content-Type", "application/json")
            r.add_header("X-Pulse-Token", pulse_secret)
            with urllib.request.urlopen(r, timeout=10):
                return False
        except urllib.error.HTTPError as e:
            return e.code == 413
    if kind == 2:
        try:
            r = urllib.request.Request(f"http://{BASE_HOST}:{BASE_PORT}/processes/kill",
                                       data=b"{not json", method="POST")
            r.add_header("Content-Type", "application/json")
            r.add_header("X-Pulse-Token", pulse_secret)
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status == 400
        except urllib.error.HTTPError as e:
            return e.code == 400
    # valid kill of a missing pid under load
    return req("POST", "/processes/kill", {"pid": 999999})[0] == 404


with cf.ThreadPoolExecutor(max_workers=8) as ex:
    hres = list(ex.map(hostile_worker, range(32)))
check("32 hostile requests all handled as specified", all(hres), f"{sum(hres)}/32")

print("6. post-stress health")
code, health, _ = req("GET", "/health", auth=False)
check("/health still 200", code == 200 and health.get("ok") is True)
code, s1, _ = req("GET", "/snapshot")
time.sleep(2.0)
code, s2, _ = req("GET", "/snapshot")
check("sampler still ticking (uptime advances)", s2.get("uptime", 0) > s1.get("uptime", 0),
      f"{s1.get('uptime')} -> {s2.get('uptime')}")

print()
if fails:
    print(f"STRESS FAILED: {len(fails)} -> {fails}")
    raise SystemExit(1)
print("ALL STRESS TESTS PASS")