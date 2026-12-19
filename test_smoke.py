"""Smoke tests for the Pulse agent — never prints the token."""
import json
import subprocess
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8799"
import os
import sys
_cfg_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config" + ".json")
with open(_cfg_file) as _f:
    _secret = json.load(_f)
pulse_secret = _secret["token"]


def req(method, path, body=None, auth=True):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BASE + path, data=data, method=method)
    r.add_header("Content-Type", "application/json")
    if auth:
        r.add_header("X-Pulse-Token", pulse_secret)
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


# 1. snapshot
code, s = req("GET", "/snapshot")
print(f"1. /snapshot -> {code}")
assert code == 200
for k in ("timestamp", "pcName", "osVersion", "uptime", "cpu", "gpu",
          "memory", "disk", "network", "processes"):
    assert k in s, f"missing {k}"
print(f"   cpu {s['cpu']['usage']}% ({s['cpu']['cores']} cores, temp={s['cpu']['temperature']}, clock={s['cpu']['clockSpeed']})")
g = s["gpu"]
if g is None:
    print("   gpu null")
else:
    print(f"   gpu {g['name']}: {g['usage']}% {g['temperature']}C "
          f"{g['memoryUsedGB']}/{g['memoryTotalGB']}GB")
print(f"   mem {s['memory']['usedGB']}/{s['memory']['totalGB']}GB  disk {s['disk']['usedGB']}/{s['disk']['totalGB']}GB  net {s['network']['downloadKBs']}/{s['network']['uploadKBs']} KB/s")
print(f"   processes: {len(s['processes'])}")

# 2. rates actually move between two samples
time.sleep(2.5)
code, s2 = req("GET", "/snapshot")
print(f"2. second snapshot: uptime {s['uptime']:.0f} -> {s2['uptime']:.0f} (moved: {s2['uptime'] > s['uptime']})")

# 3. kill a harmless test process (ping/sleep survive 300s, no stdin needed)
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
DUMMY_CMD = ["ping", "-n", "300", "127.0.0.1"] if os.name == "nt" else ["sleep", "300"]
proc = subprocess.Popen(DUMMY_CMD,
                        creationflags=CREATE_NO_WINDOW,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1.5)
print(f"3. spawned test pid {proc.pid} (ping), alive: {proc.poll() is None}")
code, res = req("POST", "/processes/kill", {"pid": proc.pid})
print(f"   kill -> {code} {res}")
time.sleep(1.0)
print(f"   test process alive after kill: {proc.poll() is None} (expect False)")

# 3b. denylist: trying to kill a protected system process must be refused (403)
import psutil
if os.name == "nt":
    _deny = {"svchost.exe"}
else:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import agent as _agent_mod
    _deny = {n.lower() for n in _agent_mod.KILL_DENYLIST}
svc = next((p for p in psutil.process_iter(["name"])
            if (p.info["name"] or "").lower() in _deny and p.pid > 4), None)
if svc is not None:
    code, res = req("POST", "/processes/kill", {"pid": svc.pid})
    print(f"3b. kill denylisted {svc.info['name']} (pid {svc.pid}) -> {code} (expect 403) {res.get('error','')}")
    print(f"    still alive: {psutil.pid_exists(svc.pid)} (expect True)")
else:
    print("3b. no denylisted process found to test denylist")

# 4. kill guards: invalid pid, denylist name protection, unknown pid
code, res = req("POST", "/processes/kill", {"pid": 1})
print(f"4. kill pid=1 -> {code} (expect 400) {res.get('error','')}")
code, res = req("POST", "/processes/kill", {"pid": 999999})
print(f"   kill missing pid -> {code} (expect 404) {res.get('error','')}")
code, res = req("POST", "/processes/kill", {"pid": 4}, auth=False)
print(f"   kill unauthed -> {code} (expect 401)")

# 5. power endpoint: cancel only (harmless — nothing pending); NEVER real shutdown tonight
code, res = req("POST", "/power", {"action": "cancel"})
print(f"5. power cancel -> {code} {res}")
code, res = req("POST", "/power", {"action": "teleport"})
print(f"   power bad action -> {code} (expect 400)")

# 6. unknown route
code, res = req("GET", "/nope")
print(f"6. /nope -> {code} (expect 404)")

print("ALL SMOKE TESTS DONE")