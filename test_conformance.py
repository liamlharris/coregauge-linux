"""Pulse agent — protocol conformance tests (PROTOCOL.md v1).

Stricter than test_smoke.py: exact schema/type/range validation, HTTP/1.1
keep-alive behavior, body limits, concurrency, auth matrix.

Safety rules honored:
- power endpoint is only ever called with action="cancel" (never shutdown/restart)
- kill is only ever exercised against a dummy `ping` process we spawn ourselves,
  plus rejection cases (pid<=4, denylist, missing) that must NOT kill anything.
- The agent token is read from config.json and never printed.

Run:  python test_conformance.py   (agent must be listening on 127.0.0.1:8799)
"""
import concurrent.futures
import http.client
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

import psutil

# Platform spawn flags / kill-dummy: Windows hides the console window and
# uses ping -n; POSIX detaches via start_new_session and uses sleep.
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
DUMMY_CMD = ["ping", "-n", "300", "127.0.0.1"] if os.name == "nt" else ["sleep", "300"]

BASE_HOST, BASE_PORT = "127.0.0.1", 8799
_cfg_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config" + ".json")
with open(_cfg_file) as _f:
    _secret = json.load(_f)
TOKEN = _secret["token"]

PASS = FAIL = 0
def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS  {name}")
    else:
        FAIL += 1
        print(f"  FAIL  {name}  {detail}")

def req(method, path, body=None, auth=True, raw_body=None, headers=None):
    data = raw_body if raw_body is not None else (
        json.dumps(body).encode() if body is not None else None)
    r = urllib.request.Request(f"http://{BASE_HOST}:{BASE_PORT}{path}", data=data, method=method)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    if auth:
        r.add_header("X-Pulse-Token", TOKEN)
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            payload = resp.read()
            try:
                return resp.status, json.loads(payload or b"{}")
            except json.JSONDecodeError:
                return resp.status, payload
    except urllib.error.HTTPError as e:
        payload = e.read()
        try:
            return e.code, json.loads(payload or b"{}")
        except json.JSONDecodeError:
            return e.code, payload

def is_num(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool)

# ---------- 1. /health (no auth) ----------
print("1. /health")
code, h = req("GET", "/health", auth=False)
check("health 200", code == 200, code)
check("health schema", h.get("ok") is True and h.get("version") == 1
      and isinstance(h.get("pcName"), str) and h["pcName"], h)

# ---------- 2. auth matrix ----------
print("2. auth")
code, _ = req("GET", "/snapshot", auth=False)
check("snapshot no-token -> 401", code == 401, code)
code, _ = req("GET", "/snapshot", headers={"X-Pulse-Token": "wrong-token"})
check("snapshot bad-token -> 401", code == 401, code)
code, _ = req("POST", "/processes/kill", body={"pid": 999999}, auth=False)
check("kill no-token -> 401", code == 401, code)
code, _ = req("POST", "/power", body={"action": "cancel"}, auth=False)
check("power no-token -> 401", code == 401, code)

# ---------- 3. /snapshot strict schema ----------
print("3. /snapshot schema")
code, s = req("GET", "/snapshot")
check("snapshot 200", code == 200, code)
top = {"schema", "timestamp", "pcName", "osVersion", "uptime", "cpu", "gpu",
       "gpus", "memory", "disk", "network", "processes", "pressure"}
check("top-level keys exact", set(s) == top, set(s) ^ top)
check("timestamp RFC 3339 UTC with Z suffix", isinstance(s["timestamp"], str)
      and re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", s["timestamp"]),
      s["timestamp"])
check("pcName/osVersion non-empty str",
      isinstance(s["pcName"], str) and s["pcName"]
      and isinstance(s["osVersion"], str) and s["osVersion"])
check("uptime fractional > 0", is_num(s["uptime"]) and s["uptime"] > 0, s["uptime"])
check("schema == 1 (shape version)", s.get("schema") == 1, s.get("schema"))

cpu = s["cpu"]
check("cpu keys exact", set(cpu) == {"usage", "temperature", "clockSpeed", "cores", "perCore"}, set(cpu))
check("cpu.usage 0-100", is_num(cpu["usage"]) and 0 <= cpu["usage"] <= 100, cpu["usage"])
check("cpu.temperature null-or-number", cpu["temperature"] is None or is_num(cpu["temperature"]),
      cpu["temperature"])
check("cpu.clockSpeed null-or-MHz-number",
      cpu["clockSpeed"] is None or (is_num(cpu["clockSpeed"]) and cpu["clockSpeed"] > 100),
      cpu["clockSpeed"])
check("cpu.cores int >= 1", isinstance(cpu["cores"], int) and cpu["cores"] >= 1, cpu["cores"])

check("gpu is the first of gpus", s["gpu"] == (s["gpus"][0] if s["gpus"] else None))
if not s["gpus"]:
    check("gpu null allowed", True)
for g in s["gpus"]:
    check("gpu keys exact", set(g) == {"usage", "temperature", "memoryUsedGB",
                                       "memoryTotalGB", "name", "powerW",
                                       "throttleReasons"}, set(g))
    check("gpu usage 0-100", is_num(g["usage"]) and 0 <= g["usage"] <= 100, g["usage"])
    check("gpu temp null or plausible", g["temperature"] is None
          or (is_num(g["temperature"]) and 0 <= g["temperature"] <= 120),
          g["temperature"])
    check("gpu mem used<=total", is_num(g["memoryUsedGB"]) and is_num(g["memoryTotalGB"])
          and g["memoryUsedGB"] <= g["memoryTotalGB"], g)

mem = s["memory"]
check("memory keys exact", set(mem) == {"usedGB", "totalGB", "swap"}, set(mem))
check("memory used<=total", is_num(mem["usedGB"]) and is_num(mem["totalGB"])
      and 0 <= mem["usedGB"] <= mem["totalGB"] and mem["totalGB"] > 0, mem)

d = s["disk"]
check("disk keys exact", set(d) == {"readMBs", "writeMBs", "usedGB", "totalGB"}, set(d))
check("disk rates >= 0", is_num(d["readMBs"]) and is_num(d["writeMBs"])
      and d["readMBs"] >= 0 and d["writeMBs"] >= 0, d)
check("disk used<=total", 0 <= d["usedGB"] <= d["totalGB"] and d["totalGB"] > 0, d)

n = s["network"]
check("network keys exact", set(n) == {"downloadKBs", "uploadKBs"}, set(n))
check("network rates >= 0", is_num(n["downloadKBs"]) and is_num(n["uploadKBs"])
      and n["downloadKBs"] >= 0 and n["uploadKBs"] >= 0, n)

procs = s["processes"]
check("processes is list", isinstance(procs, list))
check("processes within cap 100", len(procs) <= 100, len(procs))
pids = [p["pid"] for p in procs]
check("process pids unique", len(pids) == len(set(pids)))
bad = [p for p in procs if not (isinstance(p["pid"], int) and p["pid"] > 0
       and isinstance(p["name"], str) and p["name"]
       and is_num(p["cpuUsage"]) and 0 <= p["cpuUsage"] <= 100
       and is_num(p["memoryMB"]) and p["memoryMB"] >= 0
       and (p.get("gpuMemoryMB") is None
            or (is_num(p["gpuMemoryMB"]) and p["gpuMemoryMB"] >= 0))
       and (p.get("vramMB") is None or (is_num(p["vramMB"]) and p["vramMB"] >= 0))
       and (p.get("gpuUtilPercent") is None
            or (is_num(p["gpuUtilPercent"]) and 0 <= p["gpuUtilPercent"] <= 100))
       and isinstance(p["isSystem"], bool))]
check("process entry schema", not bad, bad[:2])
# 2026-12-13 wire evolution: gpuMemoryMB + gpuUtilPercent joined ProcessDTO;
# vramMB on 2026-12-25.
check("process keys exact", all(set(p) == {"pid", "name", "cpuUsage", "memoryMB",
                                           "gpuMemoryMB", "vramMB", "gpuUtilPercent",
                                           "isSystem"}
                                for p in procs))

# ---------- 4. rates/uptime move between samples ----------
print("4. liveness")
time.sleep(2.2)
code, s2 = req("GET", "/snapshot")
check("second snapshot 200", code == 200, code)
check("uptime monotonic", s2["uptime"] >= s["uptime"], (s["uptime"], s2["uptime"]))

# ---------- 5. HTTP/1.1 keep-alive: two requests, one connection ----------
print("5. keep-alive")
conn = http.client.HTTPConnection(BASE_HOST, BASE_PORT, timeout=10)
ok = True
for _ in range(2):
    conn.request("GET", "/snapshot", headers={"X-Pulse-Token": TOKEN})
    r = conn.getresponse()
    r.read()
    ok = ok and r.status == 200
check("two requests on one connection both 200", ok)
conn.close()

# ---------- 6. body handling ----------
print("6. body limits")
big = json.dumps({"pid": 1, "pad": "x" * 70000}).encode()
code, _ = req("POST", "/processes/kill", raw_body=big)
check("oversized body -> 413", code == 413, code)
code, res = req("POST", "/processes/kill", raw_body=b"[1,2,3]")
check("JSON array body -> 400", code == 400, code)
code, res = req("POST", "/processes/kill", raw_body=b"42")
check("scalar JSON body -> 400 not-object",
      code == 400 and "object" in res.get("error", ""), (code, res))
# PROTOCOL.md contract: malformed JSON is a uniform 400 on every route
# (checked after auth, before routing) — not silently treated as an empty
# object, which used to make the result route-dependent (404 on /nope).
code, res = req("POST", "/processes/kill", raw_body=b"{not json")
check("malformed JSON on /processes/kill -> 400 malformed JSON",
      code == 400 and res.get("error") == "malformed JSON", (code, res))
code, res = req("POST", "/power", raw_body=b'{"action": ')
check("malformed JSON on /power -> 400 malformed JSON",
      code == 400 and res.get("error") == "malformed JSON", (code, res))
code, res = req("POST", "/nope", raw_body=b"not json at all")
check("malformed JSON on unknown route -> 400 (bad input beats routing)",
      code == 400 and res.get("error") == "malformed JSON", (code, res))
code, _ = req("POST", "/processes/kill", raw_body=b"")
check("empty body -> 400 (invalid pid)", code == 400, code)
# server still healthy after all that
code, _ = req("GET", "/snapshot")
check("snapshot still 200 after body abuse", code == 200, code)

# ---------- 7. kill guards (rejection cases only) ----------
print("7. kill guards")
for pid in (0, 1, 4, -5):
    code, _ = req("POST", "/processes/kill", body={"pid": pid})
    check(f"kill pid={pid} -> 400", code == 400, code)
code, _ = req("POST", "/processes/kill", body={"pid": 999999})
check("kill missing pid -> 404", code == 404, code)
code, _ = req("POST", "/processes/kill", body={})
check("kill no pid field -> 400", code == 400, code)
code, _ = req("POST", "/processes/kill", body={"pid": "8124"})
check("kill string pid -> 400", code == 400, code)

# The agent must refuse to kill its own pid (safe — expects 403).
# Find the TEST agent by VERIFICATION, never by guessing (r17 finding: the
# old basename scan matched the real supervised agent — same "agent.py"
# basename — and the test agent killed it). Priority (r19: every step also
# checks cwd; comparisons are normcase'd for Windows drive-letter case;
# the `py` launcher counts as a python interpreter. r20-Q4: the argument
# match is exact on the basename (normcase'd) — a substring match also
# caught test_agent.py / agent.py.bak, and exact-only missed
# .\agent.py / AGENT.PY):
#   1. the process LISTENing on the test port (cmdline names agent.py),
#   2. the pidfile, verified (cwd == repo AND cmdline names agent.py),
#   3. a scan for the RELATIVE "agent.py" argument, verified by cwd.
# If nothing verifies, FAIL — never point the kill test at a guessed pid.
def _find_test_agent_pid():
    here = os.path.dirname(os.path.abspath(__file__))

    def _same_dir(path):
        try:
            return (os.path.normcase(os.path.realpath(path))
                    == os.path.normcase(os.path.realpath(here)))
        except OSError:
            return False

    def _is_agent_arg(x):
        return os.path.normcase(os.path.basename(x)) == "agent.py"

    try:
        for c in psutil.net_connections(kind="inet"):
            if (c.status == psutil.CONN_LISTEN and c.laddr
                    and c.laddr.port == BASE_PORT and c.pid):
                try:
                    p = psutil.Process(c.pid)
                    cl = p.cmdline() or []
                    if any(_is_agent_arg(x) for x in cl) and _same_dir(p.cwd()):
                        return c.pid
                except (OSError, psutil.Error):
                    pass
    except (psutil.AccessDenied, OSError):
        pass
    pidfile = os.path.join(here, ".test_agent_pid")
    if os.path.exists(pidfile):
        try:
            cand = int(open(pidfile, encoding="utf-8").read().strip())
            p = psutil.Process(cand)
            if (any(_is_agent_arg(x) for x in (p.cmdline() or []))
                    and _same_dir(p.cwd())):
                return cand
        except (ValueError, OSError, psutil.Error):
            pass
    for p in psutil.process_iter(["pid", "cmdline"]):
        try:
            cl = p.info["cmdline"] or []
            exe0 = os.path.basename((cl[0] if cl else "")).lower()
            if (any(_is_agent_arg(x) for x in cl)
                    and (exe0.startswith("python") or exe0 in ("py", "py.exe"))
                    and _same_dir(psutil.Process(p.info["pid"]).cwd())):
                return p.info["pid"]
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.Error):
            continue
    return None

agent_pid = _find_test_agent_pid()
if agent_pid is None:
    check("kill agent's own pid -> 403", False,
          "could not verify the test agent's pid — refusing to guess (r18)")
if agent_pid:
    code, res = req("POST", "/processes/kill", body={"pid": agent_pid})
    check("kill agent's own pid -> 403", code == 403, (code, res))
    check("agent still alive after refused kill", psutil.pid_exists(agent_pid))
    # Supervision-chain protection: the agent's parent (normally the supervisor)
    # and any process whose cmdline names supervise_agent.py must be refused.
    try:
        parent_pid = psutil.Process(agent_pid).ppid()
        code, res = req("POST", "/processes/kill", body={"pid": parent_pid})
        check("kill agent's parent (supervisor) -> 403", code == 403, (code, res))
        check("supervisor still alive after refused kill", psutil.pid_exists(parent_pid))
    except psutil.NoSuchProcess:
        check("kill agent's parent (supervisor) -> 403", False, "agent has no parent pid")
    # Masquerade case: an unrelated process whose cmdline mentions the
    # supervisor script must also be refused (cmdline-substring rule).
    dummy_sup = os.path.join(tempfile.gettempdir(), "pulse_test_supervise_agent.py")
    with open(dummy_sup, "w", encoding="utf-8") as f:
        f.write("import time\ntime.sleep(300)\n")
    masq = subprocess.Popen([sys.executable, dummy_sup],
                            creationflags=CREATE_NO_WINDOW,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.0)
    code, res = req("POST", "/processes/kill", body={"pid": masq.pid})
    check("kill cmdline-masquerading supervisor -> 403", code == 403, (code, res))
    masq.kill()  # self-spawned cleanup — the agent refused, so we clean up
    masq.wait(timeout=5)
    os.remove(dummy_sup)
else:
    check("agent pid discoverable", False, "could not find agent.py process")

# ---------- 8. kill end-to-end on our own dummy ----------
print("8. kill dummy process")
dummy = subprocess.Popen(DUMMY_CMD,
                         creationflags=CREATE_NO_WINDOW,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1.5)
code, res = req("POST", "/processes/kill", body={"pid": dummy.pid})
check("kill dummy -> 200 ok", code == 200 and res.get("ok") is True, (code, res))
check("killed payload has pid+name",
      isinstance(res.get("killed"), dict)
      and res["killed"].get("pid") == dummy.pid
      and isinstance(res["killed"].get("name"), str), res)
dead = False
for _ in range(25):  # bounded poll up to ~5 s instead of one fixed sleep
    time.sleep(0.2)
    if dummy.poll() is not None:
        dead = True
        break
check("dummy actually dead", dead)
dummy.wait(timeout=5)
code, _ = req("POST", "/processes/kill", body={"pid": dummy.pid})
check("re-kill dead pid -> 404", code == 404, code)

# ---------- 9. power: cancel only ----------
print("9. power (cancel only)")
code, res = req("POST", "/power", body={"action": "cancel"})
check("power cancel -> 200", code == 200, (code, res))
check("power cancel response shape",
      isinstance(res.get("ok"), bool) and res.get("action") == "cancel", res)
# Documented shapes: ok:true -> delaySeconds 0; ok:false (non-zero rc, e.g.
# 'cancel' with nothing pending = 1116) -> returncode int + detail str.
if res.get("ok") is False:
    check("power cancel ok:false carries returncode+detail",
          isinstance(res.get("returncode"), int) and isinstance(res.get("detail"), str), res)
else:
    check("power cancel ok:true delaySeconds 0", res.get("delaySeconds") == 0, res)
for bad_action in ("teleport", "", "SHUTDOWN", None, 42):
    code, _ = req("POST", "/power", body={"action": bad_action})
    check(f"power action={bad_action!r} -> 400", code == 400, code)

# ---------- 10. routing / query strings ----------
print("10. routing")
code, _ = req("GET", "/snapshot?foo=1")
check("query string ignored on GET -> 200", code == 200, code)
code, _ = req("GET", "/nope")
check("unknown GET -> 404", code == 404, code)
code, _ = req("POST", "/nope", body={})
check("unknown POST -> 404", code == 404, code)
code, _ = req("DELETE", "/snapshot")
check("DELETE -> 501", code == 501, code)

# ---------- 11. concurrency ----------
print("11. concurrency")
def one(_):
    c, _s = req("GET", "/snapshot")
    return c
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    codes = list(ex.map(one, range(16)))
check("16 parallel snapshots all 200", all(c == 200 for c in codes), codes)

# ---------- 12. audit log (source IP on sensitive events) ----------
print("12. audit log")
LOG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent.log")
def log_tail(n=300):
    try:
        with open(LOG_FILE, encoding="utf-8") as f:
            return f.read().splitlines()[-n:]
    except OSError:
        return []

req("GET", "/snapshot", headers={"X-Pulse-Token": "audit-probe-token"})
tail = log_tail()
check("401 attempt audited", any("AUDIT 401" in l for l in tail))
check("401 audit line has client IP",
      any("AUDIT 401" in l and "127.0.0.1" in l for l in tail))

dummy_audit = subprocess.Popen(DUMMY_CMD,
                               creationflags=CREATE_NO_WINDOW,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1.0)
code, _ = req("POST", "/processes/kill", body={"pid": dummy_audit.pid})
check("audit-kill dummy -> 200", code == 200, code)
dummy_audit.wait(timeout=5)
tail = log_tail()
check("kill audit line has pid + client IP",
      any("AUDIT KILL ok" in l and str(dummy_audit.pid) in l
          and "127.0.0.1" in l for l in tail))

code, _ = req("POST", "/power", body={"action": "cancel"})
check("audit power-cancel -> 200", code == 200, code)
check("power audit line has client IP",
      any("AUDIT POWER cancel" in l and "127.0.0.1" in l for l in log_tail()))

# ---------- 13. hostile token header must 401, not crash ----------
print("13. hostile headers")
import socket
try:
    s = socket.create_connection((BASE_HOST, BASE_PORT), timeout=5)
    s.sendall(b"GET /snapshot HTTP/1.1\r\nHost: x\r\n"
              b"X-Pulse-Token: \xff\xfe\xfd not-ascii\r\nConnection: close\r\n\r\n")
    resp = s.recv(4096)
    s.close()
    check("non-ascii token header -> 401", resp.startswith(b"HTTP/1.1 401"), resp[:60])
except OSError as e:
    check("non-ascii token header -> 401", False, e)
code, _ = req("GET", "/snapshot")
check("agent healthy after hostile header", code == 200, code)

# ---------- 14. config preservation (unit, temp dirs) ----------
print("14. config preservation")
import tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import agent as agent_mod

_real_log = agent_mod.log
agent_mod.log = lambda msg: None  # keep unit-test noise out of the real audit log
try:
    with tempfile.TemporaryDirectory() as td:
        # corrupt existing file must NOT be overwritten (it may hold the app's token)
        p_corrupt = os.path.join(td, "config.json")
        with open(p_corrupt, "w") as f:
            f.write("{corrupt!!")
        cfg1 = agent_mod.load_config(p_corrupt)
        with open(p_corrupt) as f:
            intact = f.read()
        check("corrupt config: in-memory token generated",
              isinstance(cfg1.get("token"), str) and len(cfg1["token"]) >= 16)
        check("corrupt config: file left intact", intact == "{corrupt!!")

        # missing file gets created with a persisted token
        p_new = os.path.join(td, "fresh.json")
        cfg2 = agent_mod.load_config(p_new)
        check("missing config: file created", os.path.exists(p_new))
        with open(p_new) as f:
            check("missing config: token persisted",
                  json.load(f).get("token") == cfg2["token"])

        # valid file: token + overrides preserved
        p_ok = os.path.join(td, "ok.json")
        with open(p_ok, "w") as f:
            json.dump({"token": "unit-test-token-123", "enableKill": False}, f)
        cfg3 = agent_mod.load_config(p_ok)
        check("valid config: token preserved", cfg3["token"] == "unit-test-token-123")
        check("valid config: overrides applied", cfg3["enableKill"] is False)
finally:
    agent_mod.log = _real_log

print(f"\nRESULT: {PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)