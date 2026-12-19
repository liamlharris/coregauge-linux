"""Long-run stability soak for the Pulse agent — never prints the token.

Safety: READ-ONLY against the agent's process (psutil memory/thread
sampling only — never kills anything); power is never touched; the only
processes created are this script's own HTTP client sockets.

What the 30 s stress suite cannot see: slow leaks in a 24/7 daemon.
This soaks the LIVE agent at app-like cadence (1 snapshot/s) and checks:
  1. every request answers as expected (200 / deliberate 401 / 400)
  2. latency stays sane (p95 < 2 s)
  3. private memory growth stays within budget (leak check)
  4. thread count stays bounded (ThreadingHTTPServer cleanup)
  5. no sampler errors appear in the agent.log delta during the window
  6. /health still 200 at the end

Usage:  python test_soak.py [seconds] [--out FILE] [--progress-every SECONDS]
        (default 300 s; tees to soak_result.txt; progress line every 60 s
        so a mid-run death still leaves partial data in the file)
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

import psutil

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = "http://127.0.0.1:8799"

# --- argument parsing: [seconds] [--out FILE] [--progress-every SECONDS] ---
_argv = sys.argv[1:]
_positional = []
OUT_PATH = None
PROGRESS_EVERY = 60.0
_i = 0
while _i < len(_argv):
    _a = _argv[_i]
    if _a == "--out" and _i + 1 < len(_argv):
        OUT_PATH = _argv[_i + 1]
        _i += 2
        continue
    if _a == "--progress-every" and _i + 1 < len(_argv):
        PROGRESS_EVERY = max(1.0, float(_argv[_i + 1]))
        _i += 2
        continue
    _positional.append(_a)
    _i += 1
SOAK_SECONDS = int(_positional[0]) if _positional else 300

# Also tee all output to a result file so results survive the launching
# session (cron runs cannot poll other sessions' stdout; pid reuse makes
# "is it still running?" ambiguous without this file). Default target is
# soak_result.txt; --out lets concurrent/verification runs write elsewhere
# so they never clobber a soak that is already in flight.
_result_path = OUT_PATH or os.path.join(HERE, "soak_result.txt")
_result_file = open(_result_path, "w", encoding="utf-8")
class _Tee:
    def __init__(self, *streams):
        self.streams = streams
    def write(self, s):
        for st in self.streams:
            st.write(s)
            st.flush()
    def flush(self):
        for st in self.streams:
            st.flush()
import builtins as _bi
_orig_stdout = sys.stdout
sys.stdout = _Tee(_orig_stdout, _result_file)

with open(os.path.join(HERE, "config.json")) as _f:
    _secret = json.load(_f)
token = _secret["token"]

fails = []

def check(name, cond, detail=""):
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))
    if not cond:
        fails.append(name)

def _private_mem_bytes(p):
    """Private-memory metric for leak detection (platform-aware).

    Windows pfullmem carries `private` (private working set); POSIX
    pfullmem carries `uss` (unique set size — the pages owned SOLELY by
    this process; RSS includes shared pages and would hide a leak).
    Any missing field degrades to RSS."""
    try:
        fi = p.memory_full_info()
    except psutil.Error:
        return p.memory_info().rss
    field = "private" if os.name == "nt" else "uss"
    val = getattr(fi, field, None)
    if val is None:
        val = getattr(fi, "rss", None)
    if val is None:
        return p.memory_info().rss
    return val

def find_agent_proc():
    # Match the DEPLOYED agent specifically: cmdline must end with agent.py
    # AND mention the PulseAgent install dir. A bare endswith("agent.py")
    # would also match temp-dir test instances (test_audit_log.py /
    # test_kill_edge.py / test_adversarial.py copies), and process_iter
    # order is not deterministic — a soak started while a test instance
    # lives could silently monitor the wrong process.
    #
    # POSIX adaptation: the Linux batteries launch the agent with a
    # RELATIVE path (cmdline "python3 agent.py" — no install-dir marker
    # to match), so identify the agent by the LISTEN socket on BASE's
    # port first (the process actually serving the soak), then fall back
    # to cmdline + cwd matching against this repo dir.
    try:
        port = int(BASE.rsplit(":", 1)[1].split("/")[0])
    except (ValueError, IndexError):
        port = 8799
    try:
        for c in psutil.net_connections(kind="inet"):
            if (c.status == psutil.CONN_LISTEN and c.pid
                    and c.laddr is not None and c.laddr.port == port):
                return psutil.Process(c.pid)
    except (psutil.AccessDenied, OSError):
        pass
    here = os.path.realpath(HERE)
    for p in psutil.process_iter(["pid", "cmdline", "cwd"]):
        try:
            cl = p.info["cmdline"] or []
        except (psutil.NoSuchProcess, psutil.AccessDenied,
                psutil.ZombieProcess):
            continue
        joined = " ".join(cl)
        if ("supervise_agent.py" in joined
                or not any(c.endswith("agent.py") for c in cl)):
            continue
        if os.name == "nt":
            if "pulseagent" in joined.lower():
                return p
        else:
            cwd = p.info.get("cwd")
            try:
                if cwd and os.path.realpath(cwd) == here:
                    return p
            except (OSError, psutil.Error):
                continue
    return None

def req(method, path, body=None, auth=True, timeout=10):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(f"{BASE}{path}", data=data, method=method)
    if body is not None:
        r.add_header("Content-Type", "application/json")
    if auth:
        r.add_header("X-Pulse-Token", token)
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, time.monotonic() - t0
    except urllib.error.HTTPError as e:
        e.read()
        return e.code, time.monotonic() - t0

agent = find_agent_proc()
if agent is None:
    print("agent process not found — is it running?")
    raise SystemExit(1)

print(f"soaking agent pid {agent.pid} for {SOAK_SECONDS}s at 1 req/s (+ hostile mix)")
log_path = os.path.join(HERE, "agent.log")
log_size_at_start = os.path.getsize(log_path) if os.path.exists(log_path) else 0

base_mem = _private_mem_bytes(agent)
base_threads = agent.num_threads()
mem_series, thread_series, lats = [], [], []
bad = {"non200_snapshot": 0, "bad_401": 0, "bad_400": 0}
n = 0
t_start = time.monotonic()
t_end = t_start + SOAK_SECONDS
last_sample = 0.0
last_progress = t_start

while time.monotonic() < t_end:
    t0 = time.monotonic()
    code, lat = req("GET", "/snapshot")
    n += 1
    lats.append(lat)
    if code != 200:
        bad["non200_snapshot"] += 1
    # hostile mix: every 25th request an unauth probe (must be 401),
    # every 75th a malformed-JSON POST to kill (must be 400)
    if n % 75 == 0:
        # malformed JSON body: send raw bytes, not JSON
        r = urllib.request.Request(f"{BASE}/processes/kill", data=b"{not json",
                                   method="POST")
        r.add_header("Content-Type", "application/json")
        r.add_header("X-Pulse-Token", token)
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                c3 = resp.status
        except urllib.error.HTTPError as e:
            e.read()
            c3 = e.code
        if c3 != 400:
            bad["bad_400"] += 1
    if n % 25 == 0:
        c4, _ = req("GET", "/snapshot", auth=False)
        if c4 != 401:
            bad["bad_401"] += 1
    now = time.monotonic()
    if now - last_sample >= 30.0:
        last_sample = now
        try:
            mem_series.append(_private_mem_bytes(agent) / 1e6)
            thread_series.append(agent.num_threads())
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            fails.append("agent process vanished mid-soak")
            break
    if now - last_progress >= PROGRESS_EVERY:
        last_progress = now
        elapsed = int(now - t_start)
        mem_txt = f", mem {mem_series[-1]:.1f} MB" if mem_series else ""
        print(f"progress: {n} reqs, {elapsed}/{SOAK_SECONDS}s, "
              f"bad non200/401/400 = "
              f"{bad['non200_snapshot']}/{bad['bad_401']}/{bad['bad_400']}{mem_txt}")
    # pad to ~1 s cadence
    dt = time.monotonic() - t0
    if dt < 1.0:
        time.sleep(1.0 - dt)

lats.sort()
p95 = lats[int(len(lats) * 0.95)] if lats else float("inf")
final_mem = mem_series[-1] if mem_series else base_mem / 1e6
final_threads = thread_series[-1] if thread_series else base_threads
growth_mb = final_mem - base_mem / 1e6

print(f"\nresults: {n} requests, p95={p95:.3f}s, "
      f"mem {base_mem/1e6:.1f}->{final_mem:.1f} MB (+{growth_mb:.1f}), "
      f"threads {base_threads}->{final_threads}")
check("all snapshots 200", bad["non200_snapshot"] == 0, f"{bad['non200_snapshot']} bad of {n}")
check("unauth probes all 401", bad["bad_401"] == 0)
check("malformed JSON all 400", bad["bad_400"] == 0)
check("p95 latency < 2s", p95 < 2.0, f"p95={p95:.3f}s max={lats[-1]:.3f}s")
check("memory growth < 25 MB", growth_mb < 25.0, f"+{growth_mb:.1f} MB")
check("thread count bounded (+20)", final_threads - base_threads <= 20,
      f"{base_threads}->{final_threads}")

# sampler-error delta in agent.log
new_errors = 0
try:
    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        f.seek(log_size_at_start)
        delta = f.read()
    new_errors = delta.count("sampler error") + delta.lower().count("traceback")
except OSError:
    pass
check("no sampler errors during window", new_errors == 0, f"{new_errors} found")

code, _ = req("GET", "/health", auth=False)
check("/health 200 at end", code == 200)

print()
if fails:
    print(f"SOAK FAILED: {fails} (tee'd to {_result_path})")
    raise SystemExit(1)
print(f"ALL SOAK TESTS PASS ({n} requests, {SOAK_SECONDS}s; tee'd to {_result_path})")