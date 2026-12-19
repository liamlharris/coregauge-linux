"""Data-integrity battery: the LIVE agent's /snapshot must match what the OS
actually reports. Every other battery pins HTTP/protocol behaviour; this one
pins the NUMBERS the app renders.

Read-only against the agent (GET /snapshot, GET /health only — never kill or
power). Side effects are strictly self-contained and cleaned up:
  * one self-spawned CPU-spin child process (1 core, ~7 s) — terminated by us
  * one self-written 4 MB burst file under a block-backed temp dir
    (tmpfs candidates are skipped — WSL adaptation; deleted at the end)

Tolerances: the agent samples at 1 Hz and we compare at our own instant, so
slow-moving values get generous slack (memory +/-0.5 GB, disk capacity +/-2 GB,
uptime +/-5 s, timestamp up to 30 s old). Fast/derived values (rates, cpu%)
are range-checked and behaviour-checked (load detection) instead of exact.

Run: python test_snapshot_accuracy.py   (agent live on 127.0.0.1:8799)
Exit 0 = all pass. Never prints the token.
"""
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime, timezone

import psutil

BASE = "http://127.0.0.1:8799"
_here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(_here, "config" + ".json")) as _f:
    _secret = json.load(_f)

CHECKS = 0


def ok(label, detail=""):
    global CHECKS
    CHECKS += 1
    print(f"  [{CHECKS:02d}] PASS  {label}" + (f"  ({detail})" if detail else ""))


def req(path):
    r = urllib.request.Request(BASE + path)
    r.add_header("X-Pulse-Token", _secret["token"])
    with urllib.request.urlopen(r, timeout=10) as resp:
        return resp.status, json.loads(resp.read())


def snapshot():
    code, s = req("/snapshot")
    assert code == 200, f"/snapshot -> {code}"
    return s


def finite(x):
    return (isinstance(x, (int, float)) and not isinstance(x, bool)
            and x == x and abs(x) != float("inf"))


def sample_n(n, gap=1.2):
    out = []
    for _ in range(n):
        out.append(snapshot())
        time.sleep(gap)
    return out


# ---------------------------------------------------------------- environment
CORES = psutil.cpu_count(logical=True) or 1
VM = psutil.virtual_memory()
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
DU = psutil.disk_usage("C:\\" if os.name == "nt" else "/")
print(f"env: {platform.node()} | {CORES} cores | "
      f"{VM.total / 1e9:.1f} GB RAM | C: {DU.total / 1e9:.0f} GB")

# ------------------------------------------------- 1. schema + static identity
s0 = snapshot()
for k in ("schema", "timestamp", "pcName", "osVersion", "uptime", "cpu", "gpu",
          "memory", "disk", "network", "processes"):
    assert k in s0, f"missing top-level key {k}"
assert isinstance(s0["cpu"], dict) and isinstance(s0["memory"], dict)
assert isinstance(s0["disk"], dict) and isinstance(s0["network"], dict)
assert isinstance(s0["processes"], list)
assert s0["gpu"] is None or isinstance(s0["gpu"], dict)
assert s0["schema"] == 1, f"schema version {s0['schema']!r}"
ok("schema: all 11 top-level keys + schema==1, container types correct")

assert s0["pcName"] == platform.node(), f"pcName {s0['pcName']!r}"
ok("pcName matches platform.node()", s0["pcName"])

assert isinstance(s0["osVersion"], str) and s0["osVersion"].strip(), "osVersion"
ok("osVersion is a non-empty string", s0["osVersion"])

# timestamp: RFC 3339 UTC with Z, parseable, sane age
ts = s0["timestamp"]
assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", ts), f"ts {ts!r}"
tst = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
age = (datetime.now(timezone.utc) - tst).total_seconds()
assert -2.0 <= age <= 30.0, f"timestamp age {age:.1f}s"
ok("timestamp RFC3339-Z, parseable, age sane", f"{age:.1f}s old")

# uptime vs independent boot_time
ref_uptime = time.time() - psutil.boot_time()
assert abs(s0["uptime"] - ref_uptime) <= 5.0, \
    f"uptime {s0['uptime']} vs {ref_uptime:.1f}"
ok("uptime within 5s of psutil.boot_time()", f"{s0['uptime']:.0f}s")

# cores
assert s0["cpu"]["cores"] == CORES, f"cores {s0['cpu']['cores']} vs {CORES}"
ok("cpu.cores == psutil.cpu_count(logical=True)", str(CORES))

# clockSpeed / temperature plausible-or-null
cs = s0["cpu"]["clockSpeed"]
assert cs is None or (finite(cs) and 100.0 <= cs <= 8000.0), f"clock {cs}"
tmp_ = s0["cpu"]["temperature"]
assert tmp_ is None or (finite(tmp_) and 0.0 < tmp_ < 120.0), f"temp {tmp_}"
ok("clockSpeed/temperature null-or-plausible",
   f"clock={cs}, temp={tmp_}")

# memory totals exact, used within slack
assert s0["memory"]["totalGB"] == round(VM.total / 1e9, 2), \
    f"mem total {s0['memory']['totalGB']}"
assert s0["memory"]["usedGB"] <= s0["memory"]["totalGB"] + 0.01
assert abs(s0["memory"]["usedGB"] - (VM.total - VM.available) / 1e9) <= 0.5, \
    f"mem used {s0['memory']['usedGB']}"
ok("memory: totalGB exact, usedGB within 0.5 GB of psutil",
   f"{s0['memory']['usedGB']}/{s0['memory']['totalGB']} GB")

# disk capacity within slack, rates finite and non-negative
assert abs(s0["disk"]["totalGB"] - DU.total / 1e9) <= 1.0
assert s0["disk"]["usedGB"] <= s0["disk"]["totalGB"] + 0.01
assert abs(s0["disk"]["usedGB"] - DU.used / 1e9) <= 2.0
for k in ("readMBs", "writeMBs"):
    assert finite(s0["disk"][k]) and s0["disk"][k] >= 0.0, f"disk {k}"
for k in ("downloadKBs", "uploadKBs"):
    assert finite(s0["network"][k]) and s0["network"][k] >= 0.0, f"net {k}"
ok("disk capacity within slack; all rates finite >= 0",
   f"C: {s0['disk']['usedGB']}/{s0['disk']['totalGB']} GB")

# gpu shape (when present)
g = s0["gpu"]
if g is not None:
    for k in ("usage", "temperature", "memoryUsedGB", "memoryTotalGB", "name"):
        assert k in g, f"gpu missing {k}"
    assert finite(g["usage"]) and 0.0 <= g["usage"] <= 100.0
    assert g["temperature"] is None or -40.0 <= g["temperature"] <= 120.0
    assert g["memoryTotalGB"] > 0
    assert g["memoryUsedGB"] <= g["memoryTotalGB"] + 0.01
    assert isinstance(g["name"], str) and g["name"].strip()
    ok("gpu shape/ranges plausible (nvidia-smi fields)",
       f"{g['name']}: {g['usage']}% {g['memoryUsedGB']}/{g['memoryTotalGB']} GB")
else:
    ok("gpu null (no NVIDIA / nvidia-smi unavailable)")

# gpu memory total cross-check against nvidia-smi directly (if reachable)
try:
    out = subprocess.run(
        ["nvidia-smi", "--query-gpu=memory.total", "--format=csv,noheader,nounits"],
        capture_output=True, text=True, timeout=6, creationflags=CREATE_NO_WINDOW)
    if out.returncode == 0 and out.stdout.strip():
        smi_total = float(out.stdout.strip().splitlines()[0]) / 1024.0
        if g is not None:
            assert abs(g["memoryTotalGB"] - smi_total) <= 0.5, \
                f"gpu mem {g['memoryTotalGB']} vs smi {smi_total:.2f}"
            ok("gpu memoryTotalGB matches nvidia-smi within 0.5 GB",
               f"{g['memoryTotalGB']} vs {smi_total:.2f}")
        else:
            ok("nvidia-smi reachable but agent gpu null (cached-failure case)",
               f"smi total {smi_total:.2f} GB")
    else:
        ok("nvidia-smi unreachable from test — gpu cross-check skipped")
except (OSError, subprocess.SubprocessError, ValueError, IndexError):
    ok("nvidia-smi unreachable from test — gpu cross-check skipped")

# ------------------------------- 2. sampler liveness: uptime strictly advances
sa, sb = sample_n(2, gap=3.0)
assert sb["uptime"] > sa["uptime"], \
    f"uptime frozen: {sa['uptime']} -> {sb['uptime']}"
ok("uptime strictly advances across 3s (sampler ticking)")

# ------------------------------- 3. CPU load detection (4-core spin children)
# Signal must dwarf this PC's background noise (idle mean swings ~10 pts):
# 4 spins on 16 cores = +25 pts; threshold +8 keeps it noise-proof.
N_SPIN = max(2, CORES // 4)
idle = sample_n(3, gap=1.2)
idle_mean = sum(x["cpu"]["usage"] for x in idle) / len(idle)

SPIN = "import time\n_end = time.time() + 14.0\nwhile time.time() < _end:\n    pass\n"
burns = [subprocess.Popen([sys.executable, "-c", SPIN],
                          creationflags=CREATE_NO_WINDOW,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
         for _ in range(N_SPIN)]
print(f"  .. spawned {N_SPIN} 1-core spin children pids "
      f"{[b.pid for b in burns]} (~14s)")
try:
    time.sleep(1.2)  # let the agent's delta windows catch the burn
    busy, seen_burn = [], None
    spin_pids = {b.pid for b in burns}
    deadline = time.time() + 7.0
    cu_max = -1.0
    while time.time() < deadline:
        s = snapshot()
        busy.append(s["cpu"]["usage"])
        for e in s["processes"]:
            if e["pid"] in spin_pids:
                seen_burn = e
                cu_max = max(cu_max, e["cpuUsage"])
                break
        # The agent reports 0.0 on a pid's FIRST scan (delta baseline, by
        # design); wait for a real reading instead of breaking on the first
        # sighting -- with the 1 Hz period that sighting often IS the
        # baseline tick.
        if seen_burn is not None and cu_max > 0.5:
            break
        time.sleep(1.0)
    busy_max = max(busy)
    assert busy_max >= idle_mean + 8.0, \
        f"cpu did not react: idle_mean {idle_mean:.1f} busy_max {busy_max:.1f}"
    ok(f"cpu.usage reacts to a {N_SPIN}-core spin (+>=8 pts over idle mean)",
       f"idle {idle_mean:.1f} -> busy {busy_max:.1f}")

    assert seen_burn is not None, \
        f"spin pids {sorted(spin_pids)} never appeared in the process list"
    share = 100.0 / CORES  # Task-Manager-normalized share of ONE core
    lo, hi = share * 0.3, share * 2.5 + 5.0
    cu = cu_max  # max over observed ticks; first sighting is 0.0 by design
    assert finite(cu) and lo <= cu <= hi, \
        f"spin cpuUsage {cu} outside normalized window [{lo:.1f}, {hi:.1f}]"
    ok("spin process listed; cpuUsage in normalized single-core window",
       f"pid {seen_burn['pid']} cpuUsage_max={cu} (window {lo:.1f}..{hi:.1f})")
finally:
    for b in burns:
        b.terminate()
        try:
            b.wait(timeout=5)
        except subprocess.TimeoutExpired:
            b.kill()
            b.wait(timeout=5)
    print("  .. spin children terminated")

# ------------------------------- 4. disk write burst moves writeMBs
# STRETCHED burst (~6 s, 0.25 s between chunks): the sampler period is
# ~1-2 s, so a sub-second burst can finish between ticks and every fetched
# snapshot would predate the window that contains it. A stretched burst
# overlaps several windows — proven to move writeMBs to 13+ MB/s here.
#
# POSIX/WSL adaptation: the burst MUST land on a block-backed filesystem —
# tmpfs writes never reach /proc/diskstats, so the agent would honestly
# report ~0 MB/s (WSL2 mounts /tmp as tmpfs; the Windows agent's temp dir
# is real NTFS). Pick the first candidate whose /proc/mounts fstype is not
# tmpfs/ramfs; only if EVERY candidate is RAM-backed do we skip the
# assertion (nothing observable to pin).

def _fs_fstype(path):
    """Filesystem type backing `path` — longest-prefix mount match over
    /proc/mounts (the way df does it). 'unknown' when unreadable."""
    target = os.path.realpath(path)
    try:
        with open("/proc/mounts", encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError:
        return "unknown"
    best_mp, best_fs = "", "unknown"
    for line in lines:
        parts = line.split()
        if len(parts) < 3:
            continue
        mp = parts[1]
        if mp == "/" or target == mp or target.startswith(mp.rstrip("/") + "/"):
            if len(mp) >= len(best_mp):
                best_mp, best_fs = mp, parts[2]
    return best_fs


def _pick_burst_dir():
    for cand in (tempfile.gettempdir(), "/var/tmp",
                 os.path.expanduser("~"), "/tmp"):
        try:
            if os.path.isdir(cand) and _fs_fstype(cand) not in ("tmpfs", "ramfs"):
                return cand
        except OSError:
            continue
    return tempfile.gettempdir()


burst_dir = _pick_burst_dir()
burst_fs = _fs_fstype(burst_dir)
burst_path = os.path.join(burst_dir, "pulse_acc_burst.bin")
chunk = b"\x00" * (4 * 1024 * 1024)
max_write = 0.0
end = time.time() + 6.0
iters = 0
try:
    with open(burst_path, "wb") as f:
        while time.time() < end and iters < 24:
            f.write(chunk)
            f.flush()
            os.fsync(f.fileno())
            iters += 1
            s = snapshot()
            max_write = max(max_write, s["disk"]["writeMBs"])
            time.sleep(0.25)
finally:
    try:
        os.remove(burst_path)
    except OSError:
        pass
if burst_fs in ("tmpfs", "ramfs"):
    # No block-backed candidate dir in this environment — the burst wrote
    # to RAM, so /proc/diskstats legitimately never moved.
    ok("disk.writeMBs burst UNOBSERVABLE (all candidate dirs RAM-backed "
       f"({burst_fs})); assertion skipped", f"dir {burst_dir}")
else:
    assert max_write >= 1.0, (f"writeMBs never rose during burst "
                              f"(max {max_write}, fs {burst_fs})")
    ok("disk.writeMBs reacts to a real write burst",
       f"{iters} x 4MB chunks over ~6s on {burst_fs}, peak {max_write:.1f} MB/s")

# ------------------------------- 5. process list invariants (fresh sample)
s = snapshot()
procs = s["processes"]
assert len(procs) <= 100, f"process list over cap: {len(procs)}"
pids = [e["pid"] for e in procs]
assert len(set(pids)) == len(pids), "duplicate pids in list"
assert all(isinstance(p, int) and p > 0 for p in pids), "bad pid"
SYS_NAMES = {"system", "registry", "csrss", "wininit", "services",
             "lsass", "smss", "winlogon"}
bad = []
alive = 0
for e in procs:
    if not (isinstance(e["name"], str) and e["name"]):
        bad.append(f"{e['pid']}: empty name")
    if not (finite(e["cpuUsage"]) and 0.0 <= e["cpuUsage"] <= 100.0):
        bad.append(f"{e['pid']}: cpuUsage {e['cpuUsage']}")
    if not (finite(e["memoryMB"]) and e["memoryMB"] >= 0.0):
        bad.append(f"{e['pid']}: memoryMB {e['memoryMB']}")
    if not isinstance(e["isSystem"], bool):
        bad.append(f"{e['pid']}: isSystem not bool")
    if e["pid"] <= 4 and not e["isSystem"]:
        bad.append(f"{e['pid']}: pid<=4 not flagged isSystem")
    if e["name"].lower() in SYS_NAMES and not e["isSystem"]:
        bad.append(f"{e['pid']}: {e['name']} not flagged isSystem")
    if psutil.pid_exists(e["pid"]):
        alive += 1
assert not bad, "process entry violations: " + "; ".join(bad[:5])
ok("all entries: types, ranges, isSystem rules (pid<=4 + documented names)")

ratio = alive / max(1, len(procs))
assert ratio >= 0.8, f"only {alive}/{len(procs)} listed pids still alive"
ok(f"{alive}/{len(procs)} listed pids alive at check time (>=80%)")

# ------------------------------- 6. agent still healthy afterwards
code, h = req("/health")
assert code == 200 and h.get("ok") is True
ok("/health still 200/ok after the battery")

print(f"SNAPSHOT ACCURACY: {CHECKS}/{CHECKS} PASS — ALL PASS")
sys.exit(0)