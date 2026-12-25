"""Power-user round battery — additive /snapshot fields (schema stays 1).

Covers the 2026-12-16 additive expansion documented in PROTOCOL.md:
  cpu.perCore, gpu.powerW, gpu.throttleReasons, memory.swap, pressure.

Red/green verifiable like the other batteries: run against a pre-change
backup with PULSE_AGENT_PY=agent.py.bak (expect exit 1 — the new helpers
do not exist). Green: default path (agent.py), expect exit 0.

Never touches config.json, never binds a port, never prints the token.
The snapshot-shape test calls Sampler._collect() once (real nvidia-smi
and process scan on this box; ~1 s) and asserts key presence/types only.
"""
import importlib.util
import os
import sys

from importlib.machinery import SourceFileLoader

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_PY = os.environ.get("PULSE_AGENT_PY") or os.path.join(HERE, "agent.py")

loader = SourceFileLoader("pulse_agent_under_test", AGENT_PY)
spec = importlib.util.spec_from_loader("pulse_agent_under_test", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)

FAILS = []


def check(cond, label):
    if cond:
        print(f"PASS {label}")
    else:
        print(f"FAIL {label}")
        FAILS.append(label)


# ---- 1. throttle bitmask parsing (NVML bit table, PROTOCOL.md order) -------
# r16-N2: NVML bits do NOT follow the vocabulary order -- the parser maps
# via THROTTLE_BITS. The single-bit cases below FAIL on the old positional
# map (mutation-verified: 0x4 -> sw_thermal, 0x2 -> sw_power_cap, etc).
check(mod._parse_throttle_reasons("0x0") == [],
      "throttle: empty mask -> [] (not throttled)")
check(mod._parse_throttle_reasons("0x0000000000000001") == ["gpu_idle"],
      "throttle: 0x1 -> gpu_idle (the real on-wire format)")
check(mod._parse_throttle_reasons("0x4") == ["sw_power_cap"],
      "throttle: 0x4 -> sw_power_cap (positional map said sw_thermal)")
check(mod._parse_throttle_reasons("0x2") == ["applications_clocks_setting"],
      "throttle: 0x2 -> applications_clocks_setting (positional said power_cap)")
check(mod._parse_throttle_reasons("0x20") == ["sw_thermal_slowdown"],
      "throttle: 0x20 -> sw_thermal_slowdown (positional said hw_power_brake)")
check(mod._parse_throttle_reasons("0x48") == ["hw_slowdown",
                                              "hw_thermal_slowdown"],
      "throttle: 0x48 combined -> PROTOCOL order")
check(mod._parse_throttle_reasons("0x102") == ["applications_clocks_setting",
                                               "display_clocks_setting"],
      "throttle: 0x102 -> bits 1+8 in PROTOCOL order (old map: sw_power_cap)")
check(mod._parse_throttle_reasons("0x1FF") == mod.THROTTLE_VOCAB,
      "throttle: bits 0-8 -> full vocabulary in order")
check(mod._parse_throttle_reasons("0x100000000") == [],
      "throttle: unknown bit 32 SKIPPED (never invented)")
check(mod._parse_throttle_reasons("garbage") is None,
      "throttle: unparseable -> None")
check(mod._parse_throttle_reasons("") is None and
      mod._parse_throttle_reasons(None) is None,
      "throttle: empty/None -> None")

# ---- 2. per-core /proc/stat parsing (fake file, ordered by index) ----------
real_read = mod._read_file
FAKE_STAT = """cpu  999 999 999 999 999 999 999 999 0 0
cpu0 10 0 5 80 0 0 0 0 0 0
cpu2 7 7 7 70 7 0 0 0 0 0
cpu1 20 0 0 70 5 0 0 5 0 0
cpu3 1 2
intr 12345
"""


def fake_read(path):
    if path == "/proc/stat":
        return FAKE_STAT
    return real_read(path)


mod._read_file = fake_read
try:
    pc = mod._cpu_times_per_core()
    # busy = user+nice+system+irq+softirq+steal; idle = idle+iowait
    check(pc == [(15, 95), (25, 100), (21, 98)],
          f"perCore: parse+index-order+busy convention (got {pc})")
    check(pc is not None and len(pc) == 3,
          "perCore: aggregate 'cpu ' line and short lines skipped")
finally:
    mod._read_file = real_read

mod._read_file = lambda p: None if p == "/proc/stat" else real_read(p)
try:
    check(mod._cpu_times_per_core() is None, "perCore: unreadable -> None")
finally:
    mod._read_file = real_read

# ---- 3. PSI parsing (fake files) -------------------------------------------
FAKE_PRESSURE = {
    "/proc/pressure/cpu": "some avg10=1.50 avg60=0.25 avg300=0.00 total=123\n"
                          "full avg10=0.75 avg60=0.10 avg300=0.00 total=45\n",
    "/proc/pressure/memory": "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"
                             "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
}


def fake_pressure_read(path):
    if path == "/proc/pressure/io":
        return None  # hermetic: io missing on purpose (omission test)
    if path in FAKE_PRESSURE:
        return FAKE_PRESSURE[path]
    return real_read(path)


mod._read_file = fake_pressure_read
try:
    pr = mod._pressure()
    check(pr == {"cpu": {"some": 1.5, "full": 0.75},
                 "memory": {"some": 0.0, "full": 0.0}},
          f"pressure: some/full avg10 parsed, missing io omitted (got {pr})")
finally:
    mod._read_file = real_read

# r16-N6: a kernel that omits the "full" line must yield null, NOT 0.0.
mod._read_file = lambda p: (
    "some avg10=1.23 avg60=0.00 avg300=0.00 total=45\n"
    if p == "/proc/pressure/cpu" else
    FAKE_PRESSURE.get(p, real_read(p)))
try:
    pr2 = mod._pressure()
    check(pr2 is not None and pr2["cpu"] == {"some": 1.23, "full": None},
          f"PSI: missing 'full' line -> null not 0.0 (got {pr2})")
finally:
    mod._read_file = real_read

mod._read_file = lambda p: None if p.startswith("/proc/pressure") else real_read(p)
try:
    check(mod._pressure() is None, "pressure: no PSI files -> None")
finally:
    mod._read_file = real_read

# ---- 4. swap counters (fake meminfo) ----------------------------------------
FAKE_MEMINFO = "MemTotal:       65536 kB\nSwapTotal:      32768 kB\n" \
               "SwapFree:       16384 kB\n"
mod._read_file = lambda p: FAKE_MEMINFO if p == "/proc/meminfo" else real_read(p)
try:
    check(mod._swap_counters() == (32768 * 1024, 16384 * 1024),
          "swap: SwapTotal/SwapFree in bytes")
finally:
    mod._read_file = real_read

mod._read_file = lambda p: "MemTotal: 1024 kB\n" if p == "/proc/meminfo" \
    else real_read(p)
try:
    check(mod._swap_counters() == (0, 0), "swap: no swap lines -> (0, 0)")
finally:
    mod._read_file = real_read

# ---- 5. snapshot shape (one real collect; key presence + types) -------------
s = mod.Sampler({})
try:
    snap = s._collect()
except Exception as e:  # a dead collect is itself a failure
    snap = None
    print(f"FAIL snapshot: _collect raised {e!r}")
    FAILS.append("snapshot: collect")

if snap is not None:
    check(snap.get("schema") == 1, "snapshot: schema stays 1 (additive)")
    cpu = snap.get("cpu", {})
    check("perCore" in cpu, "snapshot: cpu.perCore key present")
    if cpu.get("perCore") is not None:
        import multiprocessing
        ncpu = multiprocessing.cpu_count()
        check(len(cpu["perCore"]) == ncpu,
              f"snapshot: perCore length == cpu_count ({ncpu})")
        check(all(isinstance(v, (int, float)) and 0.0 <= v <= 100.0
                  for v in cpu["perCore"]),
              "snapshot: perCore values 0-100")
    mem = snap.get("memory", {})
    check("swap" in mem, "snapshot: memory.swap key present")
    if mem.get("swap") is not None:
        check({"usedGB", "totalGB"} <= set(mem["swap"]),
              "snapshot: swap shape {usedGB,totalGB}")
    check("pressure" in snap, "snapshot: pressure key present")
    if snap.get("pressure") is not None:
        check({"cpu", "io", "memory"} <= set(snap["pressure"]),
              "snapshot: pressure resources on this box")
        for res, v in snap["pressure"].items():
            check({"some", "full"} <= set(v),
                  f"snapshot: pressure.{res} shape")
    gpu = snap.get("gpu")
    if gpu is not None:
        check("powerW" in gpu and "throttleReasons" in gpu,
              "snapshot: gpu.powerW + gpu.throttleReasons keys")
        if gpu.get("throttleReasons") is not None:
            check(all(r in mod.THROTTLE_VOCAB for r in gpu["throttleReasons"]),
                  "snapshot: throttleReasons only pinned names")
    # legacy keys untouched
    check({"usage", "temperature", "clockSpeed", "cores"} <= set(cpu),
          "snapshot: legacy cpu keys intact")
    check({"usedGB", "totalGB"} <= set(mem),
          "snapshot: legacy memory keys intact")

# ---- N7 state machine (r20: the reviewer caught a real-driver bug) ---------
# Real nvidia-smi prints the invalid-field message to STDOUT with rc=2 and
# leaves stderr EMPTY (verified live on this host, 620.85.02) — a
# stderr-only diagnostic can never settle power_only on a real driver
# (3 spawns/cycle again). _smi's diagnostic is stdout+stderr since r20.
# Fake subprocess.Popen patched onto the loaded module, restored in
# finally (same pattern as the _read_file patches above). r23-B1: the
# agent spawns nvidia-smi via Popen (bounded helper) — 1:1 mirror of
# the Windows repo's fakes.
import time as _time


class _FakeProc:
    """communicate()-shaped fake (r23-B1: the agent spawns via Popen)."""

    def __init__(self, rc, stdout, stderr=""):
        self.returncode = rc
        self._stdout = stdout
        self._stderr = stderr

    def communicate(self, timeout=None):
        return self._stdout, self._stderr

    def kill(self):
        self.returncode = 1


class _FakeSMI:
    """Scripted nvidia-smi: script entries consumed in call order;
    calls records the query-field strings seen."""

    def __init__(self, script):
        self.script = list(script)
        self.calls = []

    def __call__(self, cmd, **kw):
        q = cmd[1].split("=", 1)[1] if len(cmd) > 1 else ""
        self.calls.append(q)
        return self.script.pop(0) if self.script else _FakeProc(0, "")


def _fresh_sampler():
    s = mod.Sampler.__new__(mod.Sampler)
    s._clock = _time.monotonic       # r22: injectable clock (sweep tests)
    s._smi_style = None
    s._smi_backoff_until = None
    s._gpu_main_backoff_until = None  # r25-B2: main-query deadline
    s._power_only_set_at = None
    s._gpu_power_unsupported = False
    s._combined_fails = 0
    s._combined_retry_at = None
    return s


class _NoDrm:
    """DrmGpus on a PC without an AMD or Intel GPU."""

    def read(self):
        return [], {}, {}, {}


def _run_cycle(s, fake):
    # r23-B1: the agent spawns nvidia-smi via Popen (bounded helper).
    real_popen = mod.subprocess.Popen
    # r23-B1: save/restore the wedge latch so one scenario never
    # contaminates the next (1:1 mirror of the Windows repo).
    real_wedge_until = mod._gpu_wedge_until
    real_wedge_logged = mod._gpu_wedge_logged
    mod.subprocess.Popen = fake
    try:
        # One entry per card; these scenarios script a single card.
        return (s._poll_gpu_extras() or [(None, None)])[0]
    finally:
        mod.subprocess.Popen = real_popen
        mod._gpu_wedge_until = real_wedge_until
        mod._gpu_wedge_logged = real_wedge_logged


# Real-capture shapes (stdout message, empty stderr):
INVALID_MODERN = _FakeProc(
    2, 'Field "clocks_event_reasons.active" is not a valid field to query.', "")
INVALID_LEGACY = _FakeProc(
    2, 'Field "clocks_throttle_reasons.active" is not a valid field to query.', "")
BUSY = _FakeProc(1, "", "NVML busy")
POWER_OK = _FakeProc(0, "127.03\n")

# 1. Invalid-field on STDOUT settles power_only — next cycle costs ONE spawn.
s = _fresh_sampler()
fake = _FakeSMI([INVALID_MODERN, INVALID_LEGACY, POWER_OK, POWER_OK])
_run_cycle(s, fake)
check(s._smi_style == "power_only",
      "N7: invalid-field on stdout settles power_only (real capture)")
calls_before = len(fake.calls)
pw2, _ = _run_cycle(s, fake)
check(len(fake.calls) == calls_before + 1,
      "N7: settled power_only costs 1 spawn/cycle")
check(pw2 == 127.0, "N7: power_only still reports powerW (rounded 1 dp)")

# 2. Transient first-probe error does NOT settle (Q1b) — style stays None.
s = _fresh_sampler()
fake = _FakeSMI([BUSY, BUSY, POWER_OK])
_run_cycle(s, fake)
check(s._smi_style is None,
      "N7: transient first-probe error does not settle power_only")

# 3. Reprobe stamps its start (Q2b): after a failed reprobe the next
#    cycle must NOT reprobe again (1 spawn, not 3).
s = _fresh_sampler()
s._smi_style = "power_only"
s._power_only_set_at = _time.monotonic() - 601
fake = _FakeSMI([BUSY, BUSY, POWER_OK, POWER_OK])
_run_cycle(s, fake)  # reprobe fires; transient errors; power ok; no settle
check(s._smi_style == "power_only"
      and s._power_only_set_at >= _time.monotonic() - 5,
      "N7: failed reprobe stamps _power_only_set_at (no per-cycle reprobe)")
calls_before = len(fake.calls)
_run_cycle(s, fake)  # reprobe NOT due -> power only
check(len(fake.calls) == calls_before + 1,
      "N7: cycle after failed reprobe costs 1 spawn (not 3)")

# 4. Degraded mode (Q2a): settled spelling failing 3x in a row drops to
#    power-only per cycle; the combined query retries after the window.
s = _fresh_sampler()
s._smi_style = "modern"
fake = _FakeSMI([BUSY, POWER_OK] * 4)
for _ in range(3):
    _run_cycle(s, fake)  # combined error + power ok -> fails 1, 2, 3
check(s._combined_fails == 3, "N7: 3 combined failures counted")
calls_before = len(fake.calls)
_run_cycle(s, fake)  # degraded: power only, no combined probe
check(len(fake.calls) == calls_before + 1
      and fake.calls[-1] == "power.draw",
      "N7: degraded mode = 1 power-only spawn/cycle")
s._combined_retry_at = _time.monotonic() - 1  # window elapsed
fake.script = [BUSY, POWER_OK]
_run_cycle(s, fake)  # retry: combined probed again
check("power.draw,clocks_event_reasons.active" in fake.calls,
      "N7: combined query retried after the degraded window")

# 5. All queries failing -> 30 s backoff; next cycle costs ZERO spawns (Q1a).
s = _fresh_sampler()
fake = _FakeSMI([BUSY, BUSY, BUSY])
_run_cycle(s, fake)
check(s._smi_backoff_until is not None,
      "N7: all-failing driver sets the 30 s backoff")
calls_before = len(fake.calls)
_run_cycle(s, fake)  # inside the backoff window: no spawns
check(len(fake.calls) == calls_before,
      "N7: backoff window costs 0 spawns")

# 6. Path D (r21): undetermined discovery failing with NON-invalid messages
#    + working power must degrade after 3 cycles — was: 3 spawns per cycle
#    forever (90 spawns in 60 s, reviewer-measured with a fake clock).
s = _fresh_sampler()
fake = _FakeSMI([BUSY, BUSY, POWER_OK] * 5)
for _ in range(3):
    _run_cycle(s, fake)  # discovery fails; count 1, 2, 3 -> retry window
check(s._combined_fails == 3 and s._smi_style is None,
      "N7-D: 3 undetermined failures counted, style stays None")
calls_before = len(fake.calls)
_run_cycle(s, fake)  # degraded: power only
check(len(fake.calls) == calls_before + 1
      and fake.calls[-1] == "power.draw",
      "N7-D: degraded discovery = 1 power-only spawn/cycle")
s._combined_retry_at = _time.monotonic() - 1  # window elapsed
fake.script = [BUSY, BUSY, POWER_OK]
_run_cycle(s, fake)  # retry: discovery runs again
check("power.draw,clocks_event_reasons.active" in fake.calls
      and "power.draw,clocks_throttle_reasons.active" in fake.calls,
      "N7-D: discovery retried after the degraded window")

# 7. Path A (r21): power "[N/A]" + power_only settled must not spawn
#    power.draw every cycle — was: 10 wasted spawns over 10 cycles.
NA = _FakeProc(0, "[N/A]\n")
s = _fresh_sampler()
fake = _FakeSMI([INVALID_MODERN, INVALID_LEGACY, NA, NA])
_run_cycle(s, fake)
check(s._smi_style == "power_only" and s._gpu_power_unsupported,
      "N7-A: [N/A] power settles power_only + unsupported flag")
calls_before = len(fake.calls)
pwA, _ = _run_cycle(s, fake)
check(len(fake.calls) == calls_before and pwA is None,
      "N7-A: unsupported power costs 0 spawns/cycle")

# 8. r22 (reviewer Q1): modern-invalid + legacy-BUSY must NOT settle
#    power_only on modern's evidence alone — a <530 driver with a busy
#    legacy query at boot used to lose 10 min of throttle data.
s = _fresh_sampler()
fake = _FakeSMI([INVALID_MODERN, BUSY, POWER_OK, INVALID_MODERN, BUSY, POWER_OK])
pw1, _ = _run_cycle(s, fake)
check(s._smi_style is None and s._combined_fails == 1 and pw1 == 127.0,
      "N7-E: modern-invalid + legacy-busy counted, NOT settled, power flows")
_run_cycle(s, fake)
check(s._smi_style is None and s._combined_fails == 2,
      "N7-E: second mixed-evidence cycle counted, still not settled")

print()
# ---- 10. r23-B1: wedge latch — a killed nvidia-smi that STILL won't
# exit (kernel-stuck driver). The sampler must return bounded, the latch
# must stop spawning for the cooldown, and the log-once flag must fire.
# (1:1 mirror of the Windows repo; no resolver stub — Linux spawns the
# bare name.)
import time as _t2


class _WedgeProc:
    """communicate() times out EVERY time — even after kill()."""
    returncode = None

    def communicate(self, timeout=None):
        raise mod.subprocess.TimeoutExpired(["nvidia-smi"], timeout or 2)

    def kill(self):
        pass


s_w = mod.Sampler.__new__(mod.Sampler)
s_w._clock = _t2.monotonic
s_w._smi_style = None
s_w._smi_backoff_until = None
s_w._gpu_main_backoff_until = None  # r25-B2
s_w._power_only_set_at = None
s_w._gpu_power_unsupported = False
s_w._combined_fails = 0
s_w._combined_retry_at = None
s_w._gpu = None
s_w._drm = _NoDrm()
s_w._last_gpu_poll = 0.0

real_popen_w = mod.subprocess.Popen
real_wedge_until_w = mod._gpu_wedge_until
real_wedge_logged_w = mod._gpu_wedge_logged
real_main_timeout_w = mod._GPU_MAIN_TIMEOUT
mod._gpu_wedge_until = 0.0
mod._gpu_wedge_logged = False
mod._GPU_MAIN_TIMEOUT = 0.3  # keep the test fast
mod.subprocess.Popen = lambda cmd, **kw: _WedgeProc()
try:
    t0 = _t2.monotonic()
    s_w._poll_gpu(t0)
    elapsed = _t2.monotonic() - t0
    check(elapsed < 3.0,
          f"r23-B1 wedge: _poll_gpu returns bounded on a kernel-stuck "
          f"driver ({elapsed:.2f}s)")
    check(mod._gpu_wedge_until > _t2.monotonic(),
          "r23-B1 wedge: latch set (10 min cooldown)")
    check(mod._gpu_wedge_logged, "r23-B1 wedge: log-once flag set")
    spawns_w = [0]

    def _count_popen(cmd, **kw):
        spawns_w[0] += 1
        return _WedgeProc()

    mod.subprocess.Popen = _count_popen
    s_w._gpu_main_backoff_until = None  # isolate the latch from the backoff gate
    s_w._last_gpu_poll = 0.0       # force the 2 s gate open
    s_w._poll_gpu(_t2.monotonic())
    check(spawns_w[0] == 0,
          "r23-B1 wedge: latched calls spawn nothing — next tick still runs")
    check(s_w._gpu is None, "r23-B1 wedge: gpu object dropped on wedge")
    # the backoff gate ALONE must block spawns (latch cleared): a hung
    # driver must not cost a 6 s spawn every cycle even before the latch.
    mod._gpu_wedge_until = 0.0
    spawns_g = [0]

    def _count_popen_g(cmd, **kw):
        spawns_g[0] += 1
        return _WedgeProc()

    mod.subprocess.Popen = _count_popen_g
    s_w._gpu_main_backoff_until = _t2.monotonic() + 30  # backoff active, latch off
    s_w._last_gpu_poll = 0.0
    s_w._poll_gpu(_t2.monotonic())
    check(spawns_g[0] == 0,
          "r23-B1 backoff gate: main query skips during backoff (latch off)")
finally:
    mod.subprocess.Popen = real_popen_w
    mod._gpu_wedge_until = real_wedge_until_w
    mod._gpu_wedge_logged = real_wedge_logged_w
    mod._GPU_MAIN_TIMEOUT = real_main_timeout_w

# ---- 11. r23-B1 static: EVERY nvidia-smi spawn goes through _gpu_spawn
# (no call site may use subprocess.run — its timeout path wedges).
import ast as _ast

with open(AGENT_PY, encoding="utf-8") as f:
    _tree = _ast.parse(f.read())
for _node in _ast.walk(_tree):
    if not isinstance(_node, _ast.FunctionDef):
        continue
    _mentions_smi = any(
        isinstance(c, _ast.Constant) and isinstance(c.value, str)
        and "nvidia-smi" in c.value for c in _ast.walk(_node))
    _has_run = any(
        isinstance(c, _ast.Call) and isinstance(c.func, _ast.Attribute)
        and c.func.attr == "run" and isinstance(c.func.value, _ast.Name)
        and c.func.value.id == "subprocess" for c in _ast.walk(_node))
    check(not (_mentions_smi and _has_run),
          f"static: {_node.name} does not spawn nvidia-smi via subprocess.run")

# ---- 12. r23-Q4: perCore clamp — a backwards counter must clamp to 0.0.
# Baseline busy 15 / total 95; next sample busy 6 / total 106 -> dt +11
# but busy delta -9: -81.8% without the clamp, 0.0 with it. On Linux the
# clamp is a no-op for real /proc/stat data (monotonic) — this fake
# proves the wire contract regardless. Patch the module-level seam
# _collect uses.
real_pcf = mod._cpu_times_per_core
mod._cpu_times_per_core = lambda: [(15.0, 95.0)]
s_clamp = mod.Sampler({})  # baseline from the first patch
mod._cpu_times_per_core = lambda: [(6.0, 106.0)]
try:
    snap_clamp = s_clamp._collect()
except Exception as e:
    snap_clamp = None
    check(False, f"perCore-clamp: _collect raised {e!r}")
finally:
    mod._cpu_times_per_core = real_pcf
if snap_clamp is not None:
    pc_vals = snap_clamp.get("cpu", {}).get("perCore")
    check(pc_vals == [0.0],
          f"perCore-clamp: backwards counter clamps to 0.0, never "
          f"negative (got {pc_vals})")

# ---- 14. r25-B2 static: _poll_gpu must be driven by the sampler clock.
# Production used to call _poll_gpu(time.time()) — wall clock — while
# extras compare against self._clock() (monotonic): one main-query
# timeout wrote a wall-clock deadline that blocked extras ~56 years
# (powerW/throttleReasons null until restart).
import ast as _ast14

with open(AGENT_PY, encoding="utf-8") as f:
    _tree14 = _ast14.parse(f.read())
_poll_sites14 = [
    n for n in _ast14.walk(_tree14)
    if isinstance(n, _ast14.Call) and isinstance(n.func, _ast14.Attribute)
    and n.func.attr == "_poll_gpu"
]
check(len(_poll_sites14) >= 1, "r25-B2: found the _poll_gpu call site")
for _site14 in _poll_sites14:
    _a14 = _site14.args
    _ok14 = (len(_a14) == 1 and isinstance(_a14[0], _ast14.Call)
             and isinstance(_a14[0].func, _ast14.Attribute)
             and _a14[0].func.attr == "_clock")
    check(_ok14, "r25-B2: _poll_gpu driven by self._clock(), never time.time()")

# ---- 15. r25-B2 scenario: ONE main-query timeout must not kill extras
# forever. Pre-fix: the main timeout wrote a wall-clock deadline into
# _smi_backoff_until while extras read it as monotonic — blocked ~56
# years. r25: one clock domain + a split deadline field.
_t15 = [1000.0]
s15 = mod.Sampler({}, clock=lambda: _t15[0])
s15._drm = _NoDrm()
state15 = {"main": 0, "extras": 0}
check(hasattr(s15, "_gpu_main_backoff_until"),
      "r25-B2: Sampler init defines the main backoff field")


def _fake_spawn15(fields, timeout, clock=None):
    if fields == mod._GPU_QUERY_FIELDS:
        state15["main"] += 1
        if state15["main"] == 1:
            return "timeout", None, None       # cycle 1: main hangs
        return "ok", "RTX 5070 Ti, 45.0, 30.0, 1024, 8192\n", None
    state15["extras"] += 1
    return "ok", "127.0, 0x1\n", None          # combined: powerW + throttle
    # (extras rounds power to 1 decimal — round(float, 1))


real_spawn15 = mod._gpu_spawn
mod._gpu_spawn = _fake_spawn15
try:
    s15._poll_gpu(_t15[0])          # cycle 1: main timeout
    check(s15._gpu is None, "r25-B2: main timeout nulls the gpu object")
    check(s15._gpu_main_backoff_until is not None,
          "r25-B2: main backoff set on timeout")
    s15._poll_gpu(_t15[0] + 2.0)    # cycle 2: gated (2 s < 30 s)
    check(state15["main"] == 1,
          "r25-B2: gated cycles spawn nothing")
    _t15[0] += 31.0                 # past the 30 s backoff
    s15._poll_gpu(_t15[0])          # cycle 3: main ok + extras ok
    check(s15._gpu is not None, "r25-B2: gpu object rebuilt after backoff")
    check(state15["extras"] >= 1,
          "r25-B2: extras spawns again after a main timeout (the ~56-year block)")
    check(s15._gpu is not None and s15._gpu.get("powerW") == 127.0,
          "r25-B2: powerW recorded after recovery")
finally:
    mod._gpu_spawn = real_spawn15

# ---- 16. r25-Q2: the history recorder's OWN fallback query carries
# power.draw — idle-mode rows get gpuPowerW (no extra spawns). Tolerant
# parse: [N/A]/garbage -> None. A driver rejecting the 6th field falls
# back to 5 fields and remembers that.
class _Rec16:
    """Duck-typed HistoryRecorder for the unbound _gpu_snapshot call."""
    _nvidia_snapshot = mod.HistoryRecorder._nvidia_snapshot


sampler16 = mod.Sampler.__new__(mod.Sampler)
sampler16._clock = _time.monotonic
sampler16._gpus = []
sampler16._drm = _NoDrm()
sampler16._last_gpu_poll = 0.0

rec16 = _Rec16()
rec16.sampler = sampler16
rec16._gpu_absent = False
rec16._gpu_absent_at = 0.0
rec16._gpu_history_fields = None

spawns16 = []
real_spawn16 = mod._gpu_spawn


def _fake_spawn16(fields, timeout, clock=None):
    spawns16.append(fields)
    if len(spawns16) == 1:
        return "ok", "RTX 5070 Ti, 45.0, 30.0, 1024, 8192, 127.03\n", None
    if len(spawns16) == 2:
        return "ok", "RTX 5070 Ti, 45.0, 30.0, 1024, 8192, [N/A]\n", None
    if len(spawns16) == 3:
        return ("error", None,
                'Field "power.draw" is not a valid field to query.\n')
    return "ok", "RTX 5070 Ti, 45.0, 30.0, 1024, 8192\n", None


mod._gpu_spawn = _fake_spawn16
try:
    gpus16 = mod.HistoryRecorder._gpu_snapshot(rec16)
    check(len(gpus16) == 1 and gpus16[0].get("powerW") == 127.03,
          "r25-Q2: fallback query carries powerW")
    check(spawns16[0] == mod._GPU_HISTORY_FIELDS,
          "r25-Q2: fallback queries the 6-field set (5 + power.draw)")
    gpus16 = mod.HistoryRecorder._gpu_snapshot(rec16)
    check(gpus16[0]["powerW"] is None,
          "r25-Q2: [N/A] power parses to None (never 0, never raises)")
    mod.HistoryRecorder._gpu_snapshot(rec16)   # invalid-field -> remembered
    check(rec16._gpu_history_fields == mod._GPU_QUERY_FIELDS,
          "r25-Q2: driver rejecting power.draw -> remembered 5-field fallback")
    gpus16 = mod.HistoryRecorder._gpu_snapshot(rec16)
    check(spawns16[3] == mod._GPU_QUERY_FIELDS,
          "r25-Q2: after fallback, spawns use the remembered 5-field set")
    check(len(gpus16) == 1 and gpus16[0].get("powerW") is None,
          "r25-Q2: 5-field fallback row: powerW null, other fields intact")
finally:
    mod._gpu_spawn = real_spawn16

# ---- 17. r25: per-episode wedge log — after the latch expires and a
# spawn succeeds, the log-once flag resets and "recovered" is logged.
class _OkProc17:
    returncode = 0

    def communicate(self, timeout=None):
        return "RTX 5070 Ti, 45.0, 30.0, 1024, 8192\n", ""

    def kill(self):
        pass


logs17 = []
real_log17 = mod.log
real_popen17 = mod.subprocess.Popen
mod.log = lambda m: logs17.append(m)
mod.subprocess.Popen = lambda cmd, **kw: _OkProc17()
# WIN: _gpu_spawn resolves nvidia-smi BEFORE the wedge latch — the
# Windows resolver finds nothing on a POSIX test host, so stub it
# (Linux has no resolver; its latch check comes first).
real_res17 = getattr(mod, "_resolve_nvidia_smi", None)
if real_res17 is not None:
    mod._resolve_nvidia_smi = lambda: "nvidia-smi"
try:
    mod._gpu_wedge_until = _t2.monotonic() + 600   # simulate a live latch
    mod._gpu_wedge_logged = True                   # already logged this episode
    st17, _, _ = mod._gpu_spawn(mod._GPU_QUERY_FIELDS, 0.3)
    check(st17 == "timeout", "r25 wedge-recovery: latched call suppressed")
    mod._gpu_wedge_until = _t2.monotonic() - 1     # expired
    st17, _, _ = mod._gpu_spawn(mod._GPU_QUERY_FIELDS, 0.3)
    check(st17 == "ok", "r25 wedge-recovery: spawn ok after latch expiry")
    check(mod._gpu_wedge_logged is False,
          "r25 wedge-recovery: log-once flag reset after recovery")
    check(any("recovered" in m for m in logs17),
          "r25 wedge-recovery: 'recovered' logged once per episode")
finally:
    mod.subprocess.Popen = real_popen17
    mod.log = real_log17
    if real_res17 is not None:
        mod._resolve_nvidia_smi = real_res17
    mod._gpu_wedge_logged = False
    mod._gpu_wedge_until = 0.0

# ---- 18. r25-Q4: the recorder's absent latch RE-ARMS every 600 s (a
# driver installed mid-session must reach history too — matches the
# sampler resolver's recheck window; a permanent latch kept history
# null forever while the sampler recovered within minutes).
rec18 = _Rec16()
rec18.sampler = sampler16
rec18._gpu_absent = True
rec18._gpu_absent_at = _time.monotonic()   # fresh latch
rec18._gpu_history_fields = None
spawns18 = []
real_spawn18 = mod._gpu_spawn


def _fake_spawn18(fields, timeout, clock=None):
    spawns18.append(fields)
    return "ok", "RTX 5070 Ti, 45.0, 30.0, 1024, 8192, 12.3\n", None


mod._gpu_spawn = _fake_spawn18
try:
    mod.HistoryRecorder._gpu_snapshot(rec18)
    check(spawns18 == [], "r25-Q4: fresh absent latch suppresses spawns")
    rec18._gpu_absent_at = _time.monotonic() - 601  # stale latch
    mod.HistoryRecorder._gpu_snapshot(rec18)
    check(len(spawns18) == 1, "r25-Q4: absent latch re-arms after 600 s")
    check(rec18._gpu_absent is False, "r25-Q4: latch cleared on re-arm")
finally:
    mod._gpu_spawn = real_spawn18

# ---- 19. r25 (Linux only): process stats SKIP while the MAIN backoff
# is active — a slow-but-alive driver must not cost up to 14 s per
# process-stats cycle (reviewer pointer 7). Windows reads these via PDH
# counters (no spawns), so this check exists only on Linux.
s19 = mod.Sampler({}, clock=lambda: 5000.0)
s19._nvidia = [{"usage": 1.0}]                     # an NVIDIA card: proceed
s19._gpu_main_backoff_until = _time.monotonic() + 30.0   # backoff ACTIVE
s19._last_gpu_proc_poll = 0.0                      # interval long past
spawns19 = []
real_spawn19 = mod._gpu_spawn_argv


def _fake_spawn19(argv, timeout, clock=None):
    spawns19.append(argv)
    return "ok", "", None


mod._gpu_spawn_argv = _fake_spawn19
try:
    mem19, util19 = s19._nvidia_process_stats()
    check(spawns19 == [],
          "r25 proc-stats gate: main backoff active -> no spawns")
    check(mem19 is s19._gpu_proc_mem,
          "r25 proc-stats gate: returns the cached dicts")
    s19._gpu_main_backoff_until = _time.monotonic() - 1.0   # expired
    s19._nvidia_process_stats()
    check(len(spawns19) == 2,
          "r25 proc-stats gate: spawns resume after the backoff expires")
finally:
    mod._gpu_spawn_argv = real_spawn19

# ---- 20. Process-list cap: skip null GPU lists + round-robin interleave ----
_null_gpu_entries = [
    {"pid": i + 100, "name": f"p{i}",
     "cpuUsage": float(50 - i) if i < 20 else 0.0,
     "memoryMB": float(100 + (i - 20) * 10) if i >= 20 else 10.0,
     "gpuMemoryMB": None, "gpuUtilPercent": None, "isSystem": False}
    for i in range(40)
]
_capped_null = mod._merge_top_processes(_null_gpu_entries, cap=10, top=20)
_null_pids = {e["pid"] for e in _capped_null}
check(len(_capped_null) == 10, "proc cap: exact cap=10")
check(all((100 + k) in _null_pids for k in range(5)),
      "proc cap (null GPU): top 5 CPU processes preserved")
check(all((100 + 39 - k) in _null_pids for k in range(5)),
      "proc cap (null GPU): top 5 memory processes preserved")

_active_gpu_entries = [
    {"pid": i + 200, "name": f"g{i}",
     "cpuUsage": float(100 - i) if i < 10 else 0.0,
     "memoryMB": float(1000 - (i - 10) * 10) if 10 <= i < 20 else 1.0,
     "gpuMemoryMB": float(5000 - (i - 20) * 100) if 20 <= i < 30 else None,
     "gpuUtilPercent": float(99 - (i - 30)) if 30 <= i < 40 else None,
     "isSystem": False}
    for i in range(40)
]
_capped_gpu = mod._merge_top_processes(_active_gpu_entries, cap=12, top=20)
_gpu_pids = {e["pid"] for e in _capped_gpu}
check(len(_capped_gpu) == 12, "proc cap (active GPU): exact cap=12")
check(all((200 + k) in _gpu_pids for k in range(3)),
      "proc cap (active GPU): top 3 CPU interleaved")
check(all((210 + k) in _gpu_pids for k in range(3)),
      "proc cap (active GPU): top 3 memory interleaved")
check(all((220 + k) in _gpu_pids for k in range(3)),
      "proc cap (active GPU): top 3 gpuMemory interleaved")
check(all((230 + k) in _gpu_pids for k in range(3)),
      "proc cap (active GPU): top 3 gpuUtil interleaved")

# ---- 21. Sampler.collect_now() 2 s freshness guard under lock ----
_s21 = mod.Sampler({})
_calls21 = [0]
def _fake_collect21():
    _calls21[0] += 1
    return {"ok": _calls21[0]}
_s21._collect = _fake_collect21
_s21.collect_now()
_s21.collect_now()
check(_calls21[0] == 1, "collect_now: skips redundant collect within 2 s")
_s21._last_collect_mono = _time.monotonic() - 2.5
_s21.collect_now()
check(_calls21[0] == 2, "collect_now: collects again once age > 2 s")

# ---- 22. System VRAM: nvidia-smi memory.used/total (MiB) -> GB floats,
# and the no-GPU path (nvidia-smi absent) serves gpu: null cleanly.
_t22 = [5000.0]
_s22 = mod.Sampler({}, clock=lambda: _t22[0])
_s22._drm = _NoDrm()
_rows22 = ["NVIDIA GeForce RTX 4080, 48, 14, 15053, 16376\n",
           "NVIDIA GeForce RTX 4080, 48, 14, [N/A], 16376\n"]
real_spawn22 = mod._gpu_spawn
mod._gpu_spawn = lambda fields, timeout, clock=None: (
    ("ok", _rows22.pop(0), None) if fields == mod._GPU_QUERY_FIELDS
    else ("ok", "127.0, 0x0\n", None))
try:
    _s22._poll_gpu(_t22[0])
    _g22 = _s22._gpu or {}
    check(_g22.get("memoryUsedGB") == 14.7 and _g22.get("memoryTotalGB") == 15.99,
          "vram: 15053/16376 MiB -> 14.7/15.99 GB")
    check(all(isinstance(_g22.get(k), float)
              for k in ("memoryUsedGB", "memoryTotalGB")), "vram: floats")
    _t22[0] += 2.0
    _s22._poll_gpu(_t22[0])
    check(_s22._gpu is None, "vram: [N/A] memory field -> whole gpu object null")
finally:
    mod._gpu_spawn = real_spawn22


def _no_smi22(*a, **kw):
    raise FileNotFoundError("nvidia-smi")


real_popen22 = mod.subprocess.Popen
mod.subprocess.Popen = _no_smi22  # every nvidia-smi spawn goes via Popen
try:
    _s22b = mod.Sampler({})
    _s22b._drm = _NoDrm()
    _snap22 = _s22b._collect()
    check("gpu" in _snap22 and _snap22["gpu"] is None,
          "no-GPU: /snapshot carries gpu: null (key present)")
    check(_snap22.get("gpus") == [], "no-GPU: /snapshot carries an empty gpus list")
    import json as _json22
    check('"gpu": null' in _json22.dumps(_snap22), "no-GPU: snapshot serializes")
finally:
    mod.subprocess.Popen = real_popen22

if FAILS:
    print(f"FAILURES: {len(FAILS)}")
    for f in FAILS:
        print(" -", f)
    sys.exit(1)
print("ALL PASS")