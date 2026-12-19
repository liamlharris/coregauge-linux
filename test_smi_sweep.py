"""r22 sweep — every nvidia-smi mode combination must stay bounded.

Round 21/22 the reviewer found the path-D storm (3 spawns/cycle forever)
and the path-A leak by re-running the N7 state machine with a fake
clock. This is the permanent version: ALL mode combinations, warm-up,
then steady-state spawn counting — assert <= max_spawns_per_cycle and
zero growth. The mode table lives in fixtures/smi_modes.json (sha256
pinned below) so the Windows repo can vendor the same table and
enforce the same limit — written once here, vendored there.

Run via the unit group: bash run_tests.sh unit
"""
import hashlib
import importlib.util
import itertools
import json
import os
import subprocess as _sp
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


# ---- mode table (vendored: keep byte-identical in PulseAgent) --------------
MODES_PATH = os.path.join(HERE, "fixtures", "smi_modes.json")
MODES_SHA = "2e10a9b0091d00c65f7d9a8585a970f80882e3211e23b0d59649cf532005488d"

with open(MODES_PATH, "rb") as f:
    _blob = f.read()
check(hashlib.sha256(_blob).hexdigest() == MODES_SHA,
      "sweep: mode-table sha256 pin (vendoring guard)")
table = json.loads(_blob)

# Response shapes per mode. Combined queries answer "127.03, 0x1"; the
# power query "127.03". invalid = the REAL 620.85.02 capture (stdout
# message, rc=2, empty stderr); busy = rc=1 non-invalid (mirrors the
# BUSY fake in test_poweruser_fields.py); timeout raises the real
# TimeoutExpired inside _smi; na = "[N/A]" (power.draw unsupported).
COMBINED_OK = "127.03, 0x1\n"
POWER_OK = "127.03\n"
BUSY_TXT = "NVML busy"
INVALID_TXT = 'Field "{field}" is not a valid field to query.'


class _Proc:
    """Scripted process for the Popen fake (r23-B1 reshape — 1:1 mirror
    of the Windows repo): communicate() returns (stdout, stderr); rc
    tracked for _gpu_spawn's returncode check. The 'timeout' response
    raises the real TimeoutExpired from the FIRST communicate() —
    _gpu_spawn kills, the second communicate() succeeds, and the status
    is "timeout" without wedging. The kernel-stuck case (BOTH raises ->
    wedge latch) is covered by test_poweruser_fields.py instead,
    keeping these rates comparable to the r22/r23 baseline."""

    def __init__(self, rc, stdout="", stderr="", timeout=False):
        self.returncode = rc
        self._stdout = stdout
        self._stderr = stderr
        self._timeout = timeout
        self._timeout_done = False

    def communicate(self, timeout=None):
        # r23-B1: raise ONCE — the first communicate() times out (the
        # kill path still runs), the second succeeds, so _gpu_spawn
        # returns "timeout" WITHOUT tripping the wedge latch.
        if self._timeout and not self._timeout_done:
            self._timeout_done = True
            raise _sp.TimeoutExpired(["nvidia-smi"], timeout or 2)
        return self._stdout, self._stderr

    def kill(self):
        self.returncode = 1


class _ModeSMI:
    """Mode-driven nvidia-smi fake: the query string selects the mode;
    every call counts as one spawn."""

    def __init__(self, modern, legacy, power):
        self.modes = {"event": modern, "throttle": legacy, "power": power}
        self.spawns = 0

    def __call__(self, cmd, **kw):
        self.spawns += 1
        q = cmd[1].split("=", 1)[1] if len(cmd) > 1 else ""
        if q == "power.draw":
            mode, out = self.modes["power"], POWER_OK
        elif "clocks_event_reasons.active" in q:
            mode, out = self.modes["event"], COMBINED_OK
        else:
            mode, out = self.modes["throttle"], COMBINED_OK
        if mode == "ok":
            return _Proc(0, out)
        if mode == "busy":
            return _Proc(1, "", BUSY_TXT)
        if mode == "invalid":
            return _Proc(2, INVALID_TXT.format(field=q), "")
        if mode == "na":
            return _Proc(0, "[N/A]\n")
        if mode == "timeout":
            return _Proc(None, timeout=True)
        raise AssertionError(f"unknown mode {mode!r}")


class _Clock:
    """Injectable monotonic source (reviewer pointer e)."""

    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def _fresh(clock):
    s = mod.Sampler.__new__(mod.Sampler)
    s._clock = clock
    s._smi_style = None
    s._smi_backoff_until = None
    s._power_only_set_at = None
    s._gpu_power_unsupported = False
    s._combined_fails = 0
    s._combined_retry_at = None
    return s


WARMUP = 150     # 300 s at 2 s/cycle — covers backoff + degraded windows
STEADY = 600     # 1200 s — 600 cycles; the 600 s reprobe fires in window A
GROWTH_EPS = 0.05
MAX_RATE = table["max_spawns_per_cycle"]

combos = list(itertools.product(table["modern"], table["legacy"],
                                table["power"]))
worst = (0.0, None)
worst_growth = (0.0, None)
bad = []
for modern, legacy, power in combos:
    clk = _Clock()
    s = _fresh(clk)
    fake = _ModeSMI(modern, legacy, power)
    real_popen = mod.subprocess.Popen
    # r23-B1: reset the wedge latch so combos stay independent.
    mod._gpu_wedge_until = 0.0
    mod._gpu_wedge_logged = False
    mod.subprocess.Popen = fake
    try:
        for _ in range(WARMUP):
            clk.t += 2.0
            s._poll_gpu_extras()
        base = fake.spawns
        half = STEADY // 2
        for _ in range(half):
            clk.t += 2.0
            s._poll_gpu_extras()
        mid = fake.spawns
        for _ in range(STEADY - half):
            clk.t += 2.0
            s._poll_gpu_extras()
    finally:
        mod.subprocess.Popen = real_popen
    rate = (fake.spawns - base) / STEADY
    rate_a = (mid - base) / half
    rate_b = (fake.spawns - mid) / (STEADY - half)
    growth = rate_b - rate_a
    if rate > worst[0]:
        worst = (rate, (modern, legacy, power))
    if growth > worst_growth[0]:
        worst_growth = (growth, (modern, legacy, power))
    if rate > MAX_RATE:
        bad.append(((modern, legacy, power), round(rate, 3)))

check(not bad,
      f"sweep: all {len(combos)} combos <= {MAX_RATE} spawns/cycle"
      + (f" (violations: {bad[:3]})" if bad
         else f" (worst {worst[0]:.3f}: {worst[1]})"))
check(worst_growth[0] <= GROWTH_EPS,
      f"sweep: zero growth (worst half-over-half delta "
      f"{worst_growth[0]:+.3f}: {worst_growth[1]})")

print()
if FAILS:
    print(f"{len(FAILS)} FAILURE(S)")
    sys.exit(1)
print("ALL PASS")
