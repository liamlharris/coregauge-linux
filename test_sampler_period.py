"""Sampler PERIOD battery (agent.py Sampler.run) — red/green verifiable.

PROTOCOL.md promises a ~1 Hz sampler (update rate). The old loop slept the
full interval AFTER each collect, so the real period was collect-time +
interval — measured ~1.7-2.0 s on the user's PC (_collect costs 0.6-1.0 s:
nvidia-smi poll + full process scan + temp sensors). The fix sleeps only the
remainder of the tick, so the period tracks the configured interval regardless
of how slow a collect is (and degrades gracefully to back-to-back collects
when a collect outlives the interval).

This test drives Sampler.run() in a daemon thread with a FAKE _collect (fixed
sleep standing in for the real cost) and counts completed ticks:

  A. interval 1.0, collect 0.6 s, window 5.5 s -> period must be ~1.0 s
     (>=5 ticks, median gap <= 1.25 s). Old code: period 1.6 s -> 4 ticks,
     gaps ~1.6 s -> FAIL.
  B. interval 1.0, collect 1.3 s (slower than the interval), window 5.5 s ->
     the loop must NOT add a full interval on top (period ~= collect time:
     median gap <= 1.6 s, >=3 ticks). Old code: period 2.3 s -> FAIL.

Loads the agent module from an explicit path so the SAME battery can be run
red against a backup:  PULSE_AGENT_PY=agent.py.bak-period-20261213 python
test_sampler_period.py   (expect exit 1)
Green: default path (agent.py), expect exit 0.

Never touches config.json, never binds a port, never prints the token.
"""
import importlib.util
import os
import statistics
import sys
import threading
import time

from importlib.machinery import SourceFileLoader

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_PY = os.environ.get("PULSE_AGENT_PY") or os.path.join(HERE, "agent.py")

# SourceFileLoader (not spec_from_file_location) so the backup's non-.py
# extension still loads.
_loader = SourceFileLoader("pulse_agent_under_test", AGENT_PY)
_spec = importlib.util.spec_from_loader("pulse_agent_under_test", _loader)
agent = importlib.util.module_from_spec(_spec)
_loader.exec_module(agent)
print(f"module under test: {os.path.basename(AGENT_PY)}")

# Each fake sampler thread is stopped by the runaway guard via
# KeyboardInterrupt, which threading would print as an unhandled exception.
# Dedicated test process — silence it.
threading.excepthook = lambda args: None

CHECKS = 0


def ok(label, detail=""):
    global CHECKS
    CHECKS += 1
    print(f"  [{CHECKS:02d}] PASS  {label}" + (f"  ({detail})" if detail else ""))


def run_ticks(interval, collect_secs, window):
    """Drive Sampler.run() with a fake collect; return completion times."""
    s = agent.Sampler({"sampleIntervalSeconds": interval})
    times = []
    stop_after = window + 1.0

    def fake_collect():
        time.sleep(collect_secs)
        times.append(time.monotonic())
        if times and times[-1] - times[0] > stop_after:
            # Runaway guard (BaseException slips past run()'s except
            # Exception); normally the window ends before this matters.
            raise KeyboardInterrupt()
        return {"fake": True}

    s._collect = fake_collect
    th = threading.Thread(target=s.run, daemon=True, name="fake-sampler")
    th.start()
    time.sleep(window)
    t_end = time.monotonic()
    th.join(timeout=2.0)  # daemon; join is best-effort, process exit kills it
    return [t for t in times if t <= t_end + 0.5]


def gaps(times):
    return [b - a for a, b in zip(times, times[1:])]


# ---- A. period tracks the interval even with a 0.6 s collect ----
times = run_ticks(interval=1.0, collect_secs=0.6, window=5.5)
g = gaps(times)
assert len(times) >= 5, f"only {len(times)} ticks in 5.5s (period drift): gaps {g}"
med = statistics.median(g)
assert med <= 1.25, f"median gap {med:.2f}s > 1.25s — period != interval"
ok("A: period ~= interval with a slow-ish collect",
   f"{len(times)} ticks/5.5s, median gap {med:.2f}s")

# ---- B. collect slower than the interval: no full-interval sleep on top ----
times = run_ticks(interval=1.0, collect_secs=1.3, window=5.5)
g = gaps(times)
assert len(times) >= 3, f"only {len(times)} ticks in 5.5s: gaps {g}"
med = statistics.median(g)
assert med <= 1.6, f"median gap {med:.2f}s — a full interval was added on top " \
    f"of a {1.3}s collect (period should be ~collect time)"
ok("B: collect slower than interval -> back-to-back, no added sleep",
   f"{len(times)} ticks/5.5s, median gap {med:.2f}s (collect 1.3s)")

# ---- C. fast collect: period still ~= interval (no busy-loop) ----
times = run_ticks(interval=1.0, collect_secs=0.05, window=3.5)
g = gaps(times)
assert len(times) >= 3, f"only {len(times)} ticks in 3.5s: gaps {g}"
med = statistics.median(g)
assert 0.9 <= med <= 1.25, f"median gap {med:.2f}s outside 0.9..1.25s"
ok("C: fast collect -> period ~= interval, not a busy loop",
   f"{len(times)} ticks/3.5s, median gap {med:.2f}s")

print(f"SAMPLER PERIOD: {CHECKS}/{CHECKS} PASS — ALL PASS")
sys.exit(0)