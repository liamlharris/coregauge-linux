"""Unit tests for the Smart Alert events (agent.py, PROTOCOL.md "Alert events").

Hermetic: made-up history samples, no server, no relay, no sleeping.
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import agent

_tmpdir = tempfile.mkdtemp(prefix="pulse_alert_test_")
agent.LOG_PATH = os.path.join(_tmpdir, "test-agent.log")

PASS = 0
def check(name, cond, info=""):
    global PASS
    assert cond, f"FAIL: {name} {info}"
    PASS += 1
    print(f"  ok: {name}")


T0 = 1765900800


def samples(*phases, t=T0, key="gpuUsage", **fixed):
    """(minutes, value) phases as 15 s samples. A list of values repeats."""
    out = []
    for minutes, value in phases:
        for i in range(int(minutes * 4)):
            t += 15
            v = value[i % len(value)] if isinstance(value, list) else value
            out.append({"t": agent._rfc3339(t), key: v, **fixed})
    return out


def jobs(feed, watch=None):
    watch = watch or agent.JobWatch()
    return [e for e in map(watch.feed, feed) if e]


# ---- job finished ----
found = jobs(samples((30, 2), (252, 94), (10, 1)))
check("a 4 h 12 min render is one job", len(found) == 1, found)
job = found[0]
check("its part, length, load and end", job["event"] == "job" and job["part"] == "gpu"
      and abs(job["seconds"] - 252 * 60) <= 60 and abs(job["usage"] - 94) < 1
      and job["at"] == agent._rfc3339(T0 + 282 * 60), job)
check("reported within 3 minutes of the end",
      len(jobs(samples((30, 2), (252, 94), (3, 1)))) == 1)
check("5 minutes of work is not a job", jobs(samples((30, 2), (5, 99), (30, 2))) == [])
check("still working is not finished", jobs(samples((30, 2), (300, 94))) == [])
check("an idle PC reports nothing", jobs(samples((600, 3))) == [])
found = jobs(samples((5, 0), (60, [95, 95, 0, 20]), (20, 0)))
check("pauses between frames or prompts stay one job", len(found) == 1, found)
found = jobs(samples((5, 0), (60, 90), (2, 0), (60, 90), (20, 0)))
check("a 2 minute pause stays one job", len(found) == 1 and found[0]["seconds"] > 7000, found)
found = jobs(samples((5, 0), (60, 97), (20, 22)))
check("finished although a video keeps the GPU at 22 %", len(found) == 1, found)
found = jobs(samples((5, 0), (60, 40), (40, 20)))
check("a job that fades out ends too", len(found) == 1, found)
found = jobs(samples((5, 0), (60, 90)) + samples((60, None), t=T0 + 65 * 60))
check("no reading is not idle", found == [], found)
found = jobs(samples((5, 0), (60, 90)) + samples((60, 0), t=T0 + 8 * 3600))
check("nothing is claimed about a job the PC slept through", found == [], found)
found = jobs(samples((5, 0), (30, 90), (10, 0), (30, 90), (10, 0)))
check("two jobs are two events", len(found) == 2, found)

found = jobs(samples((5, 3), (60, 98), (10, 4), key="cpuUsage"))
check("a CPU-only job counts", len(found) == 1 and found[0]["part"] == "cpu", found)
check("everyday CPU load doesn't", jobs(samples((5, 3), (60, 30), (10, 4), key="cpuUsage")) == [])
both = [dict(g, cpuUsage=c["cpuUsage"]) for g, c in zip(
    samples((5, 0), (60, 90), (30, 0)), samples((5, 3), (62, 95), (28, 4), key="cpuUsage"))]
found = jobs(both)
check("a job on both parts is reported once, as the GPU's", [e["part"] for e in found] == ["gpu"], found)


# ---- what is wrong right now ----
APPS = [{"name": "System", "isSystem": True, "memoryMB": 90000, "cpuUsage": 1},
        {"name": "ollama", "isSystem": False, "memoryMB": 20480, "cpuUsage": 20},
        {"name": "blender", "isSystem": False, "memoryMB": 900, "cpuUsage": 75}]
FINE = (100, 500)


def wrong(feed, disk=FINE):
    return {e["event"]: e for e in agent.smart_alerts(feed, 32.0, disk, APPS)}


check("nothing wrong, no events", wrong(samples((15, 70), key="gpuTemp", cpuTemp=60, memUsedGB=10, cpuUsage=50)) == {})
got = wrong(samples((15, 86), key="gpuTemp", cpuTemp=70))
check("heat names the hot part only", got["heat"]["gpuTemp"] == 86 and "cpuTemp" not in got["heat"], got)
check("the time is the newest sample's", got["heat"]["at"] == agent._rfc3339(T0 + 15 * 60), got)
check("a hot minute is a spike", wrong(samples((10, 60), (0.75, 95), key="gpuTemp")) == {})
check("two samples after a start are too few", wrong(samples((0.5, 95), key="gpuTemp")) == {})
got = wrong(samples((3, 31.5), key="memUsedGB"))
check("full memory names the biggest app", got["memory"] == {
    "event": "memory", "at": got["memory"]["at"], "usedGB": 31.5, "totalGB": 32.0, "app": "ollama", "appMB": 20480}, got)
got = wrong(samples((11, 97), key="cpuUsage"))
check("a maxed-out CPU names the busiest app", got["cpu"]["app"] == "blender", got)
check("5 minutes at full load is too short", wrong(samples((20, 10), (5, 99), key="cpuUsage")) == {})
got = wrong(samples((1, 0)), disk=(470, 500))
check("low disk space", got["disk"]["freeGB"] == 30 and got["disk"]["totalGB"] == 500, got)
check("an unreadable drive isn't full", wrong(samples((1, 0)), disk=(0, 0)) == {})
check("no process list, no app name",
      "app" not in agent.smart_alerts(samples((11, 97), key="cpuUsage"), 32.0, FINE, [])[0])


# ---- the recorder reports them ----
class FakeSampler:
    snapshot = {"processes": APPS, "disk": {"usedGB": 480, "totalGB": 500}}

    def snapshot_age(self):
        return 1


now = [float(T0)]


def recorder(directory):
    rec = agent.HistoryRecorder(FakeSampler(), {"historyEnabled": True}, "id", directory=directory,
                                wall=lambda: now[0], mono=lambda: now[0])
    rec.on_event = got_events.append
    return rec


got_events = []
rec = recorder(os.path.join(_tmpdir, "h1"))
for s in samples((25, 1)):
    now[0] += 15
    rec.samples.append(s)
    rec._watch(s)
check("a lasting problem is repeated every 10 minutes, not every 15 s",
      [e["event"] for e in got_events] == ["disk"] * 3, got_events)
check("and logged once", open(agent.LOG_PATH, encoding="utf-8").read().count("alert:") == 1)

rec.on_event = lambda e: 1 / 0
now[0] += 700
rec._watch(rec.samples[-1])
check("a failing report is logged, not raised", "alert check failed" in open(agent.LOG_PATH, encoding="utf-8").read())

# An unexpected restart: samples end shortly before the PC started.
boot_dir = os.path.join(_tmpdir, "h2")
boot = [T0 + 5000.0]
agent.HistoryRecorder._boot_time = lambda self: boot[0]
rec = recorder(boot_dir)
os.makedirs(boot_dir, exist_ok=True)
rec._last_t = boot[0] - 40
event = rec._find_restart()
check("restarted while recording", event == {"event": "restart", "at": agent._rfc3339(boot[0])}, event)
rec._last_t = boot[0] - 3600
check("off for an hour is not a restart", rec._find_restart() is None)
rec._last_t = boot[0] + 60
check("only the agent restarted", rec._find_restart() is None)
rec._last_t = None
check("nothing recorded yet", rec._find_restart() is None)
rec._last_t = boot[0] - 40
rec.note_power("restart")
os.utime(rec._power_asked_path(), (boot[0] - 60, boot[0] - 60))
check("a restart from the app is expected", rec._find_restart() is None)
rec.note_power("cancel")
check("cancelled, so the next one isn't", rec._find_restart() is not None)
rec.note_power("cancel")  # nothing to remove


# ---- kept for the relay ----
rc = agent.RelayClient({"relayUrl": "http://127.0.0.1:9", "port": 1, "token": "t"}, "id")
fresh = {"event": "heat", "at": agent._rfc3339(time.time()), "gpuTemp": 90}
rc._events = {"heat": fresh, "job": {"event": "job", "at": agent._rfc3339(time.time() - 7 * 3600)},
              "restart": {"event": "restart", "at": agent._rfc3339(time.time() - 7 * 3600)}}
rc._send_events()
check("without a connection events wait, and old news is dropped", sorted(rc._events) == ["heat", "restart"], rc._events)

print(f"ALL ALERT TESTS DONE ({PASS} checks)")
