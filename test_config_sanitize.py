"""Unit tests for config sanitization + sampler resilience (agent.py).

Never touches the real config.json; log writes are redirected to a temp file
so test noise never lands in the live agent.log. Never prints the token.
"""
import json
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import agent

# Redirect the agent's log sink so sanitize/load_config warnings from these
# tests do not pollute the live agent.log.
_tmpdir = tempfile.mkdtemp(prefix="pulse_cfg_test_")
_REAL_LOG_PATH = agent.LOG_PATH
agent.LOG_PATH = os.path.join(_tmpdir, "test-agent.log")

PASS = 0
def check(name, cond):
    global PASS
    assert cond, f"FAIL: {name}"
    PASS += 1
    print(f"  ok: {name}")

try:
    # 1. good config passes through untouched (incl. unknown keys)
    good = {"port": 9000, "sampleIntervalSeconds": 2.5, "processListCap": 50,
            "topPerMetric": 30, "powerDelaySeconds": 5, "enableKill": True,
            "enablePower": False, "token": "abc", "unknownKey": "keep"}
    s = agent._sanitize_config(good)
    check("good values unchanged", all(s[k] == v for k, v in good.items()))

    # 2. invalid values fall back to defaults
    bad = {"sampleIntervalSeconds": "1s", "port": "abc", "powerDelaySeconds": None,
           "processListCap": [1], "topPerMetric": True}
    s = agent._sanitize_config(bad)
    check("interval '1s' -> default",
          s["sampleIntervalSeconds"] == agent.DEFAULT_CONFIG["sampleIntervalSeconds"])
    check("port 'abc' -> default", s["port"] == 8770)
    check("delay None -> default", s["powerDelaySeconds"] == 10)
    check("cap [1] -> default", s["processListCap"] == 100)
    check("topPerMetric bool -> default", s["topPerMetric"] == 60)

    # 3. out-of-range values clamped
    s = agent._sanitize_config({"port": 99999, "powerDelaySeconds": -5,
                                "sampleIntervalSeconds": 0.001, "processListCap": 5000})
    check("port clamped high", s["port"] == 65535)
    check("delay clamped low", s["powerDelaySeconds"] == 0)
    check("interval clamped low", s["sampleIntervalSeconds"] == 0.1)
    check("cap clamped high", s["processListCap"] == 1000)

    # 4. numeric strings coerce
    s = agent._sanitize_config({"port": "8888", "powerDelaySeconds": "20",
                                "sampleIntervalSeconds": "0.5"})
    check("numeric strings coerce",
          (s["port"], s["powerDelaySeconds"], s["sampleIntervalSeconds"]) == (8888, 20, 0.5))

    # 5. bool coercion + token type guard
    s = agent._sanitize_config({"enableKill": 1, "enablePower": "false", "token": 123})
    check("enableKill 1 -> True", s["enableKill"] is True)
    check("enablePower 'false' -> False (not Python truthiness)", s["enablePower"] is False)
    check("token int -> ''", s["token"] == "")
    s = agent._sanitize_config({"enableKill": 0, "enablePower": "no", "port": True})
    check("enableKill 0 -> False", s["enableKill"] is False)
    check("enablePower 'no' -> False", s["enablePower"] is False)
    check("port True (bool) -> default", s["port"] == 8770)

    # 5b. non-finite values (NaN/Inf) + OverflowError -> defaults; bindHost sanitized
    nonfin = {
        "sampleIntervalSeconds": float("nan"),
        "liveWindowSeconds": float("inf"),
        "idleUpdateSeconds": float("-inf"),
        "port": float("inf"),
        "processListCap": float("nan"),
        "topPerMetric": 10 ** 400,
        "powerDelaySeconds": "inf",
    }
    s = agent._sanitize_config(nonfin)
    for k in nonfin:
        check(f"non-finite/overflow {k} -> default",
              s[k] == agent.DEFAULT_CONFIG[k])
    s_str_nan = agent._sanitize_config({"sampleIntervalSeconds": "NaN", "liveWindowSeconds": "Infinity"})
    check("string 'NaN' -> default",
          s_str_nan["sampleIntervalSeconds"] == agent.DEFAULT_CONFIG["sampleIntervalSeconds"])
    check("string 'Infinity' -> default",
          s_str_nan["liveWindowSeconds"] == agent.DEFAULT_CONFIG["liveWindowSeconds"])
    check("Sampler._cfg_num rejects NaN",
          agent.Sampler({"liveWindowSeconds": float("nan")})._cfg_num(
              "liveWindowSeconds", 10.0, 1.0, 600.0) == 10.0)
    check("Sampler._cfg_num rejects OverflowError",
          agent.Sampler({"liveWindowSeconds": 10 ** 400})._cfg_num(
              "liveWindowSeconds", 10.0, 1.0, 600.0) == 10.0)
    check("bindHost valid preserved + stripped",
          agent._sanitize_config({"bindHost": " 127.0.0.1 "})["bindHost"] == "127.0.0.1")
    check("bindHost empty -> default",
          agent._sanitize_config({"bindHost": "   "})["bindHost"] == "0.0.0.0")
    check("bindHost non-str -> default",
          agent._sanitize_config({"bindHost": 123})["bindHost"] == "0.0.0.0")

    # 6. load_config: bad file values sanitized, file left intact, token kept
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "config.json")
        with open(p, "w") as f:
            json.dump({"token": "tok123", "sampleIntervalSeconds": "fast"}, f)
        before = open(p).read()
        cfg = agent.load_config(p)
        check("load_config sanitizes", cfg["sampleIntervalSeconds"] == 1.0)
        check("load_config keeps token", cfg["token"] == "tok123")
        check("load_config leaves file intact", open(p).read() == before)

    # 7. load_config: JSON array root -> treated unreadable, file NOT overwritten
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "config.json")
        with open(p, "w") as f:
            f.write("[1, 2, 3]")
        cfg = agent.load_config(p)
        check("array root -> defaults", cfg["port"] == 8770)
        check("array root -> in-memory token (32 hex)", len(cfg["token"]) == 32)
        check("array root -> file untouched", open(p).read() == "[1, 2, 3]")

    # 8. sampler survives a bad interval config (thread-level fallback:
    #    a dead sampler would mean permanent 503s the supervisor can't see)
    smp = agent.Sampler({"sampleIntervalSeconds": "1s"})
    smp.start()
    snap = None
    deadline = time.time() + 5
    while time.time() < deadline and snap is None:
        time.sleep(0.2)
        snap = smp.snapshot
    check("sampler collects despite bad interval",
          isinstance(snap, dict) and "cpu" in snap)

    # 9. watchdog restarts a dead sampler thread
    class FakeSleep:
        def __init__(self, max_calls):
            self.max_calls = max_calls
            self.calls = 0
        def __call__(self, _):
            self.calls += 1
            if self.calls > self.max_calls:
                raise StopIteration

    alive = {"v": True}
    restarted = {"n": 0}
    def restart():
        restarted["n"] += 1
        alive["v"] = True  # came back

    # healthy sampler: watchdog must never restart it
    restarted["n"] = 0
    try:
        agent.sampler_watchdog(lambda: alive["v"], restart,
                               sleep=FakeSleep(4), interval=0.0)
    except StopIteration:
        pass
    check("watchdog leaves healthy sampler alone", restarted["n"] == 0)

    # dead sampler: watchdog restarts it
    alive["v"] = False
    restarted["n"] = 0
    try:
        agent.sampler_watchdog(lambda: alive["v"], restart,
                               sleep=FakeSleep(2), interval=0.0)
    except StopIteration:
        pass
    check("watchdog restarts dead sampler", restarted["n"] >= 1)

    # restart failure must not kill the watchdog itself
    alive["v"] = False
    def boom():
        raise RuntimeError("cannot restart")
    ticks = FakeSleep(2)
    try:
        agent.sampler_watchdog(lambda: alive["v"], boom, sleep=ticks, interval=0.0)
    except StopIteration:
        pass
    check("watchdog survives restart failure", ticks.calls >= 2)

    print(f"ALL CONFIG SANITIZE TESTS DONE ({PASS} checks)")
finally:
    agent.LOG_PATH = _REAL_LOG_PATH
    try:
        os.remove(os.path.join(_tmpdir, "test-agent.log"))
    except OSError:
        pass
