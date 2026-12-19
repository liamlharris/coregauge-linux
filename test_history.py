"""Unit tests for the /history recorder + response logic (agent.py).

Hermetic: temp history dirs, injected counters, injected wall + monotonic
clocks (round-6 amendments), no server, no real config, no sleeping.
Log writes are redirected so test noise never lands in the live agent.log.
"""
import base64
import json
import os
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import agent

_tmpdir = tempfile.mkdtemp(prefix="pulse_hist_test_")
_REAL_LOG_PATH = agent.LOG_PATH
agent.LOG_PATH = os.path.join(_tmpdir, "test-agent.log")

PASS = 0
def check(name, cond):
    global PASS
    assert cond, f"FAIL: {name}"
    PASS += 1
    print(f"  ok: {name}")


# A grid-aligned epoch (multiple of HISTORY_INTERVAL) so injected `now`s
# land exactly on boundaries.
G1 = 1765900800  # % 15 == 0
G2 = G1 + agent.HISTORY_INTERVAL
G3 = G2 + agent.HISTORY_INTERVAL
G4 = G3 + agent.HISTORY_INTERVAL


class _Clock:
    """Injectable wall + monotonic pair (amendment 11). Tests set both
    together; the recorder's rates then divide by the MEASURED mono
    elapsed, never by a real clock, and no test ever sleeps 15 s."""
    def __init__(self, wall, mono):
        self._wall = float(wall)
        self._mono = float(mono)
    def wall(self):
        return self._wall
    def mono(self):
        return self._mono
    def set(self, wall, mono):
        self._wall = float(wall)
        self._mono = float(mono)


def _feed(values):
    it = iter(values)
    return lambda: next(it)


_REAL_CPU_TIMES = agent._cpu_times  # real helper (section 13 pins it; feeds replace the attr)
_ORIG = {
    "_cpu_times": agent._cpu_times,
    "_net_counters": agent._net_counters,
    "_disk_counters": agent._disk_counters,
    "_net_counters_by_dev": agent._net_counters_by_dev,
    "_disk_counters_by_dev": agent._disk_counters_by_dev,
    "_mem_counters": agent._mem_counters,
    "_swap_counters": agent._swap_counters,
    "_cpu_temperature": agent._cpu_temperature,
    "AGENT_ID_PATH": agent.AGENT_ID_PATH,
}


def _install_feeds():
    # Five values each: ticks at G1 (baseline), G2, double-wake, rewind, G3.
    agent._cpu_times = _feed([(100.0, 1000.0), (150.0, 2000.0), (200.0, 3000.0),
                              (250.0, 4000.0), (300.0, 5000.0)])
    agent._net_counters_by_dev = _feed([
        {"eth0": (0, 0)}, {"eth0": (15360, 0)}, {"eth0": (30720, 15360)},
        {"eth0": (46080, 30720)}, {"eth0": (61440, 46080)}])
    agent._disk_counters_by_dev = _feed([
        {"sda": (0, 0)}, {"sda": (15_000_000, 0)}, {"sda": (30_000_000, 15_000_000)},
        {"sda": (45_000_000, 30_000_000)}, {"sda": (60_000_000, 45_000_000)}])
    agent._mem_counters = lambda: (16_000_000_000, 8_000_000_000)
    agent._swap_counters = lambda: (2_000_000_000, 1_000_000_000)
    agent._cpu_temperature = lambda: 55.0


def _restore():
    for k, v in _ORIG.items():
        setattr(agent, k, v)
    agent.LOG_PATH = _REAL_LOG_PATH


class _FakeSampler:
    _gpu = None
    _last_gpu_poll = 0.0
    _pc_name = "test-pc"
    def note_activity(self):
        pass


try:
    # ---- 1. config sanitize for the new keys ----
    s = agent._sanitize_config(dict(agent.DEFAULT_CONFIG,
                                    historyRetentionHours="999"))
    check("retention '999' clamps to 168", s["historyRetentionHours"] == 168)
    s = agent._sanitize_config(dict(agent.DEFAULT_CONFIG,
                                    historyRetentionHours=0.4))
    check("retention 0.4 clamps to 1", s["historyRetentionHours"] == 1)
    s = agent._sanitize_config(dict(agent.DEFAULT_CONFIG, historyEnabled=False))
    check("historyEnabled False survives", s["historyEnabled"] is False)
    check("defaults: history on, 48h",
          agent.DEFAULT_CONFIG["historyEnabled"] is True
          and agent.DEFAULT_CONFIG["historyRetentionHours"] == 48)

    # ---- 2. recorder: baselines, grid, window averages over MEASURED
    #         monotonic elapsed (amendment 1) ----
    _install_feeds()
    hdir = tempfile.mkdtemp(prefix="pulse_hist_dir_", dir=_tmpdir)
    clock = _Clock(G1 + 1.0, 1000.0)
    rec = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                "test-agent-id", directory=hdir,
                                wall=clock.wall, mono=clock.mono)
    rec._gpu_snapshot = lambda: None
    check("first tick writes nothing (baselines only)",
          rec._collect_light(now=G1 + 1.0) is None)
    # Wall moves 16 s (G1+1 -> G2+2), mono moves 15 s: the rates must
    # divide by the MEASURED mono elapsed (15), not the wall grid delta.
    clock.set(G2 + 2.0, 1015.0)
    sample = rec._collect_light()
    check("second tick writes a sample", sample is not None)
    t_epoch = agent._parse_rfc3339(sample["t"])
    check("t lands on the 15s grid", t_epoch == G2 and t_epoch % 15 == 0)
    check("wire form is RFC3339 Z", sample["t"].endswith("Z") and "T" in sample["t"])
    check("cpuUsage = window average (5.0%)", sample["cpuUsage"] == 5.0)
    check("downKBs = measured-elapsed average (1.0)", sample["downKBs"] == 1.0)
    check("upKBs (0.0)", sample["upKBs"] == 0.0)
    check("diskReadMBs = window average (1.0)", sample["diskReadMBs"] == 1.0)
    check("memUsedGB (8.0)", sample["memUsedGB"] == 8.0)
    check("swapUsedGB (1.0)", sample["swapUsedGB"] == 1.0)
    check("cpuTemp passthrough (55.0)", sample["cpuTemp"] == 55.0)
    check("gpu keys present and null (no GPU)",
          all(k in sample and sample[k] is None
              for k in ("gpuUsage", "gpuTemp", "gpuMemUsedGB", "gpuPowerW")))
    key_order = ["t", "cpuUsage", "cpuTemp", "gpuUsage", "gpuTemp",
                 "gpuMemUsedGB", "gpuPowerW", "memUsedGB", "swapUsedGB",
                 "downKBs", "upKBs", "diskReadMBs", "diskWriteMBs"]
    check("sample key order matches the spec", list(sample.keys()) == key_order)
    clock.set(G2 + 3.0, 1016.0)
    check("double wake on one boundary -> None",
          rec._collect_light() is None)
    clock.set(G1 + 5.0, 1030.0)
    check("clock rewind -> None (logged skip)",
          rec._collect_light() is None)
    clock.set(G3 + 1.0, 1045.0)
    sample2 = rec._collect_light()
    check("advance after rewind-skip works",
          sample2 is not None and agent._parse_rfc3339(sample2["t"]) == G3)
    # The rewind path RE-BASELINES (amendment 1): the recovery tick's
    # delta spans only the measured window, not the rewound step.
    check("rewind re-baseline keeps rates sane (1.0)", sample2["downKBs"] == 1.0)

    # ---- 3. JSONL persistence ----
    with rec._lock:
        rec._write_sample(sample)
        rec._write_sample(sample2)
    day = time.strftime("%Y%m%d", time.gmtime(G2))
    path = os.path.join(hdir, f"history-{day}.jsonl")
    check("day file exists with UTC date", os.path.isfile(path))
    with open(path, "r", encoding="utf-8") as f:
        lines = f.read()
    check("one line per sample, newline-terminated",
          lines.count("\n") == 2 and lines.endswith("\n"))
    first = json.loads(lines.splitlines()[0])
    check("compact separators on disk", "," in lines and ": " not in lines)
    check("line parses back to the sample", first["t"] == sample["t"])

    # fsync cadence: 18 more writes reach 20 total and reset the counter
    for i in range(18):
        rec._write_sample({"t": agent._rfc3339(G3 + 15 * (i + 2)), "x": i})
    check("fsync counter resets at 20 lines", rec._lines_since_sync == 0)
    rec._write_sample({"t": agent._rfc3339(G3 + 15 * 40), "x": 99})
    check("counter climbs again after reset", rec._lines_since_sync == 1)

    # ---- 4. load: torn tails, garbage, stale files, chronological order ----
    ldir = tempfile.mkdtemp(prefix="pulse_hist_load_", dir=_tmpdir)
    lrec = agent.HistoryRecorder(_FakeSampler(),
                                 {"historyEnabled": True,
                                  "historyRetentionHours": 48},
                                 "test-agent-id", directory=ldir)
    now = time.time()
    older_t = agent._rfc3339(int(now - 3600) // 15 * 15)
    recent_t = agent._rfc3339(int(now - 300) // 15 * 15)
    torn_t = agent._rfc3339(int(now - 60) // 15 * 15)  # newer than recent:
    # a reader that did NOT skip torn tails would load this — detectable.
    stale_day = time.strftime("%Y%m%d", time.gmtime(now - 5 * 86400))
    with open(os.path.join(ldir, f"history-{stale_day}.jsonl"), "w") as f:
        f.write(json.dumps({"t": agent._rfc3339(now - 5 * 86400)}) + "\n")
    good_day = time.strftime("%Y%m%d", time.gmtime(now))
    with open(os.path.join(ldir, f"history-{good_day}.jsonl"), "w") as f:
        f.write(json.dumps({"t": older_t}) + "\n")
        f.write("not json at all\n")
        f.write(json.dumps({"t": recent_t}) + "\n")
        f.write(json.dumps({"t": torn_t, "torn": True}))  # no trailing \n
    lrec._load_existing()
    check("stale day file pruned on load",
          not os.path.exists(os.path.join(ldir, f"history-{stale_day}.jsonl")))
    check("garbage + torn lines skipped, good lines kept in order",
          [s["t"] for s in lrec.samples] == [older_t, recent_t])

    # retention window filtering on load
    wdir = tempfile.mkdtemp(prefix="pulse_hist_win_", dir=_tmpdir)
    wrec = agent.HistoryRecorder(_FakeSampler(),
                                 {"historyEnabled": True,
                                  "historyRetentionHours": 1},
                                 "test-agent-id", directory=wdir)
    inside = agent._rfc3339(int(now - 1800) // 15 * 15)   # 30 min ago
    outside = agent._rfc3339(int(now - 7200) // 15 * 15)  # 2 h ago
    with open(os.path.join(wdir, f"history-{good_day}.jsonl"), "w") as f:
        f.write(json.dumps({"t": inside}) + "\n")
        f.write(json.dumps({"t": outside}) + "\n")
    wrec._load_existing()
    check("out-of-retention sample filtered on load",
          [s["t"] for s in wrec.samples] == [inside])

    # amendment 2: forward clock jump — a day file dated > 1 h into the
    # future is quarantined (*.future); future lines inside a current file
    # are dropped; past lines survive.
    fdir = tempfile.mkdtemp(prefix="pulse_hist_future_", dir=_tmpdir)
    fnow = time.time()
    frec = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                 "test-agent-id", directory=fdir)
    fut_day = time.strftime("%Y%m%d", time.gmtime(fnow + 2 * 86400))
    with open(os.path.join(fdir, f"history-{fut_day}.jsonl"), "w") as f:
        f.write(json.dumps({"t": agent._rfc3339(fnow + 2 * 86400)}) + "\n")
    with open(os.path.join(fdir, f"history-{good_day}.jsonl"), "w") as f:
        f.write(json.dumps({"t": agent._rfc3339(int(fnow - 300) // 15 * 15)}) + "\n")
        f.write(json.dumps({"t": agent._rfc3339(fnow + 7200)}) + "\n")  # +2 h
    frec._load_existing()
    check("future day file quarantined to *.future",
          os.path.isfile(os.path.join(fdir, f"history-{fut_day}.jsonl.future"))
          and not os.path.isfile(os.path.join(fdir, f"history-{fut_day}.jsonl")))
    check("future lines dropped, past lines kept",
          [s["t"] for s in frec.samples]
          == [agent._rfc3339(int(fnow - 300) // 15 * 15)])
    with open(agent.LOG_PATH, "r", encoding="utf-8") as f:
        check("future discard logged", "discarding future samples" in f.read())

    # ---- 5. _history_response ----
    rdir = tempfile.mkdtemp(prefix="pulse_hist_resp_", dir=_tmpdir)
    rrec = agent.HistoryRecorder(_FakeSampler(),
                                 {"historyEnabled": True,
                                  "historyRetentionHours": 48},
                                 "resp-id", directory=rdir)
    base = int(now) // 15 * 15 - 15 * 10
    for i in range(5):
        rrec.samples.append({"t": agent._rfc3339(base + 15 * i)})
    rrec._last_t = base + 60

    code, payload = agent._history_response(rrec, "pc", "")
    check("200 + full payload shape", code == 200 and set(payload) == {
        "schema", "agentId", "pcName", "intervalSeconds", "retentionSeconds",
        "oldest", "samples", "nextCursor"})
    check("payload identity", payload["agentId"] == "resp-id"
          and payload["pcName"] == "pc" and payload["schema"] == 1
          and payload["intervalSeconds"] == 15
          and payload["retentionSeconds"] == 48 * 3600)
    check("samples ascending, whole page, no cursor",
          len(payload["samples"]) == 5 and payload["nextCursor"] is None
          and payload["samples"][0]["t"] < payload["samples"][-1]["t"])
    check("oldest = first retained t", payload["oldest"] == payload["samples"][0]["t"])

    # since is EXCLUSIVE
    code, payload = agent._history_response(rrec, "pc", f"since={agent._rfc3339(base + 15)}")
    check("since excludes the boundary sample",
          code == 200 and payload["samples"][0]["t"] == agent._rfc3339(base + 30))
    code, payload = agent._history_response(
        rrec, "pc", f"since={agent._rfc3339(int(now) + 3600)}")
    check("future since -> empty", code == 200 and payload["samples"] == []
          and payload["nextCursor"] is None)

    # amendment 10: fractional seconds are accepted; numeric offsets are not
    code, payload = agent._history_response(
        rrec, "pc", f"since={agent._rfc3339(base)[:-1]}.250Z")
    check("fractional-second since accepted (200)", code == 200)
    code, payload = agent._history_response(rrec, "pc", "since=2026-12-16T00:00:00+02:00")
    check("numeric-offset since -> 400", code == 400)
    check("fractional parse round-trips",
          agent._parse_rfc3339("2026-12-16T17:45:15.500Z")
          == agent._parse_rfc3339("2026-12-16T17:45:15Z") + 0.5)

    # pagination: limit=1 -> cursor -> next page, no overlap
    code, p1 = agent._history_response(rrec, "pc", "limit=1")
    check("limit=1 returns one sample + cursor",
          code == 200 and len(p1["samples"]) == 1 and p1["nextCursor"])
    cursor = p1["nextCursor"]
    check("cursor decodes to the last t",
          base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode()
          == p1["samples"][0]["t"])
    code, p2 = agent._history_response(rrec, "pc", f"cursor={cursor}")
    check("cursor page continues exclusively",
          code == 200 and p2["samples"][0]["t"] == agent._rfc3339(base + 15))
    # walk the whole store with the default limit: remaining 4, then null
    seen, cur, pages = [], cursor, 0
    while cur and pages < 10:
        code, pg = agent._history_response(rrec, "pc", f"cursor={cur}")
        assert code == 200
        seen.extend(s["t"] for s in pg["samples"])
        cur = pg["nextCursor"]
        pages += 1
    check("cursor walk covers the store exactly once",
          len(seen) == 4 and len(set(seen)) == 4 and cur is None)

    # error contract
    code, payload = agent._history_response(rrec, "pc", "since=not-a-time")
    check("bad since -> 400", code == 400 and "since" in payload["error"])
    code, payload = agent._history_response(rrec, "pc", "since=2026-12-16T00:00:00")
    check("since without Z -> 400", code == 400)
    code, payload = agent._history_response(rrec, "pc", "limit=abc")
    check("bad limit -> 400", code == 400)
    code, payload = agent._history_response(rrec, "pc", "limit=0")
    check("limit 0 -> 400", code == 400)
    code, payload = agent._history_response(rrec, "pc", f"limit={agent.HISTORY_MAX_LIMIT + 1}")
    check("limit over max -> 400", code == 400)
    code, payload = agent._history_response(rrec, "pc", "cursor=!!!not-base64!!!")
    check("bad cursor -> 400", code == 400)
    code, payload = agent._history_response(
        rrec, "pc", f"cursor={cursor}&since={agent._rfc3339(base)}")
    check("cursor+since -> 400", code == 400)
    off = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": False},
                                "x", directory=rdir)
    code, payload = agent._history_response(off, "pc", "")
    check("disabled -> 404", code == 404)
    rrec.load_error = True
    code, payload = agent._history_response(rrec, "pc", "")
    check("load_error -> 503", code == 503)
    rrec.load_error = False

    # retention cutoff applies to reads (sample aged out of window)
    cutoff_rec = agent.HistoryRecorder(_FakeSampler(),
                                      {"historyEnabled": True,
                                       "historyRetentionHours": 1},
                                      "x", directory=rdir)
    old_t = int(time.time()) - 7200   # 2h ago, outside 1h retention
    fresh_t = int(time.time()) - 600  # 10 min ago, inside
    for t in (old_t, fresh_t):
        cutoff_rec.samples.append({"t": agent._rfc3339(t // 15 * 15)})
    code, payload = agent._history_response(cutoff_rec, "pc", "")
    check("reads filter by retention cutoff",
          code == 200 and len(payload["samples"]) == 1
          and payload["oldest"] == agent._rfc3339(fresh_t // 15 * 15))

    # ---- 6. agentId identity ----
    idir = tempfile.mkdtemp(prefix="pulse_hist_id_", dir=_tmpdir)
    agent.AGENT_ID_PATH = os.path.join(idir, "agent_id.json")
    aid1 = agent._load_agent_id()
    check("first run mints a uuid4", len(aid1) == 36 and aid1.count("-") == 4)
    aid2 = agent._load_agent_id()
    check("second run keeps the identity", aid2 == aid1)
    with open(agent.AGENT_ID_PATH, "w") as f:
        f.write("{corrupt")
    aid3 = agent._load_agent_id()
    check("corrupt file regenerates loudly", aid3 != aid1 and len(aid3) == 36)
    check("regenerated file parses back",
          json.load(open(agent.AGENT_ID_PATH))["agentId"] == aid3)

    # ---- 7. amendment 1: suspend gap writes nothing + re-baselines ----
    _install_feeds()
    gdir = tempfile.mkdtemp(prefix="pulse_hist_gap_", dir=_tmpdir)
    gclock = _Clock(G1 + 1.0, 1000.0)
    grec = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                 "test-agent-id", directory=gdir,
                                 wall=gclock.wall, mono=gclock.mono)
    grec._gpu_snapshot = lambda: None
    check("gap: baseline tick", grec._collect_light() is None)
    gclock.set(G2 + 0.5, 1046.0)   # mono jumped 46 s (a suspend)
    check("gap > 2 intervals writes nothing", grec._collect_light() is None)
    check("gap wrote no sample", len(grec.samples) == 0)
    gclock.set(G3 + 0.5, 1061.0)   # normal 15 s step after re-baseline
    gsample = grec._collect_light()
    check("tick after the gap writes (re-baselined)",
          gsample is not None and agent._parse_rfc3339(gsample["t"]) == G3)
    check("post-gap rate spans only the measured window (1.0)",
          gsample["downKBs"] == 1.0)
    with open(agent.LOG_PATH, "r", encoding="utf-8") as f:
        check("gap logged with the measured seconds", "gap of 46s" in f.read())

    # ---- 8. amendment 3: per-device counter resets null the field ----
    rdir2 = tempfile.mkdtemp(prefix="pulse_hist_reset_", dir=_tmpdir)
    _install_feeds()
    agent._cpu_times = _feed([(100.0, 1000.0), (150.0, 2000.0),
                              (200.0, 3000.0), (250.0, 4000.0)])
    agent._net_counters_by_dev = _feed([
        {"eth0": (0, 500)},                              # baseline
        {"eth0": (15360, 500), "eth1": (2048, 0)},       # eth1 NEW
        {"eth0": (5000, 15860), "eth1": (4096, 0)},      # eth0 rx BACKWARDS
        {"eth0": (20000, 15860), "eth1": (4096, 0)},     # re-baselined
    ])
    agent._disk_counters_by_dev = _feed([
        {"sda": (0, 0)}, {"sda": (1000000, 0)},
        {"sda": (2000000, 0)}, {"sda": (3000000, 0)}])
    rclock = _Clock(G1 + 1.0, 1000.0)
    rrec2 = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                  "test-agent-id", directory=rdir2,
                                  wall=rclock.wall, mono=rclock.mono)
    rrec2._gpu_snapshot = lambda: None
    check("reset: baseline", rrec2._collect_light() is None)
    rclock.set(G2 + 0.5, 1015.0)
    s = rrec2._collect_light()
    check("reset: new device excluded, established device counted",
          s is not None and s["downKBs"] == 1.0 and s["upKBs"] == 0.0)
    rclock.set(G3 + 0.5, 1030.0)
    s = rrec2._collect_light()
    check("reset: backwards rx nulls downKBs (never clamps to 0)",
          s is not None and s["downKBs"] is None and s["upKBs"] == 1.0)
    rclock.set(G4 + 0.5, 1045.0)
    s = rrec2._collect_light()
    check("reset: re-baselined next window computes again",
          s is not None and s["downKBs"] == 1.0)

    # ---- 9. amendment 4: NaN/inf never reach the wire ----
    ndir = tempfile.mkdtemp(prefix="pulse_hist_nan_", dir=_tmpdir)
    _install_feeds()
    agent._mem_counters = lambda: (float("nan"), 8_000_000_000)
    nclock = _Clock(G1 + 1.0, 1000.0)
    nrec = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                 "test-agent-id", directory=ndir,
                                 wall=nclock.wall, mono=nclock.mono)
    nrec._gpu_snapshot = lambda: None
    check("nan helpers: inf/-inf -> None",
          agent._finite_or_none(float("inf")) is None
          and agent._finite_or_none(float("-inf")) is None
          and agent._round_or_none(float("nan"), 1) is None)
    check("nan: baseline", nrec._collect_light() is None)
    nclock.set(G2 + 0.5, 1015.0)
    s = nrec._collect_light()
    check("nan: memUsedGB null when the feed is NaN",
          s is not None and s["memUsedGB"] is None)
    check("nan: other fields still computed", s["cpuUsage"] == 5.0)
    with nrec._lock:
        try:
            nrec._write_sample({"t": agent._rfc3339(G2), "x": float("nan")})
            check("nan: _write_sample refuses (allow_nan=False)", False)
        except ValueError:
            check("nan: _write_sample refuses (allow_nan=False)", True)
    check("nan: refused sample never entered the deque", len(nrec.samples) == 0)

    # ---- 10. amendment 6: history.stale liveness ----
    check("stale: fresh recorder is not stale", nrec.is_stale() is False)
    nrec._last_tick_mono = nrec._mono() - 46.0
    check("stale: older than 3 x interval -> True", nrec.is_stale() is True)
    offrec = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": False}, "x")
    check("stale: disabled recorder never stale", offrec.is_stale() is False)

    # ---- 11. amendment 11: cursor round-trip across a restart ----
    sdir = tempfile.mkdtemp(prefix="pulse_hist_restart_", dir=_tmpdir)
    _install_feeds()
    sbase = int(time.time()) // 15 * 15 - 45
    sclock = _Clock(float(sbase + 1), 1000.0)
    srec1 = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                  "test-agent-id", directory=sdir,
                                  wall=sclock.wall, mono=sclock.mono)
    srec1._gpu_snapshot = lambda: None
    written = []
    check("restart: baseline", srec1._collect_light() is None)
    for i in range(1, 4):
        sclock.set(sbase + 15.0 * i + 0.5, 1000.0 + 15.0 * i)
        with srec1._lock:
            smp = srec1._collect_light()
            if smp is not None:
                srec1._write_sample(smp)
                written.append(smp)
    check("restart: three samples persisted", len(written) == 3)
    # "restart": a fresh recorder over the same dir loads the samples back
    srec2 = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                  "test-agent-id", directory=sdir,
                                  wall=sclock.wall, mono=sclock.mono)
    srec2._load_existing()
    check("restart: samples reloaded from JSONL", len(srec2.samples) == 3)
    code, p1 = agent._history_response(srec1, "pc", "limit=1")
    check("restart: page 1 carries the cursor",
          code == 200 and len(p1["samples"]) == 1 and p1["nextCursor"])
    code, p2 = agent._history_response(srec2, "pc", f"cursor={p1['nextCursor']}")
    check("restart: cursor from the OLD instance continues on the NEW one",
          code == 200 and len(p2["samples"]) == 2
          and p2["samples"][0]["t"] == written[1]["t"])

    # ---- 12. amendment 5: concurrent reads during append never explode ----
    cdir = tempfile.mkdtemp(prefix="pulse_hist_conc_", dir=_tmpdir)
    crec = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                 "test-agent-id", directory=cdir)
    errors = []
    stop = threading.Event()

    def _append_loop():
        try:
            i = 0
            base_t = int(time.time()) // 15 * 15
            while not stop.is_set() and i < 300:
                with crec._lock:
                    crec._write_sample({"t": agent._rfc3339(base_t + 15 * i),
                                        "i": i})
                i += 1
        except Exception as e:
            errors.append(repr(e))

    def _read_loop():
        while not stop.is_set():
            try:
                code, _payload = agent._history_response(crec, "pc", "")
                if code != 200:
                    errors.append(code)
                    return
            except Exception as e:
                errors.append(repr(e))
                return

    threads = [threading.Thread(target=_append_loop)]
    threads += [threading.Thread(target=_read_loop) for _ in range(3)]
    for t in threads:
        t.start()
    threads[0].join(timeout=30)
    stop.set()
    for t in threads[1:]:
        t.join(timeout=5)
    check("concurrent: 300 appends, 3 readers, zero errors",
          not errors and len(crec.samples) == 300)

    # ---- 4b. round-7 pointer 3: dropped lines are REPAIRED out of the
    # file, so a later load cannot lose the real samples behind them ----
    rep_dir = tempfile.mkdtemp(prefix="pulse_hist_repair_", dir=_tmpdir)
    rep_now = int(time.time()) // 15 * 15
    rep_day = time.strftime("%Y%m%d", time.gmtime(rep_now))
    rep_path = os.path.join(rep_dir, f"history-{rep_day}.jsonl")
    real1 = {"t": agent._rfc3339(rep_now - 3600), "x": 1}
    fut = {"t": agent._rfc3339(rep_now + 7200), "x": 99}   # > now+1h: dropped
    real2 = {"t": agent._rfc3339(rep_now - 1800), "x": 2}
    with open(rep_path, "w", encoding="utf-8") as f:
        for s in (real1, fut, real2):  # file order: real, future, real
            f.write(json.dumps(s) + "\n")
    rrec = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                 "test-agent-id", directory=rep_dir)
    rrec._load_existing()
    check("repair: future line dropped from memory",
          [s["x"] for s in rrec.samples] == [1, 2])
    with open(rep_path, "r", encoding="utf-8") as f:
        rlines = [json.loads(l) for l in f if l.endswith("\n")]
    check("repair: file rewritten without the future line",
          len(rlines) == 2 and [s["x"] for s in rlines] == [1, 2])
    with open(agent.LOG_PATH, "r", encoding="utf-8") as f:
        check("repair: logged", "repaired" in f.read())
    rrec2 = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                  "test-agent-id", directory=rep_dir)
    rrec2._load_existing()
    check("repair: reload loses nothing",
          [s["x"] for s in rrec2.samples] == [1, 2])

    # ---- 4c. round-7 pointer 3 (related LOW): out-of-order lines sort
    # in memory AND the file is rewritten in t order ----
    oo_dir = tempfile.mkdtemp(prefix="pulse_hist_oo_", dir=_tmpdir)
    oo_path = os.path.join(oo_dir, f"history-{rep_day}.jsonl")
    late = {"t": agent._rfc3339(rep_now - 900), "x": 3}
    early = {"t": agent._rfc3339(rep_now - 2700), "x": 4}
    with open(oo_path, "w", encoding="utf-8") as f:
        f.write(json.dumps(late) + "\n" + json.dumps(early) + "\n")
    orec = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                 "test-agent-id", directory=oo_dir)
    orec._load_existing()
    check("out-of-order: both samples kept, sorted in memory",
          [s["x"] for s in orec.samples] == [4, 3])
    with open(oo_path, "r", encoding="utf-8") as f:
        olines = [json.loads(l) for l in f if l.endswith("\n")]
    check("out-of-order: file rewritten in t order",
          [s["x"] for s in olines] == [4, 3])

    # ---- 7b. round-7 pointer 2: WALL jump with a still-monotonic clock
    # (CLOCK_MONOTONIC stops during a real Linux suspend, so the mono gap
    # guard cannot see it — the wall-grid jump must) ----
    _install_feeds()
    wj_dir = tempfile.mkdtemp(prefix="pulse_hist_walljump_", dir=_tmpdir)
    wj_clock = _Clock(G1 + 1.0, 1000.0)
    wj_rec = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                   "test-agent-id", directory=wj_dir,
                                   wall=wj_clock.wall, mono=wj_clock.mono)
    wj_rec._gpu_snapshot = lambda: None
    check("walljump: baseline tick", wj_rec._collect_light() is None)
    wj_clock.set(G1 + 6 * 3600 + 15.0, 1015.0)  # wall +6 h, mono only +15 s
    check("wall jump > 2 intervals writes nothing",
          wj_rec._collect_light() is None)
    check("wall jump wrote no sample", len(wj_rec.samples) == 0)
    wj_clock.set(G1 + 6 * 3600 + 30.0, 1030.0)  # normal 15 s step after
    wj_sample = wj_rec._collect_light()
    check("tick after the wall jump writes (re-baselined)",
          wj_sample is not None
          and agent._parse_rfc3339(wj_sample["t"]) == G1 + 6 * 3600 + 30)
    with open(agent.LOG_PATH, "r", encoding="utf-8") as f:
        check("wall jump logged", "wall-clock jump" in f.read())

    # ---- 7c. round-7 pointer 7: a backwards-clock episode logs ONCE ----
    open(agent.LOG_PATH, "w", encoding="utf-8").close()  # isolate the count
    _install_feeds()
    bh_dir = tempfile.mkdtemp(prefix="pulse_hist_behind_", dir=_tmpdir)
    bh_clock = _Clock(G1 + 1.0, 1000.0)
    bh_rec = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                   "test-agent-id", directory=bh_dir,
                                   wall=bh_clock.wall, mono=bh_clock.mono)
    bh_rec._gpu_snapshot = lambda: None
    check("behind: baseline", bh_rec._collect_light() is None)
    bh_clock.set(G2 + 0.5, 1015.0)
    bh_s1 = bh_rec._collect_light()
    check("behind: normal tick writes", bh_s1 is not None)
    bh_clock.set(G2 - 3600.0, 1030.0)  # clock steps 1 h BACK, below _last_t
    check("behind: rewind tick skipped", bh_rec._collect_light() is None)
    bh_clock.set(G2 - 3585.0, 1045.0)  # still behind -> second skip
    check("behind: still behind -> skipped", bh_rec._collect_light() is None)
    with open(agent.LOG_PATH, "r", encoding="utf-8") as f:
        check("behind: logged exactly once per episode",
              f.read().count("clock behind last sample") == 1)

    # ---- 10b. round-7 pointer 4: failing ticks must age the recorder
    # into stale — liveness stamps only on a COMPLETED tick ----
    st_dir = tempfile.mkdtemp(prefix="pulse_hist_stale2_", dir=_tmpdir)
    st_clock = _Clock(time.time(), 1000.0)
    st_rec = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                   "test-agent-id", directory=st_dir,
                                   wall=st_clock.wall, mono=st_clock.mono)

    def _boom():
        raise RuntimeError("tick exploded")

    st_rec._collect_light = _boom
    check("stale2: fresh recorder not stale", st_rec.is_stale() is False)
    check("stale2: failing tick returns False", st_rec._tick_once() is False)
    st_clock.set(time.time(), 1000.0 + 3 * agent.HISTORY_INTERVAL + 1)
    check("stale2: failing ticks age past 3x interval -> stale",
          st_rec.is_stale() is True)
    st_rec._collect_light = lambda: None
    check("stale2: completed tick re-stamps (a skip counts as alive)",
          st_rec._tick_once() is True and st_rec.is_stale() is False)

    # ---- 14. run() driver (round-8 BLOCKER regression test) ----
    # run() must tick once per grid boundary, never before the first
    # boundary, and exit within one slice past the stop limit. The r7
    # wait-loop bug recomputed the target from the fresh `now` every
    # pass, crossed boundaries, and NEVER ticked (the recorder wrote
    # nothing — live agent went stale:true).
    class _FakeStop:
        """Event stand-in whose wait() advances the injected clocks."""
        def __init__(self, clock, limit):
            self._clock = clock
            self._limit = limit
            self.slices = 0
            self._flag = False
        def is_set(self):
            return self._flag
        def set(self):
            self._flag = True
        def wait(self, t):
            self.slices += 1
            if self.slices > self._limit:
                self._flag = True
                return True
            self._clock.set(self._clock.wall() + t, self._clock.mono() + t)
            return False

    r14_clock = _Clock(G1 + 1.0, 1000.0)
    r14_dir = tempfile.mkdtemp(prefix="pulse_hist_rundriver_", dir=_tmpdir)
    r14_rec = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                    "test-agent-id", directory=r14_dir,
                                    wall=r14_clock.wall, mono=r14_clock.mono)
    r14_rec._stopped = _FakeStop(r14_clock, 60)
    r14_n = [0]
    def _r14_canned():
        # Isolates the LOOP mechanics: a sample at every boundary tick
        # (baseline semantics are pinned by sections 1-3 with the real
        # _collect_light).
        r14_n[0] += 1
        return {"t": agent._rfc3339(int(r14_rec._wall() // 15) * 15),
                "x": r14_n[0]}
    r14_rec._collect_light = _r14_canned
    r14_rec.run()  # synchronous: the fake wait advances the clocks
    r14_ts = [agent._parse_rfc3339(s["t"]) for s in r14_rec.samples]
    check("run14: stop exits within one slice past the limit",
          r14_rec._stopped.slices <= 62)
    check("run14: many ticks happened (the r7 bug wrote ZERO)",
          len(r14_rec.samples) >= 10)
    check("run14: nothing at or before the start wall",
          r14_ts and all(t > G1 + 1.0 for t in r14_ts))
    check("run14: first sample at the FIRST boundary (canned collect has "
          "no baseline phase)", r14_ts and r14_ts[0] == G1 + 15)
    check("run14: timestamps strictly increasing",
          all(b > a for a, b in zip(r14_ts, r14_ts[1:])))
    check("run14: every timestamp on the 15 s grid",
          all(t % 15 == 0 for t in r14_ts))
    check("run14: last sample within the final wall",
          r14_ts[-1] <= r14_clock.wall())
    check("run14: completed ticks keep liveness fresh",
          r14_rec.is_stale() is False)
    r14_files = [f for f in os.listdir(r14_dir) if f.endswith(".jsonl")]
    check("run14: exactly one day file", len(r14_files) == 1)
    with open(os.path.join(r14_dir, r14_files[0]), "r",
              encoding="utf-8") as f:
        r14_lines = [json.loads(l) for l in f if l.endswith("\n")]
    check("run14: file lines == deque samples",
          len(r14_lines) == len(r14_rec.samples))

    # ---- 7b2. wall-jump edge cases (extends 7b) ----
    # (a) backwards 1 h, then forwards again: the rewind path
    #     re-baselines and the NEXT tick writes from there.
    _install_feeds()
    wja_dir = tempfile.mkdtemp(prefix="pulse_hist_wja_", dir=_tmpdir)
    wja_clock = _Clock(G1 + 1.0, 1000.0)
    wja_rec = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                    "test-agent-id", directory=wja_dir,
                                    wall=wja_clock.wall, mono=wja_clock.mono)
    wja_rec._gpu_snapshot = lambda: None
    check("7b2a: baseline tick", wja_rec._collect_light() is None)
    wja_clock.set(G1 - 3585.0, 1015.0)  # 1 h BACK
    check("7b2a: rewind tick skipped", wja_rec._collect_light() is None)
    wja_clock.set(G1 - 3570.0, 1030.0)  # forward again (+15 s step)
    wja_s = wja_rec._collect_light()
    check("7b2a: tick after the rewind writes",
          wja_s is not None
          and agent._parse_rfc3339(wja_s["t"]) == G1 - 3570)

    # (b) exactly +30 s forward (== 2 intervals) must NOT skip, and the
    #     rates divide by the MEASURED mono 30 s.
    _install_feeds()
    wjb_dir = tempfile.mkdtemp(prefix="pulse_hist_wjb_", dir=_tmpdir)
    wjb_clock = _Clock(G1 + 1.0, 1000.0)
    wjb_rec = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                    "test-agent-id", directory=wjb_dir,
                                    wall=wjb_clock.wall, mono=wjb_clock.mono)
    wjb_rec._gpu_snapshot = lambda: None
    check("7b2b: baseline tick", wjb_rec._collect_light() is None)
    wjb_clock.set(G1 + 30.5, 1030.0)  # grid jump exactly 30
    wjb_s = wjb_rec._collect_light()
    check("7b2b: a 2-interval wall jump writes (guard is > 2)",
          wjb_s is not None and agent._parse_rfc3339(wjb_s["t"]) == G1 + 30)
    check("7b2b: rates divide by measured mono 30 s (15360 B / 30 s)",
          wjb_s is not None and wjb_s["downKBs"] == 0.5)

    # (c) +45 s... actually +60 s forward (> 2 intervals) skips and
    #     re-baselines; the next normal tick writes.
    _install_feeds()
    wjc_dir = tempfile.mkdtemp(prefix="pulse_hist_wjc_", dir=_tmpdir)
    wjc_clock = _Clock(G1 + 1.0, 1000.0)
    wjc_rec = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                    "test-agent-id", directory=wjc_dir,
                                    wall=wjc_clock.wall, mono=wjc_clock.mono)
    wjc_rec._gpu_snapshot = lambda: None
    check("7b2c: baseline tick", wjc_rec._collect_light() is None)
    wjc_clock.set(G1 + 60.0, 1045.0)  # grid jump 60 > 30 -> skip
    check("7b2c: 4-interval wall jump writes nothing",
          wjc_rec._collect_light() is None)
    check("7b2c: nothing recorded", len(wjc_rec.samples) == 0)
    wjc_clock.set(G1 + 75.0, 1060.0)
    wjc_s = wjc_rec._collect_light()
    check("7b2c: tick after the jump writes (re-baselined)",
          wjc_s is not None and agent._parse_rfc3339(wjc_s["t"]) == G1 + 75)

    # ---- 4d. load-repair edge cases (round-8) ----
    # (a) torn tail is repaired away and the NEXT append lands cleanly
    #     (the old merge-into-torn-tail bug lost the following sample).
    rda_dir = tempfile.mkdtemp(prefix="pulse_hist_4da_", dir=_tmpdir)
    rda_day = time.strftime("%Y%m%d", time.gmtime(rep_now))
    rda_path = os.path.join(rda_dir, f"history-{rda_day}.jsonl")
    with open(rda_path, "w", encoding="utf-8") as f:
        f.write(json.dumps({"t": agent._rfc3339(rep_now - 45), "x": 1}) + "\n")
        f.write('{"t": "' + agent._rfc3339(rep_now - 30) + '", "x": 2')  # torn
    rda_rec = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                    "test-agent-id", directory=rda_dir)
    rda_rec._load_existing()
    check("4da: torn tail dropped from memory",
          [s["x"] for s in rda_rec.samples] == [1])
    with open(rda_path, "r", encoding="utf-8") as f:
        check("4da: torn tail repaired out of the file",
              [json.loads(l)["x"] for l in f if l.endswith("\n")] == [1])
    rda_rec._write_sample({"t": agent._rfc3339(rep_now - 15), "x": 3})
    with open(rda_path, "r", encoding="utf-8") as f:
        rda_lines = [json.loads(l) for l in f if l.endswith("\n")]
    check("4da: append after repair lands cleanly (no merge)",
          [s["x"] for s in rda_lines] == [1, 3])
    rda_rec2 = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                     "test-agent-id", directory=rda_dir)
    rda_rec2._load_existing()
    check("4da: reload sees both samples",
          [s["x"] for s in rda_rec2.samples] == [1, 3])

    # (b) expired-line drops do NOT trigger a rewrite (round-8 LOW: a
    #     straddling day file was rewritten on every startup).
    rdb_dir = tempfile.mkdtemp(prefix="pulse_hist_4db_", dir=_tmpdir)
    rdb_path = os.path.join(rdb_dir, f"history-{rda_day}.jsonl")
    rdb_text = (json.dumps({"t": agent._rfc3339(rep_now - 50 * 3600), "x": 9})
                + "\n"
                + json.dumps({"t": agent._rfc3339(rep_now - 30), "x": 8})
                + "\n")
    with open(rdb_path, "w", encoding="utf-8") as f:
        f.write(rdb_text)
    rdb_rec = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                    "test-agent-id", directory=rdb_dir)
    rdb_rec._load_existing()
    check("4db: expired line filtered from memory",
          [s["x"] for s in rdb_rec.samples] == [8])
    with open(rdb_path, "r", encoding="utf-8") as f:
        check("4db: expired-only drops do NOT rewrite the file "
              "(byte-identical)", f.read() == rdb_text)

    # (c) a NaN token is rejected at parse (parse_constant) and repaired
    #     away — it can never poison the deque or abort a repair.
    rdc_dir = tempfile.mkdtemp(prefix="pulse_hist_4dc_", dir=_tmpdir)
    rdc_path = os.path.join(rdc_dir, f"history-{rda_day}.jsonl")
    with open(rdc_path, "w", encoding="utf-8") as f:
        f.write('{"t": "' + agent._rfc3339(rep_now - 30) + '", "x": NaN}\n')
    rdc_rec = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                    "test-agent-id", directory=rdc_dir)
    rdc_rec._load_existing()
    check("4dc: NaN line rejected (never reaches the deque)",
          len(rdc_rec.samples) == 0)
    with open(rdc_path, "r", encoding="utf-8") as f:
        check("4dc: NaN line repaired out of the file", f.read() == "")

    # (d) a failed repair is survived: the good sample still loads and
    #     the log explains why the file kept its bad line.
    rdd_dir = tempfile.mkdtemp(prefix="pulse_hist_4dd_", dir=_tmpdir)
    rdd_path = os.path.join(rdd_dir, f"history-{rda_day}.jsonl")
    with open(rdd_path, "w", encoding="utf-8") as f:
        f.write(json.dumps({"t": agent._rfc3339(rep_now - 60), "x": 1}) + "\n")
        f.write(json.dumps({"t": agent._rfc3339(rep_now + 7200), "x": 2})
                + "\n")  # beyond the now+1h horizon: future
    os.makedirs(rdd_path + ".tmp")  # blocks the rewrite (IsADirectoryError)
    rdd_rec = agent.HistoryRecorder(_FakeSampler(), {"historyEnabled": True},
                                    "test-agent-id", directory=rdd_dir)
    rdd_rec._load_existing()
    check("4dd: good sample loads despite the failed repair",
          [s["x"] for s in rdd_rec.samples] == [1])
    with open(agent.LOG_PATH, "r", encoding="utf-8") as f:
        check("4dd: repair failure logged", "could not repair" in f.read())
    os.rmdir(rdd_path + ".tmp")

    # Empty query params -> 400 (keep_blank_values=True)
    for empty_q in ("since=", "limit=", "cursor="):
        c_empty, p_empty = agent._history_response(rrec, "pc", empty_q)
        check(f"empty {empty_q} -> 400",
              c_empty == 400 and "error" in p_empty)

    # _parse_rfc3339 strictness + single-digit fractional seconds
    check("_parse_rfc3339 accepts 1-digit fractional",
          agent._parse_rfc3339("2026-12-16T17:45:15.5Z")
          == agent._parse_rfc3339("2026-12-16T17:45:15Z") + 0.5)
    check("_parse_rfc3339 rejects empty/bad/non-Z",
          agent._parse_rfc3339("") is None
          and agent._parse_rfc3339("2026-12-16 17:45:15Z") is None
          and agent._parse_rfc3339("2026-12-16T17:45:15+00:00") is None)

    print(f"ALL HISTORY TESTS DONE ({PASS} checks)")
finally:
    _restore()