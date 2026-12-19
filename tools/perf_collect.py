#!/usr/bin/env python3
"""perf_collect.py — measure Linux agent _collect() cost + component breakdown.

Usage: python3 tools/perf_collect.py [iterations] [sleep_s]
Runs a Sampler in-process (no HTTP, no thread), forces live mode so GPU
and per-process stats are polled, and prints per-collect timing plus a
component breakdown on the final iteration.
"""
import importlib.util
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.join(os.path.dirname(HERE), "agent.py")


def load_sampler_module():
    spec = importlib.util.spec_from_file_location("agent", AGENT)
    assert spec is not None and spec.loader is not None, "cannot load agent.py"
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def main():
    iters = int(sys.argv[1]) if len(sys.argv) > 1 else 6
    gap = float(sys.argv[2]) if len(sys.argv) > 2 else 1.0
    m = load_sampler_module()
    s = m.Sampler({"sampleIntervalSeconds": 1.0, "processListCap": 100,
                   "topPerMetric": 60})
    s._last_activity = time.time()  # live mode -> full poll each collect

    total_ms = []
    for i in range(iters):
        t0 = time.perf_counter()
        snap = s._collect()
        dt = (time.perf_counter() - t0) * 1000
        total_ms.append(dt)
        gpu = "yes" if snap["gpu"] else "null"
        print("collect %2d: %7.1f ms   procs=%3d   gpu=%s"
              % (i + 1, dt, len(snap["processes"]), gpu))
        if i < iters - 1:
            time.sleep(gap)

    # Component breakdown: time each collector once more, GPU cache cleared
    # so subprocess costs are visible.
    s._last_gpu_poll = 0.0
    s._last_gpu_proc_poll = 0.0
    comp = [
        ("cpu_times", lambda: m._cpu_times()),
        ("cpu_clock_mhz", lambda: m._cpu_clock_mhz()),
        ("mem_counters", lambda: m._mem_counters()),
        ("net_counters", lambda: m._net_counters()),
        ("disk_counters", lambda: m._disk_counters()),
        ("disk_usage", lambda: m._disk_usage()),
        ("cpu_temperature", lambda: m._cpu_temperature()),
        ("uptime", lambda: m._uptime_seconds()),
    ]
    print("\ncomponent costs (single call each):")
    for name, fn in comp:
        t0 = time.perf_counter()
        fn()
        print("  %-16s %7.2f ms" % (name, (time.perf_counter() - t0) * 1000))
    t0 = time.perf_counter()
    s._poll_gpu(time.time())
    print("  %-16s %7.2f ms  (nvidia-smi query)" % ("poll_gpu", (time.perf_counter() - t0) * 1000))
    t0 = time.perf_counter()
    s._gpu_process_stats()
    print("  %-16s %7.2f ms  (compute-apps + pmon)" % ("gpu_proc_stats", (time.perf_counter() - t0) * 1000))
    t0 = time.perf_counter()
    s._collect_processes()
    print("  %-16s %7.2f ms  (proc scan, cached gpu maps)" % ("collect_processes", (time.perf_counter() - t0) * 1000))

    body = sorted(total_ms)[len(total_ms) // 2]
    print("\ncollect: min=%.1f med=%.1f max=%.1f ms (n=%d)"
          % (min(total_ms), body, max(total_ms), len(total_ms)))


if __name__ == "__main__":
    main()