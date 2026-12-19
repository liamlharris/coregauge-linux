"""Supervisor regression tests for supervise_agent.py.

Covers the crash-recovery + graceful-stop behavior that keeps the agent alive
unattended. Two parts:

  STOP-PATH (fast, always runs) - drives the real supervisor code with
  signal/port/Popen stubbed, in-process:
    A. stop while an agent child is running -> the child must be terminated
       and main() must return (this is the handle_stop path; a missing
       `global child` in main() makes handle_stop read None and hang).
    B. graceful stop while in standby (no child ever spawned) -> main() must
       return cleanly (no UnboundLocalError in the final cleanup).

  RESTART-CHAIN (slow ~22s, run with --restart) - launches the REAL supervisor
  in a temp dir against a FAKE agent that crashes every ~1.2s; asserts it is
  relaunched with increasing (exponential) backoff. Never touches the live
  agent on :8770 (temp config uses :38778, which nothing serves).

Run:  python test_supervisor.py            # stop-path only (fast)
      python test_supervisor.py --restart  # + restart-chain (slow)
Exit 0 = all selected tests pass.
"""
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import signal

HERE = os.path.dirname(os.path.abspath(__file__))
SUP = os.path.join(HERE, "supervise_agent.py")

FAKE_UPTIME = 1.2
RESTART_WINDOW = 22.0

FAKE_AGENT = (
    "import os, time\n"
    "HERE = os.path.dirname(os.path.abspath(__file__))\n"
    "with open(os.path.join(HERE, 'fake_runs.log'), 'a') as f:\n"
    "    f.write('RUN %.3f\\n' % time.time())\n"
    "time.sleep(" + repr(FAKE_UPTIME) + ")\n"
    "os._exit(1)\n"
)


# ---------------------------------------------------------------- stop-path
def _load_sup():
    tmp = tempfile.mkdtemp(prefix="pulssup")
    dst = os.path.join(tmp, "supervise_agent.py")
    shutil.copy(SUP, dst)
    open(os.path.join(tmp, "config.json"), "w").write('{"port": 38777, "token": "t"}')
    spec = importlib.util.spec_from_file_location("pulse_sup_test_mod", dst)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, tmp


class _FakeChild:
    def __init__(self):
        self.created = threading.Event()
        self.terminated = False
        self._ev = threading.Event()
        self.pid = 424242

    def wait(self, timeout=None):
        self._ev.wait(timeout if timeout else 10)
        return 0

    def poll(self):
        return None if not self.terminated else 0

    def kill(self):
        self.terminated = True
        self._ev.set()

    def terminate(self):
        self.terminated = True
        self._ev.set()


class _SignalShim:
    SIGTERM = 15
    SIGINT = 2
    SIGBREAK = 23

    @staticmethod
    def signal(*a, **k):
        pass


class _SubprocessShim:
    def __init__(self, fake):
        self._fake = fake

    def Popen(self, *a, **k):
        return self._fake


def _run_main_isolated(mod, port_serving_ret, call_stop_after):
    # Replace the module-level refs with shims so the REAL signal/subprocess
    # modules are never mutated. (An earlier version patched subprocess.Popen
    # globally, which broke subprocess.run used later by the restart test.)
    mod.signal = _SignalShim()
    mod.port_serving = lambda port: port_serving_ret
    fake = _FakeChild()
    mod.subprocess = _SubprocessShim(fake)
    err = {}

    def target():
        try:
            mod.main()
        except BaseException as e:  # noqa
            err["e"] = e

    th = threading.Thread(target=target, daemon=True)
    th.start()
    if port_serving_ret is False:
        fake.created.wait(timeout=3)
    time.sleep(call_stop_after)
    mod.handle_stop(0, None)                       # simulate SIGTERM/SIGINT
    return th, fake, err


def run_stop_tests():
    results = []

    # Test A: stop while a child is running
    mod, tmp = _load_sup()
    th, fake, err = _run_main_isolated(mod, port_serving_ret=False, call_stop_after=0.4)
    th.join(timeout=4)
    okA = fake.terminated and not th.is_alive() and "e" not in err
    results.append(("A stop-while-running terminates child + clean exit", okA,
                    "terminated=%s returned=%s exc=%s" % (
                        fake.terminated, not th.is_alive(),
                        repr(err.get("e")) if "e" in err else None)))
    shutil.rmtree(tmp, ignore_errors=True)

    # Test B: stop while in standby (never spawned)
    mod2, tmp2 = _load_sup()
    th2, _fake2, err2 = _run_main_isolated(mod2, port_serving_ret=True, call_stop_after=0.6)
    th2.join(timeout=4)
    okB = not th2.is_alive() and "e" not in err2
    results.append(("B standby stop exits cleanly (no UnboundLocalError)", okB,
                    "returned=%s exc=%s" % (not th2.is_alive(),
                                            repr(err2.get("e")) if "e" in err2 else None)))
    shutil.rmtree(tmp2, ignore_errors=True)

    # Test C: supervisor.log rotates at LOG_MAX_BYTES -> supervisor.log.1
    mod3, tmp3 = _load_sup()
    try:
        mod3.LOG_MAX_BYTES = 200
        with open(mod3.SUP_LOG, "w", encoding="utf-8") as f:
            f.write("x" * 250 + "\n")
        mod3.log("rotated-line")
        bak = mod3.SUP_LOG + ".1"
        ok_rot = (os.path.exists(bak)
                  and "xxxxx" in open(bak, encoding="utf-8").read()
                  and "rotated-line" in open(mod3.SUP_LOG, encoding="utf-8").read()
                  and "xxxxx" not in open(mod3.SUP_LOG, encoding="utf-8").read())
        results.append(("supervisor.log rotates at LOG_MAX_BYTES", ok_rot,
                        f"bak_exists={os.path.exists(bak)}"))
    finally:
        shutil.rmtree(tmp3, ignore_errors=True)
    return results


# ---------------------------------------------------------------- restart-chain
def run_restart_test():
    tmp = tempfile.mkdtemp(prefix="pulssup_restart")
    sup_pid = None
    try:
        shutil.copy(SUP, os.path.join(tmp, "supervise_agent.py"))
        open(os.path.join(tmp, "agent.py"), "w").write(FAKE_AGENT)
        open(os.path.join(tmp, "config.json"), "w").write('{"port": 38778, "token": "t"}')
        sup = subprocess.Popen([sys.executable, os.path.join(tmp, "supervise_agent.py")],
                               cwd=tmp)
        sup_pid = sup.pid
        time.sleep(RESTART_WINDOW)
    finally:
        if sup_pid is not None:
            if os.name == "nt":
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(sup_pid)],
                               capture_output=True)
            else:
                # POSIX: SIGTERM is handled by the supervisor (it terminates
                # its agent child); SIGKILL only if it does not exit. The
                # fake agent self-exits after FAKE_UPTIME anyway, so an
                # orphaned child is harmless even if the kill misses.
                try:
                    os.kill(sup_pid, signal.SIGTERM)
                    sup.wait(timeout=5)
                except Exception:
                    try:
                        os.kill(sup_pid, signal.SIGKILL)
                    except OSError:
                        pass

    starts = []
    path = os.path.join(tmp, "fake_runs.log")
    if os.path.exists(path):
        with open(path) as f:
            for line in f:
                if line.startswith("RUN "):
                    starts.append(float(line.split()[1]))
    intervals = [round(starts[i + 1] - starts[i], 2) for i in range(len(starts) - 1)]
    shutil.rmtree(tmp, ignore_errors=True)
    # backoff is exponential: each interval grows by the previous backoff step
    ok = (len(starts) >= 3 and len(intervals) >= 2
          and intervals[1] > intervals[0])
    detail = "starts=%d intervals=%s" % (len(starts), intervals)
    return [("C crash -> restart with increasing backoff", ok, detail)]


def main():
    all_results = run_stop_tests()
    if "--restart" in sys.argv:
        all_results += run_restart_test()
    failed = 0
    for name, ok, detail in all_results:
        print("  %s  %s\n        %s" % ("PASS" if ok else "FAIL", name, detail))
        if not ok:
            failed += 1
    print("RESULT: %d passed, %d failed" % (len(all_results) - failed, failed))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()