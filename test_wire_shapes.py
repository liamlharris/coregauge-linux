"""Wire-shape contract battery — the exact JSON the Swift app draft decodes.

test_conformance.py covers happy paths + framing; test_kill_edge.py covers
validation/routing seams. THIS battery pins the SHAPE of every response body
the app-side Codable models consume (PulseNetworkClient_DRAFT.swift), so an
agent-side change can never silently break the app draft again. It exists
because the 2026-12-12 live reconcile against the running agent found two
real draft decode bugs:

  * kill success `killed` carries ONLY {pid, name} — a draft that decoded a
    full ProcessDTO would fail to decode EVERY successful kill;
  * /power answers HTTP 200 for BOTH outcomes, and the ok:false shape
    (cancel with nothing pending -> rc 1116 + detail) has NO delaySeconds —
    a strict model would throw .decoding on a harmless cancel.

Every check mirrors a field of the draft DTOs: SnapshotDTO, CPUDTO, GPUDTO,
MemoryDTO, DiskDTO, NetworkDTO, ProcessDTO, KillResp/Killed, PowerResponse,
AgentErrorDTO, HealthResp. Key sets are pinned STRICTLY (exact set equality):
an agent adding or renaming a field must fail here and force a draft update.

Not testable here (would require scheduling a real shutdown — never done by
tests): the power ok:true shape {ok, action, delaySeconds}. Pinned by code
reading of agent.py _power: cancel-success sends delaySeconds 0.

Runs on its OWN test instance (port 8875, test-only token, enableKill+
enablePower ON) in a temp dir — the deployed agent on :8770 is never
touched. The only real processes killed are dummies this test spawned
itself. Power uses the harmless "cancel" action only — never shutdown or
restart.

Usage:  python test_wire_shapes.py [--agent PATH]
        --agent defaults to agent.py next to this file; pass a mutated copy
        for red/green mutation verification.
"""
import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

import testkit

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 8875
AUTH_VALUE = "test-only-token-8875-do-not-use"
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

PASS = FAIL = 0


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print("PASS  %s" % name)
    else:
        FAIL += 1
        print("FAIL  %s  %s" % (name, detail))


def is_num(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def t_name(x):
    return "null" if x is None else type(x).__name__


def req(path, auth_val, body=None, timeout=5):
    """Returns (status, parsed-JSON-or-raw-text). auth_val None = no header."""
    url = "http://127.0.0.1:%d%s" % (PORT, path)
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(
        url, data=data,
        method="POST" if body is not None else "GET",
        headers={**({"Content-Type": "application/json"} if body is not None else {}),
                 **({"X-Pulse-Token": auth_val} if auth_val is not None else {})})
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            raw = resp.read().decode()
            return resp.status, json.loads(raw)
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        e.close()  # r23-Q6: release the error-body temp file
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw


def start_instance(agent_src):
    return testkit.start_agent(
        agent_src, PORT, AUTH_VALUE, prefix="pulse_wireshapes_",
        config={"enableKill": True, "enablePower": True},
        wait_snapshot=True)


def spawn_dummy():
    """A process we own and may kill: python sleeping 300 s."""
    return subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(300)"],
        creationflags=CREATE_NO_WINDOW,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait_gone(p, timeout=5):
    try:
        p.wait(timeout=timeout)
        return True
    except subprocess.TimeoutExpired:
        return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--agent", default=os.path.join(HERE, "agent.py"))
    args = ap.parse_args()

    tmp, proc = start_instance(args.agent)
    try:
        # ---- GET /health (no auth): HealthResp {ok, version, pcName}
        #      + additive /history advertisement (agentId always when the
        #      recorder exists; features/history only when enabled) -------
        st, h = req("/health", None)
        check("health -> 200", st == 200, st)
        check("health keys exactly {ok,version,pcName,agentId,features,history}",
              isinstance(h, dict)
              and set(h.keys()) == {"ok", "version", "pcName",
                                    "agentId", "features", "history"},
              sorted(h.keys()) if isinstance(h, dict) else h)
        check("health ok=True bool / version=int / pcName=str",
              h.get("ok") is True and is_int(h.get("version")) and isinstance(h.get("pcName"), str), h)
        check("health history advertisement typed (schema 1, 15s grid, stale)",
              isinstance(h.get("agentId"), str)
              and h.get("features") == ["history"]
              and isinstance(h.get("history"), dict)
              and h["history"].get("schema") == 1
              and h["history"].get("intervalSeconds") == 15
              and isinstance(h["history"].get("stale"), bool)
              and is_int(h.get("history", {}).get("retentionSeconds")),
              h)

        # ---- GET /snapshot: SnapshotDTO + nested DTOs ---------------------
        st, d = req("/snapshot", AUTH_VALUE)
        check("snapshot -> 200", st == 200, st)
        top = {"schema", "timestamp", "pcName", "osVersion", "uptime", "cpu", "gpu",
               "gpus", "memory", "disk", "network", "pressure", "processes"}
        # 2026-12-16 deliberate wire evolution (power-user round, PROTOCOL.md
        # "Additive expansion"): top-level `pressure` (PSI, Linux-only; the
        # Windows agent emits null), plus nested cpu.perCore / gpu.powerW /
        # gpu.throttleReasons / memory.swap asserted below. Additive only —
        # schema stays 1; Swift Codable ignores unknown keys, so the phone
        # app keeps decoding unchanged until the DTO round adds the fields.
        check("snapshot top-level keys exactly match SnapshotDTO",
              isinstance(d, dict) and set(d.keys()) == top,
              sorted(d.keys()) if isinstance(d, dict) else d)
        if isinstance(d, dict) and set(d.keys()) == top:
            check("snapshot scalars: timestamp/pcName/osVersion str, uptime num",
                  all(isinstance(d[k], str) for k in ("timestamp", "pcName", "osVersion"))
                  and is_num(d["uptime"]), d.get("uptime"))
            check("snapshot schema == 1 (shape version)", d.get("schema") == 1,
                  d.get("schema"))
            cpu = d["cpu"]
            check("cpu keys exactly {usage,temperature,clockSpeed,cores,perCore}",
                  isinstance(cpu, dict) and set(cpu.keys()) == {"usage", "temperature", "clockSpeed", "cores", "perCore"},
                  sorted(cpu.keys()) if isinstance(cpu, dict) else cpu)
            check("cpu.usage num, cpu.cores int, temperature/clockSpeed num-or-null",
                  is_num(cpu.get("usage")) and is_int(cpu.get("cores"))
                  and (cpu.get("temperature") is None or is_num(cpu["temperature"]))
                  and (cpu.get("clockSpeed") is None or is_num(cpu["clockSpeed"])), cpu)
            check("cpu.perCore null-or-list-of-num, length == cores",
                  (cpu.get("perCore") is None
                   and True) or (isinstance(cpu.get("perCore"), list)
                   and len(cpu["perCore"]) == cpu.get("cores")
                   and all(is_num(v) for v in cpu["perCore"])),
                  cpu.get("perCore"))
            gpus = d["gpus"]
            check("gpus is a list of objects",
                  isinstance(gpus, list) and all(isinstance(g, dict) for g in gpus),
                  t_name(gpus))
            check("gpu is the first of gpus, or null (GPUDTO?)",
                  d["gpu"] == (gpus[0] if gpus else None), t_name(d["gpu"]))
            for gpu in gpus:
                check("gpu keys exactly {usage,temperature,memoryUsedGB,memoryTotalGB,name,powerW,throttleReasons}",
                      set(gpu.keys()) == {"usage", "temperature", "memoryUsedGB", "memoryTotalGB", "name", "powerW", "throttleReasons"},
                      sorted(gpu.keys()))
                check("gpu numerics + temperature num-or-null + name str",
                      all(is_num(gpu.get(k)) for k in ("usage", "memoryUsedGB", "memoryTotalGB"))
                      and (gpu.get("temperature") is None or is_num(gpu["temperature"]))
                      and isinstance(gpu.get("name"), str), gpu)
                check("gpu.powerW num-or-null",
                      gpu.get("powerW") is None or is_num(gpu["powerW"]),
                      gpu.get("powerW"))
                check("gpu.throttleReasons null-or-list-of-pinned-str",
                      (gpu.get("throttleReasons") is None)
                      or (isinstance(gpu.get("throttleReasons"), list)
                          and all(isinstance(r, str) for r in gpu["throttleReasons"])),
                      gpu.get("throttleReasons"))
            mem, dsk, net = d["memory"], d["disk"], d["network"]
            check("memory keys exactly {usedGB,totalGB,swap}, usedGB/totalGB num",
                  isinstance(mem, dict) and set(mem.keys()) == {"usedGB", "totalGB", "swap"}
                  and all(is_num(mem.get(k)) for k in ("usedGB", "totalGB")), mem)
            check("memory.swap null-or-{usedGB,totalGB} nums",
                  (mem.get("swap") is None)
                  or (isinstance(mem.get("swap"), dict)
                      and set(mem["swap"].keys()) == {"usedGB", "totalGB"}
                      and all(is_num(v) for v in mem["swap"].values())),
                  mem.get("swap"))
            check("disk keys exactly {readMBs,writeMBs,usedGB,totalGB}, all num",
                  isinstance(dsk, dict) and set(dsk.keys()) == {"readMBs", "writeMBs", "usedGB", "totalGB"}
                  and all(is_num(dsk.get(k)) for k in ("readMBs", "writeMBs", "usedGB", "totalGB")), dsk)
            check("network keys exactly {downloadKBs,uploadKBs}, both num",
                  isinstance(net, dict) and set(net.keys()) == {"downloadKBs", "uploadKBs"}
                  and all(is_num(net.get(k)) for k in ("downloadKBs", "uploadKBs")), net)
            prs = d.get("pressure")
            check("pressure null-or-{cpu,io,memory} each {some,full} nums",
                  (prs is None)
                  or (isinstance(prs, dict)
                      and set(prs.keys()) == {"cpu", "io", "memory"}
                      and all(isinstance(v, dict) and set(v.keys()) == {"some", "full"}
                              and all(is_num(x) for x in v.values())
                              for v in prs.values())),
                  prs)
            ps = d["processes"]
            check("processes is list, capped at 100",
                  isinstance(ps, list) and len(ps) <= 100, "n=%s" % (len(ps) if isinstance(ps, list) else "?"))
            if isinstance(ps, list) and ps:
                # 2026-12-13 deliberate wire evolution: ProcessDTO gains
                # gpuMemoryMB + gpuUtilPercent (num-or-null; PDH GPU Process
                # Memory + GPU Engine Utilization Percentage counters).
                # Swift Codable ignores unknown keys, so the phone app keeps
                # decoding unchanged; the app draft may add the fields later.
                bad = [p for p in ps
                       if not (isinstance(p, dict) and set(p.keys()) == {"pid", "name", "cpuUsage", "memoryMB", "gpuMemoryMB", "vramMB", "gpuUtilPercent", "isSystem"}
                               and is_int(p.get("pid")) and isinstance(p.get("name"), str)
                               and is_num(p.get("cpuUsage")) and is_num(p.get("memoryMB"))
                               and (p.get("gpuMemoryMB") is None or is_num(p.get("gpuMemoryMB")))
                               and (p.get("vramMB") is None or is_num(p.get("vramMB")))
                               and (p.get("gpuUtilPercent") is None or is_num(p.get("gpuUtilPercent")))
                               and isinstance(p.get("isSystem"), bool))]
                check("every process item matches ProcessDTO exactly", not bad,
                      "offenders=%d first=%s" % (len(bad), bad[0] if bad else ""))

        # ---- POST /processes/kill success: {ok, killed:{pid,name}} --------
        dummy = spawn_dummy()
        st, k = req("/processes/kill", AUTH_VALUE, body={"pid": dummy.pid})
        check("kill(self-spawned dummy) -> 200", st == 200, st)
        check("kill body keys exactly {ok,killed}",
              isinstance(k, dict) and set(k.keys()) == {"ok", "killed"},
              sorted(k.keys()) if isinstance(k, dict) else k)
        kl = k.get("killed") if isinstance(k, dict) else None
        check("killed keys EXACTLY {pid,name} — no ProcessDTO fields (draft bug a)",
              isinstance(kl, dict) and set(kl.keys()) == {"pid", "name"},
              sorted(kl.keys()) if isinstance(kl, dict) else kl)
        check("killed.pid == dummy pid, killed.name non-empty str",
              isinstance(kl, dict) and kl.get("pid") == dummy.pid and isinstance(kl.get("name"), str) and kl["name"],
              kl)
        check("dummy actually gone", wait_gone(dummy))

        # ---- kill 404 (already gone): AgentErrorDTO {error} ---------------
        st, e = req("/processes/kill", AUTH_VALUE, body={"pid": dummy.pid})
        check("kill(gone pid) -> 404 {error:str}",
              st == 404 and isinstance(e, dict) and set(e.keys()) == {"error"} and isinstance(e.get("error"), str),
              (st, e))

        # ---- POST /power cancel (nothing pending): 200 ok:false, NO -------
        #      delaySeconds — the exact lenient-PowerResponse contract ------
        st, p = req("/power", AUTH_VALUE, body={"action": "cancel"})
        check("power cancel (nothing pending) -> HTTP 200 (draft bug b)", st == 200, st)
        check("power ok:false shape: {ok,action,returncode,detail}, NO delaySeconds",
              isinstance(p, dict) and p.get("ok") is False and p.get("action") == "cancel"
              and is_int(p.get("returncode")) and isinstance(p.get("detail"), str)
              and "delaySeconds" not in p,
              p if not isinstance(p, dict) else {kk: p[kk] for kk in p})
        st, p2 = req("/power", AUTH_VALUE, body={"action": "cancel"})
        check("power cancel idempotent: second call same lenient shape @200",
              st == 200 and isinstance(p2, dict) and p2.get("ok") is False
              and "delaySeconds" not in p2, (st, p2))

        # ---- power invalid action: 400 {error} ----------------------------
        st, e = req("/power", AUTH_VALUE, body={"action": "hibernate"})
        check("power(bad action) -> 400 {error:str}",
              st == 400 and isinstance(e, dict) and set(e.keys()) == {"error"} and isinstance(e.get("error"), str),
              (st, e))

    finally:
        testkit.stop_agent(tmp, proc)

    print("\n%d/%d checks passed" % (PASS, PASS + FAIL))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()