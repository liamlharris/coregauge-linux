"""Several GPUs, and AMD / Intel GPUs, against made-up sysfs and /proc trees.

No GPU is needed: DrmGpus takes its directories as arguments, and nvidia-smi
is scripted. The file contents follow the kernel docs (amdgpu/thermal,
drm-usage-stats, sysfs-driver-intel-xe-hwmon) and the drm uapi headers.
"""
import ctypes
import os
import shutil
import struct
import sys
import tempfile

import agent

FAILS = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail!r}"))
    if not cond:
        FAILS.append(name)


ROOT = tempfile.mkdtemp(prefix="coregauge_gpus_")
GPU_KEYS = {"usage", "temperature", "memoryUsedGB", "memoryTotalGB", "name",
            "powerW", "throttleReasons"}
GIB = 1024 ** 3


class Clock:
    t = 1000.0

    def __call__(self):
        return self.t


class Tree:
    """One fake PC: <root>/drm, <root>/pci and <root>/proc."""

    def __init__(self, name):
        self.root = os.path.join(ROOT, name)
        self.drm = os.path.join(self.root, "drm")
        self.proc = os.path.join(self.root, "proc")
        os.makedirs(self.drm)
        os.makedirs(self.proc)
        self.clock = Clock()
        self.gpus = agent.DrmGpus(self.clock, sysfs=self.drm, proc=self.proc)

    def write(self, path, value):
        path = os.path.join(self.root, path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"{value}\n")

    def card(self, n, pdev, vendor, device, driver, files):
        for rel, value in {"vendor": vendor, "device": device, **files}.items():
            self.write(f"pci/{pdev}/{rel}", value)
        os.makedirs(os.path.join(self.root, "drivers", driver), exist_ok=True)
        os.symlink(os.path.join(self.root, "drivers", driver),
                   os.path.join(self.root, "pci", pdev, "driver"))
        os.makedirs(os.path.join(self.drm, f"card{n}"))
        os.makedirs(os.path.join(self.drm, f"card{n}-DP-1"))  # a connector
        os.symlink(os.path.join(self.root, "pci", pdev),
                   os.path.join(self.drm, f"card{n}", "device"))

    def fd(self, pid, fd, info, target="/dev/dri/renderD128"):
        os.makedirs(os.path.join(self.proc, str(pid), "fd"), exist_ok=True)
        link = os.path.join(self.proc, str(pid), "fd", str(fd))
        if not os.path.islink(link):
            os.symlink(target, link)
        self.write(f"proc/{pid}/fdinfo/{fd}", info)

    def read(self, after=2.0):
        self.clock.t += after
        return self.gpus.read()


def sampler(rows, extras, drm=([], {}, {}, {})):
    """A Sampler whose nvidia-smi prints `rows`, polled once."""
    s = agent.Sampler({}, clock=lambda: 5000.0)
    s._drm = type("Drm", (), {"read": lambda self: drm})()
    agent._gpu_spawn = lambda fields, timeout, clock=None: (
        ("ok", rows, None) if fields == agent._GPU_QUERY_FIELDS
        else ("ok", extras, None)) if rows else ("error", None, None)
    s._poll_gpu(5000.0)
    return s


real_spawn, real_spawn_argv = agent._gpu_spawn, agent._gpu_spawn_argv
real_ids, real_pci = agent._AMDGPU_IDS, agent._PCI_IDS
real_vram = agent._intel_vram_total
real_ioctl = agent.fcntl.ioctl
try:
    # ---- 1. every NVIDIA card is read, each with its own extras ----
    two = ("NVIDIA GeForce RTX 3090, 61, 97, 20480, 24576\n"
           "NVIDIA GeForce RTX 3060, 44, 3, 1024, 12288\n")
    s = sampler(two, "340.5, 0x4\n[N/A], 0x1\n")
    check("nvidia: both cards listed", [g["name"] for g in s._gpus]
          == ["NVIDIA GeForce RTX 3090", "NVIDIA GeForce RTX 3060"], s._gpus)
    check("nvidia: the main GPU stays the first card", s._gpu is s._gpus[0])
    check("nvidia: power and throttle belong to their own card",
          [(g["powerW"], g["throttleReasons"]) for g in s._gpus]
          == [(340.5, ["sw_power_cap"]), (None, ["gpu_idle"])], s._gpus)
    check("nvidia: one card without power does not stop the others",
          s._gpu_power_unsupported is False)
    sampler(two, "[N/A], 0x0\n[N/A], 0x0\n")
    check("nvidia: exact wire keys", all(set(g) == GPU_KEYS for g in s._gpus))
    s = sampler("Broken, [N/A], 97, 1, 2\n" + two, "1.0, 0x0\n2.0, 0x0\n3.0, 0x0\n")
    check("nvidia: an unreadable card is left out, the others keep their extras",
          [g["powerW"] for g in s._gpus] == [2.0, 3.0], s._gpus)

    # Per process: compute-apps lists CUDA programs only, pmon games too.
    apps = "4210, 11200\n4210, 9000\n77, 300\n"
    pmon = (
        "# gpu         pid   type     sm    mem    enc    dec    jpg    ofa     fb   ccpm    command \n"
        "# Idx           #    C/G      %      %      %      %      %      %     MB     MB    name \n"
        "    0       1507      G      -      -      -      -      -      -    210      0    Xorg\n"
        "    0       4210      C     91     40      -      -      -      -  11200      0    ollama\n"
        "    1       4210      C     12      5      -      -      -      -   9000      0    ollama\n"
        "    0       5120    C+G     60     20      -      -      -      -   6100      0    game\n"
        "    1          -      -      -      -      -      -      -      -      -      -    -\n")

    def nvidia_processes(pmon_answer):
        s = sampler(two, "1.0, 0x0\n2.0, 0x0\n")
        agent._gpu_spawn_argv = lambda argv, timeout, clock=None: (
            pmon_answer if "pmon" in argv else ("ok", apps, None))
        return s._nvidia_process_stats()
    mem, util = nvidia_processes(("ok", pmon, None))
    check("nvidia: a game's memory is read, not only CUDA programs'",
          (mem.get(5120), mem.get(1507)) == (6100.0, 210.0), mem)
    check("nvidia: a program on two cards adds up", mem.get(4210) == 20200.0, mem)
    check("nvidia: a program only compute-apps knows is kept", mem.get(77) == 300.0, mem)
    check("nvidia: process usage is its busiest card's",
          util == {4210: 91.0, 5120: 60.0}, util)
    check("nvidia: without pmon the CUDA programs remain",
          nvidia_processes(("timeout", None, None)) == ({4210: 20200.0, 77: 300.0}, {}))
    old = "# gpu pid type sm mem enc dec command\n# Idx # C/G % % % % name\n0 5120 G 60 20 0 0 game\n"
    check("nvidia: a driver whose pmon has no memory column",
          nvidia_processes(("ok", old, None)) == ({4210: 20200.0, 77: 300.0}, {5120: 60.0}))
    agent._gpu_spawn_argv = real_spawn_argv

    # ---- 2. AMD: a card next to a Ryzen's integrated GPU ----
    ids = os.path.join(ROOT, "amdgpu.ids")
    with open(ids, "w", encoding="utf-8") as f:
        f.write("# List of AMDGPU IDs\n1.0.0\n"
                "744C,\tC8,\tAMD Radeon RX 7900 XTX\n"
                "744C,\tCC,\tAMD Radeon RX 7900 XT\n")
    pci = os.path.join(ROOT, "pci.ids")
    with open(pci, "w", encoding="utf-8") as f:
        f.write("# comment\n1002  Advanced Micro Devices, Inc. [AMD/ATI]\n"
                "\t13c0  Granite Ridge [Radeon Graphics]\n"
                "\t\t1043 8877  a board\n"
                "8086  Intel Corporation\n"
                "\t4680  AlderLake-S GT1 [UHD Graphics 770]\n"
                "\te20b  Battlemage G21 [Arc B580]\n"
                "\t1234  Plain Name\n10de  NVIDIA Corporation\n\t1234  Wrong\n")
    agent._AMDGPU_IDS, agent._PCI_IDS = ids, (os.path.join(ROOT, "none"), pci)
    agent._amdgpu_ids_name.__defaults__ = (ids,)
    agent._pci_ids_name.__defaults__ = (agent._PCI_IDS,)

    amd = Tree("amd")
    amd.card(0, "0000:01:00.0", "0x1002", "0x13c0", "amdgpu", {
        "revision": "0xc1", "gpu_busy_percent": 4,
        "mem_info_vram_total": 512 * 1024 ** 2, "mem_info_vram_used": 60 * 1024 ** 2,
        "hwmon/hwmon2/in1_label": "vddnb", "hwmon/hwmon2/temp1_input": 41000,
        "hwmon/hwmon2/temp1_label": "edge", "hwmon/hwmon2/power1_input": 38000000})
    amd.card(1, "0000:03:00.0", "0x1002", "0x744c", "amdgpu", {
        "revision": "0xc8", "gpu_busy_percent": 88,
        "mem_info_vram_total": 24 * GIB, "mem_info_vram_used": 6 * GIB,
        "hwmon/hwmon3/temp1_input": 57000, "hwmon/hwmon3/temp1_label": "edge",
        "hwmon/hwmon3/temp2_input": 71000, "hwmon/hwmon3/temp2_label": "junction",
        "hwmon/hwmon3/temp3_input": 80000, "hwmon/hwmon3/temp3_label": "mem",
        "hwmon/hwmon3/power1_average": 301500000})
    amd.card(2, "0000:04:00.0", "0x10de", "0x2204", "nvidia", {})
    gpus = amd.read()[0]
    check("amd: the RAM set aside for the integrated GPU is not shown as VRAM",
          (gpus[1]["memoryUsedGB"], gpus[1]["memoryTotalGB"]) == (0.0, 0.0), gpus)
    check("amd: the card comes before the integrated GPU, NVIDIA is left to nvidia-smi",
          [g["name"] for g in gpus]
          == ["AMD Radeon RX 7900 XTX", "AMD Radeon Graphics"], gpus)
    check("amd: card readings", gpus[0] == {
        "usage": 88.0, "temperature": 57.0, "memoryUsedGB": 6.0,
        "memoryTotalGB": 24.0, "name": "AMD Radeon RX 7900 XTX",
        "powerW": 301.5, "throttleReasons": None}, gpus[0])
    check("amd: no power for the integrated GPU (its sensor includes the CPU)",
          gpus[1]["powerW"] is None and gpus[1]["temperature"] == 41.0, gpus[1])
    check("amd: exact wire keys", all(set(g) == GPU_KEYS for g in gpus))

    # Per-process use from fdinfo, amdgpu format (ns, drm-memory-*).
    def amd_info(gfx, compute):
        return ("pos:\t0\ndrm-driver:\tamdgpu\ndrm-client-id:\t7\n"
                "drm-pdev:\t0000:03:00.0\ndrm-memory-vram:\t2097152 KiB\n"
                "drm-memory-gtt: \t1024 KiB\ndrm-memory-cpu: \t4096 KiB\n"
                f"drm-engine-gfx:\t{gfx} ns\ndrm-engine-compute:\t{compute} ns")
    amd.fd(4242, 9, amd_info(0, 0))
    amd.fd(4242, 10, amd_info(0, 0))           # the same client, a second fd
    amd.fd(4242, 3, "pos: 0", target="/home/me/file")
    # The same program's windows on the integrated GPU, in RAM set aside for it.
    amd.fd(4242, 11, amd_info(0, 0).replace("0000:03:00.0", "0000:01:00.0"))
    amd.read()
    amd.fd(4242, 9, amd_info(500_000_000, 1_500_000_000))
    amd.fd(4242, 10, amd_info(500_000_000, 1_500_000_000))
    gpus, mem, util, vram = amd.read(after=2.0)
    check("amd: process usage is its busiest engine, a client counts once",
          abs(util.get(4242, 0) - 75.0) < 0.01, util)
    check("amd: process memory is VRAM + GTT, on every GPU",
          mem == {4242: 2 * 2049.0}, mem)
    check("amd: process VRAM is only what sits on the card",
          vram == {4242: 2048.0}, vram)
    check("amd: card usage still comes from gpu_busy_percent", gpus[0]["usage"] == 88.0)

    # ---- 3. a powered-down laptop card is idle and is not woken up ----
    amd.write("pci/0000:03:00.0/power/runtime_status", "suspended")
    touched, real_read = [], agent._read_file
    agent._read_file = lambda path: touched.append(path) or real_read(path)
    try:
        gpus = amd.read()[0]
    finally:
        agent._read_file = real_read
    check("asleep: reported idle, size still known", (
        gpus[0]["usage"], gpus[0]["temperature"], gpus[0]["memoryUsedGB"],
        gpus[0]["memoryTotalGB"]) == (0.0, None, 0.0, 24.0), gpus[0])
    check("asleep: no sensor was read", not [
        p for p in touched if "card1/" in p and ("busy" in p or "_input" in p
                                                 or "_average" in p)], touched)

    # ---- 4. integrated Intel (i915): usage from the engine counters ----
    intel = Tree("intel")
    intel.card(0, "0000:00:02.0", "0x8086", "0x4680", "i915", {"revision": "0x0c"})
    intel.write("drm/card0/gt/gt0/rc6_residency_ms", 1000)

    def i915_info(client, render, video):
        return ("drm-driver:\ti915\n"
                f"drm-client-id:\t{client}\ndrm-pdev:\t0000:00:02.0\n"
                "drm-total-system0:\t9000 KiB\ndrm-resident-system0:\t2048 KiB\n"
                "drm-resident-stolen-system0:\t512 KiB\n"
                f"drm-engine-render:\t{render} ns\n"
                f"drm-engine-video:\t{video} ns\ndrm-engine-capacity-video:\t2")
    intel.fd(100, 5, i915_info(1, 0, 0))
    intel.fd(200, 5, i915_info(2, 0, 0))
    check("intel: no reading before there is something to compare (not 0 %)",
          intel.read()[0] == [])
    intel.write("drm/card0/gt/gt0/rc6_residency_ms", 1000)
    intel.fd(100, 5, i915_info(1, 400_000_000, 1_600_000_000))
    intel.fd(200, 5, i915_info(2, 300_000_000, 1_600_000_000))
    gpus, mem, util, vram = intel.read(after=2.0)
    check("intel: usage is the busiest engine over all processes, per engine count",
          len(gpus) == 1 and gpus[0]["usage"] == 80.0, gpus)
    check("intel: name, no memory of its own, no sensor", (
        gpus[0]["name"], gpus[0]["memoryTotalGB"], gpus[0]["temperature"])
        == ("Intel UHD Graphics 770", 0.0, None), gpus)
    check("intel: per process", util == {100: 40.0, 200: 40.0}
          and mem == {100: 2.0, 200: 2.0}, (util, mem))
    check("intel: no VRAM per process without a card", vram == {}, vram)
    # A version 1.0 phone decodes these four as plain numbers and a string.
    check("intel: fields older apps require are never null", all(
        isinstance(gpus[0][k], float) for k in ("usage", "memoryUsedGB",
                                                "memoryTotalGB")))

    # ---- 5. Intel without a visible process: awake time stands in ----
    shutil.rmtree(intel.proc)
    os.makedirs(intel.proc)
    intel.read()
    intel.write("drm/card0/gt/gt0/rc6_residency_ms", 1500)
    gpus = intel.read(after=2.0)[0]
    check("intel: awake 1.5 of 2 s reads 75 %", gpus and gpus[0]["usage"] == 75.0, gpus)

    # ---- 6. Intel Arc on the xe driver: cycles, energy, a driver query ----
    arc = Tree("arc")
    arc.card(0, "0000:00:02.0", "0x8086", "0x4680", "i915", {})
    arc.card(1, "0000:03:00.0", "0x8086", "0xe20b", "xe", {
        "drm/renderD129/dev": "226:129",
        "hwmon/hwmon4/temp2_input": 52000, "hwmon/hwmon4/temp2_label": "pkg",
        "hwmon/hwmon4/temp3_input": 64000, "hwmon/hwmon4/temp3_label": "vram",
        "hwmon/hwmon4/energy1_input": 1_000_000})
    asked = []
    agent._intel_vram_total = lambda node, driver: asked.append(
        (node, driver)) or 12 * GIB

    def xe_info(cycles, total):
        return ("drm-driver:\txe\ndrm-client-id:\t3\ndrm-pdev:\t0000:03:00.0\n"
                "drm-resident-vram0:\t3145728 KiB\n"
                f"drm-cycles-ccs:\t{cycles}\ndrm-total-cycles-ccs:\t{total}\n"
                "drm-cycles-rcs:\t0\n"
                f"drm-total-cycles-rcs:\t{total}")
    arc.fd(300, 4, xe_info(1000, 100000), target="/dev/dri/renderD129")
    arc.read()
    arc.fd(300, 4, xe_info(9000, 110000))
    arc.write("pci/0000:03:00.0/hwmon/hwmon4/energy1_input", 301_000_000)
    gpus, _, util, vram = arc.read(after=2.0)
    check("arc: readings", gpus and gpus[0] == {
        "usage": 80.0, "temperature": 52.0, "memoryUsedGB": 3.0,
        "memoryTotalGB": 12.0, "name": "Intel Arc B580", "powerW": 150.0,
        "throttleReasons": None}, gpus)
    check("arc: per process", util == {300: 80.0} and vram == {300: 3072.0},
          (util, vram))
    arc.read(after=61.0)
    check("arc: memory size asked once, on the card's own node",
          asked == [("/dev/dri/renderD129", "xe")], asked)
    agent._intel_vram_total = real_vram

    # ---- 7. the memory-size queries, against scripted drivers ----
    regions = [(0, 0, 4096, 64 * GIB), (1, 0, 65536, 12 * GIB), (1, 1, 65536, 4 * GIB)]
    body = b"".join(struct.pack("=HHIQ", *r) + bytes(72) for r in regions)

    def xe_ioctl(fd, code, req, _mutate):
        assert code == agent._DRM_IOCTL_XE_DEVICE_QUERY and len(req) == 40
        _ext, query, size, ptr, _r0, _r1 = struct.unpack("=QIIQQQ", req)
        assert query == 1
        answer = struct.pack("=II", len(regions), 0) + body
        if size == 0:
            struct.pack_into("=I", req, 12, len(answer))
        else:
            ctypes.memmove(ptr, answer, size)

    def i915_ioctl(fd, code, req, _mutate):
        assert code == agent._DRM_IOCTL_I915_QUERY and len(req) == 16
        count, _flags, ptr = struct.unpack("=IIQ", req)
        item = (ctypes.c_char * 24).from_address(ptr)
        query, length, _f, data = struct.unpack("=QiIQ", bytes(item))
        assert (count, query) == (1, 4)
        answer = struct.pack("=IIII", len(regions), 0, 0, 0) + body
        if length == 0:
            struct.pack_into("=i", item, 8, len(answer))
        else:
            ctypes.memmove(data, answer, length)

    node = os.path.join(ROOT, "renderD128")
    open(node, "w").close()
    for driver, fake in (("xe", xe_ioctl), ("i915", i915_ioctl)):
        agent.fcntl.ioctl = fake
        check(f"{driver}: memory on the card, summed over its regions",
              agent._intel_vram_total(node, driver) == 16 * GIB)

    def refused(*_a):
        raise PermissionError("no")
    agent.fcntl.ioctl = refused
    check("a refused query means not reported",
          agent._intel_vram_total(node, "xe") == 0
          and agent._intel_vram_total(os.path.join(ROOT, "gone"), "xe") == 0)
    agent.fcntl.ioctl = real_ioctl

    # ---- 8. names ----
    check("pci.ids: plain name, right vendor",
          agent._pci_ids_name(0x8086, 0x1234) == "Intel Plain Name")
    check("pci.ids: unknown device", agent._pci_ids_name(0x8086, 0x9999) is None)

    # ---- 9. mixed vendors, and what reaches the wire ----
    arc_gpu = dict(gpus[0])
    s = sampler(two, "1.0, 0x0\n2.0, 0x0\n", ([arc_gpu], {9: 10.0}, {9: 50.0}, {9: 8.0}))
    check("mixed: NVIDIA first, so a PC that already worked keeps its main GPU",
          [g["name"] for g in s._gpus][-1] == "Intel Arc B580" and len(s._gpus) == 3)
    s._nvidia_process_stats = lambda: ({9: 5.0, 8: 1.0}, {9: 20.0, 8: 60.0})
    check("mixed: process memory adds up, usage is the busiest GPU's",
          s._gpu_process_stats() == ({9: 15.0, 8: 1.0}, {9: 50.0, 8: 60.0},
                                     {9: 13.0, 8: 1.0}))
    s = sampler("", "", ([arc_gpu], {}, {}, {}))
    s._gpu_process_stats = lambda: ({os.getpid(): 900.0, 1: 40.0}, {},
                                    {os.getpid(): 700.04})
    snap = s._collect()
    rows = {p["pid"]: (p["gpuMemoryMB"], p.get("vramMB", "missing"))
            for p in snap["processes"]}
    check("snapshot: a program's VRAM next to all of its GPU memory",
          rows.pop(os.getpid()) == (900.0, 700.0), snap["processes"])
    check("snapshot: GPU memory but none of it on a card is 0, not null",
          rows.pop(1) == (40.0, 0.0), snap["processes"])
    check("snapshot: a program that doesn't use the GPU says null",
          set(rows.values()) <= {(None, None)}, rows)
    check("snapshot: gpu is the first of gpus",
          snap["gpus"] == [arc_gpu] and snap["gpu"] == arc_gpu)

    # ---- 10. a history sample covers every card ----
    def recorded(gpus):
        rec = agent.HistoryRecorder(s, {"historyEnabled": True}, "id",
                                    directory=os.path.join(ROOT, "history"),
                                    wall=lambda: 0, mono=lambda: 0)
        rec._gpu_snapshot = lambda: gpus
        rec._collect_light(now=1_800_000_001.0)
        rec._mono = lambda: 15.0
        return rec._collect_light(now=1_800_000_016.0)
    base = dict(arc_gpu, memoryUsedGB=1.0, powerW=30.0)
    row = recorded([dict(base, usage=2.0, temperature=None),
                    dict(base, usage=97.0, temperature=71.0, powerW=300.0)])
    check("history: usage and temperature are the highest of all cards",
          (row["gpuUsage"], row["gpuTemp"]) == (97.0, 71.0), row)
    check("history: memory and power stay the main card's",
          (row["gpuMemUsedGB"], row["gpuPowerW"]) == (1.0, 30.0), row)
    row = recorded([dict(base, temperature=None)])
    check("history: no sensor is null, not 0", row["gpuTemp"] is None, row)
    row = recorded([])
    check("history: no GPU is null", row["gpuUsage"] is None
          and row["gpuMemUsedGB"] is None, row)

    # ---- 11. nothing here can take the sampler down ----
    broken = Tree("broken")
    broken.gpus._find_cards = lambda: 1 / 0
    check("an unexpected error leaves those GPUs out",
          broken.read() == ([], {}, {}, {}) and broken.read() == ([], {}, {}, {}))
    empty = Tree("empty")
    empty.fd(1, 1, "drm-pdev: x\ndrm-client-id: 1\ndrm-engine-gfx: 5 ns")
    check("a PC without AMD or Intel GPUs", empty.read() == ([], {}, {}, {}))
finally:
    agent._gpu_spawn, agent._gpu_spawn_argv = real_spawn, real_spawn_argv
    agent._intel_vram_total = real_vram
    agent.fcntl.ioctl = real_ioctl
    shutil.rmtree(ROOT, ignore_errors=True)

print(f"\nfailures: {len(FAILS)}")
sys.exit(1 if FAILS else 0)
