#!/usr/bin/env python3
"""
CoreGauge Linux Agent — live PC stats + process/power control over LAN HTTP.

Part of the CoreGauge project (cross-platform PC monitor). Protocol spec:
PROTOCOL.md (wire contract is IDENTICAL to the Windows agent — the iPhone
app, the Windows CoreGauge GUI and the macOS menu bar app all consume it).
Companion clients: CoreGauge macOS and Windows clients.

Run:  python3 agent.py
Deps: NONE — pure Python 3.9+ standard library. All system stats come from
      /proc, /sys and (optionally) nvidia-smi. This is deliberate: the Linux
      port stays lightweight (no psutil, no pywin32, no vendor SDK sidecar —
      Linux exposes CPU temps natively via hwmon/thermal zones).

Security: binds 0.0.0.0 on the configured port (home LAN only — never
port-forward). Token auth on all endpoints except /health. Kill/power gated
by config flags and denylists.
"""

import atexit
import base64
import ctypes
import fcntl
import glob
import hashlib
import hmac
import http.client
import ipaddress
import json
import math
import os
import platform
import re
import secrets
import select
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import deque
from urllib.parse import parse_qs, quote, urlparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

if getattr(sys, "frozen", False):
    # Bundled distribution: keep config/logs next to the launcher, NOT in a
    # temporary extraction dir (else the token regenerates every run).
    HERE = os.path.dirname(os.path.abspath(sys.executable))
else:
    HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(HERE, "config.json")
LOG_PATH = os.path.join(HERE, "agent.log")
APP_VERSION = "1.5.0"
GITHUB_REPO = "liamlharris/coregauge-linux"

DEFAULT_CONFIG = {
    "port": 8770,
    "bindHost": "0.0.0.0",
    "token": "",                    # generated (uuid4 hex) on first run if empty
    "enableKill": True,
    "enablePower": True,
    "powerDelaySeconds": 10,
    "sampleIntervalSeconds": 1.0,
    "processListCap": 100,
    "topPerMetric": 60,
    "liveWindowSeconds": 10.0,  # client-active window keeping the agent
                                # in live (~1 Hz) update mode
    "idleUpdateSeconds": 60.0,  # quiet-mode collect ceiling (client
                                # closed): snapshot refreshed lazily
    "historyEnabled": True,        # GET /history recording (PROTOCOL.md)
    "historyRetentionHours": 48,   # clamped 1..168 by NUMERIC_CONFIG
    "checkUpdates": True,
    "autoUpdate": True,            # check on startup and daily, auto-apply newer releases
    "relayEnabled": True,          # outbound WSS to the relay; on by default — premium
                                   # gating is enforced server-side
    "relayUrl": "https://relay.coregauge.app",
    "discoveryEnabled": True,      # announce on the LAN so the phone app finds this PC
    "webViewer": True,             # GET / shows the readings in a browser, to who has the link
}

# Numeric config fields: (min, max, cast). Sanitized ONCE at load so no
# handler/thread ever has to guard against a hand-edited config.json again:
# invalid values fall back to the DEFAULT_CONFIG value, out-of-range values
# are clamped — every correction is logged.
NUMERIC_CONFIG = {
    "port": (1, 65535, int),
    "sampleIntervalSeconds": (0.1, 60.0, float),
    "processListCap": (1, 1000, int),
    "topPerMetric": (1, 1000, int),
    "powerDelaySeconds": (0, 3600, int),
    "liveWindowSeconds": (1.0, 600.0, float),
    "idleUpdateSeconds": (5.0, 86400.0, float),
    "historyRetentionHours": (1, 168, int),
}
BOOL_CONFIG = ("enableKill", "enablePower", "historyEnabled", "checkUpdates",
               "autoUpdate", "relayEnabled", "discoveryEnabled", "webViewer")


def _sanitize_config(file_cfg: dict) -> dict:
    """Coerce the known numeric/bool keys of a config file to safe values.
    Unknown keys pass through untouched. Never raises."""
    out = dict(file_cfg)
    for key, (lo, hi, cast) in NUMERIC_CONFIG.items():
        if key not in file_cfg:
            continue
        raw = file_cfg[key]
        try:
            if isinstance(raw, bool):  # bool is an int subclass — not a number here
                raise ValueError("boolean is not a number")
            val = cast(raw)
            if not math.isfinite(val):
                raise ValueError("non-finite number")
            if not (lo <= val <= hi):
                val = min(max(val, lo), hi)
                log(f"config: {key}={raw!r} out of range [{lo}, {hi}]; clamped to {val}")
        except (TypeError, ValueError, OverflowError):
            val = cast(DEFAULT_CONFIG[key])
            log(f"config: {key}={raw!r} invalid; using default {val}")
        out[key] = val
    for key in BOOL_CONFIG:
        if key not in file_cfg or isinstance(file_cfg[key], bool):
            continue
        raw = file_cfg[key]
        # bool("false") would be True — parse the common hand-edited forms
        # as intended instead of trusting Python truthiness.
        if isinstance(raw, str):
            val = raw.strip().lower() not in ("false", "0", "no", "off", "")
        elif isinstance(raw, (int, float)):
            val = bool(raw)
        else:
            val = bool(DEFAULT_CONFIG[key])
        log(f"config: {key}={raw!r} is not a boolean; using {val}")
        out[key] = val
    if "token" in out and not isinstance(out["token"], str):
        log("config: token is not a string; regenerating")
        out["token"] = ""
    if "relayUrl" in out:
        ru = out["relayUrl"]
        if not isinstance(ru, str) or urlparse(ru.strip()).scheme not in ("http", "https"):
            log(f"config: relayUrl={ru!r} invalid; using default")
            out["relayUrl"] = DEFAULT_CONFIG["relayUrl"]
        else:
            out["relayUrl"] = ru.strip().rstrip("/")
    if "bindHost" in out:
        bh = out["bindHost"]
        if not isinstance(bh, str) or not bh.strip():
            log(f"config: bindHost={bh!r} invalid; using default {DEFAULT_CONFIG['bindHost']!r}")
            out["bindHost"] = DEFAULT_CONFIG["bindHost"]
        else:
            out["bindHost"] = bh.strip()
    return out


# Processes that must never be killed via the API (critical Linux processes).
# NOTE: names are /proc/<pid>/comm values, which the kernel TRUNCATES TO 15
# CHARACTERS — "systemd-journald" appears as "systemd-journal", "Network-
# Manager" as "networkmanager", etc. Every entry below is the exact 15-char
# (or shorter) comm form, compared lowercased. "sshd" is on the list so a
# remote session can never be cut off by a mistargeted kill. pid <= 4 and
# kernel threads (ppid == 2) are caught by separate guards in _kill_locked.
KILL_DENYLIST = {
    "systemd", "kthreadd", "init",
    # systemd family (truncated comm forms)
    "systemd-journal",    # systemd-journald
    "systemd-udevd",
    "systemd-resolve",    # systemd-resolved
    "systemd-network",    # systemd-networkd
    "systemd-logind",
    "systemd-timesyn",    # systemd-timesyncd
    "systemd-machine",    # systemd-machined
    "systemd-hostnam",    # systemd-hostnamed
    "systemd-importd",
    "systemd-firstbo",    # systemd-firstboot
    "systemd-backlig",    # systemd-backlight
    "systemd-localed",
    "systemd-timedat",    # systemd-timedated
    "systemd-sysuser",    # systemd-sysusers
    "systemd-tmpfile",    # systemd-tmpfiles
    "systemd-rfkill",
    "systemd-oomd",
    "systemd-coredum",    # systemd-coredump
    "systemd-tpm2",
    "systemd-socket",     # systemd-socket-proxyd & co
    "systemd-fsck",
    "dbus-daemon", "dbus-broker",
    # network / session / display / audio / misc daemons
    "networkmanager", "wpa_supplicant", "modemmanager", "avahi-daemon",
    "sshd", "cron", "crond", "auditd", "polkitd", "rsyslogd", "syslog-ng",
    "agetty", "login", "getty",
    "xorg", "xwayland", "gnome-shell", "plasmashell", "kwin_x11",
    "kwin_wayland", "weston",
    "pipewire", "pipewire-pulse", "pulseaudio", "wireplumber",
    "dockerd", "containerd", "firewalld", "udisksd", "upowerd",
    "accounts-daemon", "bluetoothd", "cupsd", "cups-browsed",
}

# Names commonly associated with Linux system processes (for the isSystem
# flag). Superset of the kill denylist; kernel threads are additionally
# caught by ppid == 2 and the prefix list below.
SYSTEM_NAMES = KILL_DENYLIST | {
    "systemd-apid", "systemd-bsod", "systemd-userdbd", "systemd-notify",
}
_KERNEL_THREAD_PREFIXES = (
    "kworker", "ksoftirqd", "migration", "cpuhp", "rcu", "watchdog",
    "writeback", "bioset", "kblockd", "kswapd", "khugepaged", "zpool",
    "dm-bufio", "netns", "ipv6", "cfg80211", "edac-poller", "devfreq_wq",
    "mm_percpu_wq", "idle_inject", "cpufreq", "crypto", "keventd",
    "kstriped", "kauditd", "ksmd", "tpm_dev_wq", "dmcrypto", "jbd2",
    "xfsail", "btrfs", "nvme", "ata_sff", "scsi_eh", "kdevtmpfs",
    "ueventd", "healthd", "kstrp", "sync_thread", "kmount", "kci",
)

# --- concurrent-kill guard --------------------------------------------------
# os.kill() on an already-reaped pid raises ProcessLookupError, but a process
# that died without being reaped yet (zombie) still exists in /proc and a
# signal to it silently does nothing — so two concurrent kills of one pid
# could BOTH report 200. _kill_lock serializes the check-and-kill critical
# section; _recent_kills remembers pids we killed (pid -> (start_ticks,
# monotonic deadline)) so a duplicate kill within _RECENT_KILL_TTL answers
# 404 instead of a second 200. A pid the kernel reused for a DIFFERENT
# process (different start time) stays killable. Mirrors the Windows
# create_time guard; pinned by test_kill_race.py.
_kill_lock = threading.Lock()
_power_lock = threading.Lock()
_recent_kills: dict = {}
_RECENT_KILL_TTL = 5.0

_CLK_TCK = 100
_PAGE_SIZE = 4096
try:
    _CLK_TCK = int(os.sysconf("SC_CLK_TCK")) or 100
except (ValueError, OSError, AttributeError):
    pass
try:
    _PAGE_SIZE = int(os.sysconf("SC_PAGE_SIZE")) or 4096
except (ValueError, OSError, AttributeError):
    pass

# ---- CPU temperature (native Linux — no sidecar, no vendor SDK) -------------
# The Windows agent needs an elevated AMD Ryzen Master sidecar because
# desktop Ryzen exposes no user-mode temp API there. Linux does: hwmon
# (coretemp/k10temp/zenpower) and /sys/class/thermal expose package and
# per-core readings to unprivileged processes. Chain:
#   1. package sensor (k10temp/zenpower/cpu_thermal/thermal zone cpu|pkg|soc)
#   2. coretemp — hottest core
#   3. None — correct when no sensor exists (VMs, some ARM boards); clients
#      display "n/a". Wire protocol is unchanged.
# 2 s cache so a 2 Hz client poll never multiplies sysfs reads.
_TEMP_CACHE_TTL = 2.0
_temp_cache = {"ts": 0.0, "temp": None}
_temp_lock = threading.Lock()
_HWMON_PKG_NAMES = (
    "k10temp", "zenpower", "zpower", "cpu_thermal", "cpu-thermal",
    "soc_thermal", "soc_thermal", "cpu0_thermal",
)


def _read_file(path: str):
    """Read a small sysfs/procfs file; None on any error. Never raises."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def _millidegrees(path: str):
    t = _read_file(path)
    if t is None:
        return None
    try:
        val = float(t.strip()) / 1000.0
    except ValueError:
        return None
    if 0.0 < val < 150.0:  # plausibility: no sensor reads 0 or 200 °C
        return round(val, 1)
    return None


def _cpu_temperature_raw():
    """Best CPU package temperature in deg C, or None. Never raises."""
    # 1. package sensors via hwmon
    try:
        for hw in sorted(os.listdir("/sys/class/hwmon")):
            name = (_read_file(f"/sys/class/hwmon/{hw}/name") or "").strip()
            if name in _HWMON_PKG_NAMES:
                for idx in (1, 2, 3):
                    t = _millidegrees(f"/sys/class/hwmon/{hw}/temp{idx}_input")
                    if t is not None:
                        return t
    except OSError:
        pass
    # 2. thermal zones with a cpu-ish type
    try:
        for z in sorted(os.listdir("/sys/class/thermal")):
            if not z.startswith("thermal_zone"):
                continue
            ztype = (_read_file(f"/sys/class/thermal/{z}/type") or "").strip().lower()
            if any(k in ztype for k in ("cpu", "pkg", "soc", "core")):
                t = _millidegrees(f"/sys/class/thermal/{z}/temp")
                if t is not None:
                    return t
    except OSError:
        pass
    # 3. coretemp: hottest core is the representative reading
    best = None
    try:
        for hw in sorted(os.listdir("/sys/class/hwmon")):
            name = (_read_file(f"/sys/class/hwmon/{hw}/name") or "").strip()
            if name != "coretemp":
                continue
            for i in range(1, 33):
                t = _millidegrees(f"/sys/class/hwmon/{hw}/temp{i}_input")
                if t is not None and (best is None or t > best):
                    best = t
    except OSError:
        pass
    return best


def _cpu_temperature():
    """Cached CPU temperature (2 s TTL). Never raises, never blocks a sample
    for more than a few sysfs reads."""
    now = time.time()
    with _temp_lock:
        if now - _temp_cache["ts"] < _TEMP_CACHE_TTL:
            return _temp_cache["temp"]
    temp = _cpu_temperature_raw()
    with _temp_lock:
        _temp_cache["ts"] = now
        _temp_cache["temp"] = temp
    return temp


class MalformedBody(Exception):
    """Request body was fully read (per Content-Length) but is not parseable
    JSON. Answered 400 — PROTOCOL.md promises a uniform 400 for malformed
    bodies on every route, checked after auth and before routing."""


class MalformedContentLength(Exception):
    """Content-Length is present but unparseable, empty, or ambiguous
    (duplicate headers with different values) — a framing error. Answered
    400 with the connection CLOSED: the real body extent is unknown, so
    nothing left on the socket can be trusted for keep-alive."""


LOG_MAX_BYTES = 2 * 1024 * 1024  # rotate agent.log once it reaches this size


def _rotate_log_if_needed() -> None:
    """Size-based rotation for unattended operation: agent.log -> agent.log.1
    (one backup kept). Never raises — a rotation failure must not kill the
    agent; worst case the log just keeps growing until the next attempt."""
    try:
        if os.path.exists(LOG_PATH) and os.path.getsize(LOG_PATH) >= LOG_MAX_BYTES:
            backup = LOG_PATH + ".1"
            if os.path.exists(backup):
                os.remove(backup)
            os.replace(LOG_PATH, backup)
    except OSError:
        pass


def log(msg: str) -> None:
    line = f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
    print(line, flush=True)
    try:
        _rotate_log_if_needed()
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def load_config(path: str = CONFIG_PATH) -> dict:
    """Load config; generate a token if none is set.

    Preservation rule: an existing-but-unreadable config.json is NEVER
    overwritten — it may hold the token the app stores, or user settings
    recoverable by hand. In that case run on defaults + an in-memory token.
    """
    cfg = dict(DEFAULT_CONFIG)
    readable = False
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                file_cfg = json.load(f)
            if not isinstance(file_cfg, dict):
                raise TypeError("config root must be a JSON object")
            cfg.update(_sanitize_config(file_cfg))
            readable = True
        except (OSError, ValueError, TypeError) as e:
            log(f"config.json unreadable ({e}); running with defaults, file left intact")
    if not cfg.get("token"):
        cfg["token"] = uuid.uuid4().hex
        if readable or not os.path.exists(path):
            try:
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(cfg, f, indent=2)
                os.chmod(path, 0o600)
                log(f"generated new token -> {path}")
            except OSError as e:
                log(f"could not persist token ({e}); using in-memory token")
        else:
            log("config.json exists but is unreadable — using in-memory token; "
                "fix the file and restart for a stable token")
    return cfg


def get_os_version() -> str:
    """e.g. 'Ubuntu 26.04.1 LTS' via /etc/os-release; falls back to platform
    info. (Windows reads the registry — this is the 'things it doesn't need
    to read' swap: os-release instead of winreg.)"""
    txt = _read_file("/etc/os-release")
    if txt:
        for line in txt.splitlines():
            if line.startswith("PRETTY_NAME="):
                val = line.split("=", 1)[1].strip()
                if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
                    val = val[1:-1]
                if val:
                    return val
    return platform.platform()


def _gpu_sort_key(entry: dict):
    """Sort key for GPU memory: null (no GPU context) sorts last."""
    val = entry.get("gpuMemoryMB")
    return (val is not None, val if val is not None else 0.0)


def _gpu_util_sort_key(entry: dict):
    """Sort key for GPU utilization %: null (no GPU context) sorts last."""
    val = entry.get("gpuUtilPercent")
    return (val is not None, val if val is not None else 0.0)


def _round_gpu_mb(val):
    return round(val, 1) if val is not None else None


def _round_gpu_util(val):
    """Clamp 0-100, 1 decimal; None passes through (no GPU context)."""
    if val is None:
        return None
    return round(min(100.0, max(0.0, float(val))), 1)


def _merge_top_processes(entries: list, cap: int, top: int) -> list:
    """Round-robin interleave top-N lists per active metric up to `cap`.
    Skips GPU lists when all GPU fields are null so top memory processes are
    never crowded out."""
    if cap <= 0 or not entries:
        return []
    lists = [sorted(entries, key=lambda e: e["cpuUsage"], reverse=True)[:top]]
    if any(e.get("gpuMemoryMB") is not None for e in entries):
        lists.append(sorted(
            (e for e in entries if e.get("gpuMemoryMB") is not None),
            key=_gpu_sort_key, reverse=True)[:top])
    if any(e.get("gpuUtilPercent") is not None for e in entries):
        lists.append(sorted(
            (e for e in entries if e.get("gpuUtilPercent") is not None),
            key=_gpu_util_sort_key, reverse=True)[:top])
    lists.append(sorted(entries, key=lambda e: e["memoryMB"], reverse=True)[:top])
    union, ids = [], set()
    for i in range(max((len(lst) for lst in lists), default=0)):
        for lst in lists:
            if i < len(lst):
                e = lst[i]
                if e["pid"] not in ids:
                    ids.add(e["pid"])
                    union.append(e)
                    if len(union) >= cap:
                        return union
    return union


# ---- /proc + /sys primitives (the psutil replacement) -----------------------

def _cpu_times():
    """(busy, total) jiffies from the aggregate /proc/stat 'cpu' line.
    busy = user+nice+system+irq+softirq+steal; idle = idle+iowait.
    guest/guest_nice are already accounted for inside user/nice (kernel
    convention) — adding them again would double-count."""
    txt = _read_file("/proc/stat")
    if not txt:
        return None
    for line in txt.splitlines():
        if line.startswith("cpu "):
            f = line.split()[1:]
            if len(f) < 4:
                return None
            try:
                nums = [int(x) for x in f[:8]]
            except ValueError:
                return None
            idle = nums[3] + nums[4]
            busy = nums[0] + nums[1] + nums[2] + nums[5] + nums[6] + nums[7]
            return busy, busy + idle
    return None


# Emission order = the PINNED PROTOCOL.md vocabulary order -- NOT the NVML
# bit order; the two differ (review r16-N2). THROTTLE_BITS maps NVML bit
# values to names; the Windows mirror must use this exact table.
THROTTLE_VOCAB = [
    "gpu_idle",
    "sw_power_cap",
    "sw_thermal_slowdown",
    "hw_slowdown",
    "hw_thermal_slowdown",
    "hw_power_brake_slowdown",
    "sync_boost",
    "applications_clocks_setting",
    "display_clocks_setting",
]
THROTTLE_BITS = {
    0x001: "gpu_idle",
    0x002: "applications_clocks_setting",
    0x004: "sw_power_cap",
    0x008: "hw_slowdown",
    0x010: "sync_boost",
    0x020: "sw_thermal_slowdown",
    0x040: "hw_thermal_slowdown",
    0x080: "hw_power_brake_slowdown",
    0x100: "display_clocks_setting",
}
_NAME_TO_BIT = {name: bit for bit, name in THROTTLE_BITS.items()}


def _cpu_times_per_core():
    """[(busy, total)] jiffies per LOGICAL core, ordered by core index.
    Same busy/idle convention as _cpu_times (guest is already inside
    user/nice). None when /proc/stat is unreadable or has no core lines."""
    txt = _read_file("/proc/stat")
    if not txt:
        return None
    out = []
    for line in txt.splitlines():
        if not line.startswith("cpu") or len(line) < 4 or not line[3].isdigit():
            continue  # skip the aggregate "cpu " line and anything else
        idx_s, _, rest = line[3:].partition(" ")
        f = rest.split()
        if len(f) < 8:
            continue
        try:
            nums = [int(x) for x in f[:8]]
        except ValueError:
            continue
        idle = nums[3] + nums[4]
        busy = nums[0] + nums[1] + nums[2] + nums[5] + nums[6] + nums[7]
        out.append((int(idx_s), busy, busy + idle))
    if not out:
        return None
    out.sort(key=lambda t: t[0])
    return [(b, t) for (_, b, t) in out]


def _parse_throttle_reasons(raw):
    """nvidia-smi clocks_event_reasons.active hex bitmask -> active reason
    names in the PINNED vocabulary order (PROTOCOL.md), mapped via the NVML
    bit table (THROTTLE_BITS) -- bit POSITIONS do NOT follow the vocabulary
    order (review r16-N2). Unknown bits are SKIPPED (never invented
    strings); empty mask -> [] (not throttled); unparseable -> None (the
    field degrades to null)."""
    if raw is None:
        return None
    raw = raw.strip()
    if not raw:
        return None
    try:
        mask = int(raw, 16)
    except ValueError:
        return None
    return [name for name in THROTTLE_VOCAB
            if mask & _NAME_TO_BIT.get(name, 0)]


def _pressure():
    """PSI (pressure stall information) avg10 some/full per resource from
    /proc/pressure/{cpu,io,memory}. Values are stall percentages (0-100).
    None when PSI is unavailable (no files / kernel without CONFIG_PSI);
    resources that do not report are omitted."""
    out = {}
    for res in ("cpu", "io", "memory"):
        txt = _read_file(f"/proc/pressure/{res}")
        if not txt:
            continue
        vals = {}
        for line in txt.splitlines():
            kind, _, rest = line.partition(" ")
            if kind not in ("some", "full"):
                continue
            m = re.search(r"avg10=([\d.]+)", rest)
            if not m:
                continue
            try:
                vals[kind] = round(float(m.group(1)), 2)
            except ValueError:
                pass
        if vals:
            # A missing some/full line is null, NEVER a fabricated 0.0
            # (review r16-N6); the resource key itself may be missing.
            out[res] = {"some": vals.get("some"),
                        "full": vals.get("full")}
    return out or None


def _cpu_clock_mhz():
    """Average current core clock in MHz (psutil cpu_freq().current
    semantics on Linux). /proc/cpuinfo 'cpu MHz' on x86; cpufreq
    scaling_cur_freq (kHz -> MHz) elsewhere (ARM). None when unavailable."""
    txt = _read_file("/proc/cpuinfo")
    if txt:
        vals = [float(m.group(1))
                for m in re.finditer(r"^cpu MHz\s*:\s*([\d.]+)", txt, re.M)]
        if vals:
            return round(sum(vals) / len(vals), 1)
    vals = []
    try:
        for d in os.listdir("/sys/devices/system/cpu"):
            if not d.startswith("cpu") or not d[3:].isdigit():
                continue
            t = _read_file(f"/sys/devices/system/cpu/{d}/cpufreq/scaling_cur_freq")
            if t:
                try:
                    vals.append(float(t.strip()) / 1000.0)
                except ValueError:
                    pass
    except OSError:
        pass
    if vals:
        return round(sum(vals) / len(vals), 1)
    return None


def _mem_counters():
    """(total_bytes, available_bytes) from /proc/meminfo. available falls
    back to MemFree+Buffers+Cached exactly like psutil when MemAvailable
    is absent (very old kernels)."""
    txt = _read_file("/proc/meminfo")
    if not txt:
        return 0, 0
    d = {}
    for line in txt.splitlines():
        key, _, rest = line.partition(":")
        rest = rest.strip()
        if not rest:
            continue
        try:
            d[key.strip()] = int(rest.split()[0]) * 1024  # meminfo is in kB
        except ValueError:
            continue
    total = d.get("MemTotal", 0)
    avail = d.get("MemAvailable")
    if avail is None:
        avail = d.get("MemFree", 0) + d.get("Buffers", 0) + d.get("Cached", 0)
    return total, avail


def _net_counters():
    """(rx_bytes, tx_bytes) summed over all non-loopback interfaces from
    /proc/net/dev. The Windows agent counts all adapters minus the loopback
    pseudo-interface — same semantics here ('lo' excluded)."""
    txt = _read_file("/proc/net/dev")
    rx = tx = 0
    if not txt:
        return 0, 0
    for line in txt.splitlines()[2:]:
        iface, sep, rest = line.partition(":")
        iface = iface.strip()
        if not sep or not iface or iface == "lo":
            continue
        f = rest.split()
        if len(f) >= 9:
            try:
                rx += int(f[0])   # rx bytes
                tx += int(f[8])   # tx bytes
            except ValueError:
                continue
    return rx, tx


def _net_counters_by_dev():
    """{iface: (rx_bytes, tx_bytes)} per non-loopback interface from
    /proc/net/dev — the recorder's per-device baselines (amendment 3: a
    device whose counters go backwards is caught per device, not hidden
    in an aggregate). Same semantics as _net_counters ('lo' excluded)."""
    txt = _read_file("/proc/net/dev")
    out = {}
    if not txt:
        return out
    for line in txt.splitlines()[2:]:
        iface, sep, rest = line.partition(":")
        iface = iface.strip()
        if not sep or not iface or iface == "lo":
            continue
        f = rest.split()
        if len(f) >= 9:
            try:
                out[iface] = (int(f[0]), int(f[8]))
            except ValueError:
                continue
    return out


# Whole-disk device names in /proc/diskstats. Partitions (sd[a-z]<N>,
# nvme<n>n<p><N>, ...), loop and ram devices are excluded — they would
# double-count the same IO. dm-/md- mappings are whole-device abstractions
# (LVM, RAID) and are kept.
_DISK_DEV_RE = re.compile(
    r"^(?:sd[a-z]+|nvme\d+n\d+|vd[a-z]+|xvd[a-z]+|mmcblk\d+|dm-\d+|md\d+)$")


def _disk_counters():
    """(read_bytes, write_bytes) summed over whole disks from
    /proc/diskstats. The kernel reports sectors; 512 bytes per sector is
    the convention even on 4Kn drives (same as psutil)."""
    txt = _read_file("/proc/diskstats")
    rb = wb = 0
    if not txt:
        return 0, 0
    for line in txt.splitlines():
        f = line.split()
        if len(f) < 10:
            continue
        if not _DISK_DEV_RE.match(f[2]):
            continue
        try:
            rb += int(f[5]) * 512   # sectors read
            wb += int(f[9]) * 512   # sectors written
        except ValueError:
            continue
    return rb, wb


def _disk_counters_by_dev():
    """{dev: (read_bytes, write_bytes)} per whole disk from
    /proc/diskstats — the per-device twin of _disk_counters for the
    recorder's reset detection (amendment 3)."""
    txt = _read_file("/proc/diskstats")
    out = {}
    if not txt:
        return out
    for line in txt.splitlines():
        f = line.split()
        if len(f) < 10:
            continue
        if not _DISK_DEV_RE.match(f[2]):
            continue
        try:
            out[f[2]] = (int(f[5]) * 512, int(f[9]) * 512)
        except ValueError:
            continue
    return out


def _disk_usage():
    """(used_bytes, total_bytes) for the system disk ('/' — the Linux
    counterpart of the Windows agent's C:\\ volume). psutil semantics:
    used = total - free (free includes root-reserved blocks)."""
    try:
        st = os.statvfs("/")
        total = st.f_frsize * st.f_blocks
        free = st.f_frsize * st.f_bfree
        return total - free, total
    except OSError:
        return 0, 0


def _uptime_seconds() -> float:
    txt = _read_file("/proc/uptime")
    try:
        return float(txt.split()[0])
    except (AttributeError, ValueError, IndexError):
        return 0.0


# ---- power scheduler state (survives agent restarts) -----------------------
# The systemd-run path is inherently persistent (units carry deterministic
# names). The sleep-fallback path tracks a detached sleeper pid — persisted
# here so a cancel AFTER an agent restart can still kill it. Never raises:
# a lost state file only degrades cancel to 'shutdown -c' + in-memory pid.
POWER_STATE_PATH = os.path.join(HERE, "power_state.json")
NOTHING_PENDING_RC = 1116  # Windows ERROR_NO_SHUTDOWN_IN_PROGRESS


def _start_ticks(pid: int):
    st = _proc_stat(pid)
    return st[4] if st else None


def _save_power_state(action: str, pid: int, delay: int) -> None:
    try:
        with open(POWER_STATE_PATH, "w", encoding="utf-8") as f:
            json.dump({"action": action, "pid": pid,
                       "startTicks": _start_ticks(pid),
                       "firedAt": time.time() + delay}, f)
        os.chmod(POWER_STATE_PATH, 0o600)
    except (OSError, ValueError):
        pass


def _load_power_state():
    try:
        with open(POWER_STATE_PATH, "r", encoding="utf-8") as f:
            st = json.load(f)
        if isinstance(st, dict) and isinstance(st.get("pid"), int):
            return st
    except (OSError, ValueError):
        pass
    return None


def _clear_power_state() -> None:
    try:
        os.remove(POWER_STATE_PATH)
    except OSError:
        pass


def _proc_stat(pid: int):
    """Parse /proc/<pid>/stat -> (name, state, ppid, ticks, start_ticks)
    or None when the process is gone/unreadable. comm may contain spaces
    and parentheses — it is everything between the FIRST '(' and the LAST
    ')' (kernel guarantee). Field indexes after comm: state #3, ppid #4,
    utime #14, stime #15, starttime #22."""
    txt = _read_file(f"/proc/{pid}/stat")
    if txt is None:
        return None
    l = txt.find("(")
    r = txt.rfind(")")
    if l < 0 or r < l:
        return None
    name = txt[l + 1:r]
    fields = txt[r + 2:].split()
    if len(fields) < 20:
        return None
    try:
        return (
            name,
            fields[0],                 # state (R, S, D, Z, T, ...)
            int(fields[1]),            # ppid
            int(fields[11]) + int(fields[12]),  # utime + stime (jiffies)
            int(fields[19]),           # starttime (jiffies since boot)
        )
    except (ValueError, IndexError):
        return None


def _proc_rss_bytes(pid: int) -> int:
    """Resident set size from /proc/<pid>/statm (pages -> bytes)."""
    txt = _read_file(f"/proc/{pid}/statm")
    if txt is None:
        return 0
    f = txt.split()
    try:
        return int(f[1]) * _PAGE_SIZE
    except (ValueError, IndexError):
        return 0


def _is_system_proc(name: str, ppid: int) -> bool:
    n = name.lower()
    if n in SYSTEM_NAMES:
        return True
    for pref in _KERNEL_THREAD_PREFIXES:
        if n.startswith(pref):
            return True
    return False


# ---- r23-B1: ONE bounded spawn shape for every nvidia-smi call ----
# subprocess.run(timeout=6) is NOT bounded on the timeout path: CPython
# kills the child, then waits forever (POSIX: process.wait()). An NVML
# kernel hang therefore wedges the calling thread (sampler or history
# recorder) forever, and a hung driver costs the full timeout every
# cycle because the extras backoff never covered the main 5-field
# query. 1:1 mirror of the Windows repo's r24; Linux differences:
# bare "nvidia-smi" via PATH is safe here (execvp uses PATH; the cwd
# is NOT searched before it, unlike Windows CreateProcess), so there
# is no resolver and no creationflags.
_GPU_QUERY_FIELDS = ("name,temperature.gpu,utilization.gpu,"
                     "memory.used,memory.total")
_GPU_MAIN_TIMEOUT = 6.0      # main 5-field query (sampler + history)
_GPU_HISTORY_FIELDS = (_GPU_QUERY_FIELDS + ",power.draw")
                            # r25-Q2: the history recorder's own fallback
                            # query — power.draw is valid on every driver
                            # (unsupported prints [N/A]), so idle rows
                            # carry gpuPowerW without extra spawns.
_GPU_WEDGE_COOLDOWN = 600.0  # r23-B1 wedge latch: a process that survives
                             # kill() = driver stuck in the kernel
_gpu_wedge_until = 0.0       # monotonic deadline; 0.0 = no latch
_gpu_wedge_logged = False


def _parse_power_w(s):
    """Tolerant power.draw parse (r25-Q2): '[N/A]', empty or garbage ->
    None; a bare wattage float -> float. Never raises."""
    if s is None:
        return None
    s = s.strip().strip("[]").strip()
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        return None


def _parse_nvidia_rows(out) -> list:
    """One /snapshot GPU per nvidia-smi row (_GPU_QUERY_FIELDS, plus an
    optional power.draw). Strict: a row with any unparseable field becomes
    None, which keeps the other rows' positions (and readings) intact."""
    rows = []
    for row in (out or "").strip().splitlines():
        try:
            name, temp, util, m_used, m_total, *power = [
                s.strip() for s in row.split(",")]
            gpu = {
                "usage": float(util),
                "temperature": float(temp),
                "memoryUsedGB": round(float(m_used) / 1024.0, 2),
                "memoryTotalGB": round(float(m_total) / 1024.0, 2),
                "name": name,
            }
        except ValueError:
            rows.append(None)
            continue
        if power:
            gpu["powerW"] = _parse_power_w(power[0])
        rows.append(gpu)
    return rows


def _gpu_spawn_argv(argv, timeout, clock=None):
    """Core bounded spawn (r23-B1). NEVER raises, NEVER wedges the
    caller: Popen + communicate(timeout); on timeout kill() then
    communicate(timeout=1) in its OWN try — an NVML kernel hang can
    block the kill. If the killed process STILL won't exit, the wedge
    latch stops all spawning for _GPU_WEDGE_COOLDOWN and logs ONCE
    (otherwise every retry leaks a stuck process + 2 reader threads).
    Returns (status, stdout_or_None, diagnostic_or_None); status is
    "ok" | "error" | "timeout" (latched calls report "timeout" without
    spawning). The diagnostic is stdout+stderr: real nvidia-smi prints
    the invalid-field message to STDOUT with rc=2 and leaves stderr
    empty (verified on this host, 620.85.02), so a stderr-only
    diagnostic can never settle power_only on a real driver."""
    global _gpu_wedge_until, _gpu_wedge_logged
    now = clock() if clock is not None else time.monotonic()
    if now < _gpu_wedge_until:
        return "timeout", None, None  # latched: driver stuck in kernel
    try:
        proc = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, errors="replace",
        )
    except (OSError, subprocess.SubprocessError):
        # FileNotFoundError (not on PATH) lands here too — a bare-name
        # spawn has nothing cached to reset (unlike the Windows repo's
        # resolver).
        return "error", None, None
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass  # an already-exited child raises PermissionError (OSError)
        try:
            proc.communicate(timeout=1)
        except subprocess.TimeoutExpired:
            # r23-B1 wedge latch: kill() did not finish — driver stuck in
            # the kernel. Stop spawning for the cooldown; log ONCE.
            _gpu_wedge_until = now + _GPU_WEDGE_COOLDOWN
            if not _gpu_wedge_logged:
                _gpu_wedge_logged = True
                log("nvidia-smi: killed process did NOT exit (kernel-stuck?) "
                    "— GPU spawning paused for 10 min (wedge latch)")
        except (OSError, ValueError):
            pass  # stream-closed race — the child is gone
        return "timeout", None, None
    except (OSError, ValueError):
        return "error", None, None
    if proc.returncode == 0 and (out or "").strip():
        if _gpu_wedge_logged:
            # r25: per-episode wedge log — the latch expired and spawns
            # work again; say so once (otherwise a second wedge episode
            # hours later logs nothing).
            _gpu_wedge_logged = False
            log("nvidia-smi: recovered — GPU spawning resumed")
        return "ok", out, None
    diag = ((out or "") + "\n" + (err or "")).strip()
    return "error", None, (diag or None)


def _gpu_spawn(query_fields, timeout, clock=None):
    """Bounded nvidia-smi --query-gpu spawn (r23-B1) — argv builder over
    _gpu_spawn_argv; 1:1 mirror of the Windows repo's _gpu_spawn."""
    return _gpu_spawn_argv(
        ["nvidia-smi", f"--query-gpu={query_fields}",
         "--format=csv,noheader,nounits"], timeout, clock)


# ---- AMD and Intel GPUs (sysfs + DRM fdinfo) --------------------------------
# nvidia-smi only knows NVIDIA cards. The amdgpu, i915 and xe kernel drivers
# publish the same readings in /sys/class/drm, world-readable, so no vendor
# tool and no root is needed. What each driver offers differs:
#   usage   AMD: gpu_busy_percent. Intel has no such file, so usage comes from
#           the per-process engine counters in /proc/<pid>/fdinfo (the busiest
#           engine, like Task Manager). That only covers processes this user
#           may read; with none visible (a headless box running its jobs as
#           another user) the GPU's awake time stands in for it.
#   memory  AMD: mem_info_vram_*. Intel: the size comes from a driver query,
#           the use from fdinfo. 0 / 0 means "not reported" (integrated Intel
#           GPUs have no memory of their own).
#   temp    hwmon; integrated Intel GPUs have no sensor (null).
#   power   hwmon power (AMD cards) or energy counter (Intel cards). Null for
#           AMD APUs, whose sensor includes the CPU.
# A card the kernel has powered down (a laptop's second GPU) is reported idle
# without touching its sensors: reading them would wake it up again.
_GIB = 1024.0 ** 3
_DRM_VENDORS = {0x1002: "AMD", 0x8086: "Intel"}
_AMDGPU_IDS = "/usr/share/libdrm/amdgpu.ids"
_PCI_IDS = ("/usr/share/hwdata/pci.ids", "/usr/share/misc/pci.ids",
            "/usr/share/pci.ids", "/var/lib/pciutils/pci.ids")
_DRM_IOCTL_XE_DEVICE_QUERY = 0xC0286440  # include/uapi/drm/xe_drm.h
_DRM_IOCTL_I915_QUERY = 0xC0106479       # include/uapi/drm/i915_drm.h


def _read_num(path: str, base: int = 10):
    """Integer from a one-value sysfs file; None on any error."""
    t = _read_file(path)
    try:
        return int(t.strip(), base) if t is not None else None
    except ValueError:
        return None


def _amdgpu_ids_name(device: int, revision: int, path: str = _AMDGPU_IDS):
    """Marketing name from libdrm's table ("7550,<tab>C0,<tab>AMD Radeon ...")."""
    for line in (_read_file(path) or "").splitlines():
        parts = [p.strip() for p in line.split(",", 2)]
        if len(parts) == 3 and not line.startswith("#"):
            try:
                if (int(parts[0], 16), int(parts[1], 16)) == (device, revision):
                    return parts[2]
            except ValueError:
                continue
    return None


def _pci_ids_name(vendor: int, device: int, paths=_PCI_IDS):
    """Name from the PCI id list: "DG2 [Arc A770]" -> "Intel Arc A770"."""
    for path in paths:
        text = _read_file(path)
        if not text:
            continue
        in_vendor = False
        for line in text.splitlines():
            if not line or line.startswith("#"):
                continue
            if not line.startswith("\t"):
                if in_vendor:
                    break  # past this vendor's devices
                in_vendor = line.lower().startswith(f"{vendor:04x} ")
            elif in_vendor and line[1:].lower().startswith(f"{device:04x} "):
                name = line[1:].split(None, 1)[1].strip()
                m = re.search(r"\[([^\]]+)\]", name)
                return f"{_DRM_VENDORS[vendor]} {m.group(1) if m else name}"
    return None


def _intel_vram_total(node: str, driver: str) -> int:
    """Bytes of memory on an Intel card, 0 when it has none or on any error.
    Neither driver has a sysfs file for this; both answer a query on the
    render node."""
    try:
        fd = os.open(node, os.O_RDWR | os.O_CLOEXEC)
    except OSError:
        return 0
    try:
        if driver == "xe":
            # struct drm_xe_device_query, asked twice: size, then data.
            req = bytearray(struct.pack("=QIIQQQ", 0, 1, 0, 0, 0, 0))
            fcntl.ioctl(fd, _DRM_IOCTL_XE_DEVICE_QUERY, req, True)
            size = struct.unpack_from("=I", req, 12)[0]
            data = ctypes.create_string_buffer(size)
            req = bytearray(struct.pack(
                "=QIIQQQ", 0, 1, size, ctypes.addressof(data), 0, 0))
            fcntl.ioctl(fd, _DRM_IOCTL_XE_DEVICE_QUERY, req, True)
            first = 8
        else:
            # struct drm_i915_query with one drm_i915_query_item.
            item = ctypes.create_string_buffer(struct.pack("=QiIQ", 4, 0, 0, 0))
            req = bytearray(struct.pack("=IIQ", 1, 0, ctypes.addressof(item)))
            fcntl.ioctl(fd, _DRM_IOCTL_I915_QUERY, req, True)
            size = struct.unpack_from("=i", item, 8)[0]
            if size <= 0:
                return 0
            data = ctypes.create_string_buffer(size)
            struct.pack_into("=QiIQ", item, 0, 4, size, 0,
                             ctypes.addressof(data))
            fcntl.ioctl(fd, _DRM_IOCTL_I915_QUERY, req, True)
            first = 16
        # Both answers: a count, then 88-byte regions that start with
        # u16 class (1 = on the card), u16 instance, u32, u64 size.
        return sum(total for klass, _inst, _pad, total in (
            struct.unpack_from("=HHIQ", data, first + 88 * i)
            for i in range(struct.unpack_from("=I", data)[0])) if klass == 1)
    except (OSError, struct.error, ValueError):
        return 0
    finally:
        os.close(fd)


def _parse_drm_fdinfo(text: str):
    """One /proc/<pid>/fdinfo/<fd> -> (pdev, client id, engines, memory), or
    None when the driver publishes no usage there. engines: {name: (busy,
    total or None, capacity)}, busy in ns when total is None, else both in
    cycles. memory: {region: bytes}."""
    pdev = client = None
    busy, total, capacity, memory = {}, {}, {}, {}
    rank = {"drm-total-": 0, "drm-memory-": 1, "drm-resident-": 2}
    for line in text.splitlines():
        key, sep, val = line.partition(":")
        if not sep or not key.startswith("drm-"):
            continue
        val = val.strip()
        if key == "drm-pdev":
            pdev = val
            continue
        if key == "drm-client-id":
            client = val
            continue
        num, _, unit = val.partition(" ")
        if not num.isdigit():
            continue
        num = int(num)
        if key.startswith("drm-engine-capacity-"):
            capacity[key[20:]] = max(1, num)
        elif key.startswith("drm-engine-"):
            busy[key[11:]] = num
        elif key.startswith("drm-cycles-"):
            busy[key[11:]] = num
        elif key.startswith("drm-total-cycles-"):
            total[key[17:]] = num
        else:
            for prefix, r in rank.items():
                if key.startswith(prefix):
                    region = key[len(prefix):]
                    size = num * {"KiB": 1024, "MiB": 1048576}.get(unit, 1)
                    if r >= memory.get(region, (-1, 0))[0]:
                        memory[region] = (r, size)
    if pdev is None or client is None or not (busy or memory):
        return None
    return (pdev, client,
            {n: (b, total.get(n), capacity.get(n, 1)) for n, b in busy.items()},
            {n: size for n, (_r, size) in memory.items()})


class DrmGpus:
    """Every AMD and Intel GPU, plus which processes use them. The sampler and
    the history recorder share ONE instance: usage and power are rates, so
    they need a common baseline. Thread-safe; read() never raises."""

    _RESCAN = 60.0  # look for added or removed cards this often
    _CACHE = 1.5    # the sampler and the recorder may ask back to back

    def __init__(self, clock=None, sysfs="/sys/class/drm", proc="/proc",
                 dev="/dev/dri"):
        self._clock = clock or time.monotonic
        self._sysfs, self._proc, self._dev = sysfs, proc, dev
        self._lock = threading.Lock()
        self._result = None
        self._read_at = 0.0
        self._cards = []
        self._cards_at = None
        self._clients = {}   # (pdev, client id) -> engines at the last read
        self._counters = {}  # sysfs counter file -> value at the last read
        self._failed = False

    def read(self):
        """(gpus, {pid: MiB}, {pid: usage %}, {pid: MiB on a card}); gpus in the
        /snapshot shape, cards before integrated GPUs, in a fixed order."""
        with self._lock:
            now = self._clock()
            if self._result is not None and now - self._read_at < self._CACHE:
                return self._result
            try:
                self._result = self._read(now, now - self._read_at)
            except Exception as e:  # a driver quirk must not stop the sampler
                if not self._failed:
                    self._failed = True
                    log(f"AMD/Intel GPU read failed ({e!r}); those GPUs are left out")
                self._result = ([], {}, {}, {})
            self._read_at = now
            return self._result

    def _find_cards(self):
        cards = []
        known = {c["pdev"]: c["vram"] for c in self._cards}
        try:
            names = sorted(os.listdir(self._sysfs))
        except OSError:
            return cards
        for name in names:
            if not re.fullmatch(r"card\d+", name):
                continue  # "card0-DP-1" is a connector
            card = os.path.join(self._sysfs, name)
            dev = os.path.join(card, "device")
            vendor = _read_num(os.path.join(dev, "vendor"), 16)
            if vendor not in _DRM_VENDORS:
                continue
            device = _read_num(os.path.join(dev, "device"), 16) or 0
            pdev = os.path.basename(os.path.realpath(dev))
            driver = os.path.basename(os.path.realpath(os.path.join(dev, "driver")))
            hwmon = next(iter(sorted(glob.glob(os.path.join(dev, "hwmon", "hwmon*")))), None)
            title = (_read_file(os.path.join(dev, "product_name")) or "").strip()
            if vendor == 0x1002:
                title = title or _amdgpu_ids_name(
                    device, _read_num(os.path.join(dev, "revision"), 16) or 0)
                integrated = hwmon is not None and (_read_file(
                    os.path.join(hwmon, "in1_label")) or "").strip() == "vddnb"
            else:
                integrated = pdev.split(":")[-2:-1] == ["00"]  # always 00:02.0
            cards.append({
                "card": card, "dev": dev, "pdev": pdev, "driver": driver,
                "amd": vendor == 0x1002, "integrated": integrated,
                "hwmon": hwmon, "vram": known.get(pdev),
                "name": (title or _pci_ids_name(vendor, device)
                         or f"{_DRM_VENDORS[vendor]} GPU"),
            })
        cards.sort(key=lambda c: (c["integrated"], c["pdev"]))
        return cards

    def _scan_clients(self):
        """{(pdev, client id): (pid, engines, memory)} over every process this
        user may read. A client shared by several fds or processes counts once."""
        clients = {}
        try:
            pids = [p for p in os.listdir(self._proc) if p.isdigit()]
        except OSError:
            return clients
        for pid in pids:
            fds = os.path.join(self._proc, pid, "fd")
            try:
                names = os.listdir(fds)
            except OSError:
                continue  # another user's process, or it just exited
            for fd in names:
                try:
                    if not os.readlink(os.path.join(fds, fd)).startswith("/dev/dri/"):
                        continue
                except OSError:
                    continue
                info = _parse_drm_fdinfo(
                    _read_file(os.path.join(self._proc, pid, "fdinfo", fd)) or "")
                if info is not None:
                    clients.setdefault(info[:2], (int(pid), info[2], info[3]))
        return clients

    def _counter_delta(self, path):
        """Growth of a sysfs counter since the last read; None the first time
        and when it went backwards (reset or wrap)."""
        cur = _read_num(path)
        prev = self._counters.get(path)
        if cur is None:
            self._counters.pop(path, None)
            return None
        self._counters[path] = cur
        return cur - prev if prev is not None and cur >= prev else None

    def _awake_percent(self, card, elapsed):
        """Share of time the busiest Intel GT was out of its idle state."""
        paths = (glob.glob(os.path.join(card["dev"], "tile*", "gt*", "gtidle",
                                        "idle_residency_ms"))
                 or glob.glob(os.path.join(card["card"], "gt", "gt*",
                                           "rc6_residency_ms"))
                 or glob.glob(os.path.join(card["card"], "power",
                                           "rc6_residency_ms")))
        idle = [d for d in (self._counter_delta(p) for p in paths) if d is not None]
        if not idle or elapsed <= 0:
            return None
        return 100.0 * (1.0 - min(idle) / (elapsed * 1000.0))

    @staticmethod
    def _temperature(hwmon):
        """The chip's own sensor: "edge" (AMD) or "pkg" (Intel), else the first
        one; never the memory sensors that may sit next to it."""
        found = []
        for path in glob.glob(os.path.join(hwmon, "temp*_input")):
            t = _millidegrees(path)
            if t is not None:
                label = (_read_file(path[:-len("input")] + "label") or "").strip()
                index = int(re.sub(r"\D", "", os.path.basename(path)) or 0)
                found.append((label not in ("edge", "pkg"), index, t))
        return min(found)[2] if found else None

    def _power(self, card, elapsed):
        if card["integrated"]:
            return None
        for name in ("power1_average", "power1_input"):
            microwatts = _read_num(os.path.join(card["hwmon"], name))
            if microwatts is not None:
                return round(microwatts / 1e6, 1)
        for name in ("energy1_input", "energy2_input"):
            path = os.path.join(card["hwmon"], name)
            if os.path.exists(path):
                microjoules = self._counter_delta(path)
                if microjoules is None or elapsed <= 0:
                    return None
                return round(microjoules / 1e6 / elapsed, 1)
        return None

    def _read(self, now, elapsed):
        if self._cards_at is None or now - self._cards_at >= self._RESCAN:
            self._cards, self._cards_at = self._find_cards(), now
        if not self._cards:
            return [], {}, {}, {}

        clients = self._scan_clients()
        engines = {}   # pdev -> {engine: usage %}
        by_pid = {}    # (pid, pdev, engine) -> usage %
        on_card = {}   # pdev -> {pid: bytes of card memory in use}
        proc_mem, proc_util = {}, {}
        for key, (pid, eng, memory) in clients.items():
            before = self._clients.get(key, {})
            for name, (busy, total, capacity) in eng.items():
                if name not in before:
                    continue
                spent = busy - before[name][0]
                window = (elapsed * 1e9 if total is None
                          else total - (before[name][1] or 0))
                pct = (100.0 * spent / window / capacity
                       if spent > 0 and window > 0 else 0.0)
                card = engines.setdefault(key[0], {})
                card[name] = card.get(name, 0.0) + pct
                slot = (pid, key[0], name)
                by_pid[slot] = by_pid.get(slot, 0.0) + pct
            for region, size in memory.items():
                if region.startswith(("vram", "local")):
                    pids = on_card.setdefault(key[0], {})
                    pids[pid] = pids.get(pid, 0) + size
                if region != "cpu" and not region.startswith("stolen"):
                    proc_mem[pid] = proc_mem.get(pid, 0.0) + size / 1048576.0
        self._clients = {k: v[1] for k, v in clients.items()}
        for (pid, _pdev, _name), pct in by_pid.items():
            proc_util[pid] = max(proc_util.get(pid, 0.0), pct)

        gpus, proc_vram = [], {}
        for card in self._cards:
            used = on_card.get(card["pdev"], {})
            gpu = self._read_card(card, elapsed, engines.get(card["pdev"]),
                                  sum(used.values()))
            if gpu is not None:
                gpus.append(gpu)
            if 0 < (card["vram"] or 0) < _GIB:
                continue  # RAM set aside for built-in graphics, see _read_card
            for pid, size in used.items():
                proc_vram[pid] = proc_vram.get(pid, 0.0) + size / 1048576.0
        return gpus, proc_mem, proc_util, proc_vram

    def _read_card(self, card, elapsed, engines, client_vram):
        asleep = (_read_file(os.path.join(card["dev"], "power", "runtime_status"))
                  or "").strip() == "suspended"
        used = temp = power = None
        if card["amd"]:
            card["vram"] = _read_num(os.path.join(card["dev"], "mem_info_vram_total"))
        elif card["vram"] is None and not asleep:
            node = glob.glob(os.path.join(card["dev"], "drm", "renderD*"))
            card["vram"] = (_intel_vram_total(
                os.path.join(self._dev, os.path.basename(node[0])), card["driver"])
                if node and not card["integrated"] else 0)
        if asleep:
            usage = 0.0
        else:
            awake = None if card["amd"] else self._awake_percent(card, elapsed)
            usage = (_read_num(os.path.join(card["dev"], "gpu_busy_percent"))
                     if card["amd"] else None)
            if usage is None and engines:
                usage = max(engines.values())
            if usage is None:
                usage = awake
            used = (_read_num(os.path.join(card["dev"], "mem_info_vram_used"))
                    if card["amd"] else client_vram)
            if card["hwmon"]:
                temp = self._temperature(card["hwmon"])
                power = self._power(card, elapsed)
        if usage is None:
            return None  # no reading (yet) is not 0 %
        total = card["vram"] or 0
        if total < _GIB:
            total = 0  # the bit of RAM set aside for a CPU's built-in graphics
        return {
            "usage": round(min(100.0, max(0.0, float(usage))), 1),
            "temperature": temp,
            "memoryUsedGB": round(min(used or 0, total) / _GIB, 2),
            "memoryTotalGB": round(total / _GIB, 2),
            "name": card["name"],
            "powerW": power,
            "throttleReasons": None,
        }


class Sampler(threading.Thread):
    """1 Hz collector; caches the latest snapshot for HTTP handlers.

    Pure-stdlib collection: /proc/stat, /proc/meminfo, /proc/net/dev,
    /proc/diskstats, /proc/<pid>/{stat,statm,cmdline}, /sys hwmon + thermal
    zones, nvidia-smi (cached, 2 s) when an NVIDIA GPU is present, and
    DrmGpus for AMD and Intel ones.
    A full collect costs a few ms on a ~300-process box — far cheaper than
    the Windows agent's psutil+PDH chain — so the period discipline below
    keeps the live cadence exact without back-to-back collects.
    """

    def __init__(self, config: dict, clock=None):
        super().__init__(daemon=True, name="coregauge-sampler")
        self.config = config
        self.snapshot = None
        self.started = time.time()
        self._proc_map = {}           # pid -> [ticks, last_mono, start_ticks]
        self._last_cpu = _cpu_times() or (0, 0)
        self._last_cpu_per_core = _cpu_times_per_core() or []
        self._last_net = _net_counters()
        self._last_disk = _disk_counters()
        self._last_tick = time.monotonic()
        self._gpus = []               # every GPU, NVIDIA first, then DrmGpus
        self._gpu = None              # the main one: _gpus[0]
        self._nvidia = []             # the NVIDIA part of _gpus
        self._drm = DrmGpus(clock)    # AMD + Intel; shared with the recorder
        self._last_gpu_poll = 0.0
        self._gpu_proc_mem = {}       # pid -> MiB (nvidia-smi compute apps)
        self._gpu_proc_util = {}      # pid -> util % (nvidia-smi pmon)
        self._gpu_power_unsupported = False  # power.draw "[N/A]": stop
        # retrying every cycle (review r16-N7); resets on agent restart
        self._smi_style = None          # nvidia-smi field spelling that
                                        # worked (r17-N7); resets on restart
        self._smi_backoff_until = None  # r18: skip extras this long after a timeout
        self._gpu_main_backoff_until = None  # r25-B2: main-query timeout backoff (monotonic) — gates ONLY the main query; extras keeps _smi_backoff_until
        self._power_only_set_at = None  # r19-Q1b: when power_only settled (re-probe clock)
        self._combined_fails = 0        # r20-Q2a: consecutive settled-spelling failures
        self._combined_retry_at = None  # r20-Q2a: when to retry the combined query
        self._clock = clock or time.monotonic  # r22: injectable (sweep tests)
        self._last_gpu_proc_poll = 0.0
        self._gpu_proc_logged = set()
        self._os_version = get_os_version()
        self._pc_name = platform.node()
        # Adaptive live/idle update mode (see run() + note_activity()):
        self._last_activity = time.time()  # last authenticated client req
        self._collect_lock = threading.Lock()  # loop vs on-demand collect
        self._last_collect_mono = time.monotonic()
        # Power scheduler state (sleep-fallback process):
        self._power_sleeper = None  # Popen of the pending fallback sleeper
        self._power_sleeper_lock = threading.Lock()

    # ---- Adaptive update mode (live vs idle) ----
    # "Live" = a client made an authenticated request within
    # liveWindowSeconds (phone app open / desktop client polling): collect
    # at sampleIntervalSeconds. "Idle" = clients quiet: collect at most
    # every idleUpdateSeconds — the snapshot keeps being served but
    # refreshes lazily. The FIRST /snapshot after idle pulls a synchronous
    # on-demand collect (handler thread, under _collect_lock) so a reopened
    # app sees fresh data immediately. /health pings do NOT count as
    # activity (monitoring loops must not keep the agent live).
    def note_activity(self) -> None:
        self._last_activity = time.time()

    def _is_live(self) -> bool:
        return (time.time() - self._last_activity) <= self._cfg_num(
            "liveWindowSeconds", 10.0, 1.0, 600.0)

    def _cfg_num(self, key: str, default: float, lo: float, hi: float) -> float:
        """Validated config read — a hand-edited bad value never raises."""
        raw = self.config.get(key, default)
        try:
            if isinstance(raw, bool):
                raise ValueError("boolean is not a number")
            val = float(raw)
            if not math.isfinite(val):
                raise ValueError("non-finite number")
            if not (lo <= val <= hi):
                val = min(max(val, lo), hi)
            return val
        except (TypeError, ValueError, OverflowError):
            return float(default)

    def snapshot_age(self) -> float:
        if self.snapshot is None:
            return float("inf")
        return time.monotonic() - self._last_collect_mono

    def collect_now(self) -> None:
        """On-demand synchronous collect (handler thread). Serialized with
        the sampler loop by _collect_lock; skips if another thread already
        refreshed within the last 2 s."""
        with self._collect_lock:
            if (self.snapshot is not None
                    and (time.monotonic() - self._last_collect_mono) <= 2.0):
                return
            self.snapshot = self._collect()
            self._last_collect_mono = time.monotonic()

    # ---- GPUs (polled every ~2 s, cached) ----
    def _poll_gpu(self, now: float) -> None:
        """Refresh _gpus / _gpu. The first entry is the main GPU: the one the
        "gpu" key carries for clients that predate "gpus"."""
        if now - self._last_gpu_poll < 2.0:
            return
        self._last_gpu_poll = now
        self._nvidia = self._poll_nvidia(now)
        self._gpus = self._nvidia + self._drm.read()[0]
        self._gpu = self._gpus[0] if self._gpus else None

    # Same query as the Windows agent: it works verbatim on Linux, including
    # WSL2 GPU passthrough. nvidia-smi prints one row per card, always in the
    # same order.
    def _poll_nvidia(self, now: float) -> list:
        """Every NVIDIA GPU; [] when there is none or the driver hangs."""
        # r23-B1: a hung driver must not cost a 6 s spawn every cycle.
        # r25-B2: the main query gets its OWN deadline field in the
        # sampler clock domain — sharing _smi_backoff_until with extras
        # meant one main timeout (wall clock, pre-r25) blocked extras
        # for ~56 years (monotonic never reaches wall+30).
        if (self._gpu_main_backoff_until is not None
                and now < self._gpu_main_backoff_until):
            return []  # r25-Q3 rule: gated => never the old readings
        status, out, _err = _gpu_spawn(_GPU_QUERY_FIELDS, _GPU_MAIN_TIMEOUT,
                                       self._clock)
        if status == "timeout":
            # Hung driver (or wedge latch): back off, drop the readings.
            self._gpu_main_backoff_until = now + self._SMI_EXTRAS_BACKOFF
            return []
        if status != "ok":
            # r24 semantics (1:1 mirror of the Windows repo): an error
            # result drops the cards instead of keeping the last good
            # readings stale — a driver hiccup shows "gpu unavailable",
            # not old numbers.
            return []
        rows = _parse_nvidia_rows(out)
        if not any(rows):
            return []
        # Power-user extras: tolerant power.draw + throttle bitmask. A
        # SEPARATE query on purpose — the strict 5-field parse above must
        # not degrade on old drivers missing clocks_event_reasons. Both
        # fields degrade independently to null.
        extras = self._poll_gpu_extras()
        for i, gpu in enumerate(rows):
            if gpu is not None:
                gpu["powerW"], gpu["throttleReasons"] = (
                    extras[i] if i < len(extras) else (None, None))
        return [gpu for gpu in rows if gpu is not None]

    _SMI_EXTRAS_BACKOFF = 30.0  # seconds; r18: a hung driver must not cost
                                # an extras timeout every cycle
    _POWER_ONLY_REPROBE = 600.0  # r19-Q1b: power_only may be a misread of a
                                 # transient first-probe error — re-probe the
                                 # combined spellings every 10 min
    _SMI_COMBINED_RETRY = 30.0   # r20-Q2a: degraded mode retries the combined
                                 # query this often (power-only meanwhile)

    @staticmethod
    def _is_invalid_field(err):
        """True when nvidia-smi reports the FIELD NAME as unknown (not a
        transient busy/driver error). The only evidence that justifies
        settling on power_only (r19-Q1b): a boot-time "NVML busy" must not
        lock out throttle data for the whole run."""
        return bool(err) and "is not a valid field" in err.lower()

    def _parse_extras(self, out):
        """[(power_w, throttle)], one per card, from an ok query. Without a
        second column (the power-only query) throttle is None."""
        rows = [[s.strip() for s in line.split(",")]
                for line in out.strip().splitlines()]
        if rows and all(r[0].startswith("[") for r in rows):
            # A bracket placeholder ("[N/A]", "[Not Supported]", ...) on every
            # card: power is unsupported here, so stop retrying it.
            self._gpu_power_unsupported = True
        return [(self._power_value(r[0]),
                 _parse_throttle_reasons(r[1]) if len(r) >= 2 else None)
                for r in rows]

    def _poll_gpu_extras(self):
        """[(powerW, throttleReasons)], one per card, from tolerant nvidia-smi
        queries; [] when nothing can be read.
        Never raises; fields degrade to None independently. Runs inside
        the same 2 s gate as _poll_gpu. Subprocess timeout is 2 s.
        Spelling memory (_smi_style: None|modern|legacy|power_only, r18):
        the first spelling that works is remembered. r19 refinements:
        power_only settles ONLY on invalid-field stderr evidence and
        re-probes the combined spellings every _POWER_ONLY_REPROBE
        seconds; ANY failing query (error or timeout) puts extras on the
        30 s backoff, so a dead driver (NVML version mismatch etc.) costs
        ~3 spawns per 30 s instead of 3 per cycle. Any bracket placeholder
        in power.draw ("[N/A]", "[Not Supported]", ...) on every card sets
        _gpu_power_unsupported."""
        rows = []
        now = self._clock()
        if (self._smi_backoff_until is not None
                and now < self._smi_backoff_until):
            return []
        style = self._smi_style
        if style == "power_only":
            if now - (self._power_only_set_at or 0.0) >= self._POWER_ONLY_REPROBE:
                # r20-Q2b: stamp the reprobe start — if it fails transiently
                # the style stays power_only and the next reprobe waits
                # another 10 min (was: the reprobe fired EVERY cycle until
                # it settled — 3 spawns/cycle).
                self._power_only_set_at = now
                self._combined_fails = 0        # r21: fresh discovery attempt
                self._combined_retry_at = None
                style = None  # r19-Q1b: re-probe the combined spellings
            else:
                if self._gpu_power_unsupported:
                    return []  # r21-A: [N/A] power — nothing to gain
                status, out, _err = self._smi("power.draw")
                if status == "timeout":
                    self._smi_backoff_until = now + self._SMI_EXTRAS_BACKOFF
                    return []
                if status == "ok" and out:
                    rows = self._parse_extras(out)
                return rows
        # r20-Q2a + r21-Q2: degraded mode — a probe phase that keeps failing
        # (a settled spelling, or undetermined discovery) drops to power-only
        # per cycle (1 spawn) and retries the probe phase every
        # _SMI_COMBINED_RETRY seconds. Undetermined keeps style None so a
        # real answer can still settle it (path D was: 3 spawns per cycle
        # forever — 90 spawns/60 s, reviewer-measured).
        if (self._combined_fails >= 3
                and now < (self._combined_retry_at or 0.0)):
            if self._gpu_power_unsupported:
                return []  # r21-A: nothing useful to spawn
            status, out, _err = self._smi("power.draw")
            if status == "timeout":
                self._smi_backoff_until = now + self._SMI_EXTRAS_BACKOFF
                return []
            if status == "ok" and out:
                rows = self._parse_extras(out)
            else:
                self._smi_backoff_until = now + self._SMI_EXTRAS_BACKOFF
            return rows
        legacy = style == "legacy"
        fields = ("power.draw,clocks_throttle_reasons.active" if legacy
                  else "power.draw,clocks_event_reasons.active")
        status, out, err = self._smi(fields)
        if status == "timeout":
            self._smi_backoff_until = now + self._SMI_EXTRAS_BACKOFF
            return []
        if status == "ok":
            self._combined_fails = 0
            if style is None:
                self._smi_style = "legacy" if legacy else "modern"
            return self._parse_extras(out)
        # status == "error" (driver responsive; spelling wrong or driver busy):
        if style in ("modern", "legacy"):
            # r20-Q2a: count settled-spelling failures; after 3 in a row
            # degraded mode kicks in (above).
            self._combined_fails += 1
            if self._combined_fails >= 3:
                self._combined_retry_at = now + self._SMI_COMBINED_RETRY
        invalid = self._is_invalid_field(err)
        legacy_invalid = False  # r22: settle needs BOTH spellings invalid
        if style is None and not legacy:
            # undetermined: try the legacy spelling (< ~530 drivers) once
            status, out, _err = self._smi("power.draw,clocks_throttle_reasons.active")
            if status == "timeout":
                self._smi_backoff_until = now + self._SMI_EXTRAS_BACKOFF
                return []
            if status == "ok":
                self._smi_style = "legacy"
                self._combined_fails = 0
                return self._parse_extras(out)
            # r21-Q2: BOTH spellings failed (power may still work) — count
            # the discovery failure so path D degrades instead of spawning
            # 3x per cycle forever.
            legacy_invalid = self._is_invalid_field(_err)  # r22 settle gate
            self._combined_fails += 1
            if self._combined_fails >= 3:
                self._combined_retry_at = now + self._SMI_COMBINED_RETRY
        # combined spellings unusable: power alone...
        if not self._gpu_power_unsupported:
            status, out, _err = self._smi("power.draw")
            if status == "timeout":
                self._smi_backoff_until = now + self._SMI_EXTRAS_BACKOFF
                return []
            if status == "ok" and out:
                rows = self._parse_extras(out)
                if self._smi_style is None and invalid and legacy_invalid:
                    # settle ONLY when BOTH spellings came back invalid-field
                    # (r22, reviewer Q1: modern-invalid + legacy-busy used to
                    # settle on modern's evidence alone — a <530 driver with
                    # a busy legacy query at boot lost 10 min of throttle
                    # data until the reprobe; now: counted discovery fail).
                    self._smi_style = "power_only"
                    self._power_only_set_at = now
            else:
                # r19-Q1a: every query failed (driver mismatch etc.) — put
                # the error case on the same 30 s backoff
                self._smi_backoff_until = now + self._SMI_EXTRAS_BACKOFF
        else:
            # power known unsupported AND combined unusable: stop re-probing
            # every cycle too (r19-Q1a)
            self._smi_backoff_until = now + self._SMI_EXTRAS_BACKOFF
        return rows

    @staticmethod
    def _power_value(raw):
        """power.draw field -> watts (1 dp), or None ("[N/A]", garbage)."""
        try:
            return round(float(raw), 1)
        except ValueError:
            return None

    def _smi(self, query_fields):
        """nvidia-smi --query-gpu=<query_fields> --format=csv,noheader,nounits
        -> ("ok"|"error"|"timeout", stdout_or_None, diagnostic_or_None);
        never raises. Thin wrapper over the shared bounded spawn shape
        _gpu_spawn (r23-B1: ONE Popen shape for every nvidia-smi spawn —
        kill()+communicate(timeout=1) in its own try, plus the wedge
        latch for a kernel-stuck driver); 2 s timeout. The status lets
        callers tell "field name wrong" (fall back once) from "driver
        hung" (stop this cycle)."""
        return _gpu_spawn(query_fields, 2.0, self._clock)

    # ---- Per-process GPU stats (Linux analogue of the Windows PDH
    # "GPU Process Memory" / "GPU Engine" counters) ----
    # Memory: nvidia-smi --query-compute-apps=pid,used_memory (CUDA
    # contexts only) and the "fb" column of nvidia-smi pmon -c 1 -s um
    # (every process on the card, games too). Utilization: the same pmon's
    # SM%. Both are polled on the same 2 s cycle as the GPU object and
    # cached; either source can degrade to null independently.
    # PULSE_GPU_PROC=0 disables the extra subprocesses entirely (lean
    # mode) — the fields then stay null, which the protocol explicitly
    # allows.
    # AMD and Intel processes come from DrmGpus' fdinfo scan instead.
    def _gpu_process_stats(self):
        """({pid: GPU MiB}, {pid: utilization %}, {pid: MiB on a card}) across
        every GPU: memory adds up, utilization is the busiest GPU's. NVIDIA
        only reports memory on the card. Never raises."""
        mem, util = (dict(d) for d in self._nvidia_process_stats())
        vram = dict(mem)
        _gpus, drm_mem, drm_util, drm_vram = self._drm.read()
        for pid, val in drm_mem.items():
            mem[pid] = mem.get(pid, 0.0) + val
        for pid, val in drm_util.items():
            util[pid] = max(util.get(pid, 0.0), val)
        for pid, val in drm_vram.items():
            vram[pid] = vram.get(pid, 0.0) + val
        return mem, util, vram

    def _nvidia_process_stats(self):
        """The NVIDIA part of _gpu_process_stats."""
        if not self._nvidia:
            return {}, {}
        if os.environ.get("PULSE_GPU_PROC", "1") == "0":
            return {}, {}
        now = time.monotonic()
        # r25: a hung main driver gates these too — a slow-but-alive
        # driver must not cost up to 14 s per process-stats cycle.
        if (self._gpu_main_backoff_until is not None
                and now < self._gpu_main_backoff_until):
            return self._gpu_proc_mem, self._gpu_proc_util
        # Interval is a config knob (default 2 s): these two nvidia-smi
        # subprocesses are the dominant recurring wall cost on GPU boxes
        # (~150-300 ms per cycle), so laptop users can raise it to 5-10 s.
        proc_iv = self._cfg_num("gpuProcIntervalSeconds", 2.0, 1.0, 60.0)
        if now - self._last_gpu_proc_poll < proc_iv:
            return self._gpu_proc_mem, self._gpu_proc_util
        self._last_gpu_proc_poll = now
        mem_out, util_out = {}, {}
        # r23-B1: bounded spawn shape (shared wedge latch) — these two
        # per-process queries were the last subprocess.run nvidia-smi
        # call sites on Linux. "error" (rc!=0 / empty stdout) stays
        # silent like the old rc!=0 path; only a real TIMEOUT (kernel-
        # stuck driver) logs, once.
        status, out, _err = _gpu_spawn_argv(
            ["nvidia-smi", "--query-compute-apps=pid,used_memory",
             "--format=csv,noheader,nounits"], 6.0)
        if status == "timeout":
            if "mem" not in self._gpu_proc_logged:
                self._gpu_proc_logged.add("mem")
                log("gpu process stats: compute-apps query TIMED OUT "
                    "(driver timed out); gpuMemoryMB stays null")
        elif status == "ok":
            for line in (out or "").strip().splitlines():
                parts = [p.strip() for p in line.split(",")]
                if len(parts) >= 2 and parts[0].isdigit():
                    try:
                        # One row per card the process uses.
                        pid = int(parts[0])
                        mem_out[pid] = mem_out.get(pid, 0.0) + float(parts[1])
                    except ValueError:
                        continue
        status, out, _err = _gpu_spawn_argv(
            ["nvidia-smi", "pmon", "-c", "1", "-s", "um"], 8.0)
        if status == "timeout":
            if "util" not in self._gpu_proc_logged:
                self._gpu_proc_logged.add("util")
                log("gpu process stats: pmon query TIMED OUT "
                    "(driver timed out); gpuUtilPercent stays null")
        elif status == "ok":
            lines = (out or "").strip().splitlines()
            pid_i = sm_i = fb_i = None
            body_start = 0
            fb_mem = {}
            for i, line in enumerate(lines):
                if line.startswith("#"):
                    cols = [c.strip() for c in line.lstrip("#").split()]
                    if "pid" in cols:
                        pid_i = cols.index("pid")
                    if "sm" in cols:
                        sm_i = cols.index("sm")
                    if "fb" in cols:
                        fb_i = cols.index("fb")
                    body_start = i + 1
                    continue
            if pid_i is not None and sm_i is not None:
                for line in lines[body_start:]:
                    f = line.split()
                    if len(f) <= max(pid_i, sm_i, fb_i or 0):
                        continue
                    try:
                        pid = int(f[pid_i])
                        if fb_i is not None and f[fb_i] not in ("-", "N/A"):
                            # Compute and graphics rows of one process on one
                            # card (first column) report the same memory.
                            on_card = fb_mem.setdefault(pid, {})
                            on_card[f[0]] = max(on_card.get(f[0], 0.0),
                                                float(f[fb_i]))
                        sm = f[sm_i]
                        if sm in ("-", "N/A"):
                            continue
                        val = float(sm)
                    except ValueError:
                        continue
                    # One row per (gpu, pid, engine type): report the
                    # busiest row per pid (largest-sum semantics of the
                    # Windows GPU Engine counter).
                    if val > util_out.get(pid, 0.0):
                        util_out[pid] = val
            for pid, on_card in fb_mem.items():
                mem_out[pid] = max(mem_out.get(pid, 0.0), sum(on_card.values()))
        self._gpu_proc_mem = mem_out
        self._gpu_proc_util = util_out
        return mem_out, util_out

    def _collect_processes(self):
        now_mono = time.monotonic()
        cores = max(1, os.cpu_count() or 1)
        gpu_mem, gpu_util, vram = self._gpu_process_stats()  # all {} if absent
        entries = []
        seen = set()
        try:
            pids = os.listdir("/proc")
        except OSError:
            pids = []
        for d in pids:
            if not d.isdigit():
                continue
            try:
                pid = int(d)
            except ValueError:
                continue
            if pid <= 0:
                continue
            st = _proc_stat(pid)
            if st is None:
                continue  # exited between listdir and stat
            name, state, ppid, ticks, start = st
            seen.add(pid)
            prev = self._proc_map.get(pid)
            if prev is None or prev[2] != start:
                # New pid or the kernel reused this pid for a different
                # process: baseline tick, 0% this round (psutil parity).
                self._proc_map[pid] = [ticks, now_mono, start]
                cpu_raw = 0.0
            else:
                dt = max(1e-6, now_mono - prev[1])
                cpu_raw = ((ticks - prev[0]) / _CLK_TCK) / dt * 100.0
                prev[0] = ticks
                prev[1] = now_mono
            if state == "Z":
                cpu_raw = 0.0  # zombie: dead, awaiting reap — no CPU accrues
            mem_mb = _proc_rss_bytes(pid) / 1e6
            # Task-Manager-style normalization: 100% = all cores busy.
            cpu = min(100.0, cpu_raw / cores)
            entries.append({
                "pid": pid,
                "name": name or "?",
                "cpuUsage": round(cpu, 1),
                "memoryMB": round(mem_mb, 1),
                "gpuMemoryMB": _round_gpu_mb(gpu_mem.get(pid)),
                "vramMB": _round_gpu_mb(vram.get(pid, 0.0 if pid in gpu_mem else None)),
                "gpuUtilPercent": _round_gpu_util(gpu_util.get(pid)),
                "isSystem": pid <= 4 or ppid == 2 or _is_system_proc(name, ppid),
            })
        # prune dead pids
        self._proc_map = {p: v for p, v in self._proc_map.items() if p in seen}

        cap = int(self.config.get("processListCap", 100))
        top = int(self.config.get("topPerMetric", 60))
        return _merge_top_processes(entries, cap, top)

    def _collect(self) -> dict:
        now = time.monotonic()
        elapsed = max(0.001, now - self._last_tick)
        self._last_tick = now

        cpu = _cpu_times()
        if cpu is None:
            cpu_pct = 0.0
        else:
            dbusy = cpu[0] - self._last_cpu[0]
            dtotal = cpu[1] - self._last_cpu[1]
            self._last_cpu = cpu
            cpu_pct = (dbusy / dtotal * 100.0) if dtotal > 0 else 0.0
        # Per-core deltas (power-user round): same convention as the
        # aggregate. A failed read keeps the old baseline so the next
        # successful read is still a valid average; a length change
        # (core hotplug/offline) skips one tick and re-baselines.
        per_core = None
        cur_pc = _cpu_times_per_core()
        if cur_pc:
            if len(cur_pc) == len(self._last_cpu_per_core):
                vals = []
                for (b1, t1), (b0, t0) in zip(cur_pc, self._last_cpu_per_core):
                    dt = t1 - t0
                    # r23-Q4: clamp to 0..100 like the aggregate — Windows
                    # per-CPU idle counters can step slightly backwards,
                    # giving -0.3 or 100.4 without the clamp. (No-op on
                    # Linux — /proc/stat counters are monotonic — but the
                    # two repos' _collect bodies stay identical.)
                    vals.append(min(100.0, max(0.0, round(
                        (b1 - b0) / dt * 100.0, 1)))
                        if dt > 0 else 0.0)
                per_core = vals
            self._last_cpu_per_core = cur_pc
        clock = _cpu_clock_mhz()

        mem_total, mem_avail = _mem_counters()
        swap_total, swap_free = _swap_counters()
        net = _net_counters()
        disk = _disk_counters()
        net_dkb = max(0.0, (net[0] - self._last_net[0]) / elapsed / 1024.0)
        net_ukb = max(0.0, (net[1] - self._last_net[1]) / elapsed / 1024.0)
        self._last_net = net
        d_r = max(0.0, (disk[0] - self._last_disk[0]) / elapsed / 1e6)
        d_w = max(0.0, (disk[1] - self._last_disk[1]) / elapsed / 1e6)
        self._last_disk = disk

        disk_used_gb, disk_total_gb = _disk_usage()
        disk_used_gb /= 1e9
        disk_total_gb /= 1e9

        self._poll_gpu(self._clock())  # r25-B2: one clock domain (monotonic — extras compares against self._clock())

        return {
            # Snapshot shape version (PROTOCOL.md "Snapshot schema versioning"):
            # additive fields never bump it; removals, renames and semantic
            # changes do. Old clients ignore the field; new clients treat a
            # missing value as 1.
            "schema": 1,
            # RFC 3339 UTC with the Z designator, exactly as PROTOCOL.md documents
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "pcName": self._pc_name,
            "osVersion": self._os_version,
            "uptime": round(_uptime_seconds(), 1),
            "cpu": {
                "usage": round(cpu_pct, 1),
                "temperature": _cpu_temperature(),
                "clockSpeed": clock,
                "cores": os.cpu_count() or 0,
                "perCore": per_core,
            },
            "gpu": self._gpu,
            "gpus": self._gpus,
            "memory": {
                "usedGB": round((mem_total - mem_avail) / 1e9, 2),
                "totalGB": round(mem_total / 1e9, 2),
                # power-user round: null when no pagefile/swap configured
                "swap": ({"usedGB": round(max(0.0, swap_total - swap_free) / 1e9, 2),
                          "totalGB": round(swap_total / 1e9, 2)}
                         if swap_total > 0 else None),
            },
            "disk": {
                "readMBs": round(d_r, 2),
                "writeMBs": round(d_w, 2),
                "usedGB": round(disk_used_gb, 1),
                "totalGB": round(disk_total_gb, 1),
            },
            "network": {
                "downloadKBs": round(net_dkb, 1),
                "uploadKBs": round(net_ukb, 1),
            },
            # power-user round: PSI stall percentages (Linux-only; the
            # Windows agent emits null — PROTOCOL.md).
            "pressure": _pressure(),
            "processes": self._collect_processes(),
        }

    def run(self):
        # Interval is validated EVERY tick: a bad config value must never kill
        # the sampler thread. A dead sampler means permanent 503s that the
        # supervisor cannot see (the process itself stays healthy).
        interval = float(DEFAULT_CONFIG["sampleIntervalSeconds"])
        fails = 0
        was_live = True  # quiet startup log; transitions get logged
        while True:
            tick_start = time.monotonic()
            # Adaptive cadence: live (client active) -> every interval;
            # idle (clients quiet) -> at most every idleUpdateSeconds.
            live = self._is_live()
            target = interval if live else self._cfg_num(
                "idleUpdateSeconds", 60.0, 5.0, 86400.0)
            if live is not was_live:
                log(f"sampler update mode: {'live' if live else 'idle'} "
                    f"(collect every {target:g}s)")
                was_live = live
            age = time.monotonic() - self._last_collect_mono
            collected = False
            try:
                raw = self.config.get("sampleIntervalSeconds", 1.0)
                if (isinstance(raw, (int, float)) and not isinstance(raw, bool)
                        and 0.1 <= float(raw) <= 60.0):
                    interval = float(raw)
                if self.snapshot is None or live or age >= target:
                    with self._collect_lock:
                        self.snapshot = self._collect()
                        self._last_collect_mono = time.monotonic()
                    collected = True
                    fails = 0
            except Exception as e:  # keep serving the last good snapshot
                fails += 1
                log(f"sampler error ({e})" + (f" x{fails}" if fails > 2 else ""))
                if fails > 5:
                    time.sleep(5)
                    continue
            # PERIOD discipline (PROTOCOL.md promises a ~1 Hz update rate):
            # sleep only the REMAINDER of each tick; if a collect outlives
            # the interval the loop runs back-to-back (period = collect
            # time, the best achievable at that interval). Pinned by
            # test_sampler_period.py.
            elapsed = time.monotonic() - tick_start
            if collected:
                remaining = target - elapsed
            else:
                # idle + fresh enough: skip; wake within 1 s to notice a
                # mode flip (or at the deadline to collect).
                remaining = min(1.0,
                                (self._last_collect_mono + target)
                                - time.monotonic())
            if not live:
                # cap idle sleeps at 2 s so a client arriving mid-sleep
                # flips the loop back to live cadence promptly
                remaining = min(remaining, 2.0)
            if remaining > 0.0:
                time.sleep(remaining)


# ---- /history (PROTOCOL.md): recorder, JSONL persistence, pure response ----
# History recorder specification (see PROTOCOL.md). Additive only —
# the snapshot `schema` stays 1.

HISTORY_SCHEMA = 1
HISTORY_INTERVAL = 15        # seconds — the grid every sample t lands on
HISTORY_DIR_NAME = "history"
HISTORY_FSYNC_EVERY = 20     # lines between fsyncs (plus one at shutdown)
HISTORY_MAX_LIMIT = 2000
HISTORY_DEFAULT_LIMIT = 1000


def _reject_constant(name):
    """json.loads accepts NaN/Infinity tokens by default; the writer uses
    allow_nan=False, so such a token in a day file is foreign corruption.
    Reject it (ValueError -> the line is skipped like any unparseable
    line) instead of letting it poison the deque or abort a repair
    (round-8 LOW)."""
    raise ValueError(f"non-finite constant in history file: {name}")


def _rfc3339(epoch: float) -> str:
    """The wire timestamp form: RFC 3339 UTC with the Z designator."""
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_RFC3339_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")


def _parse_rfc3339(value):
    """epoch seconds for the wire form (RFC 3339 UTC with Z, optional
    fractional seconds — amendment 10), or None. Deliberately strict: a
    numeric offset or anything else is a 400, not a guess."""
    if not isinstance(value, str) or not _RFC3339_UTC_RE.match(value):
        return None
    body = value[:-1]
    try:
        return datetime.fromisoformat(body).replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        # Python <3.11 fromisoformat rejects non-3/6 fractional digit counts.
        fmt = "%Y-%m-%dT%H:%M:%S.%f" if "." in body else "%Y-%m-%dT%H:%M:%S"
        try:
            return datetime.strptime(body, fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            return None


def _finite_or_none(x):
    """Amendment 4: one NaN/inf token makes the app's whole page fail to
    decode. Non-finite numbers become null; _write_sample's
    allow_nan=False is the belt-and-braces behind this guard."""
    if x is None:
        return None
    try:
        val = float(x)
    except (TypeError, ValueError):
        return None
    return val if math.isfinite(val) else None


def _round_or_none(val, ndigits):
    """round(_finite_or_none(val), ndigits); None passes through."""
    val = _finite_or_none(val)
    return None if val is None else round(val, ndigits)


def _dev_delta(prev, cur, idx):
    """(total, reset) for one counter family (amendment 3): sum the
    per-device deltas across devices present in BOTH snapshots; a device
    whose counters went backwards (interface down/up, hotplug, 32-bit
    wrap) is excluded and flags a reset — the caller nulls that field for
    this window instead of clamping to 0. New devices join at the next
    tick; vanished ones drop out. (None, False) when a snapshot is
    missing."""
    if prev is None or cur is None:
        return None, False
    total = 0
    reset = False
    for dev, pair in cur.items():
        old = prev.get(dev)
        if old is None:
            continue  # new device: joins at the next tick
        delta = pair[idx] - old[idx]
        if delta < 0:
            reset = True
            continue
        total += delta
    return total, reset


def _swap_counters():
    """(SwapTotal bytes, SwapFree bytes) from /proc/meminfo; (0, 0) when no
    swap is reported. History samples carry swapUsedGB (spec)."""
    txt = _read_file("/proc/meminfo")
    if not txt:
        return 0, 0
    total = free = 0
    for line in txt.splitlines():
        try:
            if line.startswith("SwapTotal:"):
                total = int(line.split()[1]) * 1024
            elif line.startswith("SwapFree:"):
                free = int(line.split()[1]) * 1024
        except (ValueError, IndexError):
            continue
    return total, free


AGENT_ID_PATH = os.path.join(HERE, "agent_id.json")


def _load_agent_id() -> str:
    """Stable per-install identity (PROTOCOL.md /history). uuid4 on first
    run, saved next to config.json, never changes — the app keys its
    per-PC history store by it, because host:port changes with DHCP. A
    corrupt file is regenerated LOUDLY: silently minting a new identity
    every boot would orphan every stored history."""
    try:
        with open(AGENT_ID_PATH, "r", encoding="utf-8") as f:
            val = json.load(f)
        aid = val.get("agentId") if isinstance(val, dict) else None
        if isinstance(aid, str) and aid:
            return aid
        log("agent_id.json is corrupt; regenerating the agent identity")
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as e:
        log(f"agent_id.json unreadable ({e}); regenerating the agent identity")
    aid = str(uuid.uuid4())
    try:
        tmp = AGENT_ID_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"agentId": aid}, f)
        os.replace(tmp, AGENT_ID_PATH)
    except OSError as e:
        log(f"could not save agent_id.json ({e}); identity is session-only")
    return aid


# ---- Smart Alerts (PROTOCOL.md "Alert events") ----
# The limits are the app's own (SmartAlerts.swift). The PC checks too, because
# iOS decides when a closed app may.
HEAT_LIMIT = 80.0       # degrees C, for 2 minutes
MEMORY_LIMIT = 95.0     # %, for 2 minutes
CPU_LIMIT = 90.0        # %, for 10 minutes
FREE_DISK_LIMIT = 10.0  # % free on the system drive
ALERT_REPEAT_S = 600    # reported again this often while it lasts
# Not acked by the relay for this long = dropped. The others are repeated.
ALERT_KEEP_S = {"job": 6 * 3600, "restart": 24 * 3600}
JOB_MIN_S = 600       # shorter work is not a job
JOB_QUIET_S = 180     # this long quiet = over
JOB_LULL_S = 900      # this long without real load = over, even if not quiet
JOB_GAP_S = 120       # this long without a sample = unknown, start again
JOB_QUIET_PCT = 15.0


class _PartWatch:
    """The load of one part. A job starts when 10 minutes average `busy` % or
    more. It is over when 3 minutes average under 15 %, or under a third of
    what the job used: a PC with a video playing never gets near 0."""

    def __init__(self, busy: float):
        self.busy = busy
        self.reset()

    def reset(self) -> None:
        self.recent = deque()        # (t, pct), the last JOB_MIN_S
        self.start = self.end = None  # first and last busy sample of the job
        self._sum = self._n = 0
        self.usage = 0.0             # average from start to end

    def _mean(self, seconds: float):
        """None while the samples cover less than 80 % of `seconds`."""
        last = self.recent[-1][0]
        window = [(t, p) for t, p in self.recent if t >= last - seconds]
        if last - window[0][0] < seconds * 0.8:
            return None
        return sum(p for _, p in window) / len(window)

    def _add(self, t: float, pct: float) -> None:
        self._sum += pct
        self._n += 1
        if pct >= self.busy:
            self.end, self.usage = t, self._sum / self._n

    def step(self, t: float, pct):
        """Feed one sample. Returns (start, end, usage) when a job is over."""
        if pct is None:
            return None  # no reading is not idle
        if self.recent and not 0 < t - self.recent[-1][0] <= JOB_GAP_S:
            self.reset()
        self.recent.append((t, pct))
        while self.recent[0][0] < t - JOB_MIN_S:
            self.recent.popleft()
        if self.start is None:
            mean = self._mean(JOB_MIN_S)
            if mean is None or mean < self.busy:
                return None
            for at, p in self.recent:
                if self.start is None and p >= self.busy:
                    self.start = at
                if self.start is not None:
                    self._add(at, p)
        else:
            self._add(t, pct)
        quiet = self._mean(JOB_QUIET_S)
        if quiet is None or (quiet >= max(JOB_QUIET_PCT, self.usage / 3)
                             and t - self.end < JOB_LULL_S):
            return None
        job = (self.start, self.end, self.usage)
        self.reset()
        return job


class JobWatch:
    """Notices when a long GPU or CPU job (a render, a training run, a local
    LLM) has ended, from the 15 s history samples. A job that uses both is
    reported once, as the GPU's."""

    def __init__(self):
        self.gpu = _PartWatch(30.0)
        self.cpu = _PartWatch(50.0)  # a desktop in use keeps a CPU busier

    def feed(self, sample: dict):
        """One history sample. Returns a "job" event when a job is over."""
        t = _parse_rfc3339(sample.get("t", ""))
        if t is None:
            return None
        part, job = "gpu", self.gpu.step(t, sample.get("gpuUsage"))
        if job:
            self.cpu.reset()
        else:
            part, job = "cpu", self.cpu.step(t, sample.get("cpuUsage"))
            if self.gpu.start is not None:
                return None  # the GPU is still at it
        if not job:
            return None
        start, end, usage = job
        seconds = end - start + HISTORY_INTERVAL  # t is the END of its window
        if seconds < JOB_MIN_S:
            return None
        return {"event": "job", "at": _rfc3339(end), "part": part,
                "seconds": int(seconds), "usage": round(usage, 1)}


def _lasting(samples, key: str, seconds: float):
    """The average of `key` over the last `seconds`, or None when the samples
    don't cover that long: a spike is not an alert."""
    newest, values = None, []
    for s in reversed(samples):
        t = _parse_rfc3339(s["t"])
        newest = newest or t
        if t < newest - seconds:
            break
        if s.get(key) is not None:
            values.append((t, s[key]))
    if len(values) < 3 or newest - values[-1][0] < seconds * 0.8:
        return None
    return sum(v for _, v in values) / len(values)


def smart_alerts(samples, mem_total_gb: float, disk, processes) -> list:
    """The events for what is wrong right now. `disk` is (used, total) in GB,
    `processes` the snapshot's list."""
    at, found = samples[-1]["t"], []

    def add(event, **values):
        found.append({"event": event, "at": at, **values})

    hot = {}
    for key in ("cpuTemp", "gpuTemp"):
        value = _lasting(samples, key, 120)
        if value is not None and value > HEAT_LIMIT:
            hot[key] = round(value, 1)
    if hot:
        add("heat", **hot)
    used = _lasting(samples, "memUsedGB", 120)
    if used is not None and mem_total_gb > 0 and used / mem_total_gb * 100 >= MEMORY_LIMIT:
        top = max((p for p in processes if not p["isSystem"]),
                  key=lambda p: p["memoryMB"], default=None)
        add("memory", usedGB=round(used, 1), totalGB=round(mem_total_gb, 1),
            **({"app": top["name"], "appMB": top["memoryMB"]} if top else {}))
    cpu = _lasting(samples, "cpuUsage", 600)
    if cpu is not None and cpu >= CPU_LIMIT:
        top = max(processes, key=lambda p: p["cpuUsage"], default=None)
        add("cpu", **({"app": top["name"]} if top else {}))
    disk_used, disk_total = disk
    if 0 < disk_used <= disk_total:  # an unreadable drive is 0 of 0
        free = disk_total - disk_used
        if free / disk_total * 100 < FREE_DISK_LIMIT:
            add("disk", freeGB=round(free, 1), totalGB=round(disk_total, 1))
    return found


class HistoryRecorder(threading.Thread):
    """Dedicated 15 s-grid recorder with its OWN counter baselines.

    The spec's flagged trap: sharing the sampler's _last_* baselines would
    corrupt BOTH delta sets (each consumer advances the counters). This
    thread does a lightweight collect (no process walk) on the UTC 15 s
    grid; t is the END of each window. The first tick only establishes
    baselines and writes nothing — the agent never writes synthetic or
    interpolated samples, so downtime shows as a gap.

    Persistence: history-YYYYMMDD.jsonl (UTC day), compact separators,
    append+flush per line, fsync every HISTORY_FSYNC_EVERY lines and at
    shutdown. The in-memory deque (loaded at startup, capped at the
    retention) serves GET /history; JSONL is only for persistence.
    """

    def __init__(self, sampler, config: dict, agent_id: str, directory=None,
                 wall=None, mono=None):
        super().__init__(daemon=True, name="coregauge-history")
        # Injectable clocks (amendment 11): tests drive wall + monotonic
        # together and never sleep 15 s. Defaults are the real clocks.
        self._wall = wall or time.time
        self._mono = mono or time.monotonic
        self.sampler = sampler
        self.config = config
        self.agent_id = agent_id
        self.enabled = bool(config.get("historyEnabled", True))
        hours = config.get("historyRetentionHours", 48)
        try:
            hours = min(max(int(hours), 1), 168)
        except (TypeError, ValueError):
            hours = 48
        self.retention_s = hours * 3600
        self.sample_cap = max(1, int(self.retention_s // HISTORY_INTERVAL))
        self.dir = directory if directory is not None else os.path.join(HERE, HISTORY_DIR_NAME)
        self.samples: deque = deque(maxlen=self.sample_cap)
        self.load_error = False
        self._lock = threading.Lock()
        self._last_cpu = None
        self._last_net = None         # {iface: (rx, tx)} — per-device (amendment 3)
        self._last_disk = None        # {dev: (read, write)} — per-device (amendment 3)
        self._last_grid = None        # grid boundary the baselines belong to
        self._last_t = None           # newest written/loaded t (epoch), monotonic guard
        self._last_collect_mono = None  # mono time of the last _collect_light call
        self._last_tick_mono = self._mono()  # liveness for /health history.stale
        self._lines_since_sync = 0
        self._last_written_path = None
        self._stopped = threading.Event()
        self._next_prune = self._wall() + 3600.0
        self._gpu_absent = False
        self._gpu_absent_at = 0.0  # r25-Q4: re-arm the absent latch every 600 s
        self._gpu_history_fields = None  # r25-Q2: remembered 5-field fallback
        self._clock_behind_logged = False  # round-7 P7: log once per episode
        self._tick_error = None            # last _tick_once failure (run logging)
        # Smart Alerts: called with every event, must not block (RelayClient.notify)
        self.on_event = None
        self._jobs = JobWatch()
        self._restart = None               # the "restart" event, until it is reported
        self._reported = {}                # event -> when (mono) it was last reported

    def _set_baselines(self, cpu, net_by, disk_by, grid, mono_now):
        """Advance EVERY baseline together (amendment 1): each skip path
        re-baselines, so the next measured window starts clean instead of
        spanning the skipped gap."""
        self._last_cpu = cpu
        self._last_net = net_by
        self._last_disk = disk_by
        self._last_grid = grid
        self._last_collect_mono = mono_now

    def is_stale(self) -> bool:
        """Amendment 6: /health reports history.stale when the newest tick
        is older than 3 x interval while enabled — a wedged recorder loop
        must not keep advertising healthy recording."""
        if not self.enabled:
            return False
        return (self._mono() - self._last_tick_mono) > 3 * HISTORY_INTERVAL

    # ---- persistence ----
    def _day_path(self, epoch: float) -> str:
        day = datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y%m%d")
        return os.path.join(self.dir, f"history-{day}.jsonl")

    def _memorize_sample(self, sample: dict) -> str:
        """Serialise FIRST with allow_nan=False (amendment 4), then append
        to the deque. Caller holds self._lock. One NaN token makes the
        app's whole page fail to decode, so a non-finite value must never
        enter the deque or the file — the raise lands in the tick guard
        and the tick is honestly lost."""
        line = json.dumps(sample, separators=(",", ":"), allow_nan=False)
        self.samples.append(sample)
        return line

    def _persist_sample(self, sample: dict, line: str) -> None:
        """File I/O for one sample — NO lock held (round-7 pointer 6): a
        slow disk or fsync must never stall the /history readers. Only the
        recorder thread calls this, so the fsync counters need no lock."""
        epoch = _parse_rfc3339(sample.get("t", ""))
        path = self._day_path(epoch if epoch is not None else self._wall())
        try:
            os.makedirs(self.dir, exist_ok=True)
            with open(path, "a", encoding="utf-8", newline="\n") as f:
                f.write(line + "\n")
                f.flush()
                self._lines_since_sync += 1
                self._last_written_path = path
                if self._lines_since_sync >= HISTORY_FSYNC_EVERY:
                    os.fsync(f.fileno())
                    self._lines_since_sync = 0
        except OSError as e:
            log(f"history: append failed ({e}); sample stays in memory only")

    def _write_sample(self, sample: dict) -> None:
        """One-call form (tests + direct callers): memorise under the
        caller's lock, then persist. run() calls the two phases separately
        so disk I/O happens OUTSIDE the reader lock (round-7 pointer 6)."""
        self._persist_sample(sample, self._memorize_sample(sample))

    def _iter_day_files(self):
        """(path, day_epoch) for every history day file, oldest first.
        Foreign files in the directory are left alone."""
        try:
            names = sorted(os.listdir(self.dir))
        except OSError:
            return
        for name in names:
            if not (name.startswith("history-") and name.endswith(".jsonl")):
                continue
            day = name[len("history-"):-len(".jsonl")]
            try:
                day_epoch = datetime.strptime(day, "%Y%m%d").replace(
                    tzinfo=timezone.utc).timestamp()
            except ValueError:
                continue
            yield os.path.join(self.dir, name), day_epoch

    def _load_existing(self) -> None:
        """Fill the deque from day files inside the retention window and
        delete whole day files older than it. Torn tails (a line not
        ending in a newline) and unparseable lines are skipped — a crash
        mid-append must never poison the store."""
        now = self._wall()
        cutoff = now - self.retention_s
        # Amendment 2: a bad RTC before NTP can leave future-dated samples
        # in the store. Without quarantining them the monotonic rule would
        # block EVERY write until the wall clock catches up (hours).
        future_horizon = now + 3600
        future_dropped = 0
        repaired = 0  # day files rewritten after dropped lines (pointer 3)
        loaded = []  # (t, sample) pairs awaiting the locked extend
        try:
            os.listdir(self.dir)
        except FileNotFoundError:
            return
        except OSError as e:
            self.load_error = True
            log(f"history: store unreadable ({e}); /history answers 503")
            return
        for path, day_epoch in self._iter_day_files():
            if day_epoch + 86400 < cutoff:
                try:
                    os.remove(path)
                    log(f"history: pruned {os.path.basename(path)} (older than retention)")
                except OSError:
                    pass
                continue
            if day_epoch > future_horizon:
                # Whole day file starts > 1 h in the future: quarantine it
                # (*.future) instead of loading it — and instead of letting
                # it poison the monotonic guard.
                try:
                    os.replace(path, path + ".future")
                    log(f"history: discarding future samples "
                        f"({os.path.basename(path)} quarantined as *.future)")
                except OSError:
                    pass
                continue
            try:
                with open(path, "r", encoding="utf-8") as f:
                    raw_lines = f.readlines()
            except OSError:
                log(f"history: could not read {os.path.basename(path)}; "
                    "skipping it")
                continue
            kept = []  # (t, sample) surviving every filter, in FILE order
            bad_drops = 0  # corruption/future drops — a rewrite reason
            for line in raw_lines:
                if not line.endswith("\n"):
                    bad_drops += 1
                    continue  # torn tail — repaired away below
                try:
                    sample = json.loads(line, parse_constant=_reject_constant)
                except ValueError:
                    bad_drops += 1
                    continue
                if not isinstance(sample, dict):
                    bad_drops += 1
                    continue
                t = _parse_rfc3339(sample.get("t", ""))
                if t is None:
                    bad_drops += 1
                    continue
                if t <= cutoff:
                    # Expired: filtered on every load and read — NOT a
                    # rewrite reason (round-8 LOW: a straddling day file
                    # would otherwise be rewritten on every startup).
                    continue
                if t > future_horizon:
                    future_dropped += 1  # amendment 2, line level
                    bad_drops += 1
                    continue
                kept.append((t, sample))
            # Round-7 pointer 3: dropped lines must NOT stay in the file —
            # new appends land behind them, and once the clock passes a
            # dropped future timestamp the monotonic load guard discards
            # every real line after it (hours of loss). Sort survivors by
            # t (out-of-order lines heal in memory too) and rewrite the
            # file atomically whenever the kept set differs from the read
            # set or the order was wrong.
            file_order = [t for (t, _) in kept]
            kept.sort(key=lambda k: k[0])  # stable
            out_of_order = file_order != [t for (t, _) in kept]
            if bad_drops or out_of_order:
                tmp = path + ".tmp"
                try:
                    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
                        for (_, sample) in kept:
                            f.write(json.dumps(sample, separators=(",", ":"),
                                               allow_nan=False) + "\n")
                        f.flush()
                        os.fsync(f.fileno())  # durable BEFORE the swap
                    os.replace(tmp, path)
                    repaired += 1
                    try:  # best effort: make the rename itself durable
                        dfd = os.open(self.dir, os.O_RDONLY)
                        try:
                            os.fsync(dfd)
                        finally:
                            os.close(dfd)
                    except OSError:
                        pass
                except (OSError, ValueError):
                    try:
                        os.remove(tmp)
                    except OSError:
                        pass
                    log(f"history: could not repair {os.path.basename(path)}; "
                        "stale lines stay (re-filtered on every load)")
            for (t, sample) in kept:
                loaded.append((t, sample))  # locked extend happens below
        # Round-8 LOW: extend the deque UNDER the lock in one go — the
        # HTTP server is already serving during the boot load, and
        # list(deque) in /history can raise "deque mutated during
        # iteration" against per-sample appends.
        if loaded:
            with self._lock:
                for (t, sample) in loaded:
                    if self._last_t is not None and t <= self._last_t:
                        continue  # the monotonic guard applies to loads too
                    self.samples.append(sample)
                    self._last_t = t
        if future_dropped:
            log(f"history: discarding future samples "
                f"({future_dropped} lines beyond now + 1h)")
        if repaired:
            log(f"history: repaired {repaired} day file(s) — dropped or "
                "out-of-order lines removed so later loads cannot lose "
                "real samples")

    def _prune(self) -> None:
        """Hourly (and at startup, via _load_existing): drop day files
        wholly older than the retention, and deque entries that aged out."""
        cutoff = self._wall() - self.retention_s
        for path, day_epoch in list(self._iter_day_files()):
            if day_epoch + 86400 < cutoff:
                try:
                    os.remove(path)
                    log(f"history: pruned {os.path.basename(path)} (older than retention)")
                except OSError:
                    pass
        # Round-8 LOW: leftover repair temps (crash between write and
        # replace) and quarantined *.future files are never touched
        # otherwise — drop them once older than the retention window.
        try:
            for name in os.listdir(self.dir):
                if name.endswith(".tmp") or name.endswith(".future"):
                    fpath = os.path.join(self.dir, name)
                    try:
                        if (self._wall() - os.path.getmtime(fpath)
                                > self.retention_s):
                            os.remove(fpath)
                            log(f"history: pruned {name}")
                    except OSError:
                        pass
        except OSError:
            pass
        with self._lock:
            while self.samples:
                t = _parse_rfc3339(self.samples[0].get("t", ""))
                if t is None or t > cutoff:
                    break
                self.samples.popleft()

    def stop(self) -> None:
        """Signal the loop and fsync anything not yet durable (best effort;
        SIGKILL leaves the last few lines to the torn-tail readers)."""
        self._stopped.set()
        if self._lines_since_sync and self._last_written_path:
            try:
                fd = os.open(self._last_written_path, os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
                self._lines_since_sync = 0
            except OSError:
                pass

    # ---- GPUs (spec: reuse the sampler's poll when <15 s old, else poll) ----
    def _gpu_snapshot(self):
        """Every GPU, the main one first; [] when there is none."""
        sam = self.sampler
        # r25-B2: _last_gpu_poll is SAMPLER-CLOCK (monotonic) — the
        # freshness check must read the same domain.
        if sam._gpus and (sam._clock()
                - getattr(sam, "_last_gpu_poll", 0.0)) < HISTORY_INTERVAL:
            return sam._gpus
        return self._nvidia_snapshot() + sam._drm.read()[0]

    def _nvidia_snapshot(self):
        """The recorder's own nvidia-smi poll: every NVIDIA GPU."""
        if self._gpu_absent:
            # r25-Q4: re-arm every 600 s — a driver installed mid-session
            # must reach history too (matches the sampler resolver's
            # negative-cache recheck window; a permanent latch would keep
            # history null forever while the sampler recovers).
            if time.monotonic() - self._gpu_absent_at < 600.0:
                return []
            self._gpu_absent = False
        # r23-B1: shared bounded spawn shape (same wedge latch as the
        # sampler) — the history thread must not wedge either.
        # r25-Q2: the recorder's OWN fallback also carries power.draw —
        # valid on every driver (unsupported cards print [N/A], not an
        # invalid-field error), so idle-mode rows get gpuPowerW with no
        # extra spawns. A driver rejecting the 6th field falls back to
        # 5 fields and remembers that.
        fields = self._gpu_history_fields or _GPU_HISTORY_FIELDS
        status, out, _err = _gpu_spawn(fields, _GPU_MAIN_TIMEOUT,
                                       getattr(self.sampler, "_clock", None))
        if status == "ok":
            return [gpu for gpu in _parse_nvidia_rows(out) if gpu is not None]
        if (status == "error" and _err
                and "not a valid field" in _err
                and self._gpu_history_fields is None):
            # r25-Q2 safety net: driver rejects power.draw — 5 fields
            # and remember it (never re-probe every tick).
            self._gpu_history_fields = _GPU_QUERY_FIELDS
        elif not shutil.which("nvidia-smi"):
            # nvidia-smi not on PATH at all: stop spawning every tick.
            self._gpu_absent = True
            self._gpu_absent_at = time.monotonic()
            log("history: nvidia-smi not found; no NVIDIA GPU is recorded")
        return []

    # ---- one grid tick ----
    def _collect_light(self, now=None):
        """The sample for the 15 s grid boundary at `now` (wall + mono
        injectable — amendment 11), or None when the tick only establishes
        baselines, wakes twice on one boundary, or a guard skips. Window
        averages come from THIS recorder's own PER-DEVICE counter baselines
        (never the sampler's), divided by the MEASURED monotonic elapsed
        time (amendment 1: a suspend gap writes nothing and re-baselines —
        a 6-hour sleep must never be stored as one 15 s average). A device
        whose counters went backwards nulls its field for this window
        (amendment 3 — never clamp to 0). Non-finite values become null
        (amendment 4). Temps/memory/VRAM are instant readings at the tick."""
        now = self._wall() if now is None else now
        mono_now = self._mono()
        grid = int(now // HISTORY_INTERVAL) * HISTORY_INTERVAL
        cpu = _cpu_times()
        net_by = _net_counters_by_dev()
        disk_by = _disk_counters_by_dev()
        if self._last_cpu is None or self._last_grid is None:
            self._set_baselines(cpu, net_by, disk_by, grid, mono_now)
            return None  # first tick: baselines only, nothing written
        if grid == self._last_grid:
            return None  # double wake on one boundary — never rewrite t
        if grid < self._last_grid:
            # Clock stepped backwards: skip AND re-baseline, so the
            # recovery tick measures from here instead of spanning the
            # backwards step with deltas from before it.
            if not self._clock_behind_logged:   # round-7 pointer 7
                log("history: clock behind last sample; tick skipped")
                self._clock_behind_logged = True
            self._set_baselines(cpu, net_by, disk_by, grid, mono_now)
            return None
        wall_jump = grid - self._last_grid
        if wall_jump > 2 * HISTORY_INTERVAL:
            # Round-7 pointer 2: CLOCK_MONOTONIC STOPS during suspend on
            # Linux, so the measured-mono gap guard below never fires on a
            # real sleep (elapsed looks like ~15 s after a 6 h suspend).
            # The WALL grid jump catches suspends and forward clock steps
            # on every platform: write nothing, re-baseline, let the gap
            # show in the timeline.
            log(f"history: wall-clock jump of {wall_jump:.0f}s (> 2 "
                "intervals; suspend or clock step); tick skipped, "
                "re-baselined")
            self._set_baselines(cpu, net_by, disk_by, grid, mono_now)
            return None
        mono_elapsed = mono_now - self._last_collect_mono
        if mono_elapsed <= 0:
            return None  # same instant twice — nothing measurable
        if mono_elapsed > 2 * HISTORY_INTERVAL:
            # Amendment 1: suspend / stalled thread. Never store a
            # multi-hour delta as one 15 s average: write nothing,
            # re-baseline, and let the gap show in the timeline.
            log(f"history: gap of {mono_elapsed:.0f}s (> 2 intervals); "
                "tick skipped, re-baselined")
            self._set_baselines(cpu, net_by, disk_by, grid, mono_now)
            return None
        prev_cpu, prev_net, prev_disk = self._last_cpu, self._last_net, self._last_disk
        self._set_baselines(cpu, net_by, disk_by, grid, mono_now)
        # CPU: aggregate counters — a backwards step nulls the field.
        if cpu is None or prev_cpu is None:
            cpu_pct = None
        elif cpu[0] < prev_cpu[0] or cpu[1] < prev_cpu[1]:
            cpu_pct = None  # counter reset — null, never clamp (amendment 3)
        else:
            dbusy = cpu[0] - prev_cpu[0]
            dtotal = cpu[1] - prev_cpu[1]
            cpu_pct = (dbusy / dtotal * 100.0) if dtotal > 0 else None
        # Net + disk: per-device deltas; a reset nulls that direction only.
        rx, rx_reset = _dev_delta(prev_net, net_by, 0)
        tx, tx_reset = _dev_delta(prev_net, net_by, 1)
        dr, dr_reset = _dev_delta(prev_disk, disk_by, 0)
        dw, dw_reset = _dev_delta(prev_disk, disk_by, 1)
        mem_total, mem_avail = _mem_counters()
        swap_total, swap_free = _swap_counters()
        gpus = self._gpu_snapshot()
        gpu = gpus[0] if gpus else None
        # Monotonic writes (spec): never write t <= last t. A clock that
        # went backwards skips the tick and says so in the log.
        if self._last_t is not None and grid <= self._last_t:
            if not self._clock_behind_logged:   # round-7 pointer 7
                log("history: clock behind last sample; tick skipped")
                self._clock_behind_logged = True
            return None
        self._last_t = grid
        self._clock_behind_logged = False  # clock caught up; episode over
        down = None if (rx_reset or rx is None) else \
            _round_or_none(rx / mono_elapsed / 1024.0, 1)
        up = None if (tx_reset or tx is None) else \
            _round_or_none(tx / mono_elapsed / 1024.0, 1)
        d_r = None if (dr_reset or dr is None) else \
            _round_or_none(dr / mono_elapsed / 1e6, 2)
        d_w = None if (dw_reset or dw is None) else \
            _round_or_none(dw / mono_elapsed / 1e6, 2)
        return {
            "t": _rfc3339(grid),
            "cpuUsage": _round_or_none(cpu_pct, 1),
            "cpuTemp": _finite_or_none(_cpu_temperature()),
            # Usage and temperature: the highest across all GPUs, so a job on
            # the second card shows (and heat on any card counts). Memory and
            # power stay the main GPU's.
            "gpuUsage": _round_or_none(max(
                (g["usage"] for g in gpus), default=None), 1),
            "gpuTemp": _round_or_none(max(
                (g["temperature"] for g in gpus
                 if g["temperature"] is not None), default=None), 1),
            "gpuMemUsedGB": _finite_or_none(gpu["memoryUsedGB"]) if gpu else None,
            # power-user round: the snapshot's gpu.powerW (tolerant
            # power.draw parsing) now feeds this key; null when the GPU is
            # absent or power.draw is unsupported. The spec makes every
            # history key nullable (HISTORY schema unchanged: the key
            # already existed, it was simply always null).
            # r25-Q2: a stale sampler GPU falls back to the recorder's own
            # dict, which carries power.draw from its OWN 6-field query —
            # gpuPowerW stays null only when power is truly unavailable
            # ([N/A] / garbage / no GPU).
            "gpuPowerW": _finite_or_none(gpu.get("powerW")) if gpu else None,
            "memUsedGB": _round_or_none((mem_total - mem_avail) / 1e9, 2),
            "swapUsedGB": _round_or_none(max(0.0, swap_total - swap_free) / 1e9, 2),
            "downKBs": down,
            "upKBs": up,
            "diskReadMBs": d_r,
            "diskWriteMBs": d_w,
        }

    def _tick_once(self) -> bool:
        """One grid tick: collect, memorise under the lock, persist OUTSIDE
        it (round-7 pointer 6 — a slow disk must never stall /history
        readers). Liveness is stamped only after a tick COMPLETES without
        an exception (pointer 4: a recorder throwing every tick must go
        stale instead of advertising healthy recording). Returns True on
        success; the exception (if any) lands in self._tick_error."""
        try:
            sample = self._collect_light()
            if sample is not None:
                with self._lock:
                    line = self._memorize_sample(sample)
                self._persist_sample(sample, line)
                self._watch(sample)
            self._last_tick_mono = self._mono()  # completed-tick stamp
            return True
        except Exception as e:  # the recorder thread must survive any tick
            self._tick_error = e
            return False

    # ---- Smart Alerts ----
    def _watch(self, sample: dict) -> None:
        """Report what this sample means (PROTOCOL.md "Alert events")."""
        try:
            events = [self._jobs.feed(sample)]
            if self.on_event is None:
                return
            snap = self.sampler.snapshot if self.sampler.snapshot_age() < 120 else None
            events += [self._restart] + smart_alerts(
                self.samples, _mem_counters()[0] / 1e9,
                (snap["disk"]["usedGB"], snap["disk"]["totalGB"]) if snap else (0, 0),
                snap["processes"] if snap else [])
            self._restart = None
            for event in filter(None, events):
                kind, now = event["event"], self._mono()
                last = self._reported.get(kind)
                if kind == "job" or last is None or now - last >= ALERT_REPEAT_S:
                    self._reported[kind] = now
                    if kind == "job" or last is None or now - last > 2 * ALERT_REPEAT_S:
                        log(f"alert: {json.dumps(event)}")  # a repeat isn't news
                    self.on_event(event)
        except Exception as e:  # an alert must never stop the recording
            log(f"alert check failed ({e})")

    def _power_asked_path(self) -> str:
        return os.path.join(self.dir, "power-asked")

    def note_power(self, action: str) -> None:
        """A restart that was asked for in the app is not an unexpected one."""
        try:
            if action == "cancel":
                os.remove(self._power_asked_path())
            else:
                with open(self._power_asked_path(), "w"):
                    pass  # its time is what counts
        except OSError:
            pass

    def _boot_time(self) -> float:
        uptime = _uptime_seconds()
        return self._wall() - uptime if uptime > 0 else 0.0  # 0 = unreadable

    def _find_restart(self):
        """The event for a PC that was still recording shortly before it
        started. Off overnight is not a restart."""
        boot = self._boot_time()
        if self._last_t is None or not boot - 600 < self._last_t < boot:
            return None
        try:
            if abs(os.path.getmtime(self._power_asked_path()) - boot) < 1800:
                return None
        except OSError:
            pass
        return {"event": "restart", "at": _rfc3339(boot)}

    def run(self):
        if not self.enabled:
            return
        self._load_existing()
        try:
            for sample in self.samples:
                self._jobs.feed(sample)  # a job from before an agent restart goes on
            self._restart = self._find_restart()
        except Exception as e:  # a damaged file must never stop the recording
            log(f"alert check failed ({e})")
        log(f"history: recording every {HISTORY_INTERVAL}s (retention "
            f"{self.retention_s // 3600}h, {len(self.samples)} samples loaded)")
        fails = 0
        next_grid = None
        while not self._stopped.is_set():
            now = self._wall()
            # Round-8 BLOCKER fix: KEEP the grid target across loop
            # passes. Recomputing it from the fresh `now` on every wake
            # moves the target to the NEXT boundary the moment one is
            # crossed, so the loop waited forever and _tick_once was
            # never reached (the recorder wrote nothing). Re-anchor only
            # on the first pass, or when the clock stepped back by more
            # than one interval.
            if next_grid is None or next_grid - now > HISTORY_INTERVAL:
                next_grid = (int(now // HISTORY_INTERVAL) + 1) * HISTORY_INTERVAL
            rem = next_grid - now
            if rem > 0:
                # Round-7 pointer 5: wait in slices but NEVER fall through
                # to a collect before the grid point — the first sample
                # covers a full window, not a part-window.
                if self._stopped.wait(min(rem, 5.0)):
                    break  # shutdown while waiting for the boundary
                continue
            if self._tick_once():
                fails = 0
            else:
                fails += 1
                log(f"history tick failed ({self._tick_error})"
                    + (f" x{fails}" if fails > 2 else ""))
                if fails > 5:
                    self._stopped.wait(5)  # interruptible backoff (round-8 LOW)
            next_grid = None  # re-anchor from the post-tick time
            if self._wall() >= self._next_prune:
                self._next_prune = self._wall() + 3600.0
                try:
                    self._prune()
                except Exception as e:
                    log(f"history prune failed ({e})")
        self.stop()  # idempotent: shutdown fsync


def _history_response(rec, pc_name: str, query: str, now=None):
    """GET /history logic, socket-free — tests drive it directly. Returns
    (status, payload). Query params, every one optional: since (EXCLUSIVE
    RFC 3339 Z), limit (1..2000, default 1000), cursor (opaque base64url
    of the last returned t; cursor+since together is a 400)."""
    if rec is None or not rec.enabled:
        return 404, {"error": "history is disabled"}
    if rec.load_error:
        return 503, {"error": "history store unreadable"}
    params = parse_qs(query or "", keep_blank_values=True)
    if "cursor" in params and "since" in params:
        return 400, {"error": "cursor and since are mutually exclusive"}
    since_e = None
    if "since" in params:
        since_e = _parse_rfc3339(params["since"][0].strip())
        if since_e is None:
            return 400, {"error": "since must be RFC 3339 UTC ending in Z (optional fractional seconds)"}
    limit = HISTORY_DEFAULT_LIMIT
    if "limit" in params:
        try:
            limit = int(params["limit"][0].strip())
        except ValueError:
            return 400, {"error": "limit must be an integer"}
        if not 1 <= limit <= HISTORY_MAX_LIMIT:
            return 400, {"error": f"limit must be 1..{HISTORY_MAX_LIMIT}"}
    now = time.time() if now is None else now
    cutoff = now - rec.retention_s
    with rec._lock:
        samples_snapshot = list(rec.samples)
    # Round-7 pointer 5: parse timestamps OUTSIDE the lock — a 168 h store
    # is ~40k samples and every /history request used to hold the recorder
    # lock for the whole parse (~0.1-0.5 s), blocking the writer.
    retained = []
    for sample in samples_snapshot:
        t = _parse_rfc3339(sample.get("t", ""))
        if t is None or t <= cutoff:
            continue
        retained.append((t, sample))
    if "cursor" in params:
        raw_cursor = params["cursor"][0].strip()
        try:
            pad = "=" * (-len(raw_cursor) % 4)
            decoded = base64.urlsafe_b64decode(raw_cursor + pad).decode("utf-8")
        except ValueError:
            return 400, {"error": "cursor is not a valid opaque cursor"}
        cursor_t = _parse_rfc3339(decoded)
        if cursor_t is None:
            return 400, {"error": "cursor is not a valid opaque cursor"}
        since_e = cursor_t  # a cursor IS a since: exclusive, same semantics
    page = [(t, s) for (t, s) in retained if since_e is None or t > since_e]
    out = [s for (_, s) in page[:limit]]
    next_cursor = None
    if len(page) > limit and out:
        next_cursor = base64.urlsafe_b64encode(
            out[-1]["t"].encode("utf-8")).decode("ascii").rstrip("=")
    oldest = retained[0][1]["t"] if retained else None
    return 200, {
        "schema": HISTORY_SCHEMA,
        "agentId": rec.agent_id,
        "pcName": pc_name,
        "intervalSeconds": HISTORY_INTERVAL,
        "retentionSeconds": rec.retention_s,
        "oldest": oldest,
        "samples": out,
        "nextCursor": next_cursor,
    }


SAMPLER_WATCHDOG_INTERVAL = 15.0  # seconds between sampler liveness checks


def sampler_watchdog(is_alive, restart, sleep=time.sleep, interval=15.0,
                     stop_check=None):
    """Restart the sampler thread if it ever dies — defence in depth. The
    sampler loop is already crash-proof, but an unforeseen thread death would
    otherwise mean permanent 503s while the process looks healthy to the
    supervisor. Injectable sleep/stop_check so unit tests can drive it.
    Never raises: a failed restart is logged and retried next tick."""
    while True:
        if stop_check is not None and stop_check():
            return
        sleep(interval)
        if not is_alive():
            log("sampler thread died — restarting")
            try:
                restart()
            except Exception as e:
                log(f"sampler restart failed ({e}); will retry next tick")


PAIRED_DEVICES_PATH = os.path.join(HERE, "paired_devices.json")  # 0600, git-ignored
PAIRED_DEVICES_FLUSH_INTERVAL = 60.0  # seconds between lastUsedAt disk flushes
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _parse_relay_token_ids(raw, strict: bool = False):
    """Validate and deduplicate optional relayDeviceTokenIds ([positive int])."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        if strict:
            raise ValueError("relayDeviceTokenIds must be a list")
        return []
    out = []
    seen = set()
    for item in raw:
        if type(item) is not int or item <= 0:
            if strict:
                raise ValueError("relayDeviceTokenIds entries must be positive ints")
            continue
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


class PairedDevices:
    """Scoped per-client tokens stored as SHA-256 hashes in paired_devices.json.

    Schema:
      {"version": 1, "devices": [{"id", "label", "tokenSha256",
                                  "createdAt", "lastUsedAt", "ip",
                                  "relayDeviceTokenIds"?: [int, ...]}]}

    Security & persistence rules:
    - Never stores plaintext tokens — only SHA-256 of the UTF-8 64-hex token.
    - Writes atomically via temp file (0600) + os.replace in the same dir.
    - Thread-safe via an internal lock.
    - Preservation rule: if an existing file is unreadable or corrupt, it is
      never overwritten or deleted.
    - match() compares SHA-256 digests in constant time across ALL entries (no
      early exit) and throttles lastUsedAt disk flushes to at most once per
      flush_interval seconds (default 60 s).
    """

    def __init__(self, path=None, flush_interval: float = PAIRED_DEVICES_FLUSH_INTERVAL,
                 clock=time.monotonic, wall_clock=None):
        self.path = PAIRED_DEVICES_PATH if path is None else path
        self._flush_interval = max(0.0, float(flush_interval))
        self._clock = clock
        self._wall_clock = wall_clock or (lambda: datetime.now(timezone.utc))
        self._lock = threading.Lock()
        self._devices = []
        self._unreadable = False
        self._warned_unreadable = False
        self._dirty = False
        self._last_flush = None
        self._load()

    def _now_rfc3339(self) -> str:
        dt = self._wall_clock()
        if isinstance(dt, (int, float)):
            dt = datetime.fromtimestamp(dt, timezone.utc)
        elif dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    def _load(self) -> None:
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except FileNotFoundError:
            self._devices = []
            self._unreadable = False
            return
        except (OSError, ValueError, TypeError) as e:
            self._devices = []
            self._unreadable = True
            log(f"paired_devices.json unreadable ({e}); file left intact")
            return

        if (not isinstance(data, dict)
                or type(data.get("version")) is not int
                or data.get("version") != 1
                or not isinstance(data.get("devices"), list)):
            self._devices = []
            self._unreadable = True
            log("paired_devices.json unreadable (invalid schema); file left intact")
            return

        loaded = []
        for item in data["devices"]:
            if not isinstance(item, dict):
                self._devices = []
                self._unreadable = True
                log("paired_devices.json unreadable (invalid device entry); file left intact")
                return
            dev_id = item.get("id")
            tok_hash = item.get("tokenSha256")
            label = item.get("label")
            created_at = item.get("createdAt")
            last_used_at = item.get("lastUsedAt")
            ip = item.get("ip")
            if (not isinstance(dev_id, str) or not dev_id
                    or not isinstance(tok_hash, str) or not _HEX64_RE.match(tok_hash)
                    or not isinstance(label, str)
                    or not isinstance(created_at, str)
                    or not isinstance(last_used_at, str)
                    or not isinstance(ip, str)):
                self._devices = []
                self._unreadable = True
                log("paired_devices.json unreadable (invalid device fields); file left intact")
                return
            try:
                relay_ids = _parse_relay_token_ids(
                    item.get("relayDeviceTokenIds"), strict=True
                )
            except ValueError:
                self._devices = []
                self._unreadable = True
                log("paired_devices.json unreadable (invalid relayDeviceTokenIds); file left intact")
                return
            rec = {
                "id": dev_id,
                "label": label,
                "tokenSha256": tok_hash,
                "createdAt": created_at,
                "lastUsedAt": last_used_at,
                "ip": ip,
            }
            if relay_ids:
                rec["relayDeviceTokenIds"] = relay_ids
            loaded.append(rec)

        self._devices = loaded
        self._unreadable = False

    def _save_locked(self) -> bool:
        if self._unreadable:
            if not self._warned_unreadable:
                self._warned_unreadable = True
                log(f"paired_devices.json is unreadable — leaving {self.path} untouched")
            return False
        payload = json.dumps({"version": 1, "devices": self._devices}, indent=2) + "\n"
        parent = os.path.dirname(os.path.abspath(self.path)) or "."
        tmp_path = None
        try:
            fd, tmp_path = tempfile.mkstemp(
                prefix=".paired_devices.", suffix=".tmp", dir=parent)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                os.fchmod(f.fileno(), 0o600)
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, self.path)
            self._last_flush = self._clock()
            self._dirty = False
            return True
        except OSError as e:
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            log(f"could not save paired_devices.json ({e})")
            return False

    def add(self, label: str, ip: str = "", relay_device_token_ids=None):
        """Mint a new (id, token), persist its SHA-256 hash, and return (id, token)."""
        device_id = str(uuid.uuid4())
        token = secrets.token_hex(32)
        token_sha256 = hashlib.sha256(token.encode("utf-8")).hexdigest()
        now_iso = self._now_rfc3339()
        entry = {
            "id": device_id,
            "label": str(label) if label is not None else "",
            "tokenSha256": token_sha256,
            "createdAt": now_iso,
            "lastUsedAt": now_iso,
            "ip": str(ip) if ip is not None else "",
        }
        clean_relay_ids = _parse_relay_token_ids(relay_device_token_ids, strict=False)
        if clean_relay_ids:
            entry["relayDeviceTokenIds"] = clean_relay_ids
        with self._lock:
            self._devices.append(entry)
            self._save_locked()
        return device_id, token

    def add_relay_device_token_id(self, device_id: str, token_id: int) -> bool:
        """Record a relay deviceTokenId on an existing paired device and persist."""
        if (not isinstance(device_id, str) or not device_id
                or type(token_id) is not int or token_id <= 0):
            return False
        with self._lock:
            for entry in self._devices:
                if entry["id"] == device_id:
                    ids = list(entry.get("relayDeviceTokenIds") or [])
                    if token_id not in ids:
                        ids.append(token_id)
                        entry["relayDeviceTokenIds"] = ids
                        self._save_locked()
                    return True
            return False

    def pop(self, device_id: str):
        """Remove a paired device by id and persist immediately.

        Returns a defensive copy of the removed device metadata (including
        relayDeviceTokenIds, never tokenSha256), or None if not found.
        """
        if not isinstance(device_id, str) or not device_id:
            return None
        with self._lock:
            removed = None
            kept = []
            for d in self._devices:
                if d["id"] == device_id and removed is None:
                    removed = d
                else:
                    kept.append(d)
            if removed is None:
                return None
            self._devices = kept
            self._save_locked()
            return {
                "id": removed["id"],
                "label": removed["label"],
                "createdAt": removed["createdAt"],
                "lastUsedAt": removed["lastUsedAt"],
                "ip": removed["ip"],
                "relayDeviceTokenIds": list(removed.get("relayDeviceTokenIds") or []),
            }

    def revoke(self, device_id: str) -> bool:
        """Remove a paired device by id and persist immediately. Returns True if removed."""
        return self.pop(device_id) is not None

    def list(self) -> list:
        """Return a snapshot list of paired device metadata (never includes hashes/tokens)."""
        with self._lock:
            out = []
            for d in self._devices:
                item = {
                    "id": d["id"],
                    "label": d["label"],
                    "createdAt": d["createdAt"],
                    "lastUsedAt": d["lastUsedAt"],
                    "ip": d["ip"],
                }
                if d.get("relayDeviceTokenIds"):
                    item["relayDeviceTokenIds"] = list(d["relayDeviceTokenIds"])
                out.append(item)
            return out

    def match_id(self, token, ip: str = None):
        """Constant-time token check across all stored entries; returns device id or None.

        Updates lastUsedAt (and ip when provided) in memory on match, flushing
        to disk at most once per flush_interval seconds. Never crashes on
        non-ASCII or malformed inputs.
        """
        if isinstance(token, bytes):
            raw = token
        elif isinstance(token, str):
            try:
                raw = token.encode("utf-8", "surrogateescape")
            except UnicodeEncodeError:
                return None
        else:
            return None
        if not raw:
            return None

        candidate = hashlib.sha256(raw).hexdigest().encode("ascii")
        with self._lock:
            matched = None
            for entry in self._devices:
                if hmac.compare_digest(candidate, entry["tokenSha256"].encode("ascii")):
                    matched = entry
            if matched is None:
                return None
            matched["lastUsedAt"] = self._now_rfc3339()
            if isinstance(ip, str) and ip:
                matched["ip"] = ip
            self._dirty = True
            now_mono = self._clock()
            if (self._last_flush is None
                    or (now_mono - self._last_flush) >= self._flush_interval):
                self._save_locked()
            return matched["id"]

    def match(self, token, ip: str = None) -> bool:
        """Constant-time token check across all stored entries."""
        return self.match_id(token, ip=ip) is not None

    def flush(self) -> bool:
        """Persist pending lastUsedAt updates if dirty."""
        with self._lock:
            if not self._dirty:
                return False
            return self._save_locked()


PAIRING_TTL_SECONDS = 120
PAIRING_MAX_ATTEMPTS = 5
PAIRING_COOLDOWN_SECONDS = 60
_PIN_4_ASCII_RE = re.compile(r"[0-9]{4}")


def _env_positive_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        val = float(raw)
    except ValueError:
        return default
    if not math.isfinite(val) or val <= 0:
        return default
    return val


PAIRING_LABEL_MAX_LEN = 64
PAIRING_DEFAULT_LABEL = "Paired Device"
PAIRING_RELAY_MINT_TIMEOUT = 3.0
PAIRING_RELAY_REVOKE_TIMEOUT = 5.0
PAIRING_PROOF_DOMAIN = "coregauge-pair-v1"
PAIRING_PBKDF2_ITERATIONS = 100000
PAIRING_PBKDF2_DKLEN = 32
_PAIR_PATHS = frozenset(("/pair", "/pair/start", "/pair/discover", "/pair/revoke"))
_PAIR_START_LOOPBACK_IPS = frozenset(("127.0.0.1", "::1", "::ffff:127.0.0.1"))


def normalize_pair_ip(ip) -> str:
    """Normalize an IP literal for host-bound pairing proof derivation.

    Strips brackets, %zone suffixes, ::ffff: IPv4-mapped prefixes, and
    lowercases IPv6 addresses so client and host derive identical salts.
    """
    if not isinstance(ip, str):
        return ""
    s = ip.strip()
    if not s:
        return ""
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1].strip()
    if "%" in s:
        s = s.split("%", 1)[0]
    s = s.lower()
    if s.startswith("::ffff:"):
        s = s[7:]
    try:
        addr = ipaddress.ip_address(s)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(addr).lower()
    except ValueError:
        return s


def compute_pairing_proof(pin: str, local_ip: str, port: int, nonce: str) -> str:
    """Derive the host-bound PBKDF2-HMAC-SHA256 pairing proof (64 lowercase hex)."""
    norm_ip = normalize_pair_ip(local_ip)
    salt = f"{PAIRING_PROOF_DOMAIN}|{norm_ip}|{int(port)}|{nonce}".encode("utf-8")
    return hashlib.pbkdf2_hmac(
        "sha256",
        pin.encode("ascii"),
        salt,
        PAIRING_PBKDF2_ITERATIONS,
        dklen=PAIRING_PBKDF2_DKLEN,
    ).hex()


def normalize_pairing_code(raw):
    """Strip all whitespace and ASCII hyphens; return 4 ASCII digits or None."""
    if not isinstance(raw, str):
        return None
    cleaned = "".join(ch for ch in raw if not ch.isspace() and ch != "-")
    if _PIN_4_ASCII_RE.fullmatch(cleaned):
        return cleaned
    return None


def normalize_pairing_label(raw):
    """Normalize optional POST /pair label.

    Omitted or None -> "Paired Device". Non-string -> None (caller: 400).
    Otherwise strip control characters (< 0x20 and 0x7f..0x9f), trim
    whitespace, clamp to 64 chars, and fall back to "Paired Device" if empty.
    """
    if raw is None:
        return PAIRING_DEFAULT_LABEL
    if not isinstance(raw, str):
        return None
    cleaned = "".join(
        ch for ch in raw if ord(ch) >= 0x20 and not (0x7F <= ord(ch) <= 0x9F)
    ).strip()[:PAIRING_LABEL_MAX_LEN].strip()
    return cleaned or PAIRING_DEFAULT_LABEL


class PairingSession:
    """In-memory 120 s one-shot 4-digit LAN PIN pairing session.

    Security & state rules:
    - Generates a uniform CSPRNG 4-digit PIN ("0000"-"9999") and a fresh
      16-byte CSPRNG pairNonce (32 lowercase hex) via secrets on each start().
    - Monotonic clock expiry (default 120 s); never exposes the PIN in status();
      exposes pairNonce in status() ONLY while pairing is active.
    - Thread-safe via an internal lock.
    - Verifies host-bound PBKDF2-HMAC-SHA256 proof in constant time via
      hmac.compare_digest; salt binds local_ip, port, and pairNonce.
    - Bad proof/nonce format returns 400 without burning an attempt or leaking state.
    - Cooldown (429 + retryAfter) takes precedence over inactive PIN (403).
    - Mismatched/stale nonce returns 403 ("pairing session changed") without
      burning an attempt.
    - Wrong proof with matching active nonce (tries 1..4) -> 401 with
      remainingAttempts 4, 3, 2, 1.
    - 5th wrong try clears the PIN and nonce, starts a 60 s cooldown, audit-logs
      the lockout (never the PIN/proof), and returns 429 with retryAfter 60.
    - Match consumes the PIN and nonce immediately (one-shot).
    - start() replaces any active PIN/nonce and resets failedAttempts and cooldown.
    """

    def __init__(self, ttl: float = PAIRING_TTL_SECONDS,
                 max_attempts: int = PAIRING_MAX_ATTEMPTS,
                 cooldown: float = PAIRING_COOLDOWN_SECONDS,
                 clock=time.monotonic, pin_generator=None, nonce_generator=None):
        self._ttl = float(ttl)
        if self._ttl <= 0:
            raise ValueError("ttl must be positive")
        self._max_attempts = max(1, int(max_attempts))
        self._cooldown = float(cooldown)
        if self._cooldown <= 0:
            raise ValueError("cooldown must be positive")
        self._clock = clock
        self._pin_generator = pin_generator
        self._nonce_generator = nonce_generator
        self._lock = threading.Lock()
        self._code = None
        self._nonce = None
        self._expires_at = None
        self._failed_attempts = 0
        self._cooldown_until = None

    def _generate_pin(self) -> str:
        if self._pin_generator is not None:
            pin = self._pin_generator()
            if not isinstance(pin, str) or not _PIN_4_ASCII_RE.fullmatch(pin):
                raise ValueError("pin_generator must return 4 ASCII digits")
            return pin
        return f"{secrets.randbelow(10000):04d}"

    def _generate_nonce(self) -> str:
        if self._nonce_generator is not None:
            nonce = self._nonce_generator()
            if not isinstance(nonce, str) or not _HEX32_RE.fullmatch(nonce):
                raise ValueError("nonce_generator must return 32 lowercase hex chars")
            return nonce
        return secrets.token_hex(16)

    def start(self) -> dict:
        """Start or rotate the pairing session; resets attempts and cooldown."""
        with self._lock:
            now = self._clock()
            code = self._generate_pin()
            nonce = self._generate_nonce()
            self._code = code
            self._nonce = nonce
            self._expires_at = now + self._ttl
            self._failed_attempts = 0
            self._cooldown_until = None
            expires_in = max(1, int(math.ceil(self._ttl)))
            return {"code": code, "expiresIn": expires_in}

    def status(self) -> dict:
        """Return {"pairing": bool, "expiresIn": int[, "pairNonce": str]} without PIN."""
        with self._lock:
            now = self._clock()
            if self._cooldown_until is not None:
                if now < self._cooldown_until:
                    return {"pairing": False, "expiresIn": 0}
                self._cooldown_until = None
            if self._code is None or self._nonce is None or self._expires_at is None:
                return {"pairing": False, "expiresIn": 0}
            remaining = self._expires_at - now
            if remaining <= 0:
                self._code = None
                self._nonce = None
                self._expires_at = None
                self._failed_attempts = 0
                return {"pairing": False, "expiresIn": 0}
            max_ttl = max(1, int(math.ceil(self._ttl)))
            expires_in = min(max_ttl, max(1, int(math.ceil(remaining))))
            return {
                "pairing": True,
                "expiresIn": expires_in,
                "pairNonce": self._nonce,
            }

    def verify_proof(self, proof, nonce, local_ip, port, client_ip: str = None) -> tuple:
        """Verify and one-shot consume a host-bound PBKDF2-HMAC-SHA256 proof.

        Returns (http_status, response_dict). Check order:
        format (400) -> cooldown (429) -> inactive/expired (403) ->
        nonce mismatch (403, burns no attempt) -> PBKDF2 proof compare
        (200 one-shot / 401 remainingAttempts / 429 lockout + retryAfter).
        """
        norm_ip = normalize_pair_ip(local_ip)
        if (not isinstance(proof, str) or not _HEX64_RE.fullmatch(proof)
                or not isinstance(nonce, str) or not _HEX32_RE.fullmatch(nonce)
                or not norm_ip
                or type(port) is not int or port <= 0 or port > 65535):
            return (400, {"ok": False, "error": "invalid pairing proof format"})

        provided_nonce = nonce.encode("ascii")
        provided_proof = proof.encode("ascii")

        with self._lock:
            now = self._clock()
            if self._cooldown_until is not None:
                if now < self._cooldown_until:
                    max_cd = max(1, int(math.ceil(self._cooldown)))
                    retry_after = min(
                        max_cd,
                        max(1, int(math.ceil(self._cooldown_until - now))),
                    )
                    return (429, {
                        "ok": False,
                        "error": "too many attempts",
                        "retryAfter": retry_after,
                    })
                self._cooldown_until = None

            if (self._code is None or self._nonce is None
                    or self._expires_at is None or now >= self._expires_at):
                self._code = None
                self._nonce = None
                self._expires_at = None
                self._failed_attempts = 0
                return (403, {"ok": False, "error": "pairing not active"})

            active_nonce = self._nonce
            if not hmac.compare_digest(provided_nonce, active_nonce.encode("ascii")):
                return (403, {"ok": False, "error": "pairing session changed"})
            active_pin = self._code

        expected_proof = compute_pairing_proof(
            active_pin, norm_ip, port, active_nonce
        ).encode("ascii")

        lockout_retry = None
        with self._lock:
            now = self._clock()
            if self._cooldown_until is not None:
                if now < self._cooldown_until:
                    max_cd = max(1, int(math.ceil(self._cooldown)))
                    retry_after = min(
                        max_cd,
                        max(1, int(math.ceil(self._cooldown_until - now))),
                    )
                    return (429, {
                        "ok": False,
                        "error": "too many attempts",
                        "retryAfter": retry_after,
                    })
                self._cooldown_until = None

            if (self._code is None or self._nonce is None
                    or self._expires_at is None or now >= self._expires_at):
                self._code = None
                self._nonce = None
                self._expires_at = None
                self._failed_attempts = 0
                return (403, {"ok": False, "error": "pairing not active"})

            if (not hmac.compare_digest(provided_nonce, self._nonce.encode("ascii"))
                    or self._code != active_pin):
                return (403, {"ok": False, "error": "pairing session changed"})

            if hmac.compare_digest(provided_proof, expected_proof):
                self._code = None
                self._nonce = None
                self._expires_at = None
                self._failed_attempts = 0
                return (200, {"ok": True})

            self._failed_attempts += 1
            if self._failed_attempts >= self._max_attempts:
                self._code = None
                self._nonce = None
                self._expires_at = None
                self._failed_attempts = 0
                self._cooldown_until = now + self._cooldown
                lockout_retry = max(1, int(math.ceil(self._cooldown)))
            else:
                remaining_attempts = self._max_attempts - self._failed_attempts
                return (401, {
                    "ok": False,
                    "error": "invalid pairing code",
                    "remainingAttempts": remaining_attempts,
                })

        if lockout_retry is not None:
            who = client_ip if isinstance(client_ip, str) and client_ip else "?"
            log(f"AUDIT PAIR LOCKOUT from {who} cooldown={lockout_retry}s")
            return (429, {
                "ok": False,
                "error": "too many attempts",
                "retryAfter": lockout_retry,
            })
        return (403, {"ok": False, "error": "pairing not active"})


class Handler(BaseHTTPRequestHandler):
    server_version = "CoreGaugeAgent/1"
    protocol_version = "HTTP/1.1"
    timeout = 30          # slow-client protection: idle socket timeout per request
    MAX_BODY = 65536      # cap request body size

    # ---- helpers ----
    def _send(self, code: int, obj: dict) -> None:
        body = json.dumps(obj).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            # Client went away mid-response, or a stalled socket timed out
            # on the write — neither is an error worth a traceback.
            self.close_connection = True

    def _client_ip(self) -> str:
        try:
            return self.client_address[0]
        except Exception:
            return "?"

    def _local_endpoint(self):
        """Return (normalized_local_ip, local_port) of the accepted socket."""
        try:
            sockname = self.connection.getsockname()
            local_ip = normalize_pair_ip(sockname[0])
            local_port = int(sockname[1])
            if local_ip and local_port > 0:
                return local_ip, local_port
        except Exception:
            pass
        try:
            addr = self.server.server_address
            return normalize_pair_ip(addr[0]), int(addr[1])
        except Exception:
            return "", 0

    def _hdr_all(self, name: str) -> list:
        """Every value of a request header as a list. HTTP/0.9 requests get a
        plain dict for self.headers (Python 3.14 stdlib: 'headers are not
        expected at all'), which has no get_all() — treat those as empty."""
        getter = getattr(self.headers, "get_all", None)
        if getter is None:
            return []
        return getter(name) or []

    def _te_unsafe(self) -> bool:
        """True if the request announces a Transfer-Encoding this handler
        cannot honour (anything other than absent/identity). Checked on EVERY
        verb: an announced-but-unread body desyncs the keep-alive connection
        (request-smuggling class), and chunked decoding is out of scope.
        Duplicate/comma-joined headers are all inspected — any non-identity
        coding anywhere in the list refuses the request."""
        for value in self._hdr_all("Transfer-Encoding"):
            for piece in value.split(","):
                piece = piece.strip().lower()
                if piece and piece != "identity":
                    return True
        return False

    def _content_length(self) -> int:
        """Resolve the request body length per RFC 9110 §8.6.

        Returns the byte count: absent -> 0, negative -> clamped to 0 (legacy
        behaviour, pinned by adversarial test #7). Raises MalformedContentLength
        when the extent is not one unambiguous value: an unparseable or empty
        token, or MULTIPLE Content-Length field values that disagree (a classic
        request-smuggling vector — .get() would silently trust the first).
        Duplicate headers carrying the SAME value, and the comma-joined
        identical form, are accepted as one length."""
        values = self._hdr_all("Content-Length")
        if not values:
            return 0
        parts = []
        for value in values:
            for piece in value.split(","):
                piece = piece.strip()
                if not piece:
                    raise MalformedContentLength() from None
                try:
                    parts.append(int(piece))
                except ValueError:
                    raise MalformedContentLength() from None
        if len(set(parts)) > 1:
            # Disagreeing values: the real extent is ambiguous -> framing error.
            raise MalformedContentLength() from None
        return parts[0] if parts[0] > 0 else 0

    def _body_pending(self) -> bool:
        """True if the request announces a body this handler will not read
        (Content-Length present and nonzero, unparseable, or ambiguous). Any
        response that leaves such a body unread MUST close the connection:
        the leftover bytes would otherwise be parsed as the next request on a
        keep-alive connection — a framing desync (self-smuggling class)."""
        try:
            return self._content_length() > 0
        except MalformedContentLength:
            return True

    def _authorized(self) -> bool:
        # compare_digest on str rejects non-ASCII; a crafted header must 401,
        # not crash — so compare utf-8 bytes on both sides. OWS around the
        # field value is not part of it (RFC 9110 §5.5): strip leading and
        # trailing whitespace so a sloppily formatted client still auths.
        self._auth_device_id = None
        raw_hdr = self.headers.get("X-Pulse-Token")
        if not isinstance(raw_hdr, str):
            raw_hdr = ""
        try:
            sent = raw_hdr.strip().encode("utf-8", "surrogateescape")
        except UnicodeEncodeError:
            return False
        expected = str(self.server.config["token"]).encode("utf-8")
        if hmac.compare_digest(sent, expected):
            return True
        if not sent:
            return False
        paired = getattr(self.server, "paired_devices", None)
        if paired is None:
            return False
        # Relay-replayed frames arrive from loopback; keep the device's LAN IP.
        ip = None if self.headers.get(_RELAY_VIA_HDR) else self._client_ip()
        if ip == "?":
            ip = None
        dev_id = paired.match_id(sent, ip=ip)
        if dev_id is not None:
            self._auth_device_id = dev_id
            return True
        return False

    def _view_authorized(self) -> bool:
        """True for the browser page's key. It only ever opens the two routes
        that read: do_GET asks for it there, and do_POST never does."""
        sent = (self.headers.get(_VIEW_KEY_HDR) or "").strip().encode("utf-8", "surrogateescape")
        if not sent or not self.server.config.get("webViewer", True):
            return False
        key = _view_key()
        return key is not None and hmac.compare_digest(sent, key.encode("utf-8"))

    def _view_page(self) -> None:
        body, csp = _VIEW_PAGE_BYTES, _VIEW_PAGE_CSP
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")  # an updated agent brings its own page
            self.send_header("Content-Security-Policy", csp)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True

    def _reject_unauthorized(self):
        log(f"AUDIT 401 unauthorized {self.command} "
            f"{self.path.split('?', 1)[0]} from {self._client_ip()}")
        if self._body_pending():
            # Announced body stays unread (auth runs before body parsing) ->
            # close, or the leftover bytes desync the keep-alive connection.
            self.close_connection = True
        return self._send_error(401, "unauthorized")

    _BODY_ABORTED = object()

    def _read_json(self):
        """Consume and parse the request body. Returns the parsed JSON value,
        or _BODY_ABORTED when the body was oversized/stalled — in that case a
        413/408 has already been sent and the connection must be closed (caller
        should just return). Raises MalformedBody when the body is not parseable
        JSON (caller: 400)."""
        # Raises MalformedContentLength on unparseable or ambiguous (duplicate
        # headers, different values) framing — caller: 400 + close.
        length = self._content_length()
        if length > self.MAX_BODY:
            # Drain is unsafe (unbounded); close instead so keep-alive can't be
            # desynced by leftover body bytes.
            self.close_connection = True
            self._send_error(413, "body too large")
            return self._BODY_ABORTED
        try:
            raw = self.rfile.read(length)
        except OSError:  # socket.timeout/TimeoutError: stalled or truncated body
            # Flaky-Wi-Fi client sent fewer bytes than Content-Length and went
            # quiet. Answer 408 and close — never let the handler die on an
            # uncaught exception.
            self.close_connection = True
            try:
                self._send_error(408, "request timeout")
            except OSError:
                pass
            return self._BODY_ABORTED
        try:
            return json.loads(raw or b"{}")
        except (ValueError, RecursionError):
            # Malformed JSON is bad input, not an empty object: PROTOCOL.md
            # promises a uniform 400 on every route. RecursionError is caught
            # too: deeply nested bodies blow the parser stack — bad input, not
            # a crash. The body was fully consumed per Content-Length, so the
            # connection stays clean for keep-alive (unlike the 413/408 paths,
            # which must close).
            raise MalformedBody() from None

    def log_message(self, fmt, *args):  # quiet default access log
        pass

    def send_error(self, code, message=None, explain=None):
        # Python 3.14 changed `default_request_version` to HTTP/0.9
        # (WSL Ubuntu 26.04 ships 3.14.4; the Windows 3.14.10 stdlib no
        # longer shows the symptom). When a request line fails to parse,
        # request_version is still the 0.9 default, so send_response_only /
        # send_header / end_headers SKIP the status line and the client
        # gets bare HTML with no status. The wire contract (PROTOCOL.md +
        # the adversarial batteries + the Swift/iOS clients) pins real
        # status lines for every parse error (400/505), while a genuine
        # HTTP/0.9 GET keeps its body-only answer — that path never
        # reaches send_error. Force full framing for error replies only.
        was_09 = getattr(self, "request_version", None) == "HTTP/0.9"
        if was_09:
            self.request_version = self.protocol_version
        try:
            super().send_error(code, message, explain)
        finally:
            if was_09:
                self.request_version = "HTTP/0.9"

    # ---- routes ----
    @staticmethod
    def _is_pair_path(path: str) -> bool:
        return path in _PAIR_PATHS or path.startswith("/pair/")

    def _send_error(self, code: int, msg: str, path: str = None) -> None:
        if path is None:
            path = self.path.partition("?")[0]
        if self._is_pair_path(path):
            return self._send(code, {"ok": False, "error": msg})
        return self._send(code, {"error": msg})

    def _pc_name(self) -> str:
        sam = getattr(self.server, "sampler", None)
        name = getattr(sam, "_pc_name", None) if sam is not None else None
        return name if isinstance(name, str) and name else platform.node()

    def _agent_id(self) -> str:
        aid = getattr(self.server, "agent_id", None)
        if isinstance(aid, str) and aid:
            return aid
        rec = getattr(self.server, "history", None)
        if rec is not None and isinstance(getattr(rec, "agent_id", None), str) and rec.agent_id:
            return rec.agent_id
        return _load_agent_id()

    def _pair_discover(self):
        """GET /pair/discover — unauthenticated LAN-only discovery probe.

        Reports whether a pairing session is active, its remaining TTL, and
        (only while active) the per-session pairNonce. Never exposes the PIN
        and intentionally avoids sampler.note_activity() (same idle discipline
        as /health) so LAN sweeps keep the sampler idle.
        """
        if self.headers.get(_RELAY_VIA_HDR):
            return self._send(403, {"ok": False, "error": "pairing is LAN-only"})
        session = getattr(self.server, "pairing_session", None)
        st = session.status() if session is not None else {"pairing": False, "expiresIn": 0}
        payload = {
            "ok": True,
            "version": 1,
            "pcName": self._pc_name(),
            "agentId": self._agent_id(),
            "pairing": bool(st["pairing"]),
            "expiresIn": int(st["expiresIn"]),
        }
        if st.get("pairing") and isinstance(st.get("pairNonce"), str):
            payload["pairNonce"] = st["pairNonce"]
        return self._send(200, payload)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        # Framing checks FIRST (mirror do_POST): Transfer-Encoding is never
        # supported, and a GET never reads a body — announce one and the
        # connection must close, or leftover bytes desync the keep-alive
        # stream (self-smuggling class).
        if self._te_unsafe():
            self.close_connection = True
            return self._send_error(400, "transfer-encoding not supported", path)
        try:
            length = self._content_length()
        except MalformedContentLength:
            # Unparseable/ambiguous framing: uniform 400 + close (same family
            # as the POST path), never a normal route answer.
            self.close_connection = True
            return self._send_error(400, "invalid content-length", path)
        if length > 0:
            self.close_connection = True
        if path == "/health":
            payload = {
                "ok": True, "version": 1,
                "pcName": self.server.sampler._pc_name,
            }
            rec = getattr(self.server, "history", None)
            if rec is not None:
                # Additive identity advertisement (PROTOCOL.md /history):
                # the app keys its per-PC history store by agentId. The
                # features/history keys appear only when recording is on —
                # their absence is the app's cue to never call /history.
                payload["agentId"] = rec.agent_id
                if rec.enabled:
                    payload["features"] = ["history"]
                    payload["history"] = {
                        "schema": HISTORY_SCHEMA,
                        "intervalSeconds": HISTORY_INTERVAL,
                        "retentionSeconds": rec.retention_s,
                        # Amendment 6: true when the newest tick is older
                        # than 3 x interval — recording must not look
                        # healthy once it has stalled.
                        "stale": rec.is_stale(),
                    }
            relay = getattr(self.server, "relay", None)
            if relay is not None:
                if "features" in payload and relay.takes_alerts:
                    payload["features"].append("alertEvents")
                # Additive relay advertisement (PROTOCOL.md): the key is
                # present only when relayEnabled — its absence is the
                # client's cue that relay is off.
                payload["relay"] = {"connected": relay.is_connected()}
                ent = relay.entitlement
                if ent is not None:  # additive: absent until the relay says
                    payload["relay"]["premium"] = dict(ent)
            return self._send(200, payload)
        if path == "/pair/discover":
            return self._pair_discover()
        if self.server.config.get("webViewer", True):
            if path == "/":
                return self._view_page()  # holds no readings, so it needs no key
            if path in _BROWSER_ICONS:  # browsers ask by themselves: not worth an audit line
                return self._send(404, {"error": "not found"})
        if not self._authorized() and not (path in _VIEW_ROUTES and self._view_authorized()):
            return self._reject_unauthorized()
        if path == "/snapshot":
            return self._snapshot(query)
        if path == "/history":
            return self._history(query)
        return self._send_error(404, "not found", path)

    def _snapshot(self, query: str):
        """GET /snapshot — optional ?sort=cpu|memory|gpu|gpu_util
        (case-insensitive).

        Activity + freshness contract (PROTOCOL.md 'Update rate'): any
        authenticated data/control request marks the agent live; the FIRST
        /snapshot after an idle period pulls a synchronous on-demand collect
        (under _collect_lock) so a reopened app sees fresh data instead of a
        snapshot up to idleUpdateSeconds old.
        """
        sam = self.server.sampler
        was_idle = not sam._is_live()
        sam.note_activity()
        sort = None
        if query:
            values = parse_qs(query, keep_blank_values=True).get("sort")
            if values:
                sort = values[0].strip().lower()
                if sort not in ("cpu", "memory", "gpu", "gpu_util"):
                    return self._send(
                        400, {"error": "sort must be cpu, memory, gpu or gpu_util"})
        snap = sam.snapshot
        if snap is None:
            return self._send(503, {"error": "snapshot not ready yet"})
        if was_idle and sam.snapshot_age() > 2.0:
            try:
                sam.collect_now()
                snap = sam.snapshot
            except Exception as e:
                log(f"on-demand refresh failed ({e}); serving last good snapshot")
                snap = sam.snapshot
        if sort is None:
            return self._send(200, snap)
        procs = list(snap.get("processes") or [])
        if sort == "gpu":
            procs.sort(key=_gpu_sort_key, reverse=True)
        elif sort == "gpu_util":
            procs.sort(key=_gpu_util_sort_key, reverse=True)
        elif sort == "memory":
            procs.sort(key=lambda e: e.get("memoryMB") or 0.0, reverse=True)
        else:
            procs.sort(key=lambda e: e.get("cpuUsage") or 0.0, reverse=True)
        cap = int(self.server.config.get("processListCap", 100))
        payload = dict(snap)
        payload["processes"] = procs[:cap]
        return self._send(200, payload)

    def _history(self, query: str):
        """GET /history — retained samples. The logic lives in the
        module-level _history_response so tests can drive it without a
        socket; this only adapts it to the wire. An authenticated data
        request marks the agent live, same contract as /snapshot."""
        rec = getattr(self.server, "history", None)
        if rec is None:
            return self._send(404, {"error": "not found"})
        self.server.sampler.note_activity()
        code, payload = _history_response(rec, self.server.sampler._pc_name, query)
        return self._send(code, payload)

    def _read_post_object(self, path: str):
        """Read and validate a JSON-object POST body. Returns a dict, or None
        when an error response has already been sent."""
        try:
            body = self._read_json()
        except MalformedContentLength:
            # Framing error: real body extent unknown -> 400 + close, so no
            # leftover bytes can desync the connection.
            self.close_connection = True
            self._send_error(400, "invalid content-length", path)
            return None
        except MalformedBody:
            # Uniform bad-input answer BEFORE routing (no route info leaks,
            # matches PROTOCOL.md). Body was consumed -> keep-alive stays valid.
            self._send_error(400, "malformed JSON", path)
            return None
        if body is self._BODY_ABORTED:  # oversized/stalled body: 413/408 sent
            return None
        if not isinstance(body, dict):
            self._send_error(400, "body must be a JSON object", path)
            return None
        return body

    def _pair(self, body: dict):
        """POST /pair — unauthenticated LAN-only host-bound proof redemption.

        Check order (after framing/JSON-object checks in do_POST):
          1. Relay-via header -> 403 "pairing is LAN-only"
          2. Bare plaintext "code" -> 400 "host-bound pairing proof required"
             (burns no attempt)
          3. Proof/nonce shape & label type -> 400 "invalid pairing proof format"
             (burns no attempt)
          4. Cooldown -> 429 "too many attempts" + retryAfter
          5. Inactive/expired PIN -> 403 "pairing not active"
          6. Nonce mismatch -> 403 "pairing session changed" (burns no attempt)
          7. Constant-time PBKDF2-HMAC-SHA256 proof compare bound to this socket's
             (local_ip, local_port, pairNonce) -> 401 remainingAttempts /
             429 lockout / 200 one-shot consume, scoped token mint, optional
             inline relay deviceToken mint (~3 s, non-fatal, records
             deviceTokenId in paired_devices.json), audit log (never token/PIN)
        """
        if self.headers.get(_RELAY_VIA_HDR):
            return self._send(403, {"ok": False, "error": "pairing is LAN-only"})
        if "code" in body:
            return self._send(400, {"ok": False, "error": "host-bound pairing proof required"})
        label = normalize_pairing_label(body.get("label"))
        if label is None:
            return self._send(400, {"ok": False, "error": "invalid pairing proof format"})

        ip = self._client_ip()
        local_ip, local_port = self._local_endpoint()
        proof = body.get("proof")
        nonce = body.get("nonce")
        session = getattr(self.server, "pairing_session", None)
        if session is None:
            if (not isinstance(proof, str) or not _HEX64_RE.fullmatch(proof)
                    or not isinstance(nonce, str) or not _HEX32_RE.fullmatch(nonce)):
                return self._send(400, {"ok": False, "error": "invalid pairing proof format"})
            return self._send(403, {"ok": False, "error": "pairing not active"})

        status, res = session.verify_proof(
            proof, nonce, local_ip, local_port, client_ip=ip
        )
        if status != 200:
            return self._send(status, res)

        paired = getattr(self.server, "paired_devices", None)
        if paired is None:
            return self._send(503, {"ok": False, "error": "pairing store unavailable"})

        store_ip = "" if ip == "?" else ip
        client_id, token = paired.add(label, store_ip)
        resp = {
            "ok": True,
            "version": 1,
            "token": token,
            "clientId": client_id,
            "pcName": self._pc_name(),
            "agentId": self._agent_id(),
        }

        cfg = getattr(self.server, "config", None) or {}
        if cfg.get("relayEnabled") and _relay_secret() is not None:
            try:
                try:
                    r_status, r_payload = relay_mint_device_token(
                        cfg, label, timeout=PAIRING_RELAY_MINT_TIMEOUT
                    )
                except TypeError:
                    r_status, r_payload = relay_mint_device_token(cfg, label)
                if (r_status == 201 and isinstance(r_payload, dict)
                        and isinstance(r_payload.get("relayUrl"), str) and r_payload["relayUrl"]
                        and isinstance(r_payload.get("deviceToken"), str) and r_payload["deviceToken"]):
                    resp["relayUrl"] = r_payload["relayUrl"]
                    resp["deviceToken"] = r_payload["deviceToken"]
                    tid = r_payload.get("deviceTokenId")
                    if type(tid) is int and tid > 0:
                        paired.add_relay_device_token_id(client_id, tid)
            except Exception as e:
                log(f"inline relay device-token mint skipped ({type(e).__name__})")

        log(f"AUDIT PAIR ok: clientId={client_id} label={label!r} from {ip}")
        return self._send(200, resp)

    def _pair_start(self, body: dict):
        """POST /pair/start — authenticated loopback-only PIN session start/rotate.

        Check order (after framing/JSON-object checks in do_POST):
          1. Relay-via header -> 403 "pairing is LAN-only"
          2. Peer IP in {127.0.0.1, ::1, ::ffff:127.0.0.1} -> else 403 "loopback only"
          3. Valid X-Pulse-Token (master or non-revoked scoped) -> else 401 "unauthorized"
          4. Start/rotate 120 s one-shot PIN (resets attempts + cooldown) -> 200
             {"ok": true, "code": "0482", "expiresIn": 120} (never logs code)
        """
        if self.headers.get(_RELAY_VIA_HDR):
            return self._send(403, {"ok": False, "error": "pairing is LAN-only"})
        ip = self._client_ip()
        if ip.lower() not in _PAIR_START_LOOPBACK_IPS:
            return self._send(403, {"ok": False, "error": "loopback only"})
        if not self._authorized():
            log(f"AUDIT 401 unauthorized {self.command} "
                f"{self.path.split('?', 1)[0]} from {ip}")
            return self._send(401, {"ok": False, "error": "unauthorized"})
        session = getattr(self.server, "pairing_session", None)
        if session is None:
            return self._send(503, {"ok": False, "error": "pairing session unavailable"})
        res = session.start()
        log(f"AUDIT PAIR START from {ip} (expiresIn={res['expiresIn']}s)")
        return self._send(200, {
            "ok": True,
            "code": res["code"],
            "expiresIn": int(res["expiresIn"]),
        })

    def _pair_revoke(self, body: dict):
        """POST /pair/revoke — authenticated loopback-only revocation of a paired device.

        Check order (after framing/JSON-object checks in do_POST):
          1. Relay-via header -> 403 "pairing is LAN-only"
          2. Peer IP in {127.0.0.1, ::1, ::ffff:127.0.0.1} -> else 403 "loopback only"
          3. Valid X-Pulse-Token (master or non-revoked scoped) -> else 401 "unauthorized"
          4. Non-empty string "id" -> else 400 "invalid device id"
          5. Remove from PairedDevices (in-memory + immediate 0600 atomic write):
             - missing -> 404 "device not found"
             - removed -> best-effort DELETE /agent/device-tokens/{tid} for
               stored relayDeviceTokenIds, rotate view_key.json if present,
               audit-log and return 200 {"ok": true, "id": "<id>",
               "relayRevoked": bool, "viewLinkInvalidated": bool}
        """
        if self.headers.get(_RELAY_VIA_HDR):
            return self._send(403, {"ok": False, "error": "pairing is LAN-only"})
        ip = self._client_ip()
        if ip.lower() not in _PAIR_START_LOOPBACK_IPS:
            return self._send(403, {"ok": False, "error": "loopback only"})
        if not self._authorized():
            log(f"AUDIT 401 unauthorized {self.command} "
                f"{self.path.split('?', 1)[0]} from {ip}")
            return self._send(401, {"ok": False, "error": "unauthorized"})
        dev_id = body.get("id")
        if not isinstance(dev_id, str) or not dev_id.strip():
            return self._send(400, {"ok": False, "error": "invalid device id"})
        dev_id = dev_id.strip()
        store = getattr(self.server, "paired_devices", None)
        if store is None:
            return self._send(503, {"ok": False, "error": "pairing store unavailable"})
        removed = store.pop(dev_id)
        if removed is None:
            return self._send(404, {"ok": False, "error": "device not found"})

        relay_revoked = False
        relay_token_ids = removed.get("relayDeviceTokenIds") or []
        cfg = getattr(self.server, "config", None) or {}
        if relay_token_ids:
            if cfg.get("relayEnabled") and _relay_secret() is not None:
                all_ok = True
                for tid in relay_token_ids:
                    try:
                        try:
                            ok_r, detail = relay_revoke_device_token(
                                cfg, tid, timeout=PAIRING_RELAY_REVOKE_TIMEOUT,
                                agent_id=self._agent_id(),
                            )
                        except TypeError:
                            ok_r, detail = relay_revoke_device_token(cfg, tid)
                    except Exception as e:
                        ok_r, detail = False, type(e).__name__
                    if not ok_r:
                        all_ok = False
                        log(f"relay revoke failed for deviceTokenId={tid} "
                            f"(clientId={dev_id}): {detail}")
                relay_revoked = all_ok
            else:
                log(f"relay revoke skipped for clientId={dev_id} "
                    f"(relay disabled or unregistered; tokenIds={relay_token_ids})")

        view_link_invalidated = False
        if _view_key() is not None:
            try:
                make_view_key(renew=True)
                view_link_invalidated = True
            except OSError as e:
                log(f"view key rotation failed on revoke (clientId={dev_id}): "
                    f"{type(e).__name__}")

        log(f"AUDIT PAIR REVOKE: clientId={dev_id} relayRevoked={relay_revoked} "
            f"viewLinkInvalidated={view_link_invalidated} from {ip}")
        return self._send(200, {
            "ok": True,
            "id": dev_id,
            "relayRevoked": relay_revoked,
            "viewLinkInvalidated": view_link_invalidated,
        })

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        # Unsafe request framing FIRST, before auth: a chunked (or otherwise
        # unknown) body left unread would desync the keep-alive connection —
        # the classic request-smuggling vector. Refuse uniformly (no route
        # info leaks to unauthenticated clients) and close the connection.
        # _te_unsafe() inspects EVERY TE header (duplicates/comma-joined).
        if self._te_unsafe():
            self.close_connection = True
            return self._send_error(400, "transfer-encoding not supported", path)
        if path == "/pair":
            body = self._read_post_object(path)
            if body is None:
                return
            return self._pair(body)
        if path == "/pair/start":
            body = self._read_post_object(path)
            if body is None:
                return
            return self._pair_start(body)
        if path == "/pair/revoke":
            body = self._read_post_object(path)
            if body is None:
                return
            return self._pair_revoke(body)
        if not self._authorized():
            return self._reject_unauthorized()
        # An authenticated control request means a client is active: keep
        # the agent in live update mode (same contract as /snapshot).
        self.server.sampler.note_activity()
        body = self._read_post_object(path)
        if body is None:
            return

        if path == "/processes/kill":
            return self._kill(body)
        if path == "/power":
            return self._power(body)
        if path == "/relay/device-token":
            return self._relay_pair(body)
        if path == "/view-link":
            return self._view_link(body)
        return self._send_error(404, "not found", path)

    def _view_link(self, body: dict):
        """POST /view-link — the key for the browser page's link (PROTOCOL.md
        "Browser page"). {"renew": true} replaces it, which ends every link
        handed out before. LAN only, like the page itself."""
        if self.headers.get(_RELAY_VIA_HDR):
            return self._send(403, {"error": "the browser page is LAN-only"})
        if not self.server.config.get("webViewer", True):
            return self._send(409, {"error": "the browser page is turned off on this PC"})
        renew = body.get("renew") is True
        try:
            key = make_view_key(renew)
        except OSError as e:
            return self._send(503, {"error": f"could not save the view key ({e.strerror or e})"})
        log(f"AUDIT VIEW-LINK {'renewed' if renew else 'shown'} from {self._client_ip()}")
        return self._send(200, {"key": key})

    def _relay_pair(self, body: dict):
        """POST /relay/device-token — mint a relay deviceToken for an ALREADY-paired
        client (PROTOCOL.md "Relay pairing over LAN"). This is how a phone
        that paired LAN-only during the trial becomes relay-ready when the
        user buys Premium: no terminal, no re-scan. Entitlement itself stays
        server-side; this only hands out the relay credential.

        Refused when it arrives through the relay tunnel: a relay client
        already holds a deviceToken and must not mint more from off-LAN."""
        if self.headers.get(_RELAY_VIA_HDR):
            return self._send(403, {"error": "relay pairing is LAN-only"})
        cfg = self.server.config
        if not cfg.get("relayEnabled"):
            return self._send(409, {"error": "relay is disabled on this PC"})
        label = body.get("name", body.get("label"))
        if not isinstance(label, str) or not label.strip():
            label = "iPhone"
        status, payload = relay_mint_device_token(cfg, label.strip()[:32])
        if status == 503 and payload.get("error") == "relay not registered yet":
            status = 409
        if status == 201:
            tid = payload.get("deviceTokenId")
            dev_id = getattr(self, "_auth_device_id", None)
            paired = getattr(self.server, "paired_devices", None)
            if (dev_id is not None and paired is not None
                    and type(tid) is int and tid > 0):
                paired.add_relay_device_token_id(dev_id, tid)
            log(f"AUDIT RELAY-DEVICE-TOKEN deviceTokenId={tid} "
                f"from {self._client_ip()}")
            return self._send(200, payload)
        return self._send(status, payload)

    def _kill(self, body: dict):
        cfg = self.server.config
        if not cfg.get("enableKill", True):
            return self._send(403, {"error": "kill is disabled in config"})
        pid = body.get("pid")
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 4:
            return self._send(400, {"error": "invalid pid"})
        if pid == os.getpid():
            log(f"AUDIT KILL self-refused pid={pid} from {self._client_ip()}")
            return self._send(403, {"error": "cannot kill the agent itself"})
        # Check-and-kill is serialized (see _kill_lock above); the HTTP
        # response is sent OUTSIDE the lock so a slow client can never hold
        # it. Returns (status, payload).
        with _kill_lock:
            status, payload = self._kill_locked(pid)
        return self._send(status, payload)

    def _kill_locked(self, pid: int):
        """Critical section of _kill — MUST be called with _kill_lock held.

        Returns (status, payload). Guards against the concurrent-kill race:
        a zombie pid still enumerates in /proc and signalling it succeeds
        silently, so without the _recent_kills registry two simultaneous
        kills of one pid could BOTH answer 200.
        """
        # Prune expired duplicate-kill guards.
        now_mono = time.monotonic()
        for stale in [p for p, (_, dl) in _recent_kills.items() if now_mono >= dl]:
            del _recent_kills[stale]
        st = _proc_stat(pid)
        if st is None:
            return 404, {"error": "no such process"}
        name, state, ppid, _ticks, start = st
        if state == "Z":
            # Already dead, awaiting reap: "killing" it would be a lie.
            return 404, {"error": "no such process"}
        # Duplicate-kill guard: a process we killed moments ago can still be
        # enumerable (zombie window) and a second SIGKILL would silently
        # "succeed" -> a second bogus 200. Same start_ticks as our recorded
        # kill => already gone => 404. A pid the kernel reused for a
        # DIFFERENT process (different start time) stays killable.
        prev = _recent_kills.get(pid)
        if prev is not None and prev[0] == start:
            return 404, {"error": "no such process"}
        # Never kill our own supervision chain: the supervisor process itself
        # (matched by script name in the cmdline) or the direct parent (the
        # agent normally runs as the supervisor's child, or as a systemd
        # service where the parent is systemd --user). A buggy client must
        # not be able to defeat auto-restart by targeting the wrong pid.
        protected = pid == os.getppid()
        if not protected:
            cl = _read_file(f"/proc/{pid}/cmdline") or ""
            protected = ("supervise_agent.py" in cl
                         or "coregauge-supervisor" in cl or "pulse-supervisor" in cl)
        if protected:
            log(f"AUDIT KILL DENIED (supervision chain): pid={pid} name={name} from {self._client_ip()}")
            return 403, {"error": "the agent's supervisor is protected"}
        if ppid == 2:  # kernel thread — unkillable by design
            log(f"AUDIT KILL DENIED (denylist): pid={pid} name={name} from {self._client_ip()}")
            return 403, {"error": f"{name} is a protected system process"}
        if name.lower() in KILL_DENYLIST:
            log(f"AUDIT KILL DENIED (denylist): pid={pid} name={name} from {self._client_ip()}")
            return 403, {"error": f"{name} is a protected system process"}
        try:
            os.kill(pid, signal.SIGKILL)
            _recent_kills[pid] = (start, now_mono + _RECENT_KILL_TTL)
            log(f"AUDIT KILL ok: pid={pid} name={name} from {self._client_ip()}")
            return 200, {"ok": True, "killed": {"pid": pid, "name": name}}
        except ProcessLookupError:
            return 404, {"error": "no such process"}
        except PermissionError:
            return 403, {"error": "access denied"}

    def _power(self, body: dict):
        """Power actions on Linux.

        Windows uses shutdown.exe /s|/r /t <sec> and /a. Linux 'shutdown'
        only schedules in MINUTES, so second-granularity delays (the
        protocol's powerDelaySeconds, default 10) are implemented with:
          1. systemd-run --unit=coregauge-power-<action> --on-active=<delay>s
             shutdown -h|-r now   (preferred; survives agent restarts;
             cancel = systemctl stop)
          2. fallback: a detached 'sh -c "sleep <delay>; shutdown ..."'
             (start_new_session — survives agent restarts; cancel kills the
             sleeper pid), then 'shutdown -c' for anything scheduled
             natively.
        The fallback runs as this user, so systemd-logind is asked first
        whether it would allow that (_power_refusal). A server where nobody
        is signed in usually would not.
        Response shapes are IDENTICAL to the Windows agent: ok:true carries
        delaySeconds (0 for cancel-success); a non-zero exit is reported as
        ok:false with returncode+detail (HTTP 200 — 'reported, not
        crashed'); 500 only when the command could not run at all.
        Test hooks (defaults are the real binaries): PULSE_SHUTDOWN_BIN,
        PULSE_SYSTEMD_RUN_BIN, PULSE_SYSTEMCTL_BIN, PULSE_BUSCTL_BIN — tests
        point them at stubs so a real power action can never fire from a test run.
        """
        cfg = self.server.config
        if not cfg.get("enablePower", True):
            return self._send(403, {"error": "power actions are disabled in config"})
        action = body.get("action")
        if action not in ("shutdown", "restart", "cancel"):
            return self._send(400, {"error": "action must be shutdown|restart|cancel"})
        history = getattr(self.server, "history", None)
        if history is not None:
            history.note_power(action)
        delay = int(cfg.get("powerDelaySeconds", 10))
        with _power_lock:
            return self._power_locked(action, delay)

    @staticmethod
    def _cancel_pending_sleeper(sampler) -> bool:
        """Kill any pending fallback sleeper (in-memory or persisted) and clear state."""
        with sampler._power_sleeper_lock:
            proc = sampler._power_sleeper
            sampler._power_sleeper = None
        pid = None
        if proc is not None:
            # poll() reaps a sleeper that already ran out: its pid is free for
            # reuse then, so it must be neither killed nor counted as pending.
            if proc.poll() is None:
                pid = proc.pid
        else:
            st = _load_power_state()
            # A sleeper left by a previous agent run: past firedAt, or with a
            # different start time, the pid belongs to something else by now.
            if (st is not None and st.get("firedAt", 0) > time.time()
                    and st.get("startTicks") == _start_ticks(st["pid"])):
                pid = st["pid"]
        cancelled = False
        if pid is not None:
            try:
                os.killpg(pid, signal.SIGKILL)  # start_new_session: pgid == pid
                cancelled = True
            except OSError:
                pass
            if proc is not None:
                proc.wait()
        _clear_power_state()
        return cancelled

    @staticmethod
    def _stop_power_timers(run, systemctl_bin: str):
        """Stop our pending systemd timers -> (stopped any, failed result or None).

        systemctl CANCEL only drops QUEUED jobs — an --on-active timer that is
        already running needs STOP. is-active/stop answer rc=0 even for MISSING
        units on some systemd builds (WSL), so LoadState is the only
        trustworthy "does this unit exist" probe.
        """
        stopped, failed = False, None
        for act in ("shutdown", "restart"):
            unit = f"coregauge-power-{act}"

            def loaded():
                state = run([systemctl_bin, "show", f"{unit}.timer",
                             "--value", "--property=LoadState"])
                return state.returncode == 0 and state.stdout.strip() == "loaded"

            try:
                if not loaded():
                    continue
                res = run([systemctl_bin, "--no-ask-password", "stop",
                           f"{unit}.timer", f"{unit}.service"])
                # A stopped transient timer unloads, whatever stop thought of
                # the service half.
                gone = res.returncode == 0 or not loaded()
            except (OSError, subprocess.SubprocessError):
                continue
            if gone:
                stopped = True
            else:
                failed = res
        return stopped, failed

    @staticmethod
    def _power_refusal(run, action: str):
        """Ask logind whether this user may do it -> (its answer, reason to
        show), or None if it may, or if logind can't be asked."""
        method = "CanPowerOff" if action == "shutdown" else "CanReboot"
        try:
            res = run([os.environ.get("PULSE_BUSCTL_BIN", "busctl"), "call",
                       "org.freedesktop.login1", "/org/freedesktop/login1",
                       "org.freedesktop.login1.Manager", method])
        except (OSError, subprocess.SubprocessError):
            return None
        reply = re.fullmatch(r's "([a-z-]+)"', res.stdout.strip())
        if res.returncode != 0 or reply is None or reply[1] == "yes":
            return None
        verb = "shut down" if action == "shutdown" else "restart"
        if reply[1] == "challenge":
            why = ("The system refused. That's normal when nobody is signed in "
                   "directly at that PC. The README says how to allow it.")
        elif "inhibit" in reply[1]:
            why = "The system refused because another program is blocking it."
        elif reply[1] == "na":
            why = f"This system can't {verb}."
        else:
            why = "The system doesn't allow it for the user who runs CoreGauge."
        return f"{method}={reply[1]}", why

    def _power_locked(self, action: str, delay: int):
        shutdown_bin = os.environ.get("PULSE_SHUTDOWN_BIN", "shutdown")
        systemd_run_bin = os.environ.get("PULSE_SYSTEMD_RUN_BIN", "systemd-run")
        systemctl_bin = os.environ.get("PULSE_SYSTEMCTL_BIN", "systemctl")

        def _run(args, timeout=10):
            return subprocess.run(args, capture_output=True, text=True, errors="replace",
                                  stdin=subprocess.DEVNULL, timeout=timeout)

        # Every action starts by clearing what is already scheduled, so a new
        # request replaces the old one instead of leaving two pending.
        cancelled = self._cancel_pending_sleeper(self.server.sampler)
        stopped, failed = self._stop_power_timers(_run, systemctl_bin)
        cancelled = cancelled or stopped

        if action == "cancel":
            # Anything scheduled natively (shutdown -c). Positive evidence
            # required: systemd's shutdown answers rc 0 even with NOTHING
            # pending, but writes /run/systemd/shutdown/scheduled while a
            # shutdown is — only count rc==0 when that marker existed
            # beforehand. Legacy (non-systemd) shutdown has no marker to
            # check; there, trust the rc.
            native_pending = os.path.exists("/run/systemd/shutdown/scheduled")
            legacy_mode = not os.path.isdir("/run/systemd/system")
            rc, detail = None, ""
            try:
                res = _run([shutdown_bin, "-c"])
                rc = res.returncode
                detail = (res.stderr or res.stdout or "").strip()
                if rc == 0 and (native_pending or legacy_mode):
                    cancelled = True
                elif rc != 0 and native_pending:
                    failed = res
            except (OSError, subprocess.SubprocessError) as e:
                detail = str(e)
                if not cancelled and failed is None:
                    log(f"AUDIT POWER cancel from {self._client_ip()}: "
                        f"cancel command could not run: {e}")
                    return self._send(500, {"error": f"power command failed: {e}"})
            log(f"AUDIT POWER cancel from {self._client_ip()}: "
                f"cancelled={cancelled} rc={rc} {detail}")
            if failed is not None:
                # Something IS still pending and could not be stopped: never
                # let that read as "cancelled" or "nothing pending".
                why = (failed.stderr or failed.stdout or "").strip()
                log(f"AUDIT POWER cancel FAILED rc={failed.returncode} {why}")
                return self._send(200, {"ok": False, "action": action,
                                        "returncode": failed.returncode,
                                        "detail": why or "could not cancel the pending action"})
            if not cancelled:
                # Harmless. 1116 is what Windows' shutdown /a answers here, and
                # what the apps look for to tell this from a failed cancel.
                return self._send(200, {"ok": False, "action": action,
                                        "returncode": NOTHING_PENDING_RC,
                                        "detail": "no pending shutdown"})
            return self._send(200, {"ok": True, "action": action,
                                    "delaySeconds": 0})

        flag = "-h" if action == "shutdown" else "-r"
        unit = f"coregauge-power-{action}"
        try:
            # AccuracySec: timers may otherwise fire up to a minute late.
            res = _run([systemd_run_bin, "--no-ask-password", "--unit", unit,
                        f"--on-active={delay}s", "--timer-property=AccuracySec=1s",
                        shutdown_bin, flag, "now"])
            if res.returncode == 0:
                log(f"AUDIT POWER {action} from {self._client_ip()}: "
                    f"rc=0 systemd-run {unit} delay={delay}s")
                return self._send(200, {"ok": True, "action": action,
                                        "delaySeconds": delay})
            detail = (res.stderr or res.stdout or "").strip()
        except (OSError, subprocess.SubprocessError) as e:
            detail = str(e)
        refusal = self._power_refusal(_run, action)
        if refusal is not None:
            answer, why = refusal
            log(f"AUDIT POWER {action} from {self._client_ip()}: REFUSED "
                f"by the system, {answer} (systemd-run: {detail[:120]})")
            history = getattr(self.server, "history", None)
            if history is not None:
                history.note_power("cancel")  # it was asked for but won't happen
            return self._send(200, {"ok": False, "action": action,
                                    "returncode": 1, "detail": why})
        # Fallback: detached sleeper (no systemd / systemd-run unavailable).
        # It outlives this request, so a shutdown refused later on can only be
        # logged.
        try:
            try:
                out = open(LOG_PATH, "ab")
            except OSError:  # an unwritable log must not block the action
                out = open(os.devnull, "ab")
            with out:
                proc = subprocess.Popen(
                    ["sh", "-c",
                     'sleep "$1"; "$2" "$3" now || echo "AUDIT POWER $4 FAILED rc=$?"',
                     "coregauge-power", str(delay), shutdown_bin, flag, action],
                    start_new_session=True, stdin=subprocess.DEVNULL,
                    stdout=out, stderr=out,
                )
        except (OSError, subprocess.SubprocessError) as e:
            log(f"AUDIT POWER {action} from {self._client_ip()}: "
                f"command could not run: {e}")
            return self._send(500, {"error": f"power command failed: {e}"})
        with self.server.sampler._power_sleeper_lock:
            self.server.sampler._power_sleeper = proc
        _save_power_state(action, proc.pid, delay)
        log(f"AUDIT POWER {action} from {self._client_ip()}: "
            f"sleep-fallback pid={proc.pid} delay={delay}s "
            f"(systemd-run unavailable: {detail[:120]})")
        return self._send(200, {"ok": True, "action": action,
                                "delaySeconds": delay})


class CoreGaugeServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that routes request-handling errors to agent.log.

    socketserver's default handle_error prints a full traceback to stderr —
    benign client disconnects (probe/garbage connections closing mid-response)
    and real handler bugs are equally invisible when stderr is a null device.
    Here: connection-level hiccups get one log line; anything else gets the
    full traceback in agent.log (log rotation caps growth).
    """

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        ip = client_address[0] if client_address else "?"
        if isinstance(exc, (BrokenPipeError, ConnectionResetError,
                            ConnectionAbortedError, TimeoutError)):
            log(f"connection closed early by {ip} ({type(exc).__name__})")
        else:
            import traceback
            log(f"handler error from {ip}: {exc!r}\n{traceback.format_exc()}")


_SEMVER_RE = re.compile(r"^[vV]?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-+].*)?$")


def parse_semver(tag):
    """Parse a tag/version like 'v1.2.3' or '1.0' into (major, minor, patch), or None."""
    if not isinstance(tag, str):
        return None
    m = _SEMVER_RE.match(tag.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0))


def is_newer_version(current, latest) -> bool:
    """Return True iff *latest* parses as a strictly newer semver than *current*."""
    cur = parse_semver(current)
    lat = parse_semver(latest)
    return cur is not None and lat is not None and lat > cur


def _validated_release_url(raw_url, repo: str = GITHUB_REPO) -> str:
    """Trust boundary: only accept html_url under https://github.com/<repo>/."""
    prefix = f"https://github.com/{repo}/"
    fallback = f"https://github.com/{repo}/releases/latest"
    if (isinstance(raw_url, str)
            and raw_url.startswith(prefix)
            and not any(c.isspace() for c in raw_url)):
        return raw_url
    return fallback


_ALLOWED_UPDATE_HOSTS = (
    "api.github.com",
    "github.com",
    "codeload.github.com",
    "objects.githubusercontent.com",
)
_MAX_UPDATE_BYTES = 20 * 1024 * 1024  # 20 MB cap on release tarball
_SELF_UPDATE_FILES = ("agent.py", "supervise_agent.py", "README.md", "PROTOCOL.md", "theme.json")
_GUI_UPDATE_RE = re.compile(r"gui/(?:[A-Za-z0-9_]+\.py|icon\.png)")
# These two declare the installed versions. They are replaced last, so an update
# that was cut short still looks outdated and the next check redoes it.
_VERSION_FILES = ("agent.py", "gui/pulse_core.py")


def _is_loopback_host(host: str) -> bool:
    h = (host or "").lower()
    return h in ("127.0.0.1", "localhost", "::1") or h.startswith("127.")


def _validate_download_url(raw_url: str, allow_loopback_http: bool = True):
    """Return validated URL string if scheme/host are allowed for update fetches."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        return None
    url = raw_url.strip()
    if any(c.isspace() for c in url):
        return None
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "http":
        if allow_loopback_http and _is_loopback_host(host):
            return url
        return None
    if parsed.scheme != "https":
        return None
    if _is_loopback_host(host) and allow_loopback_http:
        return url
    if host in _ALLOWED_UPDATE_HOSTS or host.endswith(".githubusercontent.com"):
        return url
    return None


def _build_update_opener(url: str):
    parsed = urlparse(url)
    if _is_loopback_host(parsed.hostname or ""):
        return urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener()


def _download_update_bytes(url: str, max_bytes: int = _MAX_UPDATE_BYTES, timeout: float = 30.0) -> bytes:
    """Download bounded bytes from a validated update URL."""
    safe_url = _validate_download_url(url)
    if not safe_url:
        raise ValueError("untrusted update download URL")
    req = urllib.request.Request(
        safe_url,
        headers={
            "Accept": "application/octet-stream, application/vnd.github+json",
            "User-Agent": f"CoreGaugeLinux/{APP_VERSION}",
        },
    )
    opener = _build_update_opener(safe_url)
    with opener.open(req, timeout=timeout) as resp:
        final_url = resp.geturl()
        if not _validate_download_url(final_url):
            raise ValueError("redirected to untrusted update host")
        chunks = []
        total = 0
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("update download exceeds size limit")
            chunks.append(chunk)
    return b"".join(chunks)


def _fetch_release_raw(current: str = APP_VERSION,
                       repo: str = GITHUB_REPO,
                       timeout: float = 5.0,
                       api_url=None):
    """Fetch GitHub Releases JSON (or PULSE_UPDATE_URL). Returns (status, info, raw_dict)."""
    url = (api_url or os.environ.get("PULSE_UPDATE_URL") or "").strip()
    if not url:
        url = f"https://api.github.com/repos/{repo}/releases/latest"
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return ("error", "invalid update URL scheme", None)
    opener = _build_update_opener(url)
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"CoreGaugeLinux/{current}",
        },
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(256 * 1024)
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        return ("error", str(exc) or type(exc).__name__, None)
    if not isinstance(data, dict):
        return ("error", "unexpected response format", None)
    if data.get("draft") or data.get("prerelease"):
        return ("current", None, data)
    tag = data.get("tag_name")
    if not is_newer_version(current, tag):
        return ("current", None, data)
    ver_str = ".".join(str(p) for p in parse_semver(tag))
    info = {
        "version": ver_str,
        "tag": tag,
        "url": _validated_release_url(data.get("html_url"), repo=repo),
    }
    return ("update", info, data)


def _fetch_release_update(current: str = APP_VERSION,
                          repo: str = GITHUB_REPO,
                          timeout: float = 5.0,
                          api_url=None):
    """Query GitHub Releases (or PULSE_UPDATE_URL). Never raises or executes code.

    Returns ("update", {"version", "tag", "url"}), ("current", None), or ("error", msg).
    """
    status, payload, _ = _fetch_release_raw(
        current=current, repo=repo, timeout=timeout, api_url=api_url)
    return (status, payload)


def check_for_update(current: str = APP_VERSION,
                     repo: str = GITHUB_REPO,
                     timeout: float = 5.0,
                     api_url=None):
    """Check GitHub Releases for a newer stable release.

    Returns {"version", "tag", "url"} if newer, else None. Fails silently on
    network/HTTP/parse errors and ignores draft/prerelease entries.
    """
    status, payload = _fetch_release_update(
        current=current, repo=repo, timeout=timeout, api_url=api_url)
    return payload if status == "update" else None


def _parse_sha256sums(text: str, asset_name: str):
    """Return expected lowercase hex digest for *asset_name* from SHA256SUMS text."""
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        digest = parts[0].strip().lower()
        name = parts[-1].lstrip("*").strip()
        if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
            if name == asset_name or os.path.basename(name) == asset_name:
                return digest
    return None


def _declared_version(path: str, name: str):
    """The version a Python file on disk assigns to *name*, or None."""
    m = re.search(rf'^{name} = "([^"]+)"', _read_file(path) or "", re.M)
    return m.group(1) if m else None


def desktop_app_version(target_dir: str = HERE):
    """Version of the desktop app installed next to the agent.

    None when there is none, or when the folder is a git checkout: its gui/ may
    hold uncommitted work, and `git pull` is how it updates.
    """
    gui_dir = os.path.realpath(os.path.join(target_dir, "gui"))
    if not os.path.isdir(gui_dir) or os.path.exists(os.path.join(os.path.dirname(gui_dir), ".git")):
        return None
    return _declared_version(os.path.join(gui_dir, "pulse_core.py"), "VERSION") or "0"


def _update_file_name(parts):
    """Install path of an archive member the update may replace, else None."""
    # Either at the archive root or below a single top-level directory (GitHub tarballs)
    for name in ("/".join(parts), "/".join(parts[1:])):
        if name in _SELF_UPDATE_FILES or _GUI_UPDATE_RE.fullmatch(name):
            return name
    return None


def _extract_update_files(tar_bytes: bytes, staging_dir: str) -> dict:
    """Safely extract allowed agent and desktop app files from *tar_bytes* into *staging_dir*.

    Rejects path traversal, absolute paths, symlinks, hardlinks, and special
    files. Never touches config.json, logs, or history data.
    """
    import io
    import tarfile

    found = {}
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
        for member in tf.getmembers():
            # Reject symlinks, hardlinks, devices, FIFOs
            if not member.isfile():
                continue
            raw_name = member.name.replace("\\", "/")
            if raw_name.startswith("/") or raw_name.startswith("\\"):
                raise ValueError(f"unsafe absolute path in update archive: {raw_name}")
            parts = [p for p in raw_name.split("/") if p and p != "."]
            if any(p == ".." for p in parts):
                raise ValueError(f"unsafe path traversal in update archive: {raw_name}")
            rel_name = _update_file_name(parts)
            if rel_name is None:
                continue
            if member.size > 5 * 1024 * 1024:
                raise ValueError(f"unexpectedly large file in archive: {rel_name}")
            fobj = tf.extractfile(member)
            if fobj is None:
                continue
            dst = os.path.join(staging_dir, rel_name)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(dst, "wb") as out:
                out.write(fobj.read())
            found[rel_name] = dst
    return found


def perform_self_update(current: str = APP_VERSION,
                        repo: str = GITHUB_REPO,
                        target_dir: str = HERE,
                        timeout: float = 15.0,
                        api_url=None):
    """Check GitHub Releases once and safely apply a newer release in-place.

    Covers the agent (*current* is its version) and the desktop app installed in
    target_dir/gui. Each is replaced only if the release is newer than it is, so
    a desktop app that fell behind the agent catches up on its own.

    Returns:
      ("updated", {"version", "tag", "url", "files", "checksumVerified"})
      ("current", None)
      ("error", reason_str)
    Never overwrites config.json, agent_id.json, history/, or logs.
    """
    import hashlib
    import py_compile
    import tempfile

    gui_version = desktop_app_version(target_dir)
    oldest = gui_version if is_newer_version(gui_version, current) else current
    status, info, data = _fetch_release_raw(
        current=oldest, repo=repo, timeout=min(timeout, 10.0), api_url=api_url)
    if status != "update":
        return (status, info)

    assets = data.get("assets") if isinstance(data.get("assets"), list) else []
    tar_url = None
    tar_name = None
    sums_url = None
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name") or "")
        dl = asset.get("browser_download_url")
        if name.endswith(".tar.gz") and dl and not tar_url:
            tar_url = dl
            tar_name = name
        elif name in ("SHA256SUMS", "SHA256SUMS.txt") and dl and not sums_url:
            sums_url = dl
    if not tar_url:
        return ("error", "release has no downloadable tarball")
    # No unverified fallback: an unsigned/unsummed release is never auto-applied.
    if not sums_url:
        return ("error", "release has no SHA256SUMS; refusing to auto-apply")

    try:
        tar_bytes = _download_update_bytes(tar_url, timeout=timeout)
    except Exception as exc:
        return ("error", f"download failed: {exc}")

    try:
        sums_bytes = _download_update_bytes(sums_url, max_bytes=256 * 1024, timeout=timeout)
        expected = _parse_sha256sums(sums_bytes.decode("utf-8", "replace"), tar_name or "")
        if not expected:
            return ("error", f"no SHA-256 entry for {tar_name} in SHA256SUMS")
        actual = hashlib.sha256(tar_bytes).hexdigest()
        if not hmac.compare_digest(actual, expected):
            return ("error", "SHA-256 checksum mismatch")
    except Exception as exc:
        return ("error", f"checksum verification failed: {exc}")

    with tempfile.TemporaryDirectory(prefix="coregauge-update-") as staging:
        try:
            extracted = _extract_update_files(tar_bytes, staging)
        except Exception as exc:
            return ("error", f"archive rejected: {exc}")
        if "agent.py" not in extracted:
            return ("error", "release archive missing agent.py")
        extracted = {
            name: path for name, path in extracted.items()
            if is_newer_version(gui_version if name.startswith("gui/") else current, info["tag"])}
        if not extracted:
            return ("current", None)
        # Syntax-check Python files before touching the live install
        for py_name in extracted:
            if py_name.endswith(".py"):
                try:
                    py_compile.compile(extracted[py_name], doraise=True)
                except Exception as exc:
                    return ("error", f"syntax check failed for {py_name}: {exc}")

        # Atomically replace each file in target_dir (never touches config/data)
        updated_files = []
        try:
            for name, src_path in sorted(
                    extracted.items(), key=lambda item: (item[0] in _VERSION_FILES, item[0])):
                dst_path = os.path.join(target_dir, name)
                fd, tmp_path = tempfile.mkstemp(
                    prefix=f".{os.path.basename(name)}.upd-", dir=os.path.dirname(dst_path))
                try:
                    with os.fdopen(fd, "wb") as dst_f, open(src_path, "rb") as src_f:
                        dst_f.write(src_f.read())
                    os.chmod(tmp_path, 0o644)
                    os.replace(tmp_path, dst_path)
                    updated_files.append(name)
                except Exception:
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
                    raise
        except Exception as exc:
            return ("error", f"failed to apply update: {exc}")

    result = dict(info)
    result["files"] = updated_files
    result["checksumVerified"] = True
    return ("updated", result)


# Waits between startup checks that failed: at boot the agent often starts before
# the network is up, and a single try left it outdated until the next restart.
_UPDATE_RETRY_DELAYS = (15.0, 60.0, 300.0, 1800.0, 3600.0)


def _startup_update_check(current: str = APP_VERSION,
                          auto_update: bool = True,
                          on_updated=None,
                          wait=time.sleep):
    if auto_update:
        for delay in (*_UPDATE_RETRY_DELAYS, None):
            status, info = perform_self_update(current=current)
            if status == "updated":
                chk = "sha256 verified" if info.get("checksumVerified") else "github tarball"
                # A new desktop app alone needs no agent restart, and neither does a
                # release that forgot to raise APP_VERSION (that would never end).
                restart = is_newer_version(
                    current, _declared_version(os.path.join(HERE, "agent.py"), "APP_VERSION"))
                log(f"INFO: auto-updated CoreGauge Linux to v{info['version']} "
                    f"({chk}, files={','.join(info.get('files', []))})"
                    + (" — restarting" if restart else ""))
                if restart and on_updated is not None:
                    on_updated(info)
            if status != "error":
                return
            if delay is None:
                log(f"update check/apply skipped ({info})")
                return
            log(f"update check/apply failed ({info}) — trying again in {delay:.0f} s")
            wait(delay)
    info = check_for_update(current=current)
    if info:
        log(f"INFO: CoreGauge Linux v{info['version']} available ({info['url']})")


UPDATE_CHECK_PERIOD = 24 * 3600.0


def _update_loop(auto_update: bool, on_updated, wait=time.sleep):
    """Check at startup, then daily: a PC that is never restarted updates too."""
    while True:
        _startup_update_check(APP_VERSION, auto_update, on_updated)
        wait(UPDATE_CHECK_PERIOD)


def update_policy(config: dict):
    """(check for updates, install them automatically) from config.json and the
    environment. The desktop app follows the same settings."""
    def flag_set(name):
        return os.environ.get(name, "").strip().lower() not in ("", "0", "false", "no")
    check = config.get("checkUpdates", True) and not flag_set("PULSE_NO_UPDATE_CHECK")
    return check, check and config.get("autoUpdate", True) and not flag_set("PULSE_NO_AUTO_UPDATE")


# ---- LAN discovery (mDNS / DNS-SD, RFC 6762 + 6763) ------------------------
# Announces this agent as _coregauge._tcp so the phone app lists it by itself.
# Hand-rolled because the agent ships without pip dependencies, and kept in this
# file because that is what installs and self-update replace. It shares UDP 5353
# with the system's own responder (avahi / Windows DNS client).
_MDNS_ADDR = ("224.0.0.251", 5353)
_MDNS_SERVICE = ("_coregauge", "_tcp", "local")
_MDNS_META = ("_services", "_dns-sd", "_udp", "local")  # "which services exist?"
_DNS_A, _DNS_PTR, _DNS_TXT, _DNS_SRV, _DNS_ANY = 1, 12, 16, 33, 255


def _dns_name(labels) -> bytes:
    out = b""
    for label in labels:
        raw = label.encode("utf-8")[:63].decode("utf-8", "ignore").encode("utf-8")
        out += bytes([len(raw)]) + raw
    return out + b"\0"


def _dns_read_name(data: bytes, off: int):
    """(lower-cased labels, offset after the name); follows compression."""
    labels, end = [], None
    for _ in range(128):  # bounds pointer loops
        n = data[off]
        if n >= 0xC0:
            end = off + 2 if end is None else end
            off = ((n & 0x3F) << 8) | data[off + 1]
        elif n == 0:
            return tuple(labels), (off + 1 if end is None else end)
        else:
            labels.append(data[off + 1:off + 1 + n].decode("utf-8", "replace").lower())
            off += 1 + n
    raise ValueError("bad DNS name")


def _dns_parse(data: bytes):
    """(id, is_response, [(name, type, wants_unicast)], [(name, type, srv_target)])."""
    qid, flags, nq, na, _ns, _ar = struct.unpack_from(">6H", data)
    off, questions, answers = 12, [], []
    for _ in range(nq):
        name, off = _dns_read_name(data, off)
        qtype, qclass = struct.unpack_from(">2H", data, off)
        off += 4
        questions.append((name, qtype, bool(qclass & 0x8000)))
    for _ in range(na):
        name, off = _dns_read_name(data, off)
        rtype, _cls, _ttl, size = struct.unpack_from(">2HIH", data, off)
        off += 10
        target = _dns_read_name(data, off + 6)[0] if rtype == _DNS_SRV else None
        answers.append((name, rtype, target))
        off += size
    return qid, bool(flags & 0x8000), questions, answers


def _lan_interfaces():
    """[(IPv4, netmask)] of the interfaces that are up and can multicast."""
    import fcntl
    out = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _idx, name in socket.if_nameindex():
            def ask(code):
                req = struct.pack("256s", name.encode()[:15])
                return fcntl.ioctl(s.fileno(), code, req)
            try:
                flags = struct.unpack_from("H", ask(0x8913), 16)[0]  # SIOCGIFFLAGS
                if not flags & 0x1 or flags & 0x8 or not flags & 0x1000:
                    continue  # down, loopback, or no multicast
                ip = socket.inet_ntoa(ask(0x8915)[20:24])    # SIOCGIFADDR
                mask = socket.inet_ntoa(ask(0x891B)[20:24])  # SIOCGIFNETMASK
            except OSError:
                continue  # no IPv4 address
            if mask != "255.255.255.255" and not ip.startswith("169.254."):
                out.append((ip, mask))
    return out


class Discovery(threading.Thread):
    """Answers mDNS queries for this agent on every LAN interface.

    One socket per interface, so each network is told the address that works
    there. Never raises: without discovery the QR code and IP address still do.
    """

    RESCAN_SECONDS = 10.0   # notice Wi-Fi / cable / address changes
    PROBE_SECONDS = 0.75    # listen for a same-named PC before announcing

    def __init__(self, name, port, agent_id, bind_host="0.0.0.0", interfaces=None):
        super().__init__(daemon=True, name="coregauge-discovery")
        self.instance = name or "CoreGauge"
        self.port = port
        self.tag = agent_id.replace("-", "")[:8] or "agent"
        self.host = (f"coregauge-{self.tag}", "local")  # ours alone: never clashes
        self._bind_host = bind_host
        self._interfaces = interfaces or _lan_interfaces
        self._socks = {}  # (ip, netmask) -> socket
        self._halt = threading.Event()
        self._warned = False

    # -- records ----------------------------------------------------------
    def _service(self):
        return (self.instance,) + _MDNS_SERVICE

    def _records(self, ip):
        """[(name, type, unique, ttl, rdata)] as seen from interface `ip`."""
        svc = self._service()
        return [
            (_MDNS_SERVICE, _DNS_PTR, False, 4500, _dns_name(svc)),
            (_MDNS_META, _DNS_PTR, False, 4500, _dns_name(_MDNS_SERVICE)),
            (svc, _DNS_SRV, True, 120, struct.pack(">3H", 0, 0, self.port) + _dns_name(self.host)),
            (svc, _DNS_TXT, True, 4500, b"\0"),
            (self.host, _DNS_A, True, 120, socket.inet_aton(ip)),
        ]

    def _packet(self, records, extra=(), qid=0, question=b"", ttl=None):
        """One response. `question` set = reply to a plain (non-mDNS) resolver,
        which wants its question echoed, short TTLs and no cache-flush bit."""
        out = struct.pack(">6H", qid, 0x8400, 1 if question else 0,
                          len(records), 0, len(extra)) + question
        for name, rtype, unique, rttl, rdata in list(records) + list(extra):
            if ttl is not None:
                rttl = ttl
            elif question:
                rttl = min(rttl, 10)
            cls = 0x8001 if unique and not question else 1
            out += _dns_name(name) + struct.pack(">2HIH", rtype, cls, rttl, len(rdata)) + rdata
        return out

    def _answer(self, sock, ip, data, src):
        qid, is_response, questions, answers = _dns_parse(data)
        ours = tuple(x.lower() for x in self._service())
        if is_response:
            # Another PC with the same name: tell the two apart by agent id.
            if any(name == ours and rtype == _DNS_SRV and target != self.host
                   for name, rtype, target in answers):
                if not self.instance.endswith(f"({self.tag[:4]})"):
                    if not self._probing:
                        self._announce(ttl=0)  # withdraw the shared name
                    self.instance = f"{self.instance[:50]} ({self.tag[:4]})"
                    if not self._probing:
                        self._announce()
            return
        if self._probing:
            return
        records = self._records(ip)
        hits = [r for r in records
                if any(name == tuple(x.lower() for x in r[0]) and qtype in (r[1], _DNS_ANY)
                       for name, qtype, _u in questions)]
        if not hits:
            return
        extra = [r for r in records[2:] if r not in hits] if hits != records[-1:] else []
        if src[1] != _MDNS_ADDR[1]:
            name, qtype, _u = questions[0]
            echo = _dns_name(name) + struct.pack(">2H", qtype, 1)
            sock.sendto(self._packet(hits, extra, qid, echo), src)
        elif all(u for _n, _t, u in questions):
            sock.sendto(self._packet(hits, extra), src)
        else:
            sock.sendto(self._packet(hits, extra), _MDNS_ADDR)

    # -- sockets ----------------------------------------------------------
    def _send_all(self, make):
        for (ip, _mask), sock in list(self._socks.items()):
            try:
                sock.sendto(make(ip), _MDNS_ADDR)
            except OSError:
                pass  # interface going away: the next rescan drops it

    def _announce(self, ttl=None):
        self._send_all(lambda ip: self._packet(self._records(ip), ttl=ttl))

    def _probe(self):
        q = (struct.pack(">6H", 0, 0, 1, 0, 0, 0) + _dns_name(self._service())
             + struct.pack(">2H", _DNS_ANY, 1))
        self._send_all(lambda ip: q)

    @staticmethod
    def _open(ip):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            if sys.platform.startswith("linux"):
                sock.setsockopt(socket.IPPROTO_IP, 49, 0)  # IP_MULTICAST_ALL off
            sock.bind(("", _MDNS_ADDR[1]))
            me = socket.inet_aton(ip)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                            socket.inet_aton(_MDNS_ADDR[0]) + me)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, me)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
            sock.setblocking(False)
            return sock
        except OSError:
            sock.close()
            raise

    def _rescan(self):
        """Match sockets to the current interfaces; True when one was added."""
        try:
            want = {(ip, mask) for ip, mask in self._interfaces()
                    if self._bind_host in ("0.0.0.0", "::", "", ip)}
        except (OSError, ValueError):
            return False
        for key in set(self._socks) - want:
            self._socks.pop(key).close()
        added = False
        for key in want - set(self._socks):
            try:
                self._socks[key] = self._open(key[0])
                added = True
            except OSError as e:
                if not self._warned:
                    self._warned = True
                    log(f"discovery: cannot announce on {key[0]} ({e}) — "
                        "pair with the QR code or IP address instead")
        return added

    @staticmethod
    def _same_lan(src_ip, ip, mask):
        a, b, m = (int.from_bytes(socket.inet_aton(x), "big") for x in (src_ip, ip, mask))
        return a & m == b & m

    def run(self):
        self._probing = False
        next_scan = announce_at = repeat_at = 0.0
        while not self._halt.is_set():
            now = time.monotonic()
            if now >= next_scan:
                next_scan = now + self.RESCAN_SECONDS
                if self._rescan():
                    self._probing, announce_at = True, now + self.PROBE_SECONDS
                    self._probe()
            if self._probing and now >= announce_at:
                self._probing, repeat_at = False, now + 1.0
                self._announce()
            if repeat_at and now >= repeat_at:
                repeat_at = 0.0
                self._announce()  # RFC 6762 8.3: twice, in case one got lost
            if not self._socks:
                self._halt.wait(1.0)
                continue
            try:
                ready = select.select(list(self._socks.values()), [], [], 0.25)[0]
            except (OSError, ValueError):
                next_scan = 0.0
                self._halt.wait(0.25)
                continue
            for (ip, mask), sock in list(self._socks.items()):
                if sock not in ready:
                    continue
                try:
                    data, src = sock.recvfrom(9000)
                    if self._same_lan(src[0], ip, mask):  # never answer off-link
                        self._answer(sock, ip, data, src)
                except (OSError, ValueError, IndexError, struct.error):
                    continue  # malformed packet, or the interface went away
        self._announce(ttl=0)  # goodbye: phones drop us at once
        for sock in self._socks.values():
            sock.close()
        self._socks.clear()

    def stop(self):
        self._halt.set()
        if self.is_alive():
            self.join(2)


# ---- Relay transport (CONTRACT: Obsidian Vault Shared/CoreGauge-Relay-Contract.md) ----
# Outbound WSS to the relay; each relay frame {id,method,path,headers,body} is
# replayed against THIS agent's own HTTP server over loopback, so X-Pulse-Token
# auth, denylist, enableKill/enablePower run unchanged (no second code path).
# Minimal hand-rolled RFC6455 client (stdlib only: agent has no pip deps).
RELAY_SECRET_PATH = os.path.join(HERE, "relay_secret.json")  # 0600, git-ignored
_RELAY_HDRS = ("X-Pulse-Token", "Content-Type", "Accept")
# Set by _relay_dispatch on every replayed frame (never copied from the frame:
# only _RELAY_HDRS pass), so handlers can tell tunnel traffic from LAN.
_RELAY_VIA_HDR = "X-CoreGauge-Via-Relay"
_WS_MAX = 2 * 1024 * 1024


def _ws_recvn(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("relay closed the connection")
        buf += chunk
    return buf


def _ws_send(sock, opcode, payload=b"", mask=True):
    n = len(payload)
    head = bytes([0x80 | opcode])
    mbit = 0x80 if mask else 0
    head += (bytes([mbit | n]) if n < 126 else bytes([mbit | 126]) + struct.pack(">H", n)
             if n < 65536 else bytes([mbit | 127]) + struct.pack(">Q", n))
    if mask:
        key = os.urandom(4)
        payload = bytes(b ^ key[i % 4] for i, b in enumerate(payload))
        head += key
    sock.sendall(head + payload)


def _ws_recv(sock, idle):
    """-> (opcode, payload), or (None, None) when idle seconds pass with no frame.
    shortcut: fragmented messages are rejected (the relay writes whole frames);
    upgrade if a relay ever fragments."""
    sock.settimeout(idle)
    try:
        b0 = sock.recv(1)
    except (TimeoutError, socket.timeout):
        return None, None
    if not b0:
        raise ConnectionError("relay closed the connection")
    sock.settimeout(10)
    b1 = _ws_recvn(sock, 1)[0]
    ln = b1 & 0x7F
    if ln == 126:
        ln = struct.unpack(">H", _ws_recvn(sock, 2))[0]
    elif ln == 127:
        ln = struct.unpack(">Q", _ws_recvn(sock, 8))[0]
    key = _ws_recvn(sock, 4) if b1 & 0x80 else None
    if ln > _WS_MAX:
        raise ValueError("relay frame too large")
    if not b0[0] & 0x80:
        raise ValueError("fragmented relay frame unsupported")
    data = _ws_recvn(sock, ln)
    if key:
        data = bytes(b ^ key[i % 4] for i, b in enumerate(data))
    return b0[0] & 0x0F, data


def _relay_secret():
    try:
        with open(RELAY_SECRET_PATH, "r", encoding="utf-8") as f:
            v = json.load(f).get("agentSecret")
        return v if isinstance(v, str) and v else None
    except (OSError, ValueError, AttributeError):
        return None


def _relay_http(base, method, path, headers, body=None, timeout=10):
    """-> (status, parsed JSON dict). Never raises on HTTP status; raises OSError on network."""
    req = urllib.request.Request(
        base + path, method=method, data=None if body is None else json.dumps(body).encode(),
        headers={"Content-Type": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            code, raw = r.status, r.read()
    except urllib.error.HTTPError as e:
        code, raw = e.code, e.read()
    except http.client.HTTPException as e:  # not an OSError: would end the relay thread
        raise ConnectionError(f"bad HTTP response from the relay ({type(e).__name__})") from e
    try:
        return code, json.loads(raw or b"{}")
    except ValueError:
        return code, {}


def _relay_register(base, agent_id, token):
    """Register once; returns (secret|None, status). The secret is stored 0600, never logged.
    tokenProof (sha256 of our X-Pulse-Token) lets the relay rotate the secret of an id we own."""
    code, j = _relay_http(base, "POST", "/agent/register", {},
                          {"agentId": agent_id, "name": socket.gethostname(),
                           "tokenProof": hashlib.sha256(token.encode()).hexdigest()})
    if code == 201 and j.get("agentSecret"):
        fd = os.open(RELAY_SECRET_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"agentSecret": j["agentSecret"]}, f)
        return j["agentSecret"], code
    return None, code


class RelayClient(threading.Thread):
    """Reconnecting relay connector. One log line per state change."""
    BACKOFF_CAP = 60.0

    def __init__(self, config, agent_id):
        super().__init__(daemon=True, name="pulse-relay")
        self.base = config["relayUrl"]
        self.agent_id = agent_id
        self.token = str(config.get("token", ""))
        host = config.get("bindHost", "0.0.0.0")
        self.local = ("127.0.0.1", int(config["port"])) if host in ("0.0.0.0", "::", "") \
            else (host, int(config["port"]))
        self._stop_ev = threading.Event()
        self._sock = None
        self._wlock = threading.Lock()
        # Last {"mode","entitled","expires"} the relay pushed (None = not yet
        # heard). Display only: the relay enforces entitlement, never us.
        self.entitlement = None
        self._last_logged_ent = None  # reconnects don't re-log an unchanged state
        self._events = {}  # alert events by kind, until the relay acks them
        # Said by the relay on every connection. Until it does, nothing about
        # this PC is sent that a paired device didn't ask for.
        self.takes_alerts = False

    def _note_entitlement(self, fr):
        """Store a relay {"type":"entitlement"} push. Reset on every new
        connection (the relay re-sends right after connect). Log on change."""
        mode, ent, exp = fr.get("mode"), fr.get("entitled"), fr.get("expires")
        if mode not in ("stub", "enforced") or not isinstance(ent, bool) \
                or not (exp is None or isinstance(exp, str)):
            return
        new = {"mode": mode, "entitled": ent, "expires": exp}
        if new != self._last_logged_ent:
            self._last_logged_ent = new
            log(f"relay: premium {'active' if ent else 'inactive'} (mode={mode}"
                + (f", expires {exp}" if exp else "") + ")")
        self.entitlement = new
        self.takes_alerts = fr.get("alerts") is True
        self._send_events()

    def notify(self, event):
        """Send an alert event to the relay, which tells the paired phones
        (PROTOCOL.md "Alert events"). The newest of each kind is kept, and sent
        again after a reconnect, until the relay acks it."""
        self._events[event["event"]] = event
        threading.Thread(target=self._send_events, daemon=True).start()

    def _send_events(self):
        for kind, event in list(self._events.items()):
            if time.time() - _parse_rfc3339(event["at"]) > ALERT_KEEP_S.get(kind, ALERT_REPEAT_S):
                self._events.pop(kind, None)
                continue
            sock, ent = self._sock, self.entitlement
            if sock is None or not self.takes_alerts or not (ent and ent["entitled"]):
                continue  # sent when the relay says it takes them, which follows every connect
            try:
                with self._wlock:
                    _ws_send(sock, 1, json.dumps({"type": "event", **event}).encode())
            except OSError:
                return  # sent again after the reconnect

    def stop(self):
        self._stop_ev.set()
        s = self._sock
        if s:
            try:
                s.close()
            except OSError:
                pass

    def is_connected(self):
        return self._sock is not None

    def _handshake(self, secret):
        u = urlparse(self.base)
        tls = u.scheme == "https"
        if not tls and u.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("refusing plain http relayUrl for a non-loopback host")
        raw = socket.create_connection((u.hostname, u.port or (443 if tls else 80)), timeout=10)
        sock = ssl.create_default_context().wrap_socket(raw, server_hostname=u.hostname) if tls else raw
        key = base64.b64encode(os.urandom(16)).decode()
        sock.sendall((
            f"GET {u.path.rstrip('/')}/agent/connect HTTP/1.1\r\nHost: {u.netloc}\r\n"
            f"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\nX-Agent-Id: {self.agent_id}\r\n"
            f"Authorization: Bearer {secret}\r\n\r\n").encode())
        resp = b""
        # One byte at a time: the relay pushes its first frame right behind the
        # 101 response, and reading past the blank line would swallow it.
        while not resp.endswith(b"\r\n\r\n") and len(resp) < 8192:
            chunk = sock.recv(1)
            if not chunk:
                break
            resp += chunk
        status = resp.split(b"\r\n", 1)[0].decode("latin-1")
        if " 101 " not in status:
            try:
                if " 401 " not in status:
                    raise ConnectionError(f"upgrade refused: {status or 'no response'}")
                head, _, body = resp.partition(b"\r\n\r\n")
                m = re.search(rb"(?im)^content-length:\s*(\d+)", head)
                want = min(int(m.group(1)), 4096) if m else 0
                while len(body) < want:
                    chunk = sock.recv(want - len(body))
                    if not chunk:
                        break
                    body += chunk
                try:  # relay >= R-5a sends {"error": "unknown agent" | "invalid agent credentials"}
                    err = json.loads(body).get("error") or ""
                except (ValueError, AttributeError):
                    err = ""
                raise PermissionError(err or status)
            finally:
                sock.close()
        return sock

    def _relay_dispatch(self, sock, raw):
        """Replay one relay frame through the local HTTP handler; reply {id,status,body}."""
        try:
            fr = json.loads(raw)
            if isinstance(fr, dict) and fr.get("type") == "entitlement":
                return self._note_entitlement(fr)  # relay push: no id, no reply
            if isinstance(fr, dict) and fr.get("type") == "eventAck":
                if self._events.get(fr.get("event"), {}).get("at") == fr.get("at"):
                    self._events.pop(fr.get("event"), None)
                return
            rid, method, path = fr["id"], fr["method"], fr["path"]
            if method not in ("GET", "POST") or not isinstance(path, str) or not path.startswith("/"):
                raise ValueError("bad frame")
            hdrs = {k: v for k, v in (fr.get("headers") or {}).items()
                    if k in _RELAY_HDRS and isinstance(v, str)}
        except (ValueError, KeyError, TypeError, AttributeError):
            return
        try:
            c = http.client.HTTPConnection(*self.local, timeout=5)
            c.request(method, path, body=(fr.get("body") or "").encode() if method == "POST" else None,
                      headers={**hdrs, _RELAY_VIA_HDR: "1", "Connection": "close"})
            r = c.getresponse()
            status, body = r.status, r.read().decode("utf-8", "replace")
            c.close()
        except (OSError, http.client.HTTPException):
            status, body = 504, json.dumps({"error": "agent_timeout"})
        except (ValueError, AttributeError):  # unencodable path/header, non-string body
            status, body = 400, json.dumps({"error": "bad request"})
        try:
            with self._wlock:
                _ws_send(sock, 1, json.dumps({"id": rid, "status": status, "body": body}).encode())
        except OSError:
            pass  # connection dropped; relay answers its own 504/503

    def _session(self, secret):
        sock = self._handshake(secret)
        # Unknown until THIS connection's push arrives: a relay without the
        # entitlement push must not leave a stale "premium" on display.
        self.entitlement = None
        self.takes_alerts = False
        self._sock = sock
        log("relay: connected")
        try:
            idle = 0
            while not self._stop_ev.is_set():
                op, data = _ws_recv(sock, 30)
                if op is None:  # 30 s quiet: ping; relay pings us too, so 2 misses = dead
                    idle += 1
                    if idle >= 2:
                        raise ConnectionError("ping timeout")
                    with self._wlock:
                        _ws_send(sock, 9)
                    continue
                idle = 0
                if op == 9:
                    with self._wlock:
                        _ws_send(sock, 10, data)
                elif op == 8:
                    raise ConnectionError("relay sent close")
                elif op == 1:
                    threading.Thread(target=self._relay_dispatch, args=(sock, data), daemon=True).start()
        finally:
            self._sock = None
            try:
                sock.close()
            except OSError:
                pass

    def run(self):
        delay, last, rejects, reregistered = 1.0, None, 0, False
        while not self._stop_ev.is_set():
            state = None
            try:
                secret = _relay_secret()
                if secret is None:
                    secret, code = _relay_register(self.base, self.agent_id, self.token)
                    if secret is None and code == 409:
                        log("relay: agentId already registered on the relay but no local "
                            "secret — ask the relay operator to reset it; relay disabled, LAN unaffected")
                        return
                    if secret is None:
                        raise ConnectionError(f"register failed (HTTP {code})")
                    log("relay: registered (secret stored in relay_secret.json)")
                t0 = time.monotonic()
                self._session(secret)
                last, rejects, reregistered = None, 0, False  # a connect happened: the next failure is a new state
                state = "relay: disconnected"
                if time.monotonic() - t0 > 30:
                    delay = 1.0
            except PermissionError as e:
                if str(e) == "unknown agent" and not reregistered:
                    reregistered = True  # relay lost its DB: drop the dead secret, re-register once
                    log("relay: relay does not know this agent (relay data reset?) — re-registering")
                    try:
                        os.remove(RELAY_SECRET_PATH)
                    except OSError:
                        pass  # can't delete: the stale secret fails again and counts toward the 5
                    continue
                rejects += 1
                if rejects >= 5:
                    log("relay: credentials rejected 5x — relay disabled until restart; LAN unaffected")
                    return
                state = "relay: credentials rejected (401) — check relay_secret.json"
            except (OSError, ValueError, ConnectionError) as e:
                state = f"relay: disconnected ({type(e).__name__}: {e})"
            if self._stop_ev.is_set():
                break
            if state != last:  # no spam: repeated identical failures log once
                log(f"{state}; reconnecting with backoff")
                last = state
            self._stop_ev.wait(delay + delay * 0.2 * (secrets.randbelow(100) / 100))
            delay = min(delay * 2, self.BACKOFF_CAP)


def _relay_agent_call(config, method, path, body=None):
    """Agent-authed relay call -> (status, json), or None (after printing why) with no secret."""
    secret = _relay_secret()
    if secret is None:
        print("No relay secret yet: run the agent once with relayEnabled=true.")
        return None
    return _relay_http(config["relayUrl"], method, path,
                       {"X-Agent-Id": _load_agent_id(), "Authorization": f"Bearer {secret}"}, body)


def relay_devices(config):
    """--relay-devices: list this agent's device tokens."""
    r = _relay_agent_call(config, "GET", "/agent/device-tokens")
    if r is None:
        return 1
    code, toks = r
    if code != 200 or not isinstance(toks, list):
        print(f"relay refused the device list (HTTP {code}): "
              f"{toks.get('error', '') if isinstance(toks, dict) else ''}")
        return 1
    fmt = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) if t else "never"  # noqa: E731
    print(f"{'ID':>6}  {'LABEL':<16} {'CREATED':<16}  {'LAST USED':<16}  STATUS")
    for t in toks:
        print(f"{t.get('id', ''):>6}  {str(t.get('label') or '')[:16]:<16} {fmt(t.get('createdAt')):<16}  "
              f"{fmt(t.get('lastUsedAt')):<16}  {'revoked' if t.get('revoked') else 'active'}")
    if not toks:
        print("  (no device tokens)")
    return 0


def relay_revoke(config, token_id):
    """--relay-revoke <id>: revoke one device token (the phone loses relay access)."""
    r = _relay_agent_call(config, "DELETE", f"/agent/device-tokens/{int(token_id)}")
    if r is None:
        return 1
    code, j = r
    if code != 200:
        print(f"relay refused the revoke of token {token_id} (HTTP {code}): {j.get('error', '')}")
        return 1
    print(f"Device token {token_id} revoked.")
    return 0


def relay_revoke_device_token(config, token_id, timeout=PAIRING_RELAY_REVOKE_TIMEOUT,
                              agent_id=None):
    """Best-effort DELETE /agent/device-tokens/{id} (agent-authed) -> (ok, detail).
    Treats HTTP 200 and 404 as revoked. Never prints or logs any secret."""
    if type(token_id) is not int or token_id <= 0:
        return False, "invalid token id"
    secret = _relay_secret()
    if secret is None:
        return False, "relay not registered"
    relay_url = config.get("relayUrl") if isinstance(config, dict) else None
    if not isinstance(relay_url, str) or not relay_url:
        return False, "relayUrl not configured"
    aid = agent_id if isinstance(agent_id, str) and agent_id else _load_agent_id()
    try:
        code, _ = _relay_http(
            relay_url,
            "DELETE",
            f"/agent/device-tokens/{token_id}",
            {"X-Agent-Id": aid, "Authorization": f"Bearer {secret}"},
            timeout=timeout,
        )
    except (OSError, ValueError) as e:
        return False, f"relay unreachable ({type(e).__name__})"
    if code in (200, 404):
        return True, f"HTTP {code}"
    return False, f"HTTP {code}"


def relay_mint_device_token(config, label="iPhone", timeout=10):
    """Mint one relay deviceToken (agent-authed) -> (status, payload).
    201 payload: {relayUrl, agentId, deviceToken, deviceTokenId} — the relay
    fields of a pairing link. Errors: 503 no secret / relay unreachable,
    502 relay refused. Never prints, never logs the token."""
    secret = _relay_secret()
    if secret is None:
        return 503, {"error": "relay not registered yet"}
    relay_url = config.get("relayUrl") if isinstance(config, dict) else None
    if not isinstance(relay_url, str) or not relay_url:
        return 503, {"error": "relayUrl not configured"}
    try:
        code, j = _relay_http(relay_url, "POST", "/agent/device-tokens",
                              {"X-Agent-Id": _load_agent_id(),
                               "Authorization": f"Bearer {secret}"},
                              {"label": label}, timeout=timeout)
    except (OSError, ValueError) as e:
        return 503, {"error": f"relay unreachable ({type(e).__name__})"}
    if code != 201 or not isinstance(j, dict) or not j.get("deviceToken"):
        err = j.get("error", "") if isinstance(j, dict) else ""
        return 502, {"error": f"relay refused the pairing token (HTTP {code}) {err}".strip()}
    return 201, {"relayUrl": relay_url, "agentId": _load_agent_id(),
                 "deviceToken": j["deviceToken"], "deviceTokenId": j.get("deviceTokenId")}


def cli_pair(config, timeout=5) -> int:
    """--pair: start a 120 s LAN 4-digit PIN pairing session on the running
    local agent via loopback POST /pair/start and print the PIN and expiry.
    Never logs the PIN or master token."""
    port = int(config.get("port", 8770))
    token = str(config.get("token", ""))
    bind_host = str(config.get("bindHost", "0.0.0.0") or "0.0.0.0").strip()
    hosts = ["::1"] if bind_host == "::1" else (
        ["127.0.0.1", "::1"] if bind_host == "::" else ["127.0.0.1"]
    )
    status = None
    raw = b""
    last_err = None
    used_host = hosts[0]
    for host in hosts:
        used_host = host
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        try:
            conn.request(
                "POST",
                "/pair/start",
                body=b"{}",
                headers={
                    "X-Pulse-Token": token,
                    "Content-Type": "application/json",
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            status = resp.status
            raw = resp.read()
            last_err = None
            break
        except (OSError, http.client.HTTPException) as e:
            last_err = e
        finally:
            try:
                conn.close()
            except Exception:
                pass
    if last_err is not None or status is None:
        print(
            f"Could not reach CoreGauge agent on {used_host}:{port} ({last_err}).\n"
            "Make sure the agent is running (e.g. `systemctl --user start coregauge-agent` "
            "or `python3 agent.py`) and try again.",
            file=sys.stderr,
        )
        return 1
    try:
        data = json.loads(raw or b"{}")
    except ValueError:
        data = {}
    if (status != 200 or not isinstance(data, dict)
            or data.get("ok") is not True or not isinstance(data.get("code"), str)):
        err = data.get("error", "") if isinstance(data, dict) else ""
        detail = f": {err}" if err else ""
        print(
            f"CoreGauge agent refused /pair/start (HTTP {status}{detail}).",
            file=sys.stderr,
        )
        return 1
    code = data["code"]
    expires_in = int(data.get("expiresIn", PAIRING_TTL_SECONDS))
    display_ip = lan_ip() if bind_host in ("0.0.0.0", "::", "") else bind_host
    print(f"\n  Pairing code:   {code}")
    print(f"  Expires in:     {expires_in} s (one-shot)")
    print(f"  Host:           {display_ip}:{port}\n")
    return 0


def relay_pair(config):
    """--relay-pair: mint a deviceToken, print the 4-digit code + pairing link/QR.
    Printed to the terminal only — never written to agent.log. Link params are
    documented in AUTHENTICATION.md. Ctrl-C at the prompt revokes the token."""
    if _relay_secret() is None:
        print("No relay secret yet: run the agent once with relayEnabled=true.")
        return 1
    code, j = relay_mint_device_token(config)
    if code != 201:
        print(j.get("error", ""))
        return 1
    aid = j["agentId"]
    pin = f"{secrets.randbelow(10000):04d}"
    q = lambda v: quote(str(v), safe="")  # noqa: E731
    # host/port let the phone prefill direct-LAN pairing — the QR alone suffices
    url = (f"coregauge://pair?relay={q(config['relayUrl'])}&agentId={q(aid)}"
           f"&deviceToken={q(j['deviceToken'])}&token={q(config['token'])}"
           f"&name={q(socket.gethostname())}&code={pin}"
           f"&host={q(lan_ip())}&port={q(config['port'])}")
    qr = shutil.which("qrencode")
    if qr:
        subprocess.run([qr, "-t", "ANSIUTF8"], input=url.encode(), check=False)  # stdin: token never in argv/ps
    print(f"\n  Match this 4-digit code on your iPhone:   {pin}\n"
          f"\n  Pairing link (a secret — do not share or paste into logs):\n  {url}\n"
          + ("" if qr else "\n  (install `qrencode` to print a QR code here)\n"))
    tid = j.get("deviceTokenId")
    print(f"  Device token id: {tid}  (list: --relay-devices, revoke: --relay-revoke {tid})")
    try:
        input("  Press Enter when paired, Ctrl-C to cancel and revoke... ")
    except EOFError:  # no terminal (piped/scripted): keep the token
        print()
    except KeyboardInterrupt:
        print()
        return relay_revoke(config, tid) if tid is not None else 1
    return 0


# ---- Browser page (PROTOCOL.md "Browser page") ------------------------------
# GET / shows this PC's readings in any browser on the LAN, for devices without
# an app. The link's key can read and nothing else, so it is not the token: the
# token also ends programs and shuts the PC down. The page is part of this file
# because that is what installs and self-update replace. The Windows agent has
# the same page: change both.
VIEW_KEY_PATH = os.path.join(HERE, "view_key.json")  # 0600, git-ignored
_VIEW_KEY_HDR = "X-CoreGauge-View-Key"  # not in _RELAY_HDRS: it never works through the relay
_VIEW_ROUTES = ("/snapshot", "/history")
_BROWSER_ICONS = ("/favicon.ico", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png")
_view_key_lock = threading.Lock()


def _view_key():
    """The current key, or None: until someone asks for a link there is none,
    and nothing opens the page's readings. Read on every request, because
    --view-link runs in another process."""
    try:
        with open(VIEW_KEY_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    key = data.get("viewKey") if isinstance(data, dict) else None
    return key if isinstance(key, str) and len(key) >= 16 else None


def make_view_key(renew: bool = False) -> str:
    """The key for a link, created when there is none or *renew*. Raises
    OSError when it can't be saved."""
    with _view_key_lock:
        key = None if renew else _view_key()
        if key is None:
            key = secrets.token_urlsafe(16)
            tmp = VIEW_KEY_PATH + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"viewKey": key}, f)
            os.replace(tmp, VIEW_KEY_PATH)
        return key


def view_link(config, renew: bool = False) -> int:
    """--view-link / --new-view-link: print the page's link and its QR code."""
    if not config.get("webViewer", True):
        print('The browser page is turned off: "webViewer" is false in config.json.')
        return 1
    try:
        key = make_view_key(renew)
    except OSError as e:
        print(f"Could not save the view key: {e}")
        return 1
    url = f"http://{lan_ip()}:{config['port']}/#k={key}"
    qr = shutil.which("qrencode")
    if qr:
        subprocess.run([qr, "-t", "ANSIUTF8"], input=url.encode(), check=False)
    print(f"\n  Open this on any device on your network:\n  {url}\n\n"
          "  It shows this PC's readings and programs. It can't end or shut down anything.\n"
          "  Whoever has the link can see them; --new-view-link makes a new one and ends the old.\n"
          + ("" if qr else "\n  (install `qrencode` to print a QR code here)\n"))
    return 0


_VIEW_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="dark light">
<meta name="robots" content="noindex">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="CoreGauge">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Ccircle cx='16' cy='16' r='11' fill='none' stroke='%2338455C' stroke-width='6'/%3E%3Cpath d='M16 5a11 11 0 1 1-10.5 14.4' fill='none' stroke='%2322D3EE' stroke-width='6' stroke-linecap='round'/%3E%3C/svg%3E">
<title>CoreGauge</title>
<style>
:root{
  --bg:#000; --card:#0E1015; --line:#202530; --track:#38455C; --ink:#F2F5FA; --ink2:#949FB8;
  --cpu:#22D3EE; --gpu:#A78BFA; --mem:#34D399; --disk:#FBBF24;
  --cool:#34D399; --warm:#FBBF24; --hot:#F78C29; --danger:#F87171;
}
@media (prefers-color-scheme:light){
  :root{
    --bg:#F1F4F9; --card:#FFF; --line:#E2E7EF; --track:#E7EBF2; --ink:#11151D; --ink2:#525C70;
    --cpu:#0891B2; --gpu:#7C3AED; --mem:#059669; --disk:#D97706;
    --cool:#047857; --warm:#92400E; --hot:#C2410C; --danger:#B91C1C;
  }
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{
  margin:0; background:var(--bg); color:var(--ink);
  font:16px/1.4 Cantarell,"Segoe UI",system-ui,-apple-system,"Helvetica Neue",Arial,sans-serif;
  font-variant-numeric:tabular-nums; -webkit-font-smoothing:antialiased;
  padding:20px 16px 28px;
  padding:calc(20px + env(safe-area-inset-top)) calc(16px + env(safe-area-inset-right)) calc(28px + env(safe-area-inset-bottom)) calc(16px + env(safe-area-inset-left));
}
[hidden]{display:none!important}
h1,h2,p{margin:0}
.page{max-width:1120px; margin:0 auto}
.muted{color:var(--ink2)}
.card{background:var(--card); border:1px solid var(--line); border-radius:20px; padding:18px 20px}

.top{display:flex; justify-content:space-between; align-items:flex-start; margin-bottom:16px}
.top>div{min-width:0; padding-right:16px}
h1{font-size:26px; line-height:1.15; font-weight:800; letter-spacing:-.02em; overflow-wrap:anywhere; word-break:break-word}
.state{flex:none; font-weight:700; padding-top:4px}
.state::before{content:""; display:inline-block; width:9px; height:9px; border-radius:50%; margin-right:8px; background:var(--ink2)}
.state.live::before{background:var(--cool)}
.state.lost::before{background:var(--danger)}
.notice{margin-bottom:14px}
.notice h2{font-size:18px; margin-bottom:4px}
.stale{opacity:.45}

.parts{display:grid; grid-template-columns:1fr; grid-gap:14px}
.part h2,.panel h2{font-size:18px; font-weight:700}
.part .muted{overflow:hidden; text-overflow:ellipsis; white-space:nowrap}
.read{display:flex; justify-content:space-between; align-items:center; margin:6px 0 2px}
.temp{font-size:68px; line-height:1; font-weight:800; letter-spacing:-.04em}
.temp small{font-size:.42em; font-weight:700; letter-spacing:0; margin-left:2px}
.temp.none{font-size:17px; font-weight:400; letter-spacing:0; color:var(--ink2); line-height:1.35}
.word{font-weight:700; margin-top:6px}
.ring{position:relative; width:118px; height:118px; flex:none}
.ring svg{display:block; width:100%; height:100%; transform:rotate(-90deg)}
.ring circle{fill:none; stroke-width:11; stroke:var(--track)}
.ring .arc{stroke-linecap:round; transition:stroke-dashoffset .6s ease-out}
.ring div{position:absolute; top:0; left:0; right:0; bottom:0; display:flex; flex-direction:column; align-items:center; justify-content:center; line-height:1.1}
.ring b{font-size:27px}
.ring span{font-size:14px; color:var(--ink2)}
.bar{height:6px; border-radius:3px; background:var(--track); overflow:hidden; margin-top:8px}
.bar i{display:block; height:100%; border-radius:3px; transition:width .6s ease-out}
.pair{display:flex; justify-content:space-between}
.pair b{font-weight:700}
.vram{margin-top:12px}
.part:last-child:nth-child(odd){grid-column:1/-1}
#membar{background:var(--mem)}
#diskbar{background:var(--disk)}
#diskio{margin-top:5px}

.rest{display:grid; grid-template-columns:1fr; margin-top:14px}
.rest>div{padding:12px 0; border-top:1px solid var(--line)}
.rest>div:first-child{border-top:0; padding-top:0}
.rest>div:last-child{padding-bottom:0}

.panel{margin-top:14px}
.tools{display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; margin:-4px 0 6px}
.tools h2{margin:6px 16px 6px 0}
.seg{display:inline-flex; border:1px solid var(--line); border-radius:12px; padding:3px; margin:4px 0 4px 8px}
.seg:first-child{margin-left:0}
button{font:inherit; color:inherit; background:none; border:0; cursor:pointer; -webkit-tap-highlight-color:transparent}
.seg button{padding:6px 12px; border-radius:9px; color:var(--ink2); min-height:36px}
.seg button[aria-pressed=true]{background:var(--track); color:var(--ink); font-weight:700}
:focus{outline:none}
:focus-visible{outline:2px solid var(--cpu); outline-offset:2px}
.keys{display:flex}
.keys span{margin-right:18px}
.keys i{display:inline-block; width:16px; height:0; border-top:2px solid; vertical-align:middle; margin-right:7px}
.plot{position:relative; height:220px; margin-top:6px; touch-action:pan-y}
.plot svg{display:block; width:100%; height:100%; border-radius:6px}
.plot text{fill:var(--ink2); font-size:13px}
.plot .grid{stroke:var(--line); stroke-width:1; shape-rendering:crispEdges}
.plot .ln{fill:none; stroke-width:2; stroke-linecap:round; stroke-linejoin:round}
.plot .hair{stroke:var(--ink2); stroke-width:1}
.plot .dot{stroke:var(--card); stroke-width:2}
.tip{position:absolute; top:4px; pointer-events:none; background:var(--card); border:1px solid var(--track); border-radius:10px; padding:7px 11px; font-size:14px; white-space:nowrap}
.tip div{display:flex; align-items:center}
.tip i{width:12px; border-top:2px solid; margin-right:7px}
.tip b{margin-right:6px}
.peak{margin-top:8px}

table{width:100%; border-collapse:collapse; margin-top:4px; table-layout:fixed}
th,td{text-align:right; padding:9px 0 9px 10px; font-weight:400; white-space:nowrap}
th:first-child,td:first-child{text-align:left; padding-left:0; width:40%; overflow:hidden; text-overflow:ellipsis}
td{border-top:1px solid var(--line)}
th{padding:0 0 4px}
th button{padding:8px 0 8px 10px; color:var(--ink2); min-height:36px}
th:first-child{color:var(--ink2)}
th[aria-sort] button{color:var(--ink); font-weight:700}
.more{margin-top:8px; padding:9px 0; color:var(--cpu); font-weight:700}
.foot{margin-top:18px; color:var(--ink2); font-size:14px}

@media (max-width:539px){
  .plot{height:190px}
  .seg{margin-left:0; margin-right:8px}
  .c-gpu{display:none}
  th,td,th button{padding-left:6px}
  th:first-child,td:first-child{width:34%}
  table{font-size:15px}
}
@media (min-width:640px){
  body{padding-left:24px; padding-right:24px}
  .parts{grid-template-columns:1fr 1fr}
  .temp{font-size:84px}
  .ring{width:132px; height:132px}
  .rest{grid-template-columns:1fr 1fr 1fr}
  .rest>div{border-top:0; border-left:1px solid var(--line); padding:0 20px}
  .rest>div:first-child{border-left:0; padding-left:0}
  .rest>div:last-child{padding-right:0}
}
@media (min-width:1000px){
  h1{font-size:32px}
  .temp{font-size:112px}
  .ring{width:156px; height:156px}
  .ring b{font-size:34px}
}
@media (prefers-reduced-motion:reduce){.ring .arc,.bar i{transition:none}}
</style>
</head>
<body>
<div class="page">
  <header class="top">
    <div><h1 id="pc">CoreGauge</h1><p id="sys" class="muted"></p></div>
    <p id="state" class="state" role="status">Connecting</p>
  </header>
  <div id="notice" class="card notice" role="alert" hidden><h2 id="nh"></h2><p id="nt" class="muted"></p></div>
  <main id="main" hidden>
    <div id="parts" class="parts"></div>
    <div class="card rest">
      <div><div class="pair"><b>Memory</b><span id="mem"></span></div><div class="bar"><i id="membar"></i></div></div>
      <div><div class="pair"><b>Disk</b><span id="disk"></span></div><div class="bar"><i id="diskbar"></i></div><p id="diskio" class="muted"></p></div>
      <div><div class="pair"><b>Network</b></div><div class="pair"><span class="muted">Down</span><span id="down"></span></div><div class="pair"><span class="muted">Up</span><span id="up"></span></div></div>
    </div>
    <section id="hist" class="card panel" hidden>
      <div class="tools">
        <h2>History</h2>
        <div>
          <span class="seg" id="ranges" role="group" aria-label="Time range"></span>
          <span class="seg" id="kinds" role="group" aria-label="Reading"></span>
        </div>
      </div>
      <p id="keys" class="keys muted"></p>
      <div id="plot" class="plot"></div>
      <p id="peak" class="peak muted"></p>
    </section>
    <section class="card panel">
      <h2>Programs</h2>
      <table>
        <thead><tr id="cols"></tr></thead>
        <tbody id="rows"></tbody>
      </table>
      <button id="more" class="more" type="button" hidden></button>
    </section>
  </main>
  <p class="foot">View only. Nobody can end a program or shut the PC down from this page.</p>
</div>
<script>
/* Written for old browsers on purpose: a retired iPad on a desk is a normal place for this page. */
(function(){
"use strict";
var KEY_NAME = "coregauge.viewKey", SVG = "http://www.w3.org/2000/svg";
var MIN = 60000, HOUR = 3600000, STEP = 15000;
function $(id){ return document.getElementById(id); }
function css(name){ return "var(--" + name + ")"; }
function num(v){ return typeof v === "number" && isFinite(v); }
/* Program and PC names come from the PC, so they only ever go in as text. */
function el(tag, cls, text){
  var e = document.createElement(tag);
  if(cls) e.className = cls;
  if(text !== undefined) e.textContent = text;
  return e;
}
function svg(tag, attrs, parent){
  var e = document.createElementNS(SVG, tag);
  for(var k in attrs) e.setAttribute(k, attrs[k]);
  if(parent) parent.appendChild(e);
  return e;
}
function put(node, text){ if(node.textContent !== text) node.textContent = text; }

/* ---- number formats, the same as in the apps ---- */
function pct(v){ return Math.floor(v + .5) + "%"; }
function gb(v){ return v.toFixed(1) + " GB"; }
function mbs(v){ return v >= 1000 ? (v / 1000).toFixed(1) + " GB/s" : v.toFixed(0) + " MB/s"; }
function kbs(v){ return v >= 1024 ? (v / 1024).toFixed(1) + " MB/s" : v.toFixed(0) + " KB/s"; }
function mb(v){ return v >= 1024 ? (v / 1024).toFixed(1) + " GB" : v.toFixed(0) + " MB"; }
function size(used, total){
  return total >= 1000 ? (used / 1024).toFixed(2) + " of " + (total / 1024).toFixed(1) + " TB"
                       : used.toFixed(1) + " of " + total.toFixed(1) + " GB";
}
function uptime(s){
  var d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
  return (d ? d + "d " : "") + (d || h ? h + "h " : "") + m + "m";
}
function clock(ms, seconds){
  var o = {hour: "numeric", minute: "2-digit"};
  if(seconds) o.second = "2-digit";
  return new Date(ms).toLocaleTimeString([], o);
}
function heat(t){
  return t < 55 ? ["cool", "Cool"] : t < 72 ? ["warm", "Warm"] : t < 82 ? ["hot", "Hot"] : ["danger", "Very hot"];
}

/* ---- the key: it follows the # in the link, which browsers never send to a server ---- */
var key = "";
function readKey(){
  var m = /[#&]k=([A-Za-z0-9_-]+)/.exec(location.hash);
  if(m) return m[1];
  try { return localStorage.getItem(KEY_NAME) || ""; } catch(e){ return ""; }
}
function get(path, done){
  var x = new XMLHttpRequest();
  x.open("GET", path);
  x.timeout = 8000;
  x.setRequestHeader("X-CoreGauge-View-Key", key);
  x.onload = function(){
    var data = null;
    try { data = JSON.parse(x.responseText); } catch(e){}
    done(x.status, data);
  };
  x.onerror = x.ontimeout = function(){ done(0, null); };
  x.send();
}

/* ---- readings ---- */
var pcName = "", pcTime = 0, lastAt = 0, snap = null;
function notice(title, text){
  $("notice").hidden = !title;
  put($("nh"), title || "");
  put($("nt"), text || "");
}
function state(text, cls){ put($("state"), text); $("state").className = "state " + (cls || ""); }

var cards = [];
function makeCard(color){
  var c = {root: el("section", "card part")};
  c.title = c.root.appendChild(el("h2"));
  c.sub = c.root.appendChild(el("p", "muted"));
  var read = c.root.appendChild(el("div", "read")), left = read.appendChild(el("div"));
  c.temp = left.appendChild(el("div", "temp"));
  c.word = left.appendChild(el("div", "word"));
  var ring = read.appendChild(el("div", "ring")), s = svg("svg", {viewBox: "0 0 118 118", "aria-hidden": "true"}, ring);
  svg("circle", {cx: 59, cy: 59, r: 53.5}, s);
  c.arc = svg("circle", {cx: 59, cy: 59, r: 53.5, "class": "arc"}, s);
  c.len = 2 * Math.PI * 53.5;
  c.arc.style.stroke = css(color);
  c.arc.style.strokeDasharray = c.len;
  c.arc.style.strokeDashoffset = c.len;
  var mid = ring.appendChild(el("div"));
  c.load = mid.appendChild(el("b"));
  mid.appendChild(el("span", "", "load"));
  c.vram = c.root.appendChild(el("div", "vram"));
  var p = c.vram.appendChild(el("div", "pair"));
  p.appendChild(el("span", "muted", "VRAM"));
  c.vramText = p.appendChild(el("span"));
  c.vramBar = c.vram.appendChild(el("div", "bar")).appendChild(el("i"));
  c.vramBar.style.background = css(color);
  return c;
}
function fillCard(c, title, sub, part){
  put(c.title, title);
  put(c.sub, sub);
  var t = part.temperature, use = num(part.usage) ? Math.max(0, Math.min(100, part.usage)) : 0;
  if(num(t)){
    var h = heat(t);
    if(c.temp.className !== "temp" || !c.unit){
      c.temp.className = "temp";
      c.temp.textContent = "";
      c.deg = c.temp.appendChild(document.createTextNode(""));
      c.unit = c.temp.appendChild(el("small", "", "\u00b0C"));
    }
    c.deg.nodeValue = t.toFixed(0);
    c.temp.style.color = css(h[0]);
    put(c.word, h[1]);
  } else {
    c.unit = null;
    c.temp.className = "temp none";
    c.temp.style.color = "";
    put(c.temp, "Temperature n/a");
    put(c.word, "");
  }
  put(c.load, pct(use));
  /* A round cap still paints at 0, so the arc goes away instead. */
  c.arc.style.opacity = use < .5 ? 0 : 1;
  c.arc.style.strokeDashoffset = c.len * (1 - use / 100);
  c.vram.hidden = !(part.memoryTotalGB > 0);
  if(!c.vram.hidden){
    put(c.vramText, size(part.memoryUsedGB, part.memoryTotalGB));
    c.vramBar.style.width = Math.min(100, part.memoryUsedGB / part.memoryTotalGB * 100) + "%";
  }
}
function gpusOf(s){
  var list = s.gpus && s.gpus.length ? s.gpus : [s.gpu], out = [];
  for(var i = 0; i < list.length; i++) if(list[i]) out.push(list[i]);
  return out;
}
function render(s){
  var cpu = s.cpu || {}, gpus = gpusOf(s), i, c;
  pcName = s.pcName || "This PC";
  put($("pc"), pcName);
  put($("sys"), (s.osVersion || "") + (num(s.uptime) ? ", on for " + uptime(s.uptime) : ""));
  while(cards.length < gpus.length + 1){
    c = makeCard(cards.length ? "gpu" : "cpu");
    $("parts").appendChild(c.root);
    cards.push(c);
  }
  while(cards.length > gpus.length + 1) $("parts").removeChild(cards.pop().root);
  fillCard(cards[0], "CPU", (cpu.cores ? cpu.cores + " threads" : "") + (num(cpu.clockSpeed) ? " at " + (cpu.clockSpeed / 1000).toFixed(1) + " GHz" : ""), cpu);
  for(i = 0; i < gpus.length; i++)
    fillCard(cards[i + 1], gpus.length > 1 ? "GPU " + (i + 1) : "GPU", gpus[i].name + (num(gpus[i].powerW) ? ", " + gpus[i].powerW.toFixed(0) + " W" : ""), gpus[i]);

  var m = s.memory || {}, d = s.disk || {}, n = s.network || {};
  put($("mem"), size(m.usedGB || 0, m.totalGB || 0));
  $("membar").style.width = (m.totalGB ? m.usedGB / m.totalGB * 100 : 0) + "%";
  put($("disk"), size(d.usedGB || 0, d.totalGB || 0));
  $("diskbar").style.width = (d.totalGB ? d.usedGB / d.totalGB * 100 : 0) + "%";
  put($("diskio"), "Reading " + mbs(d.readMBs || 0) + ", writing " + mbs(d.writeMBs || 0));
  put($("down"), kbs(n.downloadKBs || 0));
  put($("up"), kbs(n.uploadKBs || 0));

  var hot = gpus.length && num(gpus[0].temperature) ? "GPU " + gpus[0].temperature.toFixed(0) + "\u00b0C, "
          : num(cpu.temperature) ? "CPU " + cpu.temperature.toFixed(0) + "\u00b0C, " : "";
  document.title = hot + pcName;
  renderRows();
}

/* ---- programs ---- */
var COLS = [
  {id: "cpu", name: "CPU", get: function(p){ return p.cpuUsage; }, fmt: function(v){ return v.toFixed(1) + "%"; }},
  {id: "mem", name: "Memory", get: function(p){ return p.memoryMB; }, fmt: mb},
  {id: "vram", name: "VRAM", get: function(p){ return num(p.vramMB) ? p.vramMB : p.gpuMemoryMB; }, fmt: mb},
  {id: "gpu", name: "GPU", get: function(p){ return p.gpuUtilPercent; }, fmt: function(v){ return v.toFixed(1) + "%"; }}
];
var sortCol = COLS[0], showAll = false, FEW = 12;
COLS.forEach(function(c){
  c.th = el("th", "c-" + c.id);
  c.th.scope = "col";
  var b = c.th.appendChild(el("button", "", c.name));
  b.type = "button";
  b.title = "Sort by " + c.name;
  b.onclick = function(){ sortCol = c; renderRows(); };
});
(function(){
  var th = $("cols").appendChild(el("th", "", "Name"));
  th.scope = "col";
  COLS.forEach(function(c){ $("cols").appendChild(c.th); });
})();
$("more").onclick = function(){ showAll = !showAll; renderRows(); };
function renderRows(){
  if(!snap) return;
  var list = (snap.processes || []).slice(), body = $("rows"), i;
  var has = {};
  COLS.forEach(function(c){
    has[c.id] = c.id === "cpu" || c.id === "mem" || list.some(function(p){ return num(c.get(p)); });
    c.th.hidden = !has[c.id];
    if(c === sortCol) c.th.setAttribute("aria-sort", "descending"); else c.th.removeAttribute("aria-sort");
  });
  list.sort(function(a, b){
    var x = sortCol.get(a), y = sortCol.get(b);
    return (num(y) ? y : -1) - (num(x) ? x : -1);
  });
  var shown = showAll ? list : list.slice(0, FEW);
  while(body.children.length > shown.length) body.removeChild(body.lastChild);
  while(body.children.length < shown.length){
    var tr = body.appendChild(el("tr"));
    tr.appendChild(el("td"));
    COLS.forEach(function(c){ tr.appendChild(el("td", "c-" + c.id)); });
  }
  shown.forEach(function(p, r){
    var td = body.children[r].children;
    put(td[0], p.name || "");
    td[0].title = p.name || "";
    for(i = 0; i < COLS.length; i++){
      var v = COLS[i].get(p);
      td[i + 1].hidden = !has[COLS[i].id];
      put(td[i + 1], num(v) ? COLS[i].fmt(v) : "\u2013");
    }
  });
  $("more").hidden = list.length <= FEW;
  put($("more"), showAll ? "Show fewer" : "Show all " + list.length);
}

/* ---- history ---- */
var RANGES = [{name: "1 h", say: "hour", ms: HOUR}, {name: "6 h", say: "6 hours", ms: 6 * HOUR}, {name: "24 h", say: "24 hours", ms: 24 * HOUR}];
var KINDS = [{name: "Temperature", cpu: 1, gpu: 2, unit: "\u00b0C"}, {name: "Load", cpu: 3, gpu: 4, unit: "%"}];
var SERIES = [{id: "cpu", name: "CPU"}, {id: "gpu", name: "GPU"}];
var range = RANGES[0], kind = null, samples = [], loadedMs = 0, loading = 0, histAt = 0, view = null;
function segment(box, items, current, pick){
  box.textContent = "";
  items.forEach(function(it){
    var b = box.appendChild(el("button", "", it.name));
    b.type = "button";
    b.setAttribute("aria-pressed", it === current() ? "true" : "false");
    b.onclick = function(){
      pick(it);
      for(var i = 0; i < box.children.length; i++) box.children[i].setAttribute("aria-pressed", items[i] === current() ? "true" : "false");
    };
  });
}
function iso(ms){ return new Date(ms).toISOString(); }
/* Ask for `want` ms of history, or only for what is new since the last sample. */
function loadHistory(want){
  if(!pcTime) return;
  var fresh = want > loadedMs, got = [], run = ++loading;
  var from = fresh ? pcTime - want : samples.length ? samples[samples.length - 1][0] : pcTime - want;
  histAt = Date.now();
  if(fresh) $("plot").style.opacity = .5;
  (function page(query){
    get("/history?limit=2000&" + query, function(code, d){
      if(run !== loading) return;
      if(code !== 200 || !d || !d.samples){
        $("plot").style.opacity = "";
        if(code === 404) $("hist").hidden = true;   /* history is off on this PC */
        return;
      }
      d.samples.forEach(function(s){ got.push([Date.parse(s.t), s.cpuTemp, s.gpuTemp, s.cpuUsage, s.gpuUsage]); });
      if(d.nextCursor) return page("cursor=" + encodeURIComponent(d.nextCursor));
      samples = fresh ? got : samples.concat(got);
      if(fresh) loadedMs = want;
      while(samples.length && samples[0][0] < pcTime - loadedMs) samples.shift();
      $("plot").style.opacity = "";
      if(!kind) kind = samples.some(function(s){ return num(s[1]) || num(s[2]); }) ? KINDS[0] : KINDS[1];
      $("hist").hidden = !samples.length;
      segment($("kinds"), KINDS, function(){ return kind; }, function(k){ kind = k; draw(); });
      draw();
    });
  })("since=" + encodeURIComponent(iso(from)));
}
segment($("ranges"), RANGES, function(){ return range; }, function(r){
  range = r;
  if(r.ms > loadedMs) loadHistory(r.ms); else draw();
});
/* One point for each few pixels. It keeps the highest value, so a short peak never disappears. */
function points(col, from, bucket){
  var out = [], cur = null;
  samples.forEach(function(s){
    if(s[0] < from || !num(s[col])) return;
    var b = Math.floor(s[0] / bucket);
    if(cur && cur.b === b){ if(s[col] > cur.v){ cur.v = s[col]; cur.t = s[0]; } return; }
    cur = {b: b, t: s[0], v: s[col]};
    out.push(cur);
  });
  return out;
}
function draw(){
  var box = $("plot"), w = box.clientWidth, h = box.clientHeight;
  view = null;
  box.textContent = "";
  if(!w || !kind || $("hist").hidden) return;
  var end = Math.max(pcTime, samples.length ? samples[samples.length - 1][0] : 0), from = end - range.ms;
  var bucket = Math.max(STEP, range.ms / Math.min(300, w / 2)), all = [], keys = $("keys"), peaks = [];
  var lines = SERIES.map(function(s){ return {s: s, pts: points(kind[s.id], from, bucket)}; }).filter(function(l){ return l.pts.length; });
  keys.textContent = "";
  lines.forEach(function(l){
    var k = keys.appendChild(el("span")), top = l.pts[0];
    k.appendChild(el("i")).style.borderColor = css(l.s.id);
    k.appendChild(document.createTextNode(l.s.name));
    l.pts.forEach(function(p){ all.push(p.v); if(p.v > top.v) top = p; });
    peaks.push(l.s.name + " " + top.v.toFixed(0) + kind.unit + " at " + clock(top.t));
  });
  put($("peak"), lines.length ? "Highest in the last " + range.say + ": " + peaks.join(", ")
                              : "No " + kind.name.toLowerCase() + " readings in the last " + range.say);
  if(!lines.length) return;

  var lo = 0, hi = 100, step = 25;
  if(kind === KINDS[0]){
    lo = Math.floor((Math.min.apply(null, all) - 2) / 10) * 10;
    hi = Math.ceil((Math.max.apply(null, all) + 2) / 10) * 10;
    if(hi - lo < 30) hi = lo + 30;
    step = hi - lo > 50 ? 20 : 10;
    hi = lo + Math.ceil((hi - lo) / step) * step;
  }
  var L = 44, R = w - 8, T = 10, B = h - 26;
  function X(t){ return L + (t - from) / range.ms * (R - L); }
  function Y(v){ return B - (v - lo) / (hi - lo) * (B - T); }
  var s = svg("svg", {viewBox: "0 0 " + w + " " + h, role: "img", tabindex: 0, "aria-label": $("peak").textContent}, box);
  for(var v = lo; v <= hi; v += step){
    svg("line", {x1: L, x2: R, y1: Math.round(Y(v)) + .5, y2: Math.round(Y(v)) + .5, "class": "grid"}, s);
    svg("text", {x: L - 8, y: Y(v) + 4.5, "text-anchor": "end"}, s).textContent = v + (kind.unit === "%" ? "%" : "\u00b0");
  }
  var every = range.ms / 4 * (w < 420 ? 2 : 1), shift = new Date(end).getTimezoneOffset() * MIN;
  if(range.ms === 6 * HOUR) every = w < 420 ? 2 * HOUR : HOUR;
  for(var t = Math.ceil((from - shift) / every) * every + shift; t <= end; t += every){
    var x = X(t), anchor = x < L + 26 ? "start" : x > R - 26 ? "end" : "middle";
    svg("text", {x: x, y: h - 6, "text-anchor": anchor}, s).textContent = clock(t);
  }
  lines.forEach(function(l){
    var d = "", prev = null;
    l.pts.forEach(function(p){
      /* The PC was off or asleep: leave a gap instead of drawing across it. */
      var joined = prev && p.t - prev.t <= Math.max(4 * STEP, 2.5 * bucket);
      d += (joined ? "L" : prev ? "h.01M" : "M") + X(p.t).toFixed(1) + " " + Y(p.v).toFixed(1);
      prev = p;
    });
    svg("path", {d: d + "h.01", "class": "ln"}, s).style.stroke = css(l.s.id);
  });
  var hover = svg("g", {}, s), tip = box.appendChild(el("div", "tip"));
  tip.hidden = true;
  view = {lines: lines, X: X, Y: Y, from: from, L: L, R: R, T: T, B: B, w: w, hover: hover, tip: tip, t: null};
}
function nearest(pts, t){
  var best = pts[0];
  pts.forEach(function(p){ if(Math.abs(p.t - t) < Math.abs(best.t - t)) best = p; });
  return best;
}
function point(t){
  if(!view) return;
  view.hover.textContent = "";
  view.tip.hidden = t === null;
  view.t = t;
  if(t === null) return;
  var at = null;
  view.lines.forEach(function(l){ var p = nearest(l.pts, t); if(at === null || Math.abs(p.t - t) < Math.abs(at - t)) at = p.t; });
  view.t = at;
  var x = view.X(at);
  svg("line", {x1: x, x2: x, y1: view.T, y2: view.B, "class": "hair"}, view.hover);
  view.tip.textContent = "";
  view.tip.appendChild(el("div", "muted", clock(at)));
  view.lines.forEach(function(l){
    var p = nearest(l.pts, at);
    if(Math.abs(p.t - at) > Math.max(4 * STEP, range.ms / 100)) return;
    svg("circle", {cx: x, cy: view.Y(p.v), r: 5, "class": "dot"}, view.hover).style.fill = css(l.s.id);
    var row = view.tip.appendChild(el("div"));
    row.appendChild(el("i")).style.borderColor = css(l.s.id);
    row.appendChild(el("b", "", p.v.toFixed(0) + kind.unit));
    row.appendChild(el("span", "muted", l.s.name));
  });
  var tw = view.tip.offsetWidth;
  view.tip.style.left = Math.max(0, x + 12 + tw > view.w ? x - 12 - tw : x + 12) + "px";
}
(function(){
  var box = $("plot");
  function at(clientX){
    if(!view) return;
    var x = clientX - box.getBoundingClientRect().left;
    point(view.from + (Math.max(view.L, Math.min(view.R, x)) - view.L) / (view.R - view.L) * range.ms);
  }
  box.addEventListener("mousemove", function(e){ at(e.clientX); });
  box.addEventListener("mouseleave", function(){ point(null); });
  box.addEventListener("touchstart", function(e){ at(e.touches[0].clientX); });
  box.addEventListener("touchmove", function(e){ at(e.touches[0].clientX); });
  box.addEventListener("keydown", function(e){
    if(!view) return;
    var step = range.ms / 60, last = view.from + range.ms;
    if(e.key === "ArrowLeft") point(Math.max(view.from, (view.t === null ? last : view.t) - step));
    else if(e.key === "ArrowRight") point(Math.min(last, (view.t === null ? view.from : view.t) + step));
    else if(e.key === "Escape") point(null);
    else return;
    e.preventDefault();
  });
  var wait = 0;
  window.addEventListener("resize", function(){ clearTimeout(wait); wait = setTimeout(draw, 150); });
})();

/* ---- keep asking, but only while someone is looking ---- */
var timer = 0, busy = false, fails = 0;
function next(ms){ clearTimeout(timer); if(!document.hidden) timer = setTimeout(poll, ms); }
function poll(){
  if(busy) return;
  busy = true;
  var used = key;
  get("/snapshot", function(code, d){
    busy = false;
    if(used !== key) return next(0);
    if(code === 200 && d && d.cpu){
      fails = 0;
      snap = d;
      lastAt = Date.now();
      pcTime = Date.parse(d.timestamp) || lastAt;
      try { localStorage.setItem(KEY_NAME, key); } catch(e){}
      notice();
      state("Live", "live");
      $("main").hidden = false;
      $("main").className = "";
      render(d);
      if(!loadedMs ? Date.now() - histAt > 5000 : Date.now() - histAt > 30000) loadHistory(Math.max(loadedMs, range.ms));
      return next(1000);
    }
    if(code === 401){
      try { localStorage.removeItem(KEY_NAME); } catch(e){}
      $("main").hidden = true;
      state("Link stopped working", "lost");
      return notice("Get a new link", "Someone made a new link, or turned this page off. On the PC, open CoreGauge and go to Setup. The current link is under View in a browser.");
    }
    if(code === 503 && !snap){
      notice("CoreGauge is starting", "The first readings take a few seconds.");
      return next(1500);
    }
    fails++;
    if(fails > 1 || !snap){
      state("Not live", "lost");
      $("main").className = "stale";
      notice("Can't reach " + (pcName || "the PC"), (lastAt ? "The last reading is from " + clock(lastAt, true) + ". " : "")
        + "The PC may be off or asleep, or this device may be on another network. This page keeps trying.");
    }
    next(Math.min(10000, 1000 * fails));
  });
}
function start(){
  key = readKey();
  if(!key){
    state("Not connected");
    $("main").hidden = true;
    return notice("Open this page from its link", "On the PC, open CoreGauge and go to Setup. Scan the code under View in a browser, or copy the link from there.");
  }
  fails = 0;
  next(0);
}
document.addEventListener("visibilitychange", function(){ if(document.hidden) clearTimeout(timer); else if(key) next(0); });
window.addEventListener("hashchange", start);
start();
})();
</script>
</body>
</html>
"""


def _view_page_csp(page: str) -> str:
    """Only the page's own script and style may run, and it may only call this
    agent, so a hostile program name can't become code."""
    def digest(tag):
        inner = page.split(f"<{tag}>", 1)[1].split(f"</{tag}>", 1)[0]
        return "'sha256-" + base64.b64encode(hashlib.sha256(inner.encode("utf-8")).digest()).decode() + "'"
    return (f"default-src 'none'; script-src {digest('script')}; style-src {digest('style')}; "
            "img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; "
            "frame-ancestors 'none'")


_VIEW_PAGE_BYTES = _VIEW_PAGE.encode("utf-8")
_VIEW_PAGE_CSP = _view_page_csp(_VIEW_PAGE)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="CoreGauge Linux Agent")
    ap.add_argument("--check-update", action="store_true",
                    help="check GitHub Releases for a newer version and exit")
    ap.add_argument("--self-update", action="store_true",
                    help="check GitHub Releases and apply a newer version in-place")
    ap.add_argument("--pair", action="store_true",
                    help="start a 120 s LAN 4-digit PIN pairing session on the running agent and exit")
    ap.add_argument("--relay-pair", action="store_true",
                    help="print a relay pairing code + link/QR for the phone and exit")
    ap.add_argument("--relay-devices", action="store_true",
                    help="list this agent's relay device tokens and exit")
    ap.add_argument("--relay-revoke", type=int, metavar="ID",
                    help="revoke the relay device token with this id and exit")
    ap.add_argument("--view-link", action="store_true",
                    help="print the link and QR code of the view-only browser page and exit")
    ap.add_argument("--new-view-link", action="store_true",
                    help="make a new link for the browser page, which ends the old one, and exit")
    args = ap.parse_args(argv)
    if args.check_update:
        status, payload = _fetch_release_update()
        if status == "update":
            print(f"Update available: v{payload['version']} ({payload['url']})")
        elif status == "current":
            print(f"CoreGauge Linux v{APP_VERSION} is up to date.")
        else:
            print(f"Update check unavailable ({payload}); current version is v{APP_VERSION}.")
        return 0
    if args.self_update:
        status, payload = perform_self_update()
        if status == "updated":
            chk = "sha256 verified" if payload.get("checksumVerified") else "no checksum asset"
            print(f"Updated to CoreGauge Linux v{payload['version']} ({chk}).")
            return 0
        if status == "current":
            print(f"CoreGauge Linux v{APP_VERSION} is already up to date.")
            return 0
        print(f"Update failed: {payload}")
        return 1

    config = load_config()
    if args.view_link or args.new_view_link:
        return view_link(config, renew=args.new_view_link)
    if args.pair:
        return cli_pair(config)
    if args.relay_pair:
        return relay_pair(config)
    if args.relay_devices:
        return relay_devices(config)
    if args.relay_revoke is not None:
        return relay_revoke(config, args.relay_revoke)
    bind_host = config.get("bindHost", "0.0.0.0")
    server = CoreGaugeServer((bind_host, int(config["port"])), Handler)
    server.config = config
    server.paired_devices = PairedDevices()
    server.pairing_session = PairingSession(
        ttl=_env_positive_float("PULSE_PAIRING_TTL_SECONDS", PAIRING_TTL_SECONDS),
        cooldown=_env_positive_float("PULSE_PAIRING_COOLDOWN_SECONDS", PAIRING_COOLDOWN_SECONDS),
    )
    sampler = Sampler(config)
    server.sampler = sampler
    sampler.start()

    want_check, want_auto = update_policy(config)

    updated = threading.Event()

    def _restart_after_update(_info):
        updated.set()
        try:
            rec = getattr(server, "history", None)
            if rec is not None:
                rec.stop()
        except Exception:
            pass
        try:
            pd = getattr(server, "paired_devices", None)
            if pd is not None:
                pd.flush()
        except Exception:
            pass
        try:
            server.shutdown()
        except Exception:
            pass

    if want_check:
        threading.Thread(
            target=_update_loop,
            args=(want_auto, _restart_after_update),
            daemon=True,
            name="coregauge-update-check",
        ).start()

    # /history recorder (PROTOCOL.md): own thread, own baselines. A sampler
    # restart does not strand it — the GPU path falls back to its own poll
    # when the sampler's cache goes stale, and the counters are its own.
    agent_id = _load_agent_id()
    server.agent_id = agent_id
    recorder = HistoryRecorder(sampler, config, agent_id)
    server.history = recorder
    if recorder.enabled:
        recorder.start()
        atexit.register(recorder.stop)
    else:
        log("history: disabled by config (historyEnabled)")

    def _restart_sampler():
        # Swap the SERVER's reference, not just a local: HTTP handlers read
        # self.server.sampler on every request, so a stale reference would
        # keep serving the dead sampler's frozen (or None) snapshot forever —
        # exactly what the watchdog exists to prevent. Carry the last good
        # snapshot over so clients see <=1 tick of slightly-old data instead
        # of errors while the fresh sampler collects.
        new = Sampler(config)
        old = server.sampler
        if old is not None and old.snapshot is not None:
            new.snapshot = old.snapshot
        new.start()
        server.sampler = new
        log("sampler restarted — server.sampler now serves the fresh instance")

    # The probe follows server.sampler (not the first instance), so repeated
    # deaths are handled and every fresh instance takes over immediately.
    watchdog = threading.Thread(
        target=sampler_watchdog,
        args=(lambda: server.sampler.is_alive(), _restart_sampler),
        kwargs={"interval": SAMPLER_WATCHDOG_INTERVAL},
        daemon=True, name="coregauge-sampler-watchdog")
    watchdog.start()

    display_ip = lan_ip() if bind_host in ("0.0.0.0", "::", "") else bind_host

    log(f"CoreGauge agent v1 (linux) listening on {bind_host}:{config['port']} "
        f"(try http://{display_ip}:{config['port']}/health)")
    log(f"token is in {CONFIG_PATH} — share it only with your devices")
    fw_name, fw_hint = firewall_hint(config["port"])
    if fw_hint:
        log(f"firewall detected ({fw_name}) — if your phone can't reach the "
            f"agent, allow the port:  {fw_hint}")
    log(f"phone: CoreGauge app → settings → host {display_ip}, port "
        f"{config['port']}, token from {CONFIG_PATH}")
    relay = None
    if config.get("relayEnabled"):
        log(f"relay: enabled -> {config['relayUrl']}  agentId={agent_id}  "
            f"agent secret: {'present' if _relay_secret() else 'absent (will register on first connect)'}")
        log("relay: to pair a phone run:  python3 agent.py --relay-pair")
        relay = RelayClient(config, agent_id)
        server.relay = relay  # /health advertises relay state via this
        recorder.on_event = relay.notify
        relay.start()
    discovery = None
    if config.get("discoveryEnabled"):
        discovery = Discovery(socket.gethostname(), int(config["port"]), agent_id, bind_host)
        discovery.start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log("shutting down")
        if relay:
            relay.stop()
        if discovery:
            discovery.stop()
        recorder.stop()
        server.paired_devices.flush()
        server.shutdown()
    if updated.is_set():
        # Start the new version in this same process, so an agent run by hand
        # comes back too, not only one that has a supervisor.
        server.server_close()
        os.execv(sys.executable, [sys.executable] + sys.argv)


def lan_ip() -> str:
    """Best-guess primary LAN IPv4 (prefer private RFC1918 ranges so the
    logged URL is actually usable). The UDP-connect trick asks the kernel
    which source address the default route would use — no packet is sent.
    (Windows uses psutil.net_if_addrs(); /proc has no interface table, so
    this is the stdlib equivalent.)"""
    import socket
    best = "127.0.0.1"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("127."):
            best = ip
            if ip.startswith("192.168."):
                return best  # strongest signal, take it
    except OSError:
        pass
    # Fallback: hostname resolution, RFC1918 preferred
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            if ip.startswith("127."):
                continue
            if ip.startswith(("192.168.", "10.")):
                return ip
            if ip.startswith("172."):
                parts = ip.split(".")
                if len(parts) == 4 and parts[1].isdigit() and 16 <= int(parts[1]) <= 31:
                    best = ip
    except OSError:
        pass
    return best


def firewall_hint(port: int):
    """(name, hint) when an ACTIVE host firewall could block LAN clients.

    systemctl is-active needs no root (unlike `ufw status`, which demands
    sudo to read rules), so this is reliable guidance rather than a
    verdict: rule-level checks would need root. Returns (None, None) when
    no known firewall service is active.
    """
    for name, unit, hint in (
        ("ufw", "ufw", "sudo ufw allow %d/tcp" % port),
        ("firewalld", "firewalld",
         "sudo firewall-cmd --permanent --add-port=%d/tcp --add-service=mdns"
         " && sudo firewall-cmd --reload" % port),
    ):
        try:
            if subprocess.run(["systemctl", "is-active", "--quiet", unit],
                              timeout=5).returncode == 0:
                return name, hint
        except (OSError, subprocess.SubprocessError):
            continue
    return None, None


if __name__ == "__main__":
    sys.exit(main())