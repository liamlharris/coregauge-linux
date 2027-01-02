#!/usr/bin/env python3
"""CoreGauge for Linux — shared core (stdlib only, no GTK).

Everything the GUI and the headless modes need that never touches the
screen: config, theme tokens, the wire client, LAN scan, local-agent
status, autostart, the lightweight poller, and the smoke/scan/poll-only
commands. Imported by pulse_gui.py; also usable standalone:

    python3 pulse_core.py --smoke        # health + strict snapshot decode
    python3 pulse_core.py --scan         # LAN sweep for agents on :8770
    python3 pulse_core.py --poll-only    # minimal headless poller

Wire contract: PROTOCOL.md (v1) at the repo root.
Design tokens: theme.json at the repo root — the single source of truth
for every platform (see tools/emit_theme.py).
"""

import hashlib
import http.client
import ipaddress
import json
import math
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

APP_NAME = "CoreGauge"
APP_ID = "coregauge"
LEGACY_APP_ID = "pulse-gui"
VERSION = "1.5.0"
PROTOCOL_VERSION = 1
UPDATE_CHECK_INTERVAL = 24 * 3600

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".config", APP_ID)
CONFIG_PATH = os.path.join(CONFIG_DIR, "config.json")
LEGACY_CONFIG_PATH = os.path.join(
    os.path.expanduser("~"), ".config", LEGACY_APP_ID, "config.json")
AGENT_INSTALL_DIR = os.environ.get("PULSE_INSTALL_DIR") or os.path.join(
    os.path.expanduser("~"), ".local", "share", "pulse-agent")
AGENT_CONFIG_PATH = os.path.join(AGENT_INSTALL_DIR, "config.json")
AGENT_PAIRED_DEVICES_PATH = os.path.join(AGENT_INSTALL_DIR, "paired_devices.json")
AGENT_SERVICE = "pulse-agent.service"
AUTOSTART_DIR = os.path.join(os.path.expanduser("~"), ".config", "autostart")
AUTOSTART_PATH = os.path.join(AUTOSTART_DIR, "coregauge.desktop")

DEFAULT_CONFIG = {
    "host": "",            # empty = nothing configured yet
    "port": 8770,
    "token": "",
    "relayUrl": "",
    "deviceToken": "",
    "agentId": "",
    "interval": 3.0,       # seconds between GUI polls (the agent samples at 1 Hz)
    "theme": "dark",
    "sort": "cpu",
    "launchAtLogin": False,
    "last_update_check": 0.0,
}

# Interface prefixes that never belong to a scan target (loopback,
# containers, bridges, VPN taps, CGNAT) — same spirit as the Mac app.
_SKIP_IFACES = ("lo", "docker", "veth", "br-", "virbr", "tun", "tap", "vmnet", "tailscale")

_PIN_4_ASCII_RE = re.compile(r"^[0-9]{4}$")
_LOCAL_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
PAIR_TIMEOUT = 15.0
PAIRING_PROOF_DOMAIN = "coregauge-pair-v1"
PAIRING_PBKDF2_ITERATIONS = 100000
PAIRING_PBKDF2_DKLEN = 32
_RFC1918_V4_NETS = (
    ipaddress.IPv4Network("10.0.0.0/8"),       # RFC 1918
    ipaddress.IPv4Network("172.16.0.0/12"),    # RFC 1918
    ipaddress.IPv4Network("192.168.0.0/16"),   # RFC 1918
)
_CGNAT_V4_NET = ipaddress.IPv4Network("100.64.0.0/10")  # CGNAT / Tailscale (RFC 6598)
TARGETED_SCAN_TIMEOUT = 2.0
_LAN_V4_NETS = _RFC1918_V4_NETS + (
    ipaddress.IPv4Network("127.0.0.0/8"),      # Loopback
    ipaddress.IPv4Network("169.254.0.0/16"),   # Link-local
    _CGNAT_V4_NET,
)
_LAN_V6_NETS = (
    ipaddress.IPv6Network("::1/128"),          # Loopback
    ipaddress.IPv6Network("fe80::/10"),        # Link-local
    ipaddress.IPv6Network("fc00::/7"),         # ULA (fc00::/7 includes fd00::/8)
)
_LOOPBACK_HOSTS = frozenset(("127.0.0.1", "::1", "::ffff:127.0.0.1", "localhost"))


# ---------------------------------------------------------------- config ----

def pair_code(host, port, token):
    """Deterministic 4-digit code shared with Windows/iOS/macOS."""
    digest = hashlib.sha256(f"{host}:{int(port)}:{token}".encode("utf-8")).digest()
    val = int.from_bytes(digest[:4], "big")
    return f"{val % 10000:04d}"


def view_url(host, port, key):
    """Link to the browser page. Browsers keep what follows # to themselves."""
    return f"http://{host}:{port}/#k={key}"


def format_pair_code(code):
    return " ".join(str(code))


def normalize_code(raw):
    """Strip all whitespace and ASCII hyphens; return 4 ASCII digits or None."""
    if not isinstance(raw, str):
        return None
    cleaned = "".join(ch for ch in raw if not ch.isspace() and ch != "-")
    if _PIN_4_ASCII_RE.fullmatch(cleaned):
        return cleaned
    return None


def _strip_host_brackets(host):
    if not isinstance(host, str):
        return ""
    h = host.strip(" \t")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h


def _is_loopback_host(host):
    """True only for local loopback host targets accepted by /pair/start and /pair/revoke."""
    if not isinstance(host, str) or any(ord(c) < 0x20 or ord(c) == 0x7f for c in host):
        return False
    h = _strip_host_brackets(host).lower()
    if not h:
        return False
    if h.endswith(".") and h[:-1] == "localhost":
        return True
    if h in _LOOPBACK_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip == ipaddress.IPv6Address("::1"):
            return True
        if ip.ipv4_mapped == ipaddress.IPv4Address("127.0.0.1"):
            return True
    return False


def is_lan_host(host):
    """True iff *host* is a local/LAN target allowed for PIN pairing:
    RFC 1918, loopback (IPv4/IPv6/localhost), .local mDNS hostname,
    CGNAT 100.64.0.0/10, IPv4/IPv6 link-local, or IPv6 ULA (fc00::/7).
    """
    if not isinstance(host, str) or any(ord(c) < 0x20 or ord(c) == 0x7f for c in host):
        return False
    h = _strip_host_brackets(host)
    if not h or any(c.isspace() or c in "/?#@\\" for c in h):
        return False

    # Strip optional IPv6 zone id (e.g. fe80::1%eth0 or fe80::1%25eth0)
    ip_candidate = h
    if "%" in h:
        ip_part, zone = h.split("%", 1)
        if not zone or "%" in zone or ":" in zone:
            return False
        ip_candidate = ip_part

    try:
        ip = ipaddress.ip_address(ip_candidate)
    except ValueError:
        ip = None

    if ip is not None:
        if isinstance(ip, ipaddress.IPv4Address):
            return any(ip in net for net in _LAN_V4_NETS)
        if ip.ipv4_mapped is not None:
            return any(ip.ipv4_mapped in net for net in _LAN_V4_NETS)
        return any(ip in net for net in _LAN_V6_NETS)

    if "%" in h or ":" in h:
        return False

    lower = h.lower()
    if lower.endswith("."):
        lower = lower[:-1]
    if not lower:
        return False
    if lower == "localhost":
        return True
    if lower.endswith(".local"):
        prefix = lower[:-len(".local")]
        if not prefix:
            return False
        labels = prefix.split(".")
        return all(_LOCAL_LABEL_RE.fullmatch(lbl) is not None for lbl in labels)
    return False


def normalize_pair_ip(ip):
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


def compute_pairing_proof(pin, local_ip, port, nonce):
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


def resolve_lan_ip(host, port):
    """Resolve a LAN host or IP literal to (connect_host, normalized_proof_ip).

    Hostnames (.local, localhost) are resolved once via getaddrinfo so
    /pair/discover, POST /pair, /health, and /snapshot all connect to the
    exact LAN IP literal bound into the PBKDF2 proof.
    """
    if not is_lan_host(host):
        raise AgentError(0, "pairing is LAN-only",
                         "PIN pairing is only allowed for hosts on your local network")
    h = _strip_host_brackets(host)
    ip_candidate = h.split("%", 1)[0] if "%" in h else h
    try:
        ip_obj = ipaddress.ip_address(ip_candidate)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        proof_ip = normalize_pair_ip(h)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            return (proof_ip, proof_ip)
        return (h if "%" in h else proof_ip, proof_ip)

    try:
        infos = socket.getaddrinfo(h, int(port), 0, socket.SOCK_STREAM)
    except OSError as exc:
        raise AgentError(0, str(exc),
                         f"Can't resolve {host} \u2014 {exc}") from exc

    v4_candidates = []
    v6_candidates = []
    for family, _socktype, _proto, _canon, sockaddr in infos:
        cand = sockaddr[0]
        if not is_lan_host(cand):
            continue
        if family == socket.AF_INET:
            v4_candidates.append(cand)
        elif family == socket.AF_INET6:
            v6_candidates.append(cand)

    chosen = (v4_candidates[0] if v4_candidates
              else (v6_candidates[0] if v6_candidates else None))
    if not chosen:
        raise AgentError(0, "pairing is LAN-only",
                         "PIN pairing is only allowed for hosts on your local network")
    proof_ip = normalize_pair_ip(chosen)
    return (chosen if "%" in chosen else proof_ip, proof_ip)


def _format_url_host(host):
    """Wrap raw IPv6 literals in brackets for http://host:port URLs."""
    h = _strip_host_brackets(host)
    if ":" in h:
        return f"[{h}]"
    return h


def pair_uri(host, port, token, name="", code=None):
    q = {"v": "1", "host": host, "port": str(int(port)), "token": token}
    if code is not None and str(code).strip() != "":
        norm = normalize_code(str(code))
        if norm is None:
            raise ValueError("Invalid 4-digit pairing code")
        q["code"] = norm
    if name:
        q["name"] = name
    return "coregauge://pair?" + urllib.parse.urlencode(q)


def plan_label(relay):
    """Header badge text from /health's relay object (None = relay off or
    agent unreachable). premium = {"mode","entitled","expires"} from the relay."""
    prem = (relay or {}).get("premium") if isinstance(relay, dict) else None
    if not isinstance(prem, dict):
        return "Free"
    if prem.get("mode") == "stub":
        return "Free \u00b7 testing"
    return "Premium" if prem.get("entitled") is True else "Free"


def parse_pair_uri(raw):
    text = (raw or "").strip()
    if not text.startswith("coregauge://pair?"):
        raise ValueError("Not a coregauge://pair? link")
    qs = urllib.parse.parse_qs(text.split("?", 1)[1], keep_blank_values=False)
    host = (qs.get("host") or [""])[0].strip()
    port_s = (qs.get("port") or [""])[0].strip()
    token = (qs.get("token") or [""])[0]
    code_in = (qs.get("code") or [""])[0].strip()
    name = (qs.get("name") or [""])[0]
    try:
        port = int(port_s)
        if not (1 <= port <= 65535):
            raise ValueError()
    except ValueError:
        raise ValueError("Missing or invalid port")
    if not host or not token:
        raise ValueError("Missing host or token")
    if code_in and not _PIN_4_ASCII_RE.fullmatch(code_in):
        raise ValueError("Invalid 4-digit pairing code")
    return {"host": host, "port": port, "token": token, "code": code_in, "name": name}


def load_config():
    cfg = dict(DEFAULT_CONFIG)
    path = CONFIG_PATH if os.path.isfile(CONFIG_PATH) else LEGACY_CONFIG_PATH
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            for key in DEFAULT_CONFIG:
                if key in data:
                    cfg[key] = data[key]
    except (OSError, ValueError):
        pass
    try:
        cfg["port"] = int(cfg["port"])
    except (TypeError, ValueError):
        cfg["port"] = DEFAULT_CONFIG["port"]
    try:
        cfg["interval"] = float(cfg["interval"])
    except (TypeError, ValueError):
        cfg["interval"] = DEFAULT_CONFIG["interval"]
    try:
        luc = float(cfg.get("last_update_check", 0.0))
        cfg["last_update_check"] = luc if math.isfinite(luc) and luc >= 0.0 else 0.0
    except (TypeError, ValueError):
        cfg["last_update_check"] = 0.0
    return cfg


def save_config(cfg):
    """Persist with 0600 — the file holds the agent token."""
    os.makedirs(CONFIG_DIR, mode=0o700, exist_ok=True)
    tmp = CONFIG_PATH + ".tmp"
    # 0600 from creation: the token is never world-readable, even briefly
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)
        fh.write("\n")
    os.chmod(tmp, 0o600)  # a stale .tmp keeps its old mode through O_CREAT
    os.replace(tmp, CONFIG_PATH)


def resolve_target(host=None, port=0, tok=None):
    """Precedence: CLI override > saved config > local agent config > loopback."""
    cfg = load_config()
    h = (host or cfg.get("host") or "").strip()
    p = int(port or cfg.get("port") or DEFAULT_CONFIG["port"])
    t = tok if tok is not None else str(cfg.get("token", ""))
    if not h:
        ag = local_agent_status()
        if ag.get("installed"):
            p = int(ag.get("port") or p)
            t = t or str(ag.get("token", ""))
        h = "127.0.0.1"
    return {"host": h, "port": p, "token": t}


# ---------------------------------------------------------------- theme ----

def _hex_to_rgb01(hexstr):
    h = hexstr.lstrip("#")
    return (int(h[0:2], 16) / 255.0, int(h[2:4], 16) / 255.0, int(h[4:6], 16) / 255.0)


class Theme:
    """Runtime view of theme.json — the single source of truth."""

    def __init__(self, data):
        self.data = data
        self.schemes = data.get("schemes", {})
        if "dark" not in self.schemes or "light" not in self.schemes:
            raise ValueError("theme.json needs 'dark' and 'light' schemes")

    @classmethod
    def load(cls, path=None):
        candidates = [
            path,
            os.path.join(HERE, "theme.json"),
            os.path.join(REPO_ROOT, "theme.json"),
        ]
        for cand in candidates:
            if cand and os.path.isfile(cand):
                with open(cand, encoding="utf-8") as fh:
                    return cls(json.load(fh))
        raise FileNotFoundError(
            "theme.json not found (looked next to gui/ and at the repo root)")

    @property
    def version(self):
        return self.data.get("version", 1)

    def comp(self):
        return self.data.get("components", {})

    def palette(self, scheme="dark"):
        return self.schemes.get(scheme, self.schemes["dark"])

    def color(self, scheme, token_key):
        """'#RRGGBB' for a palette token."""
        return self.palette(scheme).get(token_key, "#FF00FF")

    def rgb01(self, scheme, token_key):
        return _hex_to_rgb01(self.color(scheme, token_key))

    def rgba(self, scheme, token_key, alpha):
        return (*_hex_to_rgb01(self.color(scheme, token_key)), alpha)

    def font_family(self):
        fam = self.data.get("typography", {}).get("family", "")
        return fam.split(",")[0].strip().strip("'\"") or "Sans"

    def _step_token(self, key, default_key, value):
        steps = self.data.get("thresholds", {}).get(key, [])
        for step in steps:
            if value < step.get("max", math.inf):
                return step.get("token", "secondaryText")
        return self.data.get("thresholds", {}).get(default_key, "danger")

    def temp_token(self, value):
        """Palette token for a temperature, per AppTheme.TemperatureColor."""
        return self._step_token("temperature", "temperatureDefault", value)

    def usage_token(self, value):
        """Palette token for a usage %, per AppTheme.UsageColor."""
        return self._step_token("usage", "usageDefault", value)


# ------------------------------------------------------------- formatting ----
# Mirrors coregauge-ios CoreGauge/Models/SystemStats.swift `Format` exactly.

def fmt_percent(value):
    return f"{int(math.floor(value + 0.5))}%"


def fmt_celsius(value):
    return f"{value:.0f}\u00b0C"


def fmt_gb(value):
    return f"{value:.1f} GB"


def fmt_disk_size(used_gb, total_gb):
    if total_gb >= 1000:
        return f"{used_gb / 1024:.2f} / {total_gb / 1024:.1f} TB"
    return fmt_gb(used_gb) + " / " + fmt_gb(total_gb)


def fmt_mb_s(value):
    if value >= 1000:
        return f"{value / 1000:.1f} GB/s"
    return f"{value:.0f} MB/s"


def fmt_kb_s(value):
    if value >= 1024:
        return f"{value / 1024:.1f} MB/s"
    return f"{value:.0f} KB/s"


def fmt_uptime(interval):
    total = int(interval)
    days = total // 86400
    hours = (total % 86400) // 3600
    minutes = (total % 3600) // 60
    if days > 0:
        return f"{days}d {hours}h {minutes}m"
    if hours > 0:
        return f"{hours}h {minutes}m"
    return f"{minutes}m"


def fmt_ghz(mhz):
    return f"{mhz / 1000:.1f} GHz"


def fmt_vram(used_gb, total_gb):
    """"" when the GPU reports no memory of its own (total 0)."""
    return f"{used_gb:.1f} / {total_gb:.0f} GB VRAM" if total_gb > 0 else ""


def gpu_list(snap):
    """Every GPU, the main one first. Older agents send only "gpu"."""
    gpus = snap.get("gpus")
    if not isinstance(gpus, list) or not gpus:
        gpus = [snap.get("gpu")]
    return [g for g in gpus if isinstance(g, dict)]


def fmt_gpu_line(gpu):
    """A further GPU's readings: "97% · 71°C · 20.0 / 24 GB VRAM"."""
    temp = gpu.get("temperature")
    parts = [f"{gpu.get('usage') or 0.0:.0f}%",
             fmt_celsius(temp) if temp is not None else "",
             fmt_vram(gpu.get("memoryUsedGB") or 0.0, gpu.get("memoryTotalGB") or 0.0)]
    return " · ".join(p for p in parts if p)


def fmt_mem_string(used_gb, total_gb):
    return fmt_gb(used_gb) + " / " + fmt_gb(total_gb)


def fmt_process_mem(memory_mb):
    return f"{memory_mb:.0f} MB"


# ----------------------------------------------------------- wire client ----

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class AgentError(Exception):
    def __init__(self, code, message, friendly=None, payload=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.friendly = friendly or message
        self.payload = payload if isinstance(payload, dict) else {}

    @property
    def remaining_attempts(self):
        v = self.payload.get("remainingAttempts")
        return v if type(v) is int else None

    @property
    def retry_after(self):
        v = self.payload.get("retryAfter")
        return v if type(v) is int else None


class AgentClient:
    """Minimal PROTOCOL.md v1 client. One short-lived connection per call —
    at LAN poll rates that is cheaper than managing keep-alive, and the
    agent closes idle keep-alive connections after 30 s anyway."""

    def __init__(self, host, port, tok=None, timeout=5.0):
        self.host = host
        self.port = int(port)
        self.token = tok or ""
        self.timeout = timeout

    def _request(self, method, path, body=None, auth=False, timeout=None,
                 host_override=None, token_override=None):
        req_host = self.host if host_override is None else host_override
        req_token = self.token if token_override is None else token_override
        url = f"http://{_format_url_host(req_host)}:{self.port}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        req.add_header("Connection", "close")
        if auth and req_token:
            req.add_header("X-Pulse-Token", req_token)
        try:
            with _NO_PROXY_OPENER.open(req, timeout=timeout or self.timeout) as resp:
                raw, code = resp.read(), resp.status
        except urllib.error.HTTPError as exc:
            raw, code = exc.read(), exc.code
        except urllib.error.URLError as exc:
            reason = getattr(exc.reason, "strerror", None) or str(exc.reason)
            raise AgentError(0, reason,
                             f"Can't reach {req_host}:{self.port} \u2014 {reason}") from exc
        except http.client.HTTPException as exc:
            raise AgentError(0, str(exc),
                             f"Bad response from {req_host}:{self.port} \u2014 {exc}") from exc
        except (socket.timeout, TimeoutError, OSError) as exc:
            raise AgentError(0, str(exc),
                             f"Can't reach {req_host}:{self.port} \u2014 timed out") from exc
        try:
            payload = json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, UnicodeDecodeError):
            payload = {}
        if code >= 400:
            err = payload.get("error") if isinstance(payload, dict) else None
            err = str(err) if err else f"HTTP {code}"
            friendly = err
            if code == 401 and auth:
                friendly = ("Agent rejected the token \u2014 copy it from the "
                            "agent's config.json")
            raise AgentError(code, err, friendly,
                             payload=payload if isinstance(payload, dict) else None)
        if not isinstance(payload, dict):
            raise AgentError(code, "non-object response",
                             "Agent returned a non-object response")
        return payload

    def health(self):
        return self._request("GET", "/health")

    def snapshot(self):
        return self._request("GET", "/snapshot", auth=True)

    def kill(self, pid):
        return self._request("POST", "/processes/kill", {"pid": int(pid)}, auth=True)

    def power(self, action):
        return self._request("POST", "/power", {"action": action}, auth=True)

    def relay_device_token(self, name="This PC (Linux app)"):
        """POST /relay/device-token: mint a relay deviceToken via the agent."""
        return self._request("POST", "/relay/device-token", {"name": name}, auth=True)

    def pair_discover(self, timeout=None):
        """GET /pair/discover (unauthenticated, LAN-only)."""
        if not is_lan_host(self.host):
            raise AgentError(0, "pairing is LAN-only",
                             "Pairing discovery is only allowed on the local network")
        return self._request("GET", "/pair/discover", auth=False, timeout=timeout)

    def pair(self, code, label=None, timeout=PAIR_TIMEOUT, expected_agent_id=None):
        """POST /pair (unauthenticated, LAN-only): redeem a 4-digit PIN via
        host-bound PBKDF2-HMAC-SHA256 proof, then verify agentId + /health +
        /snapshot on the resolved IP before returning."""
        if not is_lan_host(self.host):
            raise AgentError(0, "pairing is LAN-only",
                             "PIN pairing is only allowed for hosts on your local network")
        norm = normalize_code(code)
        if norm is None:
            raise AgentError(400, "invalid pairing code format",
                             "Enter a 4-digit pairing code")
        pair_timeout = PAIR_TIMEOUT if timeout is None else float(timeout)
        connect_host, proof_ip = resolve_lan_ip(self.host, self.port)

        try:
            disc = self._request("GET", "/pair/discover", auth=False,
                                 timeout=pair_timeout, host_override=connect_host)
        except AgentError as exc:
            friendly = exc.friendly
            if exc.code == 404:
                friendly = ("This agent does not support PIN pairing \u2014 "
                            "update the agent or use manual setup")
            elif exc.code == 403 and "lan-only" in exc.message.lower():
                friendly = "PIN pairing is only available on the local network"
            raise AgentError(exc.code, exc.message, friendly, payload=exc.payload) from exc

        if disc.get("ok") is not True:
            raise AgentError(0, "invalid discovery response",
                             "Agent returned an invalid discovery response")

        exp_aid = (expected_agent_id.strip()
                   if isinstance(expected_agent_id, str) else "")
        disc_aid = (disc.get("agentId").strip()
                    if isinstance(disc.get("agentId"), str) else "")
        if exp_aid and disc_aid and disc_aid != exp_aid:
            raise AgentError(
                409, "agent id mismatch",
                "This PC's identity did not match the selected host \u2014 "
                "scan again and verify the IP address",
            )
        if disc.get("pairing") is not True:
            raise AgentError(
                403, "pairing not active",
                "Pairing is not active on this PC \u2014 open Pairing on the host first",
            )
        nonce = disc.get("pairNonce")
        if not isinstance(nonce, str) or not _HEX32_RE.fullmatch(nonce):
            raise AgentError(
                400, "host-bound pairing proof required",
                "Update the CoreGauge agent on this PC to use PIN pairing",
            )

        proof = compute_pairing_proof(norm, proof_ip, self.port, nonce)
        body = {"proof": proof, "nonce": nonce}
        if label is not None:
            body["label"] = label
        try:
            res = self._request("POST", "/pair", body, auth=False,
                                timeout=pair_timeout, host_override=connect_host)
        except AgentError as exc:
            friendly = exc.friendly
            msg_l = exc.message.lower()
            if exc.code == 401:
                rem = exc.remaining_attempts
                if rem == 1:
                    friendly = "Wrong pairing code \u2014 1 attempt remaining"
                elif rem is not None and rem > 1:
                    friendly = f"Wrong pairing code \u2014 {rem} attempts remaining"
                else:
                    friendly = "Wrong pairing code"
            elif exc.code == 429:
                wait = exc.retry_after
                if wait is not None and wait > 0:
                    friendly = f"Too many wrong attempts \u2014 try again in {wait}s"
                else:
                    friendly = "Too many wrong attempts \u2014 please wait before trying again"
            elif exc.code == 403:
                if "not active" in msg_l:
                    friendly = "Pairing is not active on this PC \u2014 open Pairing on the host first"
                elif "session changed" in msg_l:
                    friendly = "Pairing code changed on this PC \u2014 try again with the current code"
                elif "lan-only" in msg_l:
                    friendly = "PIN pairing is only available on the local network"
            elif exc.code == 400 and ("code" in msg_l or "proof" in msg_l):
                friendly = "Pairing proof was rejected \u2014 check the 4-digit code or update the agent"
            elif exc.code == 404:
                friendly = ("This agent does not support PIN pairing \u2014 "
                            "update the agent or use manual setup")
            raise AgentError(exc.code, exc.message, friendly, payload=exc.payload) from exc

        token = res.get("token") if isinstance(res, dict) else None
        if not isinstance(token, str) or not token.strip():
            raise AgentError(0, "invalid pairing response",
                             "Agent returned an invalid pairing response")
        token = token.strip()
        resp_aid = (res.get("agentId").strip()
                    if isinstance(res.get("agentId"), str) else "")
        if exp_aid and resp_aid != exp_aid:
            raise AgentError(
                409, "agent id mismatch",
                "Pairing response did not match the selected PC \u2014 credentials were not saved",
            )
        if disc_aid and resp_aid != disc_aid:
            raise AgentError(
                409, "agent id mismatch",
                "Pairing response did not match the discovered PC \u2014 credentials were not saved",
            )

        expected_id = exp_aid or resp_aid or disc_aid
        try:
            health = self._request("GET", "/health", auth=False,
                                   timeout=pair_timeout, host_override=connect_host)
        except AgentError as exc:
            raise AgentError(
                exc.code, f"post-pair health check failed: {exc.message}",
                "Could not verify the paired PC (/health) \u2014 credentials were not saved",
                payload=exc.payload,
            ) from exc
        if health.get("ok") is not True:
            raise AgentError(
                0, "post-pair health check failed",
                "Could not verify the paired PC (/health) \u2014 credentials were not saved",
            )
        health_aid = (health.get("agentId").strip()
                      if isinstance(health.get("agentId"), str) else "")
        if expected_id and health_aid != expected_id:
            raise AgentError(
                409, "agent id mismatch",
                "PC identity mismatch during verification \u2014 credentials were not saved",
            )

        try:
            snap = self._request("GET", "/snapshot", auth=True,
                                 timeout=pair_timeout, host_override=connect_host,
                                 token_override=token)
        except AgentError as exc:
            raise AgentError(
                exc.code, f"post-pair snapshot verification failed: {exc.message}",
                "Paired token failed verification on this PC \u2014 credentials were not saved",
                payload=exc.payload,
            ) from exc
        if not isinstance(snap, dict) or not isinstance(snap.get("pcName"), str):
            raise AgentError(
                0, "post-pair snapshot verification failed",
                "Paired token returned an invalid snapshot \u2014 credentials were not saved",
            )

        return res

    def pair_start(self, timeout=None):
        """POST /pair/start (authenticated, loopback-only): start/rotate 120 s PIN."""
        if not _is_loopback_host(self.host):
            raise AgentError(0, "loopback only",
                             "Starting a pairing code is only allowed on this PC")
        return self._request("POST", "/pair/start", {}, auth=True, timeout=timeout)

    def pair_revoke(self, device_id, timeout=None):
        """POST /pair/revoke (authenticated, loopback-only): revoke a paired device."""
        if not _is_loopback_host(self.host):
            raise AgentError(0, "loopback only",
                             "Revoking a paired device is only allowed on this PC")
        if not isinstance(device_id, str) or not device_id.strip():
            raise AgentError(400, "invalid device id", "Invalid device ID")
        return self._request("POST", "/pair/revoke", {"id": device_id.strip()},
                             auth=True, timeout=timeout)

    def view_key(self, renew=False):
        """POST /view-link: the key for the view-only browser page. *renew*
        makes a new one, which ends every link handed out before."""
        try:
            return str(self._request("POST", "/view-link", {"renew": bool(renew)}, auth=True)["key"])
        except KeyError:
            raise AgentError(200, "no key", "The agent sent no link") from None
        except AgentError as exc:
            if exc.code == 404:  # agent older than this app
                raise AgentError(404, exc.message, "Update CoreGauge's agent first \u2014 this one "
                                 "has no browser page yet") from exc
            raise


def validate_snapshot(snap):
    """Strict PROTOCOL.md v1 shape check. Returns a list of problems
    ([] = pass). Every field the client renders is verified, nullables
    included — this is what --smoke gates on."""
    problems = []
    if not isinstance(snap, dict):
        return ["snapshot is not a JSON object"]

    def num(d, key, lab):
        v = d.get(key) if isinstance(d, dict) else None
        if not isinstance(v, (int, float)) or isinstance(v, bool):
            problems.append(f"{lab}.{key}: not a number ({v!r})")

    def opt_num(d, key, lab):
        v = d.get(key) if isinstance(d, dict) else None
        if v is not None and (not isinstance(v, (int, float)) or isinstance(v, bool)):
            problems.append(f"{lab}.{key}: not a number|null ({v!r})")

    def stri(d, key, lab):
        v = d.get(key) if isinstance(d, dict) else None
        if not isinstance(v, str):
            problems.append(f"{lab}.{key}: not a string ({v!r})")

    stri(snap, "timestamp", "root")
    stri(snap, "pcName", "root")
    stri(snap, "osVersion", "root")
    num(snap, "uptime", "root")
    up = snap.get("uptime")
    if isinstance(up, (int, float)) and not isinstance(up, bool) and up < 0:
        problems.append("root.uptime: negative")

    cpu = snap.get("cpu")
    num(cpu, "usage", "cpu")
    opt_num(cpu, "temperature", "cpu")
    opt_num(cpu, "clockSpeed", "cpu")
    cores = cpu.get("cores") if isinstance(cpu, dict) else None
    if not isinstance(cores, int) or isinstance(cores, bool) or cores < 1:
        problems.append(f"cpu.cores: not a positive int ({cores!r})")

    gpu = snap.get("gpu")
    gpus = snap.get("gpus", [])  # older agents: absent
    if gpu is not None and not isinstance(gpu, dict):
        problems.append("gpu: not an object|null")
    if not isinstance(gpus, list):
        problems.append("gpus: not a list")
        gpus = []
    for lab, g in [("gpu", gpu)] + [(f"gpus[{i}]", g) for i, g in enumerate(gpus)]:
        if isinstance(g, dict):
            num(g, "usage", lab)
            opt_num(g, "temperature", lab)
            num(g, "memoryUsedGB", lab)
            num(g, "memoryTotalGB", lab)
            stri(g, "name", lab)
        elif lab != "gpu":
            problems.append(f"{lab}: not an object")

    mem = snap.get("memory")
    num(mem, "usedGB", "memory")
    num(mem, "totalGB", "memory")
    if isinstance(mem, dict):
        tot = mem.get("totalGB")
        if isinstance(tot, (int, float)) and not isinstance(tot, bool) and tot <= 0:
            problems.append("memory.totalGB: <= 0")

    dsk = snap.get("disk")
    for key in ("readMBs", "writeMBs", "usedGB", "totalGB"):
        num(dsk, key, "disk")
    net = snap.get("network")
    num(net, "downloadKBs", "network")
    num(net, "uploadKBs", "network")

    procs = snap.get("processes")
    if not isinstance(procs, list):
        problems.append("processes: not a list")
    else:
        for i, p in enumerate(procs[:200]):
            lab = f"processes[{i}]"
            pid = p.get("pid") if isinstance(p, dict) else None
            if not isinstance(pid, int) or isinstance(pid, bool) or pid < 1:
                problems.append(f"{lab}.pid: not a positive int ({pid!r})")
            stri(p, "name", lab)
            num(p, "cpuUsage", lab)
            num(p, "memoryMB", lab)
            opt_num(p, "gpuMemoryMB", lab)
            opt_num(p, "gpuUtilPercent", lab)
            sysb = p.get("isSystem") if isinstance(p, dict) else None
            if not isinstance(sysb, bool):
                problems.append(f"{lab}.isSystem: not a bool ({sysb!r})")
    return problems


# --------------------------------------------------------------- LAN scan ----

def local_networks():
    """Private /24-style IPv4 networks on non-container interfaces."""
    nets = []
    try:
        out = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "scope", "global"],
            capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return nets
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        iface, cidr = parts[1], parts[3]
        if iface.startswith(_SKIP_IFACES):
            continue
        try:
            net = ipaddress.ip_interface(cidr).network
        except ValueError:
            continue
        if net.version != 4 or not net.is_private:
            continue
        if net.prefixlen < 22 or net.prefixlen > 24:
            continue  # only LAN-scale prefixes are worth sweeping
        if net not in nets:
            nets.append(net)
    return nets


def _own_ipv4():
    """[(interface, IPv4Address)] of this machine's global IPv4 addresses."""
    try:
        out = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "scope", "global"],
            capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    found = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        try:
            found.append((parts[1], ipaddress.IPv4Interface(parts[3]).ip))
        except ValueError:
            continue
    return found


def lan_ip():
    """First private IPv4 of this machine — what a phone would type in."""
    for iface, ip in _own_ipv4():
        if not iface.startswith(_SKIP_IFACES) and ip.is_private and not ip.is_loopback:
            return str(ip)
    return ""


def tailscale_ip():
    """This machine's Tailscale IPv4, or "" — the address to use away from
    the LAN. An agent installed on it answers there without firewall rules."""
    for iface, ip in _own_ipv4():
        if iface.startswith("tailscale") and ip in _CGNAT_V4_NET:
            return str(ip)
    return ""


def scan_lan(port=8770, timeout=0.5, workers=64, nets=None):
    """Sweep /health across local LANs. Returns [{host, pcName}, ...]."""
    nets = local_networks() if nets is None else nets
    hosts = [str(h) for net in nets for h in net.hosts()]

    def probe(host):
        try:
            h = AgentClient(host, port, "", timeout=timeout).health()
            if h.get("ok"):
                return {"host": host, "pcName": str(h.get("pcName", "?"))}
        except Exception:
            pass
        return None

    found = []
    if hosts:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            for res in ex.map(probe, hosts):
                if res:
                    found.append(res)
    found.sort(key=lambda r: tuple(int(part) for part in r["host"].split(".")))
    return found


def parse_tailscale_peers(raw_json):
    """Extract online Tailscale/CGNAT IPv4 peer addresses from `tailscale status --json`.

    Skips `Self` (already reachable locally) and peers explicitly marked offline.
    Never sweeps 100.64.0.0/10.
    """
    try:
        data = json.loads(raw_json) if isinstance(raw_json, (str, bytes, bytearray)) else raw_json
    except (ValueError, TypeError):
        return []
    if not isinstance(data, dict):
        return []
    peers = data.get("Peer")
    if not isinstance(peers, dict):
        return []
    out = []
    seen = set()
    for peer in peers.values():
        if not isinstance(peer, dict) or peer.get("Online") is False:
            continue
        ips = peer.get("TailscaleIPs")
        if not isinstance(ips, list):
            continue
        for raw_ip in ips:
            if not isinstance(raw_ip, str):
                continue
            try:
                ip = ipaddress.ip_address(raw_ip.strip())
            except ValueError:
                continue
            if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_V4_NET:
                ip_str = str(ip)
                if ip_str not in seen:
                    seen.add(ip_str)
                    out.append(ip_str)
    return out


def tailscale_peers(timeout=2.0):
    """Best-effort online Tailscale IPv4 peers from `tailscale status --json`."""
    try:
        proc = subprocess.run(
            ["tailscale", "status", "--json"],
            capture_output=True, text=True, timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0 or not proc.stdout:
        return []
    return parse_tailscale_peers(proc.stdout)


def _host_sort_key(host):
    raw = _strip_host_brackets(host)
    ip_candidate = raw.split("%", 1)[0] if "%" in raw else raw
    try:
        ip = ipaddress.ip_address(ip_candidate)
    except ValueError:
        return (4, 0, b"", str(host).lower())
    is_mapped = 0
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
            is_mapped = 1
        else:
            return (3, 0, ip.packed, str(host).lower())
    if any(ip in net for net in _RFC1918_V4_NETS):
        cls = 0
    elif ip in _CGNAT_V4_NET:
        cls = 1
    else:
        cls = 2
    return (cls, is_mapped, ip.packed, str(host).lower())


def _normalized_endpoint_key(host, port):
    h = normalize_pair_ip(host)
    if h.endswith("."):
        h = h[:-1]
    return (h, int(port))


def scan_lan_pairable(port=8770, timeout=0.5, workers=64, nets=None, hosts=None,
                      extra_hosts=None, include_tailscale=None):
    """Sweep /pair/discover across local LANs plus targeted Tailscale/saved peers,
    falling back to /health on any HTTP response or malformed/ok:false discovery
    payload (and on recoverable socket errors/timeouts for targeted hosts).
    Deduplicates strictly by normalized (host, port) — never collapses distinct
    IPs by unauthenticated agentId — and flags entries sharing a non-empty
    agentId across distinct endpoints with duplicateAgentId=True.

    Returns [{host, port, pcName, agentId, pairing, expiresIn, legacy,
    duplicateAgentId}, ...] sorted with pairing-ready hosts first and RFC 1918
    LAN IPv4s ahead of Tailscale/CGNAT IPv4s and hostnames.
    """
    port = int(port)
    timeout = float(timeout)
    targeted_timeout = max(timeout, TARGETED_SCAN_TIMEOUT)
    target_map = {}

    def _add_target(raw_host, is_targeted, probe_timeout):
        h = str(raw_host).strip()
        if not h or not is_lan_host(h):
            return
        prev = target_map.get(h)
        if prev is None:
            target_map[h] = (is_targeted, probe_timeout)
        else:
            target_map[h] = (prev[0] or is_targeted, max(prev[1], probe_timeout))

    nets_was_none = nets is None
    if hosts is None:
        nets = local_networks() if nets is None else nets
        for net in nets:
            for h in net.hosts():
                _add_target(h, False, timeout)
    else:
        for h in hosts:
            _add_target(h, True, timeout)

    should_ts = (nets_was_none and hosts is None) if include_tailscale is None else bool(include_tailscale)
    if should_ts:
        for h in tailscale_peers():
            _add_target(h, True, targeted_timeout)

    for h in (extra_hosts or ()):
        _add_target(h, True, targeted_timeout)

    target_entries = [(h, meta[0], meta[1]) for h, meta in target_map.items()]

    def _health_fallback(client, host):
        try:
            h = client.health()
            if h.get("ok") is True:
                return {
                    "host": host,
                    "port": port,
                    "pcName": str(h.get("pcName") or "?"),
                    "agentId": str(h.get("agentId") or ""),
                    "pairing": False,
                    "expiresIn": 0,
                    "legacy": True,
                }
        except Exception:
            return None
        return None

    def probe(entry):
        host, is_targeted, probe_timeout = entry
        client = AgentClient(host, port, "", timeout=probe_timeout)
        fallback = False
        try:
            d = client.pair_discover(timeout=probe_timeout)
            if d.get("ok") is True:
                pairing = bool(d.get("pairing", False))
                raw_exp = d.get("expiresIn", 0)
                exp = int(raw_exp) if (pairing and isinstance(raw_exp, (int, float))
                                       and not isinstance(raw_exp, bool) and raw_exp > 0) else 0
                return {
                    "host": host,
                    "port": port,
                    "pcName": str(d.get("pcName") or "?"),
                    "agentId": str(d.get("agentId") or ""),
                    "pairing": pairing,
                    "expiresIn": exp,
                    "legacy": False,
                }
            fallback = True
        except AgentError as exc:
            if exc.code >= 200:
                fallback = True
            elif is_targeted and exc.code == 0 and exc.message != "pairing is LAN-only":
                cause = exc.__cause__
                is_refused = (
                    isinstance(cause, ConnectionRefusedError)
                    or isinstance(getattr(cause, "reason", None), ConnectionRefusedError)
                    or "connection refused" in (exc.message or "").lower()
                )
                if not is_refused:
                    fallback = True
        except Exception:
            return None
        if fallback:
            return _health_fallback(client, host)
        return None

    raw_found = []
    if target_entries:
        with ThreadPoolExecutor(max_workers=max(1, int(workers))) as ex:
            for res in ex.map(probe, target_entries):
                if res:
                    raw_found.append(res)

    def _rank(rec):
        # Lower tuple wins when the exact same (host, port) was probed twice.
        return (rec["legacy"], not rec["pairing"], -rec["expiresIn"], _host_sort_key(rec["host"]))

    deduped = {}
    for rec in raw_found:
        key = _normalized_endpoint_key(rec["host"], rec["port"])
        prev = deduped.get(key)
        if prev is None or _rank(rec) < _rank(prev):
            deduped[key] = rec

    found = list(deduped.values())
    id_counts = {}
    for rec in found:
        aid = rec.get("agentId") or ""
        if aid:
            id_counts[aid] = id_counts.get(aid, 0) + 1
    for rec in found:
        aid = rec.get("agentId") or ""
        rec["duplicateAgentId"] = bool(aid and id_counts.get(aid, 0) > 1)

    found.sort(key=lambda r: (not r["pairing"], r["pcName"].lower(), _host_sort_key(r["host"])))
    return found


def _local_paired_devices_path(path=None):
    if path is not None:
        return path
    if os.path.isfile(AGENT_PAIRED_DEVICES_PATH) or os.path.isdir(AGENT_INSTALL_DIR):
        return AGENT_PAIRED_DEVICES_PATH
    return os.path.join(REPO_ROOT, "paired_devices.json")


def _read_paired_devices_file(store_path):
    """Fallback reader when agent.py cannot be imported. Never exposes tokenSha256."""
    try:
        with open(store_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError, TypeError):
        return []
    if (not isinstance(data, dict)
            or type(data.get("version")) is not int
            or data.get("version") != 1
            or not isinstance(data.get("devices"), list)):
        return []
    out = []
    for item in data["devices"]:
        if not isinstance(item, dict):
            return []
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
            return []
        out.append({
            "id": dev_id,
            "label": label,
            "createdAt": created_at,
            "lastUsedAt": last_used_at,
            "ip": ip,
        })
    return out


def _revoke_paired_device_file(device_id, store_path):
    """Offline fallback revoke directly in paired_devices.json (atomic 0600)."""
    agent = _import_agent()
    if agent is not None and hasattr(agent, "PairedDevices"):
        return bool(agent.PairedDevices(path=store_path).revoke(device_id))
    try:
        with open(store_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError, TypeError):
        return False
    if (not isinstance(data, dict)
            or type(data.get("version")) is not int
            or data.get("version") != 1
            or not isinstance(data.get("devices"), list)):
        return False
    devices = data["devices"]
    kept = [d for d in devices if not (isinstance(d, dict) and d.get("id") == device_id)]
    if len(kept) == len(devices):
        return False
    payload = json.dumps({"version": 1, "devices": kept}, indent=2) + "\n"
    parent = os.path.dirname(os.path.abspath(store_path)) or "."
    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".paired_devices.", suffix=".tmp", dir=parent)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            os.fchmod(fh.fileno(), 0o600)
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, store_path)
        return True
    except OSError:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        return False


def list_paired_devices(path=None):
    """Return paired device metadata for the local agent (never includes token hashes)."""
    store_path = _local_paired_devices_path(path)
    agent = _import_agent()
    if agent is not None and hasattr(agent, "PairedDevices"):
        return agent.PairedDevices(path=store_path).list()
    return _read_paired_devices_file(store_path)


def revoke_paired_device(device_id, *, host="127.0.0.1", port=None, token=None,
                         path=None, timeout=5.0):
    """Revoke a paired device on the local agent.

    Uses authenticated loopback POST /pair/revoke so the running agent stops
    accepting the token immediately without racing paired_devices.json writes.
    Falls back to updating paired_devices.json directly when the agent is
    stopped (or when called in file-only mode with *path* and no *port*/*token*).
    """
    if not isinstance(device_id, str) or not device_id.strip():
        return False
    dev_id = device_id.strip()

    # File-only mode (e.g. offline test targeting an explicit path): never
    # contact a live agent on the default port.
    if path is not None and port is None and token is None:
        return _revoke_paired_device_file(dev_id, path)

    if not _is_loopback_host(host):
        raise AgentError(0, "loopback only",
                         "Revoking a paired device is only allowed on this PC")

    st = local_agent_status() if (port is None or token is None) else {}
    use_port = int(port if port is not None else st.get("port") or DEFAULT_CONFIG["port"])
    use_token = str(token if token is not None else st.get("token") or "")
    store_path = _local_paired_devices_path(path)

    if use_port > 0 and use_token:
        try:
            AgentClient(host, use_port, use_token, timeout=timeout).pair_revoke(
                dev_id, timeout=timeout)
            return True
        except AgentError as exc:
            msg_l = exc.message.lower()
            if exc.code == 404 and "device not found" in msg_l:
                return False
            if exc.code == 0 or (exc.code == 404 and msg_l == "not found"):
                return _revoke_paired_device_file(dev_id, store_path)
            raise

    return _revoke_paired_device_file(dev_id, store_path)


# ------------------------------------------------------------ local agent ----

def local_agent_status():
    """What the Setup panel shows about THIS machine's agent."""
    st = {"installed": False, "running": False, "port": DEFAULT_CONFIG["port"],
          "token": "", "enableKill": True, "enablePower": True,
          "powerDelaySeconds": 10}
    st["installed"] = os.path.isdir(AGENT_INSTALL_DIR)
    if os.path.isfile(AGENT_CONFIG_PATH):
        try:
            with open(AGENT_CONFIG_PATH, encoding="utf-8") as fh:
                cfg = json.load(fh)
            if isinstance(cfg, dict):
                st["port"] = int(cfg.get("port", DEFAULT_CONFIG["port"]))
                st["token"] = str(cfg.get("token", ""))
                st["enableKill"] = bool(cfg.get("enableKill", True))
                st["enablePower"] = bool(cfg.get("enablePower", True))
                st["powerDelaySeconds"] = int(cfg.get("powerDelaySeconds", 10))
        except (OSError, ValueError, TypeError):
            pass
    st["running"] = _service_active()
    return st


def _service_active():
    try:
        rc = subprocess.run(
            ["systemctl", "--user", "is-active", "--quiet", AGENT_SERVICE],
            timeout=5).returncode
        return rc == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _import_agent():
    """Import sibling or installed agent.py without duplicating its helpers."""
    for candidate in (REPO_ROOT, AGENT_INSTALL_DIR):
        if candidate and os.path.isfile(os.path.join(candidate, "agent.py")):
            if candidate not in sys.path:
                sys.path.insert(0, candidate)
            break
    try:
        import agent
        return agent
    except ImportError:
        return None


def is_update_check_due(cfg, now=None):
    """True when >24 h have elapsed since last_update_check."""
    now_ts = time.time() if now is None else float(now)
    try:
        last = float(cfg.get("last_update_check") or 0.0)
    except (TypeError, ValueError):
        last = 0.0
    return (now_ts - last) >= UPDATE_CHECK_INTERVAL


def record_update_check(cfg, now=None):
    """Persist last_update_check epoch in GUI config (best-effort)."""
    cfg["last_update_check"] = time.time() if now is None else float(now)
    try:
        save_config(cfg)
    except OSError:
        pass


def validated_release_url(raw_url):
    agent = _import_agent()
    if agent is not None and hasattr(agent, "_validated_release_url"):
        return agent._validated_release_url(raw_url)
    prefix = "https://github.com/liamlharris/coregauge-linux/"
    fallback = "https://github.com/liamlharris/coregauge-linux/releases/latest"
    if (isinstance(raw_url, str)
            and raw_url.startswith(prefix)
            and not any(c.isspace() for c in raw_url)):
        return raw_url
    return fallback


def check_for_update(current=VERSION, timeout=5.0, api_url=None):
    """Delegate update check to agent.check_for_update()."""
    agent = _import_agent()
    if agent is None or not hasattr(agent, "check_for_update"):
        return None
    return agent.check_for_update(current=current, timeout=timeout, api_url=api_url)


def check_for_update_status(current=VERSION, timeout=5.0, api_url=None):
    """Return ('update', info) | ('current', None) | ('error', msg) via agent.py."""
    agent = _import_agent()
    if agent is None:
        return ("error", "agent module unavailable")
    if hasattr(agent, "_fetch_release_update"):
        return agent._fetch_release_update(
            current=current, timeout=timeout, api_url=api_url)
    info = check_for_update(current=current, timeout=timeout, api_url=api_url)
    return ("update", info) if info else ("current", None)


def _update_policy(agent):
    """(check, install automatically): the agent's settings cover this app too."""
    try:
        with open(os.path.join(REPO_ROOT, "config.json"), encoding="utf-8") as fh:
            cfg = json.load(fh)
    except (OSError, ValueError):
        cfg = {}
    return agent.update_policy(agent._sanitize_config(cfg) if isinstance(cfg, dict) else {})


def update_checks_enabled():
    agent = _import_agent()
    return agent is not None and _update_policy(agent)[0]


def can_install_update():
    """False in a git checkout: `git pull` updates that one."""
    agent = _import_agent()
    return agent is not None and agent.desktop_app_version(REPO_ROOT) is not None


def installed_update():
    """The version on disk if it is newer than the one running, else None.
    The agent updates the same folder, so this can change at any time."""
    agent = _import_agent()
    if agent is None:
        return None
    version = agent.desktop_app_version(REPO_ROOT)
    return version if agent.is_newer_version(VERSION, version) else None


def update_app(install=None):
    """Check for a newer release and install it (blocking: run it on a thread).

    install=True installs even when automatic updates are off. Returns
      ("ready", version)    installed; it starts with the next launch
      ("available", info)   newer release, not installed
      ("current", None) or ("error", message)
    """
    agent = _import_agent()
    if agent is None:
        return ("error", "agent module unavailable")
    if not installed_update() and can_install_update() and (install or _update_policy(agent)[1]):
        agent_version = agent._declared_version(
            os.path.join(REPO_ROOT, "agent.py"), "APP_VERSION")
        agent.perform_self_update(current=agent_version or "0", target_dir=REPO_ROOT)
    ready = installed_update()
    if ready:
        return ("ready", ready)
    status, payload = check_for_update_status()
    return ("available" if status == "update" else status, payload)


def firewall_status(port=DEFAULT_CONFIG["port"]):
    """Detect an ACTIVE host firewall that could block LAN clients."""
    agent = _import_agent()
    if agent is None:
        return (None, None)
    return agent.firewall_hint(int(port or DEFAULT_CONFIG["port"]))


def set_agent_running(want):
    """systemctl --user start/stop pulse-agent. Returns (ok, message)."""
    verb = "start" if want else "stop"
    try:
        r = subprocess.run(["systemctl", "--user", verb, AGENT_SERVICE],
                           capture_output=True, text=True, timeout=15)
        if r.returncode == 0:
            return True, ""
        return False, (r.stderr or r.stdout or "").strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)


# ---------------------------------------------------------------- autostart ----

def autostart_enabled():
    return os.path.isfile(AUTOSTART_PATH)


def set_autostart(enabled):
    if enabled:
        os.makedirs(AUTOSTART_DIR, exist_ok=True)
        script = os.path.join(HERE, "pulse_gui.py")
        lines = [
            "[Desktop Entry]",
            "Type=Application",
            f"Name={APP_NAME}",
            "Comment=Monitor your CoreGauge PC",
            f'Exec="{sys.executable}" "{script}" --start-minimized',
            "Terminal=false",
        ]
        icon = os.path.join(HERE, "icon.png")
        if os.path.isfile(icon):
            lines.append(f"Icon={icon}")
        lines.append("X-GNOME-Autostart-enabled=true")
        with open(AUTOSTART_PATH, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    else:
        try:
            os.remove(AUTOSTART_PATH)
        except OSError:
            pass
    return autostart_enabled()


# ----------------------------------------------------------------- poller ----

class Poller(threading.Thread):
    """Deadline-based snapshot poller.

    Light by design (the whole point of the background mode):
      * ONE thread, two short-lived HTTP GETs per tick (snapshot + the
        light /health for relay state), no busy loops —
        it sleeps until the next deadline in <=250 ms slices.
      * pause() zeroes network + CPU entirely (the GUI calls it when the
        window is iconified); resume() polls immediately.
      * If a fetch overruns the interval the next tick runs back-to-back
        (same discipline the agent's own sampler uses), never drifting.
    """

    def __init__(self, get_target, fetch, on_snapshot, on_error, get_interval):
        super().__init__(daemon=True, name="coregauge-poller")
        self._get_target = get_target
        self._fetch = fetch
        self._on_snapshot = on_snapshot
        self._on_error = on_error
        self._get_interval = get_interval
        self._stopped = threading.Event()  # not _stop: Thread uses that name
        self._pause = threading.Event()
        self._force = threading.Event()
        self._next = 0.0

    def run(self):
        while not self._stopped.is_set():
            if self._pause.is_set():
                self._stopped.wait(0.25)
                self._next = 0.0
                self._force.clear()
                continue
            target = self._get_target()
            if not target:
                self._stopped.wait(0.25)
                self._next = 0.0
                self._force.clear()
                continue
            now = time.monotonic()
            if not self._force.is_set() and now < self._next:
                self._stopped.wait(min(0.25, max(0.0, self._next - now)))
                continue
            self._force.clear()
            t0 = time.monotonic()
            try:
                snap = self._fetch(target["host"], target["port"], target["token"])
                self._on_snapshot(snap)
            except AgentError as exc:
                self._on_error(exc)
            except Exception as exc:  # never let the poller die
                self._on_error(AgentError(-1, str(exc), f"Poller error: {exc}"))
            interval = 3.0
            try:
                interval = max(0.5, float(self._get_interval()))
            except Exception:
                pass
            # Deadline discipline: schedule from tick START, so a slow
            # fetch makes the next tick run immediately instead of
            # accumulating lag.
            self._next = t0 + interval

    def poll_now(self):
        self._force.set()

    def pause(self):
        self._pause.set()

    def resume(self):
        self._pause.clear()
        self._force.set()

    def stop(self):
        self._stopped.set()
        self._force.set()


# ---------------------------------------------------------- headless modes ----

def cmd_smoke(host=None, port=0, tok=None):
    target = resolve_target(host, port, tok)
    print(f"target: {target['host']}:{target['port']}")
    client = AgentClient(target["host"], target["port"], target["token"])
    try:
        health = client.health()
    except AgentError as exc:
        print(f"FAIL /health: {exc.friendly}")
        return 1
    print(f"health: ok={health.get('ok')} version={health.get('version')} "
          f"pcName={health.get('pcName')!r}")
    if health.get("version") != PROTOCOL_VERSION:
        print(f"note: agent speaks protocol v{health.get('version')}, "
              f"this client targets v{PROTOCOL_VERSION}")
    try:
        snap = client.snapshot()
    except AgentError as exc:
        print(f"FAIL /snapshot: {exc.friendly}")
        return 1
    problems = validate_snapshot(snap)
    cpu = snap.get("cpu", {})
    mem = snap.get("memory", {})
    dsk = snap.get("disk", {})
    net = snap.get("network", {})
    print(f"snapshot: {snap.get('pcName')!r} on {snap.get('osVersion')!r}")
    print(f"  uptime   {fmt_uptime(snap.get('uptime', 0))}")
    temp = cpu.get("temperature")
    clock = cpu.get("clockSpeed")
    print(f"  cpu      {cpu.get('usage')}%  "
          f"temp={'n/a' if temp is None else fmt_celsius(temp)}  "
          f"clock={'n/a' if clock is None else fmt_ghz(clock)}  "
          f"cores={cpu.get('cores')}")
    for gpu in gpu_list(snap):
        gtemp = gpu.get("temperature")
        print(f"  gpu      {gpu.get('usage')}%  "
              f"temp={'n/a' if gtemp is None else fmt_celsius(gtemp)}  "
              f"{fmt_vram(gpu.get('memoryUsedGB', 0), gpu.get('memoryTotalGB', 0))}  "
              f"{gpu.get('name')!r}")
    if not gpu_list(snap):
        print("  gpu      (no GPU sensor)")
    print(f"  memory   {fmt_mem_string(mem.get('usedGB', 0), mem.get('totalGB', 0))}")
    print(f"  disk     {fmt_disk_size(dsk.get('usedGB', 0), dsk.get('totalGB', 0))}  "
          f"R {fmt_mb_s(dsk.get('readMBs', 0))}  W {fmt_mb_s(dsk.get('writeMBs', 0))}")
    print(f"  network  down {fmt_kb_s(net.get('downloadKBs', 0))}  "
          f"up {fmt_kb_s(net.get('uploadKBs', 0))}")
    print(f"  processes {len(snap.get('processes', []))}")
    if problems:
        print(f"FAIL: {len(problems)} shape problem(s):")
        for p in problems[:20]:
            print(f"  - {p}")
        return 1
    print("PASS: /health + /snapshot match PROTOCOL.md v1")
    return 0


def cmd_scan(port=8770):
    nets = local_networks()
    ts_hosts = tailscale_peers()
    hosts = sum(1 for net in nets for _ in net.hosts()) + len(ts_hosts)
    print(f"scanning {hosts} host(s) on {len(nets)} network(s) for :{port} agents…")
    found = scan_lan_pairable(port, nets=nets, extra_hosts=ts_hosts, include_tailscale=False)
    if not found:
        print("none found — is an agent running? (check the Setup panel)")
        return 0
    for r in found:
        tag = " [ready to pair]" if r.get("pairing") else (" [legacy]" if r.get("legacy") else "")
        print(f"  {r['pcName']} @ {r['host']}:{port}{tag}")
    print(f"{len(found)} agent(s) found")
    return 0


def cmd_poll_only(host=None, port=0, tok=None, once=False, interval=None):
    target = resolve_target(host, port, tok)
    if interval is None:
        interval = load_config().get("interval", DEFAULT_CONFIG["interval"])
    interval = max(0.5, float(interval))
    client = AgentClient(target["host"], target["port"], target["token"])
    print(f"polling {target['host']}:{target['port']} every {interval:g}s "
          f"(Ctrl-C to stop)")
    last_beat = 0.0
    try:
        while True:
            t0 = time.monotonic()
            try:
                snap = client.snapshot()
                bad = validate_snapshot(snap)
                if once or time.monotonic() - last_beat >= 30:
                    last_beat = time.monotonic()
                    cpu = snap.get("cpu", {})
                    gpu = snap.get("gpu") or {}
                    temp = cpu.get("temperature")
                    gtemp = gpu.get("temperature") if gpu else None
                    line = (f"{time.strftime('%H:%M:%S')}  "
                            f"cpu {cpu.get('usage')}%"
                            f"{' (n/a)' if temp is None else ' ' + fmt_celsius(temp)}")
                    if gpu:
                        line += (f"  gpu {gpu.get('usage')}%"
                                 f"{' (n/a)' if gtemp is None else ' ' + fmt_celsius(gtemp)}")
                    line += f"  procs {len(snap.get('processes', []))}"
                    if bad:
                        line += f"  [shape: {len(bad)} problem(s)]"
                    print(line, flush=True)
                    if once:
                        return 0
            except AgentError as exc:
                print(f"{time.strftime('%H:%M:%S')}  error: {exc.friendly}", flush=True)
            wait = max(0.25, interval - (time.monotonic() - t0))
            time.sleep(wait)
    except KeyboardInterrupt:
        print("stopped")
        return 0


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(prog="coregauge_core", description=__doc__.splitlines()[0])
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--smoke", action="store_true",
                      help="health + strict snapshot decode, then exit")
    mode.add_argument("--scan", action="store_true", help="LAN sweep, then exit")
    mode.add_argument("--poll-only", action="store_true",
                      help="minimal headless poller (no GTK)")
    ap.add_argument("--host")
    ap.add_argument("--port", type=int)
    ap.add_argument("--token")
    ap.add_argument("--interval", type=float)
    ap.add_argument("--once", action="store_true", help="with --poll-only: one shot")
    args = ap.parse_args(argv)
    if args.smoke:
        return cmd_smoke(args.host, args.port, args.token)
    if args.scan:
        return cmd_scan(args.port or DEFAULT_CONFIG["port"])
    return cmd_poll_only(args.host, args.port, args.token,
                         once=args.once, interval=args.interval)


if __name__ == "__main__":
    sys.exit(main())
