#!/usr/bin/env python3
"""Unit tests for gui/pulse_core.py LAN PIN pairing client/helpers and
agent.py loopback POST /pair/revoke.

Runs entirely in-process (ephemeral localhost ports, injected clocks, temp
paired_devices.json) with zero GTK imports and zero sleeps.
"""
import http.client
import json
import os
import re
import socket
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "gui"))

import agent  # noqa: E402
import pulse_core as core  # noqa: E402

PASS = 0
FAIL = 0
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_UUID4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("  PASS ", name)
    else:
        FAIL += 1
        print("  FAIL ", name, ("-> " + str(detail)) if detail != "" else "")


class FakeClock:
    def __init__(self, start=1000.0):
        self.t = float(start)

    def __call__(self):
        return self.t

    def advance(self, delta):
        self.t += float(delta)


def test_is_lan_host():
    print("--- 1. is_lan_host ---")
    valid_lan = [
        # RFC 1918
        "10.0.0.1", "10.255.255.254",
        "172.16.0.1", "172.31.255.254",
        "192.168.0.1", "192.168.1.42", " 192.168.1.42 ",
        # Loopback
        "127.0.0.1", "127.0.0.2", "127.255.255.254",
        "::1", "[::1]", "::ffff:127.0.0.1", "[::ffff:127.0.0.1]",
        "localhost", "LOCALHOST", "localhost.",
        # .local mDNS
        "my-pc.local", "MyPC.LOCAL", "host-1.local.", "sub.host.local",
        "a.local",
        # CGNAT / Tailscale 100.64.0.0/10
        "100.64.0.1", "100.100.100.100", "100.127.255.254",
        # Link-local IPv4 & IPv6 (with and without zone id)
        "169.254.0.1", "169.254.169.254",
        "fe80::1", "[fe80::1]", "fe80::1%eth0", "[fe80::1%eth0]", "febf::1",
        # IPv6 ULA fc00::/7 (includes fd00::/8)
        "fc00::1", "fd12:3456:789a::1", "[fd00::42]",
        # IPv4-mapped IPv6 LAN addresses
        "::ffff:192.168.1.5", "::ffff:10.0.0.2", "::ffff:100.64.0.5",
    ]
    for h in valid_lan:
        check(f"is_lan_host({h!r}) == True", core.is_lan_host(h) is True)

    invalid_lan = [
        None, "", "   ", 1234,
        # Public IPv4
        "8.8.8.8", "1.1.1.1", "172.15.255.255", "172.32.0.1",
        "100.63.255.255", "100.128.0.1", "192.167.1.1", "192.0.2.1",
        "0.0.0.0", "224.0.0.251", "255.255.255.255",
        # Public IPv6 & unspecified / multicast / mapped public
        "2001:4860:4860::8888", "2606:4700:4700::1111", "::", "ff02::1",
        "::ffff:8.8.8.8", "[::ffff:1.1.1.1]",
        # Public domains and sneaky .local lookalikes
        "example.com", "relay.coregauge.app", "pc.local.example.com",
        ".local", "..local", "-bad.local", "bad-.local", "a..b.local",
        "my pc.local", "pc.local/path", "pc.local:8770",
        # URLs / ports / injection
        "http://192.168.1.5", "192.168.1.5:8770", "192.168.1.5/health",
        "192.168.1.5@evil.com", "192.168.1.5\r\n", "fe80::1%", "fe80::1%a%b",
    ]
    for h in invalid_lan:
        check(f"is_lan_host({h!r}) == False", core.is_lan_host(h) is False)


def test_normalize_code():
    print("--- 2. normalize_code ---")
    check("plain 4 digits", core.normalize_code("0482") == "0482")
    check("spaces stripped", core.normalize_code(" 0 4 8 2 ") == "0482")
    check("hyphens stripped", core.normalize_code("04-82") == "0482")
    check("mixed whitespace + hyphens", core.normalize_code("\t0-4 \n 8-2") == "0482")
    for bad in (None, 482, 1234, "", "   ", "123", "12345", "12a4", "04_82",
                "\u0660\u0661\u0662\u0663", "\uff10\uff11\uff12\uff13"):
        check(f"normalize_code({bad!r}) is None", core.normalize_code(bad) is None)


def _start_inproc_agent(store_path, master_token="master-tok-unit", clock=None):
    """Launch a real agent.Handler server on an ephemeral loopback port."""
    clk = clock or FakeClock()
    store = agent.PairedDevices(path=store_path, flush_interval=60.0, clock=clk)
    session = agent.PairingSession(clock=clk)

    class _StubSampler:
        def __init__(self):
            self.activity_calls = 0
            self.snapshot = {
                "timestamp": "2026-12-31T20:00:00Z",
                "pcName": "UnitBox",
                "osVersion": "Linux",
                "uptime": 100.0,
                "cpu": {"usage": 10.0, "temperature": 50.0, "clockSpeed": 3000.0, "cores": 4},
                "gpu": None,
                "gpus": [],
                "memory": {"usedGB": 4.0, "totalGB": 16.0},
                "disk": {"readMBs": 0.0, "writeMBs": 0.0, "usedGB": 50.0, "totalGB": 500.0},
                "network": {"downloadKBs": 0.0, "uploadKBs": 0.0},
                "processes": [],
            }

        def get(self):
            return self.snapshot

        def snapshot_age(self):
            return 0.0

        def note_activity(self):
            self.activity_calls += 1

        def _is_live(self):
            return True

        def collect_now(self):
            pass

        def current_period(self):
            return 60.0

    class _StubHistory:
        agent_id = "unit-agent-id-9999"
        enabled = False

    srv = agent.CoreGaugeServer(("127.0.0.1", 0), agent.Handler)
    srv.config = {
        "token": master_token,
        "webViewer": False,
        "relayEnabled": False,
        "processListCap": 100,
    }
    srv.sampler = _StubSampler()
    srv.paired_devices = store
    srv.pairing_session = session
    srv.agent_id = "unit-agent-id-9999"
    srv.history = _StubHistory()
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, srv.server_address[1], store, session, clk


def _raw_post(port, path, body_bytes, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        hdrs = dict(headers or {})
        if body_bytes is not None and "Content-Type" not in hdrs:
            hdrs["Content-Type"] = "application/json"
        conn.request("POST", path, body=body_bytes, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", "replace")
        return resp.status, json.loads(raw)
    finally:
        conn.close()


def test_agent_client_and_live_revoke():
    print("--- 3. AgentClient pairing methods & live POST /pair/revoke ---")
    # Client-side guards before any network call
    pub_client = core.AgentClient("8.8.8.8", 8770, "tok")
    for fn_name, call in (
        ("pair_discover rejects public IP", lambda: pub_client.pair_discover()),
        ("pair rejects public IP", lambda: pub_client.pair("1234", "Laptop")),
    ):
        try:
            call()
            check(fn_name, False, "should have raised AgentError")
        except core.AgentError as exc:
            check(fn_name, exc.code == 0 and "lan" in exc.message.lower(), exc)

    lan_client = core.AgentClient("192.168.1.50", 8770, "tok")
    for fn_name, call in (
        ("pair_start rejects non-loopback LAN IP", lambda: lan_client.pair_start()),
        ("pair_revoke rejects non-loopback LAN IP", lambda: lan_client.pair_revoke("dev-1")),
    ):
        try:
            call()
            check(fn_name, False, "should have raised AgentError")
        except core.AgentError as exc:
            check(fn_name, exc.code == 0 and "loopback" in exc.message.lower(), exc)

    with tempfile.TemporaryDirectory(prefix="pair_client_unit_") as tmp:
        store_path = os.path.join(tmp, "paired_devices.json")
        master = "unit-master-secret-token"
        clk = FakeClock(2000.0)
        srv, port, store, session, _ = _start_inproc_agent(
            store_path, master_token=master, clock=clk
        )
        try:
            unauth = core.AgentClient("127.0.0.1", port, "")
            authed = core.AgentClient("127.0.0.1", port, master)
            bad_auth = core.AgentClient("127.0.0.1", port, "wrong-token")

            # Discover before start: inactive, no code
            disc0 = unauth.pair_discover()
            check("pair_discover inactive",
                  disc0.get("ok") is True and disc0.get("pairing") is False
                  and disc0.get("expiresIn") == 0 and "code" not in disc0
                  and disc0.get("agentId") == "unit-agent-id-9999", disc0)
            check("pair_discover did not wake sampler", srv.sampler.activity_calls == 0)

            # pair() when inactive -> 403 friendly error
            try:
                unauth.pair("1234", "Laptop")
                check("pair inactive raises 403", False)
            except core.AgentError as exc:
                check("pair inactive raises 403 with friendly message",
                      exc.code == 403 and "not active" in exc.message.lower()
                      and "not active" in exc.friendly.lower(), exc)

            # pair_start requires valid token
            try:
                bad_auth.pair_start()
                check("pair_start wrong token raises 401", False)
            except core.AgentError as exc:
                check("pair_start wrong token raises 401", exc.code == 401, exc)

            # pair_start with master token succeeds
            started = authed.pair_start()
            pin = started.get("code", "")
            check("pair_start returns 4-digit PIN + 120s",
                  started.get("ok") is True and core.normalize_code(pin) == pin
                  and started.get("expiresIn") == 120, started)

            # pair_discover now shows pairing=True, never leaks PIN
            disc1 = unauth.pair_discover()
            check("pair_discover active without code",
                  disc1.get("pairing") is True and disc1.get("expiresIn") == 120
                  and "code" not in disc1 and pin not in json.dumps(disc1), disc1)

            # Client-side invalid code format returns 400 without burning attempts
            try:
                unauth.pair("12a4", "Laptop")
                check("pair invalid format raises 400", False)
            except core.AgentError as exc:
                check("pair invalid format raises 400",
                      exc.code == 400 and "format" in exc.message.lower(), exc)

            # 4 wrong codes -> 401 with remaining_attempts 4, 3, 2, 1
            wrong_pin = f"{(int(pin) + 1) % 10000:04d}"
            for expect_rem in (4, 3, 2, 1):
                try:
                    unauth.pair(wrong_pin, "Laptop")
                    check(f"wrong pin rem={expect_rem} raises 401", False)
                except core.AgentError as exc:
                    check(f"wrong pin -> 401 remaining_attempts={expect_rem}",
                          exc.code == 401 and exc.remaining_attempts == expect_rem
                          and str(expect_rem) in exc.friendly, (exc.code, exc.payload, exc.friendly))

            # 5th wrong code -> 429 with retry_after=60
            try:
                unauth.pair(wrong_pin, "Laptop")
                check("5th wrong pin raises 429", False)
            except core.AgentError as exc:
                check("5th wrong pin -> 429 retry_after=60 + friendly",
                      exc.code == 429 and exc.retry_after == 60
                      and "60s" in exc.friendly, (exc.code, exc.payload, exc.friendly))

            # pair_start resets cooldown and mints fresh PIN
            started2 = authed.pair_start()
            pin2 = started2["code"]
            formatted_pin = f" {pin2[:2]}-{pin2[2:]} "
            paired = unauth.pair(formatted_pin, "Liam's Linux Laptop")
            scoped_token = paired.get("token", "")
            client_id = paired.get("clientId", "")
            check("pair happy path returns scoped token + clientId + metadata",
                  paired.get("ok") is True and paired.get("version") == 1
                  and bool(_HEX64_RE.match(scoped_token))
                  and bool(_UUID4_RE.match(client_id))
                  and paired.get("agentId") == "unit-agent-id-9999", paired)

            # One-shot: reusing the same PIN fails with 403
            try:
                unauth.pair(pin2, "Second Try")
                check("one-shot reuse raises 403", False)
            except core.AgentError as exc:
                check("one-shot reuse raises 403", exc.code == 403, exc)

            # Minted scoped token works on /snapshot
            scoped_client = core.AgentClient("127.0.0.1", port, scoped_token)
            snap = scoped_client.snapshot()
            check("minted scoped token accepted on /snapshot",
                  snap.get("pcName") == "UnitBox", snap)

            # list_paired_devices reads store and omits tokenSha256
            devices = core.list_paired_devices(path=store_path)
            check("list_paired_devices returns 1 device without tokenSha256",
                  len(devices) == 1
                  and devices[0]["id"] == client_id
                  and devices[0]["label"] == "Liam's Linux Laptop"
                  and "tokenSha256" not in devices[0]
                  and scoped_token not in json.dumps(devices), devices)

            # POST /pair/revoke security checks on agent.py
            st_rel, js_rel = _raw_post(
                port, "/pair/revoke", json.dumps({"id": client_id}).encode(),
                headers={agent._RELAY_VIA_HDR: "1", "X-Pulse-Token": master},
            )
            check("POST /pair/revoke relay header -> 403 LAN-only",
                  st_rel == 403 and js_rel == {"ok": False, "error": "pairing is LAN-only"},
                  (st_rel, js_rel))

            st_unauth, js_unauth = _raw_post(
                port, "/pair/revoke", json.dumps({"id": client_id}).encode(),
                headers={"X-Pulse-Token": "wrong"},
            )
            check("POST /pair/revoke wrong token -> 401 ok:false",
                  st_unauth == 401 and js_unauth == {"ok": False, "error": "unauthorized"},
                  (st_unauth, js_unauth))

            st_bad_id, js_bad_id = _raw_post(
                port, "/pair/revoke", json.dumps({"id": ""}).encode(),
                headers={"X-Pulse-Token": master},
            )
            check("POST /pair/revoke empty id -> 400 invalid device id",
                  st_bad_id == 400 and js_bad_id == {"ok": False, "error": "invalid device id"},
                  (st_bad_id, js_bad_id))

            st_bad_json, js_bad_json = _raw_post(
                port, "/pair/revoke", b"[1, 2]",
                headers={"X-Pulse-Token": master},
            )
            check("POST /pair/revoke non-object JSON -> 400 ok:false",
                  st_bad_json == 400 and js_bad_json.get("ok") is False,
                  (st_bad_json, js_bad_json))

            # Non-loopback peer -> 403 loopback only (beats auth)
            orig_client_ip = agent.Handler._client_ip
            try:
                agent.Handler._client_ip = lambda self: "192.168.1.99"
                st_nl, js_nl = _raw_post(
                    port, "/pair/revoke", json.dumps({"id": client_id}).encode(),
                    headers={"X-Pulse-Token": master},
                )
                check("POST /pair/revoke non-loopback peer -> 403 loopback only",
                      st_nl == 403 and js_nl == {"ok": False, "error": "loopback only"},
                      (st_nl, js_nl))
            finally:
                agent.Handler._client_ip = orig_client_ip

            # Unknown device id returns False via revoke_paired_device
            check("revoke_paired_device unknown id -> False",
                  core.revoke_paired_device(
                      "00000000-0000-4000-8000-000000000000",
                      port=port, token=master, path=store_path,
                  ) is False)

            # Live revoke via revoke_paired_device makes running agent reject token immediately!
            revoked = core.revoke_paired_device(
                client_id, port=port, token=master, path=store_path
            )
            check("revoke_paired_device live -> True", revoked is True)
            check("list_paired_devices empty after revoke",
                  core.list_paired_devices(path=store_path) == [])

            try:
                scoped_client.snapshot()
                check("revoked token rejected immediately on /snapshot", False)
            except core.AgentError as exc:
                check("revoked token rejected immediately on /snapshot (401)",
                      exc.code == 401, exc)

            # Master token still works after revoking a paired device
            check("master token still works after revoke",
                  authed.snapshot().get("pcName") == "UnitBox")

            # Add another device directly to store, then stop server to verify offline fallback
            dev2_id, _ = store.add("Offline Device", "192.168.1.77")
            check("2nd device persisted before shutdown",
                  len(core.list_paired_devices(path=store_path)) == 1)
        finally:
            srv.shutdown()
            srv.server_close()

        # Agent is now stopped (port unreachable) -> revoke falls back to file update
        check("revoke_paired_device falls back to file when agent stopped",
              core.revoke_paired_device(
                  dev2_id, port=port, token=master, path=store_path, timeout=1.0
              ) is True)
        check("store file updated by offline fallback",
              core.list_paired_devices(path=store_path) == [])

        # File-only mode (path only, no port/token) works without touching live port 8770
        store2 = agent.PairedDevices(path=store_path)
        dev3_id, _ = store2.add("File-Only Device", "10.0.0.9")
        check("revoke_paired_device file-only mode -> True",
              core.revoke_paired_device(dev3_id, path=store_path) is True)
        check("revoke_paired_device file-only mode second time -> False",
              core.revoke_paired_device(dev3_id, path=store_path) is False)


def test_scan_lan_pairable_and_relay_passthrough():
    print("--- 4. scan_lan_pairable (modern, legacy 401/404, dedupe, relay passthrough) ---")
    # Spin up multiple lightweight HTTP fakes on distinct ephemeral ports and
    # map virtual LAN host IPs to those ports via a tiny AgentClient subclass.
    servers = []

    def make_fake(routes):
        class _H(BaseHTTPRequestHandler):
            def do_GET(self):
                status, body = routes.get(("GET", self.path), (404, {"error": "not found"}))
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or "0")
                if length:
                    self.rfile.read(length)
                status, body = routes.get(("POST", self.path), (404, {"error": "not found"}))
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, fmt, *args):
                pass

        s = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        servers.append(s)
        return s.server_address[1]

    try:
        # 1) Modern pairing-active host (also reachable on a second IP with same agentId!)
        p_active = make_fake({
            ("GET", "/pair/discover"): (200, {
                "ok": True, "version": 1, "pcName": "Gaming-PC",
                "agentId": "agent-dup-1", "pairing": True, "expiresIn": 95,
            }),
            ("POST", "/pair"): (200, {
                "ok": True, "version": 1,
                "token": "a" * 64, "clientId": "11111111-1111-4111-8111-111111111111",
                "pcName": "Gaming-PC", "agentId": "agent-dup-1",
                "relayUrl": "https://relay.coregauge.app",
                "deviceToken": "b" * 64,
            }),
        })
        # 2) Same agentId on another interface, reporting slightly lower expiresIn
        p_active_dup = make_fake({
            ("GET", "/pair/discover"): (200, {
                "ok": True, "version": 1, "pcName": "Gaming-PC",
                "agentId": "agent-dup-1", "pairing": True, "expiresIn": 90,
            }),
        })
        # 3) Modern idle host (pairing: False)
        p_idle = make_fake({
            ("GET", "/pair/discover"): (200, {
                "ok": True, "version": 1, "pcName": "Alpha-Box",
                "agentId": "agent-idle-2", "pairing": False, "expiresIn": 0,
            }),
        })
        # 4) Legacy host returning 401 on /pair/discover -> falls back to /health
        p_legacy_401 = make_fake({
            ("GET", "/pair/discover"): (401, {"error": "unauthorized"}),
            ("GET", "/health"): (200, {
                "ok": True, "version": 1, "pcName": "Old-401-PC", "agentId": "agent-old-401",
            }),
        })
        # 5) Legacy host returning 404 on /pair/discover -> falls back to /health (no agentId)
        p_legacy_404_a = make_fake({
            ("GET", "/pair/discover"): (404, {"error": "not found"}),
            ("GET", "/health"): (200, {"ok": True, "version": 1, "pcName": "Old-404-A"}),
        })
        # 6) Second legacy host also without agentId -> must NOT collapse with Old-404-A
        p_legacy_404_b = make_fake({
            ("GET", "/pair/discover"): (404, {"error": "not found"}),
            ("GET", "/health"): (200, {"ok": True, "version": 1, "pcName": "Old-404-B"}),
        })

        # Relay passthrough check on AgentClient.pair()
        relay_resp = core.AgentClient("127.0.0.1", p_active).pair("0482", "Phone")
        check("AgentClient.pair passes through relayUrl + deviceToken",
              relay_resp.get("relayUrl") == "https://relay.coregauge.app"
              and relay_resp.get("deviceToken") == "b" * 64, relay_resp)

        # Map virtual LAN hosts to local fake ports
        host_to_port = {
            "192.168.1.20": p_active_dup,
            "192.168.1.10": p_active,
            "192.168.1.30": p_idle,
            "192.168.1.40": p_legacy_401,
            "192.168.1.50": p_legacy_404_a,
            "192.168.1.51": p_legacy_404_b,
        }
        probed = []
        orig_cls = core.AgentClient

        class _MappedClient(orig_cls):
            def __init__(self, host, port, tok=None, timeout=5.0):
                probed.append(host)
                mapped_port = host_to_port.get(host, 1)  # port 1 -> connection refused
                super().__init__("127.0.0.1" if host in host_to_port else host,
                                 mapped_port, tok, timeout=timeout)

        core.AgentClient = _MappedClient
        try:
            results = core.scan_lan_pairable(
                port=8770,
                timeout=1.0,
                workers=8,
                hosts=[
                    "192.168.1.20",
                    "192.168.1.10",
                    "192.168.1.30",
                    "192.168.1.40",
                    "192.168.1.50",
                    "192.168.1.51",
                    "8.8.8.8",       # non-LAN: must be filtered before probing!
                    "example.com",   # non-LAN: must be filtered before probing!
                ],
            )
        finally:
            core.AgentClient = orig_cls

        check("non-LAN hosts never probed by scan_lan_pairable",
              "8.8.8.8" not in probed and "example.com" not in probed, probed)
        check("scan_lan_pairable returns 5 deduped hosts (6 hits -> 1 agentId deduped)",
              len(results) == 5, results)
        # First result should be the pairing-ready Gaming-PC (higher expiresIn=95 on .10)
        check("pairing-ready host sorted first and dedupe picked best entry",
              results[0]["pcName"] == "Gaming-PC"
              and results[0]["host"] == "192.168.1.10"
              and results[0]["pairing"] is True
              and results[0]["expiresIn"] == 95
              and results[0]["legacy"] is False, results[0] if results else None)

        by_name = {r["pcName"]: r for r in results}
        check("modern idle host detected with legacy=False, pairing=False",
              by_name["Alpha-Box"]["pairing"] is False
              and by_name["Alpha-Box"]["expiresIn"] == 0
              and by_name["Alpha-Box"]["legacy"] is False, by_name.get("Alpha-Box"))
        check("legacy 401 host falls back to /health with pairing=False, legacy=True",
              by_name["Old-401-PC"]["pairing"] is False
              and by_name["Old-401-PC"]["agentId"] == "agent-old-401"
              and by_name["Old-401-PC"]["legacy"] is True, by_name.get("Old-401-PC"))
        check("two legacy 404 hosts without agentId both kept",
              "Old-404-A" in by_name and "Old-404-B" in by_name
              and by_name["Old-404-A"]["legacy"] is True
              and by_name["Old-404-B"]["legacy"] is True, results)
    finally:
        for s in servers:
            s.shutdown()
            s.server_close()


def test_config_roundtrip_relay_fields():
    print("--- 5. config round-trip preserves relayUrl/deviceToken/agentId ---")
    with tempfile.TemporaryDirectory(prefix="pulse_cfg_unit_") as tmp:
        orig_dir = core.CONFIG_DIR
        orig_path = core.CONFIG_PATH
        try:
            core.CONFIG_DIR = tmp
            core.CONFIG_PATH = os.path.join(tmp, "config.json")
            cfg = core.load_config()
            cfg.update({
                "host": "192.168.1.10",
                "port": 8770,
                "token": "a" * 64,
                "relayUrl": "https://relay.coregauge.app",
                "deviceToken": "b" * 64,
                "agentId": "unit-agent-id",
            })
            core.save_config(cfg)
            loaded = core.load_config()
            check("load_config preserves relayUrl, deviceToken, agentId",
                  loaded["host"] == "192.168.1.10"
                  and loaded["token"] == "a" * 64
                  and loaded["relayUrl"] == "https://relay.coregauge.app"
                  and loaded["deviceToken"] == "b" * 64
                  and loaded["agentId"] == "unit-agent-id", loaded)
            mode = os.stat(core.CONFIG_PATH).st_mode & 0o777
            check("saved config.json has mode 0600", mode == 0o600, oct(mode))
        finally:
            core.CONFIG_DIR = orig_dir
            core.CONFIG_PATH = orig_path


def main():
    test_is_lan_host()
    test_normalize_code()
    test_agent_client_and_live_revoke()
    test_scan_lan_pairable_and_relay_passthrough()
    test_config_roundtrip_relay_fields()
    print(f"\n=== test_pair_client: {PASS} passed, {FAIL} failed ===")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
