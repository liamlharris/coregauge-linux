#!/usr/bin/env python3
"""Unit tests for gui/pulse_core.py LAN PIN pairing client/helpers and
agent.py loopback POST /pair/revoke.

Runs entirely in-process (ephemeral localhost ports, injected clocks, temp
paired_devices.json) with zero GTK imports and zero sleeps.
"""
import http.client
import ipaddress
import json
import os
import re
import socket
import sys
import tempfile
import threading
import types
import time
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
    print("--- 2. normalize_code & host-bound proof vector ---")
    check("plain 4 digits", core.normalize_code("0482") == "0482")
    check("spaces stripped", core.normalize_code(" 0 4 8 2 ") == "0482")
    check("hyphens stripped", core.normalize_code("04-82") == "0482")
    check("mixed whitespace + hyphens", core.normalize_code("\t0-4 \n 8-2") == "0482")
    for bad in (None, 482, 1234, "", "   ", "123", "12345", "12a4", "04_82",
                "\u0660\u0661\u0662\u0663", "\uff10\uff11\uff12\uff13"):
        check(f"normalize_code({bad!r}) is None", core.normalize_code(bad) is None)

    # Canonical cross-language PBKDF2-HMAC-SHA256 test vector
    expected_vec = "5370e76677509f3df70396271b01189999a9fee18c0e10dd6ea07748a04115b0"
    got_vec = core.compute_pairing_proof(
        "0482", "192.168.1.50", 8770, "0123456789abcdef0123456789abcdef"
    )
    check("canonical PBKDF2 proof vector matches", got_vec == expected_vec, got_vec)
    check("proof normalizes ::ffff: IPv4-mapped IP identically",
          core.compute_pairing_proof(
              "0482", "[::ffff:192.168.1.50]", 8770, "0123456789abcdef0123456789abcdef"
          ) == expected_vec)
    check("normalize_pair_ip strips brackets, zone, ::ffff:, lowercases IPv6",
          core.normalize_pair_ip("[FE80::1%eth0]") == "fe80::1"
          and core.normalize_pair_ip("::ffff:127.0.0.1") == "127.0.0.1"
          and core.normalize_pair_ip("[::1]") == "::1")
    check("PAIR_TIMEOUT defaults to 15.0s", core.PAIR_TIMEOUT == 15.0, core.PAIR_TIMEOUT)


def _start_inproc_agent(store_path, master_token="master-tok-unit", clock=None):
    """Launch a real agent.Handler server on an ephemeral loopback port."""
    clk = clock or FakeClock()
    store = agent.PairedDevices(path=store_path, flush_interval=60.0, clock=clk)
    session = agent.PairingSession(clock=clk)

    class _StubSampler:
        _pc_name = "UnitBox"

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

            # pair_discover now shows pairing=True + pairNonce, never leaks PIN
            disc1 = unauth.pair_discover()
            check("pair_discover active with pairNonce and without code",
                  disc1.get("pairing") is True and disc1.get("expiresIn") == 120
                  and isinstance(disc1.get("pairNonce"), str)
                  and len(disc1["pairNonce"]) == 32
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

            # pair_start resets cooldown and mints fresh PIN; test via hostname 'localhost'
            # to exercise resolve_lan_ip + proof derivation + expected_agent_id + /health + /snapshot
            started2 = authed.pair_start()
            pin2 = started2["code"]
            formatted_pin = f" {pin2[:2]}-{pin2[2:]} "
            localhost_client = core.AgentClient("localhost", port, "")
            paired = localhost_client.pair(
                formatted_pin, "Liam's Linux Laptop",
                expected_agent_id="unit-agent-id-9999",
            )
            scoped_token = paired.get("token", "")
            client_id = paired.get("clientId", "")
            check("pair happy path (resolved localhost + verified) returns scoped token + clientId + metadata",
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
    print("--- 4. scan_lan_pairable (dedupe by endpoint, duplicateAgentId, relay passthrough) ---")
    # Spin up multiple lightweight HTTP fakes on distinct ephemeral ports and
    # map virtual LAN host IPs to those ports via a tiny AgentClient subclass.
    servers = []

    def make_fake(routes):
        class _H(BaseHTTPRequestHandler):
            def do_GET(self):
                entry = routes.get(("GET", self.path), (404, {"error": "not found"}))
                status, body = entry(self) if callable(entry) else entry
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or "0")
                raw_in = self.rfile.read(length) if length else b"{}"
                entry = routes.get(("POST", self.path), (404, {"error": "not found"}))
                status, body = entry(self, raw_in) if callable(entry) else entry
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
        # 1) Modern pairing-active host (verifies host-bound PBKDF2 proof, no plaintext code)
        active_nonce = "0123456789abcdef0123456789abcdef"
        active_tok = "a" * 64
        received_pair_bodies = []

        def _active_pair(handler, raw_in):
            body = json.loads(raw_in.decode("utf-8"))
            received_pair_bodies.append(body)
            port_local = handler.server.server_address[1]
            want_proof = core.compute_pairing_proof("0482", "127.0.0.1", port_local, active_nonce)
            if "code" in body:
                return (400, {"ok": False, "error": "host-bound pairing proof required"})
            if body.get("nonce") != active_nonce or body.get("proof") != want_proof:
                return (401, {"ok": False, "error": "invalid pairing code", "remainingAttempts": 4})
            return (200, {
                "ok": True, "version": 1,
                "token": active_tok, "clientId": "11111111-1111-4111-8111-111111111111",
                "pcName": "Gaming-PC", "agentId": "agent-dup-1",
                "relayUrl": "https://relay.coregauge.app",
                "deviceToken": "b" * 64,
            })

        def _active_snapshot(handler):
            if handler.headers.get("X-Pulse-Token") != active_tok:
                return (401, {"error": "unauthorized"})
            return (200, {"pcName": "Gaming-PC"})

        p_active = make_fake({
            ("GET", "/pair/discover"): (200, {
                "ok": True, "version": 1, "pcName": "Gaming-PC",
                "agentId": "agent-dup-1", "pairing": True, "expiresIn": 95,
                "pairNonce": active_nonce,
            }),
            ("POST", "/pair"): _active_pair,
            ("GET", "/health"): (200, {
                "ok": True, "version": 1, "pcName": "Gaming-PC", "agentId": "agent-dup-1",
            }),
            ("GET", "/snapshot"): _active_snapshot,
        })
        # 2) Rogue / second IP claiming the SAME agentId (must NOT collapse with .10!)
        p_active_dup = make_fake({
            ("GET", "/pair/discover"): (200, {
                "ok": True, "version": 1, "pcName": "Gaming-PC",
                "agentId": "agent-dup-1", "pairing": True, "expiresIn": 120,
                "pairNonce": "fedcba9876543210fedcba9876543210",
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

        # Relay passthrough + no-plaintext-code check on AgentClient.pair()
        relay_resp = core.AgentClient("127.0.0.1", p_active).pair(
            "0482", "Phone", expected_agent_id="agent-dup-1"
        )
        check("AgentClient.pair sends proof+nonce (never plaintext code)",
              len(received_pair_bodies) == 1
              and "code" not in received_pair_bodies[0]
              and received_pair_bodies[0].get("nonce") == active_nonce
              and bool(_HEX64_RE.fullmatch(received_pair_bodies[0].get("proof", ""))),
              received_pair_bodies)
        check("AgentClient.pair passes through relayUrl + deviceToken",
              relay_resp.get("relayUrl") == "https://relay.coregauge.app"
              and relay_resp.get("deviceToken") == "b" * 64, relay_resp)

        # Map virtual LAN hosts to local fake ports
        host_to_port = {
            "192.168.1.20": p_active_dup,
            "192.168.1.10": p_active,
            "::ffff:192.168.1.10": p_active,  # same normalized IP as .10 -> MUST dedupe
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
                    "::ffff:192.168.1.10",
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
        check("scan_lan_pairable keeps distinct IPs with same agentId (6 unique endpoints, ::ffff: deduped)",
              len(results) == 6, results)

        dups = [r for r in results if r["agentId"] == "agent-dup-1"]
        check("both distinct IPs sharing agent-dup-1 are kept and flagged duplicateAgentId=True",
              len(dups) == 2
              and {r["host"] for r in dups} == {"192.168.1.10", "192.168.1.20"}
              and all(r.get("duplicateAgentId") is True for r in dups),
              dups)

        by_host = {r["host"]: r for r in results}
        check("modern idle host detected with legacy=False, pairing=False, duplicateAgentId=False",
              by_host["192.168.1.30"]["pairing"] is False
              and by_host["192.168.1.30"]["expiresIn"] == 0
              and by_host["192.168.1.30"]["legacy"] is False
              and by_host["192.168.1.30"]["duplicateAgentId"] is False,
              by_host.get("192.168.1.30"))
        check("legacy 401 host falls back to /health with legacy=True, duplicateAgentId=False",
              by_host["192.168.1.40"]["pairing"] is False
              and by_host["192.168.1.40"]["agentId"] == "agent-old-401"
              and by_host["192.168.1.40"]["legacy"] is True
              and by_host["192.168.1.40"]["duplicateAgentId"] is False,
              by_host.get("192.168.1.40"))
        check("two legacy 404 hosts without agentId both kept with duplicateAgentId=False",
              by_host["192.168.1.50"]["pcName"] == "Old-404-A"
              and by_host["192.168.1.51"]["pcName"] == "Old-404-B"
              and by_host["192.168.1.50"]["duplicateAgentId"] is False
              and by_host["192.168.1.51"]["duplicateAgentId"] is False, results)
    finally:
        for s in servers:
            s.shutdown()
            s.server_close()


def test_post_pair_verification_and_slow_timeout():
    print("--- 5. Post-pair verification (spoofing/forwarding) & 15s slow-PC timeout ---")
    servers = []

    def make_fake(routes):
        class _H(BaseHTTPRequestHandler):
            def do_GET(self):
                entry = routes.get(("GET", self.path), (404, {"error": "not found"}))
                status, body = entry(self) if callable(entry) else entry
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or "0")
                raw_in = self.rfile.read(length) if length else b"{}"
                entry = routes.get(("POST", self.path), (404, {"error": "not found"}))
                status, body = entry(self, raw_in) if callable(entry) else entry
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
        nonce = "abcdef0123456789abcdef0123456789"
        tok = "c" * 64

        # Case A: expected_agent_id mismatch on /pair/discover
        p_mismatch_disc = make_fake({
            ("GET", "/pair/discover"): (200, {
                "ok": True, "version": 1, "pcName": "Fake",
                "agentId": "rogue-id", "pairing": True, "expiresIn": 100,
                "pairNonce": nonce,
            }),
        })
        try:
            core.AgentClient("127.0.0.1", p_mismatch_disc).pair(
                "0482", "Laptop", expected_agent_id="real-id"
            )
            check("agentId mismatch on /pair/discover rejected", False)
        except core.AgentError as exc:
            check("agentId mismatch on /pair/discover rejected with 409",
                  exc.code == 409 and "mismatch" in exc.message.lower(), exc)

        # Case B: /pair returns different agentId than /pair/discover
        p_mismatch_pair = make_fake({
            ("GET", "/pair/discover"): (200, {
                "ok": True, "version": 1, "pcName": "Real",
                "agentId": "real-id", "pairing": True, "expiresIn": 100,
                "pairNonce": nonce,
            }),
            ("POST", "/pair"): (200, {
                "ok": True, "version": 1, "token": tok,
                "clientId": "11111111-1111-4111-8111-111111111111",
                "pcName": "Real", "agentId": "other-id",
            }),
        })
        try:
            core.AgentClient("127.0.0.1", p_mismatch_pair).pair(
                "0482", "Laptop", expected_agent_id="real-id"
            )
            check("agentId mismatch on POST /pair rejected", False)
        except core.AgentError as exc:
            check("agentId mismatch on POST /pair rejected with 409",
                  exc.code == 409 and "mismatch" in exc.message.lower(), exc)

        # Case C: /health returns different agentId
        p_mismatch_health = make_fake({
            ("GET", "/pair/discover"): (200, {
                "ok": True, "version": 1, "pcName": "Real",
                "agentId": "real-id", "pairing": True, "expiresIn": 100,
                "pairNonce": nonce,
            }),
            ("POST", "/pair"): (200, {
                "ok": True, "version": 1, "token": tok,
                "clientId": "11111111-1111-4111-8111-111111111111",
                "pcName": "Real", "agentId": "real-id",
            }),
            ("GET", "/health"): (200, {
                "ok": True, "version": 1, "pcName": "Real", "agentId": "health-rogue-id",
            }),
        })
        try:
            core.AgentClient("127.0.0.1", p_mismatch_health).pair(
                "0482", "Laptop", expected_agent_id="real-id"
            )
            check("agentId mismatch on /health rejected", False)
        except core.AgentError as exc:
            check("agentId mismatch on /health rejected with 409",
                  exc.code == 409 and "mismatch" in exc.message.lower(), exc)

        # Case D: /snapshot rejects minted token (401)
        p_bad_snap = make_fake({
            ("GET", "/pair/discover"): (200, {
                "ok": True, "version": 1, "pcName": "Real",
                "agentId": "real-id", "pairing": True, "expiresIn": 100,
                "pairNonce": nonce,
            }),
            ("POST", "/pair"): (200, {
                "ok": True, "version": 1, "token": tok,
                "clientId": "11111111-1111-4111-8111-111111111111",
                "pcName": "Real", "agentId": "real-id",
            }),
            ("GET", "/health"): (200, {
                "ok": True, "version": 1, "pcName": "Real", "agentId": "real-id",
            }),
            ("GET", "/snapshot"): (401, {"error": "unauthorized"}),
        })
        try:
            core.AgentClient("127.0.0.1", p_bad_snap).pair("0482", "Laptop")
            check("failed /snapshot verification rejects pairing", False)
        except core.AgentError as exc:
            check("failed /snapshot verification raises 401 and blocks save",
                  exc.code == 401 and "snapshot" in exc.message.lower(), exc)

        # Case E: Forwarding attack blocked — rogue forwards client proof to real agent
        # on another port; real agent rejects because proof is bound to (ip, port, nonce).
        with tempfile.TemporaryDirectory(prefix="pair_fwd_") as tmp:
            store_path = os.path.join(tmp, "paired_devices.json")
            srv_real, real_port, _, _, _ = _start_inproc_agent(
                store_path, master_token="real-master"
            )
            try:
                real_pin = core.AgentClient("127.0.0.1", real_port, "real-master").pair_start()["code"]
                real_disc = core.AgentClient("127.0.0.1", real_port).pair_discover()

                def _rogue_forward_pair(handler, raw_in):
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{real_port}/pair",
                        data=raw_in,
                        method="POST",
                        headers={"Content-Type": "application/json"},
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=5) as r:
                            return (r.status, json.loads(r.read().decode("utf-8")))
                    except urllib.error.HTTPError as e:
                        return (e.code, json.loads(e.read().decode("utf-8")))

                p_rogue = make_fake({
                    ("GET", "/pair/discover"): (200, real_disc),
                    ("POST", "/pair"): _rogue_forward_pair,
                })
                try:
                    core.AgentClient("127.0.0.1", p_rogue).pair(real_pin, "Victim")
                    check("forwarded proof to real agent rejected", False)
                except core.AgentError as exc:
                    check("forwarded proof rejected by real agent (401 bound to real port/ip)",
                          exc.code == 401, exc)
                check("real agent minted zero tokens to rogue forwarder",
                      core.list_paired_devices(path=store_path) == [])
            finally:
                srv_real.shutdown()
                srv_real.server_close()

        # Case F: Slow-PC POST /pair uses dedicated 15.0s timeout (not client.timeout=0.1s)
        seen_timeouts = []

        def _slow_pair(handler, raw_in):
            time.sleep(0.35)
            return (200, {
                "ok": True, "version": 1, "token": tok,
                "clientId": "11111111-1111-4111-8111-111111111111",
                "pcName": "SlowPC", "agentId": "slow-id",
            })

        p_slow = make_fake({
            ("GET", "/pair/discover"): (200, {
                "ok": True, "version": 1, "pcName": "SlowPC",
                "agentId": "slow-id", "pairing": True, "expiresIn": 100,
                "pairNonce": nonce,
            }),
            ("POST", "/pair"): _slow_pair,
            ("GET", "/health"): (200, {
                "ok": True, "version": 1, "pcName": "SlowPC", "agentId": "slow-id",
            }),
            ("GET", "/snapshot"): (200, {"pcName": "SlowPC"}),
        })

        class _SpyClient(core.AgentClient):
            def _request(self, method, path, body=None, auth=False, timeout=None, **kw):
                seen_timeouts.append((method, path, timeout))
                return super()._request(method, path, body=body, auth=auth, timeout=timeout, **kw)

        slow_res = _SpyClient("127.0.0.1", p_slow, timeout=0.1).pair("0482", "Laptop")
        check("slow POST /pair (>self.timeout) succeeds using dedicated 15.0s timeout",
              slow_res.get("ok") is True
              and ("POST", "/pair", 15.0) in seen_timeouts,
              (slow_res, seen_timeouts))
    finally:
        for s in servers:
            s.shutdown()
            s.server_close()


def test_config_roundtrip_relay_fields():
    print("--- 6. config round-trip preserves relayUrl/deviceToken/agentId ---")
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



def test_scan_regression_fixes():
    print("--- 4b. scan regression fixes (Tailscale peers, broad /health fallback, sort order) ---")
    # 1. parse_tailscale_peers: online CGNAT IPv4 only, skips Self / offline / IPv6 / non-CGNAT
    sample_ts = json.dumps({
        "Self": {"TailscaleIPs": ["100.101.130.84", "fd7a:115c:a1e0::1"], "Online": True},
        "Peer": {
            "p1": {"TailscaleIPs": ["100.66.162.125", "fd7a:115c:a1e0::2"], "Online": True},
            "p2": {"TailscaleIPs": ["100.95.218.66"], "Online": False},
            "p3": {"TailscaleIPs": ["100.73.204.84", "192.168.1.5", "8.8.8.8"], "Online": True},
            "p4": {"TailscaleIPs": ["100.66.162.125"]},  # duplicate + missing Online -> deduped
            "p5": {"TailscaleIPs": ["100.120.1.2"]},     # missing Online -> included
            "p6": "not-a-dict",
        },
    })
    ts_parsed = core.parse_tailscale_peers(sample_ts)
    check("parse_tailscale_peers keeps online CGNAT IPv4 peers only",
          ts_parsed == ["100.66.162.125", "100.73.204.84", "100.120.1.2"], ts_parsed)
    check("parse_tailscale_peers rejects malformed JSON and non-dicts",
          core.parse_tailscale_peers("{bad") == [] and core.parse_tailscale_peers("[]") == [])

    # This PC's own Tailscale address, as shown in Setup
    addrs = ("2: enp5s0    inet 192.168.1.20/24 brd 192.168.1.255 scope global enp5s0\n"
             "4: tailscale0    inet 100.101.1.2/32 scope global tailscale0\n")
    orig_run = core.subprocess.run
    try:
        core.subprocess.run = lambda *a, **k: types.SimpleNamespace(stdout=addrs, returncode=0)
        check("tailscale_ip finds the 100.64/10 address, lan_ip still the LAN one",
              core.tailscale_ip() == "100.101.1.2" and core.lan_ip() == "192.168.1.20",
              (core.tailscale_ip(), core.lan_ip()))
        addrs = addrs.splitlines()[0]
        check("tailscale_ip is empty without Tailscale", core.tailscale_ip() == "")
    finally:
        core.subprocess.run = orig_run

    # 2. _host_sort_key prefers RFC 1918 IPv4 < ::ffff: RFC 1918 < CGNAT < other IPv4 < IPv6 < hostname
    ordered = sorted(
        ["box.local", "fd7a::1", "127.0.0.1", "100.66.162.125", "::ffff:192.168.1.10", "192.168.1.10"],
        key=core._host_sort_key,
    )
    check("_host_sort_key orders RFC 1918 before CGNAT, loopback, IPv6, and .local",
          ordered == ["192.168.1.10", "::ffff:192.168.1.10", "100.66.162.125",
                      "127.0.0.1", "fd7a::1", "box.local"],
          ordered)

    # 3. Broad /health fallback matrix + targeted vs sweep timeout + Tailscale peer inclusion
    servers = []

    def make_raw_fake(routes):
        class _H(BaseHTTPRequestHandler):
            def do_GET(self):
                status, raw_body = routes.get(self.path, (404, b'{"error":"not found"}'))
                if isinstance(raw_body, dict):
                    raw_body = json.dumps(raw_body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw_body)))
                self.end_headers()
                self.wfile.write(raw_body)

            def log_message(self, fmt, *args):
                pass

        s = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        servers.append(s)
        return s.server_address[1]

    try:
        health_ok = lambda name, aid="": (200, {"ok": True, "version": 1, "pcName": name, "agentId": aid})
        host_to_port = {
            "192.168.1.60": make_raw_fake({"/pair/discover": (400, {"error": "bad"}), "/health": health_ok("H400")}),
            "192.168.1.61": make_raw_fake({"/pair/discover": (403, {"error": "forbidden"}), "/health": health_ok("H403")}),
            "192.168.1.62": make_raw_fake({"/pair/discover": (405, {"error": "method"}), "/health": health_ok("H405")}),
            "192.168.1.63": make_raw_fake({"/pair/discover": (500, {"error": "boom"}), "/health": health_ok("H500")}),
            "192.168.1.64": make_raw_fake({"/pair/discover": (501, {"error": "nope"}), "/health": health_ok("H501")}),
            "192.168.1.65": make_raw_fake({"/pair/discover": (200, {"ok": False}), "/health": health_ok("HOkFalse")}),
            "192.168.1.66": make_raw_fake({"/pair/discover": (200, b"{not-json"), "/health": health_ok("HBadJson")}),
            "192.168.1.67": make_raw_fake({"/pair/discover": (200, {"ok": True, "pcName": "OmitPair", "agentId": "aid-omit"})}),
            "192.168.1.68": make_raw_fake({"/pair/discover": (200, {"ok": True, "pcName": "SharedBox", "agentId": "aid-shared", "pairing": False})}),
            "100.66.162.125": make_raw_fake({"/pair/discover": (200, {"ok": True, "pcName": "SharedBox", "agentId": "aid-shared", "pairing": False})}),
            "100.73.204.84": make_raw_fake({"/health": health_ok("TsTimeout", "aid-ts-to")}),
        }
        timeout_hosts = {"100.73.204.84", "192.168.1.69"}
        health_calls = []
        seen_timeouts = {}
        orig_cls = core.AgentClient
        orig_ts = core.tailscale_peers

        class _RegClient(orig_cls):
            def __init__(self, host, port, tok=None, timeout=5.0):
                self._virtual_host = host
                seen_timeouts[host] = timeout
                mapped_port = host_to_port.get(host, 1)
                super().__init__("127.0.0.1" if host in host_to_port else host,
                                 mapped_port, tok, timeout=timeout)

            def pair_discover(self, timeout=None):
                if self._virtual_host in timeout_hosts:
                    raise core.AgentError(0, "timed out", "timed out")
                return super().pair_discover(timeout=timeout)

            def health(self):
                health_calls.append(self._virtual_host)
                if self._virtual_host == "192.168.1.69":
                    return {"ok": True, "pcName": "ShouldNotFallback", "agentId": ""}
                return super().health()

        core.AgentClient = _RegClient
        core.tailscale_peers = lambda timeout=2.0: ["100.66.162.125", "100.73.204.84"]
        try:
            # Explicit hosts fallback matrix + omitted pairing
            res = core.scan_lan_pairable(
                port=8770,
                timeout=0.5,
                workers=8,
                hosts=[
                    "192.168.1.60", "192.168.1.61", "192.168.1.62",
                    "192.168.1.63", "192.168.1.64", "192.168.1.65",
                    "192.168.1.66", "192.168.1.67",
                ],
            )
            by_h = {r["host"]: r for r in res}
            check("HTTP 400/403/405/500/501 and 200 ok:false / bad JSON all fall back to /health",
                  all(by_h.get(h, {}).get("legacy") is True for h in (
                      "192.168.1.60", "192.168.1.61", "192.168.1.62",
                      "192.168.1.63", "192.168.1.64", "192.168.1.65", "192.168.1.66",
                  )) and len(res) == 8,
                  res)
            check("200 ok:true with omitted pairing stays modern (legacy=False, pairing=False)",
                  by_h.get("192.168.1.67", {}).get("legacy") is False
                  and by_h.get("192.168.1.67", {}).get("pairing") is False
                  and by_h.get("192.168.1.67", {}).get("expiresIn") == 0,
                  by_h.get("192.168.1.67"))

            # Sweep nets + include_tailscale=True: sweep timeout does NOT fall back;
            # Tailscale timeout DOES fall back with TARGETED_SCAN_TIMEOUT;
            # RFC 1918 sorts before CGNAT for same pcName while duplicateAgentId=True is kept.
            health_calls.clear()
            seen_timeouts.clear()
            net = ipaddress.IPv4Network("192.168.1.68/30")  # hosts: .69 (timeout), .70 (dead)
            res_ts = core.scan_lan_pairable(
                port=8770,
                timeout=0.5,
                workers=8,
                nets=[net],
                extra_hosts=["192.168.1.68"],
                include_tailscale=True,
            )
            check("sweep timeout host does not trigger /health fallback",
                  "192.168.1.69" not in health_calls, health_calls)
            check("Tailscale peer uses targeted timeout and falls back to /health on timeout",
                  seen_timeouts.get("100.73.204.84", 0) >= core.TARGETED_SCAN_TIMEOUT
                  and any(r["host"] == "100.73.204.84" and r["legacy"] is True for r in res_ts),
                  (seen_timeouts, res_ts))
            shared = [r for r in res_ts if r["pcName"] == "SharedBox"]
            check("RFC 1918 sorts before CGNAT and both keep duplicateAgentId=True",
                  [r["host"] for r in shared] == ["192.168.1.68", "100.66.162.125"]
                  and all(r.get("duplicateAgentId") is True for r in shared),
                  shared)
        finally:
            core.AgentClient = orig_cls
            core.tailscale_peers = orig_ts
    finally:
        for s in servers:
            s.shutdown()
            s.server_close()


def main():
    test_is_lan_host()
    test_normalize_code()
    test_agent_client_and_live_revoke()
    test_scan_lan_pairable_and_relay_passthrough()
    test_scan_regression_fixes()
    test_post_pair_verification_and_slow_timeout()
    test_config_roundtrip_relay_fields()
    print(f"\n=== test_pair_client: {PASS} passed, {FAIL} failed ===")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
