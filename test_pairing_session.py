"""Unit tests for PairingSession and normalize_pairing_code in agent.py.

Imports agent directly with an injected monotonic clock so expiry and cooldown
paths run deterministically without sleeping. Redirects agent.LOG_PATH into a
temp directory so lockout audit logs never touch the live agent.log.
"""
import hmac
import http.client
import json
import os
import re
import shutil
import socket
import sys
import tempfile
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import agent

_tmpdir = tempfile.mkdtemp(prefix="pulse_pair_session_test_")
agent.LOG_PATH = os.path.join(_tmpdir, "test-agent.log")

PASS = 0


def check(name, cond):
    global PASS
    assert cond, f"FAIL: {name}"
    PASS += 1
    print(f"  ok: {name}")


class FakeClock:
    def __init__(self, now=1000.0):
        self.now = float(now)

    def monotonic(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


PIN_RE = re.compile(r"^[0-9]{4}$")

try:
    # 1. Code normalization rules
    check("normalize plain 4 digits", agent.normalize_pairing_code("0482") == "0482")
    check("normalize strips spaces/tabs/newlines/hyphens",
          agent.normalize_pairing_code(" 04-82 \t\n") == "0482")
    check("normalize strips multiple hyphens",
          agent.normalize_pairing_code("0-4-8-2") == "0482")
    check("normalize rejects too short", agent.normalize_pairing_code("123") is None)
    check("normalize rejects too long", agent.normalize_pairing_code("12345") is None)
    check("normalize rejects empty", agent.normalize_pairing_code("") is None)
    check("normalize rejects letters", agent.normalize_pairing_code("12ab") is None)
    check("normalize rejects Unicode digits",
          agent.normalize_pairing_code("\u0660\u0664\u0668\u0662") is None)
    check("normalize rejects int", agent.normalize_pairing_code(482) is None)
    check("normalize rejects None", agent.normalize_pairing_code(None) is None)
    check("normalize rejects bool", agent.normalize_pairing_code(True) is None)

    # 2. Default CSPRNG PIN generation via secrets (0000..9999, leading zeros kept)
    seen_pins = set()
    zero_clock = FakeClock(now=0.0)  # also tests 0.0 monotonic clock edge
    csprng_sess = agent.PairingSession(clock=zero_clock.monotonic)
    check("initial status is inactive",
          csprng_sess.status() == {"pairing": False, "expiresIn": 0})
    check("verify before start returns 403 pairing not active",
          csprng_sess.verify("0000") == (403, {"ok": False, "error": "pairing not active"}))
    check("verify bad format before start returns 400",
          csprng_sess.verify("nope") == (400, {"ok": False, "error": "invalid pairing code format"}))

    # Exercise secrets.randbelow including 0 -> "0000"
    real_randbelow = agent.secrets.randbelow
    rand_calls = []

    def spy_randbelow(n):
        rand_calls.append(n)
        if len(rand_calls) == 1:
            return 0
        if len(rand_calls) == 2:
            return 42
        return real_randbelow(n)

    agent.secrets.randbelow = spy_randbelow
    try:
        r0 = csprng_sess.start()
        check("randbelow called with 10000", rand_calls[0] == 10000)
        check("zero formats as 0000", r0 == {"code": "0000", "expiresIn": 120})
        r1 = csprng_sess.start()
        check("42 formats as 0042", r1 == {"code": "0042", "expiresIn": 120})
        for _ in range(50):
            res = csprng_sess.start()
            assert PIN_RE.match(res["code"]) and res["expiresIn"] == 120
            seen_pins.add(res["code"])
        check("CSPRNG generates varied 4-digit PINs", len(seen_pins) > 20)
    finally:
        agent.secrets.randbelow = real_randbelow

    # 3. Expiry and status() expiresIn clamping (1..120 else 0)
    clk = FakeClock(now=500.0)
    sess = agent.PairingSession(clock=clk.monotonic, pin_generator=lambda: "0482")
    started = sess.start()
    check("start returns code and expiresIn 120",
          started == {"code": "0482", "expiresIn": 120})
    st = sess.status()
    check("status at t+0 is pairing=True, expiresIn=120",
          st == {"pairing": True, "expiresIn": 120})
    check("status never contains code", "code" not in st)

    clk.advance(0.001)
    check("status at t+0.001 rounds up to 120",
          sess.status() == {"pairing": True, "expiresIn": 120})
    clk.advance(0.999)  # t+1.0
    check("status at t+1.0 is 119",
          sess.status() == {"pairing": True, "expiresIn": 119})
    clk.advance(118.001)  # t+119.001, remaining 0.999
    check("status at t+119.001 rounds up to 1",
          sess.status() == {"pairing": True, "expiresIn": 1})
    clk.advance(0.998)  # t+119.999, remaining 0.001
    check("status at t+119.999 stays 1 (in 1..120)",
          sess.status() == {"pairing": True, "expiresIn": 1})
    clk.advance(0.001)  # t+120.0, exact expiry
    check("status at t+120.0 is expired (pairing=False, expiresIn=0)",
          sess.status() == {"pairing": False, "expiresIn": 0})
    check("verify at expiry returns 403 pairing not active",
          sess.verify("0482") == (403, {"ok": False, "error": "pairing not active"}))

    # Direct verify at expiry (without calling status() first) clears PIN
    sess.start()
    clk.advance(120.0)
    check("direct verify at expiry returns 403",
          sess.verify("0482") == (403, {"ok": False, "error": "pairing not active"}))
    clk.advance(-10.0)  # even if clock moved backwards, PIN was cleared
    check("expired PIN stays cleared",
          sess.status() == {"pairing": False, "expiresIn": 0})

    # 4. One-shot consume + normalized match + constant-time bytes compare
    clk = FakeClock(now=2000.0)
    sess = agent.PairingSession(clock=clk.monotonic, pin_generator=lambda: "0482")
    sess.start()

    cmp_calls = []
    real_compare = hmac.compare_digest

    def spy_compare(a, b):
        cmp_calls.append((type(a), type(b), len(a), len(b)))
        return real_compare(a, b)

    agent.hmac.compare_digest = spy_compare
    try:
        res_ok = sess.verify(" 04-82 ")
        check("normalized matching PIN returns 200 ok", res_ok == (200, {"ok": True}))
        check("PIN compared via hmac.compare_digest on 4-byte ASCII",
              cmp_calls == [(bytes, bytes, 4, 4)])
    finally:
        agent.hmac.compare_digest = real_compare

    check("status immediately inactive after one-shot consume",
          sess.status() == {"pairing": False, "expiresIn": 0})
    check("second verify of same PIN returns 403 (one-shot)",
          sess.verify("0482") == (403, {"ok": False, "error": "pairing not active"}))

    # 5. Four wrong attempts -> 401 with remainingAttempts 4, 3, 2, 1;
    #    bad format does not burn an attempt; 5th right attempt still succeeds
    clk = FakeClock(now=3000.0)
    sess = agent.PairingSession(clock=clk.monotonic, pin_generator=lambda: "7391")
    sess.start()
    for idx, expected_rem in enumerate([4, 3, 2, 1], start=1):
        # Slip a malformed code before each attempt — must return 400 and burn 0
        check(f"malformed before attempt {idx} returns 400",
              sess.verify("12ab") == (400, {"ok": False, "error": "invalid pairing code format"}))
        res = sess.verify(f"000{idx}")
        check(f"wrong attempt {idx} -> 401 remainingAttempts={expected_rem}",
              res == (401, {
                  "ok": False,
                  "error": "invalid pairing code",
                  "remainingAttempts": expected_rem,
              }))
        check(f"PIN still active after wrong attempt {idx}",
              sess.status()["pairing"] is True)
    check("5th attempt with correct PIN succeeds",
          sess.verify("7391") == (200, {"ok": True}))
    check("PIN consumed after 5th-attempt success",
          sess.status() == {"pairing": False, "expiresIn": 0})

    # 6. Fifth wrong attempt clears PIN, starts 60 s cooldown -> 429 retryAfter 60;
    #    subsequent attempts during cooldown give 429 with ceil remaining;
    #    after cooldown expiry PIN stays inactive (403)
    clk = FakeClock(now=4000.0)
    sess = agent.PairingSession(clock=clk.monotonic, pin_generator=lambda: "5819")
    sess.start()
    for i, rem in enumerate([4, 3, 2, 1], start=1):
        r = sess.verify(f"900{i}", client_ip="192.168.1.45")
        check(f"lockout prep wrong #{i} -> 401 rem={rem}",
              r == (401, {"ok": False, "error": "invalid pairing code", "remainingAttempts": rem}))

    r5 = sess.verify("9005", client_ip="192.168.1.45")
    check("5th wrong attempt -> 429 retryAfter 60",
          r5 == (429, {"ok": False, "error": "too many attempts", "retryAfter": 60}))
    check("5th wrong attempt clears PIN (status inactive)",
          sess.status() == {"pairing": False, "expiresIn": 0})

    # During cooldown: even old PIN or any valid 4-digit code gets 429; bad format gets 400
    check("bad format during cooldown still returns 400",
          sess.verify("xyz") == (400, {"ok": False, "error": "invalid pairing code format"}))
    clk.advance(0.1)  # 59.9s left -> ceil = 60
    check("cooldown at +0.1s gives retryAfter 60",
          sess.verify("5819") == (429, {"ok": False, "error": "too many attempts", "retryAfter": 60}))
    clk.advance(0.9)  # +1.0s, 59.0s left -> 59
    check("cooldown at +1.0s gives retryAfter 59",
          sess.verify("5819") == (429, {"ok": False, "error": "too many attempts", "retryAfter": 59}))
    clk.advance(29.5)  # +30.5s, 29.5s left -> ceil = 30
    check("cooldown at +30.5s gives retryAfter 30",
          sess.verify("0000") == (429, {"ok": False, "error": "too many attempts", "retryAfter": 30}))
    clk.advance(29.4)  # +59.9s, 0.1s left -> ceil = 1
    check("cooldown at +59.9s gives retryAfter 1",
          sess.verify("0000") == (429, {"ok": False, "error": "too many attempts", "retryAfter": 1}))
    check("status still inactive during cooldown",
          sess.status() == {"pairing": False, "expiresIn": 0})

    # At cooldown expiry (+60.0s): no longer 429; PIN remains cleared -> 403
    clk.advance(0.1)  # +60.0s
    check("after cooldown expiry, status is inactive",
          sess.status() == {"pairing": False, "expiresIn": 0})
    check("after cooldown expiry, old PIN returns 403 (not 429)",
          sess.verify("5819") == (403, {"ok": False, "error": "pairing not active"}))

    # Audit log recorded lockout with IP and NEVER leaked PIN or attempted codes
    log_text = open(agent.LOG_PATH, "r", encoding="utf-8").read()
    check("audit log records PAIR LOCKOUT with client IP",
          "AUDIT PAIR LOCKOUT" in log_text and "192.168.1.45" in log_text)
    check("audit log never contains active PIN or attempted codes",
          "5819" not in log_text and "9005" not in log_text and "0482" not in log_text)

    # 7. start() resets failedAttempts and clears active cooldown
    clk = FakeClock(now=5000.0)
    pins = iter(["1111", "2222", "3333"])
    sess = agent.PairingSession(clock=clk.monotonic, pin_generator=lambda: next(pins))
    sess.start()  # 1111
    for _ in range(3):
        sess.verify("9999")
    # Rotate before lockout -> resets failedAttempts to 0 and timer to 120
    clk.advance(50.0)
    r_rot = sess.start()  # 2222
    check("start() rotates PIN and resets timer to 120",
          r_rot == {"code": "2222", "expiresIn": 120}
          and sess.status() == {"pairing": True, "expiresIn": 120})
    check("old PIN no longer matches after rotation",
          sess.verify("1111") == (401, {
              "ok": False,
              "error": "invalid pairing code",
              "remainingAttempts": 4,
          }))
    # Trigger lockout on 2222 (4 more wrong tries)
    for _ in range(3):
        sess.verify("0000")
    check("lockout triggered on rotated PIN",
          sess.verify("0000")[0] == 429)
    # Now call start() DURING active cooldown
    clk.advance(10.0)
    r_reset = sess.start()  # 3333
    check("start() during cooldown clears cooldown and starts fresh session",
          r_reset == {"code": "3333", "expiresIn": 120}
          and sess.status() == {"pairing": True, "expiresIn": 120})
    check("wrong try after cooldown-clearing start() has full 4 remainingAttempts",
          sess.verify("0000") == (401, {
              "ok": False,
              "error": "invalid pairing code",
              "remainingAttempts": 4,
          }))
    check("new PIN succeeds after cooldown-clearing start()",
          sess.verify("3333") == (200, {"ok": True}))

    # 8. Concurrency: simultaneous verify() of the right PIN only succeeds once
    clk = FakeClock(now=6000.0)
    conc_sess = agent.PairingSession(clock=clk.monotonic, pin_generator=lambda: "4242")
    conc_sess.start()
    barrier = threading.Barrier(12)
    results = []
    res_lock = threading.Lock()

    def race_worker():
        barrier.wait()
        r = conc_sess.verify("4242")
        with res_lock:
            results.append(r)

    threads = [threading.Thread(target=race_worker) for _ in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    ok_count = sum(1 for st_code, _ in results if st_code == 200)
    inactive_count = sum(1 for st_code, _ in results if st_code == 403)
    check("concurrent verify: exactly 1 succeeds (one-shot)", ok_count == 1)
    check("concurrent verify: all other 11 get 403", inactive_count == 11)

    # 9. HTTP GET /pair/discover on in-process CoreGaugeServer + Handler:
    #    unauthenticated, no PIN leak, no note_activity(), relay 403, framing first
    d_clk = FakeClock(now=7000.0)
    d_sess = agent.PairingSession(clock=d_clk.monotonic, pin_generator=lambda: "8642")

    class _DiscoverStubSampler:
        def __init__(self):
            self._pc_name = "DiscoverBox"
            self.snapshot = {"ok": True, "pcName": "DiscoverBox", "processes": []}
            self.activity_calls = 0
            self.collect_calls = 0

        def _is_live(self):
            return False

        def note_activity(self):
            self.activity_calls += 1

        def snapshot_age(self):
            return 60.0

        def collect_now(self):
            self.collect_calls += 1

    class _StubHistory:
        agent_id = "history-agent-id-1234"
        enabled = False

    d_sampler = _DiscoverStubSampler()
    srv = agent.CoreGaugeServer(("127.0.0.1", 0), agent.Handler)
    srv.config = {
        "token": "discover-master-token",
        "webViewer": False,
        "processListCap": 100,
    }
    srv.sampler = d_sampler
    srv.pairing_session = d_sess
    srv.agent_id = "a1b2c3d4e5f6g7h8"
    srv.history = _StubHistory()
    srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
    srv_thread.start()
    d_host, d_port = srv.server_address

    def d_req(path, headers=None):
        conn = http.client.HTTPConnection(d_host, d_port, timeout=5)
        try:
            conn.request("GET", path, headers=headers or {})
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, json.loads(raw), raw
        finally:
            conn.close()

    def d_raw(raw_bytes):
        s = socket.create_connection((d_host, d_port), timeout=5)
        try:
            s.sendall(raw_bytes)
            s.settimeout(3.0)
            out = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                out += chunk
            return out
        finally:
            s.close()

    try:
        # Inactive discover (no token required)
        st, js, raw = d_req("/pair/discover")
        check("discover inactive returns 200 without auth", st == 200)
        check("discover inactive exact payload",
              js == {
                  "ok": True,
                  "version": 1,
                  "pcName": "DiscoverBox",
                  "agentId": "a1b2c3d4e5f6g7h8",
                  "pairing": False,
                  "expiresIn": 0,
              })
        check("discover inactive does not contain code", "code" not in js)

        # Invalid token still succeeds (before auth check, no 401)
        st, js, _ = d_req("/pair/discover", {"X-Pulse-Token": "totally-wrong"})
        check("discover with wrong token still returns 200", st == 200 and js["ok"] is True)

        # Query string ignored like /health
        st, js, _ = d_req("/pair/discover?probe=1")
        check("discover with query string returns 200", st == 200 and js["pairing"] is False)

        # Active PIN: pairing=True, expiresIn ticks down, PIN NEVER leaked
        d_sess.start()
        st, js, raw = d_req("/pair/discover")
        check("discover active returns pairing=True, expiresIn=120",
              st == 200 and js == {
                  "ok": True,
                  "version": 1,
                  "pcName": "DiscoverBox",
                  "agentId": "a1b2c3d4e5f6g7h8",
                  "pairing": True,
                  "expiresIn": 120,
              })
        check("discover active never leaks PIN or code key",
              "code" not in js and "8642" not in raw)

        d_clk.advance(6.2)  # 113.8s left -> ceil = 114
        st, js, raw = d_req("/pair/discover")
        check("discover active expiresIn=114 after 6.2s",
              st == 200 and js["pairing"] is True and js["expiresIn"] == 114
              and "8642" not in raw)

        # Relay-via header -> 403 LAN-only (even while PIN active)
        st, js, raw = d_req("/pair/discover", {agent._RELAY_VIA_HDR: "1"})
        check("discover via relay returns 403 LAN-only",
              st == 403 and js == {"ok": False, "error": "pairing is LAN-only"}
              and "8642" not in raw)
        st, js, _ = d_req("/pair/discover", {"x-coregauge-via-relay": "1"})
        check("discover via lowercase relay header returns 403",
              st == 403 and js == {"ok": False, "error": "pairing is LAN-only"})

        # Expired PIN -> pairing=False, expiresIn=0
        d_clk.advance(113.8)  # t+120.0
        st, js, _ = d_req("/pair/discover")
        check("discover after expiry returns pairing=False, expiresIn=0",
              st == 200 and js["pairing"] is False and js["expiresIn"] == 0)

        # Consumed PIN -> pairing=False, expiresIn=0
        d_sess.start()
        check("discover active before consume", d_req("/pair/discover")[1]["pairing"] is True)
        d_sess.verify("8642")
        st, js, _ = d_req("/pair/discover")
        check("discover after consume returns pairing=False, expiresIn=0",
              st == 200 and js["pairing"] is False and js["expiresIn"] == 0)

        # Lockout -> pairing=False, expiresIn=0
        d_sess.start()
        for _ in range(5):
            d_sess.verify("0000")
        st, js, _ = d_req("/pair/discover")
        check("discover during cooldown returns pairing=False, expiresIn=0",
              st == 200 and js["pairing"] is False and js["expiresIn"] == 0)

        # Fallback to server.history.agent_id when server.agent_id is absent
        srv.agent_id = None
        st, js, _ = d_req("/pair/discover")
        check("discover falls back to history.agent_id",
              st == 200 and js["agentId"] == "history-agent-id-1234")
        srv.agent_id = "a1b2c3d4e5f6g7h8"

        # Framing checks run BEFORE relay guard and route
        te_resp = d_raw(
            b"GET /pair/discover HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"X-CoreGauge-Via-Relay: 1\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
        )
        te_head, _, te_body = te_resp.partition(b"\r\n\r\n")
        check("discover bad Transfer-Encoding beats relay guard -> 400 + ok:false",
              b" 400 " in te_head.split(b"\r\n", 1)[0]
              and json.loads(te_body) == {
                  "ok": False, "error": "transfer-encoding not supported"})

        cl_resp = d_raw(
            b"GET /pair/discover HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Length: nope\r\n\r\n"
        )
        cl_head, _, cl_body = cl_resp.partition(b"\r\n\r\n")
        check("discover bad Content-Length -> 400 + ok:false",
              b" 400 " in cl_head.split(b"\r\n", 1)[0]
              and json.loads(cl_body) == {
                  "ok": False, "error": "invalid content-length"})

        # Non-zero Content-Length on GET /pair/discover closes connection (no desync)
        nz_resp = d_raw(
            b"GET /pair/discover HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Length: 5\r\n\r\nhello"
        )
        nz_head, _, nz_body = nz_resp.partition(b"\r\n\r\n")
        check("discover nonzero Content-Length -> 200 and closes cleanly",
              b" 200 " in nz_head.split(b"\r\n", 1)[0]
              and json.loads(nz_body)["ok"] is True)

        # Non-/pair route framing error shape stays unchanged
        h_te = d_raw(
            b"GET /health HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
        )
        _, _, h_te_body = h_te.partition(b"\r\n\r\n")
        check("/health bad Transfer-Encoding keeps legacy error shape",
              json.loads(h_te_body) == {"error": "transfer-encoding not supported"})

        # Idle discipline: none of the /pair/discover calls woke the sampler
        check("discover never called sampler.note_activity()",
              d_sampler.activity_calls == 0)
        check("discover never called sampler.collect_now()",
              d_sampler.collect_calls == 0)
        # Sanity: /snapshot DOES call note_activity()
        st_snap, _, _ = d_req("/snapshot", {"X-Pulse-Token": "discover-master-token"})
        check("sanity: /snapshot wakes sampler via note_activity()",
              st_snap == 200 and d_sampler.activity_calls == 1)

        # 10. normalize_pairing_label unit checks
        check("label None -> Paired Device",
              agent.normalize_pairing_label(None) == "Paired Device")
        check("label empty -> Paired Device",
              agent.normalize_pairing_label("") == "Paired Device")
        check("label only whitespace/controls -> Paired Device",
              agent.normalize_pairing_label("  \t\r\n\x00\x1b\x7f  ") == "Paired Device")
        check("label trims and strips C0/DEL/C1 controls",
              agent.normalize_pairing_label("  Liam's\x00 iPhone\n\r\t\x1b\x7f\x85  ")
              == "Liam's iPhone")
        check("label clamps to 64 chars after leading trim",
              agent.normalize_pairing_label("   " + "A" * 80 + "   ") == "A" * 64)
        check("label rejects int/bool/list/dict",
              agent.normalize_pairing_label(123) is None
              and agent.normalize_pairing_label(True) is None
              and agent.normalize_pairing_label([]) is None
              and agent.normalize_pairing_label({}) is None)

        # 11. HTTP POST /pair on the in-process server
        pair_store_path = os.path.join(_tmpdir, "post_pair_devices.json")
        pair_store = agent.PairedDevices(path=pair_store_path)
        srv.paired_devices = pair_store
        p_clk = FakeClock(now=9000.0)
        p_pins = iter(["0482", "1357", "2468", "3579", "4680", "5791", "6802", "7913"])
        p_sess = agent.PairingSession(clock=p_clk.monotonic, pin_generator=lambda: next(p_pins))
        srv.pairing_session = p_sess
        HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
        UUID4_RE = re.compile(
            r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
        )

        def p_req(body_obj=None, headers=None, raw_body=None, path="/pair"):
            conn = http.client.HTTPConnection(d_host, d_port, timeout=5)
            try:
                hdrs = {"Content-Type": "application/json"}
                if headers:
                    hdrs.update(headers)
                if raw_body is not None:
                    data = raw_body
                elif body_obj is None:
                    data = b""
                else:
                    data = json.dumps(body_obj).encode("utf-8")
                conn.request("POST", path, body=data, headers=hdrs)
                resp = conn.getresponse()
                raw = resp.read().decode("utf-8", "replace")
                return resp.status, json.loads(raw), raw
            finally:
                conn.close()

        # 11a. Framing + JSON-object checks beat relay guard and carry ok:false
        p_te = d_raw(
            b"POST /pair HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"X-CoreGauge-Via-Relay: 1\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
        )
        p_te_h, _, p_te_b = p_te.partition(b"\r\n\r\n")
        check("POST /pair TE chunked beats relay -> 400 ok:false",
              b" 400 " in p_te_h.split(b"\r\n", 1)[0]
              and json.loads(p_te_b) == {"ok": False, "error": "transfer-encoding not supported"})

        p_cl = d_raw(
            b"POST /pair HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"X-CoreGauge-Via-Relay: 1\r\n"
            b"Content-Length: nope\r\n\r\n"
        )
        p_cl_h, _, p_cl_b = p_cl.partition(b"\r\n\r\n")
        check("POST /pair bad Content-Length -> 400 ok:false",
              b" 400 " in p_cl_h.split(b"\r\n", 1)[0]
              and json.loads(p_cl_b) == {"ok": False, "error": "invalid content-length"})

        p_big = d_raw(
            b"POST /pair HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"X-CoreGauge-Via-Relay: 1\r\n"
            b"Content-Length: 70000\r\n\r\n"
        )
        p_big_h, _, p_big_b = p_big.partition(b"\r\n\r\n")
        check("POST /pair >64KB -> 413 ok:false",
              b" 413 " in p_big_h.split(b"\r\n", 1)[0]
              and json.loads(p_big_b) == {"ok": False, "error": "body too large"})

        st, js, _ = p_req(raw_body=b"{not json", headers={agent._RELAY_VIA_HDR: "1"})
        check("POST /pair malformed JSON beats relay -> 400 ok:false",
              st == 400 and js == {"ok": False, "error": "malformed JSON"})

        for non_obj in [b"[1,2]", b'"hello"', b"123", b"null", b"true"]:
            st, js, _ = p_req(raw_body=non_obj, headers={agent._RELAY_VIA_HDR: "1"})
            check(f"POST /pair non-object {non_obj!r} beats relay -> 400 ok:false",
                  st == 400 and js == {"ok": False, "error": "body must be a JSON object"})

        # Non-/pair POST keeps legacy framing error shape (no ok:false)
        st_leg, js_leg, _ = p_req(
            raw_body=b"{not json",
            headers={"X-Pulse-Token": "discover-master-token"},
            path="/processes/kill",
        )
        check("legacy POST malformed JSON keeps legacy shape",
              st_leg == 400 and js_leg == {"error": "malformed JSON"})

        # 11b. Relay guard beats code format / label / cooldown / inactive
        st, js, _ = p_req({"code": "bad", "label": 999}, headers={agent._RELAY_VIA_HDR: "1"})
        check("POST /pair relay header beats bad format -> 403 LAN-only",
              st == 403 and js == {"ok": False, "error": "pairing is LAN-only"})
        st, js, _ = p_req(raw_body=b"", headers={"x-coregauge-via-relay": "1"})
        check("POST /pair empty body + lowercase relay header -> 403 LAN-only",
              st == 403 and js == {"ok": False, "error": "pairing is LAN-only"})

        # 11c. Inactive / bad format / non-string label order
        st, js, _ = p_req(raw_body=b"")
        check("POST /pair empty body -> 400 invalid pairing code format",
              st == 400 and js == {"ok": False, "error": "invalid pairing code format"})
        st, js, _ = p_req({"code": "0482"})
        check("POST /pair when inactive -> 403 pairing not active",
              st == 403 and js == {"ok": False, "error": "pairing not active"})
        st, js, _ = p_req({"code": "0482", "label": 42})
        check("POST /pair non-string label beats inactive -> 400",
              st == 400 and js == {"ok": False, "error": "invalid pairing code format"})

        # 11d. Wrong codes -> 401 remainingAttempts 4..1, 5th -> 429 retryAfter 60,
        #      bad code/label during cooldown still 400, valid code during cooldown -> 429
        p_sess.start()  # 0482
        for idx, rem in enumerate([4, 3, 2, 1], start=1):
            st_bad, js_bad, _ = p_req({"code": "0482", "label": ["bad"]})
            check(f"non-string label before try #{idx} -> 400 (no attempt burned)",
                  st_bad == 400 and js_bad == {"ok": False, "error": "invalid pairing code format"})
            st, js, _ = p_req({"code": f"900{idx}"})
            check(f"POST /pair wrong #{idx} -> 401 remainingAttempts={rem}",
                  st == 401 and js == {
                      "ok": False,
                      "error": "invalid pairing code",
                      "remainingAttempts": rem,
                  })
        st5, js5, _ = p_req({"code": "9005"})
        check("POST /pair 5th wrong -> 429 retryAfter 60",
              st5 == 429 and js5 == {
                  "ok": False, "error": "too many attempts", "retryAfter": 60})
        st_cd_fmt, js_cd_fmt, _ = p_req({"code": "0482", "label": 123})
        check("POST /pair non-string label beats cooldown -> 400",
              st_cd_fmt == 400 and js_cd_fmt == {"ok": False, "error": "invalid pairing code format"})
        p_clk.advance(10.2)  # 49.8s left -> ceil 50
        st_cd, js_cd, _ = p_req({"code": "0482"})
        check("POST /pair during cooldown beats inactive -> 429 retryAfter 50",
              st_cd == 429 and js_cd == {
                  "ok": False, "error": "too many attempts", "retryAfter": 50})
        p_clk.advance(50.0)  # cooldown over; PIN still cleared
        st_post_cd, js_post_cd, _ = p_req({"code": "0482"})
        check("POST /pair after cooldown -> 403 pairing not active",
              st_post_cd == 403 and js_post_cd == {"ok": False, "error": "pairing not active"})

        # 11e. Happy path: normalized PIN, trimmed/stripped/clamped label,
        #      works without auth (even with bogus X-Pulse-Token), stores SHA-256 only,
        #      minted token authenticates /snapshot, one-shot consume, audit logged without secret
        p_sess.start()  # 1357
        noisy_label = "  \x00Liam's\n\r\t iPhone\x1b " + ("x" * 70)
        expected_label = ("Liam's iPhone " + ("x" * 70))[:64]
        act_before = d_sampler.activity_calls
        st, js, raw = p_req(
            {"code": " 13-57 ", "label": noisy_label},
            headers={"X-Pulse-Token": "wrong-token-ignored"},
        )
        check("POST /pair match returns 200", st == 200)
        check("POST /pair match exact fields (no relay)",
              set(js.keys()) == {"ok", "version", "token", "clientId", "pcName", "agentId"}
              and js["ok"] is True
              and js["version"] == 1
              and bool(HEX64_RE.match(js["token"]))
              and bool(UUID4_RE.match(js["clientId"]))
              and js["pcName"] == "DiscoverBox"
              and js["agentId"] == "a1b2c3d4e5f6g7h8")
        check("POST /pair does not wake sampler", d_sampler.activity_calls == act_before)

        # Stored in paired_devices.json (0600, hash-only, normalized label + IP)
        raw_store = open(pair_store_path, "r", encoding="utf-8").read()
        check("paired_devices.json mode is 0600",
              (os.stat(pair_store_path).st_mode & 0o777) == 0o600)
        check("paired_devices.json never contains plaintext token",
              js["token"] not in raw_store)
        devs = pair_store.list()
        check("paired_devices stores clientId, normalized label and peer IP",
              len(devs) == 1
              and devs[0]["id"] == js["clientId"]
              and devs[0]["label"] == expected_label
              and devs[0]["ip"] == "127.0.0.1")

        # Minted token immediately authenticates /snapshot
        st_snap2, _, _ = d_req("/snapshot", {"X-Pulse-Token": js["token"]})
        check("minted token authenticates GET /snapshot", st_snap2 == 200)

        # One-shot: reusing the same PIN fails with 403
        st_reuse, js_reuse, _ = p_req({"code": "1357"})
        check("POST /pair one-shot reuse -> 403 pairing not active",
              st_reuse == 403 and js_reuse == {"ok": False, "error": "pairing not active"})

        # Audit log recorded clientId, label, ip; NEVER token or code
        log_after = open(agent.LOG_PATH, "r", encoding="utf-8").read()
        check("audit log records AUDIT PAIR with clientId, label and IP",
              "AUDIT PAIR ok:" in log_after
              and js["clientId"] in log_after
              and expected_label in log_after
              and "127.0.0.1" in log_after)
        check("audit log NEVER contains minted token or PIN",
              js["token"] not in log_after and "1357" not in log_after)

        # Default label when omitted, empty, or null
        p_sess.start()  # 2468
        st_def, js_def, _ = p_req({"code": "2468"})
        check("omitted label defaults to Paired Device",
              st_def == 200 and pair_store.list()[-1]["label"] == "Paired Device")

        p_sess.start()  # 3579
        st_null, js_null, _ = p_req({"code": "3579", "label": None})
        check("null label defaults to Paired Device",
              st_null == 200 and pair_store.list()[-1]["label"] == "Paired Device")

        # 11f. Inline relay_mint_device_token behavior
        real_relay_secret_path = agent.RELAY_SECRET_PATH
        real_relay_mint = agent.relay_mint_device_token
        mint_calls = []

        try:
            # Case 1: relayEnabled=True, NOT registered (no relay_secret.json) -> skip mint
            agent.RELAY_SECRET_PATH = os.path.join(_tmpdir, "no_relay_secret.json")
            srv.config["relayEnabled"] = True
            srv.config["relayUrl"] = "https://relay.example.test"

            def spy_mint_ok(cfg, label="iPhone", timeout=10):
                mint_calls.append((cfg.get("relayUrl"), label, timeout))
                return 201, {
                    "relayUrl": cfg["relayUrl"],
                    "agentId": "a1b2c3d4e5f6g7h8",
                    "deviceToken": "d" * 64,
                    "deviceTokenId": 77,
                }

            agent.relay_mint_device_token = spy_mint_ok
            p_sess.start()  # 4680
            st_unreg, js_unreg, _ = p_req({"code": "4680", "label": "UnregPhone"})
            check("relayEnabled but unregistered: 200 without relay fields, mint not called",
                  st_unreg == 200 and "relayUrl" not in js_unreg
                  and "deviceToken" not in js_unreg and mint_calls == [])

            # Case 2: relayEnabled=True and registered -> mint called with ~3s timeout,
            #         adds relayUrl + deviceToken, omits deviceTokenId, never logs deviceToken
            sec_path = os.path.join(_tmpdir, "relay_secret.json")
            with open(sec_path, "w", encoding="utf-8") as f:
                json.dump({"agentSecret": "s" * 64}, f)
            agent.RELAY_SECRET_PATH = sec_path

            p_sess.start()  # 5791
            st_rel, js_rel, _ = p_req({"code": "5791", "label": "RelayPhone"})
            check("relayEnabled + registered: 200 includes relayUrl + deviceToken only",
                  st_rel == 200
                  and js_rel.get("relayUrl") == "https://relay.example.test"
                  and js_rel.get("deviceToken") == "d" * 64
                  and "deviceTokenId" not in js_rel)
            check("relay mint called with label and 3.0s timeout",
                  mint_calls == [("https://relay.example.test", "RelayPhone", 3.0)])
            log_rel = open(agent.LOG_PATH, "r", encoding="utf-8").read()
            check("audit log never contains relay deviceToken or PIN",
                  ("d" * 64) not in log_rel and "5791" not in log_rel)

            # Case 3: relay mint failure (503/502 or exception) is non-fatal
            def spy_mint_fail(cfg, label="iPhone", timeout=10):
                return 503, {"error": "relay unreachable (TimeoutError)"}

            agent.relay_mint_device_token = spy_mint_fail
            p_sess.start()  # 6802
            st_rf, js_rf, _ = p_req({"code": "6802", "label": "TimeoutPhone"})
            check("relay mint 503 is non-fatal: 200 without relayUrl/deviceToken",
                  st_rf == 200 and js_rf["ok"] is True
                  and "relayUrl" not in js_rf and "deviceToken" not in js_rf)

            def spy_mint_boom(cfg, label="iPhone", timeout=10):
                raise RuntimeError("boom")

            agent.relay_mint_device_token = spy_mint_boom
            p_sess.start()  # 7913
            st_rb, js_rb, _ = p_req({"code": "7913", "label": "BoomPhone"})
            check("relay mint exception is non-fatal: 200 without relayUrl/deviceToken",
                  st_rb == 200 and js_rb["ok"] is True
                  and "relayUrl" not in js_rb and "deviceToken" not in js_rb)

            # Case 4: relayEnabled=False even with secret file -> mint not called
            mint_calls.clear()
            agent.relay_mint_device_token = spy_mint_ok
            srv.config["relayEnabled"] = False
            p_sess2 = agent.PairingSession(clock=p_clk.monotonic, pin_generator=lambda: "9191")
            srv.pairing_session = p_sess2
            p_sess2.start()
            st_off, js_off, _ = p_req({"code": "9191", "label": "LanOnlyPhone"})
            check("relayEnabled=False: 200 without relay fields, mint not called",
                  st_off == 200 and "relayUrl" not in js_off
                  and "deviceToken" not in js_off and mint_calls == [])
        finally:
            agent.RELAY_SECRET_PATH = real_relay_secret_path
            agent.relay_mint_device_token = real_relay_mint
            srv.config["relayEnabled"] = False

        # 12. HTTP POST /pair/start and --pair CLI
        start_pins = iter(["0042", "1122", "3344", "5566", "7788", "8899", "9900", "2233", "4455", "6677"])
        s_clk = FakeClock(500.0)
        s_sess = agent.PairingSession(clock=s_clk.monotonic, pin_generator=lambda: next(start_pins))
        srv.pairing_session = s_sess

        def ps_req(body_obj=None, headers=None, raw_body=None, path="/pair/start"):
            return p_req(body_obj=body_obj, headers=headers, raw_body=raw_body, path=path)

        # 12a. Framing & JSON object checks beat relay, loopback, and auth
        raw_ps_te = d_raw(
            b"POST /pair/start HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"X-CoreGauge-Via-Relay: 1\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Connection: close\r\n\r\n"
            b"2\r\n{}\r\n0\r\n\r\n"
        )
        check("POST /pair/start TE chunked beats relay/auth -> 400 ok:false",
              b" 400 " in raw_ps_te
              and b'"ok": false' in raw_ps_te
              and b"transfer-encoding not supported" in raw_ps_te)

        raw_ps_cl = d_raw(
            b"POST /pair/start HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Length: bad\r\n"
            b"Connection: close\r\n\r\n"
        )
        check("POST /pair/start bad Content-Length -> 400 ok:false",
              b" 400 " in raw_ps_cl
              and b'"ok": false' in raw_ps_cl
              and b"invalid content-length" in raw_ps_cl)

        raw_ps_big = d_raw(
            b"POST /pair/start HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Length: 70000\r\n"
            b"Connection: close\r\n\r\n"
        )
        check("POST /pair/start >64KB -> 413 ok:false",
              b" 413 " in raw_ps_big
              and b'"ok": false' in raw_ps_big
              and b"body too large" in raw_ps_big)

        raw_ps_nonascii = d_raw(
            b"POST /pair/start HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"X-Pulse-Token: \xff\xfe\r\n"
            b"Content-Length: 2\r\n"
            b"Connection: close\r\n\r\n"
            b"{}"
        )
        check("POST /pair/start non-ASCII token -> 401 ok:false (never crashes)",
              b" 401 " in raw_ps_nonascii
              and b'"ok": false' in raw_ps_nonascii
              and b"unauthorized" in raw_ps_nonascii)

        st, js, _ = ps_req(raw_body=b"{broken", headers={agent._RELAY_VIA_HDR: "1"})
        check("POST /pair/start malformed JSON beats relay/auth -> 400 ok:false",
              st == 400 and js == {"ok": False, "error": "malformed JSON"})

        for non_obj in (b"[]", b'"str"', b"123", b"null", b"true"):
            st, js, _ = ps_req(raw_body=non_obj, headers={agent._RELAY_VIA_HDR: "1"})
            check(f"POST /pair/start non-object {non_obj!r} beats relay/auth -> 400 ok:false",
                  st == 400 and js == {"ok": False, "error": "body must be a JSON object"})

        # 12b. Relay guard beats loopback check and auth check
        st, js, _ = ps_req({}, headers={agent._RELAY_VIA_HDR: "1"})
        check("POST /pair/start relay header without token -> 403 LAN-only",
              st == 403 and js == {"ok": False, "error": "pairing is LAN-only"})
        st, js, _ = ps_req(raw_body=b"", headers={"x-coregauge-via-relay": "1",
                                                  "X-Pulse-Token": "discover-master-token"})
        check("POST /pair/start lowercase relay header with valid token -> 403 LAN-only",
              st == 403 and js == {"ok": False, "error": "pairing is LAN-only"})

        # 12c. Peer IP check order: relay beats non-loopback; non-loopback beats auth;
        #      exact set {127.0.0.1, ::1, ::ffff:127.0.0.1} allowed
        orig_client_ip = agent.Handler._client_ip
        fake_ip = ["192.168.1.50"]
        try:
            agent.Handler._client_ip = lambda self: fake_ip[0]

            # Relay still beats non-loopback
            st, js, _ = ps_req({}, headers={agent._RELAY_VIA_HDR: "1"})
            check("POST /pair/start relay beats non-loopback peer -> 403 LAN-only",
                  st == 403 and js == {"ok": False, "error": "pairing is LAN-only"})

            # Non-loopback IPs rejected BEFORE auth (with or without valid token)
            for bad_ip in ("192.168.1.50", "10.0.0.2", "127.0.0.2", "::2", "?"):
                fake_ip[0] = bad_ip
                st1, js1, _ = ps_req({})
                st2, js2, _ = ps_req({}, headers={"X-Pulse-Token": "discover-master-token"})
                check(f"POST /pair/start peer {bad_ip} -> 403 loopback only (beats auth)",
                      st1 == 403 and js1 == {"ok": False, "error": "loopback only"}
                      and st2 == 403 and js2 == {"ok": False, "error": "loopback only"})

            # All allowed loopback forms pass loopback check -> reach auth (401 w/o token, 200 w/ token)
            for ok_ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1", "::FFFF:127.0.0.1"):
                fake_ip[0] = ok_ip
                st_no, js_no, _ = ps_req({})
                check(f"POST /pair/start peer {ok_ip} w/o token -> 401 unauthorized",
                      st_no == 401 and js_no == {"ok": False, "error": "unauthorized"})
                st_ok, js_ok, _ = ps_req({}, headers={"X-Pulse-Token": "discover-master-token"})
                check(f"POST /pair/start peer {ok_ip} w/ master token -> 200",
                      st_ok == 200 and js_ok["ok"] is True
                      and js_ok["expiresIn"] == 120
                      and len(js_ok["code"]) == 4 and js_ok["code"].isdigit())
        finally:
            agent.Handler._client_ip = orig_client_ip

        # 12d. Auth edge cases on loopback: wrong token, view key, non-ASCII, keep-alive intact
        st, js, _ = ps_req({}, headers={"X-Pulse-Token": "wrong-token"})
        check("POST /pair/start wrong token -> 401 ok:false",
              st == 401 and js == {"ok": False, "error": "unauthorized"})

        st, js, _ = ps_req({}, headers={"X-CoreGauge-View-Key": "some-view-key-value-1234"})
        check("POST /pair/start view key rejected -> 401 ok:false",
              st == 401 and js == {"ok": False, "error": "unauthorized"})

        # Keep-alive remains clean after 401 on POST /pair/start (body already consumed)
        ka = http.client.HTTPConnection("127.0.0.1", d_port, timeout=5)
        try:
            ka.request("POST", "/pair/start", body=b"{}", headers={"Content-Type": "application/json"})
            r1 = ka.getresponse()
            b1 = json.loads(r1.read().decode("utf-8"))
            ka.request("POST", "/pair/start", body=b"",
                       headers={"X-Pulse-Token": "discover-master-token"})
            r2 = ka.getresponse()
            b2 = json.loads(r2.read().decode("utf-8"))
            check("POST /pair/start keep-alive survives 401 then 200 empty body",
                  r1.status == 401 and b1 == {"ok": False, "error": "unauthorized"}
                  and r2.status == 200 and b2["ok"] is True and b2["expiresIn"] == 120)
        finally:
            ka.close()

        # Scoped token works on /pair/start; revoked scoped token fails with 401
        sc_id, sc_tok = pair_store.add("LocalGUI", "127.0.0.1")
        st, js, _ = ps_req({}, headers={"X-Pulse-Token": sc_tok})
        check("POST /pair/start accepts non-revoked scoped token",
              st == 200 and js["ok"] is True and js["expiresIn"] == 120
              and set(js.keys()) == {"ok", "code", "expiresIn"})
        pair_store.revoke(sc_id)
        st, js, _ = ps_req({}, headers={"X-Pulse-Token": sc_tok})
        check("POST /pair/start rejects revoked scoped token -> 401",
              st == 401 and js == {"ok": False, "error": "unauthorized"})

        # /pair/start resets failed attempts and active cooldown, and never logs the PIN
        for i in range(5):
            p_req({"code": f"000{i}"})
        check("locked out before /pair/start",
              p_req({"code": "1234"})[0] == 429)
        st_rst, js_rst, _ = ps_req({}, headers={"X-Pulse-Token": "discover-master-token"})
        check("POST /pair/start clears cooldown and returns fresh PIN",
              st_rst == 200 and js_rst["ok"] is True and js_rst["expiresIn"] == 120)
        st_disc, js_disc, _ = d_req("/pair/discover")
        check("GET /pair/discover immediately sees active session after /pair/start",
              st_disc == 200 and js_disc["pairing"] is True and js_disc["expiresIn"] == 120
              and "code" not in js_disc)
        st_rdm, js_rdm, _ = p_req({"code": js_rst["code"], "label": "AfterReset"})
        check("POST /pair redeems PIN started via /pair/start",
              st_rdm == 200 and js_rdm["ok"] is True)
        log_ps = open(agent.LOG_PATH, "r", encoding="utf-8").read()
        check("audit log records AUDIT PAIR START without leaking PIN",
              "AUDIT PAIR START from 127.0.0.1" in log_ps
              and js_rst["code"] not in log_ps)

        # Unknown /pair/* route returns ok:false on 401 and 404
        st_u1, js_u1, _ = d_req("/pair/unknown")
        st_u2, js_u2, _ = d_req("/pair/unknown", {"X-Pulse-Token": "discover-master-token"})
        check("unknown /pair/* keeps ok:false on 401 and 404",
              st_u1 == 401 and js_u1 == {"ok": False, "error": "unauthorized"}
              and st_u2 == 404 and js_u2 == {"ok": False, "error": "not found"})

        # 12e. --pair CLI: happy path via cli_pair() and main(["--pair"]), plus errors
        import io
        from contextlib import redirect_stdout, redirect_stderr

        out_buf, err_buf = io.StringIO(), io.StringIO()
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            rc = agent.cli_pair({"port": d_port, "token": "discover-master-token", "bindHost": "0.0.0.0"})
        cli_out = out_buf.getvalue()
        m_pin = re.search(r"Pairing code:\s+([0-9]{4})", cli_out)
        check("cli_pair returns 0 and prints 4-digit PIN and 120 s expiry",
              rc == 0 and bool(m_pin) and "120 s" in cli_out and err_buf.getvalue() == "")
        # Verify the printed PIN actually pairs!
        st_cli_p, js_cli_p, _ = p_req({"code": m_pin.group(1), "label": "CliPaired"})
        check("PIN printed by cli_pair works with POST /pair",
              st_cli_p == 200 and js_cli_p["ok"] is True)

        # main(["--pair"]) reads CONFIG_PATH and invokes cli_pair
        cfg_path = os.path.join(_tmpdir, "cli_config.json")
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump({"port": d_port, "token": "discover-master-token", "bindHost": "127.0.0.1"}, f)
        orig_cfg_path = agent.CONFIG_PATH
        orig_load_cfg = agent.load_config
        try:
            agent.CONFIG_PATH = cfg_path
            agent.load_config = lambda path=cfg_path: orig_load_cfg(path)
            out_buf2, err_buf2 = io.StringIO(), io.StringIO()
            with redirect_stdout(out_buf2), redirect_stderr(err_buf2):
                rc2 = agent.main(["--pair"])
            cli_out2 = out_buf2.getvalue()
            m_pin2 = re.search(r"Pairing code:\s+([0-9]{4})", cli_out2)
            check("main(['--pair']) returns 0 and prints PIN + 120 s",
                  rc2 == 0 and bool(m_pin2) and "120 s" in cli_out2)
            log_cli = open(agent.LOG_PATH, "r", encoding="utf-8").read()
            check("--pair never logs PIN or master token",
                  m_pin2.group(1) not in log_cli and "discover-master-token" not in log_cli)
        finally:
            agent.CONFIG_PATH = orig_cfg_path
            agent.load_config = orig_load_cfg

        # cli_pair error when agent returns 401 (bad token)
        out_bad, err_bad = io.StringIO(), io.StringIO()
        with redirect_stdout(out_bad), redirect_stderr(err_bad):
            rc_bad = agent.cli_pair({"port": d_port, "token": "wrong-token", "bindHost": "127.0.0.1"})
        check("cli_pair with wrong token -> rc=1 and clear stderr error",
              rc_bad == 1 and "401" in err_bad.getvalue() and "unauthorized" in err_bad.getvalue())

        # cli_pair error when agent is NOT running (unused closed port)
        closed_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closed_sock.bind(("127.0.0.1", 0))
        dead_port = closed_sock.getsockname()[1]
        closed_sock.close()
        out_down, err_down = io.StringIO(), io.StringIO()
        with redirect_stdout(out_down), redirect_stderr(err_down):
            rc_down = agent.cli_pair({"port": dead_port, "token": "discover-master-token", "bindHost": "127.0.0.1"}, timeout=1)
        check("cli_pair when agent not running -> rc=1 and clear error",
              rc_down == 1 and str(dead_port) in err_down.getvalue()
              and "running" in err_down.getvalue().lower())
    finally:
        srv.shutdown()
        srv.server_close()

    print(f"\nALL {PASS} PAIRING SESSION CHECKS PASSED")
finally:
    shutil.rmtree(_tmpdir, ignore_errors=True)
