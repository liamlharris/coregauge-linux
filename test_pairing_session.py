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
HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
CANON_NONCE = "0123456789abcdef0123456789abcdef"
CANON_PROOF = "5370e76677509f3df70396271b01189999a9fee18c0e10dd6ea07748a04115b0"
OTHER_NONCE = "fedcba9876543210fedcba9876543210"
BAD_PROOF = "0" * 64


def proof_for(pin, ip="127.0.0.1", port=8770, nonce=CANON_NONCE):
    return agent.compute_pairing_proof(pin, ip, port, nonce)


try:
    # 1. Code normalization, IP normalization, and canonical PBKDF2 test vector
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

    check("normalize_pair_ip strips ::ffff: IPv4-mapped prefix",
          agent.normalize_pair_ip("::ffff:192.168.1.50") == "192.168.1.50"
          and agent.normalize_pair_ip("::FFFF:192.168.1.50") == "192.168.1.50")
    check("normalize_pair_ip strips %zone and lowercases IPv6",
          agent.normalize_pair_ip("FE80::1%eth0") == "fe80::1"
          and agent.normalize_pair_ip("[::1]") == "::1")
    check("canonical PBKDF2-HMAC-SHA256 test vector matches",
          agent.compute_pairing_proof("0482", "192.168.1.50", 8770, CANON_NONCE) == CANON_PROOF)
    check("canonical vector identical with ::ffff: IPv4-mapped IP",
          agent.compute_pairing_proof("0482", "::ffff:192.168.1.50", 8770, CANON_NONCE) == CANON_PROOF)
    check("different IP derives different proof (blocks forwarding)",
          agent.compute_pairing_proof("0482", "192.168.1.99", 8770, CANON_NONCE) != CANON_PROOF)

    # 2. Default CSPRNG PIN & nonce generation via secrets (0000..9999, leading zeros kept)
    seen_pins = set()
    seen_nonces = set()
    zero_clock = FakeClock(now=0.0)  # also tests 0.0 monotonic clock edge
    csprng_sess = agent.PairingSession(clock=zero_clock.monotonic)
    check("initial status is inactive without pairNonce",
          csprng_sess.status() == {"pairing": False, "expiresIn": 0})
    check("verify_proof before start returns 403 pairing not active",
          csprng_sess.verify_proof(BAD_PROOF, CANON_NONCE, "127.0.0.1", 8770)
          == (403, {"ok": False, "error": "pairing not active"}))
    check("verify_proof bad format before start returns 400",
          csprng_sess.verify_proof("nope", CANON_NONCE, "127.0.0.1", 8770)
          == (400, {"ok": False, "error": "invalid pairing proof format"}))
    check("verify_proof bad nonce format before start returns 400",
          csprng_sess.verify_proof(BAD_PROOF, "short", "127.0.0.1", 8770)
          == (400, {"ok": False, "error": "invalid pairing proof format"}))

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
        st0 = csprng_sess.status()
        check("status while active includes 32-hex pairNonce",
              st0["pairing"] is True and bool(HEX32_RE.fullmatch(st0.get("pairNonce", ""))))
        r1 = csprng_sess.start()
        check("42 formats as 0042", r1 == {"code": "0042", "expiresIn": 120})
        check("start() rotates pairNonce", csprng_sess.status()["pairNonce"] != st0["pairNonce"])
        for _ in range(50):
            res = csprng_sess.start()
            assert PIN_RE.match(res["code"]) and res["expiresIn"] == 120
            seen_pins.add(res["code"])
            seen_nonces.add(csprng_sess.status()["pairNonce"])
        check("CSPRNG generates varied 4-digit PINs and unique nonces",
              len(seen_pins) > 20 and len(seen_nonces) == 50)
    finally:
        agent.secrets.randbelow = real_randbelow

    # 3. Expiry and status() expiresIn clamping (1..120 else 0) + pairNonce cleared on expiry
    clk = FakeClock(now=500.0)
    sess = agent.PairingSession(
        clock=clk.monotonic, pin_generator=lambda: "0482",
        nonce_generator=lambda: CANON_NONCE,
    )
    started = sess.start()
    check("start returns code and expiresIn 120",
          started == {"code": "0482", "expiresIn": 120})
    st = sess.status()
    check("status at t+0 is pairing=True, expiresIn=120, pairNonce set",
          st == {"pairing": True, "expiresIn": 120, "pairNonce": CANON_NONCE})
    check("status never contains code", "code" not in st)

    clk.advance(0.001)
    check("status at t+0.001 rounds up to 120",
          sess.status() == {"pairing": True, "expiresIn": 120, "pairNonce": CANON_NONCE})
    clk.advance(0.999)  # t+1.0
    check("status at t+1.0 is 119",
          sess.status() == {"pairing": True, "expiresIn": 119, "pairNonce": CANON_NONCE})
    clk.advance(118.001)  # t+119.001, remaining 0.999
    check("status at t+119.001 rounds up to 1",
          sess.status() == {"pairing": True, "expiresIn": 1, "pairNonce": CANON_NONCE})
    clk.advance(0.998)  # t+119.999, remaining 0.001
    check("status at t+119.999 stays 1 (in 1..120)",
          sess.status() == {"pairing": True, "expiresIn": 1, "pairNonce": CANON_NONCE})
    clk.advance(0.001)  # t+120.0, exact expiry
    check("status at t+120.0 is expired (pairing=False, expiresIn=0, no pairNonce)",
          sess.status() == {"pairing": False, "expiresIn": 0})
    check("verify_proof at expiry returns 403 pairing not active",
          sess.verify_proof(CANON_PROOF, CANON_NONCE, "192.168.1.50", 8770)
          == (403, {"ok": False, "error": "pairing not active"}))

    # Direct verify_proof at expiry (without calling status() first) clears PIN & nonce
    sess.start()
    clk.advance(120.0)
    check("direct verify_proof at expiry returns 403",
          sess.verify_proof(CANON_PROOF, CANON_NONCE, "192.168.1.50", 8770)
          == (403, {"ok": False, "error": "pairing not active"}))
    clk.advance(-10.0)  # even if clock moved backwards, PIN was cleared
    check("expired PIN stays cleared",
          sess.status() == {"pairing": False, "expiresIn": 0})

    # 4. One-shot consume + constant-time bytes compare + host binding + stale nonce
    clk = FakeClock(now=2000.0)
    sess = agent.PairingSession(
        clock=clk.monotonic, pin_generator=lambda: "0482",
        nonce_generator=lambda: CANON_NONCE,
    )
    sess.start()

    # Stale/mismatched nonce returns 403 pairing session changed and burns NO attempt
    check("stale nonce -> 403 pairing session changed",
          sess.verify_proof(CANON_PROOF, OTHER_NONCE, "192.168.1.50", 8770)
          == (403, {"ok": False, "error": "pairing session changed"}))
    check("session still active after stale nonce",
          sess.status() == {"pairing": True, "expiresIn": 120, "pairNonce": CANON_NONCE})

    cmp_calls = []
    real_compare = hmac.compare_digest

    def spy_compare(a, b):
        cmp_calls.append((type(a), type(b), len(a), len(b)))
        return real_compare(a, b)

    agent.hmac.compare_digest = spy_compare
    try:
        res_ok = sess.verify_proof(CANON_PROOF, CANON_NONCE, "::ffff:192.168.1.50", 8770)
        check("matching host-bound proof (with ::ffff: IP normalization) returns 200 ok",
              res_ok == (200, {"ok": True}))
        check("nonce (32B) and proof (64B) compared via hmac.compare_digest on ASCII bytes",
              (bytes, bytes, 32, 32) in cmp_calls and (bytes, bytes, 64, 64) in cmp_calls)
    finally:
        agent.hmac.compare_digest = real_compare

    check("status immediately inactive (no pairNonce) after one-shot consume",
          sess.status() == {"pairing": False, "expiresIn": 0})
    check("second verify_proof of same proof returns 403 (one-shot)",
          sess.verify_proof(CANON_PROOF, CANON_NONCE, "192.168.1.50", 8770)
          == (403, {"ok": False, "error": "pairing not active"}))

    # 5. Four wrong attempts -> 401 with remainingAttempts 4, 3, 2, 1;
    #    bad format and stale nonce do not burn attempts; 5th right attempt still succeeds
    clk = FakeClock(now=3000.0)
    sess = agent.PairingSession(
        clock=clk.monotonic, pin_generator=lambda: "7391",
        nonce_generator=lambda: CANON_NONCE,
    )
    sess.start()
    good_7391 = proof_for("7391", "127.0.0.1", 8770, CANON_NONCE)
    forwarded_7391 = proof_for("7391", "192.168.1.99", 8770, CANON_NONCE)
    for idx, expected_rem in enumerate([4, 3, 2, 1], start=1):
        # Slip malformed proof and stale nonce before each attempt — burn 0
        check(f"malformed proof before attempt {idx} returns 400",
              sess.verify_proof("12ab", CANON_NONCE, "127.0.0.1", 8770)
              == (400, {"ok": False, "error": "invalid pairing proof format"}))
        check(f"stale nonce before attempt {idx} returns 403 pairing session changed",
              sess.verify_proof(good_7391, OTHER_NONCE, "127.0.0.1", 8770)
              == (403, {"ok": False, "error": "pairing session changed"}))
        # First attempt specifically tests a forwarded proof computed for a rogue IP!
        wrong_p = forwarded_7391 if idx == 1 else proof_for(f"000{idx}", "127.0.0.1", 8770, CANON_NONCE)
        res = sess.verify_proof(wrong_p, CANON_NONCE, "127.0.0.1", 8770)
        check(f"wrong attempt {idx} -> 401 remainingAttempts={expected_rem}",
              res == (401, {
                  "ok": False,
                  "error": "invalid pairing code",
                  "remainingAttempts": expected_rem,
              }))
        check(f"PIN still active after wrong attempt {idx}",
              sess.status()["pairing"] is True)
    check("5th attempt with correct host-bound proof succeeds",
          sess.verify_proof(good_7391, CANON_NONCE, "127.0.0.1", 8770) == (200, {"ok": True}))
    check("PIN consumed after 5th-attempt success",
          sess.status() == {"pairing": False, "expiresIn": 0})

    # 6. Fifth wrong attempt clears PIN & nonce, starts 60 s cooldown -> 429 retryAfter 60;
    #    subsequent attempts during cooldown give 429 with ceil remaining;
    #    after cooldown expiry PIN stays inactive (403)
    clk = FakeClock(now=4000.0)
    sess = agent.PairingSession(
        clock=clk.monotonic, pin_generator=lambda: "5819",
        nonce_generator=lambda: CANON_NONCE,
    )
    sess.start()
    good_5819 = proof_for("5819", "127.0.0.1", 8770, CANON_NONCE)
    for i, rem in enumerate([4, 3, 2, 1], start=1):
        r = sess.verify_proof(BAD_PROOF, CANON_NONCE, "127.0.0.1", 8770, client_ip="192.168.1.45")
        check(f"lockout prep wrong #{i} -> 401 rem={rem}",
              r == (401, {"ok": False, "error": "invalid pairing code", "remainingAttempts": rem}))

    r5 = sess.verify_proof(BAD_PROOF, CANON_NONCE, "127.0.0.1", 8770, client_ip="192.168.1.45")
    check("5th wrong attempt -> 429 retryAfter 60",
          r5 == (429, {"ok": False, "error": "too many attempts", "retryAfter": 60}))
    check("5th wrong attempt clears PIN & nonce (status inactive)",
          sess.status() == {"pairing": False, "expiresIn": 0})

    # During cooldown: valid-shape proof gets 429; bad format gets 400
    check("bad format during cooldown still returns 400",
          sess.verify_proof("xyz", CANON_NONCE, "127.0.0.1", 8770)
          == (400, {"ok": False, "error": "invalid pairing proof format"}))
    clk.advance(0.1)  # 59.9s left -> ceil = 60
    check("cooldown at +0.1s gives retryAfter 60",
          sess.verify_proof(good_5819, CANON_NONCE, "127.0.0.1", 8770)
          == (429, {"ok": False, "error": "too many attempts", "retryAfter": 60}))
    clk.advance(0.9)  # +1.0s, 59.0s left -> 59
    check("cooldown at +1.0s gives retryAfter 59",
          sess.verify_proof(good_5819, CANON_NONCE, "127.0.0.1", 8770)
          == (429, {"ok": False, "error": "too many attempts", "retryAfter": 59}))
    clk.advance(29.5)  # +30.5s, 29.5s left -> ceil = 30
    check("cooldown at +30.5s gives retryAfter 30",
          sess.verify_proof(BAD_PROOF, CANON_NONCE, "127.0.0.1", 8770)
          == (429, {"ok": False, "error": "too many attempts", "retryAfter": 30}))
    clk.advance(29.4)  # +59.9s, 0.1s left -> ceil = 1
    check("cooldown at +59.9s gives retryAfter 1",
          sess.verify_proof(BAD_PROOF, CANON_NONCE, "127.0.0.1", 8770)
          == (429, {"ok": False, "error": "too many attempts", "retryAfter": 1}))
    check("status still inactive during cooldown",
          sess.status() == {"pairing": False, "expiresIn": 0})

    # At cooldown expiry (+60.0s): no longer 429; PIN remains cleared -> 403
    clk.advance(0.1)  # +60.0s
    check("after cooldown expiry, status is inactive",
          sess.status() == {"pairing": False, "expiresIn": 0})
    check("after cooldown expiry, old proof returns 403 (not 429)",
          sess.verify_proof(good_5819, CANON_NONCE, "127.0.0.1", 8770)
          == (403, {"ok": False, "error": "pairing not active"}))

    # Audit log recorded lockout with IP and NEVER leaked PIN or proofs
    log_text = open(agent.LOG_PATH, "r", encoding="utf-8").read()
    check("audit log records PAIR LOCKOUT with client IP",
          "AUDIT PAIR LOCKOUT" in log_text and "192.168.1.45" in log_text)
    check("audit log never contains active PIN or proofs",
          "5819" not in log_text and "0482" not in log_text and good_5819 not in log_text)

    # 7. start() resets failedAttempts, rotates nonce, and clears active cooldown
    clk = FakeClock(now=5000.0)
    pins = iter(["1111", "2222", "3333"])
    nonces = iter(["1" * 32, "2" * 32, "3" * 32])
    sess = agent.PairingSession(
        clock=clk.monotonic, pin_generator=lambda: next(pins),
        nonce_generator=lambda: next(nonces),
    )
    sess.start()  # 1111, 1*32
    for _ in range(3):
        sess.verify_proof(BAD_PROOF, "1" * 32, "127.0.0.1", 8770)
    # Rotate before lockout -> resets failedAttempts to 0, rotates nonce, resets timer to 120
    clk.advance(50.0)
    r_rot = sess.start()  # 2222, 2*32
    check("start() rotates PIN + nonce and resets timer to 120",
          r_rot == {"code": "2222", "expiresIn": 120}
          and sess.status() == {"pairing": True, "expiresIn": 120, "pairNonce": "2" * 32})
    check("old nonce returns 403 pairing session changed (burns 0)",
          sess.verify_proof(proof_for("1111", "127.0.0.1", 8770, "1" * 32), "1" * 32, "127.0.0.1", 8770)
          == (403, {"ok": False, "error": "pairing session changed"}))
    check("old PIN with new nonce fails with full 4 remainingAttempts",
          sess.verify_proof(proof_for("1111", "127.0.0.1", 8770, "2" * 32), "2" * 32, "127.0.0.1", 8770)
          == (401, {
              "ok": False,
              "error": "invalid pairing code",
              "remainingAttempts": 4,
          }))
    # Trigger lockout on 2222 (4 more wrong tries)
    for _ in range(3):
        sess.verify_proof(BAD_PROOF, "2" * 32, "127.0.0.1", 8770)
    check("lockout triggered on rotated PIN",
          sess.verify_proof(BAD_PROOF, "2" * 32, "127.0.0.1", 8770)[0] == 429)
    # Now call start() DURING active cooldown
    clk.advance(10.0)
    r_reset = sess.start()  # 3333, 3*32
    check("start() during cooldown clears cooldown and starts fresh session",
          r_reset == {"code": "3333", "expiresIn": 120}
          and sess.status() == {"pairing": True, "expiresIn": 120, "pairNonce": "3" * 32})
    check("wrong try after cooldown-clearing start() has full 4 remainingAttempts",
          sess.verify_proof(BAD_PROOF, "3" * 32, "127.0.0.1", 8770) == (401, {
              "ok": False,
              "error": "invalid pairing code",
              "remainingAttempts": 4,
          }))
    check("new PIN proof succeeds after cooldown-clearing start()",
          sess.verify_proof(proof_for("3333", "127.0.0.1", 8770, "3" * 32), "3" * 32, "127.0.0.1", 8770)
          == (200, {"ok": True}))

    # 8. Concurrency: simultaneous verify_proof() of the right proof only succeeds once
    clk = FakeClock(now=6000.0)
    conc_sess = agent.PairingSession(
        clock=clk.monotonic, pin_generator=lambda: "4242",
        nonce_generator=lambda: CANON_NONCE,
    )
    conc_sess.start()
    conc_proof = proof_for("4242", "127.0.0.1", 8770, CANON_NONCE)
    barrier = threading.Barrier(12)
    results = []
    res_lock = threading.Lock()

    def race_worker():
        barrier.wait()
        r = conc_sess.verify_proof(conc_proof, CANON_NONCE, "127.0.0.1", 8770)
        with res_lock:
            results.append(r)

    threads = [threading.Thread(target=race_worker) for _ in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    ok_count = sum(1 for st_code, _ in results if st_code == 200)
    inactive_count = sum(1 for st_code, _ in results if st_code == 403)
    check("concurrent verify_proof: exactly 1 succeeds (one-shot)", ok_count == 1)
    check("concurrent verify_proof: all other 11 get 403", inactive_count == 11)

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

        # Active PIN: pairing=True, expiresIn ticks down, pairNonce present, PIN NEVER leaked
        d_sess.start()
        st, js, raw = d_req("/pair/discover")
        disc_nonce = js.get("pairNonce", "")
        check("discover active returns pairing=True, expiresIn=120, 32-hex pairNonce",
              st == 200 and bool(HEX32_RE.fullmatch(disc_nonce)) and js == {
                  "ok": True,
                  "version": 1,
                  "pcName": "DiscoverBox",
                  "agentId": "a1b2c3d4e5f6g7h8",
                  "pairing": True,
                  "expiresIn": 120,
                  "pairNonce": disc_nonce,
              })
        check("discover active never leaks PIN or code key",
              "code" not in js and "8642" not in raw)

        d_clk.advance(6.2)  # 113.8s left -> ceil = 114
        st, js, raw = d_req("/pair/discover")
        check("discover active expiresIn=114 after 6.2s with same pairNonce",
              st == 200 and js["pairing"] is True and js["expiresIn"] == 114
              and js.get("pairNonce") == disc_nonce and "8642" not in raw)

        # Relay-via header -> 403 LAN-only (even while PIN active)
        st, js, raw = d_req("/pair/discover", {agent._RELAY_VIA_HDR: "1"})
        check("discover via relay returns 403 LAN-only",
              st == 403 and js == {"ok": False, "error": "pairing is LAN-only"}
              and "8642" not in raw)
        st, js, _ = d_req("/pair/discover", {"x-coregauge-via-relay": "1"})
        check("discover via lowercase relay header returns 403",
              st == 403 and js == {"ok": False, "error": "pairing is LAN-only"})

        # Expired PIN -> pairing=False, expiresIn=0, pairNonce omitted
        d_clk.advance(113.8)  # t+120.0
        st, js, _ = d_req("/pair/discover")
        check("discover after expiry returns pairing=False, expiresIn=0, no pairNonce",
              st == 200 and js["pairing"] is False and js["expiresIn"] == 0
              and "pairNonce" not in js)

        # Consumed PIN -> pairing=False, expiresIn=0, pairNonce omitted
        d_sess.start()
        disc_n2 = d_req("/pair/discover")[1]
        check("discover active before consume",
              disc_n2["pairing"] is True and bool(HEX32_RE.fullmatch(disc_n2.get("pairNonce", ""))))
        d_sess.verify_proof(
            proof_for("8642", "127.0.0.1", d_port, disc_n2["pairNonce"]),
            disc_n2["pairNonce"], "127.0.0.1", d_port,
        )
        st, js, _ = d_req("/pair/discover")
        check("discover after consume returns pairing=False, expiresIn=0, no pairNonce",
              st == 200 and js["pairing"] is False and js["expiresIn"] == 0
              and "pairNonce" not in js)

        # Lockout -> pairing=False, expiresIn=0, pairNonce omitted
        d_sess.start()
        disc_n3 = d_req("/pair/discover")[1]["pairNonce"]
        for _ in range(5):
            d_sess.verify_proof(BAD_PROOF, disc_n3, "127.0.0.1", d_port)
        st, js, _ = d_req("/pair/discover")
        check("discover during cooldown returns pairing=False, expiresIn=0, no pairNonce",
              st == 200 and js["pairing"] is False and js["expiresIn"] == 0
              and "pairNonce" not in js)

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

        # 11b. Relay guard beats plaintext code / proof format / label / cooldown / inactive
        st, js, _ = p_req({"code": "bad", "label": 999}, headers={agent._RELAY_VIA_HDR: "1"})
        check("POST /pair relay header beats bad format -> 403 LAN-only",
              st == 403 and js == {"ok": False, "error": "pairing is LAN-only"})
        st, js, _ = p_req(raw_body=b"", headers={"x-coregauge-via-relay": "1"})
        check("POST /pair empty body + lowercase relay header -> 403 LAN-only",
              st == 403 and js == {"ok": False, "error": "pairing is LAN-only"})

        # 11c. Plaintext code rejected 400; inactive / bad format / non-string label order
        st, js, _ = p_req(raw_body=b"")
        check("POST /pair empty body -> 400 invalid pairing proof format",
              st == 400 and js == {"ok": False, "error": "invalid pairing proof format"})
        st, js, _ = p_req({"code": "0482"})
        check("POST /pair bare plaintext code -> 400 host-bound pairing proof required",
              st == 400 and js == {"ok": False, "error": "host-bound pairing proof required"})
        st, js, _ = p_req({"proof": BAD_PROOF, "nonce": CANON_NONCE})
        check("POST /pair when inactive -> 403 pairing not active",
              st == 403 and js == {"ok": False, "error": "pairing not active"})
        st, js, _ = p_req({"proof": BAD_PROOF, "nonce": CANON_NONCE, "label": 42})
        check("POST /pair non-string label beats inactive -> 400",
              st == 400 and js == {"ok": False, "error": "invalid pairing proof format"})

        def _active_nonce():
            return d_req("/pair/discover")[1]["pairNonce"]

        # 11d. Wrong proofs -> 401 remainingAttempts 4..1, 5th -> 429 retryAfter 60,
        #      plaintext code / bad proof / stale nonce burn 0 attempts;
        #      valid proof during cooldown -> 429
        p_sess.start()  # 0482
        n_rl = _active_nonce()
        good_0482 = proof_for("0482", "127.0.0.1", d_port, n_rl)
        forwarded_0482 = proof_for("0482", "192.168.1.99", d_port, n_rl)
        for idx, rem in enumerate([4, 3, 2, 1], start=1):
            st_plain, js_plain, _ = p_req({"code": "0482"})
            check(f"plaintext code before try #{idx} -> 400 (no attempt burned)",
                  st_plain == 400 and js_plain == {"ok": False, "error": "host-bound pairing proof required"})
            st_stale, js_stale, _ = p_req({"proof": good_0482, "nonce": OTHER_NONCE})
            check(f"stale nonce before try #{idx} -> 403 pairing session changed (no attempt burned)",
                  st_stale == 403 and js_stale == {"ok": False, "error": "pairing session changed"})
            st_bad, js_bad, _ = p_req({"proof": good_0482, "nonce": n_rl, "label": ["bad"]})
            check(f"non-string label before try #{idx} -> 400 (no attempt burned)",
                  st_bad == 400 and js_bad == {"ok": False, "error": "invalid pairing proof format"})
            wrong_p = forwarded_0482 if idx == 1 else BAD_PROOF
            st, js, _ = p_req({"proof": wrong_p, "nonce": n_rl})
            check(f"POST /pair wrong #{idx} -> 401 remainingAttempts={rem}",
                  st == 401 and js == {
                      "ok": False,
                      "error": "invalid pairing code",
                      "remainingAttempts": rem,
                  })
        st5, js5, _ = p_req({"proof": BAD_PROOF, "nonce": n_rl})
        check("POST /pair 5th wrong -> 429 retryAfter 60",
              st5 == 429 and js5 == {
                  "ok": False, "error": "too many attempts", "retryAfter": 60})
        st_cd_fmt, js_cd_fmt, _ = p_req({"proof": good_0482, "nonce": n_rl, "label": 123})
        check("POST /pair non-string label beats cooldown -> 400",
              st_cd_fmt == 400 and js_cd_fmt == {"ok": False, "error": "invalid pairing proof format"})
        p_clk.advance(10.2)  # 49.8s left -> ceil 50
        st_cd, js_cd, _ = p_req({"proof": good_0482, "nonce": n_rl})
        check("POST /pair during cooldown beats inactive -> 429 retryAfter 50",
              st_cd == 429 and js_cd == {
                  "ok": False, "error": "too many attempts", "retryAfter": 50})
        p_clk.advance(50.0)  # cooldown over; PIN still cleared
        st_post_cd, js_post_cd, _ = p_req({"proof": good_0482, "nonce": n_rl})
        check("POST /pair after cooldown -> 403 pairing not active",
              st_post_cd == 403 and js_post_cd == {"ok": False, "error": "pairing not active"})

        # 11e. Happy path: host-bound proof, trimmed/stripped/clamped label,
        #      works without auth (even with bogus X-Pulse-Token), stores SHA-256 only,
        #      minted token authenticates /snapshot, one-shot consume, audit logged without secret
        p_sess.start()  # 1357
        n_1357 = _active_nonce()
        p_1357 = proof_for("1357", "127.0.0.1", d_port, n_1357)
        noisy_label = "  \x00Liam's\n\r\t iPhone\x1b " + ("x" * 70)
        expected_label = ("Liam's iPhone " + ("x" * 70))[:64]
        act_before = d_sampler.activity_calls
        st, js, raw = p_req(
            {"proof": p_1357, "nonce": n_1357, "label": noisy_label},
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

        # One-shot: reusing the same proof fails with 403
        st_reuse, js_reuse, _ = p_req({"proof": p_1357, "nonce": n_1357})
        check("POST /pair one-shot reuse -> 403 pairing not active",
              st_reuse == 403 and js_reuse == {"ok": False, "error": "pairing not active"})

        # Audit log recorded clientId, label, ip; NEVER token, proof, or PIN
        log_after = open(agent.LOG_PATH, "r", encoding="utf-8").read()
        check("audit log records AUDIT PAIR with clientId, label and IP",
              "AUDIT PAIR ok:" in log_after
              and js["clientId"] in log_after
              and expected_label in log_after
              and "127.0.0.1" in log_after)
        check("audit log NEVER contains minted token, proof, or PIN",
              js["token"] not in log_after and p_1357 not in log_after and "1357" not in log_after)

        # Default label when omitted, empty, or null
        p_sess.start()  # 2468
        n_2468 = _active_nonce()
        st_def, js_def, _ = p_req({"proof": proof_for("2468", "127.0.0.1", d_port, n_2468), "nonce": n_2468})
        check("omitted label defaults to Paired Device",
              st_def == 200 and pair_store.list()[-1]["label"] == "Paired Device")

        p_sess.start()  # 3579
        n_3579 = _active_nonce()
        st_null, js_null, _ = p_req({"proof": proof_for("3579", "127.0.0.1", d_port, n_3579), "nonce": n_3579, "label": None})
        check("null label defaults to Paired Device",
              st_null == 200 and pair_store.list()[-1]["label"] == "Paired Device")

        # 11f. Inline relay_mint_device_token + scoped /relay/device-token + /pair/revoke
        real_relay_secret_path = agent.RELAY_SECRET_PATH
        real_relay_mint = agent.relay_mint_device_token
        real_relay_revoke = agent.relay_revoke_device_token
        real_view_key_path = agent.VIEW_KEY_PATH
        mint_calls = []
        revoke_calls = []

        try:
            agent.VIEW_KEY_PATH = os.path.join(_tmpdir, "inproc_view_key.json")
            # Case 1: relayEnabled=True, NOT registered (no relay_secret.json) -> skip mint
            agent.RELAY_SECRET_PATH = os.path.join(_tmpdir, "no_relay_secret.json")
            srv.config["relayEnabled"] = True
            srv.config["relayUrl"] = "https://relay.example.test"

            mint_seq = iter([77, 88, 99])

            def spy_mint_ok(cfg, label="iPhone", timeout=10):
                mint_calls.append((cfg.get("relayUrl"), label, timeout))
                return 201, {
                    "relayUrl": cfg["relayUrl"],
                    "agentId": "a1b2c3d4e5f6g7h8",
                    "deviceToken": "d" * 64,
                    "deviceTokenId": next(mint_seq, 77),
                }

            agent.relay_mint_device_token = spy_mint_ok
            p_sess.start()  # 4680
            n_4680 = _active_nonce()
            st_unreg, js_unreg, _ = p_req({
                "proof": proof_for("4680", "127.0.0.1", d_port, n_4680),
                "nonce": n_4680, "label": "UnregPhone",
            })
            check("relayEnabled but unregistered: 200 without relay fields, mint not called",
                  st_unreg == 200 and "relayUrl" not in js_unreg
                  and "deviceToken" not in js_unreg and mint_calls == [])

            # Case 2: relayEnabled=True and registered -> mint called with ~3s timeout,
            #         adds relayUrl + deviceToken, omits deviceTokenId, records id=77 in store,
            #         never logs deviceToken
            sec_path = os.path.join(_tmpdir, "relay_secret.json")
            with open(sec_path, "w", encoding="utf-8") as f:
                json.dump({"agentSecret": "s" * 64}, f)
            agent.RELAY_SECRET_PATH = sec_path

            p_sess.start()  # 5791
            n_5791 = _active_nonce()
            st_rel, js_rel, _ = p_req({
                "proof": proof_for("5791", "127.0.0.1", d_port, n_5791),
                "nonce": n_5791, "label": "RelayPhone",
            })
            check("relayEnabled + registered: 200 includes relayUrl + deviceToken only",
                  st_rel == 200
                  and js_rel.get("relayUrl") == "https://relay.example.test"
                  and js_rel.get("deviceToken") == "d" * 64
                  and "deviceTokenId" not in js_rel)
            check("relay mint called with label and 3.0s timeout",
                  mint_calls == [("https://relay.example.test", "RelayPhone", 3.0)])
            rel_entry = [d for d in pair_store.list() if d["id"] == js_rel["clientId"]][0]
            check("inline relay mint persisted deviceTokenId=77 on device entry",
                  rel_entry.get("relayDeviceTokenIds") == [77])

            # Scoped POST /relay/device-token appends id=88 to same paired device
            st_rdt, js_rdt, _ = p_req(
                {"name": "RelayPhone"},
                headers={"X-Pulse-Token": js_rel["token"]},
                path="/relay/device-token",
            )
            check("scoped POST /relay/device-token succeeds with id=88",
                  st_rdt == 200 and js_rdt.get("deviceTokenId") == 88)
            rel_entry2 = [d for d in pair_store.list() if d["id"] == js_rel["clientId"]][0]
            check("scoped POST /relay/device-token appended id=88 -> [77, 88]",
                  rel_entry2.get("relayDeviceTokenIds") == [77, 88])

            # Master-token POST /relay/device-token does NOT modify paired devices
            st_rdt_m, js_rdt_m, _ = p_req(
                {"name": "MasterMint"},
                headers={"X-Pulse-Token": "discover-master-token"},
                path="/relay/device-token",
            )
            check("master POST /relay/device-token succeeds without attaching to paired device",
                  st_rdt_m == 200 and js_rdt_m.get("deviceTokenId") == 99
                  and [d for d in pair_store.list() if d["id"] == js_rel["clientId"]][0].get("relayDeviceTokenIds") == [77, 88])

            # POST /pair/revoke revokes both [77, 88] (200 & 404 treated as ok),
            # does NOT create view_key.json when absent
            def spy_revoke_ok(cfg, tid, timeout=5.0, agent_id=None):
                revoke_calls.append((tid, timeout))
                return True, ("HTTP 200" if tid == 77 else "HTTP 404")

            agent.relay_revoke_device_token = spy_revoke_ok
            st_rv, js_rv, _ = p_req(
                {"id": js_rel["clientId"]},
                headers={"X-Pulse-Token": "discover-master-token"},
                path="/pair/revoke",
            )
            check("POST /pair/revoke revokes [77, 88] and does not create view_key.json",
                  st_rv == 200
                  and js_rv == {
                      "ok": True, "id": js_rel["clientId"],
                      "relayRevoked": True, "viewLinkInvalidated": False,
                  }
                  and revoke_calls == [(77, 5.0), (88, 5.0)]
                  and not os.path.exists(agent.VIEW_KEY_PATH))

            # POST /pair/revoke when relay fails is non-fatal, still rotates existing view_key.json
            old_vk = agent.make_view_key(renew=False)
            cid_fail, _ = pair_store.add("FailRevoke", "127.0.0.1", relay_device_token_ids=[55])

            def spy_revoke_fail(cfg, tid, timeout=5.0, agent_id=None):
                revoke_calls.append(("fail", tid))
                return False, "HTTP 502"

            agent.relay_revoke_device_token = spy_revoke_fail
            st_rvf, js_rvf, _ = p_req(
                {"id": cid_fail},
                headers={"X-Pulse-Token": "discover-master-token"},
                path="/pair/revoke",
            )
            new_vk = agent._view_key()
            check("POST /pair/revoke handles relay failure non-fatally and rotates view_key.json",
                  st_rvf == 200
                  and js_rvf == {
                      "ok": True, "id": cid_fail,
                      "relayRevoked": False, "viewLinkInvalidated": True,
                  }
                  and new_vk is not None and new_vk != old_vk)

            log_rel = open(agent.LOG_PATH, "r", encoding="utf-8").read()
            check("audit log never contains relay deviceToken, view keys, or PIN",
                  ("d" * 64) not in log_rel and "5791" not in log_rel
                  and old_vk not in log_rel and new_vk not in log_rel)

            # Case 3: relay mint failure (503/502 or exception) is non-fatal
            def spy_mint_fail(cfg, label="iPhone", timeout=10):
                return 503, {"error": "relay unreachable (TimeoutError)"}

            agent.relay_mint_device_token = spy_mint_fail
            p_sess.start()  # 6802
            n_6802 = _active_nonce()
            st_rf, js_rf, _ = p_req({
                "proof": proof_for("6802", "127.0.0.1", d_port, n_6802),
                "nonce": n_6802, "label": "TimeoutPhone",
            })
            check("relay mint 503 is non-fatal: 200 without relayUrl/deviceToken",
                  st_rf == 200 and js_rf["ok"] is True
                  and "relayUrl" not in js_rf and "deviceToken" not in js_rf)

            def spy_mint_boom(cfg, label="iPhone", timeout=10):
                raise RuntimeError("boom")

            agent.relay_mint_device_token = spy_mint_boom
            p_sess.start()  # 7913
            n_7913 = _active_nonce()
            st_rb, js_rb, _ = p_req({
                "proof": proof_for("7913", "127.0.0.1", d_port, n_7913),
                "nonce": n_7913, "label": "BoomPhone",
            })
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
            n_9191 = _active_nonce()
            st_off, js_off, _ = p_req({
                "proof": proof_for("9191", "127.0.0.1", d_port, n_9191),
                "nonce": n_9191, "label": "LanOnlyPhone",
            })
            check("relayEnabled=False: 200 without relay fields, mint not called",
                  st_off == 200 and "relayUrl" not in js_off
                  and "deviceToken" not in js_off and mint_calls == [])
        finally:
            agent.RELAY_SECRET_PATH = real_relay_secret_path
            agent.relay_mint_device_token = real_relay_mint
            agent.relay_revoke_device_token = real_relay_revoke
            agent.VIEW_KEY_PATH = real_view_key_path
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
        n_lock = _active_nonce()
        for _ in range(5):
            p_req({"proof": BAD_PROOF, "nonce": n_lock})
        check("locked out before /pair/start",
              p_req({"proof": BAD_PROOF, "nonce": n_lock})[0] == 429)
        st_rst, js_rst, _ = ps_req({}, headers={"X-Pulse-Token": "discover-master-token"})
        check("POST /pair/start clears cooldown and returns fresh PIN",
              st_rst == 200 and js_rst["ok"] is True and js_rst["expiresIn"] == 120)
        st_disc, js_disc, _ = d_req("/pair/discover")
        check("GET /pair/discover immediately sees active session + pairNonce after /pair/start",
              st_disc == 200 and js_disc["pairing"] is True and js_disc["expiresIn"] == 120
              and bool(HEX32_RE.fullmatch(js_disc.get("pairNonce", "")))
              and "code" not in js_disc)
        st_rdm, js_rdm, _ = p_req({
            "proof": proof_for(js_rst["code"], "127.0.0.1", d_port, js_disc["pairNonce"]),
            "nonce": js_disc["pairNonce"],
            "label": "AfterReset",
        })
        check("POST /pair redeems proof for PIN started via /pair/start",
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
        # Verify the printed PIN actually pairs with host-bound proof!
        n_cli = _active_nonce()
        st_cli_p, js_cli_p, _ = p_req({
            "proof": proof_for(m_pin.group(1), "127.0.0.1", d_port, n_cli),
            "nonce": n_cli,
            "label": "CliPaired",
        })
        check("PIN printed by cli_pair works with POST /pair proof",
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
