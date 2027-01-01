#!/usr/bin/env python3
"""Isolated end-to-end tests for LAN 4-digit PIN pairing against real agent.py
subprocesses (via testkit.start_agent).

Covers:
  - GET /pair/discover: no auth, exact schema, no PIN code leak, idle-safe
  - POST /pair/start: master/scoped token required, loopback-only (127.0.0.2 -> 403),
    check order, and --pair CLI subprocess
  - Full pairing happy path: /pair/start -> /pair (with formatted PIN & label
    sanitization) -> /snapshot with minted scoped token; master token still works
  - One-shot PIN consumption: second POST /pair with same PIN fails with 403
  - Wrong-code rate limiting: 4 wrong tries -> 401 remainingAttempts 4..1,
    5th wrong try -> 429 retryAfter 60 & clears PIN; malformed codes burn no attempt;
    during cooldown /pair returns 429 (even for old PIN), /pair/start resets cooldown
  - Expiry and cooldown expiry via fast-TTL/cooldown test hook env vars
    (PULSE_PAIRING_TTL_SECONDS / PULSE_PAIRING_COOLDOWN_SECONDS, no 120s/60s sleeps)
  - Relay-via guard: X-CoreGauge-Via-Relay: 1 -> 403 "pairing is LAN-only" on all
    three pairing endpoints (before auth, loopback, or code validation; never burns PIN)
  - 400/413 HTTP framing (Transfer-Encoding, bad/conflicting Content-Length, >65536 body),
    malformed JSON, non-object JSON, and bad /pair JSON field shapes
  - paired_devices.json file mode 0600, SHA-256 hash only (no plaintext token in file
    or agent.log), and healthy agent with zero Tracebacks.

Ports 8882 (main instance) and 8883 (fast TTL/cooldown instance); never touches :8770.
"""
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

import testkit

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_SRC = os.path.join(HERE, "agent.py")
PORT = 8882
PORT_FAST = 8883
MASTER_TOKEN = "pair-iso-master-token-8882-do-not-use"
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_UUID4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_PIN4_RE = re.compile(r"^[0-9]{4}$")
_RFC3339_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_OTHER_NONCE = "fedcba9876543210fedcba9876543210"


def make_proof(pin, ip, port, nonce):
    salt = f"coregauge-pair-v1|{ip}|{port}|{nonce}".encode("utf-8")
    return hashlib.pbkdf2_hmac("sha256", pin.encode("ascii"), salt, 100000, dklen=32).hex()

PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("  PASS ", name)
    else:
        FAIL += 1
        print("  FAIL ", name, ("-> " + str(detail)) if detail != "" else "")


def req_json(method, path, body=None, *, port=PORT, headers=None, timeout=10):
    """Send an HTTP request via urllib (no proxy) and return (status, parsed_json_or_raw)."""
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        if isinstance(body, (bytes, bytearray)):
            data = bytes(body)
        else:
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
    r = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        method=method,
        data=data,
        headers=hdrs,
    )
    try:
        with _OPENER.open(r, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            try:
                return resp.status, json.loads(raw)
            except ValueError:
                return resp.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        e.close()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw


def raw_http(payload, *, port=PORT, source_ip=None, timeout=3.0):
    """Send raw HTTP bytes on a fresh TCP socket and read until EOF/timeout.

    Returns (status_code_or_None, headers_dict_lower, body_bytes, eof_bool).
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if source_ip is not None:
            s.bind((source_ip, 0))
        s.connect(("127.0.0.1", port))
        try:
            s.sendall(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass
        chunks = []
        eof = False
        while True:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            except ConnectionResetError:
                eof = True
                break
            if not chunk:
                eof = True
                break
            chunks.append(chunk)
        raw = b"".join(chunks)
    finally:
        s.close()

    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        return None, {}, raw, eof
    lines = head.decode("iso-8859-1").split("\r\n")
    parts = lines[0].split(" ", 2)
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else None
    hdrs = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    return status, hdrs, body, eof


def parse_json_bytes(b):
    try:
        return json.loads(b.decode("utf-8"))
    except Exception:
        return b


def wrong_pin_for(pin):
    return f"{(int(pin) + 137) % 10000:04d}"


def run_main_instance():
    print("=== Main isolated agent (port %d, default 120s/60s) ===" % PORT)
    tmp, proc = testkit.start_agent(
        AGENT_SRC, PORT, MASTER_TOKEN,
        prefix="pulse_pair_iso_",
        wait_snapshot=True,
    )
    store_path = os.path.join(tmp, "paired_devices.json")
    log_path = os.path.join(tmp, "agent.log")
    minted_tokens = []
    try:
        st_h, health = req_json("GET", "/health")
        check("GET /health 200", st_h == 200 and isinstance(health, dict), (st_h, health))
        expected_pc = health["pcName"]
        expected_aid = health["agentId"]

        # ------------------------------------------------------------------
        # 1. GET /pair/discover (inactive, unauthenticated, no code leak)
        # ------------------------------------------------------------------
        print("--- 1. GET /pair/discover (inactive) ---")
        st, d = req_json("GET", "/pair/discover")
        check("discover inactive -> 200 without auth", st == 200, (st, d))
        check("discover exact keys (no code)",
              isinstance(d, dict) and set(d.keys()) == {
                  "ok", "version", "pcName", "agentId", "pairing", "expiresIn"
              } and "code" not in d, d)
        check("discover inactive values",
              d == {
                  "ok": True,
                  "version": 1,
                  "pcName": expected_pc,
                  "agentId": expected_aid,
                  "pairing": False,
                  "expiresIn": 0,
              }, d)
        st_badtok, d_badtok = req_json(
            "GET", "/pair/discover", headers={"X-Pulse-Token": "wrong-token"}
        )
        check("discover ignores wrong token -> 200",
              st_badtok == 200 and d_badtok.get("ok") is True, (st_badtok, d_badtok))

        # ------------------------------------------------------------------
        # 2. POST /pair/start: auth & loopback enforcement + check order
        # ------------------------------------------------------------------
        print("--- 2. POST /pair/start auth & loopback ---")
        st, d = req_json("POST", "/pair/start", {})
        check("start without token -> 401",
              st == 401 and d == {"ok": False, "error": "unauthorized"}, (st, d))
        st, d = req_json("POST", "/pair/start", {}, headers={"X-Pulse-Token": "wrong"})
        check("start with wrong token -> 401",
              st == 401 and d == {"ok": False, "error": "unauthorized"}, (st, d))

        # Non-ASCII token header must 401 cleanly (not crash)
        raw_nonascii = (
            b"POST /pair/start HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"X-Pulse-Token: caf\xc3\xa9\r\n"
            b"Content-Length: 2\r\n"
            b"Connection: close\r\n\r\n{}"
        )
        st_na, _, body_na, _ = raw_http(raw_nonascii)
        check("start with non-ASCII token -> 401",
              st_na == 401 and parse_json_bytes(body_na) == {"ok": False, "error": "unauthorized"},
              (st_na, body_na))

        # Loopback check: bind client to 127.0.0.2 (peer != 127.0.0.1/::1/::ffff:127.0.0.1)
        raw_non_lo_auth = (
            f"POST /pair/start HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{PORT}\r\n"
            f"X-Pulse-Token: {MASTER_TOKEN}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: 2\r\n"
            f"Connection: close\r\n\r\n{{}}"
        ).encode("ascii")
        st_lo, _, body_lo, _ = raw_http(raw_non_lo_auth, source_ip="127.0.0.2")
        check("start from non-loopback (127.0.0.2) with master token -> 403 loopback only",
              st_lo == 403 and parse_json_bytes(body_lo) == {"ok": False, "error": "loopback only"},
              (st_lo, body_lo))

        raw_non_lo_noauth = (
            f"POST /pair/start HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{PORT}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: 2\r\n"
            f"Connection: close\r\n\r\n{{}}"
        ).encode("ascii")
        st_lo2, _, body_lo2, _ = raw_http(raw_non_lo_noauth, source_ip="127.0.0.2")
        check("start from non-loopback without token -> 403 loopback only (before auth)",
              st_lo2 == 403 and parse_json_bytes(body_lo2) == {"ok": False, "error": "loopback only"},
              (st_lo2, body_lo2))

        # Empty body on /pair/start with master token succeeds
        st, d = req_json("POST", "/pair/start", b"", headers={"X-Pulse-Token": MASTER_TOKEN})
        check("start with empty body + master token -> 200",
              st == 200 and isinstance(d, dict)
              and set(d.keys()) == {"ok", "code", "expiresIn"}
              and d["ok"] is True
              and _PIN4_RE.fullmatch(str(d["code"])) is not None
              and d["expiresIn"] == 120,
              (st, d))
        pin1 = d["code"]

        # Discover while active: pairing=True, 1<=expiresIn<=120, pairNonce set, no code field
        st, disc = req_json("GET", "/pair/discover")
        check("discover while active -> pairing=True, 1<=expiresIn<=120, pairNonce set, no code key",
              st == 200 and isinstance(disc, dict)
              and set(disc.keys()) == {"ok", "version", "pcName", "agentId", "pairing", "expiresIn", "pairNonce"}
              and "code" not in disc
              and disc["ok"] is True
              and disc["pairing"] is True
              and isinstance(disc["expiresIn"], int)
              and 1 <= disc["expiresIn"] <= 120
              and _HEX32_RE.fullmatch(str(disc["pairNonce"])) is not None,
              (st, disc))
        nonce1 = disc["pairNonce"]
        proof1 = make_proof(pin1, "127.0.0.1", PORT, nonce1)

        # ------------------------------------------------------------------
        # 3. Relay-via 403 on all three paths (must NOT burn PIN or auth)
        # ------------------------------------------------------------------
        print("--- 3. Relay-via 403 guard on all three pairing endpoints ---")
        relay_err = {"ok": False, "error": "pairing is LAN-only"}
        st, d = req_json("GET", "/pair/discover", headers={"X-CoreGauge-Via-Relay": "1"})
        check("GET /pair/discover with X-CoreGauge-Via-Relay -> 403",
              st == 403 and d == relay_err, (st, d))

        st, d = req_json("POST", "/pair", {"proof": proof1, "nonce": nonce1, "label": "RelayPhone"},
                         headers={"X-CoreGauge-Via-Relay": "1"})
        check("POST /pair with X-CoreGauge-Via-Relay + valid proof -> 403",
              st == 403 and d == relay_err, (st, d))

        st, d = req_json("POST", "/pair", {"code": "bad-format"},
                         headers={"X-CoreGauge-Via-Relay": "1"})
        check("POST /pair with X-CoreGauge-Via-Relay + plaintext code -> 403 (relay before format)",
              st == 403 and d == relay_err, (st, d))

        st, d = req_json("POST", "/pair/start", {},
                         headers={"X-CoreGauge-Via-Relay": "1", "X-Pulse-Token": MASTER_TOKEN})
        check("POST /pair/start with X-CoreGauge-Via-Relay + token -> 403",
              st == 403 and d == relay_err, (st, d))

        st, d = req_json("POST", "/pair/start", {},
                         headers={"X-CoreGauge-Via-Relay": "1"})
        check("POST /pair/start with X-CoreGauge-Via-Relay without token -> 403 (relay before auth)",
              st == 403 and d == relay_err, (st, d))

        raw_relay_non_lo = (
            f"POST /pair/start HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{PORT}\r\n"
            f"X-CoreGauge-Via-Relay: 1\r\n"
            f"Content-Length: 2\r\n"
            f"Connection: close\r\n\r\n{{}}"
        ).encode("ascii")
        st_rlo, _, body_rlo, _ = raw_http(raw_relay_non_lo, source_ip="127.0.0.2")
        check("POST /pair/start relay + non-loopback -> 403 pairing is LAN-only (relay before loopback)",
              st_rlo == 403 and parse_json_bytes(body_rlo) == relay_err, (st_rlo, body_rlo))

        # ------------------------------------------------------------------
        # 4. Full happy path: POST /pair -> /snapshot with minted token,
        #    0600 file mode, hash-only storage, one-shot reuse fails
        # ------------------------------------------------------------------
        print("--- 4. Happy path, /snapshot auth, file mode 0600, one-shot reuse ---")
        # Bare plaintext code and stale nonce rejected without burning PIN/attempts
        st_pl, d_pl = req_json("POST", "/pair", {"code": pin1})
        check("POST /pair bare plaintext code -> 400 host-bound pairing proof required",
              st_pl == 400 and d_pl == {"ok": False, "error": "host-bound pairing proof required"},
              (st_pl, d_pl))
        st_sn, d_sn = req_json("POST", "/pair", {"proof": proof1, "nonce": _OTHER_NONCE})
        check("POST /pair stale nonce -> 403 pairing session changed",
              st_sn == 403 and d_sn == {"ok": False, "error": "pairing session changed"},
              (st_sn, d_sn))

        st, pr = req_json("POST", "/pair", {
            "proof": proof1,
            "nonce": nonce1,
            "label": "  Liam's Phone\x07\n ",
        })
        check("POST /pair happy path (host-bound proof, PIN not burned by relay/plaintext/stale checks) -> 200",
              st == 200 and isinstance(pr, dict)
              and set(pr.keys()) == {"ok", "version", "token", "clientId", "pcName", "agentId"}
              and pr["ok"] is True
              and pr["version"] == 1
              and _HEX64_RE.fullmatch(str(pr["token"])) is not None
              and _UUID4_RE.fullmatch(str(pr["clientId"])) is not None
              and pr["pcName"] == expected_pc
              and pr["agentId"] == expected_aid,
              (st, pr))
        scoped_tok = pr["token"]
        client_id = pr["clientId"]
        minted_tokens.append(scoped_tok)
        check("minted token differs from master token", scoped_tok != MASTER_TOKEN)

        # One-shot reuse must fail and discover must now report inactive (no pairNonce)
        st, disc_after = req_json("GET", "/pair/discover")
        check("discover after redemption -> pairing=False, expiresIn=0, no pairNonce",
              st == 200 and disc_after["pairing"] is False and disc_after["expiresIn"] == 0
              and "pairNonce" not in disc_after,
              (st, disc_after))

        st, reuse = req_json("POST", "/pair", {"proof": proof1, "nonce": nonce1})
        check("one-shot reuse of consumed proof -> 403 pairing not active",
              st == 403 and reuse == {"ok": False, "error": "pairing not active"},
              (st, reuse))

        # Minted token works on /snapshot (and master token still works)
        st, snap = req_json("GET", "/snapshot", headers={"X-Pulse-Token": scoped_tok})
        check("GET /snapshot with minted scoped token -> 200",
              st == 200 and isinstance(snap, dict) and "cpu" in snap and "memory" in snap,
              (st, type(snap).__name__))
        st, snap_m = req_json("GET", "/snapshot", headers={"X-Pulse-Token": MASTER_TOKEN})
        check("GET /snapshot with master token still -> 200",
              st == 200 and isinstance(snap_m, dict) and "cpu" in snap_m,
              (st, type(snap_m).__name__))

        # Scoped token also authorized for POST /pair/start on loopback
        st, start_scoped = req_json("POST", "/pair/start", {}, headers={"X-Pulse-Token": scoped_tok})
        check("POST /pair/start with minted scoped token -> 200",
              st == 200 and start_scoped.get("ok") is True
              and _PIN4_RE.fullmatch(str(start_scoped.get("code"))) is not None,
              (st, start_scoped))

        # File mode 0600 and no plaintext token in paired_devices.json
        check("paired_devices.json exists", os.path.exists(store_path))
        mode = os.stat(store_path).st_mode & 0o777
        check("paired_devices.json mode is 0600", mode == 0o600, oct(mode))
        raw_store = open(store_path, encoding="utf-8").read()
        check("paired_devices.json contains no plaintext minted token",
              scoped_tok not in raw_store and MASTER_TOKEN not in raw_store)
        store_json = json.loads(raw_store)
        expected_hash = hashlib.sha256(scoped_tok.encode("utf-8")).hexdigest()
        devs = store_json.get("devices", [])
        check("paired_devices.json schema & SHA-256 hash",
              store_json.get("version") == 1
              and len(devs) == 1
              and devs[0]["id"] == client_id
              and devs[0]["label"] == "Liam's Phone"
              and devs[0]["tokenSha256"] == expected_hash
              and devs[0]["ip"] == "127.0.0.1"
              and _RFC3339_UTC_RE.fullmatch(devs[0]["createdAt"]) is not None
              and _RFC3339_UTC_RE.fullmatch(devs[0]["lastUsedAt"]) is not None,
              store_json)

        # --pair CLI against the running isolated agent
        print("--- 5. --pair CLI subprocess ---")
        cli_proc = subprocess.run(
            [sys.executable, os.path.join(tmp, "agent.py"), "--pair"],
            cwd=tmp, capture_output=True, text=True, timeout=15,
        )
        m_pin = re.search(r"Pairing code:\s*([0-9]{4})", cli_proc.stdout)
        check("--pair CLI exits 0 and prints 4-digit PIN + 120 s",
              cli_proc.returncode == 0 and m_pin is not None and "120 s" in cli_proc.stdout,
              (cli_proc.returncode, cli_proc.stdout, cli_proc.stderr))
        if m_pin:
            cli_pin = m_pin.group(1)
            _, disc_cli = req_json("GET", "/pair/discover")
            n_cli = disc_cli["pairNonce"]
            st, pr_cli = req_json("POST", "/pair", {
                "proof": make_proof(cli_pin, "127.0.0.1", PORT, n_cli),
                "nonce": n_cli,
                "label": None,
            })
            check("PIN printed by --pair CLI redeems via POST /pair proof (null label -> default)",
                  st == 200 and pr_cli.get("ok") is True and _HEX64_RE.fullmatch(pr_cli.get("token", "")) is not None,
                  (st, pr_cli))
            if st == 200:
                minted_tokens.append(pr_cli["token"])
                st_s2, _ = req_json("GET", "/snapshot", headers={"X-Pulse-Token": pr_cli["token"]})
                check("token from --pair CLI redemption opens /snapshot", st_s2 == 200, st_s2)

        # ------------------------------------------------------------------
        # 6. Wrong-proof 401 remainingAttempts, 5th -> 429 retryAfter, cooldown
        # ------------------------------------------------------------------
        print("--- 6. Rate limiting: 4x 401 remainingAttempts, 5th 429 retryAfter, cooldown ---")
        st, s_rl = req_json("POST", "/pair/start", {}, headers={"X-Pulse-Token": MASTER_TOKEN})
        check("start session for rate-limit test -> 200", st == 200, (st, s_rl))
        pin_rl = s_rl["code"]
        _, disc_rl = req_json("GET", "/pair/discover")
        nonce_rl = disc_rl["pairNonce"]
        good_rl_proof = make_proof(pin_rl, "127.0.0.1", PORT, nonce_rl)
        forwarded_rl_proof = make_proof(pin_rl, "192.168.1.99", PORT, nonce_rl)
        bad_proof = make_proof(wrong_pin_for(pin_rl), "127.0.0.1", PORT, nonce_rl)

        # Plaintext code must return 400 "host-bound pairing proof required" and burn ZERO attempts
        st_pc, d_pc = req_json("POST", "/pair", {"code": pin_rl})
        check("bad /pair payload (plaintext code) -> 400 host-bound pairing proof required",
              st_pc == 400 and d_pc == {"ok": False, "error": "host-bound pairing proof required"},
              (st_pc, d_pc))

        # Malformed proofs/nonces & bad label types must return 400 and burn ZERO attempts
        for desc, bad_body in (
            ("missing proof/nonce", {}),
            ("null proof", {"proof": None, "nonce": nonce_rl}),
            ("short proof", {"proof": "abc", "nonce": nonce_rl}),
            ("uppercase proof", {"proof": "A" * 64, "nonce": nonce_rl}),
            ("bad nonce", {"proof": bad_proof, "nonce": "short"}),
            ("int label", {"proof": bad_proof, "nonce": nonce_rl, "label": 123}),
            ("list label", {"proof": bad_proof, "nonce": nonce_rl, "label": ["a"]}),
            ("dict label", {"proof": bad_proof, "nonce": nonce_rl, "label": {"a": 1}}),
            ("bool label", {"proof": bad_proof, "nonce": nonce_rl, "label": True}),
        ):
            st_b, d_b = req_json("POST", "/pair", bad_body)
            check(f"bad /pair payload ({desc}) -> 400 invalid pairing proof format",
                  st_b == 400 and d_b == {"ok": False, "error": "invalid pairing proof format"},
                  (st_b, d_b))

        # Stale nonce burns ZERO attempts
        st_st, d_st = req_json("POST", "/pair", {"proof": good_rl_proof, "nonce": _OTHER_NONCE})
        check("stale nonce -> 403 pairing session changed (burns 0)",
              st_st == 403 and d_st == {"ok": False, "error": "pairing session changed"},
              (st_st, d_st))

        # 4 wrong tries (attempt 1 is a forwarded proof bound to a rogue IP) -> 401 remainingAttempts 4..1
        for attempt, expected_rem in enumerate((4, 3, 2, 1), start=1):
            p_try = forwarded_rl_proof if attempt == 1 else bad_proof
            st_w, d_w = req_json("POST", "/pair", {"proof": p_try, "nonce": nonce_rl})
            check(f"wrong attempt {attempt} -> 401 remainingAttempts={expected_rem}",
                  st_w == 401 and d_w == {
                      "ok": False,
                      "error": "invalid pairing code",
                      "remainingAttempts": expected_rem,
                  },
                  (st_w, d_w))

        st_d4, d4 = req_json("GET", "/pair/discover")
        check("discover still active after 4 wrong tries",
              st_d4 == 200 and d4["pairing"] is True and d4["expiresIn"] >= 1, (st_d4, d4))

        # 5th wrong try -> 429 retryAfter 60 & clears PIN + pairNonce
        st_5, d_5 = req_json("POST", "/pair", {"proof": bad_proof, "nonce": nonce_rl})
        check("5th wrong attempt -> 429 retryAfter=60",
              st_5 == 429 and d_5 == {
                  "ok": False,
                  "error": "too many attempts",
                  "retryAfter": 60,
              },
              (st_5, d_5))

        # During cooldown: discover is inactive (no pairNonce); valid old proof -> 429; bad format -> 400
        st_dc, dc = req_json("GET", "/pair/discover")
        check("discover during cooldown -> pairing=False, expiresIn=0, no pairNonce",
              st_dc == 200 and dc["pairing"] is False and dc["expiresIn"] == 0
              and "pairNonce" not in dc, (st_dc, dc))

        st_cd, d_cd = req_json("POST", "/pair", {"proof": good_rl_proof, "nonce": nonce_rl})
        check("POST /pair with old valid proof during cooldown -> 429 retryAfter in 1..60",
              st_cd == 429 and isinstance(d_cd, dict)
              and set(d_cd.keys()) == {"ok", "error", "retryAfter"}
              and d_cd["ok"] is False
              and d_cd["error"] == "too many attempts"
              and isinstance(d_cd["retryAfter"], int)
              and 1 <= d_cd["retryAfter"] <= 60,
              (st_cd, d_cd))

        st_bf, d_bf = req_json("POST", "/pair", {"proof": "bad", "nonce": nonce_rl})
        check("POST /pair with bad proof during cooldown -> 400 (format before cooldown)",
              st_bf == 400 and d_bf == {"ok": False, "error": "invalid pairing proof format"},
              (st_bf, d_bf))

        # /pair/start during cooldown clears cooldown and starts a fresh PIN + nonce
        st_rs, d_rs = req_json("POST", "/pair/start", {}, headers={"X-Pulse-Token": MASTER_TOKEN})
        check("POST /pair/start resets cooldown -> 200",
              st_rs == 200 and _PIN4_RE.fullmatch(str(d_rs.get("code"))) is not None, (st_rs, d_rs))
        _, disc_rs = req_json("GET", "/pair/discover")
        n_rs = disc_rs["pairNonce"]
        st_ok2, d_ok2 = req_json("POST", "/pair", {
            "proof": make_proof(d_rs["code"], "127.0.0.1", PORT, n_rs),
            "nonce": n_rs,
            "label": "ResetCheck",
        })
        check("POST /pair succeeds immediately after /pair/start resets cooldown",
              st_ok2 == 200 and d_ok2.get("ok") is True, (st_ok2, d_ok2))
        if st_ok2 == 200:
            minted_tokens.append(d_ok2["token"])

        # ------------------------------------------------------------------
        # 7. 400/413 HTTP framing and bad JSON shapes on all pairing paths
        # ------------------------------------------------------------------
        print("--- 7. 400/413 framing and bad JSON shapes ---")
        # Transfer-Encoding: chunked on GET /pair/discover, POST /pair, POST /pair/start
        for method, path in (("GET", "/pair/discover"), ("POST", "/pair"), ("POST", "/pair/start")):
            req_bytes = (
                f"{method} {path} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{PORT}\r\n"
                f"X-Pulse-Token: {MASTER_TOKEN}\r\n"
                f"Transfer-Encoding: chunked\r\n"
                f"\r\n"
                f"2\r\n{{}}\r\n0\r\n\r\n"
            ).encode("ascii")
            st_f, hdrs_f, body_f, eof_f = raw_http(req_bytes)
            check(f"{method} {path} Transfer-Encoding: chunked -> 400 + close",
                  st_f == 400
                  and parse_json_bytes(body_f) == {"ok": False, "error": "transfer-encoding not supported"}
                  and (eof_f or hdrs_f.get("connection", "").lower() == "close"),
                  (st_f, hdrs_f, body_f, eof_f))

        # Bad / ambiguous Content-Length on GET /pair/discover, POST /pair, POST /pair/start
        for method, path in (("GET", "/pair/discover"), ("POST", "/pair"), ("POST", "/pair/start")):
            for label, cl_hdr in (("non-numeric", "Content-Length: nope"),
                                  ("conflicting", "Content-Length: 2\r\nContent-Length: 4")):
                req_bytes = (
                    f"{method} {path} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{PORT}\r\n"
                    f"X-Pulse-Token: {MASTER_TOKEN}\r\n"
                    f"{cl_hdr}\r\n\r\n{{}}"
                ).encode("ascii")
                st_f, hdrs_f, body_f, eof_f = raw_http(req_bytes)
                check(f"{method} {path} {label} Content-Length -> 400 + close",
                      st_f == 400
                      and parse_json_bytes(body_f) == {"ok": False, "error": "invalid content-length"}
                      and (eof_f or hdrs_f.get("connection", "").lower() == "close"),
                      (st_f, hdrs_f, body_f, eof_f))

        # Oversized body (>65536 bytes) -> 413 body too large on POST /pair and POST /pair/start
        for path in ("/pair", "/pair/start"):
            req_bytes = (
                f"POST {path} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{PORT}\r\n"
                f"X-Pulse-Token: {MASTER_TOKEN}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: 70000\r\n\r\n"
            ).encode("ascii")
            st_f, hdrs_f, body_f, eof_f = raw_http(req_bytes)
            check(f"POST {path} Content-Length 70000 -> 413 body too large + close",
                  st_f == 413
                  and parse_json_bytes(body_f) == {"ok": False, "error": "body too large"}
                  and (eof_f or hdrs_f.get("connection", "").lower() == "close"),
                  (st_f, hdrs_f, body_f, eof_f))

        # Malformed JSON -> 400 malformed JSON on POST /pair and POST /pair/start
        for path in ("/pair", "/pair/start"):
            st_m, d_m = req_json("POST", path, b"{not-valid-json",
                                 headers={"X-Pulse-Token": MASTER_TOKEN,
                                          "Content-Type": "application/json"})
            check(f"POST {path} malformed JSON -> 400 malformed JSON",
                  st_m == 400 and d_m == {"ok": False, "error": "malformed JSON"},
                  (st_m, d_m))

        # Valid non-object JSON -> 400 body must be a JSON object on POST /pair and POST /pair/start
        for path in ("/pair", "/pair/start"):
            for raw_val in (b"[]", b'"hello"', b"123", b"true", b"null"):
                st_n, d_n = req_json("POST", path, raw_val,
                                     headers={"X-Pulse-Token": MASTER_TOKEN,
                                              "Content-Type": "application/json"})
                check(f"POST {path} non-object JSON {raw_val.decode()} -> 400",
                      st_n == 400 and d_n == {"ok": False, "error": "body must be a JSON object"},
                      (st_n, d_n))

        # Unknown /pair/* route still includes ok: false
        st_u1, d_u1 = req_json("GET", "/pair/unknown", headers={"X-Pulse-Token": MASTER_TOKEN})
        check("GET /pair/unknown (auth) -> 404 with ok:false",
              st_u1 == 404 and d_u1 == {"ok": False, "error": "not found"}, (st_u1, d_u1))
        st_u2, d_u2 = req_json("POST", "/pair/unknown", {}, headers={"X-Pulse-Token": MASTER_TOKEN})
        check("POST /pair/unknown (auth) -> 404 with ok:false",
              st_u2 == 404 and d_u2 == {"ok": False, "error": "not found"}, (st_u2, d_u2))

        # ------------------------------------------------------------------
        # 8. Audit log & no secret leaks & health check
        # ------------------------------------------------------------------
        print("--- 8. Audit log, leak sweep, and agent health ---")
        st_end, _ = req_json("GET", "/health")
        check("agent still healthy after all checks", st_end == 200, st_end)

        log_text = open(log_path, encoding="utf-8").read() if os.path.exists(log_path) else ""
        check("agent.log has AUDIT PAIR ok for paired clientId",
              f"AUDIT PAIR ok: clientId={client_id}" in log_text)
        check("agent.log has AUDIT PAIR LOCKOUT", "AUDIT PAIR LOCKOUT" in log_text)
        check("agent.log has AUDIT PAIR START", "AUDIT PAIR START" in log_text)
        check("agent.log contains no plaintext tokens (master or minted)",
              MASTER_TOKEN not in log_text and all(t not in log_text for t in minted_tokens))
        check("agent.log contains no Traceback", "Traceback" not in log_text)
    finally:
        stderr = testkit.stop_agent(tmp, proc)
        check("main isolated agent stderr has no Traceback", "Traceback" not in stderr, stderr[-300:])


def run_fast_ttl_and_cooldown_instance():
    print("=== Fast-TTL/cooldown isolated agent (port %d, ttl=1.2s, cooldown=1.5s) ===" % PORT_FAST)
    tmp, proc = testkit.start_agent(
        AGENT_SRC, PORT_FAST, MASTER_TOKEN,
        prefix="pulse_pair_fast_",
        env={
            "PULSE_PAIRING_TTL_SECONDS": "1.2",
            "PULSE_PAIRING_COOLDOWN_SECONDS": "1.5",
        },
    )
    try:
        # 1. PIN expiry (1.2 s window, no 120 s sleep)
        print("--- 9. PIN expiry (1.2 s TTL hook) ---")
        st, s_exp = req_json("POST", "/pair/start", {},
                             port=PORT_FAST, headers={"X-Pulse-Token": MASTER_TOKEN})
        check("fast-TTL /pair/start -> 200, expiresIn=2",
              st == 200 and s_exp.get("ok") is True
              and _PIN4_RE.fullmatch(str(s_exp.get("code"))) is not None
              and s_exp.get("expiresIn") == 2,
              (st, s_exp))
        pin_exp = s_exp["code"]

        st, d_live = req_json("GET", "/pair/discover", port=PORT_FAST)
        check("discover immediately active (expiresIn in 1..2, pairNonce set)",
              st == 200 and d_live["pairing"] is True and 1 <= d_live["expiresIn"] <= 2
              and _HEX32_RE.fullmatch(str(d_live.get("pairNonce", ""))) is not None,
              (st, d_live))
        n_exp = d_live["pairNonce"]
        p_exp = make_proof(pin_exp, "127.0.0.1", PORT_FAST, n_exp)

        time.sleep(1.4)

        st, d_dead = req_json("GET", "/pair/discover", port=PORT_FAST)
        check("discover after 1.2s TTL expiry -> pairing=False, expiresIn=0, no pairNonce",
              st == 200 and d_dead["pairing"] is False and d_dead["expiresIn"] == 0
              and "pairNonce" not in d_dead,
              (st, d_dead))

        st, r_dead = req_json("POST", "/pair", {"proof": p_exp, "nonce": n_exp}, port=PORT_FAST)
        check("POST /pair with expired proof -> 403 pairing not active",
              st == 403 and r_dead == {"ok": False, "error": "pairing not active"},
              (st, r_dead))

        # 2. Cooldown expiry (1.5 s cooldown hook, no 60 s sleep)
        print("--- 10. Cooldown expiry (1.5 s cooldown hook) ---")
        st, s_cd = req_json("POST", "/pair/start", {},
                            port=PORT_FAST, headers={"X-Pulse-Token": MASTER_TOKEN})
        check("fast-cooldown /pair/start -> 200", st == 200, (st, s_cd))
        pin_cd = s_cd["code"]
        _, d_cd0 = req_json("GET", "/pair/discover", port=PORT_FAST)
        n_cd = d_cd0["pairNonce"]
        good_cd_p = make_proof(pin_cd, "127.0.0.1", PORT_FAST, n_cd)
        bad_cd_p = make_proof(wrong_pin_for(pin_cd), "127.0.0.1", PORT_FAST, n_cd)

        for rem in (4, 3, 2, 1):
            st_w, d_w = req_json("POST", "/pair", {"proof": bad_cd_p, "nonce": n_cd}, port=PORT_FAST)
            check(f"fast-cooldown wrong attempt -> 401 remainingAttempts={rem}",
                  st_w == 401 and d_w.get("remainingAttempts") == rem, (st_w, d_w))

        st_5, d_5 = req_json("POST", "/pair", {"proof": bad_cd_p, "nonce": n_cd}, port=PORT_FAST)
        check("fast-cooldown 5th wrong attempt -> 429 retryAfter=2",
              st_5 == 429 and d_5 == {
                  "ok": False,
                  "error": "too many attempts",
                  "retryAfter": 2,
              },
              (st_5, d_5))

        st_mid, d_mid = req_json("POST", "/pair", {"proof": good_cd_p, "nonce": n_cd}, port=PORT_FAST)
        check("during fast cooldown -> 429 too many attempts",
              st_mid == 429 and d_mid.get("error") == "too many attempts", (st_mid, d_mid))

        time.sleep(1.7)

        st_post, d_post = req_json("POST", "/pair", {"proof": good_cd_p, "nonce": n_cd}, port=PORT_FAST)
        check("after fast cooldown expires, PIN stays cleared -> 403 pairing not active",
              st_post == 403 and d_post == {"ok": False, "error": "pairing not active"},
              (st_post, d_post))

        st_dpost, d_dpost = req_json("GET", "/pair/discover", port=PORT_FAST)
        check("discover after cooldown expiry -> pairing=False, expiresIn=0, no pairNonce",
              st_dpost == 200 and d_dpost["pairing"] is False and d_dpost["expiresIn"] == 0
              and "pairNonce" not in d_dpost,
              (st_dpost, d_dpost))
    finally:
        stderr = testkit.stop_agent(tmp, proc)
        check("fast-TTL isolated agent stderr has no Traceback", "Traceback" not in stderr, stderr[-300:])


def main():
    run_main_instance()
    run_fast_ttl_and_cooldown_instance()
    print(f"\nRESULT: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
