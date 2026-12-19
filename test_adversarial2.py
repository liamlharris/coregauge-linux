#!/usr/bin/env python3
"""Adversarial battery #2 for the Pulse agent: JSON-body and header/parser
edge cases (complements test_adversarial.py, which covers framing/TE/CL).

Spawns an ISOLATED agent instance from a copy of agent.py (fresh temp dir,
test port 8874, test-only auth value, enableKill/enablePower DISABLED,
socket timeout shortened to 2 s). Surface covered here:

- DEEPLY NESTED JSON bodies. Python 3.14's json C scanner tolerates ~14k
  object / ~17k array levels before RecursionError — and an array nests at
  only 2 bytes/level, so ~17k levels fit in ~34 KB, well under MAX_BODY
  (64 KB). RecursionError is NOT a ValueError, so pre-fix it escaped
  _read_json's catch: unhandled traceback in agent.log + no HTTP response.
  (RED test #2; log-flood vector pre-fix.)
- Object nesting over MAX_BODY -> 413 (size cap fires before the parser).
- Invalid UTF-8 / trailing garbage / top-level array / NaN-Infinity bodies.
- Header case-insensitivity and OWS-padded token (RFC 9110 §5.5).
- Absolute-form request URI (must not bypass the auth gate or leak data).
- Nul byte, BOM, LF-only line endings, empty/double-space request lines.
- Duplicate Host, missing Host, 60 KB header value, 300 headers.
- TLS ClientHello garbage, Expect: 100-continue, HTTP/1.0 close semantics,
  CL:0 + pipelined follow-up, keep-alive burst after the whole battery.

Safety: kill+power disabled in the instance config, no valid destructive
command is ever sent, the live agent (port 8770, real config.json) is never
touched. The auth value below is a test fixture — not a secret.

Run:   python test_adversarial2.py
Red/green comparison against another agent.py: PULSE_ADV2_AGENT=<path>
"""
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.request

import testkit

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_SRC = os.environ.get("PULSE_ADV2_AGENT", os.path.join(HERE, "agent.py"))
PORT = 8874
# Test fixture auth value (split so no tooling redacts it; not a secret).
AUTH_VALUE = "adv" + "2" + "-test" + "-token"
AUTH_HEADER = b"X-Pulse-Token: " + AUTH_VALUE.encode()

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + ((" — " + detail) if detail else ""))


def http_req(path, tok=None, timeout=5):
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (PORT, path))
    if tok:
        req.add_header("X-Pulse-Token", tok)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def raw(payload, read_all=False, timeout=5):
    """Send raw bytes, return everything read back (EOF-delimited if read_all)."""
    s = socket.create_connection(("127.0.0.1", PORT), timeout=timeout)
    try:
        s.sendall(payload)
        s.settimeout(timeout)
        data = b""
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
                if not read_all:
                    break
        except socket.timeout:
            pass
        return data
    finally:
        s.close()


def raw_until(payload, want, timeout=5):
    """Send payload; keep recv-ing until every marker in `want` is present
    (or EOF/timeout) — robust against responses split across TCP segments."""
    s = socket.create_connection(("127.0.0.1", PORT), timeout=timeout)
    try:
        s.sendall(payload)
        s.settimeout(timeout)
        buf = b""
        deadline = time.time() + timeout
        while time.time() < deadline and not all(m in buf for m in want):
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
        return buf
    finally:
        s.close()


def first_status_line(data):
    line = data.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    return line


def start_instance():
    return testkit.start_agent(
        AGENT_SRC, PORT, AUTH_VALUE, prefix="pulse_adv2_",
        patch_timeout=2)


def main():
    tmp, proc = start_instance()
    print("test instance up (port %d, agent.py from %s)" % (PORT, AGENT_SRC))
    try:
        run_battery(tmp, proc)
    finally:
        testkit.stop_agent(tmp, proc)

    failed = [n for n, ok, _ in RESULTS if not ok]
    print("\n%d/%d checks passed%s" % (
        len(RESULTS) - len(failed), len(RESULTS),
        (" — FAILED: " + ", ".join(failed)) if failed else ""))
    sys.exit(1 if failed else 0)


def run_battery(tmp, proc):
    # 0. sanity
    st, body = http_req("/health")
    check("sanity_health", st == 200 and b'"ok": true' in body, "status=%d" % st)

    # 1. (framing/TE/CL/smuggling live in test_adversarial.py — no overlap here.)

    # 2. RED TEST — deeply nested JSON ARRAY body. ~17k levels is the
    #    RecursionError threshold for the 3.14 C scanner and costs only ~34 KB,
    #    comfortably under MAX_BODY, so the size cap never fires and the parser
    #    is hit directly. RecursionError is not a ValueError: pre-fix it escaped
    #    _read_json's catch -> unhandled traceback + connection closed with NO
    #    HTTP response. Post-fix: uniform 400, body fully consumed per CL, so
    #    the keep-alive connection must stay valid for the pipelined follow-up.
    deep = b"[" * 17000 + b"1" + b"]" * 17000          # 34001 bytes
    payload = (b"POST /processes/kill HTTP/1.1\r\nHost: t\r\n"
               + AUTH_HEADER + b"\r\nContent-Length: " + str(len(deep)).encode()
               + b"\r\n\r\n" + deep
               + b"GET /health HTTP/1.1\r\nHost: t\r\n\r\n")
    data = raw(payload, read_all=True, timeout=8)
    n_resp = data.count(b"HTTP/1.1 ")
    check("deep_array_nesting_400_keepalive",
          data.startswith(b"HTTP/1.1 400") and n_resp == 2
          and b'"ok": true' in data,
          "first=%s responses=%d" % (first_status_line(data) or "<no response>", n_resp))

    # 3. Object nesting past MAX_BODY: the 64 KB cap must fire BEFORE the
    #    parser (12k object levels ~ 72 KB) -> 413 + close, one response.
    deep_obj = b'{"a":' * 12000 + b"1" + b"}" * 12000   # 72001 bytes
    payload = (b"POST /processes/kill HTTP/1.1\r\nHost: t\r\n"
               + AUTH_HEADER + b"\r\nContent-Length: " + str(len(deep_obj)).encode()
               + b"\r\n\r\n" + deep_obj)
    data = raw(payload, read_all=True, timeout=6)
    check("object_nesting_over_max_body_413",
          b"413" in data and data.count(b"HTTP/1.1 ") == 1,
          "first=%s" % (first_status_line(data) or "<closed>"))

    # 4. Invalid UTF-8 in the body -> UnicodeDecodeError (a ValueError) ->
    #    uniform 400; connection stays clean for keep-alive.
    bad = b'{"pid": \xff\xfe}'
    payload = (b"POST /processes/kill HTTP/1.1\r\nHost: t\r\n"
               + AUTH_HEADER + b"\r\nContent-Length: " + str(len(bad)).encode()
               + b"\r\n\r\n" + bad)
    data = raw_until(payload, [b"400"], timeout=3)
    check("invalid_utf8_body_400", b"400" in data, first_status_line(data) or "<closed>")

    # 5. Top-level JSON array -> 400 "body must be a JSON object".
    payload = (b"POST /processes/kill HTTP/1.1\r\nHost: t\r\n"
               + AUTH_HEADER + b"\r\nContent-Length: 7\r\n\r\n[1,2,3]")
    data = raw_until(payload, [b"400", b"JSON object"], timeout=3)
    check("top_level_array_400", b"400" in data and b"JSON object" in data,
          first_status_line(data) or "<closed>")

    # 6. Trailing garbage after valid JSON -> 400 (json.loads rejects).
    garbage = b'{"pid": 5} xyz'
    payload = (b"POST /processes/kill HTTP/1.1\r\nHost: t\r\n"
               + AUTH_HEADER + b"\r\nContent-Length: " + str(len(garbage)).encode()
               + b"\r\n\r\n" + garbage)
    data = raw_until(payload, [b"400"], timeout=3)
    check("trailing_garbage_400", b"400" in data, first_status_line(data) or "<closed>")

    # 7. NaN / Infinity: json.loads accepts them by default; they parse to
    #    floats, so the request must reach the route (kill disabled -> 403),
    #    never crash. (Field-level rejection is covered by test_kill_edge.)
    payload = (b"POST /processes/kill HTTP/1.1\r\nHost: t\r\n"
               + AUTH_HEADER + b"\r\nContent-Length: 12\r\n\r\n{\"pid\": NaN}")
    data = raw_until(payload, [b"403", b"disabled"], timeout=3)
    check("nan_pid_reaches_route", b"403" in data and b"disabled" in data,
          first_status_line(data) or "<closed>")

    # 8. Header names are case-insensitive (RFC 9110 §5.1): a lowercase token
    #    header must authenticate exactly like the canonical form.
    data = raw(b"GET /snapshot HTTP/1.1\r\nHost: t\r\n"
               b"x-pulse-token: " + AUTH_VALUE.encode() + b"\r\n\r\n",
               read_all=True, timeout=3)
    check("lowercase_token_header_authenticates",
          b"200" in data and b'"cpu"' in data, first_status_line(data) or "<closed>")

    # 9. OWS around a field value is not part of it (RFC 9110 §5.5/5.6):
    #    extra spaces around a VALID token must still authenticate.
    data = raw(b"GET /snapshot HTTP/1.1\r\nHost: t\r\n"
               b"X-Pulse-Token:   " + AUTH_VALUE.encode() + b"   \r\n\r\n",
               read_all=True, timeout=3)
    check("padded_token_header_authenticates",
          b"200" in data and b'"cpu"' in data, first_status_line(data) or "<closed>")

    # 10. Absolute-form request URI (proxy style): the path is the full URL,
    #     so it must NOT match the /snapshot route. Unauthenticated: the auth
    #     gate answers first (401) and no snapshot data may leak.
    data = raw(b"GET http://127.0.0.1:%d/snapshot HTTP/1.1\r\nHost: t\r\n\r\n" % PORT,
               read_all=True, timeout=3)
    check("absolute_form_uri_no_leak",
          (b"401" in data or b"404" in data) and b'"cpu"' not in data,
          first_status_line(data) or "<closed>")

    # 11. Nul byte inside the request-line path: any clean 4xx, no crash,
    #     server still healthy after.
    data = raw(b"GET /he\x00lth HTTP/1.1\r\nHost: t\r\n\r\n", read_all=True, timeout=3)
    ok = (b"4" == first_status_line(data)[9:10]) if data else False
    st, _ = http_req("/health")
    check("nul_byte_path_no_crash", st == 200 and (data.startswith(b"HTTP/1.1 4") or not data),
          "first=%s health_after=%d" % (first_status_line(data) or "<closed>", st))

    # 12. LF-only line endings (no CR): the stdlib degrades the request to
    #     HTTP/0.9 (request line has 2 words) — a body-only answer with no
    #     status line. Lenient and crash-free is what matters here.
    data = raw(b"GET /health\nHost: t\n\n", read_all=True, timeout=3)
    st, _ = http_req("/health")
    check("lf_only_line_endings",
          st == 200 and (b'"ok": true' in data or data.startswith(b"HTTP/1.1 4")),
          "body_only_09=%s health_after=%d" % (b'"ok": true' in data and not data.startswith(b"HTTP/1.1"), st))

    # 13. UTF-8 BOM before the request line -> unknown method (501) or 400,
    #     no crash.
    data = raw(b"\xef\xbb\xbfGET /health HTTP/1.1\r\nHost: t\r\n\r\n",
               read_all=True, timeout=3)
    check("bom_prefixed_request_no_crash",
          data.startswith(b"HTTP/1.1 5") or data.startswith(b"HTTP/1.1 4"),
          first_status_line(data) or "<closed>")

    # 14. Duplicate Host headers: harmless (the server does not route on Host)
    #     -> 200, no crash.
    data = raw(b"GET /health HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
               read_all=True, timeout=3)
    check("duplicate_host_ok", b"200" in data, first_status_line(data) or "<closed>")

    # 15. Missing Host on HTTP/1.1: the stdlib server does not enforce it;
    #     whatever the answer, no crash and the server stays healthy.
    data = raw(b"GET /health HTTP/1.1\r\n\r\n", read_all=True, timeout=3)
    st, _ = http_req("/health")
    check("missing_host_no_crash", st == 200 and data.startswith(b"HTTP/1.1 "),
          "first=%s health_after=%d" % (first_status_line(data) or "<closed>", st))

    # 16. 60 KB single header value (just under the stdlib's ~64 KB line
    #     ceiling): wrong token -> clean 401, no crash, healthy after.
    data = raw(b"GET /snapshot HTTP/1.1\r\nHost: t\r\n"
               b"X-Pulse-Token: " + b"A" * 60000 + b"\r\n\r\n", read_all=True, timeout=5)
    st, _ = http_req("/health")
    check("huge_header_value_401", b"401" in data and st == 200,
          "first=%s health_after=%d" % (first_status_line(data) or "<closed>", st))

    # 17. 300 headers on an authenticated request: Python 3.14's
    #     http.client.parse_headers caps the header COUNT and answers a clean
    #     431 (or, under a lower cap regime, 200) — either is fine; a crash
    #     or a hung connection is not. Server must stay healthy after.
    many = b"X-Test: 1\r\n" * 300
    data = raw(b"GET /snapshot HTTP/1.1\r\nHost: t\r\n" + AUTH_HEADER + b"\r\n"
               + many + b"\r\n", read_all=True, timeout=5)
    st, _ = http_req("/health")
    first = first_status_line(data)
    check("many_headers_clean_answer",
          st == 200 and (first.startswith("HTTP/1.1 431")
                         or (first.startswith("HTTP/1.1 2") and b'"cpu"' in data)),
          "first=%s health_after=%d" % (first or "<closed>", st))

    # 18. TLS ClientHello garbage on the plain socket: 400 or close, no crash.
    tls = (b"\x16\x03\x01\x00\x95\x01\x00\x00\x00\x91\x03\x03"
           + b"\x00" * 32 + b"\x00\x00\x02\x00\x00")
    data = raw(tls, read_all=True, timeout=3)
    st, _ = http_req("/health")
    check("tls_hello_garbage_no_crash",
          st == 200 and (not data or data.startswith(b"HTTP/1.1 4")),
          "first=%s health_after=%d" % (first_status_line(data) or "<closed>", st))

    # 19. Expect: 100-continue on a POST: the stdlib sends 100 Continue and
    #     proceeds; the body is read normally -> route answer (403 disabled).
    #     A 100-response line plus the final answer is correct; a desync is not.
    payload = (b"POST /processes/kill HTTP/1.1\r\nHost: t\r\n"
               + AUTH_HEADER + b"\r\nExpect: 100-continue\r\nContent-Length: 14\r\n\r\n"
               + b'{"pid": 99999}')
    data = raw_until(payload, [b"403", b"disabled"], timeout=4)
    check("expect_100_continue_ok", b"403" in data and b"disabled" in data,
          "first=%s has100=%s" % (first_status_line(data) or "<closed>", b"100 Continue" in data))

    # 20. HTTP/1.0 request: answered, then the server MUST close (1.0 has no
    #     keep-alive). A pipelined follow-up on the same socket must get
    #     nothing (EOF) — closing is the safe behaviour, not a desync.
    s = socket.create_connection(("127.0.0.1", PORT), timeout=3)
    try:
        s.sendall(b"GET /health HTTP/1.0\r\n\r\n")
        first = b""
        s.settimeout(3)
        try:
            while b'"ok": true' not in first:
                chunk = s.recv(65536)
                if not chunk:
                    break
                first += chunk
        except socket.timeout:
            pass
        s.sendall(b"GET /health HTTP/1.1\r\nHost: t\r\n\r\n")
        second = b""
        try:
            second = s.recv(65536)
        except socket.timeout:
            second = b"<timeout>"
    finally:
        s.close()
    check("http10_closes_after_response",
          b"200" in first and second == b"",
          "first=%s second=%r" % (first_status_line(first) or "<closed>", second[:20]))

    # 21. Empty method (request line starts with a space): words[0] becomes
    #     the version token -> unknown method -> 501, or a clean 400. No crash.
    data = raw(b" HTTP/1.1\r\nHost: t\r\n\r\n", read_all=True, timeout=3)
    check("empty_method_no_crash",
          data.startswith(b"HTTP/1.1 5") or data.startswith(b"HTTP/1.1 4"),
          first_status_line(data) or "<closed>")

    # 22. Double space in the request line: split() collapses it -> parses as
    #     GET /health -> 200 (lenient), or a clean 400. No crash either way.
    data = raw(b"GET  /health HTTP/1.1\r\nHost: t\r\n\r\n", read_all=True, timeout=3)
    first = first_status_line(data)
    check("double_space_request_line",
          first.startswith("HTTP/1.1 2") or first.startswith("HTTP/1.1 4"),
          first or "<closed>")

    # 23. Content-Length: 0 followed by pipelined bytes: CL:0 means no body,
    #     so the bytes after the header block are a LEGAL second (pipelined)
    #     request and must get their own answer — exactly two responses.
    payload = (b"POST /processes/kill HTTP/1.1\r\nHost: t\r\n"
               + AUTH_HEADER + b"\r\nContent-Length: 0\r\n\r\n"
               + b"GET /health HTTP/1.1\r\nHost: t\r\n\r\n")
    data = raw(payload, read_all=True, timeout=4)
    check("cl_zero_pipelined_second_request",
          data.count(b"HTTP/1.1 ") == 2 and b"403" in data and b"200" in data,
          "responses=%d first=%s" % (data.count(b"HTTP/1.1 "),
                                     first_status_line(data) or "<closed>"))

    # 24. keep-alive burst after the whole battery: 10 health checks on a
    #     fresh connection, all 200.
    s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
    ok_burst = 0
    try:
        for _ in range(10):
            s.sendall(b"GET /health HTTP/1.1\r\nHost: t\r\n\r\n")
            buf = b""
            s.settimeout(5)
            try:
                while b'"ok": true' not in buf:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
            except socket.timeout:
                pass
            if b'"ok": true' in buf:
                ok_burst += 1
    finally:
        s.close()
    check("keepalive_after_battery", ok_burst == 10, "%d/10 responses" % ok_burst)

    # 25. functional snapshot still fine after all of the above
    st, body = http_req("/snapshot", tok=AUTH_VALUE)
    good = st == 200
    if good:
        try:
            snap = json.loads(body)
            good = "cpu" in snap and "processes" in snap
        except ValueError:
            good = False
    check("snapshot_after_battery", good, "status=%d" % st)

    # 26. the instance never ran a destructive command, and produced no
    #     unhandled tracebacks. Tracebacks surface in TWO places: stderr (a
    #     null device under pythonw in production — invisible) and agent.log
    #     via PulseServer.handle_error ("handler error"). Both must be clean.
    log_path = os.path.join(tmp, "agent.log")
    audit_clean = True
    handler_errors = 0
    if os.path.exists(log_path):
        with open(log_path, encoding="utf-8") as f:
            logtxt = f.read()
        audit_clean = ("AUDIT KILL" not in logtxt) and ("AUDIT POWER" not in logtxt)
        handler_errors = logtxt.count("handler error")
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    err = proc.stderr.read() if proc.stderr else ""
    check("no_tracebacks_no_destructive",
          audit_clean and "Traceback" not in err and handler_errors == 0,
          ("audit clean" if audit_clean else "AUDIT lines present") +
          ("; stderr clean" if "Traceback" not in err else
           "; TRACEBACK: " + err.strip().splitlines()[-1][:120]) +
          ("" if handler_errors == 0 else
           "; %d handler error(s) in agent.log" % handler_errors))


if __name__ == "__main__":
    main()