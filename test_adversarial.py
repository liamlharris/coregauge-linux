#!/usr/bin/env python3
"""Adversarial HTTP-resilience tests for the Pulse agent.

Spawns an ISOLATED agent instance from a copy of agent.py (fresh temp dir,
test port 8871, test-only auth value, enableKill/enablePower DISABLED,
socket timeout shortened to 2 s), then hammers it with malformed and hostile
raw-socket traffic: garbage request lines, HTTP/0.9, oversized URIs, bad
versions, unknown methods (with and without a pending body), huge/negative
Content-Length, duplicate Content-Length headers, non-ASCII header bytes,
chunked Transfer-Encoding on POST and GET (keep-alive desync / smuggling
vector), stalled request bodies, unread-body keep-alive desync (401 on a
POST with a pending body, GET with an announced body, unparseable
Content-Length), keep-alive bursts and concurrent junk connections.

Safety: the instance has kill+power disabled in its config, no valid
kill/power command is ever sent, and the live agent (port 8770, the real
config.json) is never touched. The auth value below is a test fixture —
it is not a secret and is never used against the live agent.

Run:   python test_adversarial.py
Red/green comparison against another agent.py: PULSE_ADV_AGENT=<path>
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
AGENT_SRC = os.environ.get("PULSE_ADV_AGENT", os.path.join(HERE, "agent.py"))
PORT = 8871
# Test fixture auth value (split so no tooling redacts it; not a secret).
AUTH_VALUE = "adv" + "-" + "test" + "-token"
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
        AGENT_SRC, PORT, AUTH_VALUE, prefix="pulse_adv_",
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

    # 1. garbage request line -> 400-ish or close, no crash
    data = raw(b"\x16Junk#\r\n\r\n")
    check("garbage_request_line", not data or b"400" in data or b"501" in data,
          first_status_line(data) or "<closed>")

    # 2. HTTP/0.9 (no version) -> body-only response, no crash
    data = raw(b"GET /health\r\n")
    check("http09_request", b'"ok": true' in data, first_status_line(data) or "<body-only>")

    # 3. oversized request line -> 414
    data = raw(b"GET /health?" + b"A" * 70000 + b" HTTP/1.1\r\nHost: t\r\n\r\n")
    check("oversized_uri", b"414" in data, first_status_line(data) or "<closed>")

    # 4. bad HTTP version -> 505 (http.server's choice) or 400
    data = raw(b"GET /health HTTP/9.9\r\nHost: t\r\n\r\n")
    check("bad_http_version", b"505" in data or b"400" in data,
          first_status_line(data) or "<closed>")

    # 5. unknown method -> 501
    data = raw(b"PUT /snapshot HTTP/1.1\r\nHost: t\r\n"
               + AUTH_HEADER + b"\r\nContent-Length: 0\r\n\r\n")
    check("unknown_method", b"501" in data, first_status_line(data) or "<closed>")

    # 6. huge Content-Length -> 413, connection closed by server
    data = raw(b"POST /processes/kill HTTP/1.1\r\nHost: t\r\n"
               + AUTH_HEADER + b"\r\nContent-Length: 99999999\r\n\r\n",
               read_all=True)
    check("huge_content_length", b"413" in data, first_status_line(data) or "<closed>")

    # 7. negative Content-Length -> treated as 0; kill disabled -> 403
    #    (raw_until: headers and body can split across TCP segments)
    data = raw_until(b"POST /processes/kill HTTP/1.1\r\nHost: t\r\n"
                     + AUTH_HEADER + b"\r\nContent-Length: -5\r\n\r\n",
                     [b"403", b"disabled"], timeout=3)
    check("negative_content_length", b"403" in data and b"disabled" in data,
          first_status_line(data) or "<closed>")

    # 8. non-ASCII bytes in the auth header -> clean 401, no crash
    data = raw(b"GET /snapshot HTTP/1.1\r\nHost: t\r\n"
               b"X-Pulse-Token: caf\xe9\xff\r\n\r\n")
    check("nonascii_token_header", b"401" in data, first_status_line(data) or "<closed>")

    # 9. chunked Transfer-Encoding (+ decoy Content-Length + a smuggled
    #    follow-up request on the same connection) -> uniform 400, then the
    #    server MUST close: no keep-alive desync, no smuggling.
    smuggle = (b"POST /processes/kill HTTP/1.1\r\nHost: t\r\n"
               + AUTH_HEADER + b"\r\nTransfer-Encoding: chunked\r\n"
               b"Content-Length: 5\r\n\r\n0\r\n\r\n"
               b"GET /snapshot HTTP/1.1\r\nHost: t\r\n"
               b"X-Pulse-Token: " + AUTH_VALUE.encode() + b"\r\n\r\n")
    data = raw(smuggle, read_all=True, timeout=6)
    n_responses = data.count(b"HTTP/1.1 ")
    check("chunked_refused_and_closed",
          data.startswith(b"HTTP/1.1 400") and b"transfer-encoding" in data
          and n_responses == 1,
          "responses=%d first=%s" % (n_responses, first_status_line(data) or "<closed>"))

    # 10. stalled body (Content-Length: 50, only 8 bytes sent) -> 408 after
    #     the socket timeout, connection closed. (Instance timeout = 2 s.)
    data = raw(b"POST /processes/kill HTTP/1.1\r\nHost: t\r\n"
               + AUTH_HEADER + b"\r\nContent-Length: 50\r\n\r\n"
               b'{"pid": ', read_all=True, timeout=8)
    check("stalled_body_408", b"408" in data, first_status_line(data) or "<no response>")

    # 11. keep-alive burst: 20 health checks on ONE connection
    s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
    ok_burst = 0
    try:
        for _ in range(20):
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
    check("keepalive_burst", ok_burst == 20, "%d/20 responses" % ok_burst)

    # 12. 40 concurrent junk connections -> server survives
    socks = []
    try:
        for _ in range(40):
            s = socket.create_connection(("127.0.0.1", PORT), timeout=3)
            socks.append(s)
            s.sendall(b"JUNK\r\n\r\n")
    except OSError as e:
        check("concurrent_garbage", False, "connect failed: %s" % e)
    else:
        for s in socks:
            s.close()
        time.sleep(0.5)
        st, _ = http_req("/health")
        check("concurrent_garbage", st == 200, "health after junk: %d" % st)

    # 13. unauthenticated burst -> all 401
    codes = [http_req("/snapshot")[0] for _ in range(10)]
    check("auth_burst_401", all(c == 401 for c in codes), "codes=%s" % sorted(set(codes)))

    # 14. functional snapshot still fine after the abuse battery
    st, body = http_req("/snapshot", tok=AUTH_VALUE)
    good = st == 200
    if good:
        try:
            snap = json.loads(body)
            good = "cpu" in snap and "processes" in snap
        except ValueError:
            good = False
    check("snapshot_after_abuse", good, "status=%d" % st)

    # 15. 401 on a POST that announces a body, plus a follow-up request
    #     pipelined INSIDE that body: the auth check runs before the body
    #     is read, so pre-fix the leftover body bytes were parsed as the
    #     next request line on the keep-alive connection (self-smuggling —
    #     the red test proved the pipelined request got its own 200).
    #     Post-fix: 401 then the server closes; exactly one response.
    inj = (b"GET /snapshot HTTP/1.1\r\nHost: t\r\n"
           + b"X-Pulse-Token: " + AUTH_VALUE.encode() + b"\r\n\r\n")
    payload = (b"POST /processes/kill HTTP/1.1\r\nHost: t\r\n"
               b"Content-Length: " + str(len(inj)).encode() + b"\r\n\r\n"
               + inj)
    data = raw(payload, read_all=True, timeout=4)
    n_responses = data.count(b"HTTP/1.1 ")
    check("auth401_pending_body_closes",
          data.startswith(b"HTTP/1.1 401") and n_responses == 1,
          "responses=%d first=%s" % (n_responses, first_status_line(data) or "<closed>"))

    # 16. Same class on GET (which never reads a body at all): a GET that
    #     announces a body must also close after responding. Pre-fix the
    #     smuggled follow-up request in the body got its own 200.
    payload = (b"GET /snapshot HTTP/1.1\r\nHost: t\r\n"
               b"Content-Length: " + str(len(inj)).encode() + b"\r\n\r\n"
               + inj)
    data = raw(payload, read_all=True, timeout=4)
    n_responses = data.count(b"HTTP/1.1 ")
    check("get_pending_body_closes",
          data.startswith(b"HTTP/1.1 401") and n_responses == 1,
          "responses=%d first=%s" % (n_responses, first_status_line(data) or "<closed>"))

    # 17. Unparseable Content-Length is a framing error -> uniform 400 +
    #     close. Pre-fix it was silently treated as 0 (and the request
    #     proceeded to the route handler).
    data = raw_until(b"POST /processes/kill HTTP/1.1\r\nHost: t\r\n"
                     + AUTH_HEADER + b"\r\nContent-Length: 12abc\r\n\r\n",
                     [b"400", b"invalid content-length"], timeout=4)
    check("invalid_content_length_400",
          data.startswith(b"HTTP/1.1 400") and b"invalid content-length" in data,
          first_status_line(data) or "<closed>")

    # 18. DUPLICATE Content-Length headers with DIFFERENT values (RFC 9110
    #     §8.6: ambiguous framing -> reject). Pre-fix, the headers object's
    #     .get() silently returned the FIRST header: `CL: 4` + `CL: <len>`
    #     read only 4 bytes, answered 400 malformed-JSON, kept the connection
    #     — and the pipelined request left over inside the "unread" second
    #     header got its own response (self-smuggling). Post-fix: conflicting
    #     duplicates -> uniform 400 invalid content-length + close, one resp.
    smug = (b"GET /snapshot HTTP/1.1\r\nHost: t\r\n"
            b"X-Pulse-Token: " + AUTH_VALUE.encode() + b"\r\n\r\n")
    payload = (b"POST /processes/kill HTTP/1.1\r\nHost: t\r\n"
               + AUTH_HEADER + b"\r\n"
               b"Content-Length: 4\r\n"
               b"Content-Length: " + str(len(smug)).encode() + b"\r\n"
               b"\r\n"
               + b'{"pi' + smug)
    data = raw(payload, read_all=True, timeout=4)
    n_responses = data.count(b"HTTP/1.1 ")
    check("duplicate_conflicting_content_length",
          data.startswith(b"HTTP/1.1 400") and b"invalid content-length" in data
          and n_responses == 1,
          "responses=%d first=%s" % (n_responses, first_status_line(data) or "<closed>"))

    # 19. Duplicate headers carrying the SAME value are legal (RFC 9110 §8.6;
    #     the comma-joined identical form is tolerated too): must parse as one
    #     length and the request must reach the route (kill disabled -> 403).
    #     Regression guard for the new parser — passes pre- and post-fix.
    body19 = b'{"pid": 999999}'
    cl19 = str(len(body19)).encode()
    payload = (b"POST /processes/kill HTTP/1.1\r\nHost: t\r\n"
               + AUTH_HEADER + b"\r\n"
               b"Content-Length: " + cl19 + b"\r\n"
               b"Content-Length: " + cl19 + b"\r\n"
               b"\r\n" + body19)
    data = raw_until(payload, [b"403", b"disabled"], timeout=3)
    check("duplicate_identical_content_length_ok",
          b"403" in data and b"disabled" in data,
          first_status_line(data) or "<closed>")

    # 20. Transfer-Encoding on GET (do_POST already refused it): pre-fix
    #     do_GET ignored the announced framing entirely — answered /health
    #     and kept the connection, so the bytes after the blank line became
    #     the next pipelined request (the smuggled authenticated GET got its
    #     own 200). Post-fix: uniform 400 + close, one response.
    payload = (b"GET /health HTTP/1.1\r\nHost: t\r\n"
               b"Transfer-Encoding: chunked\r\n\r\n"
               + smug)
    data = raw(payload, read_all=True, timeout=4)
    n_responses = data.count(b"HTTP/1.1 ")
    check("get_transfer_encoding_refused",
          data.startswith(b"HTTP/1.1 400") and b"transfer-encoding" in data
          and n_responses == 1,
          "responses=%d first=%s" % (n_responses, first_status_line(data) or "<closed>"))

    # 21. Unknown method with a pending body: http.server answers 501 via
    #     send_error, which (Python 3.14) also emits 'Connection: close', so
    #     the announced body must never survive to the next pipelined request.
    #     Regression guard — the stdlib already closes here; this pins it so a
    #     future change that stops closing fails loudly. One response only.
    payload = (b"PUT /snapshot HTTP/1.1\r\nHost: t\r\n"
               b"Content-Length: " + str(len(smug)).encode() + b"\r\n\r\n"
               + smug)
    data = raw(payload, read_all=True, timeout=4)
    n_responses = data.count(b"HTTP/1.1 ")
    check("unknown_method_pending_body_closes",
          b"501" in data and n_responses == 1,
          "responses=%d first=%s" % (n_responses, first_status_line(data) or "<closed>"))

    # 22. the instance never ran a destructive command, and produced no
    #     unhandled tracebacks (stderr is a null device under pythonw in
    #     production — tracebacks there are invisible).
    log_path = os.path.join(tmp, "agent.log")
    audit_clean = True
    if os.path.exists(log_path):
        with open(log_path, encoding="utf-8") as f:
            logtxt = f.read()
        audit_clean = ("AUDIT KILL" not in logtxt) and ("AUDIT POWER" not in logtxt)
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    err = proc.stderr.read() if proc.stderr else ""
    check("no_tracebacks_no_destructive", audit_clean and "Traceback" not in err,
          ("audit clean" if audit_clean else "AUDIT lines present") +
          ("; stderr clean" if "Traceback" not in err else
           "; TRACEBACK: " + err.strip().splitlines()[-1][:120]))


if __name__ == "__main__":
    main()