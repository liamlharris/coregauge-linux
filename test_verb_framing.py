#!/usr/bin/env python3
"""Verb-framing battery for the Pulse agent: unsupported methods (anything
that is not GET/POST) must NEVER leave an announced-but-unread body on a
keep-alive connection — the no-desync invariant of PROTOCOL.md ("Timeouts /
framing": leftover bytes can never be parsed as the next request) has to hold
for EVERY verb, not just the routes this agent implements.

Why this is not covered elsewhere: test_adversarial3.py's verb sweep only
pins the 501 STATUS CODES on fresh, body-less connections. The framing half —
Connection: close + EOF even when the request announced a body, and a
pipelined follow-up never being answered with desynced bytes — was unpinned
until now. Probe 2026-12-12 confirmed the stdlib send_error(501) path already
closes cleanly; this battery pins that so a future refactor (e.g. a hand
written do_PUT/do_DELETE handler answering JSON without the stdlib close)
fails it instead of reopening a request-smuggling-class desync.

Spawns an ISOLATED agent instance from a copy of agent.py (fresh temp dir,
test port 8889, test-only auth value, enableKill/enablePower DISABLED).
Only unsupported verbs, /health and /snapshot are ever touched.

Surface covered:
- PUT with Content-Length body + pipelined GET on one connection -> exactly
  ONE 501 answer, then EOF: the pipelined follow-up is never parsed out of
  leftover body bytes. Same for Transfer-Encoding: chunked, ambiguous
  (disagreeing duplicate) Content-Length and unparseable Content-Length.
- Arbitrary unknown verb (FOO) behaves identically to the named six.
- Named verb sweep PUT/DELETE/PATCH/OPTIONS/TRACE/CONNECT/HEAD (body-less)
  -> 501 + Connection: close + EOF each.
- Body-less PUT + pipelined GET -> only the 501 is answered, connection
  closed (stdlib send_error closes unconditionally — pinned so a future
  "keep-alive for 501" change is forced to update this pin deliberately).
- 501 error shape is the stdlib HTML page with Content-Type text/html
  (documented deviation: the JSON error shape covers GET/POST routes only);
  a change to JSON must force a PROTOCOL.md update.
- Auth fixture never appears in any response collected (leak sweep); the
  instance stays healthy afterwards (health 200, snapshots advance, no
  Traceback in agent.log or on stderr).

RESPONSE SPLITTING: answers are frame-split via Content-Length
(parse_responses), NOT via line scanning. A JSON-bodied answer without a
trailing newline GLUES the next status line onto the same line-split segment
— during red/green verification a naive line scan missed the mutant's second
(desynced) answer and produced FALSE PASSES. Do not "simplify" the parser
back to line splitting.

Safety: kill+power disabled in the instance config; no destructive command
is ever sent. The auth value below is a test fixture — not a secret.

Run:   python test_verb_framing.py
Red/green comparison against another agent.py: PULSE_VERB_AGENT=<path>
(red/green-verified vs a naive do_PUT JSON-501 mutant: fails exactly the
framing/shape checks — the mutant's desynced second answers are caught by
the frame-splitter — while the sanity checks stay green.)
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
AGENT_SRC = os.environ.get("PULSE_VERB_AGENT", os.path.join(HERE, "agent.py"))
PORT = 8889
# Test fixture auth value (split so no tooling redacts it; not a secret).
AUTH_VALUE = "verb" + "-framing" + "-test" + "-token"
AUTH_HEADER = b"X-Pulse-Token: " + AUTH_VALUE.encode()

RESULTS = []
ALL_RESPONSES = []  # every byte chunk read back during the battery


def check(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + ((" — " + detail) if detail else ""))


def http_req(path, tok=None, timeout=5):
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (PORT, path))
    if tok:
        req.add_header("X-Pulse-Token", tok)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read()
            ALL_RESPONSES.append(body)
            return r.status, body
    except urllib.error.HTTPError as e:
        body = e.read()
        ALL_RESPONSES.append(body)
        return e.code, body


def raw_collected(payload, timeout=2.0, max_wait=4.0):
    """Send raw bytes on a fresh connection; collect until server EOF or idle
    timeout. Returns (data, eof). eof=False means the server kept the socket
    open past the idle timeout — a framing red flag for the unsupported-verb
    checks."""
    s = socket.create_connection(("127.0.0.1", PORT), timeout=timeout)
    try:
        s.sendall(payload)
        s.settimeout(timeout)
        data = b""
        eof = False
        deadline = time.time() + max_wait
        while time.time() < deadline:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                eof = True
                break
            data += chunk
            ALL_RESPONSES.append(chunk)
        return data, eof
    finally:
        s.close()


def parse_responses(data):
    """Frame-split a byte stream into responses using Content-Length.
    Returns a list of (status_line, header_bytes, body). Framing-aware: a
    response glued directly onto the previous body (no CRLF between — the
    exact bug class this battery exists for) is still split correctly.
    Garbage/partial segments are kept as entries (flagged by their status
    line not starting with 'HTTP/')."""
    out = []
    pos = 0
    while pos < len(data):
        idx = data.find(b"\r\n", pos)
        if idx < 0:
            out.append((data[pos:], b"", b""))  # trailing partial line
            break
        line = data[pos:idx]
        if not line.startswith(b"HTTP/"):
            out.append((line, b"", b""))  # garbage where a status line belongs
            pos = idx + 2
            continue
        hdr_end = data.find(b"\r\n\r\n", idx)
        if hdr_end < 0:
            out.append((line, b"", b""))  # headers incomplete in the stream
            break
        headers = data[idx + 2:hdr_end]
        body_start = hdr_end + 4
        cl = 0
        for h in headers.split(b"\r\n"):
            k, _, v = h.partition(b":")
            if k.strip().lower() == b"content-length":
                try:
                    cl = int(v.strip())
                except ValueError:
                    cl = 0
        body = data[body_start:body_start + cl]
        out.append((line, headers, body))
        pos = body_start + cl
        if pos <= idx:  # safety: always make progress
            break
    return out


def resp_lines(data):
    """One entry per framed answer (status line decoded)."""
    return [r[0].decode("latin-1", "replace") for r in parse_responses(data)]


def status_code(data):
    resps = parse_responses(data)
    if not resps:
        return None
    try:
        return int(resps[0][0].split(b" ", 2)[1])
    except (IndexError, ValueError):
        return None


def first_headers(data):
    resps = parse_responses(data)
    return resps[0][1].decode("latin-1", "replace") if resps else ""


def first_body(data):
    resps = parse_responses(data)
    return resps[0][2] if resps else b""


def req_line(method, path, version=b"HTTP/1.1", extra_headers=b""):
    return (method + b" " + path + b" " + version + b"\r\nHost: t\r\n"
            + extra_headers + b"\r\n")


def start_instance():
    return testkit.start_agent(
        AGENT_SRC, PORT, AUTH_VALUE, prefix="pulse_verb_",
        wait_snapshot=True)


def main():
    tmp, proc = start_instance()
    # POSIX adaptation: on slow/cold systems the FIRST _collect can take
    # seconds (nvidia-smi cold start under WSL GPU passthrough) and
    # /snapshot answers its documented 503 until the sampler publishes.
    # Wait for the first 200 so the post-burst health check tests the
    # invariant (no desync, server healthy) instead of cold-start latency.
    deadline = time.time() + 20.0
    while time.time() < deadline:
        try:
            if http_req("/snapshot", tok=AUTH_VALUE)[0] == 200:
                break
        except Exception:
            pass
        time.sleep(0.25)
    try:
        # ---- 1. the core no-desync check: announced body + pipelined follow-up
        # PUT answers 501 and closes; the pipelined GET must NEVER come back
        # as a second (desynced) answer parsed out of the leftover body bytes.
        put_body = b"HELLO"
        payload = (req_line(b"PUT", b"/health",
                            extra_headers=b"Content-Length: %d\r\n" % len(put_body))
                   + put_body
                   + req_line(b"GET", b"/health"))
        data, eof = raw_collected(payload)
        check("put_cl_body_pipelined_no_desync",
              len(resp_lines(data)) == 1 and status_code(data) == 501 and eof,
              "answers=%d lines=%s eof=%s"
              % (len(resp_lines(data)), resp_lines(data), eof))

        # ---- 2. the 501 must announce Connection: close (stdlib send_error)
        check("put_501_connection_close_header",
              "Connection: close" in first_headers(data),
              first_headers(data).replace("\r\n", " | ")[:160])

        # ---- 3-5. every announced-body flavor on an unsupported verb
        variants = [
            ("te_chunked",
             req_line(b"PUT", b"/health",
                      extra_headers=b"Transfer-Encoding: chunked\r\n")
             + b"0\r\n\r\n" + req_line(b"GET", b"/health")),
            ("ambiguous_cl",
             req_line(b"PUT", b"/health",
                      extra_headers=b"Content-Length: 5\r\nContent-Length: 7\r\n")
             + b"HELLO" + req_line(b"GET", b"/health")),
            ("unparseable_cl",
             req_line(b"PUT", b"/health",
                      extra_headers=b"Content-Length: abc\r\n")
             + b"HELLO" + req_line(b"GET", b"/health")),
        ]
        for name, payload in variants:
            data, eof = raw_collected(payload)
            check("unsupported_verb_%s_no_desync" % name,
                  len(resp_lines(data)) == 1 and status_code(data) == 501 and eof,
                  "answers=%d lines=%s eof=%s"
                  % (len(resp_lines(data)), resp_lines(data), eof))

        # ---- 6. arbitrary unknown verb behaves like the named six
        data, eof = raw_collected(
            req_line(b"FOO", b"/health",
                     extra_headers=b"Content-Length: 5\r\n")
            + b"HELLO" + req_line(b"GET", b"/health"))
        check("arbitrary_verb_foo_no_desync",
              len(resp_lines(data)) == 1 and status_code(data) == 501 and eof,
              "answers=%d code=%s eof=%s"
              % (len(resp_lines(data)), status_code(data), eof))

        # ---- 7. named verb sweep (body-less, fresh connection each):
        #      501 + Connection: close + EOF for every one
        verbs = [b"PUT", b"DELETE", b"PATCH", b"OPTIONS", b"TRACE",
                 b"CONNECT", b"HEAD"]
        sweep = []
        for v in verbs:
            data, eof = raw_collected(req_line(v, b"/health"))
            sweep.append((v.decode(), status_code(data),
                          "Connection: close" in first_headers(data), eof))
        check("named_verb_sweep_501_close_eof",
              all(c == 501 and cc and eof for _, c, cc, eof in sweep),
              str(sweep))

        # ---- 8. body-less PUT + pipelined GET: stdlib send_error closes
        #      unconditionally — the pipelined follow-up is never answered.
        data, eof = raw_collected(req_line(b"PUT", b"/health")
                                  + req_line(b"GET", b"/health"))
        check("bodyless_put_pipelined_get_unanswered",
              len(resp_lines(data)) == 1 and status_code(data) == 501 and eof,
              "answers=%d lines=%s eof=%s"
              % (len(resp_lines(data)), resp_lines(data), eof))

        # ---- 9. 501 error shape: stdlib HTML + text/html (documented
        #      deviation — JSON error shape covers GET/POST routes only)
        data, _ = raw_collected(req_line(b"PUT", b"/health"))
        hdrs = first_headers(data)
        body = first_body(data)
        check("error_501_shape_html_text",
              status_code(data) == 501
              and "Content-Type: text/html" in hdrs
              and b"<" in body and not body.startswith(b"{"),
              "code=%s ct=%s" % (status_code(data),
                                 [h for h in hdrs.split("\r\n")
                                  if h.lower().startswith("content-type")]))

        # ---- 10-11. instance stays healthy after the burst
        st, _ = http_req("/health")
        st1, b1 = http_req("/snapshot", tok=AUTH_VALUE)
        time.sleep(1.2)
        st2, b2 = http_req("/snapshot", tok=AUTH_VALUE)
        t1 = json.loads(b1).get("timestamp") if b1 else None
        t2 = json.loads(b2).get("timestamp") if b2 else None
        check("server_healthy_after_burst",
              st == 200 and st1 == 200 and st2 == 200 and t1 and t2 and t1 != t2,
              "health=%d snap=%d/%s timestamps_moved=%s"
              % (st, st1, st2, t1 != t2 if t1 and t2 else "?"))

        # ---- 12. instance agent.log free of tracebacks
        log_path = os.path.join(tmp, "agent.log")
        log_text = ""
        if os.path.exists(log_path):
            with open(log_path, encoding="utf-8", errors="replace") as f:
                log_text = f.read()
        check("instance_log_no_traceback", "Traceback" not in log_text,
              "log_bytes=%d" % len(log_text))

        # ---- 13. global leak sweep: the auth fixture never appears in ANY
        #      response collected during the whole battery
        leaks = [i for i, chunk in enumerate(ALL_RESPONSES)
                 if AUTH_VALUE.encode() in chunk]
        check("no_token_leak_sweep", not leaks,
              "responses=%d leaks=%s" % (len(ALL_RESPONSES), leaks or "none"))
    finally:
        err = testkit.stop_agent(tmp, proc)
        # ---- 14. stderr clean (no handler tracebacks)
        check("stderr_clean", "Traceback" not in err, err[-200:])

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print("\n%d/%d passed" % (passed, len(RESULTS)))
    if passed != len(RESULTS):
        sys.exit(1)


if __name__ == "__main__":
    main()