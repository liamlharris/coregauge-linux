"""Relay transport test: a stdlib fake relay (RFC6455 server side) drives a real
agent over WSS-less loopback. Asserts: register+connect, frames replay through the
real handler (auth 401, kill 403 when disabled / 200 + AUDIT when enabled), reconnect
after the relay drops, no secret in agent.log, and ZERO relay traffic when relayEnabled=false."""
import base64, hashlib, json, os, shutil, socket, subprocess, sys, threading, time, urllib.error, urllib.parse, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import agent as A
import testkit

PORT, RPORT, TOK = 8793, 8794, "tok-relay-test"
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
PASS = 0
def check(name, cond, info=""):
    global PASS
    assert cond, f"FAIL: {name} {info}"
    PASS += 1; print("  ok:", name)

class FakeRelay:
    def __init__(self):
        self.conns = 0; self.registers = 0; self.sock = None; self.auth = None
        self.known = True; self.reject_all = False; self.proof = None  # R-5c modes
        self.early = b""  # bytes sent in the same segment as the 101 response
        self.dt_calls = []
        self.next_dt_id = None  # optional sequence override for POST /agent/device-tokens
        self.revoked_ids = set()
        self.srv = socket.socket(); self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", RPORT)); self.srv.listen(8)
        self.cv = threading.Condition(); self.replies = {}; self.events = []
        threading.Thread(target=self._accept, daemon=True).start()
    def _accept(self):
        while True:
            try: c, _ = self.srv.accept()
            except OSError: return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()
    def _serve(self, c):
        try:
            data = b""
            while b"\r\n\r\n" not in data: data += c.recv(4096)
            head, _, rest = data.partition(b"\r\n\r\n")
            line, *hl = head.decode().split("\r\n")
            h = {k.lower(): v for k, v in (x.split(": ", 1) for x in hl)}
            if line.startswith("POST /agent/register"):
                n = int(h["content-length"])
                while len(rest) < n: rest += c.recv(4096)
                self.registers += 1; self.known = True
                self.proof = json.loads(rest[:n]).get("tokenProof")
                body = json.dumps({"ok": True, "agentSecret": "s" * 64}).encode()
                c.sendall(b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
                c.close(); return
            if "/agent/device-tokens" in line:  # R-6b: list / mint / revoke
                meth, path = line.split()[:2]; self.dt_calls.append((meth, path, h.get("authorization")))
                if meth == "GET":
                    st, b = (200, [{"id": 7, "label": "iPhone", "createdAt": 1766000000, "lastUsedAt": None, "revoked": False}])
                elif meth == "POST":
                    tid = next(self.next_dt_id) if self.next_dt_id is not None else 7
                    st, b = (201, {"ok": True, "deviceToken": "d" * 43, "deviceTokenId": tid})
                else:
                    tid_str = path.rsplit("/", 1)[-1]
                    if tid_str in ("7", "11", "12"):
                        self.revoked_ids.add(int(tid_str))
                        st, b = (200, {"ok": True})
                    else:
                        st, b = (404, {"error": "device token not found"})
                b = json.dumps(b).encode()
                c.sendall(b"HTTP/1.1 %d X\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s" % (st, len(b), b))
                c.close(); return
            self.auth = (h.get("authorization"), h.get("x-agent-id"))
            err = "invalid agent credentials" if self.reject_all else None if self.known else "unknown agent"
            if err:
                b = json.dumps({"error": err}).encode()
                c.sendall(b"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s" % (len(b), b)); c.close(); return
            if h.get("authorization") != "Bearer " + "s" * 64:
                c.sendall(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"); c.close(); return
            acc = base64.b64encode(hashlib.sha1((h["sec-websocket-key"] + GUID).encode()).digest()).decode()
            c.sendall(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n".encode() + self.early)
            self.sock = c; self.conns += 1
            while True:
                op, d = A._ws_recv(c, 600)
                if op == 9: A._ws_send(c, 10, d, mask=False)
                elif op == 1:
                    r = json.loads(d)
                    if r.get("type") == "event": self.events.append(r); continue
                    with self.cv: self.replies[r["id"]] = r; self.cv.notify_all()
        except (OSError, ConnectionError, ValueError): pass
    def call(self, method, path, headers=None, body=""):
        rid = os.urandom(4).hex()
        A._ws_send(self.sock, 1, json.dumps({"id": rid, "method": method, "path": path, "headers": headers or {}, "body": body}).encode(), mask=False)
        with self.cv:
            self.cv.wait_for(lambda: rid in self.replies, 8)
        return self.replies[rid]
    def drop(self):
        s, self.sock = self.sock, None; s.shutdown(socket.SHUT_RDWR); s.close()
    def wait_conns(self, n, t=15):
        end = time.time() + t
        while time.time() < end and self.conns < n: time.sleep(0.1)
        return self.conns >= n

def log_of(tmp):
    try: return open(os.path.join(tmp, "agent.log"), encoding="utf-8").read()
    except OSError: return ""

fr = FakeRelay()
# --- relayEnabled=false: zero relay traffic -----------------------------
tmp, proc = testkit.start_agent(os.path.join(HERE, "agent.py"), PORT, TOK, prefix="pulse_relay_off_",
    config={"relayUrl": f"http://127.0.0.1:{RPORT}"}, wait_snapshot=True)
time.sleep(3)
check("relayEnabled=false: no connect, no register", fr.conns == 0 and fr.registers == 0)
check("relayEnabled=false: no relay secret file", not os.path.exists(os.path.join(tmp, "relay_secret.json")))
h0 = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{PORT}/health", timeout=5).read())
check("relayEnabled=false: no relay key in /health", "relay" not in h0, sorted(h0))
def lan_pair(tok=TOK, body=b'{"name": "iPhone"}'):
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}/relay/device-token", data=body, method="POST",
                                 headers={"Content-Type": "application/json", **({"X-Pulse-Token": tok} if tok else {})})
    try:
        with urllib.request.urlopen(req, timeout=15) as r: return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read() or b"{}")
check("relayEnabled=false: POST /relay/device-token -> 409", lan_pair()[0] == 409)
testkit.stop_agent(tmp, proc)
# --- enabled ---------------------------------------------------------------
tmp, proc = testkit.start_agent(os.path.join(HERE, "agent.py"), PORT, TOK, prefix="pulse_relay_on_",
    config={"relayEnabled": True, "enableKill": True, "relayUrl": f"http://127.0.0.1:{RPORT}"}, wait_snapshot=True)
victim = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(300)"])
try:
    check("registers once + connects", fr.wait_conns(1) and fr.registers == 1)
    aid = json.load(open(os.path.join(tmp, "agent_id.json")))["agentId"]
    check("connect sends X-Agent-Id (agent_id.json) + bearer", fr.auth == ("Bearer " + "s" * 64, aid), fr.auth)
    check("secret file is 0600", oct(os.stat(os.path.join(tmp, "relay_secret.json")).st_mode & 0o777) == "0o600")
    h1 = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{PORT}/health", timeout=5).read())
    check("relay enabled: /health advertises relay.connected=true", h1.get("relay", {}).get("connected") is True, h1)
    check("a relay that didn't ask for alerts: /health doesn't offer them", h1["features"] == ["history"], h1)
    r = fr.call("GET", "/snapshot?limit=5", {"X-Pulse-Token": TOK})
    check("snapshot via relay -> 200 real snapshot", r["status"] == 200 and "cpu" in json.loads(r["body"]), r)
    r = fr.call("GET", "/snapshot", {"X-Pulse-Token": "wrong"})
    check("bad token -> 401 from agent's own auth", r["status"] == 401, r)
    r = fr.call("GET", "/snapshot")
    check("missing token -> 401", r["status"] == 401, r)
    r = fr.call("POST", "/processes/kill", {"X-Pulse-Token": TOK, "Content-Type": "application/json"}, json.dumps({"pid": 1}))
    check("kill pid 1 refused by agent policy", r["status"] in (400, 403), r)
    r = fr.call("POST", "/processes/kill", {"X-Pulse-Token": TOK, "Content-Type": "application/json"}, json.dumps({"pid": victim.pid}))
    check("kill via relay -> 200", r["status"] == 200, r)
    check("kill is AUDITed in agent.log", "AUDIT" in log_of(tmp) and str(victim.pid) in log_of(tmp))
    r = fr.call("GET", "/nope", {"X-Pulse-Token": TOK})
    check("unknown path -> agent's 404", r["status"] == 404, r)
    fr.drop()
    check("reconnects after relay drop", fr.wait_conns(2))
    r = fr.call("GET", "/health", {"X-Pulse-Token": TOK})
    check("works after reconnect", r["status"] == 200, r)
    # --- premium upgrade: LAN-paired phone gets relay creds, no re-pair ----
    check("POST /relay/device-token without token -> 401", lan_pair(tok=None)[0] == 401)
    fr.dt_calls.clear()
    st, j = lan_pair()
    check("POST /relay/device-token over LAN -> 200 relay fields", st == 200 and j.get("deviceToken") == "d" * 43
          and j.get("agentId") == aid and j.get("relayUrl") == f"http://127.0.0.1:{RPORT}" and j.get("deviceTokenId") == 7, (st, j))
    check("/relay/device-token mints one agent-authed device token", [c[:2] for c in fr.dt_calls] == [("POST", "/agent/device-tokens")]
          and fr.dt_calls[0][2] == "Bearer " + "s" * 64, fr.dt_calls)
    r = fr.call("POST", "/relay/device-token", {"X-Pulse-Token": TOK, "Content-Type": "application/json"}, "{}")
    check("/relay/device-token through the relay tunnel -> 403 (LAN-only)", r["status"] == 403, r)
    r = fr.call("POST", "/relay/device-token", {"X-Pulse-Token": TOK, "X-CoreGauge-Via-Relay": ""}, "{}")
    check("tunnel can't strip the via-relay marker", r["status"] == 403, r)
    sys.path.insert(0, os.path.join(HERE, "gui")); import pulse_core as core
    j = core.AgentClient("127.0.0.1", PORT, TOK).relay_device_token()
    check("GUI client can mint via the agent", j.get("deviceToken") == "d" * 43, j)
    # --- relay entitlement push -> /health relay.premium -> GUI badge -------
    def health_relay(): return json.loads(urllib.request.urlopen(f"http://127.0.0.1:{PORT}/health", timeout=5).read()).get("relay", {})
    check("no premium key before the relay says anything", "premium" not in health_relay(), health_relay())
    def push(**kw):
        A._ws_send(fr.sock, 1, json.dumps({"type": "entitlement", **kw}).encode(), mask=False); time.sleep(0.5)
    push(mode="enforced", entitled=True, expires="2027-01-21T00:00:00Z")
    hr = health_relay()
    check("unlock push -> /health premium entitled", hr.get("premium") == {"mode": "enforced", "entitled": True, "expires": "2027-01-21T00:00:00Z"}, hr)
    check("GUI badge says Premium", core.plan_label(hr) == "Premium")
    check("unlock logged once", log_of(tmp).count("relay: premium active") == 1)
    def features(): return json.loads(urllib.request.urlopen(f"http://127.0.0.1:{PORT}/health", timeout=5).read())["features"]
    check("today's relay: the PC doesn't offer alerts", features() == ["history"], features())
    push(mode="enforced", entitled=True, expires=None, alerts=True)
    check("a relay that takes alerts: /health features say so", features() == ["history", "alertEvents"], features())
    push(mode="enforced", entitled=False, expires=None)
    hr = health_relay()
    check("expiry push -> entitled false, badge Free", hr["premium"]["entitled"] is False and core.plan_label(hr) == "Free", hr)
    push(mode="enforced", entitled="yes", expires=None)
    check("malformed push ignored", health_relay()["premium"]["entitled"] is False)
    fr.drop(); fr.wait_conns(3); time.sleep(0.3)
    check("reconnect clears premium until the relay re-pushes (no stale state)", "premium" not in health_relay(), health_relay())
    r = fr.call("GET", "/health", {"X-Pulse-Token": TOK})
    check("tunnel still serves requests after pushes", r["status"] == 200, r)
    # The real relay pushes entitlement right behind the 101 response; both can
    # arrive in one read, and the frame must not be swallowed.
    ent = json.dumps({"type": "entitlement", "mode": "enforced", "entitled": True, "expires": None}).encode()
    fr.early = bytes([0x81, len(ent)]) + ent
    fr.drop(); fr.wait_conns(4); time.sleep(0.5); fr.early = b""
    check("push glued to the 101 is not lost", health_relay().get("premium", {}).get("entitled") is True, health_relay())
    r = fr.call("GET", "/snapshot?x=\u20ac", {"X-Pulse-Token": TOK})
    check("unencodable path -> 400 reply, not a silent timeout", r["status"] == 400, r)
    check("stub mode badge", core.plan_label({"premium": {"mode": "stub", "entitled": True}}) == "Free \u00b7 testing"
          and core.plan_label(None) == "Free")
    check("relay pair AUDITed, device token never logged", "AUDIT RELAY-DEVICE-TOKEN deviceTokenId=7" in log_of(tmp) and "d" * 43 not in log_of(tmp))
    # --- Finding 2: POST /pair inline mint + scoped POST /relay/device-token -> POST /pair/revoke revokes both on relay ---
    fr.dt_calls.clear(); fr.revoked_ids.clear(); fr.next_dt_id = iter([11, 12])
    def _post_json(path, body, tok=None):
        hdrs = {"Content-Type": "application/json"}
        if tok: hdrs["X-Pulse-Token"] = tok
        req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", data=json.dumps(body).encode(), method="POST", headers=hdrs)
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read())
    st_ps, j_ps = _post_json("/pair/start", {}, tok=TOK)
    j_pd = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{PORT}/pair/discover", timeout=5).read())
    proof_r = A.compute_pairing_proof(j_ps["code"], "127.0.0.1", PORT, j_pd["pairNonce"])
    st_pr, j_pr = _post_json("/pair", {"proof": proof_r, "nonce": j_pd["pairNonce"], "label": "RelayPaired"})
    check("POST /pair with relay enabled mints inline deviceToken (id=11) without exposing deviceTokenId",
          st_ps == 200 and st_pr == 200 and j_pr.get("deviceToken") == "d" * 43 and "deviceTokenId" not in j_pr, j_pr)
    scoped_tok = j_pr["token"]; cid_r = j_pr["clientId"]
    st_dt2, j_dt2 = lan_pair(tok=scoped_tok, body=b'{"name": "RelayPairedUpgrade"}')
    check("scoped POST /relay/device-token mints id=12", st_dt2 == 200 and j_dt2.get("deviceTokenId") == 12, (st_dt2, j_dt2))
    stored_devs = json.load(open(os.path.join(tmp, "paired_devices.json"), encoding="utf-8"))["devices"]
    check("paired_devices.json stores both relayDeviceTokenIds [11, 12]",
          len(stored_devs) == 1 and stored_devs[0].get("relayDeviceTokenIds") == [11, 12], stored_devs)
    fr.dt_calls.clear()
    st_rv, j_rv = _post_json("/pair/revoke", {"id": cid_r}, tok=TOK)
    check("POST /pair/revoke revokes both relay device tokens (11 & 12) and returns relayRevoked=True",
          st_rv == 200 and j_rv.get("ok") is True and j_rv.get("id") == cid_r
          and j_rv.get("relayRevoked") is True
          and [c[:2] for c in fr.dt_calls] == [("DELETE", "/agent/device-tokens/11"), ("DELETE", "/agent/device-tokens/12")]
          and fr.revoked_ids == {11, 12},
          (st_rv, j_rv, fr.dt_calls))
    fr.next_dt_id = None
    lg = log_of(tmp)
    check("state-change log lines, no secret", "relay: connected" in lg and "relay: disconnected" in lg and "s" * 64 not in lg and scoped_tok not in lg)
finally:
    victim.kill(); testkit.stop_agent(tmp, proc)
# --- R-5c: in-process RelayClient against relay-side 401s -------------------
import tempfile
rtmp = tempfile.mkdtemp(prefix="pulse_relay_r5c_")
A.RELAY_SECRET_PATH = os.path.join(rtmp, "relay_secret.json")
logs = []; A.log = logs.append; A.RelayClient.BACKOFF_CAP = 0.05
cfg = {"relayUrl": f"http://127.0.0.1:{RPORT}", "port": PORT, "token": TOK}
def stale_secret():
    with open(A.RELAY_SECRET_PATH, "w") as f: json.dump({"agentSecret": "s" * 64}, f)
try:
    stale_secret(); fr.known = False; c0, r0 = fr.conns, fr.registers
    rc = A.RelayClient(cfg, "agent-r5c"); rc.start()
    ok = fr.wait_conns(c0 + 1); rc.stop(); rc.join(5)
    check("unknown agent -> re-register once with tokenProof -> connected",
          ok and fr.registers == r0 + 1 and fr.proof == hashlib.sha256(TOK.encode()).hexdigest(), (fr.registers, fr.proof))
    # --- alert events: only for Premium, kept until the relay acks ---------
    stale_secret(); fr.events.clear(); c0 = fr.conns
    rc = A.RelayClient(cfg, "agent-events"); rc.start(); fr.wait_conns(c0 + 1)
    def tell(o): A._ws_send(fr.sock, 1, json.dumps(o).encode(), mask=False)
    def got_events(n, t=5):
        end = time.time() + t
        while time.time() < end and len(fr.events) < n: time.sleep(0.05)
        return list(fr.events)
    OLD_RELAY = {"type": "entitlement", "mode": "enforced", "entitled": True, "expires": None}
    PREMIUM = {**OLD_RELAY, "alerts": True}
    ev = {"event": "job", "at": A._rfc3339(time.time()), "part": "gpu", "seconds": 900, "usage": 91.5}
    rc.notify(ev); time.sleep(0.5)
    check("no Premium -> the relay hears nothing", fr.events == [], fr.events)
    tell(OLD_RELAY); time.sleep(0.5)
    check("Premium, but a relay without alerts -> it hears nothing", fr.events == [], fr.events)
    tell({**PREMIUM, "entitled": False}); time.sleep(0.5)
    check("a relay with alerts, but no Premium -> it hears nothing", fr.events == [], fr.events)
    tell(PREMIUM)
    check("Premium -> the waiting event is sent as one frame", got_events(1) == [{"type": "event", **ev}], fr.events)
    fr.drop(); fr.wait_conns(c0 + 2); time.sleep(0.2); tell(PREMIUM)
    check("no ack -> sent again after the reconnect", got_events(2)[1:] == [{"type": "event", **ev}], fr.events)
    tell({"type": "eventAck", "event": "job", "at": "another"}); time.sleep(0.2)
    check("an ack for another event changes nothing", rc._events == {"job": ev}, rc._events)
    tell({"type": "eventAck", "event": "job", "at": ev["at"]}); time.sleep(0.2)
    check("acked -> forgotten", rc._events == {}, rc._events)
    rc.stop(); rc.join(5)
    stale_secret(); fr.reject_all = True; logs.clear()
    rc = A.RelayClient(cfg, "agent-r5c"); rc.start(); rc.join(15)
    check("always-401 -> thread exits after 5 with one log line", not rc.is_alive() and
          sum("credentials rejected 5x" in l for l in logs) == 1, logs)
    # --- R-6b: --relay-devices / --relay-revoke / pair Ctrl-C revokes --------
    import builtins, contextlib, io
    stale_secret(); fr.dt_calls.clear()
    with contextlib.redirect_stdout(io.StringIO()) as out:
        rcs = (A.relay_devices(cfg), A.relay_revoke(cfg, 7), A.relay_revoke(cfg, 99))
    check("--relay-devices lists, --relay-revoke 7 ok, 99 -> 1", rcs == (0, 0, 1) and "iPhone" in out.getvalue()
          and "never" in out.getvalue() and "active" in out.getvalue(), (rcs, out.getvalue()))
    check("device-token calls are agent-authed", [c[:2] for c in fr.dt_calls] == [("GET", "/agent/device-tokens"),
          ("DELETE", "/agent/device-tokens/7"), ("DELETE", "/agent/device-tokens/99")]
          and all(c[2] == "Bearer " + "s" * 64 for c in fr.dt_calls), fr.dt_calls)
    def ctrl_c(_): raise KeyboardInterrupt
    fr.dt_calls.clear(); real_input, builtins.input = builtins.input, ctrl_c
    try:
        with contextlib.redirect_stdout(io.StringIO()) as out: rc = A.relay_pair(dict(cfg, token=TOK))
    finally:
        builtins.input = real_input
    check("--relay-pair prints token id; Ctrl-C revokes it", rc == 0 and "Device token id: 7" in out.getvalue()
          and [c[:2] for c in fr.dt_calls] == [("POST", "/agent/device-tokens"), ("DELETE", "/agent/device-tokens/7")],
          (rc, fr.dt_calls))
finally:
    fr.reject_all = False; shutil.rmtree(rtmp, ignore_errors=True)
print(f"PASS {PASS} checks")
