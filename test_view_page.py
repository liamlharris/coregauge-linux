"""The browser page and its view-only key (PROTOCOL.md "Browser page").

The key goes into a link that people open on a TV or an old tablet, so the point
of most checks is what it can NOT do. Runs an isolated agent.
"""
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request

import testkit

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "agent.py")
PORT = 8881
TOKEN = "view-page-test-tok"
VIEW = "X-CoreGauge-View-Key"
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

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


def req(method, path, body=None, port=PORT, **headers):
    """(status, headers, body bytes); header names use _ for -."""
    r = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={k.replace("_", "-"): v for k, v in headers.items()})
    try:
        with _OPENER.open(r, timeout=10) as resp:
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


def new_link(port=PORT, **body):
    code, _, raw = req("POST", "/view-link", body, port=port, X_Pulse_Token=TOKEN)
    return code, json.loads(raw)


def cli(tmp, flag):
    return subprocess.run([sys.executable, os.path.join(tmp, "agent.py"), flag],
                          capture_output=True, text=True, timeout=30)


def main():
    tmp, proc = testkit.start_agent(SRC, PORT, TOKEN, prefix="pulse_view_", wait_snapshot=True,
                                    config={"enableKill": True, "enablePower": True})
    key_file = os.path.join(tmp, "view_key.json")
    log_file = os.path.join(tmp, "agent.log")
    try:
        print("the page")
        code, h, raw = req("GET", "/")
        page = raw.decode("utf-8")
        check("GET / answers without a key", code == 200 and h["Content-Type"] == "text/html; charset=utf-8", code)
        check("the page holds nothing about this PC", TOKEN not in page and os.uname().nodename not in page)
        csp = h["Content-Security-Policy"] or ""
        for tag, rule in (("script", "script-src"), ("style", "style-src")):
            inner = re.findall(f"<{tag}>(.*?)</{tag}>", page, re.S)
            want = base64.b64encode(hashlib.sha256(inner[0].encode()).digest()).decode()
            check(f"one {tag} block, and the policy allows exactly that one",
                  len(inner) == 1 and f"{rule} 'sha256-{want}';" in csp, csp)
        check("the policy allows no other source", "default-src 'none'" in csp and "unsafe" not in csp
              and "http" not in csp and "*" not in csp and "frame-ancestors 'none'" in csp, csp)
        check("nothing on the page writes HTML from data",
              not re.search(r"innerHTML|outerHTML|insertAdjacent|document\.write|\beval\b", page))
        check("the page loads nothing from outside",
              not re.search(r'(?:src|href)="(?!data:)', page) and "@import" not in page)
        check("browsers' own icon requests are a plain 404", req("GET", "/favicon.ico")[0] == 404)

        print("no key until someone asks for a link")
        check("no key file yet", not os.path.exists(key_file))
        for bad in ("", "None", "null", "x" * 22):
            check(f"key {bad!r} is refused", req("GET", "/snapshot", X_CoreGauge_View_Key=bad)[0] == 401)
        check("a link needs the token", req("POST", "/view-link", {})[0] == 401)
        check("still no key file", not os.path.exists(key_file))

        print("revoking a paired device without view_key.json does not create it")
        code_ps, _, raw_ps = req("POST", "/pair/start", {}, X_Pulse_Token=TOKEN)
        pin_no_vk = json.loads(raw_ps)["code"]
        code_pd, _, raw_pd = req("GET", "/pair/discover")
        nonce_no_vk = json.loads(raw_pd)["pairNonce"]
        proof_no_vk = hashlib.pbkdf2_hmac(
            "sha256", pin_no_vk.encode("ascii"),
            f"coregauge-pair-v1|127.0.0.1|{PORT}|{nonce_no_vk}".encode("utf-8"),
            100000, dklen=32,
        ).hex()
        code_pr, _, raw_pr = req("POST", "/pair", {"proof": proof_no_vk, "nonce": nonce_no_vk, "label": "NoVK"})
        cid_no_vk = json.loads(raw_pr)["clientId"]
        code_rv0, _, raw_rv0 = req("POST", "/pair/revoke", {"id": cid_no_vk}, X_Pulse_Token=TOKEN)
        rv0 = json.loads(raw_rv0)
        check("revoke without view_key.json -> 200 viewLinkInvalidated=False and no file created",
              code_ps == 200 and code_pd == 200 and code_pr == 200 and code_rv0 == 200
              and rv0.get("viewLinkInvalidated") is False and not os.path.exists(key_file),
              (code_rv0, rv0))

        code, j = new_link()
        key = j.get("key", "")
        check("the token gets a key", code == 200 and re.fullmatch(r"[A-Za-z0-9_-]{22}", key), (code, len(key)))
        check("it is not the token", key != TOKEN)
        check("only the owner can read the file", os.stat(key_file).st_mode & 0o777 == 0o600)
        check("asking again gives the same key", new_link()[1].get("key") == key)

        print("what the key opens")
        code, _, raw = req("GET", "/snapshot?sort=memory", X_CoreGauge_View_Key=key)
        check("GET /snapshot", code == 200 and "processes" in json.loads(raw), code)
        code, _, raw = req("GET", "/history?limit=5", X_CoreGauge_View_Key=key)
        check("GET /history", code == 200 and "samples" in json.loads(raw), code)

        print("what it doesn't")
        dummy = subprocess.Popen(["sleep", "60"])
        # no real power action here: if the 401 ever broke, it would run
        for path, body in (("/processes/kill", {"pid": dummy.pid}), ("/power", {"action": "cancel"}),
                           ("/power", {}), ("/view-link", {}), ("/view-link", {"renew": True}),
                           ("/relay/device-token", {}), ("/snapshot", {}), ("/nope", {})):
            check(f"POST {path} {body if path != '/processes/kill' else ''}",
                  req("POST", path, body, X_CoreGauge_View_Key=key)[0] == 401)
            check("  nor as the token", req("POST", path, body, X_Pulse_Token=key)[0] == 401)
        check("the process it tried to end is alive", dummy.poll() is None)
        code = req("POST", "/processes/kill", {"pid": dummy.pid}, X_Pulse_Token=TOKEN)[0]
        check("the token does end it, so the check above means something", code == 200, code)
        dummy.wait(timeout=10)
        check("GET of an unknown path stays 401", req("GET", "/nope", X_CoreGauge_View_Key=key)[0] == 401)
        check("the key in the address does nothing", req("GET", f"/snapshot?k={key}")[0] == 401)
        check("other sites get no permission to call it",
              req("GET", "/snapshot", X_CoreGauge_View_Key=key, Origin="http://evil.example")[1]
              .get("Access-Control-Allow-Origin") is None
              and req("OPTIONS", "/snapshot", Origin="http://evil.example")[0] == 501)

        print("a new link ends the old one")
        code, j = new_link(renew=True)
        key2 = j.get("key", "")
        check("renew gives another key", code == 200 and key2 and key2 != key)
        check("the old one stops at once", req("GET", "/snapshot", X_CoreGauge_View_Key=key)[0] == 401)
        check("the new one works", req("GET", "/snapshot", X_CoreGauge_View_Key=key2)[0] == 200)
        check("only true renews", new_link(renew="yes")[1].get("key") == key2)

        print("command line")
        out = cli(tmp, "--view-link")
        check("--view-link prints the current link", out.returncode == 0 and f":{PORT}/#k={key2}" in out.stdout,
              out.stdout + out.stderr)
        out = cli(tmp, "--new-view-link")
        m = re.search(r"/#k=([A-Za-z0-9_-]{22})\b", out.stdout)
        check("--new-view-link prints another", bool(m) and m.group(1) != key2)
        check("the running agent follows it", req("GET", "/snapshot", X_CoreGauge_View_Key=key2)[0] == 401
              and bool(m) and req("GET", "/snapshot", X_CoreGauge_View_Key=m.group(1))[0] == 200)

        sys.path.insert(0, os.path.join(os.path.dirname(SRC), "gui"))
        import pulse_core as core
        client = core.AgentClient("127.0.0.1", PORT, TOKEN)
        gui_key = client.view_key()
        check("the desktop app gets the same key", bool(m) and gui_key == m.group(1))
        check("and can make a new one", client.view_key(renew=True) != gui_key
              and req("GET", "/snapshot", X_CoreGauge_View_Key=gui_key)[0] == 401)

        with open(key_file, "w") as f:
            f.write("[not json")
        check("a damaged file opens nothing", req("GET", "/snapshot", X_CoreGauge_View_Key=key2)[0] == 401)
        check("and a new link repairs it", new_link()[0] == 200)

        print("revoking a paired device rotates existing view_key.json")
        _, j_before_rev = new_link()
        key_before_rev = j_before_rev["key"]
        check("view key works before pair revoke",
              req("GET", "/snapshot", X_CoreGauge_View_Key=key_before_rev)[0] == 200)
        _, _, raw_ps2 = req("POST", "/pair/start", {}, X_Pulse_Token=TOKEN)
        pin_vk = json.loads(raw_ps2)["code"]
        _, _, raw_pd2 = req("GET", "/pair/discover")
        nonce_vk = json.loads(raw_pd2)["pairNonce"]
        proof_vk = hashlib.pbkdf2_hmac(
            "sha256", pin_vk.encode("ascii"),
            f"coregauge-pair-v1|127.0.0.1|{PORT}|{nonce_vk}".encode("utf-8"),
            100000, dklen=32,
        ).hex()
        _, _, raw_pr2 = req("POST", "/pair", {"proof": proof_vk, "nonce": nonce_vk, "label": "HasVK"})
        cid_vk = json.loads(raw_pr2)["clientId"]
        code_rv1, _, raw_rv1 = req("POST", "/pair/revoke", {"id": cid_vk}, X_Pulse_Token=TOKEN)
        rv1 = json.loads(raw_rv1)
        check("revoke with view_key.json -> 200 viewLinkInvalidated=True",
              code_rv1 == 200 and rv1.get("ok") is True and rv1.get("viewLinkInvalidated") is True,
              (code_rv1, rv1))
        check("old view key stops working immediately after pair revoke",
              req("GET", "/snapshot", X_CoreGauge_View_Key=key_before_rev)[0] == 401)
        _, j_after_rev = new_link()
        check("rotated view key differs and works",
              j_after_rev["key"] != key_before_rev
              and req("GET", "/snapshot", X_CoreGauge_View_Key=j_after_rev["key"])[0] == 200)

        with open(log_file, encoding="utf-8") as f:
            log = f.read()
        check("links are in the audit log", "AUDIT VIEW-LINK shown from 127.0.0.1" in log
              and "AUDIT VIEW-LINK renewed from 127.0.0.1" in log)
        check("no key and no token in the log",
              not any(k in log for k in (key, key2, key_before_rev, j_after_rev["key"], TOKEN) if k))
        check("no line for browsers' icon requests", "favicon" not in log)
    finally:
        testkit.stop_agent(tmp, proc)

    print("webViewer: false")
    tmp, proc = testkit.start_agent(SRC, PORT, TOKEN, prefix="pulse_view_", wait_snapshot=True,
                                    config={"webViewer": "false"})
    try:
        with open(os.path.join(tmp, "view_key.json"), "w") as f:
            json.dump({"viewKey": key2}, f)
        check("no page", req("GET", "/")[0] == 401)
        check("a key from before opens nothing", req("GET", "/snapshot", X_CoreGauge_View_Key=key2)[0] == 401)
        check("no new link", new_link()[0] == 409)
        check("the apps are unaffected", req("GET", "/snapshot", X_Pulse_Token=TOKEN)[0] == 200)
        out = cli(tmp, "--view-link")
        check("--view-link says why", out.returncode == 1 and "webViewer" in out.stdout, out.stdout)
    finally:
        testkit.stop_agent(tmp, proc)

    print(f"\n{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
