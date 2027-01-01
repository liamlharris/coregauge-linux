"""Unit tests for PairedDevices storage in agent.py.

Imports agent directly; redirects agent.LOG_PATH into a temp directory so test
warnings never touch the live agent.log. Never touches the real
paired_devices.json.
"""
import hashlib
import hmac
import http.client
import json
import os
import re
import shutil
import socket
import stat
import sys
import tempfile
import threading
import types
import uuid
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import agent

_tmpdir = tempfile.mkdtemp(prefix="pulse_pair_store_test_")
agent.LOG_PATH = os.path.join(_tmpdir, "test-agent.log")

PASS = 0


def check(name, cond):
    global PASS
    assert cond, f"FAIL: {name}"
    PASS += 1
    print(f"  ok: {name}")


class FakeClock:
    def __init__(self, mono=1000.0, epoch=1735689600.0):
        self.mono = mono
        self.epoch = epoch

    def monotonic(self):
        return self.mono

    def wall(self):
        return datetime.fromtimestamp(self.epoch, timezone.utc)

    def advance(self, seconds):
        self.mono += seconds
        self.epoch += seconds


RFC3339_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

try:
    # 1. Default path lives next to agent.py (HERE)
    check("default path is HERE/paired_devices.json",
          agent.PAIRED_DEVICES_PATH == os.path.join(agent.HERE, "paired_devices.json"))

    # 2. Empty startup does not create file until first add()
    d1 = os.path.join(_tmpdir, "basic")
    os.makedirs(d1)
    p1 = os.path.join(d1, "paired_devices.json")
    clk = FakeClock(mono=100.0, epoch=1735689600.0)  # 2025-01-01T00:00:00Z
    store = agent.PairedDevices(path=p1, clock=clk.monotonic, wall_clock=clk.wall)
    check("missing file starts empty", store.list() == [])
    check("missing file not created on init", not os.path.exists(p1))
    check("empty store rejects token", store.match("a" * 64) is False)

    # 3. add() returns (uuid4, 64-hex), writes schema, 0600, SHA-256 of UTF-8 token
    cid1, tok1 = store.add("Liam's iPhone", "192.168.1.45")
    check("clientId is lowercase uuid4",
          cid1 == str(uuid.UUID(cid1)) and uuid.UUID(cid1).version == 4 and cid1 == cid1.lower())
    check("token is 64 lowercase hex", bool(HEX64_RE.match(tok1)))
    check("file created on add", os.path.exists(p1))
    mode = stat.S_IMODE(os.stat(p1).st_mode)
    check("file mode is 0600", mode == 0o600)
    check("no temp files left behind", os.listdir(d1) == ["paired_devices.json"])

    raw_text = open(p1, "r", encoding="utf-8").read()
    check("plaintext token never appears on disk", tok1 not in raw_text)
    disk = json.loads(raw_text)
    check("schema version == 1", disk.get("version") == 1)
    check("schema has 1 device", isinstance(disk.get("devices"), list) and len(disk["devices"]) == 1)
    rec = disk["devices"][0]
    expected_hash = hashlib.sha256(tok1.encode("utf-8")).hexdigest()
    wrong_bytes_hash = hashlib.sha256(bytes.fromhex(tok1)).hexdigest()
    check("stored hash is SHA-256 of UTF-8 token string", rec["tokenSha256"] == expected_hash)
    check("stored hash is NOT SHA-256 of raw decoded bytes", rec["tokenSha256"] != wrong_bytes_hash)
    check("record fields match schema",
          set(rec.keys()) == {"id", "label", "tokenSha256", "createdAt", "lastUsedAt", "ip"})
    check("record metadata values match",
          rec["id"] == cid1 and rec["label"] == "Liam's iPhone" and rec["ip"] == "192.168.1.45")
    check("timestamps are RFC3339 UTC",
          bool(RFC3339_RE.match(rec["createdAt"])) and rec["createdAt"] == rec["lastUsedAt"] == "2025-01-01T00:00:00Z")

    # Overwriting a looser-permission file still lands with 0600 via atomic replace
    os.chmod(p1, 0o644)
    cid2, tok2 = store.add("Bedroom iPad", "192.168.1.46")
    check("atomic replace restores 0600 mode", stat.S_IMODE(os.stat(p1).st_mode) == 0o600)

    # 4. list() returns copies without tokenSha256 or plaintext token
    listed = store.list()
    check("list returns 2 devices", len(listed) == 2)
    check("list omits tokenSha256", all("tokenSha256" not in d and "token" not in d for d in listed))
    listed[0]["label"] = "MUTATED"
    listed.clear()
    check("list returns defensive copies", store.list()[0]["label"] == "Liam's iPhone")

    # 5. Reload from disk preserves entries
    store_reloaded = agent.PairedDevices(path=p1, clock=clk.monotonic, wall_clock=clk.wall)
    check("reloaded store has both devices", len(store_reloaded.list()) == 2)
    check("reloaded store matches tok1", store_reloaded.match(tok1) is True)
    check("reloaded store matches tok2", store_reloaded.match(tok2) is True)

    # 6. Constant-time comparison across ALL entries (no short-circuiting)
    cid3, tok3 = store.add("Watch", "192.168.1.47")
    cid4, tok4 = store.add("MacBook", "192.168.1.48")
    calls = []
    real_compare = hmac.compare_digest

    def counting_compare(a, b):
        calls.append((len(a), len(b)))
        return real_compare(a, b)

    agent.hmac.compare_digest = counting_compare
    try:
        calls.clear()
        check("match first entry succeeds", store.match(tok1) is True)
        check("first-entry match compares all 4 entries", len(calls) == 4)

        calls.clear()
        check("match last entry succeeds", store.match(tok4) is True)
        check("last-entry match compares all 4 entries", len(calls) == 4)

        calls.clear()
        check("mismatch returns False", store.match("0" * 64) is False)
        check("mismatch compares all 4 entries", len(calls) == 4)
    finally:
        agent.hmac.compare_digest = real_compare

    # Non-ASCII, bytes, malformed inputs never crash
    check("match accepts bytes token", store.match(tok1.encode("utf-8")) is True)
    check("match rejects empty string", store.match("") is False)
    check("match rejects None", store.match(None) is False)
    check("match rejects int", store.match(12345) is False)
    check("match rejects non-ASCII safely", store.match("tökén-🔑") is False)
    check("match rejects surrogateescape bytes safely", store.match("\udcff\udcfe") is False)
    check("match rejects lone surrogate safely", store.match("\ud800") is False)

    # 7. lastUsedAt + ip flush throttling (at most every 60 s)
    d2 = os.path.join(_tmpdir, "throttle")
    os.makedirs(d2)
    p2 = os.path.join(d2, "paired_devices.json")
    clk2 = FakeClock(mono=500.0, epoch=1735689600.0)
    tstore = agent.PairedDevices(path=p2, flush_interval=60.0,
                                 clock=clk2.monotonic, wall_clock=clk2.wall)
    tcid, ttok = tstore.add("Phone", "10.0.0.2")

    replace_count = [0]
    real_replace = os.replace

    def counting_replace(src, dst):
        if dst == p2:
            replace_count[0] += 1
        return real_replace(src, dst)

    agent.os.replace = counting_replace
    try:
        # Advance 10s (< 60s): memory updates, disk NOT rewritten
        clk2.advance(10.0)
        check("match at +10s succeeds", tstore.match(ttok, ip="10.0.0.9") is True)
        check("in-memory lastUsedAt updated at +10s",
              tstore.list()[0]["lastUsedAt"] == "2025-01-01T00:00:10Z")
        check("in-memory ip updated at +10s", tstore.list()[0]["ip"] == "10.0.0.9")
        check("no disk flush before 60s", replace_count[0] == 0)
        on_disk = json.load(open(p2, "r", encoding="utf-8"))["devices"][0]
        check("on-disk lastUsedAt unchanged at +10s",
              on_disk["lastUsedAt"] == "2025-01-01T00:00:00Z")

        # Advance to +59s (< 60s): still no disk flush
        clk2.advance(49.0)
        check("match at +59s succeeds", tstore.match(ttok) is True)
        check("still no disk flush at +59s", replace_count[0] == 0)

        # Advance to +60s (>= 60s): flushes once
        clk2.advance(1.0)
        check("match at +60s succeeds", tstore.match(ttok) is True)
        check("flushed once at +60s", replace_count[0] == 1)
        on_disk = json.load(open(p2, "r", encoding="utf-8"))["devices"][0]
        check("on-disk lastUsedAt updated at +60s",
              on_disk["lastUsedAt"] == "2025-01-01T00:01:00Z")
        check("on-disk ip persisted at +60s", on_disk["ip"] == "10.0.0.9")

        # Advance +5s: throttled again
        clk2.advance(5.0)
        check("match at +65s succeeds", tstore.match(ttok) is True)
        check("no second flush within next 60s window", replace_count[0] == 1)

        # Explicit flush persists dirty update; second flush is no-op
        check("explicit flush writes pending update", tstore.flush() is True)
        check("replace count incremented on explicit flush", replace_count[0] == 2)
        check("second explicit flush is no-op", tstore.flush() is False)
        check("replace count unchanged on clean flush", replace_count[0] == 2)

        # Fresh reload: first match flushes once, next within 60s does not
        replace_count[0] = 0
        tstore2 = agent.PairedDevices(path=p2, flush_interval=60.0,
                                      clock=clk2.monotonic, wall_clock=clk2.wall)
        clk2.advance(5.0)
        check("reloaded first match flushes", tstore2.match(ttok) is True and replace_count[0] == 1)
        clk2.advance(30.0)
        check("reloaded second match within 60s throttled",
              tstore2.match(ttok) is True and replace_count[0] == 1)
        clk2.advance(30.0)
        check("reloaded match at +60s flushes",
              tstore2.match(ttok) is True and replace_count[0] == 2)
    finally:
        agent.os.replace = real_replace

    # 8. revoke() removes immediately and persists
    check("revoke unknown id returns False", store.revoke("nonexistent") is False)
    check("revoke empty id returns False", store.revoke("") is False)
    check("revoke non-str id returns False", store.revoke(None) is False)
    check("revoke existing id returns True", store.revoke(cid1) is True)
    check("revoked token no longer matches", store.match(tok1) is False)
    check("second revoke returns False", store.revoke(cid1) is False)
    check("other tokens still match", store.match(tok2) is True and store.match(tok3) is True)
    disk_ids = [d["id"] for d in json.load(open(p1, "r", encoding="utf-8"))["devices"]]
    check("revocation persisted to disk", cid1 not in disk_ids and cid2 in disk_ids)

    # 8b. Optional relayDeviceTokenIds persistence, dedup, match_id, pop, backwards-compat
    check("match_id returns device id for tok2", store.match_id(tok2) == cid2)
    check("match_id returns None for unknown token", store.match_id("f" * 64) is None)
    check("add_relay_device_token_id rejects invalid args",
          store.add_relay_device_token_id(cid2, True) is False
          and store.add_relay_device_token_id(cid2, 0) is False
          and store.add_relay_device_token_id(cid2, -5) is False
          and store.add_relay_device_token_id(cid2, "7") is False
          and store.add_relay_device_token_id("missing-id", 7) is False)
    check("add_relay_device_token_id records first id",
          store.add_relay_device_token_id(cid2, 7) is True)
    check("add_relay_device_token_id deduplicates repeat id",
          store.add_relay_device_token_id(cid2, 7) is True)
    check("add_relay_device_token_id appends second id",
          store.add_relay_device_token_id(cid2, 12) is True)
    reloaded_r = agent.PairedDevices(path=p1, clock=clk.monotonic, wall_clock=clk.wall)
    rec2_r = [d for d in reloaded_r.list() if d["id"] == cid2][0]
    check("reloaded device preserves relayDeviceTokenIds [7, 12]",
          rec2_r.get("relayDeviceTokenIds") == [7, 12])
    rec2_r["relayDeviceTokenIds"].append(999)
    check("list() returns defensive copy of relayDeviceTokenIds",
          [d for d in reloaded_r.list() if d["id"] == cid2][0]["relayDeviceTokenIds"] == [7, 12])
    popped = reloaded_r.pop(cid2)
    check("pop() removes device and returns relayDeviceTokenIds without tokenSha256",
          popped is not None and popped["id"] == cid2
          and popped["relayDeviceTokenIds"] == [7, 12]
          and "tokenSha256" not in popped
          and reloaded_r.match_id(tok2) is None)
    check("pop() second time returns None", reloaded_r.pop(cid2) is None)
    # Legacy entry without relayDeviceTokenIds and entry with empty [] both load cleanly
    compat_path = os.path.join(d1, "compat.json")
    with open(compat_path, "w", encoding="utf-8") as f:
        json.dump({
            "version": 1,
            "devices": [
                {
                    "id": "legacy-1", "label": "Legacy", "tokenSha256": "a" * 64,
                    "createdAt": "2025-01-01T00:00:00Z", "lastUsedAt": "2025-01-01T00:00:00Z",
                    "ip": "192.168.1.10",
                },
                {
                    "id": "empty-2", "label": "EmptyList", "tokenSha256": "b" * 64,
                    "createdAt": "2025-01-01T00:00:00Z", "lastUsedAt": "2025-01-01T00:00:00Z",
                    "ip": "192.168.1.11", "relayDeviceTokenIds": [],
                },
            ],
        }, f)
    c_store = agent.PairedDevices(path=compat_path, clock=clk.monotonic, wall_clock=clk.wall)
    check("backwards-compatible loader loads legacy and empty relayDeviceTokenIds",
          len(c_store.list()) == 2 and c_store.pop("legacy-1")["relayDeviceTokenIds"] == [])
    # Re-sync store from disk after reloaded_r popped cid2 (leave store consistent for later checks)
    store = agent.PairedDevices(path=p1, clock=clk.monotonic, wall_clock=clk.wall)

    # 9. Unreadable / corrupt files are left strictly untouched
    d3 = os.path.join(_tmpdir, "unreadable")
    os.makedirs(d3)
    for name, bad_bytes in [
        ("bad_json.json", b"{not valid json!!!"),
        ("wrong_root.json", b"[1, 2, 3]"),
        ("future_ver.json", b'{"version": 2, "devices": []}'),
        ("bool_ver.json", b'{"version": true, "devices": []}'),
        ("bad_hash.json", json.dumps({
            "version": 1,
            "devices": [{
                "id": "abc", "label": "X", "tokenSha256": "not-a-sha256",
                "createdAt": "2025-01-01T00:00:00Z", "lastUsedAt": "2025-01-01T00:00:00Z",
                "ip": "127.0.0.1",
            }]
        }).encode("utf-8")),
        ("bad_relay_ids_type.json", json.dumps({
            "version": 1,
            "devices": [{
                "id": "abc", "label": "X", "tokenSha256": "a" * 64,
                "createdAt": "2025-01-01T00:00:00Z", "lastUsedAt": "2025-01-01T00:00:00Z",
                "ip": "127.0.0.1", "relayDeviceTokenIds": "not-a-list",
            }]
        }).encode("utf-8")),
        ("bad_relay_ids_elem.json", json.dumps({
            "version": 1,
            "devices": [{
                "id": "abc", "label": "X", "tokenSha256": "a" * 64,
                "createdAt": "2025-01-01T00:00:00Z", "lastUsedAt": "2025-01-01T00:00:00Z",
                "ip": "127.0.0.1", "relayDeviceTokenIds": [True],
            }]
        }).encode("utf-8")),
    ]:
        bp = os.path.join(d3, name)
        with open(bp, "wb") as f:
            f.write(bad_bytes)
        ustore = agent.PairedDevices(path=bp, clock=clk.monotonic, wall_clock=clk.wall)
        check(f"{name}: loads empty", ustore.list() == [])
        ucid, utok = ustore.add("Temp", "127.0.0.1")
        ustore.match(utok)
        ustore.flush()
        ustore.revoke(ucid)
        with open(bp, "rb") as f:
            after = f.read()
        check(f"{name}: file left byte-for-byte untouched", after == bad_bytes)

    # PermissionError unreadable file (skip if running as root)
    if os.geteuid() != 0:
        pp = os.path.join(d3, "noperm.json")
        orig = b'{"version":1,"devices":[]}'
        with open(pp, "wb") as f:
            f.write(orig)
        os.chmod(pp, 0o000)
        try:
            pstore = agent.PairedDevices(path=pp)
            check("0000 file loads empty", pstore.list() == [])
            pstore.add("ShouldNotOverwrite", "127.0.0.1")
            pstore.flush()
            os.chmod(pp, 0o600)
            with open(pp, "rb") as f:
                check("0000 file untouched", f.read() == orig)
        finally:
            try:
                os.chmod(pp, 0o600)
            except OSError:
                pass

    # 10. Thread safety under concurrent add / match / list / revoke
    d4 = os.path.join(_tmpdir, "threads")
    os.makedirs(d4)
    p4 = os.path.join(d4, "paired_devices.json")
    cstore = agent.PairedDevices(path=p4, flush_interval=0.0)
    errors = []

    def worker(idx):
        try:
            for j in range(10):
                cid, tok = cstore.add(f"dev-{idx}-{j}", f"192.168.1.{idx + 10}")
                assert cstore.match(tok, ip=f"192.168.1.{idx + 20}")
                _ = cstore.list()
                if j % 2 == 0:
                    assert cstore.revoke(cid)
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    check("concurrent threads produced no errors", not errors)
    check("concurrent final count == 30", len(cstore.list()) == 30)
    disk_final = json.load(open(p4, "r", encoding="utf-8"))
    check("concurrent on-disk JSON valid with 30 devices",
          disk_final["version"] == 1 and len(disk_final["devices"]) == 30)
    check("no temp files left after concurrency",
          os.listdir(d4) == ["paired_devices.json"])

    # 11. Handler._authorized unit checks (master OR non-revoked paired token,
    #     constant-time bytes compare, OWS stripping, non-ASCII/surrogates safe)
    d5 = os.path.join(_tmpdir, "auth_unit")
    os.makedirs(d5)
    p5 = os.path.join(d5, "paired_devices.json")
    aclk = FakeClock(mono=2000.0, epoch=1735689600.0)
    astore = agent.PairedDevices(path=p5, flush_interval=60.0,
                                 clock=aclk.monotonic, wall_clock=aclk.wall)
    acid1, atok1 = astore.add("Desk Phone", "192.168.1.50")
    acid2, atok2 = astore.add("Tablet", "192.168.1.51")
    master_tok = "master-secret-token-0123456789abcdef"

    def make_handler(headers, client_ip="192.168.1.99", paired=astore):
        h = object.__new__(agent.Handler)
        h.headers = headers
        h.client_address = (client_ip, 54321)
        h.server = types.SimpleNamespace(
            config={"token": master_tok},
            paired_devices=paired,
        )
        return h

    check("_authorized accepts master token",
          make_handler({"X-Pulse-Token": master_tok})._authorized() is True)
    check("_authorized accepts master token with OWS",
          make_handler({"X-Pulse-Token": f" \t {master_tok}  "})._authorized() is True)
    check("_authorized accepts paired token 1",
          make_handler({"X-Pulse-Token": atok1})._authorized() is True)
    check("_authorized accepts paired token 2 with OWS",
          make_handler({"X-Pulse-Token": f"  {atok2}\t"})._authorized() is True)
    check("_authorized rejects missing header",
          make_handler({})._authorized() is False)
    check("_authorized rejects empty token",
          make_handler({"X-Pulse-Token": ""})._authorized() is False)
    check("_authorized rejects whitespace-only token",
          make_handler({"X-Pulse-Token": "   \t "})._authorized() is False)
    check("_authorized rejects wrong token",
          make_handler({"X-Pulse-Token": "wrong-token"})._authorized() is False)
    check("_authorized rejects non-ASCII token safely",
          make_handler({"X-Pulse-Token": "tökén-🔑"})._authorized() is False)
    check("_authorized rejects latin-1 high bytes safely",
          make_handler({"X-Pulse-Token": "\u00ff\u00fe"})._authorized() is False)
    check("_authorized rejects surrogateescape safely",
          make_handler({"X-Pulse-Token": "\udcff\udcfe"})._authorized() is False)
    check("_authorized rejects lone high surrogate safely",
          make_handler({"X-Pulse-Token": "\ud800"})._authorized() is False)
    check("_authorized works when server.paired_devices is None (master)",
          make_handler({"X-Pulse-Token": master_tok}, paired=None)._authorized() is True)
    check("_authorized rejects paired token when server.paired_devices is None",
          make_handler({"X-Pulse-Token": atok1}, paired=None)._authorized() is False)

    # Constant-time bytes-only comparison check across master + all paired entries
    auth_calls = []
    real_compare = hmac.compare_digest

    def tracking_compare(a, b):
        auth_calls.append((type(a), type(b)))
        return real_compare(a, b)

    agent.hmac.compare_digest = tracking_compare
    try:
        auth_calls.clear()
        check("bytes compare on wrong token",
              make_handler({"X-Pulse-Token": "no-match"})._authorized() is False)
        check("wrong token compared master + both paired entries (3 calls)",
              len(auth_calls) == 3)
        check("all compare_digest args are bytes",
              all(ta is bytes and tb is bytes for ta, tb in auth_calls))

        auth_calls.clear()
        check("bytes compare on non-ASCII token",
              make_handler({"X-Pulse-Token": "émoji-🔑"})._authorized() is False)
        check("non-ASCII token compared master + both paired entries as bytes",
              len(auth_calls) == 3 and all(ta is bytes and tb is bytes for ta, tb in auth_calls))

        auth_calls.clear()
        check("bytes compare on paired token 1 checks all paired entries",
              make_handler({"X-Pulse-Token": atok1})._authorized() is True)
        check("paired token 1 did 1 master + 2 paired bytes compares",
              len(auth_calls) == 3 and all(ta is bytes and tb is bytes for ta, tb in auth_calls))
    finally:
        agent.hmac.compare_digest = real_compare

    # Revoking a paired device immediately stops _authorized from accepting it
    check("revoke acid1 succeeds", astore.revoke(acid1) is True)
    check("_authorized rejects revoked token",
          make_handler({"X-Pulse-Token": atok1})._authorized() is False)
    check("_authorized still accepts unrevoked token",
          make_handler({"X-Pulse-Token": atok2})._authorized() is True)
    check("_authorized still accepts master token after revoke",
          make_handler({"X-Pulse-Token": master_tok})._authorized() is True)

    # Relay-proxied request updates lastUsedAt without clobbering LAN ip with 127.0.0.1
    aclk.advance(15.0)
    check("_authorized accepts paired token over relay",
          make_handler({"X-Pulse-Token": atok2, agent._RELAY_VIA_HDR: "1"},
                       client_ip="127.0.0.1")._authorized() is True)
    dev2_meta = [d for d in astore.list() if d["id"] == acid2][0]
    check("relay auth updated lastUsedAt",
          dev2_meta["lastUsedAt"] == "2025-01-01T00:00:15Z")
    check("relay auth preserved non-loopback IP",
          dev2_meta["ip"] == "192.168.1.99")

    # 12. HTTP end-to-end checks on in-process CoreGaugeServer + Handler:
    #     /snapshot, /history, /processes/kill, /power, /relay/device-token
    #     behave identically for master and paired tokens; revoked / non-ASCII give 401.
    d6 = os.path.join(_tmpdir, "auth_http")
    os.makedirs(d6)
    p6 = os.path.join(d6, "paired_devices.json")
    hclk = FakeClock(mono=3000.0, epoch=1735689600.0)
    hstore = agent.PairedDevices(path=p6, flush_interval=60.0,
                                 clock=hclk.monotonic, wall_clock=hclk.wall)
    hcid_ok, htok_ok = hstore.add("HTTP Client", "10.0.0.5")
    hcid_rev, htok_rev = hstore.add("Revoked Client", "10.0.0.6")
    hstore.revoke(hcid_rev)

    class _StubSampler:
        _pc_name = "TestPC"
        snapshot = {"ok": True, "pcName": "TestPC", "processes": []}

        def _is_live(self):
            return True

        def note_activity(self):
            pass

        def snapshot_age(self):
            return 0.1

    srv = agent.CoreGaugeServer(("127.0.0.1", 0), agent.Handler)
    srv.config = {
        "token": master_tok,
        "enableKill": False,
        "enablePower": False,
        "relayEnabled": False,
        "webViewer": False,
        "processListCap": 100,
    }
    srv.paired_devices = hstore
    srv.sampler = _StubSampler()
    srv.history = None
    srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
    srv_thread.start()
    host, port = srv.server_address

    def req(method, path, headers=None, body=None):
        conn = http.client.HTTPConnection(host, port, timeout=5)
        try:
            hdrs = dict(headers or {})
            if body is not None:
                hdrs.setdefault("Content-Type", "application/json")
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, json.loads(raw)
        finally:
            conn.close()

    try:
        # Master vs paired token produce identical status + body on all 5 routes
        route_cases = [
            ("GET", "/snapshot", None, 200),
            ("GET", "/history", None, 404),
            ("POST", "/processes/kill", '{"pid":99999}', 403),
            ("POST", "/power", '{"action":"reboot"}', 403),
            ("POST", "/relay/device-token", '{"label":"Phone"}', 409),
        ]
        for method, path, body, expected_status in route_cases:
            st_m, js_m = req(method, path, {"X-Pulse-Token": master_tok}, body)
            st_p, js_p = req(method, path, {"X-Pulse-Token": htok_ok}, body)
            st_r, js_r = req(method, path, {"X-Pulse-Token": htok_rev}, body)
            st_w, js_w = req(method, path, {"X-Pulse-Token": "bad-token"}, body)
            st_n, js_n = req(method, path, {}, body)
            check(f"{method} {path}: master gets {expected_status}",
                  st_m == expected_status)
            check(f"{method} {path}: paired matches master exactly",
                  st_p == st_m and js_p == js_m)
            check(f"{method} {path}: revoked paired token gets 401",
                  st_r == 401 and js_r == {"error": "unauthorized"})
            check(f"{method} {path}: wrong token gets 401",
                  st_w == 401 and js_w == {"error": "unauthorized"})
            check(f"{method} {path}: missing token gets 401",
                  st_n == 401 and js_n == {"error": "unauthorized"})

        # Raw-socket non-ASCII bytes in X-Pulse-Token must return 401, never crash
        for label, raw_tok in [
            ("utf-8 emoji bytes", "tökén-🔑".encode("utf-8")),
            ("raw high bytes 0xff 0xfe", b"\xff\xfe\x80\x81"),
        ]:
            s = socket.create_connection((host, port), timeout=5)
            try:
                raw_req = (
                    b"GET /snapshot HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"X-Pulse-Token: " + raw_tok + b"\r\n"
                    b"Connection: close\r\n\r\n"
                )
                s.sendall(raw_req)
                resp_bytes = b""
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    resp_bytes += chunk
            finally:
                s.close()
            head, _, rbody = resp_bytes.partition(b"\r\n\r\n")
            status_line = head.split(b"\r\n", 1)[0]
            check(f"raw socket non-ASCII ({label}) returns 401",
                  b" 401 " in status_line and json.loads(rbody) == {"error": "unauthorized"})
    finally:
        srv.shutdown()
        srv.server_close()

    print(f"\nALL {PASS} PAIRING STORE CHECKS PASSED")
finally:
    shutil.rmtree(_tmpdir, ignore_errors=True)
