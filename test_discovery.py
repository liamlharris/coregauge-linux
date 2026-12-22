"""LAN discovery (mDNS): the packets the agent answers with, and — when this
machine has a LAN interface — a real query to a real agent.

  python3 test_discovery.py              run the tests
  python3 test_discovery.py --probe 8770 is an agent on that port announced here?
"""
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import agent as A

PORT = 8896
SVC = A._MDNS_SERVICE
PASS = FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("  PASS ", name)
    else:
        FAIL += 1
        print("  FAIL ", name, detail)


def query(name, qtype, qclass=1, qid=7):
    return (struct.pack(">6H", qid, 0, 1, 0, 0, 0) + A._dns_name(name)
            + struct.pack(">2H", qtype, qclass))


def records(data):
    """Every record of a response: [(name, type, class, ttl, value)]."""
    _id, _fl, nq, na, ns, ar = struct.unpack_from(">6H", data)
    off, out = 12, []
    for _ in range(nq):
        off = A._dns_read_name(data, off)[1] + 4
    for _ in range(na + ns + ar):
        name, off = A._dns_read_name(data, off)
        rtype, cls, ttl, size = struct.unpack_from(">2HIH", data, off)
        off += 10
        value = data[off:off + size]
        if rtype == A._DNS_SRV:
            value = (struct.unpack_from(">H", data, off + 4)[0], A._dns_read_name(data, off + 6)[0])
        elif rtype == A._DNS_PTR:
            value = A._dns_read_name(data, off)[0]
        elif rtype == A._DNS_A:
            value = socket.inet_ntoa(value)
        out.append((name, rtype, cls, ttl, value))
        off += size
    return out


def announced(port, timeout=8.0):
    """[(instance, ip)] of agents on `port`, asked the way a phone would."""
    found, deadline = set(), time.time() + timeout
    while not found and time.time() < deadline:
        for ip, _mask in A._lan_interfaces():
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                try:
                    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
                    s.bind((ip, 0))
                    s.settimeout(1)
                    s.sendto(query(SVC, A._DNS_PTR), A._MDNS_ADDR)
                    while True:
                        recs = records(s.recvfrom(9000)[0])
                        ips = [r[4] for r in recs if r[1] == A._DNS_A]
                        found |= {(r[0][0], i) for r in recs for i in ips
                                  if r[1] == A._DNS_SRV and r[4][0] == port}
                except (OSError, struct.error, IndexError, ValueError):
                    pass
    return sorted(found)


class FakeSock:
    def __init__(self):
        self.sent = []

    def sendto(self, data, addr):
        self.sent.append((data, addr))


def test_packets():
    d = A.Discovery("Bill's PC", 8770, "3f2b9c7e-0000", interfaces=lambda: [])
    d._probing = False
    phone = ("192.168.1.9", 5353)

    def ask(name, qtype, src=phone, qclass=1):
        s = FakeSock()
        d._answer(s, "192.168.1.5", query(name, qtype, qclass), src)
        return s.sent

    sent = ask(SVC, A._DNS_PTR)
    recs = records(sent[0][0])
    check("browse query is answered to the multicast group", sent[0][1] == A._MDNS_ADDR)
    check("answer names the PC and carries port and address",
          recs[0][4] == ("bill's pc",) + SVC
          and any(r[1] == A._DNS_SRV and r[4] == (8770, ("coregauge-3f2b9c7e", "local")) for r in recs)
          and any(r[1] == A._DNS_A and r[4] == "192.168.1.5" for r in recs), recs)
    check("PTR is shared, the rest unique", recs[0][2] == 1 and all(r[2] == 0x8001 for r in recs[1:]), recs)
    check("names match whatever their case", bool(ask(("_CoreGauge", "_TCP", "Local"), A._DNS_PTR)))
    check("a unicast question gets a unicast answer", ask(SVC, A._DNS_PTR, qclass=0x8001)[0][1] == phone)
    plain = ask(SVC, A._DNS_PTR, src=("192.168.1.9", 40000))[0]
    check("a plain resolver gets its id and question back, short TTL",
          plain[1][1] == 40000 and struct.unpack_from(">3H", plain[0]) == (7, 0x8400, 1)
          and all(r[3] <= 10 and r[2] == 1 for r in records(plain[0])), plain)
    check("address query works", [r[4] for r in records(ask(d.host, A._DNS_A)[0][0])] == ["192.168.1.5"])
    check("other services are ignored", not ask(("_http", "_tcp", "local"), A._DNS_PTR))

    # A same-named PC: its SRV record names another host.
    other = A.Discovery("Bill's PC", 8770, "ffff0000-0000", interfaces=lambda: [])
    d._answer(FakeSock(), "192.168.1.5", d._packet(d._records("192.168.1.5")), phone)
    check("our own announcement is not a clash", d.instance == "Bill's PC")
    d._answer(FakeSock(), "192.168.1.5", other._packet(other._records("192.168.1.6")), phone)
    check("a same-named PC makes us add our id", d.instance == "Bill's PC (3f2b)", d.instance)

    bad = 0
    good = query(SVC, A._DNS_PTR)
    loop = struct.pack(">6H", 0, 0, 1, 0, 0, 0) + b"\xc0\x0c" + b"\0\x0c\0\x01"
    for pkt in [b"", b"\0" * 11, loop] + [good[:i] for i in range(12, len(good))]:
        try:
            d._answer(FakeSock(), "192.168.1.5", pkt, phone)
        except (ValueError, IndexError, struct.error):
            pass  # what run() ignores
        except Exception as e:
            bad += 1
            print("     ", type(e).__name__, pkt)
    check("malformed packets only raise what run() ignores", bad == 0)
    check("off-link senders are recognised", d._same_lan("192.168.1.9", "192.168.1.5", "255.255.255.0")
          and not d._same_lan("8.8.8.8", "192.168.1.5", "255.255.255.0"))
    long = A.Discovery("\u00e9" * 60, 1, "a", interfaces=lambda: [])
    check("a long name is cut at a whole character",
          records(long._packet(long._records("1.2.3.4")))[0][4][0] == "\u00e9" * 31)


def start(enabled):
    tmp = tempfile.mkdtemp(prefix="pulse_disc_")
    shutil.copyfile(os.path.join(HERE, "agent.py"), os.path.join(tmp, "agent.py"))
    with open(os.path.join(tmp, "config.json"), "w", encoding="utf-8") as f:
        json.dump({"port": PORT, "token": "t", "relayEnabled": False, "checkUpdates": False,
                   "autoUpdate": False, "discoveryEnabled": enabled}, f)
    return tmp, subprocess.Popen([sys.executable, os.path.join(tmp, "agent.py")], cwd=tmp,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def test_live():
    if not A._lan_interfaces():
        print("  SKIP  live query: no LAN interface here")
        return
    for enabled in (True, False):
        tmp, proc = start(enabled)
        try:
            found = announced(PORT, 12 if enabled else 4)
            if enabled:
                check("a running agent is found on the LAN", bool(found), found)
            else:
                check("discoveryEnabled=false announces nothing", not found, found)
        finally:
            proc.kill()
            proc.wait()
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--probe"]:
        hits = announced(int(sys.argv[2]), 15)
        print("announced:", hits)
        sys.exit(0 if hits else 1)
    test_packets()
    test_live()
    print(f"\n{PASS}/{PASS + FAIL} checks passed")
    sys.exit(1 if FAIL else 0)
