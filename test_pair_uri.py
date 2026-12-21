#!/usr/bin/env python3
"""A-12: parse_pair_uri accepts the agent's --relay-pair link (random PIN in
code=) while LAN links keep the deterministic hash check."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "gui"))
import pulse_core as p  # noqa: E402

# exact shape printed by agent.py --relay-pair
relay = ("coregauge://pair?relay=https%3A%2F%2Frelay.example&agentId=a1&deviceToken=d1"
         "&token=t1&name=box&code=4821&host=1.2.3.4&port=8770")
info = p.parse_pair_uri(relay)
assert info == {"host": "1.2.3.4", "port": 8770, "token": "t1", "code": "4821", "name": "box"}, info

good = p.pair_code("1.2.3.4", 8770, "t1")
bad = f"{(int(good) + 1) % 10000:04d}"
assert p.parse_pair_uri(f"coregauge://pair?token=t1&code={good}&host=1.2.3.4&port=8770")["code"] == good
for uri in (f"coregauge://pair?token=t1&code={bad}&host=1.2.3.4&port=8770",
            # relay= without deviceToken= is not a relay link: hash still enforced
            f"coregauge://pair?relay=https%3A%2F%2Fr&token=t1&code={bad}&host=1.2.3.4&port=8770"):
    try:
        p.parse_pair_uri(uri)
        raise AssertionError(f"hash not enforced: {uri}")
    except ValueError:
        pass
# desktop-app relay-ready link: LAN hash in code=, relay fields alongside
import urllib.parse  # noqa: E402
rr = p.relay_pair_uri("1.2.3.4", 8770, "t1", "box", "https://relay.example", "a1", "d1")
q = dict(urllib.parse.parse_qsl(rr.split("?", 1)[1]))
assert q["relay"] == "https://relay.example" and q["agentId"] == "a1" and q["deviceToken"] == "d1", q
assert p.parse_pair_uri(rr) == {"host": "1.2.3.4", "port": 8770, "token": "t1", "code": good, "name": "box"}
print("test_pair_uri: ok")
