#!/usr/bin/env python3
"""Unit tests for gui/pulse_core.py pair_uri() and parse_pair_uri().

Verifies Finding 4:
- pair_uri() embeds an explicit active 4-digit PIN in code= (never the legacy
  static hash), and omits code= when code is None/empty (expired/inactive).
- parse_pair_uri() accepts any valid 4-digit ASCII code (active /pair/start
  PIN, legacy static hash, or --relay-pair code), allows omitted code=, and
  rejects malformed code= values.
"""
import os
import sys
import urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "gui"))
import pulse_core as p  # noqa: E402

# 1. pair_uri with explicit active PIN encodes that exact PIN (not static hash)
static_hash = p.pair_code("192.168.1.50", 8770, "tok-abc")
active_pin = f"{(int(static_hash) + 7) % 10000:04d}"
assert active_pin != static_hash

uri_active = p.pair_uri("192.168.1.50", 8770, "tok-abc", name="DeskPC", code=active_pin)
qs_active = urllib.parse.parse_qs(uri_active.split("?", 1)[1])
assert qs_active.get("code") == [active_pin], uri_active
assert p.parse_pair_uri(uri_active) == {
    "host": "192.168.1.50",
    "port": 8770,
    "token": "tok-abc",
    "code": active_pin,
    "name": "DeskPC",
}

# Leading zeros preserved in pair_uri + parse_pair_uri
uri_zero = p.pair_uri("192.168.1.50", 8770, "tok-abc", code="0042")
assert p.parse_pair_uri(uri_zero)["code"] == "0042"

# 2. pair_uri without code (inactive/expired) omits code= completely
for empty_code in (None, "", "   "):
    uri_inactive = p.pair_uri("192.168.1.50", 8770, "tok-abc", name="DeskPC", code=empty_code)
    qs_inactive = urllib.parse.parse_qs(uri_inactive.split("?", 1)[1])
    assert "code" not in qs_inactive, uri_inactive
    parsed = p.parse_pair_uri(uri_inactive)
    assert parsed == {
        "host": "192.168.1.50",
        "port": 8770,
        "token": "tok-abc",
        "code": "",
        "name": "DeskPC",
    }, parsed

# 3. pair_uri rejects malformed non-empty codes
for bad_code in ("123", "12345", "abcd", "\u0660\u0661\u0662\u0663"):
    try:
        p.pair_uri("192.168.1.50", 8770, "tok-abc", code=bad_code)
        raise AssertionError(f"pair_uri should have rejected {bad_code!r}")
    except ValueError:
        pass

# 4. parse_pair_uri accepts --relay-pair link AND any 4-digit ASCII LAN code
relay = ("coregauge://pair?relay=https%3A%2F%2Frelay.example&agentId=a1&deviceToken=d1"
         "&token=t1&name=box&code=4821&host=1.2.3.4&port=8770")
info = p.parse_pair_uri(relay)
assert info == {"host": "1.2.3.4", "port": 8770, "token": "t1", "code": "4821", "name": "box"}, info

good_hash = p.pair_code("1.2.3.4", 8770, "t1")
other_pin = f"{(int(good_hash) + 1) % 10000:04d}"
assert p.parse_pair_uri(f"coregauge://pair?token=t1&code={good_hash}&host=1.2.3.4&port=8770")["code"] == good_hash
assert p.parse_pair_uri(f"coregauge://pair?token=t1&code={other_pin}&host=1.2.3.4&port=8770")["code"] == other_pin

# 5. parse_pair_uri rejects invalid non-4-digit-ASCII code= values
for bad_code in ("123", "12345", "12a4", "12-34", "\u0660\u0661\u0662\u0663"):
    uri = f"coregauge://pair?token=t1&code={urllib.parse.quote(bad_code)}&host=1.2.3.4&port=8770"
    try:
        p.parse_pair_uri(uri)
        raise AssertionError(f"parse_pair_uri should have rejected {bad_code!r}")
    except ValueError:
        pass

print("test_pair_uri: ok")
