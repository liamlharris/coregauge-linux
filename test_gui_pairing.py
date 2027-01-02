#!/usr/bin/env python3
"""End-to-end GUI pairing tests (core flows + GTK3 window flows).

Runs the core GUI pairing flows against an isolated agent (testkit.start_agent)
with no real install or user config touched. Covers:
  - Client pair flow end to end (PIN -> POST /pair -> minted token works on /snapshot)
  - Host PIN start and revoke (revoked token immediately rejected on /snapshot)
  - Wrong-code (401 remainingAttempts) and cooldown (429 retryAfter) messages
  - GTK3 window flows (host PIN + countdown + paired-device revoke; client
    Scan LAN + Add PC by IP + 4-digit code + collapsed Other ways disclosure),
    skipped cleanly with exit 0 when GTK or a display is unavailable.
"""
import os
import re
import shutil
import stat
import sys
import tempfile
import time

REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [REPO_ROOT, os.path.join(REPO_ROOT, "gui")]

import pulse_core as core  # noqa: E402
import testkit  # noqa: E402

PORT = 8884
MASTER_TOKEN = "gui-pairing-master-token-test"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_UUID4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok: {name}")
    else:
        failed += 1
        suffix = f" ({detail})" if detail != "" else ""
        print(f"  FAIL: {name}{suffix}")


def _wrong_pin(active_pin):
    return f"{(int(active_pin) + 1) % 10000:04d}"


def _expect_agent_error(fn):
    try:
        fn()
    except core.AgentError as exc:
        return exc
    return None


def _run_core_flows(port, master_token, store_path):
    print("--- Core GUI pairing flows (isolated agent) ---")
    host_client = core.AgentClient("127.0.0.1", port, master_token)
    anon_client = core.AgentClient("127.0.0.1", port)

    # 1. Idle state before host starts a PIN
    disc_idle = anon_client.pair_discover()
    check("discover before start: ok and pairing=False",
          disc_idle.get("ok") is True and disc_idle.get("pairing") is False
          and disc_idle.get("expiresIn") == 0,
          disc_idle)
    check("discover before start: never leaks code", "code" not in disc_idle, disc_idle)

    err_inactive = _expect_agent_error(lambda: anon_client.pair("1234", label="Early"))
    check("pair while inactive gives 403 with friendly message",
          err_inactive is not None and err_inactive.code == 403
          and "not active" in err_inactive.friendly.lower(),
          repr(err_inactive))

    # 2. Host PIN start + LAN scan discovery
    started = host_client.pair_start()
    pin1 = started.get("code")
    check("host pair_start returns 4-digit PIN and 120s TTL",
          started.get("ok") is True and core.normalize_code(pin1) == pin1
          and started.get("expiresIn") == 120,
          started)

    scanned = core.scan_lan_pairable(port=port, hosts=["127.0.0.1"], timeout=2.0)
    check("scan_lan_pairable finds isolated agent ready to pair",
          len(scanned) == 1 and scanned[0]["host"] == "127.0.0.1"
          and scanned[0]["port"] == port and scanned[0]["pairing"] is True
          and 1 <= scanned[0]["expiresIn"] <= 120 and scanned[0]["legacy"] is False,
          scanned)
    check("scan_lan_pairable never leaks PIN",
          len(scanned) == 1 and "code" not in scanned[0],
          scanned)

    # 3. Bad code shape (local validation, burns no attempt)
    err_shape = _expect_agent_error(lambda: anon_client.pair("12ab"))
    check("malformed code gives 400 friendly message without burning attempt",
          err_shape is not None and err_shape.code == 400
          and "4-digit" in err_shape.friendly.lower(),
          repr(err_shape))

    # 4. Four wrong guesses (401 remainingAttempts 4..1) + fifth lockout (429 retryAfter)
    bad = _wrong_pin(pin1)
    for expected_rem in (4, 3, 2, 1):
        err = _expect_agent_error(lambda: anon_client.pair(bad, label="Bad Guesser"))
        want_phrase = (
            "1 attempt remaining" if expected_rem == 1
            else f"{expected_rem} attempts remaining"
        )
        check(f"wrong code -> 401 remainingAttempts={expected_rem} friendly msg",
              err is not None and err.code == 401
              and err.remaining_attempts == expected_rem
              and "wrong pairing code" in err.friendly.lower()
              and want_phrase in err.friendly.lower(),
              repr(err) if err is None else f"code={err.code} rem={err.remaining_attempts} friendly={err.friendly!r}")

    err_lock = _expect_agent_error(lambda: anon_client.pair(bad, label="Bad Guesser"))
    check("5th wrong code -> 429 cooldown with retryAfter friendly msg",
          err_lock is not None and err_lock.code == 429
          and err_lock.retry_after is not None and 1 <= err_lock.retry_after <= 60
          and "too many wrong attempts" in err_lock.friendly.lower()
          and f"{err_lock.retry_after}s" in err_lock.friendly,
          repr(err_lock) if err_lock is None else f"code={err_lock.code} retry={err_lock.retry_after} friendly={err_lock.friendly!r}")

    # During cooldown /pair/discover omits pairNonce and reports pairing=False,
    # so client-side pair() fails fast with 403 pairing not active
    disc_cd = anon_client.pair_discover()
    check("discover during cooldown reports pairing=False and omits pairNonce",
          disc_cd.get("pairing") is False and disc_cd.get("expiresIn") == 0
          and "pairNonce" not in disc_cd,
          disc_cd)

    err_cd = _expect_agent_error(lambda: anon_client.pair(pin1, label="During Cooldown"))
    check("attempt during cooldown -> 403 not active after discover",
          err_cd is not None and err_cd.code == 403
          and "not active" in err_cd.friendly.lower(),
          repr(err_cd))

    # 5. Host starts a new PIN (resets cooldown) -> client pairs -> /snapshot works
    started2 = host_client.pair_start()
    pin2 = started2.get("code")
    check("host pair_start clears cooldown and issues new PIN",
          started2.get("ok") is True and core.normalize_code(pin2) == pin2,
          started2)

    formatted_pin2 = f" {pin2[:2]}-{pin2[2:]} "
    paired = anon_client.pair(formatted_pin2, label="Linux GUI Test")
    minted_token = paired.get("token", "")
    client_id = paired.get("clientId", "")
    check("client pair returns ok, 64-hex token, uuid4 clientId, pcName, agentId",
          paired.get("ok") is True and paired.get("version") == 1
          and bool(_HEX64_RE.fullmatch(minted_token))
          and bool(_UUID4_RE.fullmatch(client_id))
          and bool(paired.get("pcName")) and bool(paired.get("agentId")),
          paired)

    # One-shot: reusing the same PIN fails with 403
    err_reuse = _expect_agent_error(lambda: anon_client.pair(pin2, label="Reuse"))
    check("reusing consumed PIN fails with 403 not active",
          err_reuse is not None and err_reuse.code == 403
          and "not active" in err_reuse.friendly.lower(),
          repr(err_reuse))

    # Minted token works on /snapshot and validates cleanly
    paired_client = core.AgentClient("127.0.0.1", port, minted_token)
    snap = paired_client.snapshot()
    problems = core.validate_snapshot(snap)
    check("minted token works on /snapshot with valid PROTOCOL.md v1 shape",
          isinstance(snap, dict) and problems == [],
          problems[:5])

    # paired_devices.json mode 0600, hash-only, visible via list_paired_devices
    st = os.stat(store_path)
    with open(store_path, encoding="utf-8") as fh:
        raw_store = fh.read()
    check("paired_devices.json has 0600 permissions and no plaintext token",
          stat.S_IMODE(st.st_mode) == 0o600 and minted_token not in raw_store,
          f"mode={oct(stat.S_IMODE(st.st_mode))}")

    devs = core.list_paired_devices(path=store_path)
    check("list_paired_devices returns paired client without tokenSha256",
          len(devs) == 1 and devs[0]["id"] == client_id
          and devs[0]["label"] == "Linux GUI Test"
          and "tokenSha256" not in devs[0],
          devs)

    # 6. Host revokes the paired device -> token immediately rejected on /snapshot
    revoked = core.revoke_paired_device(
        client_id, host="127.0.0.1", port=port, token=master_token, path=store_path,
    )
    check("revoke_paired_device returns True", revoked is True, revoked)
    check("list_paired_devices empty after revoke",
          core.list_paired_devices(path=store_path) == [],
          core.list_paired_devices(path=store_path))

    err_revoked = _expect_agent_error(lambda: paired_client.snapshot())
    check("revoked token rejected with 401 on /snapshot",
          err_revoked is not None and err_revoked.code == 401,
          repr(err_revoked))

    master_snap = host_client.snapshot()
    check("master token still works on /snapshot after scoped revoke",
          core.validate_snapshot(master_snap) == [])


def _collect_widgets(root, cls):
    out = []
    if isinstance(root, cls):
        out.append(root)
    if hasattr(root, "get_children"):
        for child in root.get_children():
            out.extend(_collect_widgets(child, cls))
    return out


def _run_window_flows(port, master_token, store_path, cfg_dir):
    try:
        import gi
        gi.require_version("Gtk", "3.0")
        from gi.repository import GLib, Gtk
        if not Gtk.init_check(sys.argv)[0]:
            raise ImportError("no display")
        import pulse_ui
    except (ImportError, ValueError) as exc:
        print(f"  window checks skipped ({exc})")
        return

    print("--- GTK3 window pairing flows (isolated agent) ---")

    def pump(pred, timeout=6.0):
        end = time.monotonic() + timeout
        ctx = GLib.MainContext.default()
        while not pred() and time.monotonic() < end:
            ctx.iteration(False)
            time.sleep(0.01)
        return pred()

    class _Poller:
        def __init__(self):
            self.polls = 0

        def poll_now(self):
            self.polls += 1

    # Save and patch core paths/helpers so GUI never touches real install/config
    orig_config_dir = core.CONFIG_DIR
    orig_config_path = core.CONFIG_PATH
    orig_legacy_path = core.LEGACY_CONFIG_PATH
    orig_store_path = core.AGENT_PAIRED_DEVICES_PATH
    orig_local_status = core.local_agent_status
    orig_lan_ip = core.lan_ip
    orig_scan = core.scan_lan_pairable
    orig_ts_ip = getattr(core, "tailscale_ip", None)

    win = None
    ui = None
    try:
        core.CONFIG_DIR = cfg_dir
        core.CONFIG_PATH = os.path.join(cfg_dir, "config.json")
        core.LEGACY_CONFIG_PATH = os.path.join(cfg_dir, "legacy.json")
        core.AGENT_PAIRED_DEVICES_PATH = store_path
        core.local_agent_status = lambda: {
            "installed": True,
            "running": True,
            "port": port,
            "token": master_token,
            "enableKill": False,
            "enablePower": False,
            "powerDelaySeconds": 10,
        }
        core.lan_ip = lambda: "127.0.0.1"
        core.tailscale_ip = lambda: "100.101.1.2"
        core.scan_lan_pairable = lambda p=8770, timeout=2.0, **kw: orig_scan(
            port=p, timeout=timeout, hosts=["127.0.0.1"],
        )

        ui = pulse_ui.CoreGaugeUI.__new__(pulse_ui.CoreGaugeUI)
        ui.cfg = dict(core.DEFAULT_CONFIG)
        ui.cfg["port"] = port
        ui.scheme = "dark"
        ui.theme = core.Theme.load()
        ui._set = {}
        ui._host_pair = None
        ui._client_pair = None
        ui.snap = None
        ui.last_updated = None
        ui.state = "none"
        ui.poller = _Poller()
        toasts = []
        ui._toast = lambda msg, err=False: toasts.append((msg, err))
        ui._set_conn = lambda st: None
        ui._set_stale = lambda st: None
        ui._refresh_visibility = lambda: None
        qr_uris = []
        ui._qr_worker = lambda slot, uri: qr_uris.append(uri)
        ui._fw_worker = lambda lbl, p: None

        win = Gtk.Window()
        root_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        host_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        conn_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        root_box.pack_start(host_card, False, False, 0)
        root_box.pack_start(conn_card, False, False, 0)
        win.add(root_box)

        # 1. Host section: auto-starts PIN + countdown + paired devices list
        ui._build_agent_section(host_card)
        ui._build_conn_section(conn_card)
        win.show_all()

        hp = ui._host_pair
        cp = ui._client_pair
        check("window: host & client pairing state initialized",
              hp is not None and cp is not None)
        check("window: host PIN auto-starts on opening view",
              pump(lambda: hp["new_btn"].get_sensitive()
                   and core.normalize_code(hp["pin_lbl"].get_text()) is not None),
              hp["pin_lbl"].get_text())
        pin_auto = core.normalize_code(hp["pin_lbl"].get_text())
        check("window: host countdown shows Expires in ...s with active timer",
              "Expires in" in hp["countdown_lbl"].get_text()
              and hp["timer_src"] is not None,
              hp["countdown_lbl"].get_text())
        check("window: host QR & pairing link carry active /pair/start PIN (not static hash)",
              pump(lambda: len(qr_uris) >= 1)
              and core.parse_pair_uri(hp["pair_uri"])["code"] == pin_auto
              and core.parse_pair_uri(qr_uris[-1])["code"] == pin_auto,
              hp.get("pair_uri"))

        # Verify countdown expiry clears PIN AND strips code= from QR & pairing link
        qr_before_exp = len(qr_uris)
        hp["deadline"] = time.monotonic() - 1.0
        tick_keep = ui._host_pair_tick(hp)
        check("window: expiry tick clears PIN, stops timer, and removes code= from QR/link",
              tick_keep is False and hp["timer_src"] is None
              and core.normalize_code(hp["pin_lbl"].get_text()) is None
              and "expired" in hp["countdown_lbl"].get_text().lower()
              and core.parse_pair_uri(hp["pair_uri"])["code"] == ""
              and "code=" not in hp["pair_uri"]
              and pump(lambda: len(qr_uris) > qr_before_exp)
              and "code=" not in qr_uris[-1],
              (hp["countdown_lbl"].get_text(), hp.get("pair_uri")))

        # Host "New code" button starts a fresh PIN session and updates QR/link
        qr_before_new = len(qr_uris)
        hp["new_btn"].clicked()
        check("window: New code button generates live 4-digit PIN",
              pump(lambda: hp["new_btn"].get_sensitive()
                   and core.normalize_code(hp["pin_lbl"].get_text()) is not None),
              hp["pin_lbl"].get_text())
        active_pin = core.normalize_code(hp["pin_lbl"].get_text())
        check("window: active_pin is valid 4 digits and synced into QR & pairing link",
              active_pin is not None and len(active_pin) == 4 and pin_auto is not None
              and core.parse_pair_uri(hp["pair_uri"])["code"] == active_pin
              and pump(lambda: len(qr_uris) > qr_before_new)
              and core.parse_pair_uri(qr_uris[-1])["code"] == active_pin,
              (active_pin, hp.get("pair_uri")))

        # A second window or `agent.py --pair` replaces the PIN: this window must
        # stop showing the dead one (a client typing it is told "wrong code").
        core.AgentClient("127.0.0.1", port, master_token).pair_start()
        check("window: a PIN replaced elsewhere is cleared, with the reason",
              pump(lambda: core.normalize_code(hp["pin_lbl"].get_text()) is None)
              and "newer code" in hp["countdown_lbl"].get_text().lower()
              and hp["timer_src"] is None
              and "code=" not in hp["pair_uri"],
              (hp["pin_lbl"].get_text(), hp["countdown_lbl"].get_text()))
        hp["new_btn"].clicked()
        check("window: New code works again after that",
              pump(lambda: hp["new_btn"].get_sensitive()
                   and core.normalize_code(hp["pin_lbl"].get_text()) is not None),
              hp["pin_lbl"].get_text())
        active_pin = core.normalize_code(hp["pin_lbl"].get_text())
        check("window: the PC's Tailscale address is shown next to its LAN address",
              any("100.101.1.2:%d" % port in lbl.get_text()
                  for lbl in _collect_widgets(host_card, Gtk.Label)))

        # 2. Client section layout: disclosure collapsed, host starts empty
        check("window: Other ways to connect expander starts collapsed",
              not cp["expander"].get_expanded())
        check("window: host_entry starts empty (no implicit pair target)",
              cp["host_entry"].get_text() == "")

        # Duplicate-agentId scan warning renders both rows + Duplicate ID badges + banner
        ui._scan_done(
            cp["scan_btn"],
            [
                {"host": "192.168.1.10", "port": port, "pcName": "RealPC",
                 "agentId": "dup-aid-1", "pairing": True, "expiresIn": 110,
                 "legacy": False, "duplicateAgentId": True},
                {"host": "192.168.1.99", "port": port, "pcName": "RealPC",
                 "agentId": "dup-aid-1", "pairing": True, "expiresIn": 120,
                 "legacy": False, "duplicateAgentId": True},
            ],
            port=port,
            state=cp,
            seq=cp["scan_seq"],
        )
        dup_labels = [lbl.get_text() for lbl in _collect_widgets(cp["scan_box"], Gtk.Label)]
        check("window: duplicate agentId shows warning banner and Duplicate ID badges for both IPs",
              dup_labels.count("Duplicate ID") == 2
              and any("same PC ID" in t for t in dup_labels)
              and any("192.168.1.10" in t for t in dup_labels)
              and any("192.168.1.99" in t for t in dup_labels),
              dup_labels)

        # Scan LAN populates Ready to pair row
        cp["port_entry"].set_text(str(port))
        cp["scan_btn"].clicked()
        check("window: Scan LAN finishes and finds isolated agent",
              pump(lambda: cp["scan_btn"].get_sensitive()
                   and len(cp["scan_results"]) == 1),
              cp["scan_results"])
        scan_labels = [lbl.get_text() for lbl in _collect_widgets(cp["scan_box"], Gtk.Label)]
        scan_buttons = _collect_widgets(cp["scan_box"], Gtk.Button)
        check("window: Scan LAN renders Ready to pair pill and Pair button",
              "Ready to pair" in scan_labels
              and any(b.get_label() == "Pair" for b in scan_buttons),
              scan_labels)

        # Clicking scanned row's Pair button selects the host and records agentId
        pick_btn = next(b for b in scan_buttons if b.get_label() == "Pair")
        pick_btn.clicked()
        check("window: picking scanned row populates host, port, and selected_agent_id",
              cp["host_entry"].get_text() == "127.0.0.1"
              and cp["port_entry"].get_text() == str(port)
              and bool(cp.get("selected_agent_id")),
              f"{cp['host_entry'].get_text()}:{cp['port_entry'].get_text()} aid={cp.get('selected_agent_id')!r}")

        # 3. Wrong-code & cooldown messages in the client UI
        bad_pin = _wrong_pin(active_pin)
        for expected_rem in (4, 3, 2, 1):
            cp["code_entry"].set_text(bad_pin)
            cp["pair_btn"].clicked()
            ok = pump(lambda: cp["pair_btn"].get_sensitive())
            st_txt = cp["status_lbl"].get_text()
            want = (
                "1 attempt remaining" if expected_rem == 1
                else f"{expected_rem} attempts remaining"
            )
            check(f"window: wrong code UI message ({want})",
                  ok and "wrong pairing code" in st_txt.lower() and want in st_txt.lower(),
                  st_txt)

        cp["code_entry"].set_text(bad_pin)
        cp["pair_btn"].clicked()
        ok_cd = pump(lambda: cp["pair_btn"].get_sensitive())
        cd_txt = cp["status_lbl"].get_text()
        check("window: 5th wrong code UI shows cooldown retryAfter message",
              ok_cd and "too many wrong attempts" in cd_txt.lower() and "s." in cd_txt,
              cd_txt)
        check("window: host stops showing a PIN that five wrong tries locked",
              pump(lambda: core.normalize_code(hp["pin_lbl"].get_text()) is None)
              and "new code" in hp["countdown_lbl"].get_text().lower(),
              (hp["pin_lbl"].get_text(), hp["countdown_lbl"].get_text()))

        # 4. End-to-end UI pairing: host New code -> client Pair -> saved config -> /snapshot
        hp["new_btn"].clicked()
        check("window: host New code clears cooldown for UI pairing",
              pump(lambda: hp["new_btn"].get_sensitive()
                   and core.normalize_code(hp["pin_lbl"].get_text()) is not None),
              hp["pin_lbl"].get_text())
        displayed_pin = hp["pin_lbl"].get_text()  # formatted with spaces ("d d d d")
        cp["code_entry"].set_text(displayed_pin)
        cp["pair_btn"].clicked()
        check("window: client Pair succeeds and clears code entry",
              pump(lambda: cp["pair_btn"].get_sensitive()
                   and "paired with" in cp["status_lbl"].get_text().lower())
              and cp["code_entry"].get_text() == "",
              cp["status_lbl"].get_text())

        saved = core.load_config()
        ui_token = saved.get("token", "")
        check("window: paired config saved to disk and manual fields synced",
              saved.get("host") == "127.0.0.1"
              and saved.get("port") == port
              and bool(_HEX64_RE.fullmatch(ui_token))
              and bool(saved.get("agentId"))
              and ui._set["host"].get_text() == "127.0.0.1"
              and ui._set["port"].get_text() == str(port)
              and ui._set["token"].get_text() == ui_token
              and ui.poller.polls >= 1,
              saved)

        ui_snap = core.AgentClient(saved["host"], saved["port"], ui_token).snapshot()
        check("window: saved paired token works on /snapshot",
              core.validate_snapshot(ui_snap) == [])

        check("window: host stops showing a PIN once it was used",
              pump(lambda: core.normalize_code(hp["pin_lbl"].get_text()) is None)
              and "used" in hp["countdown_lbl"].get_text().lower(),
              (hp["pin_lbl"].get_text(), hp["countdown_lbl"].get_text()))

        # 5. Host paired-device list shows new client and Revoke button revokes it
        rev_buttons = [
            b for b in _collect_widgets(hp["devices_box"], Gtk.Button)
            if b.get_label() == "Revoke"
        ]
        check("window: host paired-devices list shows Revoke button for new client",
              len(rev_buttons) == 1,
              len(rev_buttons))

        rev_buttons[0].clicked()
        check("window: clicking Revoke removes device and updates status",
              pump(lambda: "revoked" in hp["devices_status_lbl"].get_text().lower()
                   and "No paired devices yet." in [
                       l.get_text() for l in _collect_widgets(hp["devices_box"], Gtk.Label)
                   ]),
              hp["devices_status_lbl"].get_text())

        err_after_rev = _expect_agent_error(
            lambda: core.AgentClient("127.0.0.1", port, ui_token).snapshot()
        )
        check("window: UI-revoked token is rejected with 401 on /snapshot",
              err_after_rev is not None and err_after_rev.code == 401,
              repr(err_after_rev))

        # Clean teardown stops timer and marks state inactive
        win.destroy()
        check("window: destroying view stops host/client pairing timers",
              hp["alive"] is False and hp["timer_src"] is None
              and cp["alive"] is False)
        win = None
    finally:
        if ui is not None:
            ui._stop_host_pairing()
            ui._stop_client_pairing()
        if win is not None:
            win.destroy()
        core.CONFIG_DIR = orig_config_dir
        core.CONFIG_PATH = orig_config_path
        core.LEGACY_CONFIG_PATH = orig_legacy_path
        core.AGENT_PAIRED_DEVICES_PATH = orig_store_path
        core.local_agent_status = orig_local_status
        core.lan_ip = orig_lan_ip
        core.scan_lan_pairable = orig_scan
        core.tailscale_ip = orig_ts_ip


def main():
    cfg_tmp = tempfile.mkdtemp(prefix="pulse_gui_pair_cfg_")
    agent_tmp = None
    agent_proc = None
    try:
        agent_tmp, agent_proc = testkit.start_agent(
            os.path.join(REPO_ROOT, "agent.py"),
            PORT,
            MASTER_TOKEN,
            prefix="pulse_gui_pair_agent_",
            wait_snapshot=True,
        )
        store_path = os.path.join(agent_tmp, "paired_devices.json")
        _run_core_flows(PORT, MASTER_TOKEN, store_path)
        _run_window_flows(PORT, MASTER_TOKEN, store_path, cfg_tmp)
    finally:
        testkit.stop_agent(agent_tmp, agent_proc)
        shutil.rmtree(cfg_tmp, ignore_errors=True)

    print(f"test_gui_pairing: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
