<p align="center">
  <img src="Assets/Logo/coregauge-logo-transparent-256.png" alt="CoreGauge logo" width="128" height="128" />
</p>

# CoreGauge for Linux: monitor a PC or server and control it from another screen

CoreGauge is a free, open source system monitor for Linux desktops and headless servers. It shows CPU and GPU temperature and load, VRAM, memory, disk and network, and which programs use the most CPU, GPU and memory. From another computer on your network you can watch the same readings, end a process, or restart and shut down the machine. An iPhone app is in beta.

The agent needs Python 3.9 or newer and nothing else: no pip packages, no Docker, no database. The desktop app is optional and uses GTK3.

```bash
git clone https://github.com/liamlharris/coregauge-linux.git
cd coregauge-linux
./install.sh
```

[Website](https://coregauge.app) · [Linux setup guide](https://coregauge.app/linux.html) · [Try the live demo](https://coregauge.app/demo.html) · [API docs](https://coregauge.app/docs.html) · [iPhone app (beta)](https://coregauge.app/iphone.html) · [CoreGauge for Windows](https://github.com/liamlharris/coregauge-win)

<p align="center">
  <img src="Assets/Screenshots/dashboard.png" alt="CoreGauge desktop app on Linux with CPU and GPU temperature, load, VRAM, memory, disk and network" width="400" />
  <img src="Assets/Screenshots/processes.png" alt="CoreGauge process list on Linux sorted by CPU, with search and a button to end each process" width="400" />
</p>
<p align="center"><sub>The real desktop app, showing sample data.</sub></p>

## What you can do with it

- **Watch a headless Linux server or homelab box.** The agent runs as a systemd user service and starts at boot. Connect from a Linux or Windows desktop.
- **Open it in a browser.** Any device on your network can show this machine's readings from a link, with no app. The page is view-only.
- **Keep an eye on a local AI machine.** GPU load, temperature and VRAM for every NVIDIA, AMD and Intel card, plus which programs are using the GPU. The agent keeps 48 hours of readings.
- **End a stuck process from another computer.** System processes are protected. The agent runs as your user, so it can end your processes and not those of other users.
- **Restart or shut down remotely,** with a short countdown to cancel.
- **Build on it.** Readings and controls are a small [HTTP/JSON API](PROTOCOL.md) with token authentication.

Monitoring and control on your own network are free, with no account and no ads. Checking a machine from a phone away from home is part of [Premium](https://coregauge.app/pricing.html), which is bought in the iPhone app.

## Good to know before you install

- **AMD and Intel GPUs:** support is new and was tested with simulated cards only. If yours reads wrong, please [open an issue](https://github.com/liamlharris/coregauge-linux/issues).
- **Restart and shutdown follow your system's own rules.** On a server where nobody is signed in, most distributions refuse them to a normal user. CoreGauge then tells you so, and you can [allow it](#allow-restart-and-shutdown-on-a-server).
- **Relay:** the agent keeps an encrypted connection to our relay so access from a phone away from home can work. Set `relayEnabled` to `false` in `config.json` to turn it off. The [privacy policy](https://coregauge.app/privacy.html) says what the relay stores.

## Guides

They cover the free and built-in ways too, not only CoreGauge.

- [How to monitor a Linux server from your iPhone](https://coregauge.app/guides/monitor-linux-server-from-iphone.html)
- [How to monitor a local AI PC from your phone](https://coregauge.app/guides/monitor-local-ai-pc-from-phone.html)
- [What is using my VRAM?](https://coregauge.app/guides/what-is-using-my-vram.html)
- [Add your PC's temperature to Home Assistant](https://coregauge.app/guides/pc-temperature-in-home-assistant.html)
- [Check your Raspberry Pi temperature from your phone](https://coregauge.app/guides/raspberry-pi-temperature-on-phone.html)
- [Check another PC's CPU and GPU temperature over the network](https://coregauge.app/guides/monitor-another-pc-temperature.html)

[All guides](https://coregauge.app/guides/)

Questions? See [support](https://coregauge.app/support.html). The rest of this page is the full reference.

## How it is built

This repository holds the agent (`agent.py`) and an optional GTK3 desktop app (`gui/`). The agent is
wire-compatible with the Windows CoreGauge agent: same endpoints, same JSON
shapes, same auth, same audit trail, per [`PROTOCOL.md`](PROTOCOL.md) (v1). Any
CoreGauge app can connect to it.

**Zero dependencies.** Pure Python 3.9+ stdlib. No psutil, no pip, no
third-party anything. It reads `/proc`, `/sys`, and (when present)
`nvidia-smi` directly.

## GUI client (Linux desktop)

`gui/` is a lightweight GTK3 client for this agent, visually matching the
iOS/Mac/Windows CoreGauge app (same theme tokens, same layout language). The GUI keeps the same
zero-pip spirit — system `python3` + PyGObject/GTK3 only:

```bash
python3 gui/pulse_gui.py                          # last PC from Setup,
                                                  # or a local agent, or loopback
python3 gui/pulse_gui.py --host 192.168.1.100 --port 8770 --token <tok>
python3 gui/pulse_gui.py --setup                  # open Setup directly
python3 gui/pulse_gui.py --start-minimized        # start hidden in system tray (opens the window if there is no tray)
```

- **System tray** — native StatusNotifierItem (SNI) + DBusMenu over D-Bus
  (`gui/tray_sni.py`): zero libayatana-appindicator dependency, zero
  deprecation warnings; works on KDE Plasma 6 (Wayland), GNOME, Waybar,
  Hyprland/Sway, XFCE, Cinnamon, MATE, with `Gtk.StatusIcon` kept as an
  X11 fallback. Closing the window hides to tray and pauses polling,
  left-click/menu toggles the window, Quit exits cleanly (`--no-tray`
  disables). The tray icon re-appears automatically when the panel restarts.
- **Setup dialog** — host/port/token, Test connection, Scan LAN (:8770
  sweep), this-PC agent panel, poll interval, Dark/Light, launch-at-login.
  Persists to `~/.config/coregauge/config.json` (`chmod 600`, reads legacy `~/.config/pulse-gui/config.json`).
- **Header pill and badge** — a relay pill ("Relay on" green when the
  agent's relay WSS is connected, "Relay …" amber while connecting;
  hidden when the relay is off), read from the additive `relay` key of
  `/health` each poll, plus a static plan badge ("Free · testing") until
  entitlement sync lands.
- **Lightweight** — polling pauses completely while the window is
  iconified (verified: zero fetches while paused, immediate resume).
  Measured here: GUI ~76 MB RSS, ~0.4% CPU at the default 3 s poll. The
  agent is a separate process and keeps its own idle discipline (see
  *Lightweight by design* below).
- **Headless modes** (never import GTK): `--smoke` (PROTOCOL.md v1
  check), `--scan` (LAN discovery), `--poll-only` (heartbeat log).
- **Debug screenshots**: `--screenshot PATH --shot-delay N --shot-exit`
  with `--tab dashboard|processes|power`, `--setup`, `--theme light`.

## View this PC from your phone

The agent is what the iOS/Windows/Mac apps connect to — your Linux PC
becomes a first-class monitored host:

1. `./install.sh` — installs and starts the agent service (starts at boot,
   no login needed; token generated fresh into `config.json`).
2. If a firewall is active (ufw/firewalld), the installer prints the exact
   one-line command to allow the port (e.g. `sudo ufw allow 8770/tcp`).
   This is the #1 reason a phone can't connect — the agent itself is fine.
3. **Pair with a 4-digit LAN PIN** (no token copying): run
   `python3 ~/.local/share/pulse-agent/agent.py --pair` on this PC to show a
   120-second one-shot code, then pick this PC (or enter its LAN IP and port
   `8770`) in the CoreGauge app and type the code. Each paired device gets its
   own revocable token (see [PROTOCOL.md — PIN pairing](PROTOCOL.md#pin-pairing)
   and [AUTHENTICATION.md](AUTHENTICATION.md#lan-pin-pairing)). Manual setup
   with Host, Port, and the `token` from `config.json` (also shown in the GUI's
   Setup → "This PC — agent" panel) keeps working too.
4. Test first in the phone's browser: `http://<lan-ip>:8770/health`
   should show `{"ok": true, ...}`.

The agent also prints the phone steps + firewall hint on every startup
(service logs: `journalctl --user -u pulse-agent.service`).

## View this PC in a browser

For a device without the app, such as an old tablet or a work laptop:

1. In the desktop app, open Setup and press **Show link** under *View in a
   browser*. On a server without a desktop, run
   `python3 ~/.local/share/pulse-agent/agent.py --view-link`.
2. Scan the QR code or open the link on the other device. Bookmark it to keep it.

The page shows CPU, GPU, memory, disk, network, up to 24 hours of history and the
program list. It is view-only: ending programs, restart and shut down stay in the
apps. It works on your own network, not over the internet.

Whoever has the link can see the readings. **Make a new link** (or
`--new-view-link`) ends the old one, and `"webViewer": false` in `config.json`
turns the page off. The connection is plain HTTP, like the apps on your network,
so a browser may call it "not secure".

## Theming (cross-platform)

The design language is defined once in [`theme.json`](theme.json) and
propagated to iOS / Windows / Linux with `tools/emit_theme.py` +
`tools/check_theme.py` (drift gate). Workflow: [THEMING.md](THEMING.md).

## What it reads (and what it deliberately does NOT)

| Metric | Source | Notes |
|---|---|---|
| CPU usage % | `/proc/stat` deltas | whole-host, between samples |
| CPU temp | `/sys/class/hwmon/*/temp*_input` (k10temp/coretemp/etc.) | `null` when absent |
| CPU clock | `/proc/cpuinfo` MHz fields | `null` on some ARM/cloud |
| Memory | `/proc/meminfo` | used = total − available (psutil semantics) |
| Disk IO MB/s | `/proc/diskstats` | whole devices only (sd*, nvme*, vd*, xvd*, mmcblk*, dm-*, md*); partitions/loop/ram excluded to avoid double-count |
| Disk used/total | `statvfs("/")` | Linux counterpart of Windows `C:\` volume |
| Net KB/s | `/proc/net/dev` | sums all non-loopback interfaces |
| Process list | `/proc/<pid>/{stat,statm,cmdline}` | top-N by CPU/mem; name = `comm` (15-char kernel limit), `isSystem` via uid/ppid rules |
| GPU (NVIDIA) | `nvidia-smi` subprocess, cached 2 s | every card; per-process memory and utilization from compute-apps + pmon |
| GPU (AMD, Intel) | `/sys/class/drm`, hwmon, `/proc/<pid>/fdinfo` | every card, no extra tools; a powered-down card is reported idle and not woken; per-process figures need the agent to run as the same user (or root) |
| Uptime | `/proc/uptime` | |

**Not read / not done:** no WMI, no PDH counters, no registry, no event
log, no SMART scans, no filesystem walks beyond `/proc`, no polling of
anything when no client is connected (see below).

## Lightweight by design

- **Sampler period discipline:** one collect per `sampleIntervalSeconds`
  (default 1.0 s). If a collect overruns, the next tick runs immediately —
  the loop never busy-waits and never drifts into a tighter period.
- **Idle mode:** with no client connected for `liveWindowSeconds`, the
  agent drops to lazy refresh (`idleUpdateSeconds`, default 60 s) —
  near-zero CPU when nobody is watching.
- **Process enumeration cost:** a full collect is a few ms on a
  ~300-process box (`/proc` reads only; no subprocesses except cached
  `nvidia-smi`).
- **Footprint:** single Python process, typically ~30–50 MB RSS, ~0% CPU
  idle / ~1–3% CPU while actively sampled at 1 Hz.
- **Measured (WSL2, 16-core, RTX GPU passthrough, 2026-12-14):**
  steady-state collect 2.6–2.8 ms; GPU-refresh collect ~270–300 ms wall
  (nvidia-smi subprocess waits, cached every 2 s — raise
  `gpuProcIntervalSeconds` to cut this); agent RSS ~27 MB.
  Reproduce with `python3 tools/perf_collect.py`.
- **Log rotation:** `agent.log` caps at 2 MB, one `.1` backup; audit lines
  for every sensitive action (401s, kills, denials, power).

## Install (systemd user service, no root)

```bash
./install.sh              # install + enable + start; token generated on first run
./install.sh --uninstall  # remove service (config/logs kept)
```

### Updates

The agent and the desktop app are one install and update together from
[GitHub releases](https://github.com/liamlharris/coregauge-linux/releases).
Each checks when it starts and then daily, verifies the release's SHA-256
checksum, and replaces only the program files: `config.json`, pairing and
history stay as they are.

- The agent restarts itself on the new version.
- A desktop app that is hidden in the tray relaunches by itself. An open
  window shows **Relaunch to update** instead.
- To be asked first, set `autoUpdate` to `false` in `config.json`. The desktop
  app then shows an **Update** button that installs the release.
- A git checkout is different: its `gui/` is never overwritten, so update it
  with `git pull`.

Manual run instead:

```bash
python3 agent.py            # foreground; or:
python3 supervise_agent.py  # auto-restarts agent.py if it crashes
```

First run prints the LAN URL and writes the token into `config.json`
(`chmod 600`). Clients send it as the `X-Pulse-Token` header.

### Allow restart and shutdown on a server

Most distributions let a normal user turn the machine off without a password
only while signed in at the machine itself. Being signed in over SSH doesn't
count. On a server CoreGauge therefore answers that the system refused.

To allow it, run this as the user who installed CoreGauge. It adds a polkit
rule for that user:

```bash
sudo tee /etc/polkit-1/rules.d/50-coregauge-power.rules >/dev/null <<RULE
polkit.addRule(function(action, subject) {
  var allowed = [
    "org.freedesktop.login1.power-off",
    "org.freedesktop.login1.power-off-multiple-sessions",
    "org.freedesktop.login1.reboot",
    "org.freedesktop.login1.reboot-multiple-sessions"
  ];
  if (subject.user == "$USER" && allowed.indexOf(action.id) >= 0) {
    return polkit.Result.YES;
  }
});
RULE
```

- The rule covers everything that runs as that user, not only CoreGauge.
  Delete the file to undo it.
- Before you shut down a server from another place, make sure that you can turn
  it on again.
- Ubuntu 22.04 has an older polkit (0.105) that doesn't read this kind of rule.
- To never allow it, set `enablePower` to `false` in `config.json`.

## Config (`config.json`, next to agent.py)

| Key | Default | Meaning |
|---|---|---|
| `port` | 8770 | listen port (0.0.0.0) |
| `bindHost` | `"0.0.0.0"` | listen address |
| `token` | generated | auth token (uuid4 hex) |
| `enableKill` | true | allow `/processes/kill` |
| `enablePower` | true | allow `/power` |
| `powerDelaySeconds` | 10 | shutdown/restart delay |
| `sampleIntervalSeconds` | 1.0 | sampler period |
| `processListCap` | 100 | processes in snapshot |
| `topPerMetric` | 60 | per-metric top-N prefilter |
| `liveWindowSeconds` | 10.0 | client-active window → 1 Hz mode |
| `idleUpdateSeconds` | 60.0 | quiet-mode refresh ceiling |
| `gpuProcIntervalSeconds` | 2.0 | per-process GPU stats (nvidia-smi compute-apps + pmon) refresh; raise to 5–10 on laptops — these two subprocesses are the dominant recurring wall cost on GPU boxes (~150–300 ms/cycle measured) |
| `checkUpdates` | true | look for new releases (agent and desktop app); `PULSE_NO_UPDATE_CHECK=1` also turns it off |
| `autoUpdate` | true | install them automatically; `PULSE_NO_AUTO_UPDATE=1` also turns it off |
| `relayEnabled` | true | outbound WSS to the CoreGauge relay (remote access); on by default |
| `discoveryEnabled` | true | announce this PC on the local network (mDNS) so the phone app lists it by itself |
| `webViewer` | true | the view-only [browser page](#view-this-pc-in-a-browser) |
| `relayUrl` | `"https://relay.coregauge.app"` | relay base URL (plain `http://` only for loopback testing) |

`PULSE_GPU_PROC=0` in the environment disables the per-process GPU
subprocesses entirely (lean mode; the fields stay null, which PROTOCOL.md
allows). The GPU readings themselves (one cheap `nvidia-smi --query-gpu`
every 2 s, plus the kernel's own files for AMD and Intel) keep working.

Relay (on by default): set `"relayEnabled": false` and restart to disable. On
first connect the agent registers its `agent_id.json` id with the relay and
stores the returned secret in `relay_secret.json` (chmod 600, git-ignored,
never logged). Pair a phone with `python3 agent.py --relay-pair` (prints a
4-digit code, the pairing link, and a QR if `qrencode` is installed). The
LAN service is unaffected if the relay is unreachable.

Corrupt/unreadable `config.json` is never overwritten (it may hold your
token): the agent falls back to in-memory defaults and logs it.

## Security model

- Token auth on every route except `/health`, the browser page, and LAN-only
  PIN pairing (`/pair/discover`, `/pair`), compared in constant time against
  the master token or per-device hashed tokens in `paired_devices.json`.
- The browser page's link has its own key, which reads and does nothing else.
- Full auth & pairing contract (LAN token, PIN pairing, relay registration,
  device tokens, server-side entitlement): [AUTHENTICATION.md](AUTHENTICATION.md)
  and [PROTOCOL.md — PIN pairing](PROTOCOL.md#pin-pairing).
- Kill guards: never pid ≤ 4, never the agent itself, never its
  supervision chain (parent pid + any cmdline naming `supervise_agent.py`),
  never kernel threads, never a 57-name system denylist (systemd family,
  sshd, polkitd, display managers, ...). Duplicate/racing kills of one pid
  resolve to exactly one 200 via a start-ticks registry.
- Power actions schedule via `systemd-run --on-active` (survives agent
  restarts; cancel = stop the transient unit) with a detached
  `sleep`+`shutdown` fallback when systemd-run is unavailable or refused. Before
  the fallback the agent asks systemd-logind whether this user may do it, and
  answers `"ok": false` with the reason if not. Cancel state
  persists in `power_state.json` so a restarted agent can still cancel a
  pending fallback sleeper.
- Everything sensitive lands in `agent.log` with the client IP.

## Tests (all stdlib + psutil as ground truth only)

```bash
python3 test_config_sanitize.py    # config hardening (unit)
python3 test_log_rotation.py       # log rotation semantics (unit)
python3 test_sampler_period.py     # period discipline (unit)
python3 test_self_update.py        # agent + desktop app update (unit)
python3 test_gui_update.py         # desktop app updates its installed copy (unit)
python3 test_wire_shapes.py        # exact wire schema, isolated instance
python3 test_kill_edge.py          # kill guard edges, isolated instance
python3 test_kill_race.py          # concurrent-kill races, isolated
python3 test_audit_log.py          # audit trail, isolated instance
python3 test_verb_framing.py       # HTTP verb/keep-alive abuse
python3 test_adversarial*.py       # hostile framing batteries
python3 test_view_page.py          # browser page + view-only key, isolated instance
python3 test_supervisor.py         # supervisor stop-path (+ --restart)
# live-agent batteries (start `python3 agent.py` on :8770 first):
python3 test_smoke.py
python3 test_conformance.py        # PROTOCOL.md v1 conformance
python3 test_snapshot_accuracy.py  # values vs psutil/proc ground truth
python3 test_stress.py             # load + races against :8770
python3 test_soak.py               # long-run stability (slow)
```

`test_*.py` batteries that spawn isolated agents copy `agent.py` into a
temp dir and pick their own port; none of them can touch a real power
action (the power endpoint is only ever called with `action="cancel"` in
tests, and `PULSE_SHUTDOWN_BIN`/`PULSE_SYSTEMD_RUN_BIN`/`PULSE_SYSTEMCTL_BIN`/`PULSE_BUSCTL_BIN`
env hooks point it at stubs).

Groups + persistence: `./run_tests.sh [unit|isolated|live|supervisor|soak|all]`
(`live` also takes one battery name: `run_tests.sh live smoke`). Logs persist
to `test-results/` on the repo dir — /tmp dies with WSL VM recycling, and
recycling kills detached background runs, so keep long groups in the
foreground. Status 2026-12-14: ALL GREEN on WSL Ubuntu 26.04 / Python 3.14.4
(unit 43, supervisor 5, isolated 193, live smoke+conformance 86+stress+
snapshot_accuracy 18, soak 300 s).

## Differences from the Windows agent (intentional)

- Stats come from `/proc` + `/sys` + `nvidia-smi` instead of psutil/PDH.
  AMD and Intel GPUs are read from the kernel's DRM files instead of D3DKMT.
- `shutdown` only schedules in minutes natively, so second-granularity
  delays go through `systemd-run --on-active` (fallback: detached sleeper).
- Process names are the kernel's 15-char `comm` (Windows reports full
  image names). The denylist accounts for truncated forms.
- No Windows service manager: `supervise_agent.py` + a systemd user unit
  (installed by `install.sh`) cover crash recovery and boot start.

## License

Copyright (C) 2026 William Harris

CoreGauge for Linux is free software. You can use, change and share it under
the [GNU General Public License, version 3](LICENSE) (`GPL-3.0-only`). It comes
with no warranty.

The CoreGauge name and logo are not included. The license gives you no right to
use them as your own name or branding (GPL section 7(e)). You can pass on
unmodified copies as they are; if you distribute a changed version, give it a
different name and icon.
