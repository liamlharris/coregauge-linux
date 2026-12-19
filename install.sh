#!/usr/bin/env bash
# Pulse agent installer — Linux (user-level, systemd).
#
#   ./install.sh              install/update + start the service
#   ./install.sh --uninstall  stop + remove the service (keeps config.json)
#
# What it does:
#   1. copies agent.py + supervise_agent.py to ~/.local/share/pulse-agent
#      (override with PULSE_INSTALL_DIR=/opt/pulse-agent etc.)
#   2. creates config.json there on first run (fresh random token; the file
#      is NEVER overwritten on update, so your token survives)
#   3. registers a systemd USER service (pulse-agent.service) with
#      Restart=always, enables it, and enables login-linger so it starts
#      at boot without you logging in
#   4. hints about the firewall if ufw is active
#
# Requirements: python3 >= 3.9 (stdlib only — no pip packages), systemd
# user session. No root needed anywhere (sudo only for the optional ufw rule).
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST="${PULSE_INSTALL_DIR:-$HOME/.local/share/pulse-agent}"
UNIT_DIR="$HOME/.config/systemd/user"
UNIT_NAME="pulse-agent.service"

say()  { printf '\033[1;36m==\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!\033[0m %s\n' "$*"; }

# ---------- python ----------
PY="$(command -v python3 || true)"
if [ -z "$PY" ]; then
    warn "python3 not found. Install it first (e.g. sudo apt install python3)."
    exit 1
fi
if ! "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)'; then
    warn "$PY is older than 3.9 — the agent needs 3.9+."
    exit 1
fi

# Read the port from the DESTINATION config (honors PULSE_INSTALL_DIR).
read_port() {
    "$PY" - "$DEST/config.json" <<'EOF' 2>/dev/null || echo 8770
import json, sys
try:
    print(int(json.load(open(sys.argv[1])).get("port", 8770)))
except Exception:
    print(8770)
EOF
}
PORT="$(read_port)"

# ---------- uninstall ----------
if [ "${1:-}" = "--uninstall" ]; then
    say "Stopping $UNIT_NAME"
    systemctl --user disable --now "$UNIT_NAME" 2>/dev/null || true
    rm -f "$UNIT_DIR/$UNIT_NAME"
    systemctl --user daemon-reload
    say "Removed the service. Config + logs remain in $DEST"
    say "(delete that directory yourself if you want them gone too)."
    exit 0
fi

# ---------- install ----------
say "Installing to $DEST"
mkdir -p "$DEST"
install -m 0644 "$SRC/agent.py" "$SRC/supervise_agent.py" "$DEST/"
[ -f "$SRC/README.md" ] && install -m 0644 "$SRC/README.md" "$DEST/" || true

if [ ! -f "$DEST/config.json" ]; then
    say "Creating config.json with a fresh token"
    "$PY" - "$DEST/config.json" <<'EOF'
import json, sys, uuid
cfg = {
    "port": 8770,
    "token": uuid.uuid4().hex,
    "enableKill": True,
    "enablePower": True,
    "powerDelaySeconds": 10,
    "sampleIntervalSeconds": 1.0,
    "processListCap": 100,
    "topPerMetric": 60,
    "liveWindowSeconds": 10.0,
    "idleUpdateSeconds": 60.0,
}
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
EOF
    PORT="$(read_port)"
else
    say "Keeping existing config.json (token preserved)"
fi
chmod 0600 "$DEST/config.json"

say "Registering systemd user service"
mkdir -p "$UNIT_DIR"
cat > "$UNIT_DIR/$UNIT_NAME" <<EOF
[Unit]
Description=CoreGauge agent (LAN PC stats + process control)
Documentation=file://$DEST/README.md
After=network.target

[Service]
Type=simple
WorkingDirectory=$DEST
ExecStart=$PY $DEST/supervise_agent.py
Restart=always
RestartSec=2

[Install]
WantedBy=default.target
EOF

systemctl --user daemon-reload
systemctl --user enable --now "$UNIT_NAME"
systemctl --user restart "$UNIT_NAME"   # pick up new files on re-install

# linger: start the service at boot even without an interactive login.
# Enabling linger for YOUR OWN user needs no root on standard systems.
if ! loginctl show-user "$(id -un)" -p Linger 2>/dev/null | grep -q Linger=yes; then
    if loginctl enable-linger "$(id -un)" 2>/dev/null; then
        say "Enabled login-linger (service starts at boot, no login needed)"
    else
        warn "Could not enable linger automatically. Run once:  loginctl enable-linger $(id -un)"
    fi
fi

# ---------- firewall hint ----------
# systemctl is-active works WITHOUT root; `ufw status` does not (it needs
# sudo to read rules), so service state is the reliable non-root signal.
FW_NAME=""
FW_CMD=""
if systemctl is-active --quiet ufw 2>/dev/null; then
    FW_NAME="ufw"
    FW_CMD="sudo ufw allow ${PORT}/tcp"
elif systemctl is-active --quiet firewalld 2>/dev/null; then
    FW_NAME="firewalld"
    FW_CMD="sudo firewall-cmd --permanent --add-port=${PORT}/tcp && sudo firewall-cmd --reload"
fi
if [ -n "$FW_NAME" ]; then
    warn "firewall detected (${FW_NAME}) — your phone needs this to reach the agent:"
    warn "  ${FW_CMD}"
fi

sleep 1.5
if systemctl --user is-active --quiet "$UNIT_NAME"; then
    LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
    if [ -z "$LAN_IP" ]; then
        LAN_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}' || true)"
    fi
    if [ -z "$LAN_IP" ]; then
        LAN_IP="$("$PY" - "$DEST" <<'EOF' 2>/dev/null || true
import sys
sys.path.insert(0, sys.argv[1])
import agent
ip = agent.lan_ip()
if ip and not ip.startswith("127."):
    print(ip)
EOF
)"
    fi
    say "pulse-agent is RUNNING"
    echo    "  health:   http://127.0.0.1:${PORT}/health"
    echo    "  LAN:      http://${LAN_IP:-<this-host>}:${PORT}/health"
    echo    "  token:    $DEST/config.json  (X-Pulse-Token header)"
    echo    "  phone:    CoreGauge app → settings → Host ${LAN_IP:-<this-host>}, Port ${PORT},"
    echo    "            token from $DEST/config.json  (or: GUI Setup → 'This PC — agent')"
    echo    "  test:     open http://${LAN_IP:-127.0.0.1}:${PORT}/health in a browser —"
    echo    "            should show {\"ok\": true, ...}  (works from this PC AND your phone)"
    echo    "  logs:     $DEST/agent.log  (audit trail)  |  $DEST/supervisor.log"
    echo    "  service:  systemctl --user status $UNIT_NAME   |  stop: systemctl --user stop $UNIT_NAME"
else
    warn "service did not come up — check:  systemctl --user status $UNIT_NAME"
    warn "        and:                     journalctl --user -u $UNIT_NAME -n 30"
    exit 1
fi