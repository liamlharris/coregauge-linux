#!/usr/bin/env bash
# CoreGauge agent installer — Linux (user-level, systemd).
#
#   ./install.sh                  install/update + start the service
#   ./install.sh --allow-firewall open the agent port in ufw/firewalld without prompting
#   ./install.sh --install-qr     install qrencode for QR pairing without prompting
#   ./install.sh --uninstall      stop + remove the service (keeps config.json)
#   ./install.sh --no-service     copy files + launcher only; never touch systemd
#
# What it does:
#   1. copies agent.py + supervise_agent.py + theme.json to ~/.local/share/pulse-agent
#      (override with PULSE_INSTALL_DIR=/opt/coregauge-agent etc.)
#   2. creates config.json there on first run (fresh random token; the file
#      is NEVER overwritten on update, so your token survives)
#   3. registers a systemd USER service (pulse-agent.service) with
#      Restart=always, enables it, and enables login-linger so it starts
#      at boot without you logging in
#   4. detects ufw/firewalld and offers to open the port for LAN access
#   5. optionally installs qrencode for QR code pairing in the GUI
#   6. copies gui/ to $DEST/gui and adds a CoreGauge app-menu launcher
#      (~/.local/share/applications/coregauge.desktop; an existing one is
#      only replaced after you confirm)
#
# Requirements: python3 >= 3.9 (stdlib only — no pip packages), systemd
# user session. No root needed anywhere (sudo only for optional firewall/QR steps).
set -euo pipefail

ALLOW_FIREWALL=0
INSTALL_QR=0
UNINSTALL=0
NO_SERVICE=0
for arg in "$@"; do
    case "$arg" in
        --allow-firewall) ALLOW_FIREWALL=1 ;;
        --install-qr) INSTALL_QR=1 ;;
        --uninstall) UNINSTALL=1 ;;
        --no-service) NO_SERVICE=1 ;;
        -h|--help)
            sed -n '2,24p' "${BASH_SOURCE[0]}"
            exit 0
            ;;
        *)
            echo "Unknown option: $arg (try --help)" >&2
            exit 1
            ;;
    esac
done

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST="${PULSE_INSTALL_DIR:-$HOME/.local/share/pulse-agent}"
UNIT_DIR="$HOME/.config/systemd/user"
UNIT_NAME="pulse-agent.service"

say()  { printf '\033[1;36m==\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!\033[0m %s\n' "$*"; }

# Shared explanation (new users): what the agent exposes and who can reach it.
net_explain() {
    warn "The agent serves HTTP on 0.0.0.0:${PORT}: stats + process list, and"
    warn "kill/power actions when enabled in config. Every request needs the"
    warn "per-machine token from config.json (only GET /health is open)."
    warn "Pairing via Tailscale/VPN needs NO firewall rule — it bypasses this"
    warn "firewall; open a port rule only for plain LAN/Wi-Fi access."
}

# ---------- python ----------
# why /usr/bin/python3 first: an agent/Hermes shell puts its (rotating) venv first on
# PATH, so `command -v python3` can bake a dead interpreter path into the unit and the
# desktop launcher (203/EXEC at boot, observed 2026-12-21). The agent is stdlib-only,
# so any system python3 >= 3.9 works; PATH is only the fallback.
PY=""
for cand in /usr/bin/python3 "$(command -v python3 || true)"; do
    [ -n "$cand" ] && [ -x "$cand" ] || continue
    if "$cand" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' 2>/dev/null; then
        PY="$cand"
        break
    fi
done
if [ -z "$PY" ]; then
    warn "python3 >= 3.9 not found. Install it first (e.g. sudo apt install python3)."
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
if [ "$UNINSTALL" -eq 1 ]; then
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
install -m 0644 "$SRC/agent.py" "$SRC/supervise_agent.py" "$SRC/theme.json" "$DEST/"
[ -f "$SRC/README.md" ] && install -m 0644 "$SRC/README.md" "$DEST/" || true

if [ ! -f "$DEST/config.json" ]; then
    say "Creating config.json with a fresh token"
    # config holds the token: create it 0600 (umask scoped to this subshell)
    ( umask 077; "$PY" - "$DEST/config.json" ) <<'EOF'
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

# ---------- GUI + app-menu launcher ----------
mkdir -p "$DEST/gui"
install -m 0644 "$SRC"/gui/*.py "$SRC/gui/icon.png" "$DEST/gui/"
APPS_DIR="$HOME/.local/share/applications"
DESKTOP_FILE="$APPS_DIR/coregauge.desktop"
DESKTOP_BODY="[Desktop Entry]
Type=Application
Name=CoreGauge
Comment=Monitor your CoreGauge PC
Exec=\"$PY\" \"$DEST/gui/pulse_gui.py\"
Icon=$DEST/gui/icon.png
Terminal=false
Categories=System;Monitor;"
write_desktop=1
if [ -f "$DESKTOP_FILE" ] && [ "$(cat "$DESKTOP_FILE")" != "$DESKTOP_BODY" ]; then
    # never clobber silently: a dev checkout's launcher may point elsewhere
    write_desktop=0
    if [ -t 0 ]; then
        read -r -p "Replace existing $DESKTOP_FILE? [y/N]: " desk_choice || desk_choice="n"
        case "$desk_choice" in y|Y|yes|YES) write_desktop=1 ;; esac
    fi
    [ "$write_desktop" -eq 1 ] || say "Kept existing launcher $DESKTOP_FILE"
fi
if [ "$write_desktop" -eq 1 ]; then
    mkdir -p "$APPS_DIR"
    printf '%s\n' "$DESKTOP_BODY" > "$DESKTOP_FILE"
    say "Added app-menu launcher $DESKTOP_FILE"
fi

if [ "$NO_SERVICE" -eq 1 ]; then
    say "Files installed in $DEST (--no-service: systemd untouched)"
    say "GUI: \"$PY\" \"$DEST/gui/pulse_gui.py\""
    exit 0
fi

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
ExecStart="$PY" "$DEST/supervise_agent.py"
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

# ---------- firewall check & optional setup ----------
# systemctl is-active works WITHOUT root; checking existing rules uses sudo -n
# so we never trigger an unexpected password prompt just to inspect status.
# firewalld also gets its mdns service, so phones can find this PC by themselves
# (ufw lets that through by default).
FW_NAME=""
FW_CMD_ALL=""
FW_CMD_LAN=""
FW_ALREADY_OPEN=0
if systemctl is-active --quiet ufw 2>/dev/null; then
    FW_NAME="ufw"
    FW_CMD_LAN="sudo ufw allow from 192.168.0.0/16 to any port ${PORT} proto tcp"
    FW_CMD_ALL="sudo ufw allow ${PORT}/tcp"
    if sudo -n ufw status 2>/dev/null | grep -Eq "(^|[[:space:]])${PORT}/tcp([[:space:]]|$).*ALLOW"; then
        FW_ALREADY_OPEN=1
    fi
elif systemctl is-active --quiet firewalld 2>/dev/null; then
    FW_NAME="firewalld"
    FW_CMD_LAN="sudo firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" source address=\"192.168.0.0/16\" port port=\"${PORT}\" protocol=\"tcp\" accept' --add-service=mdns && sudo firewall-cmd --reload"
    FW_CMD_ALL="sudo firewall-cmd --permanent --add-port=${PORT}/tcp --add-service=mdns && sudo firewall-cmd --reload"
    if sudo -n firewall-cmd --query-port="${PORT}/tcp" >/dev/null 2>&1; then
        FW_ALREADY_OPEN=1
    fi
fi

if [ -n "$FW_NAME" ] && [ "$FW_ALREADY_OPEN" -eq 0 ]; then
    if [ "$ALLOW_FIREWALL" -eq 1 ]; then
        say "Opening port ${PORT}/tcp in ${FW_NAME} (--allow-firewall)"
        net_explain
        if [ "$FW_NAME" = "ufw" ]; then
            sudo ufw allow "${PORT}/tcp"
        else
            sudo firewall-cmd --permanent --add-port="${PORT}/tcp" --add-service=mdns && sudo firewall-cmd --reload
        fi
    elif [ -t 0 ]; then
        warn "Firewall detected (${FW_NAME}) — decide who may reach the agent:"
        net_explain
        echo "  [1] Allow on local network only (192.168.0.0/16, recommended)"
        echo "  [2] Allow on all interfaces (${PORT}/tcp)"
        echo "  [3] Skip (configure manually later)"
        read -r -p "Choose [1/2/3] (default 3): " fw_choice || fw_choice="3"
        case "$fw_choice" in
            1)
                say "Applying LAN-only rule in ${FW_NAME}..."
                if [ "$FW_NAME" = "ufw" ]; then
                    sudo ufw allow from 192.168.0.0/16 to any port "${PORT}" proto tcp || warn "Failed — run manually: ${FW_CMD_LAN}"
                else
                    sudo firewall-cmd --permanent --add-rich-rule="rule family=\"ipv4\" source address=\"192.168.0.0/16\" port port=\"${PORT}\" protocol=\"tcp\" accept" --add-service=mdns && sudo firewall-cmd --reload || warn "Failed — run manually: ${FW_CMD_LAN}"
                fi
                ;;
            2)
                say "Opening port ${PORT}/tcp in ${FW_NAME}..."
                if [ "$FW_NAME" = "ufw" ]; then
                    sudo ufw allow "${PORT}/tcp" || warn "Failed — run manually: ${FW_CMD_ALL}"
                else
                    sudo firewall-cmd --permanent --add-port="${PORT}/tcp" --add-service=mdns && sudo firewall-cmd --reload || warn "Failed — run manually: ${FW_CMD_ALL}"
                fi
                ;;
            *)
                warn "Skipped firewall rule. To allow later, run:"
                warn "  ${FW_CMD_LAN}   (LAN only, recommended)"
                warn "  ${FW_CMD_ALL}   (all interfaces)"
                ;;
        esac
    else
        warn "firewall detected (${FW_NAME})."
        net_explain
        warn "To allow later, run:"
        warn "  ${FW_CMD_LAN}   (LAN only, recommended)"
        warn "  ${FW_CMD_ALL}   (all interfaces)"
        warn "  (or re-run: ./install.sh --allow-firewall)"
    fi
elif [ -n "$FW_NAME" ] && [ "$FW_ALREADY_OPEN" -eq 1 ]; then
    say "Firewall (${FW_NAME}) already allows port ${PORT}/tcp"
fi

# ---------- optional QR code tool (qrencode) ----------
if ! command -v qrencode >/dev/null 2>&1 && ! "$PY" -c 'import qrcode' >/dev/null 2>&1; then
    QR_CMD=""
    if command -v pacman >/dev/null 2>&1; then
        QR_CMD="sudo pacman -S --needed qrencode"
    elif command -v apt-get >/dev/null 2>&1; then
        QR_CMD="sudo apt-get install -y qrencode"
    elif command -v dnf >/dev/null 2>&1; then
        QR_CMD="sudo dnf install -y qrencode"
    elif command -v zypper >/dev/null 2>&1; then
        QR_CMD="sudo zypper install -y qrencode"
    elif command -v apk >/dev/null 2>&1; then
        QR_CMD="sudo apk add libqrencode-tools"
    fi
    if [ -n "$QR_CMD" ]; then
        if [ "$INSTALL_QR" -eq 1 ]; then
            say "Installing qrencode for QR code pairing (--install-qr)"
            sh -c "$QR_CMD" || warn "Failed — install manually: $QR_CMD"
        elif [ -t 0 ]; then
            read -r -p "Install qrencode for QR code pairing in the GUI? [Y/n]: " qr_choice || qr_choice="n"
            case "$qr_choice" in
                ""|y|Y|yes|YES)
                    say "Running: $QR_CMD"
                    sh -c "$QR_CMD" || warn "Failed — install manually: $QR_CMD"
                    ;;
                *)
                    say "Skipped qrencode. Install later for QR pairing: $QR_CMD"
                    ;;
            esac
        else
            say "Optional: install qrencode for QR code pairing: $QR_CMD"
        fi
    else
        say "Optional: install qrencode (or: python3 -m pip install --user qrcode pillow) for QR code pairing"
    fi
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
    say "CoreGauge agent is RUNNING"
    echo    "  health:   http://127.0.0.1:${PORT}/health"
    echo    "  LAN:      http://${LAN_IP:-<this-host>}:${PORT}/health"
    echo    "  token:    $DEST/config.json  (X-Pulse-Token header)"
    echo    "  phone:    CoreGauge app → settings → Host ${LAN_IP:-<this-host>}, Port ${PORT},"
    echo    "            token from $DEST/config.json  (or: GUI Setup → 'This PC — agent')"
    echo    "  test:     open http://${LAN_IP:-127.0.0.1}:${PORT}/health in a browser —"
    echo    "            should show {\"ok\": true, ...}  (works from this PC AND your phone)"
    echo    "  logs:     $DEST/agent.log  (audit trail)  |  $DEST/supervisor.log"
    echo    "  security: token (X-Pulse-Token) required on every route except /health;"
    echo    "            kill/power actions are config-gated + PID-denylisted."
    echo    "  service:  systemctl --user status $UNIT_NAME   |  stop: systemctl --user stop $UNIT_NAME"
else
    warn "service did not come up — check:  systemctl --user status $UNIT_NAME"
    warn "        and:                     journalctl --user -u $UNIT_NAME -n 30"
    exit 1
fi