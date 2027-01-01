#!/usr/bin/env bash
# run_tests.sh — run the CoreGauge Linux test batteries. No shell vars needed
# outside this file (invoked as: ./run_tests.sh [group])
# Groups: unit | isolated | live | supervisor | stress | all
cd "$(dirname "$0")" || exit 1
GROUP="${1:-all}"
# Results persist on the repo dir (D: drive) — /tmp dies with WSL VM
# recycling, and VM recycling kills detached background runs anyway.
RESULTS_DIR="$(cd "$(dirname "$0")" && pwd)/test-results"
mkdir -p "$RESULTS_DIR"

FAILS=0
if [ "$GROUP" != "unit" ]; then
  rm -f agent.log supervisor.log *.stdout .test_agent_pid
  # clean strays from previous runs
  pkill -f "coregauge-linux/agent.py" 2>/dev/null
  pkill -f "tmp.*agent.py" 2>/dev/null
  sleep 0.3
fi

run() { # name, timeout, cmd...
  local name="$1"; local tmo="$2"; shift 2
  echo "########## $name ##########"
  local out="$RESULTS_DIR/$name.log"
  timeout -k 5 "$tmo" "$@" </dev/null >"$out" 2>&1
  local rc=$?
  tail -14 "$out"
  echo "rc=$rc  ($(date +%H:%M:%S))"
  if [ "$rc" -ne 0 ]; then
    FAILS=$((FAILS + 1))
    echo "--- last 40 lines of $name ---"
    tail -40 "$out"
  fi
}

ensure_config() {
  # config for the live-agent batteries (gitignored; token is a test value).
  # Port 8799, NOT 8770: the live group must be able to run while the real
  # supervised agent holds :8770 (review r17) — the test agent gets its own
  # port and token. The port is forced even when config.json already exists
  # (stale 8770 configs from earlier rounds would otherwise collide).
  python3 - <<'EOF'
import json, os, uuid
cfg = {}
if os.path.exists("config.json"):
    try:
        cfg = json.load(open("config.json"))
    except (ValueError, OSError):
        cfg = {}
cfg["port"] = 8799
cfg.setdefault("token", uuid.uuid4().hex)
cfg.setdefault("enableKill", True)
cfg.setdefault("enablePower", True)
cfg.setdefault("powerDelaySeconds", 10)
open("config.json", "w").write(json.dumps(cfg, indent=2))
EOF
}

start_live_agent() {
  nohup python3 agent.py >agent.stdout 2>&1 &
  AGENT_PID=$!
  echo "$AGENT_PID" > .test_agent_pid   # conformance uses it to find the TEST agent (r17)
  for i in $(seq 1 40); do
    if python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8799/health',timeout=1)" 2>/dev/null; then
      return 0
    fi
    # r19-Q3a: fail fast if the agent we launched DIED (e.g. a leftover
    # process holds :8799 — the fresh agent cannot bind and exits). Without
    # this the wait loop silently passes and the suites test whoever
    # answers the port.
    if ! kill -0 "$AGENT_PID" 2>/dev/null; then
      echo "test agent (pid $AGENT_PID) exited before becoming healthy:" >&2
      tail -5 agent.stdout >&2 2>/dev/null
      rm -f .test_agent_pid
      exit 2
    fi
    sleep 0.25
  done
  echo "test agent never became healthy on :8799:" >&2
  tail -5 agent.stdout >&2 2>/dev/null
  kill "$AGENT_PID" 2>/dev/null
  rm -f .test_agent_pid
  exit 2
}

case "$GROUP" in
unit)
  run config_sanitize 120 python3 test_config_sanitize.py
  run log_rotation 120 python3 test_log_rotation.py
  run sampler_period 180 python3 test_sampler_period.py
  run history 120 python3 test_history.py
  run alerts 60 python3 test_alerts.py
  run relay 180 python3 test_relay.py
  run poweruser_fields 120 python3 test_poweruser_fields.py
  run smi_sweep 300 python3 test_smi_sweep.py
  run gpus 60 python3 test_gpus.py
  run update_check 120 python3 test_update_check.py
  run test_self_update 120 python3 test_self_update.py
  run gui_update 60 python3 test_gui_update.py
  run tray_sni 120 python3 test_tray_sni.py
  run tray_visibility 60 python3 test_tray_visibility.py
  run agent_async 60 python3 test_agent_async.py
  run pair_uri 30 python3 test_pair_uri.py
  run pair_client 60 python3 test_pair_client.py
  run gui_pairing 60 python3 test_gui_pairing.py
  run pairing_store 60 python3 test_pairing_store.py
  run pairing_session 60 python3 test_pairing_session.py
  run discovery 60 python3 test_discovery.py
  ;;
isolated)
  run wire_shapes 300 python3 test_wire_shapes.py
  run kill_edge 300 python3 test_kill_edge.py
  run audit_log 300 python3 test_audit_log.py
  run kill_race 420 python3 test_kill_race.py
  run verb_framing 300 python3 test_verb_framing.py
  run adversarial1 300 python3 test_adversarial.py
  run adversarial2 300 python3 test_adversarial2.py
  run adversarial3 300 python3 test_adversarial3.py
  run power_schedule 120 python3 test_power_schedule.py
  run view_page 120 python3 test_view_page.py
  run pairing 120 python3 test_pairing.py
  ;;
supervisor)
  run supervisor_stop 120 python3 test_supervisor.py
  run supervisor_restart 120 python3 test_supervisor.py --restart
  ;;
live)
  # smoke/conformance/accuracy/stress may be run individually:
  #   run_tests.sh live smoke | conformance | snapshot_accuracy | stress
  ensure_config
  start_live_agent
  # Guard (r18 + r19): a 401 means something OTHER than the test agent is
  # answering the test port — abort as "auth mismatch" instead of letting
  # every test report auth failures (the r16 mask hid real bugs for
  # rounds). r19: the guard's exit code is CHECKED (run_tests.sh has no
  # set -e — an ignored rc let the suites run after an abort), the launched
  # agent must be alive (kill -0), and the LISTEN owner of the test port
  # must BE that agent — a leftover from a crashed run would otherwise
  # pass the auth probe and the suites would silently test an OLD build.
  kill -0 "$AGENT_PID" 2>/dev/null || {
    echo "guard: test agent (pid $AGENT_PID) is not running — aborting." >&2
    rm -f .test_agent_pid
    exit 2
  }
  PULSE_TEST_PID="$AGENT_PID" python3 - <<'EOF'
import json, os, sys, urllib.error, urllib.request
import psutil
cfg = json.load(open("config.json"))
agent_pid = int(os.environ["PULSE_TEST_PID"])
listen_pids = set()
pid_none = False
try:
    for c in psutil.net_connections(kind="inet"):
        if (c.status == psutil.CONN_LISTEN and c.laddr
                and c.laddr.port == cfg["port"]):
            if c.pid is None:
                # r21-Q4: a listener we cannot attribute (another user's
                # socket, unprivileged) — silently dropping it would let
                # the set check pass around a second agent.
                pid_none = True
            else:
                listen_pids.add(c.pid)
except Exception as e:
    print("net_connections failed (%r) — cannot verify the test port; "
          "aborting (not a leftover-agent verdict)." % (e,), file=sys.stderr)
    sys.exit(1)
if pid_none:
    print("a LISTEN socket on the test port has no attributable pid "
          "(unprivileged?) — aborting.", file=sys.stderr)
    sys.exit(1)
# r20-Q1: require the SET to be exactly {agent_pid} — a first-match check
# could pass while a second process also listens (SO_REUSEADDR lets two
# binds share the port on some platforms).
if listen_pids != {agent_pid}:
    print("LISTEN pids %r != {launched pid %d} — aborting "
          "(leftover/extra agent on the test port?)."
          % (sorted(listen_pids), agent_pid), file=sys.stderr)
    sys.exit(1)
url = "http://127.0.0.1:%d/snapshot" % cfg["port"]
req = urllib.request.Request(url, headers={"X-Pulse-Token": cfg["token"]})
try:
    urllib.request.urlopen(req, timeout=5)
except urllib.error.HTTPError as e:
    if e.code == 401:
        print("AUTH MISMATCH: test token rejected on the test port — the "
              "test agent is not the one answering. Aborting.", file=sys.stderr)
        sys.exit(1)
except Exception as e:
    print("test agent unreachable: %r" % (e,), file=sys.stderr)
    sys.exit(1)
EOF
  GUARD_RC=$?
  if [ "$GUARD_RC" -ne 0 ]; then
    kill "$AGENT_PID" 2>/dev/null
    rm -f .test_agent_pid
    echo "live-group guard aborted the run (rc=$GUARD_RC)." >&2
    exit 2
  fi
  ONLY="${2:-}"
  [ -z "$ONLY" ] || [ "$ONLY" = smoke ]              && run smoke 120 python3 test_smoke.py
  [ -z "$ONLY" ] || [ "$ONLY" = conformance ]       && run conformance 300 python3 test_conformance.py
  [ -z "$ONLY" ] || [ "$ONLY" = snapshot_accuracy ] && run snapshot_accuracy 420 python3 test_snapshot_accuracy.py
  [ -z "$ONLY" ] || [ "$ONLY" = stress ]            && run stress 300 python3 test_stress.py
  kill "$AGENT_PID" 2>/dev/null
  wait "$AGENT_PID" 2>/dev/null
  rm -f .test_agent_pid
  ;;
soak)
  # Long-run leak/stability soak against a live agent.
  #   run_tests.sh soak [seconds]   (default 300)
  ensure_config
  start_live_agent
  SECS="${2:-300}"
  run soak "$((SECS + 180))" python3 test_soak.py "$SECS"
  kill "$AGENT_PID" 2>/dev/null
  wait "$AGENT_PID" 2>/dev/null
  rm -f .test_agent_pid
  ;;
all)
  for g in unit isolated supervisor live; do
    bash "$0" "$g" || FAILS=$((FAILS + 1))
  done
  ;;
esac
echo "GROUP $GROUP DONE (failures=$FAILS)"
[ "$FAILS" -eq 0 ] || exit 1
