# CoreGauge Agent — HTTP Protocol v1

The agent is a small Python service running on the user's Windows PC. It exposes
live system stats and process/power control over LAN HTTP. The CoreGauge iPhone/Mac app consumes it through a `MonitorServicing`-conforming
network client.

- **Base URL**: `http://<host-lan-ip>:8770` (e.g. `192.168.1.100`; port from `config.json`)
- **Auth**: every endpoint EXCEPT `GET /health` requires header `X-Pulse-Token: <token>`.
  Token lives in `config.json` (generated on first run). Never commit it. Two
  exceptions belong to the [browser page](#browser-page-get-): `GET /` itself, and a
  view-only key that opens `GET /snapshot` and `GET /history`.
- **Errors**: non-2xx responses carry `{"error": "<message>"}`. Codes:
  400 bad input (malformed or non-object JSON body, invalid fields, unsupported
  `Transfer-Encoding`, unparseable or ambiguous `Content-Length`), 401 unauthorized, 403 denied by policy, 404 unknown
  process/route, 408 request body stalled mid-upload (connection closed),
  413 request body over 64 KB (connection closed), 500 the OS power command
  could not run, 503 not ready. POST bodies must be JSON objects; arrays,
  scalars and malformed JSON all get a uniform 400 (checked after auth, before
  routing — no route info leaks). An empty body means `{}`. Methods other than GET/POST get the stdlib 501 with an HTML body — the JSON error shape above covers GET/POST routes only (the app never sends other methods). That 501 always carries `Connection: close` and the server closes the connection even when the request announced a body (Content-Length or Transfer-Encoding) or pipelined a follow-up: the leftover bytes are never parsed as the next request — the no-desync rule below holds for EVERY verb (pinned by `test_verb_framing.py`). Unauthenticated requests to unknown paths answer 401, not 404 (route existence never leaks to unauthenticated clients; pinned by test_adversarial3.py). Request lines over 64 KB get the stdlib 414; an HTTP/0.9 `GET` (no version line) gets a body-only answer with the connection closed.
- **Timeouts / framing**: 30 s socket timeout per request. A body that stalls
  (flaky Wi-Fi) is answered 408 and the connection closed; an idle keep-alive
  connection is closed after 30 s (clients should just reconnect). A 400 for a
  malformed body does NOT close the connection — the body was fully consumed,
  so keep-alive stays valid. `Transfer-Encoding` other than `identity` (e.g.
  `chunked`) is refused 400 before auth with the connection closed, on **every
  verb** (GET and POST) — no request-smuggling desync. `Content-Length` is
  parsed per RFC 9110 §8.6: duplicate headers carrying the **same** value (or
  the comma-joined identical form) are accepted as one length; an unparseable,
  empty, or **ambiguous** value (duplicate headers that disagree) is a framing
  error: 400 + close, because the real body extent is unknown. Any response
  that leaves an announced body unread — a 401 on a POST with `Content-Length`,
  or any GET that announces a body — closes the connection: leftover bytes can
  never be parsed as the next request (same no-desync rule as the TE refusal).
- **Update rate (adaptive live/idle)**: a client is "active" when it made an
  authenticated `/snapshot` poll or `/processes/kill` / `/power` call within the
  last `liveWindowSeconds` (config, default 10 s). `/health` pings do NOT count
  (monitoring loops must not keep the agent live). While active, the sampler
  refreshes the cached snapshot at ~1 Hz (`sampleIntervalSeconds`). When clients
  are quiet — e.g. the phone app is closed — it collects at most every
  `idleUpdateSeconds` (config, default 60 s): the snapshot keeps being served,
  refreshed lazily. The FIRST `/snapshot` after idle triggers a synchronous
  on-demand collect (~1 s response) so a reopened app immediately sees fresh
  data. In live mode the loop sleeps only the REMAINDER of each tick, so the
  period tracks `sampleIntervalSeconds` even though one collection costs 0.6-1.0 s
  (nvidia-smi poll + full process scan + temp sensors + PDH GPU-memory read); if
  a collect outlives the interval the loop runs back-to-back (period = collect
  time). Pinned by `test_sampler_period.py`. Rates (CPU%, disk/net MB/s) are
  deltas between sampler ticks. Clients may poll up to ~2 Hz. HTTP/1.1 keep-alive
  is supported (verified: multiple requests per connection); 16 concurrent
  snapshot requests tested OK.
- **Sampler restart** (internal resilience, client-visible effect): if the sampler
  thread ever dies, a watchdog restarts it within ~15 s and the fresh instance
  inherits the last good snapshot until its first tick — so after such an event a
  client may briefly see a snapshot up to ~16 s old. A 503 "snapshot not ready"
  only occurs if the thread died before the very first collection.

## Endpoints

### GET /health  (no auth)
```json
{"ok": true, "version": 1, "pcName": "DESKTOP-XXXX",
 "agentId": "3f2b9c7e-... (uuid4)", "features": ["history"],
 "history": {"schema": 1, "intervalSeconds": 15, "retentionSeconds": 172800,
             "stale": false},
 "relay": {"connected": true}}
```
- `agentId`: stable per-install UUID — generated on first run, saved in
  `agent_id.json` next to config.json, never changes. The app keys its
  per-PC history store by it (host:port changes with DHCP).
- `features` / `history` appear ONLY while history recording is enabled
  (`historyEnabled: false`, or an agent predating the feature: keys absent
  — that absence is the app's cue to never call `/history`). Additive:
  older clients ignore them.
  `"alertEvents"` is added while the relay says it takes them: this PC checks the
  Smart Alerts itself and reports them (see "Alert events"), so the app can
  leave that to a push.
- `history.stale`: true when the newest recorded tick is older than
  3 × interval — a wedged or suspended recorder must not look healthy.
  Additive; older clients ignore it.
- `relay` appears ONLY while relay is enabled (`relayEnabled: true`):
  `connected` mirrors the live relay session (WSS up = true). Additive;
  older clients ignore it. Absence means relay is off.
- `relay.premium`: `{"mode": "stub"|"enforced", "entitled": bool, "expires":
  "<RFC3339>"|null}` — the last entitlement state the relay pushed on the
  tunnel (sent right after every connect and whenever a paired phone buys,
  renews, is refunded or lapses). Absent until the relay has said anything
  (older relays never do). Display only: the agent enforces nothing; the
  relay's 402 gate is the authority. Cleared on every new relay connection
  until that connection's push arrives (absent = unknown, never stale).

### GET /snapshot  (optional `?sort=cpu|memory|gpu|gpu_util`)
Mirrors the app's `SystemSnapshot` Swift model 1:1 (keys = Swift property names):
```json
{
  "schema": 1,
  "timestamp": "2026-12-12T17:45:00Z",
  "pcName": "DESKTOP-XXXX",
  "osVersion": "Windows 11 Pro",
  "uptime": 186420.0,
  "cpu":    {"usage": 14.2, "temperature": null, "clockSpeed": 3800.0, "cores": 16,
             "perCore": [12.1, 8.3, 22.9, 0.0, 4.1, 0.0, 0.0, 100.0]},
  "gpu":    {"usage": 14.0, "temperature": 48.1, "memoryUsedGB": 14.7, "memoryTotalGB": 15.9,
             "powerW": 285.3, "throttleReasons": [],
             "name": "NVIDIA GeForce RTX 5070 Ti"},
  "gpus":   [{"usage": 14.0, "temperature": 48.1, "memoryUsedGB": 14.7, "memoryTotalGB": 15.9,
              "powerW": 285.3, "throttleReasons": [],
              "name": "NVIDIA GeForce RTX 5070 Ti"},
             {"usage": 2.0, "temperature": null, "memoryUsedGB": 0.4, "memoryTotalGB": 0,
              "powerW": null, "throttleReasons": null,
              "name": "Intel UHD Graphics 770"}],
  "memory": {"usedGB": 13.4, "totalGB": 31.2, "swap": {"usedGB": 0.9, "totalGB": 64.0}},
  "disk":   {"readMBs": 4.2, "writeMBs": 1.1, "usedGB": 1160.0, "totalGB": 1900.0},
  "network":{"downloadKBs": 350.0, "uploadKBs": 60.0},
  "pressure": {"cpu": {"some": 0.0, "full": 0.0},
               "io":  {"some": 0.0, "full": null},
               "memory": {"some": 0.0, "full": 0.0}},
  "processes": [
    {"pid": 8124, "name": "Cyberpunk2077.exe", "cpuUsage": 28.5, "memoryMB": 6952.0, "gpuMemoryMB": 12043.5, "vramMB": 11730.0, "gpuUtilPercent": 28.4, "isSystem": false}
  ]
}
```
Field notes:
- `cpu.temperature`: **may be null** — desktop PCs often expose no CPU thermal sensor
  without vendor tools. Swift client should treat null as "unavailable" (show "n/a").
  `gpu.temperature` may be null too: integrated GPUs often have no sensor of
  their own.
- `gpus` (ADDED, additive, schema stays 1): EVERY GPU the agent can read, each
  entry with exactly the keys of `gpu`. `gpu` is the main card and always equals
  `gpus[0]`; with no readable GPU, `gpu` is null and `gpus` is `[]`. Order:
  NVIDIA cards (nvidia-smi order), then other cards with their own memory, then
  integrated GPUs, each by PCI address. A client that finds no `gpus` key is
  talking to an older agent and falls back to `gpu`.
- `usage`, `memoryUsedGB`, `memoryTotalGB` and `name` are NEVER null inside a GPU
  object: the first iPhone and Mac releases reject the whole snapshot otherwise.
  A GPU whose usage can't be read is left out of `gpus` instead of being reported
  as 0 %. `memoryTotalGB: 0` means "not reported" (integrated GPUs share system
  memory, some drivers don't say): clients hide the VRAM figure.
- Linux sources: `nvidia-smi` for NVIDIA (MiB ÷ 1024, 2 dp floats); for AMD and
  Intel the kernel's own files (`/sys/class/drm`, hwmon, `/proc/<pid>/fdinfo`)
  and the i915/xe memory-region queries. A card the kernel has powered down is
  reported as 0 % and is not woken up to be read.
- `cpu.clockSpeed`: MHz (may be null if unavailable). `cpu.usage`: % of TOTAL capacity
  (all cores = 100%), matching Task Manager semantics.
- `disk`: rates for the system disk; `usedGB`/`totalGB` for the C: volume.
- `network`: rates across all adapters, KB/s.
- `cpu.perCore` (ADDED 2026-12-16, additive — schema stays 1): per-LOGICAL-core
  usage %, delta-based exactly like `cpu.usage` (each core 0-100; all cores
  busy = 100 per core), ordered by logical core index (Linux cpu0..cpuN;
  Windows psutil percpu order = the same logical layout). Length == the
  number of ONLINE logical cores — may be FEWER than `cpu.cores` when CPUs
  are offline (/proc/stat omits them); clients must not assume 1:1
  core indexing in that case. **null** when the deltas are unavailable
  (first sample after agent start) — clients show "n/a" until the next
  tick.
- `gpu.powerW` (ADDED): board power draw in watts, from `nvidia-smi power.draw`
  (tolerant parsing, like the history recorder's `gpuPowerW`) or, on Linux, the
  AMD/Intel driver's hwmon sensor. **null** when the field is unavailable. Each
  entry of `gpus` carries its own card's figure.
- `memory.swap` (ADDED): `{usedGB, totalGB}` — pagefile/swap. Linux:
  SwapTotal/SwapFree from /proc/meminfo; Windows: psutil.swap_memory().
  **null** when total is 0 (no pagefile/swap configured).
- `pressure` (ADDED): PSI (pressure stall information) — the fraction of time
  tasks spent stalled; `some` (any task stalled) and `full` (ALL tasks
  stalled, excluding idle), avg10 window, per resource (`cpu`, `io`,
  `memory`) from /proc/pressure/*. A resource key may be MISSING entirely
  (the kernel does not report it), and an individual `some`/`full` value
  may be **null** when the kernel omits that line — treat both as
  unavailable, never as 0.0. **Linux-only**: the Windows agent emits
  **null** (no Windows equivalent) — the same null-means-unavailable
  convention as `cpu.temperature`.
- `processes`: union of the top ~60 by CPU, GPU memory, GPU utilization and
  memory (deduped; default payload order is CPU-first, capped 100). `cpuUsage` is
  normalized like Task Manager (0-100 per process). `gpuMemoryMB` = dedicated +
  shared GPU memory in MiB from the Windows PDH "GPU Process Memory" counters
  (Task Manager's GPU column source). `vramMB` (ADDED 2026-12-25) = the part of
  it that sits on a graphics card, in MiB: what clients show as VRAM. 0 when
  none of it does, **null** when `gpuMemoryMB` is null. RAM set aside for built-in
  graphics (under 1 GiB) doesn't count, as in `gpu.memoryTotalGB`. Older agents
  leave the key out: clients fall back to `gpuMemoryMB`. Linux sources: nvidia-smi compute-apps and pmon (NVIDIA reports
  only memory on the card, so both fields are equal there), and the `vram`/`local`
  regions of `/proc/<pid>/fdinfo` for AMD and Intel. `gpuUtilPercent` = GPU utilization
  0-100 (Windows PDH "GPU Engine" \Utilization Percentage: per process, each
  engine type's instances are summed and the LARGEST type-sum is reported;
  interval-based — instantaneous at the ~1 Hz live cadence, window average
  at the idle cadence). Both GPU fields are **null**
  when the process has no GPU context or pywin32/the GPU counter set is
  unavailable. `isSystem` = known critical Windows process name or pid ≤ 4.
- `?sort=` (optional, case-insensitive): `cpu` | `memory` | `gpu` (GPU memory) |
  `gpu_util` (GPU utilization %) re-sorts `processes` by that metric, descending
  (null GPU values sort last), capped at `processListCap`. Without the parameter
  the default union order is returned. Unknown values get 400 `{"error": ...}`.
  Sorting never changes list membership beyond the cap — the union already
  contains every metric's top `topPerMetric`.
- `gpu` object itself may be **null** if no GPU can be read; `gpus` is then `[]`.

#### Snapshot schema versioning

Every `/snapshot` payload carries `"schema": <int>` — the version of the snapshot shape.

- Current shape: **schema 1** (the fields documented above).
- Additive fields (new keys) may appear WITHOUT a bump; clients must ignore unknown keys.
- Removals, renames, type changes or semantic changes to existing fields bump the version.
  Clients seeing a schema they do not understand should treat the snapshot as best-effort
  (show what parses) rather than failing hard.
- A MISSING `schema` key means the agent predates this convention: treat it as 1.
- The Windows and Linux agents both emit `schema: 1` (wire-protocol rule: both agents
  implement every protocol change in the same iteration).
- Additive expansion 2026-12-16 (schema STAYS 1): `cpu.perCore`, `gpu.powerW`,
  `memory.swap`, `pressure`, `gpu.throttleReasons` (vocabulary pinned below) —
  all optional/nullable; 2026-12-25: `processes[].vramMB`. Old clients ignore the new
  keys; new clients reading a schema-1 agent see the keys missing and show
  "n/a" (never crash, never block the rest of the dashboard).

#### GPU throttle reasons vocabulary (fixed — both agents)

Additive `/snapshot` keys (power-user round; `gpu.throttleReasons`
[string list] — Linux emits them since 2026-12-16, the Windows mirror is
planned; the string list is pinned NOW so Linux and Windows cannot
diverge). Values are the nvidia-smi `clocks_event_reasons` names
(snake_case, exactly as `nvidia-smi --query-gpu` spells them); agents
emit only the ACTIVE reasons, in this fixed order:

1. `gpu_idle` (deprecated upstream)
2. `sw_power_cap`
3. `sw_thermal_slowdown`
4. `hw_slowdown`
5. `hw_thermal_slowdown`
6. `hw_power_brake_slowdown`
7. `sync_boost`
8. `applications_clocks_setting` (deprecated upstream)
9. `display_clocks_setting` (deprecated upstream)

NVML bit values — the wire carries NAMES, not bits; this table pins the
mapping so both agents answer identically for the same throttle state
(Linux `THROTTLE_BITS` mirrors it; the Windows mirror must too):

| bit   | name                        |
|-------|-----------------------------|
| 0x001 | gpu_idle                    |
| 0x002 | applications_clocks_setting |
| 0x004 | sw_power_cap                |
| 0x008 | hw_slowdown                 |
| 0x010 | sync_boost                  |
| 0x020 | sw_thermal_slowdown         |
| 0x040 | hw_thermal_slowdown         |
| 0x080 | hw_power_brake_slowdown     |
| 0x100 | display_clocks_setting      |

Note: `hw_slowdown` usually appears together with `hw_thermal_slowdown` /
`hw_power_brake_slowdown`; clients may group them.

Rules: an empty list means "not throttled"; `null` means the card doesn't
report it (every AMD and Intel GPU, for now); unknown future driver bits are SKIPPED
(never invented strings); deprecated names may still be emitted when the
driver reports them — clients treat them as informational. Windows maps
the same NVML bitmask / `nvidia-smi.exe` query to these exact strings,
so both agents answer identically for the same throttle state.

### GET /history  (X-Pulse-Token auth; all query params optional)

Time-series samples recorded by the agent itself, for the app's History tab
(temps history, max recorded temps) and per-PC history storage.

**Recording rules** (round-6 spec):
- A dedicated recorder thread runs on a fixed 15 s grid
  (`intervalSeconds: 15`). `t` is the END of each window and always lands
  on the grid (RFC 3339 UTC, `Z`).
- The recorder owns its counter baselines — it never shares the sampler's
  delta baselines (sharing would corrupt both consumers).
- The first tick after start only establishes baselines and writes nothing.
  The agent never writes synthetic or interpolated samples: downtime shows
  as a gap.
- Sample keys (always all present, spec order; `null` = sensor
  unavailable — no GPU means all `gpu*` null): `t`, `cpuUsage`, `cpuTemp`, `gpuUsage`,
  `gpuTemp`, `gpuMemUsedGB`, `gpuPowerW`, `memUsedGB`, `swapUsedGB`,
  `downKBs`, `upKBs`, `diskReadMBs`, `diskWriteMBs`. Rounding matches
  /snapshot: 1 dp for %/temps/rates, 2 dp for GB.
- With several GPUs, `gpuUsage` and `gpuTemp` are the HIGHEST across all of them
  (null when none gives a reading), so an alert on heat or load covers every
  card. `gpuMemUsedGB` and `gpuPowerW` stay the main card's (`gpus[0]`).
- Persistence: `history/history-YYYYMMDD.jsonl` (UTC day), compact JSON,
  append+flush per line, fsync every 20 lines and at shutdown. Torn tails
  and unparseable lines are skipped on load — a crash mid-append never
  poisons the store. Retention: `historyRetentionHours` config (1..168,
  default 48); day files wholly older than retention are deleted at
  startup and hourly, and reads filter by `t > now - retention`.
  `historyEnabled: false` disables recording (route answers 404).
- Monotonic writes: `t <= last t` is never written; a clock that stepped
  backwards skips the tick and logs it (once per episode).
- Window averages divide counter deltas by the MEASURED monotonic elapsed
  time, not the nominal 15 s. A tick whose elapsed time exceeds 2 ×
  interval (PC suspend, stalled thread) writes NOTHING and re-baselines —
  a 6-hour sleep is never stored as one 15 s average. The monotonic clock
  STOPS during suspend on Linux, so a wall-grid jump of more than 2 ×
  interval also skips + re-baselines — suspends and forward clock steps
  are caught on every platform.
- Load repair: at startup, expired, torn, unparseable and future-dated
  lines inside a day file are dropped; out-of-order survivors are KEPT
  and re-sorted by `t` (never dropped). The file is atomically rewritten
  (tmp + fsync + replace, directory fsync best effort) whenever
  corruption or future lines were dropped or the order was wrong — a
  file whose only removed lines are expired is left alone (they are
  filtered on every read). Stray *.tmp and quarantined *.future files
  older than retention are pruned hourly.
- Liveness: `history.stale` reflects the last COMPLETED tick — a
  recorder throwing every tick goes stale instead of looking healthy.
- Counter resets (interface down/up, hotplug, 32-bit wrap) are detected
  PER DEVICE: a device whose counters went backwards is excluded from
  the window total and its field answers `null` for that window (never
  clamped to 0). New devices join at the next tick.
- A clock that stepped forwards at startup (bad RTC before NTP): day
  files starting more than 1 h in the future are quarantined as
  `*.future` and dropped, future lines inside a file are skipped, and
  the log says `discarding future samples` — the monotonic guard can
  then never block writes for hours.
- Non-finite values (NaN/inf) become `null`; the JSONL writer pins
  `allow_nan=False`, so one NaN token can never poison a page.

**Query params:**
- `since` — RFC 3339 UTC ending in `Z` with OPTIONAL fractional
  seconds, EXCLUSIVE. A numeric offset is a 400. A `since` older than
  retention answers 200 with whatever is retained; a future `since`
  answers empty `samples`.
- `limit` — 1..2000, default 1000.
- `cursor` — opaque `base64url(last t)` taken from the previous page's
  `nextCursor`. `cursor` + `since` together is a 400. A cursor behaves
  exactly like an exclusive `since`.

**200 response:**
```json
{
  "schema": 1,
  "agentId": "uuid4",
  "pcName": "DESKTOP-XXXX",
  "intervalSeconds": 15,
  "retentionSeconds": 172800,
  "oldest": "t of the oldest retained sample, or null when the store is empty",
  "samples": [ {"t": "...", "cpuUsage": 12.5, "...": "..."} ],
  "nextCursor": "base64url(last t) when more pages remain, else null"
}
```
`samples` ascend by `t` with no duplicates. The history `schema` is its own
version counter — the /snapshot `schema` stays 1 (this feature is additive
to the wire, no snapshot shape changes).

**Errors:** 401 no/bad token (as everywhere) · 400 malformed `since`,
`limit` or `cursor`, or `cursor`+`since` together · 404 `history is
disabled` · 503 the store failed to LOAD at startup (unreadable dir or
permissions). Write failures such as ENOSPC are logged, the in-memory
deque keeps serving, and responses stay 200.

### POST /processes/kill
Body: `{"pid": 8124}` → `{"ok": true, "killed": {"pid": 8124, "name": "Cyberpunk2077.exe"}}`
- `killed` carries ONLY `{pid, name}` — never process stats. Pinned strictly by `test_wire_shapes.py` (the app decodes it as a 2-field struct; any field add/rename must fail that battery and force an app-draft update).
- Gated by `enableKill` in config (403 when disabled).
- 400 invalid input: missing `pid`, non-integer `pid`, or pid ≤ 4.
- Refuses (403): the agent's own pid, critical system processes
  (System, Registry, csrss, wininit, services, lsass, smss, winlogon, ...), and
  the **supervision chain** — the agent's direct parent and any process whose
  command line names `supervise_agent.py` (audited `AUDIT KILL DENIED
  (supervision chain)`). A mistargeted kill can therefore never disable
  auto-restart.
- 404 when the process is already gone. Forceful terminate (TerminateProcess),
  matching the app's "forcefully terminated" wording.
- **Concurrent kills**: check-and-kill is serialized (`_kill_lock`); a pid
  killed by the agent is remembered for 5 s keyed by `create_time`, so a
  duplicate/concurrent kill of the same process answers 404 — never a second
  200 (TerminateProcess on a dead-but-handle-open process would otherwise
  "succeed"). A pid the OS reused for a different process (different
  `create_time`) stays killable. Pinned by `test_kill_race.py`.

### POST /power
Body: `{"action": "shutdown" | "restart" | "cancel"}`
→ success: `{"ok": true, "action": "shutdown", "delaySeconds": 10}`
→ OS command exited non-zero (includes harmless cases — `cancel` with nothing
  pending exits 1116): `{"ok": false, "action": "cancel", "returncode": 1116,
  "detail": "<shutdown.exe output>"}` — clients should treat this as reported,
  not crashed; `cancel` is always harmless either way. BOTH outcomes are HTTP
  200 (500 only when the OS command could not run at all); the ok:false shape
  carries NO `delaySeconds`, and cancel-SUCCESS carries `delaySeconds: 0` —
  app clients must decode all four fields as optional (pinned by
  `test_wire_shapes.py`).
→ the system would refuse it (Linux: systemd-logind says no, which is usual on
  a server where nobody is signed in): the same ok:false shape with
  `"returncode": 1` and the reason in `detail`, and nothing is scheduled. Where
  logind can't be asked, the action is scheduled and a later refusal is only in
  `agent.log`.
→ 400 unknown action; 500 if the OS command itself could not run.
- Gated by `enablePower` in config (403 when disabled).
- shutdown/restart schedule the OS power command with a configurable delay
  (default 10 s) so the app can show a result alert before the PC acts.
- `cancel` aborts any pending shutdown/restart (harmless when none pending).
- Every power/kill call is audit-logged to stdout and `agent.log` **with the
  source IP**; so are 401 rejections (`AUDIT 401 unauthorized <METHOD> <path> from <ip>`)
  and refused self-kills. Log lines are prefixed `AUDIT` for easy grepping.

### POST /relay/device-token  (LAN only)
Body: `{"name": "<phone name>"}` (optional; `label` accepted as an alias).
Mints a relay `deviceToken` for a client that is **already paired over the
LAN**, so a phone that paired during the free trial picks up the relay
silently when the user buys Premium — no terminal, no re-scan. The agent asks
the relay (`POST /agent/device-tokens`, agent-authed, same as `--relay-pair`).
→ 200 `{"relayUrl": "https://…", "agentId": "…", "deviceToken": "…", "deviceTokenId": 7}`
→ 401 bad/missing token; 403 the request came through the relay tunnel
  (a relay client already has a deviceToken); 409 relay disabled or the agent
  is not registered with the relay yet; 503 relay unreachable; 502 the relay
  refused the mint. Clients treat any non-200 as "try again later"; older
  agents answer 404.
- Entitlement is **not** decided here: the token only lets the phone reach the
  relay, which still answers 402 until the phone posts a valid receipt to
  `POST /device/entitlement`, and again after that mark expires.
- AUDIT-logged as `AUDIT RELAY-DEVICE-TOKEN deviceTokenId=<id> from <ip>`;
  the token itself is never logged.

### POST /view-link  (LAN only)
The key for the browser page below. Body: `{}` for the current key (made on the
first call), `{"renew": true}` for a new one, which ends every link made before.
→ 200 `{"key": "<22 URL-safe characters>"}`. The link is
  `http://<host-lan-ip>:<port>/#k=<key>`.
→ 401 bad/missing token (the view key itself is refused here); 403 the request
  came through the relay tunnel; 409 `webViewer` is off; 503 the key could not
  be saved. Older agents answer 404.
- AUDIT-logged as `AUDIT VIEW-LINK shown|renewed from <ip>`; the key is never logged.

## Browser page (`GET /`)
Optional (`webViewer`, default on). A page the agent serves by itself, so a
device without the app can watch this PC on the same network: readings, 1 h /
6 h / 24 h of history and the program list. It is view-only.

- `GET /` needs no auth, because the page holds no readings. It comes with a
  `Content-Security-Policy` that allows only its own script and style (by hash)
  and requests to this agent, and it loads nothing from anywhere else.
- The page reads its key from the part of the link after `#`, which browsers
  never send to a server, and sends it as `X-CoreGauge-View-Key`.
- That key opens `GET /snapshot` and `GET /history`. Every other route answers it
  401, so it can't end a program, restart, shut down or make another link.
- It is not among the headers the relay tunnel passes on, so it works on the
  local network only.
- The key lives in `view_key.json` next to `config.json` (per machine, never commit
  it). There is none until someone asks for a link.
- With `webViewer` off, `GET /` answers 401 like any unknown path, and a key made
  before opens nothing.
- Names of programs and devices are shown as text, never as HTML.

Pinned by `test_view_page.py`.

## LAN discovery (mDNS)
Optional (`discoveryEnabled`, default on). The agent answers DNS-SD queries for
`_coregauge._tcp.local` on UDP 5353 of every LAN interface: PTR to
`<PC name>._coregauge._tcp.local`, SRV with the HTTP port, an empty TXT, and A
with that interface's own address. The SRV host is `coregauge-<agentId prefix>.local`,
so it never clashes with the system's own `.local` name. If two PCs share a name, the id prefix is added:
`PC (3f2b)`. Only senders on the same subnet are answered. Nothing beyond the
name, address and port is announced; the token is still needed for every
endpoint except `/health`. Pinned by `test_discovery.py`.

## Relay transport

Optional (`relayEnabled`, default on). Transport only — the v1 wire schema is
unchanged. The agent dials out to `wss://<relayUrl>/agent/connect` (headers
`X-Agent-Id` = the `agent_id.json` id, `Authorization: Bearer <agent secret>`).
The relay sends JSON text frames `{id, method, path, headers, body}`; the agent
replays each one against its own HTTP server over loopback and answers
`{id, status, body}` with exactly that response. Because it is the same
handler, `X-Pulse-Token`, the kill denylist, `enableKill` and `enablePower`
apply unchanged (loopback requests appear in AUDIT lines as `127.0.0.1`).
The relay may also push `{"type": "entitlement", "mode", "entitled",
"expires", "alerts"}` (no `id`, no reply; `alerts` is true when it can push
alert events, absent on older relays); the agent stores it for `/health`
`relay.premium` and logs `relay: premium active|inactive` on change.
Only `X-Pulse-Token`, `Content-Type`, `Accept` are forwarded; the agent adds
an internal `X-CoreGauge-Via-Relay: 1` to every replayed frame (a frame cannot
set or clear it) so LAN-only routes such as `/relay/device-token` can refuse
tunnel traffic. Per-request
timeout 5 s; keepalive ping/pong 30 s; reconnect with exponential backoff
(1 s → 60 s cap, jittered), one log line per state change. Full relay
contract: `Shared/CoreGauge-Relay-Contract.md`.

### Alert events

With history and the relay both on, the agent checks the app's Smart Alerts
after every 15 s sample, with the app's own limits, and tells the relay. The
relay pushes them to the paired phones that asked for that alert (Premium). iOS
decides when a closed app may check by itself, which can take hours.

```json
{"type": "event", "event": "job", "at": "2026-12-24T03:12:00Z", "part": "gpu", "seconds": 15120, "usage": 93.6}
{"type": "event", "event": "heat", "at": "...", "cpuTemp": 91.0, "gpuTemp": 86.2}
{"type": "event", "event": "memory", "at": "...", "usedGB": 31.0, "totalGB": 32.0, "app": "ollama", "appMB": 20480}
{"type": "event", "event": "cpu", "at": "...", "app": "blender"}
{"type": "event", "event": "disk", "at": "...", "freeGB": 38.2, "totalGB": 500.0}
{"type": "event", "event": "restart", "at": "..."}
```
- `job`: 10 minutes or more of work have ended. Work starts when 10 minutes
  average 30 % GPU or 50 % CPU. It has ended when 3 minutes average under 15 %, or
  under a third of what the job used. `at` is when, `seconds` how long it took,
  `usage` its average. A job on both is reported once, as `gpu`. A sleeping PC,
  or one that lost power, reports none.
- `heat`: over 80 °C for 2 minutes; only the parts over it are named.
- `memory`: 95 % or more for 2 minutes. `cpu`: 90 % or more for 10 minutes.
  `disk`: under 10 % free on the system drive. `app` is the one that uses the
  most, left out when unknown.
- `restart`: the PC was still recording less than 10 minutes before it started
  (`at`), and the app had not asked for a shutdown or restart.
- What lasts is repeated every 10 minutes; the relay keeps the minimum gap per
  phone. An event is sent only while the relay says both `entitled` and
  `"alerts": true` in its entitlement frame, and again after a
  reconnect, until the relay answers `{"type": "eventAck", "event", "at"}` or it is
  old news (`job` 6 h, `restart` 24 h, others 10 minutes).

## CPU temperature source

Desktop Ryzen CPUs expose no OS-level sensor API on Windows (no ACPI thermal
zones, no WMI/perf-counter instances). The agent therefore reads
`cpu.temperature` from an optional **elevated sidecar** (`sensor_sidecar.py`,
127.0.0.1:8771, read-only, no auth) that bridges AMD's Ryzen Master SDK via
AMD's own prebuilt CLI. Install once as admin: `tools\install-sidecar-task.ps1`
(installs the signed AMD driver service + the `CoreGaugeSensorSidecar` logon task).
When the sidecar or driver is absent, `cpu.temperature` is `null` — clients
display "n/a". Wire protocol is unchanged; this is purely a data-source note.

## Security notes
- Binds `0.0.0.0` (LAN). Home-network assumption — do NOT port-forward.
- Token auth on all state-changing + data endpoints; kill/power additionally gated
  by config flags and denylists. The browser page's key reads and does nothing else. Token comparison is constant-time
  (`hmac.compare_digest`); a non-ASCII token header is rejected, never crashes.
- Error routing in `agent.log`: connection-level hiccups (client disconnect,
  idle-socket timeout) get one line; genuine handler bugs get the full
  traceback there — stderr is a null device under pythonw, so nothing useful
  ever lands there.
- `config.json` preservation: if the file exists but is unreadable/corrupt, the
  agent runs on defaults with an in-memory token and NEVER overwrites the file
  (it may hold the token the app stores). Fix the file and restart for a
  stable token. A brand-new file is written with a generated token (chmod 600).
- Run as the normal user (no elevation needed for stats; kill/power work for
  the user's own processes; killing other users' / system processes will fail).

## App-side integration (Mac track)
- Implement `MonitorServicing` over this protocol ( URLSession or Network.framework ),
  map JSON → Swift models (keys already match; handle nullables per above).
- Add a connection settings screen (host, port, token, test-connection button);
  `ConnectionState` maps: demo (no config) / connected (2xx) / disconnected (errors).
- Simulator reaches the Windows machine by its LAN IP directly (same subnet).