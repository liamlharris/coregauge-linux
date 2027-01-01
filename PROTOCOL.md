# CoreGauge Agent — HTTP Protocol v1

The agent is a small Python service running on the user's Windows PC. It exposes
live system stats and process/power control over LAN HTTP. The CoreGauge iPhone/Mac app consumes it through a `MonitorServicing`-conforming
network client.

- **Base URL**: `http://<host-lan-ip>:8770` (e.g. `192.168.1.100`; port from `config.json`)
- **Auth**: every endpoint EXCEPT `GET /health`, `GET /pair/discover`, and
  `POST /pair` requires header `X-Pulse-Token: <token>`. The master token lives
  in `config.json` (generated on first run); per-device scoped tokens minted via
  [PIN pairing](#pin-pairing) live as SHA-256 hashes in `paired_devices.json`
  and are accepted wherever the master token is. Never commit either file. Two
  exceptions belong to the [browser page](#browser-page-get-): `GET /` itself,
  and a view-only key that opens `GET /snapshot` and `GET /history`.
- **Errors**: non-2xx responses carry `{"error": "<message>"}` (all `/pair*`
  routes additionally carry `"ok": false` — `{"ok": false, "error": "<message>"}`,
  plus integer `remainingAttempts` or `retryAfter` where specified in
  [PIN pairing](#pin-pairing)). Codes:
  400 bad input (malformed or non-object JSON body, invalid fields, unsupported
  `Transfer-Encoding`, unparseable or ambiguous `Content-Length`), 401 unauthorized, 403 denied by policy, 404 unknown
  process/route, 408 request body stalled mid-upload (connection closed),
  413 request body over 64 KB (connection closed), 429 pairing rate-limit /
  cooldown, 500 the OS power command
  could not run, 503 not ready. POST bodies must be JSON objects; arrays,
  scalars and malformed JSON all get a uniform 400 (checked after auth on
  protected routes, before routing — no route info leaks; on `/pair` and
  `/pair/start`, checked before route logic). An empty body means `{}`. Methods other than GET/POST get the stdlib 501 with an HTML body — the JSON error shape above covers GET/POST routes only (the app never sends other methods). That 501 always carries `Connection: close` and the server closes the connection even when the request announced a body (Content-Length or Transfer-Encoding) or pipelined a follow-up: the leftover bytes are never parsed as the next request — the no-desync rule below holds for EVERY verb (pinned by `test_verb_framing.py`). Unauthenticated requests to unknown paths answer 401, not 404 (route existence never leaks to unauthenticated clients; pinned by test_adversarial3.py). Request lines over 64 KB get the stdlib 414; an HTTP/0.9 `GET` (no version line) gets a body-only answer with the connection closed.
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
  last `liveWindowSeconds` (config, default 10 s). `/health` and `/pair/discover`
  pings do NOT count
  (monitoring loops and LAN sweeps must not keep the agent live). While active, the sampler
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
- When called with a scoped paired-device token (rather than the master
  `config.json` token), the minted `deviceTokenId` is also appended to that
  device's `relayDeviceTokenIds` list in `paired_devices.json` so revoking the
  device via `POST /pair/revoke` also revokes its relay token.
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

## PIN pairing

Additive to v1 (existing `config.json` master tokens and `coregauge://pair?...`
QR links stay 100% compatible, and the relay requires no changes). Lets a client
on the same LAN pair with a short-lived 4-digit one-shot PIN and receive its own
revocable `X-Pulse-Token`.

### Common rules

- **Framing & error envelope**: inherits v1 framing (30 s socket timeout;
  non-`identity` `Transfer-Encoding` → `400 {"ok": false, "error": "transfer-encoding not supported"}`
  + close; unparseable/ambiguous `Content-Length` → `400 {"ok": false, "error": "invalid content-length"}`
  + close; `POST` body > 64 KB → `413 {"ok": false, "error": "body too large"}`
  + close; stalled/truncated `POST` body → `408 {"ok": false, "error": "request timeout"}`
  + close; empty `POST` body means `{}`; bad JSON → `400 {"ok": false, "error": "malformed JSON"}`;
  valid non-object JSON → `400 {"ok": false, "error": "body must be a JSON object"}`).
  Every error response on `/pair`, `/pair/start`, `/pair/discover`,
  `/pair/revoke`, and any unknown `/pair/*` path carries `"ok": false`
  (`{"ok": false, "error": "<message>"}`), with extra integer fields only where
  documented below (`remainingAttempts`, `retryAfter`).
- **Relay 403 guard**: all pairing endpoints are strictly LAN-only. Any
  request arriving over the relay tunnel (carrying the internal
  `X-CoreGauge-Via-Relay` header injected by the agent's relay dispatcher) is
  rejected with `403 {"ok": false, "error": "pairing is LAN-only"}`, checked
  immediately after framing/JSON checks and before route-specific checks.
- **Never expose the PIN**: the active 4-digit PIN MUST NEVER appear in
  `GET /pair/discover`, mDNS TXT records, `agent.log`, or stdout audit lines.
  It is returned only in the `200` body of loopback `POST /pair/start` (and
  shown directly to the local user).
- **Client targeting**: clients MUST validate that the target is a LAN host
  (RFC 1918, loopback, `.local`, CGNAT `100.64/10`, IPv6 link-local/ULA) and
  MUST NEVER broadcast `POST /pair` or auto-match by code — send `POST /pair`
  only to a host explicitly chosen by the user.

### GET /pair/discover  (no auth, LAN only)

Unauthenticated probe used by `/24` LAN sweeps and mDNS enrichment to detect
pairing-capable hosts and whether a PIN session is currently active.

- **Check order**:
  1. Framing checks (`Transfer-Encoding` → `400`, `Content-Length` → `400`;
     non-zero `Content-Length` closes the connection).
  2. Relay guard (`X-CoreGauge-Via-Relay`) → `403 {"ok": false, "error": "pairing is LAN-only"}`.
  3. Return `200`:
     ```json
     {
       "ok": true,
       "version": 1,
       "pcName": "DESKTOP-XXXX",
       "agentId": "3f2b9c7e-... (uuid4)",
       "pairing": true,
       "expiresIn": 114,
       "pairNonce": "0123456789abcdef0123456789abcdef"
     }
     ```
- `pairing` is `true` only while an active, unconsumed, unexpired, unlocked PIN
  session exists; `expiresIn` is `ceil(remaining monotonic seconds)` clamped to
  `1..120`, or `0` when `pairing` is `false`.
- `pairNonce` is a fresh 16-byte CSPRNG value encoded as 32 lowercase hex
  characters generated on each `POST /pair/start`. It is included **only** while
  `pairing` is `true`, and omitted when `pairing` is `false` (cleared on expiry,
  consumption, or lockout).
- **Never exposes the PIN**: `code` is never present in this response.
- **Idle discipline**: does NOT call `noteClient` / `note_activity()`, so LAN
  sweeps keep the idle sampler at its 60 s cadence (same rule as `GET /health`).
- **Legacy fallback**: older v1 agents check `X-Pulse-Token` before routing
  unknown paths (answering `401`) or return `404`. Clients MUST fall back to
  `GET /health` whenever `GET /pair/discover` returns `401` or `404`, treating
  the host as reachable with `pairing: false`.

### POST /pair/start  (X-Pulse-Token auth, loopback only)

Starts or rotates a 120 s one-shot 4-digit PIN session inside the running agent,
for local GUIs or `python3 agent.py --pair`.

- **Request body**: `{}` or empty body (must be a JSON object).
- **Check order**:
  1. Framing + JSON object checks (`400`/`413`/`408`).
  2. Relay guard (`X-CoreGauge-Via-Relay`) → `403 {"ok": false, "error": "pairing is LAN-only"}`.
  3. Loopback peer check — peer IP must be `127.0.0.1`, `::1`, or
     `::ffff:127.0.0.1`, else `403 {"ok": false, "error": "loopback only"}`.
  4. `X-Pulse-Token` check — master token or any non-revoked scoped token
     (the browser view-only key is refused), else `401 {"ok": false, "error": "unauthorized"}`
     (plus `AUDIT 401`).
  5. Generate a uniform CSPRNG 4-digit ASCII PIN (`0000`–`9999`), replace any
     existing session with `expiresAt = monotonic_now + 120`, reset
     `failedAttempts = 0` and clear any active lockout cooldown, audit-log
     `AUDIT PAIR START from <ip> (expiresIn=120s)` (never the PIN), and return
     `200`:
     ```json
     {"ok": true, "code": "0482", "expiresIn": 120}
     ```
     (`503 {"ok": false, "error": "pairing session unavailable"}` if the session
     object is uninitialized.)
- **CLI**: `python3 agent.py --pair` reads `config.json`, POSTs `{}` to loopback
  `/pair/start` with the master token, and prints the 4-digit PIN and 120 s
  expiry to the terminal (never `agent.log`).

### POST /pair/revoke  (X-Pulse-Token auth, loopback only)

Revokes a paired device by its `clientId` inside the running agent so the
revoked token stops being accepted immediately (without a file-write race
against the agent's own `paired_devices.json` flushes).

- **Request body**: `{"id": "<clientId>"}` (JSON object with non-empty string
  `id`).
- **Check order**:
  1. Framing + JSON object checks (`400`/`413`/`408`).
  2. Relay guard (`X-CoreGauge-Via-Relay`) → `403 {"ok": false, "error": "pairing is LAN-only"}`.
  3. Loopback peer check — peer IP must be `127.0.0.1`, `::1`, or
     `::ffff:127.0.0.1`, else `403 {"ok": false, "error": "loopback only"}`.
  4. `X-Pulse-Token` check — master token or any non-revoked scoped token
     (the browser view-only key is refused), else `401 {"ok": false, "error": "unauthorized"}`
     (plus `AUDIT 401`).
  5. Validate `id` is a non-empty string, else `400 {"ok": false, "error": "invalid device id"}`.
  6. Remove the entry from `paired_devices` under its lock and flush
     `paired_devices.json` atomically (`0600`). If not found, return
     `404 {"ok": false, "error": "device not found"}`.
  7. Best-effort revoke every relay `deviceTokenId` stored on the removed entry
     via `DELETE /agent/device-tokens/{id}` (~5 s timeout per call; HTTP `200`
     and `404` count as revoked; failures are logged without secrets and never
     block local revocation).
  8. If `view_key.json` exists (`_view_key()` is non-null), rotate the browser
     view key (`make_view_key(renew=True)`) so any previously shared view link
     stops working immediately. If no `view_key.json` exists, it is NOT created.
  9. Audit-log `AUDIT PAIR REVOKE: clientId=<id> relayRevoked=<bool> viewLinkInvalidated=<bool> from <ip>`
     and return `200`:
     ```json
     {"ok": true, "id": "<clientId>", "relayRevoked": true, "viewLinkInvalidated": false}
     ```
     (`503 {"ok": false, "error": "pairing store unavailable"}` if the store is
     uninitialized.) Local GUIs fall back to editing `paired_devices.json`
     directly only when the agent is stopped.

### POST /pair  (no auth, LAN only)

Redeems the active 4-digit PIN via a host-bound PBKDF2-HMAC-SHA256 proof for a
newly minted per-device scoped token. Plaintext `"code"` is never sent on the
wire so a rogue LAN host cannot forward a captured PIN to the real PC.

- **Request body**:
  `{"proof": "<64 lowercase hex>", "nonce": "<32 lowercase hex>", "label": "Liam's iPhone"}`
  - `proof` (required string, `^[0-9a-f]{64}$`):
    `PBKDF2-HMAC-SHA256(password=pin_4_ascii_digits, salt="coregauge-pair-v1|<local_ip>|<port>|<pairNonce>", iterations=100000, dklen=32)`
    encoded as 64 lowercase hex characters. Both client and host normalize
    `<local_ip>` by stripping any brackets, `%zone` suffix, and `::ffff:`
    IPv4-mapped IPv6 prefix, and lowercasing IPv6 literals. The host reads its
    own `(local_ip, port)` from the accepted socket (`getsockname()`), while
    clients resolve hostnames to a concrete LAN IP first and connect to that IP.
    - Canonical test vector: `pin="0482"`, `ip="192.168.1.50"`, `port=8770`,
      `nonce="0123456789abcdef0123456789abcdef"`, `iterations=100000` →
      `proof="5370e76677509f3df70396271b01189999a9fee18c0e10dd6ea07748a04115b0"`.
  - `nonce` (required string, `^[0-9a-f]{32}$`): the `pairNonce` returned by
    `GET /pair/discover` for the active pairing session.
  - `label` (optional string; explicit JSON `null` is treated as omitted):
    control characters (`< 0x20` and `0x7F..0x9F`) are stripped, whitespace is
    trimmed, and the string is clamped to 64 characters; omitted or empty falls
    back to `"Paired Device"`. Any non-string value other than `null` is
    rejected with `400`.
- **Check order** (state transitions run atomically under the pairing session lock):
  1. Framing + JSON object checks (`400`/`413`/`408`).
  2. Relay guard (`X-CoreGauge-Via-Relay`) → `403 {"ok": false, "error": "pairing is LAN-only"}`.
  3. Bare plaintext `"code"` rejection: if `"code"` is present in the JSON
     object, return `400 {"ok": false, "error": "host-bound pairing proof required"}`
     (burns NO attempt and leaks no session/cooldown state).
  4. Input validation (bad `proof` or `nonce` format, or non-string `label`) →
     `400 {"ok": false, "error": "invalid pairing proof format"}` (burns NO
     attempt and leaks no session/cooldown state).
  5. Cooldown check (`monotonic_now < cooldownUntil`) →
     `429 {"ok": false, "error": "too many attempts", "retryAfter": <ceil remaining seconds, 1..60>}`.
  6. Active session check (no active PIN or `monotonic_now >= expiresAt`) →
     clear session and return `403 {"ok": false, "error": "pairing not active"}`.
  7. Nonce match check (constant-time `hmac.compare_digest` against active
     `pairNonce`): mismatch returns `403 {"ok": false, "error": "pairing session changed"}`
     without burning an attempt or clearing the session.
  8. Constant-time 64-byte ASCII comparison (`hmac.compare_digest`) of `proof`
     against the expected PBKDF2-HMAC-SHA256 digest derived from the active PIN,
     active `pairNonce`, and accepted socket's normalized `(local_ip, port)`:
     - **Wrong proof (attempts 1–4)**: increment `failedAttempts`, return
       `401 {"ok": false, "error": "invalid pairing code", "remainingAttempts": <5 - failedAttempts>}`
       (`4`, `3`, `2`, `1` — never `0`).
     - **Wrong proof (5th attempt)**: clear the PIN and `pairNonce`, start a
       60 s cooldown (`cooldownUntil = monotonic_now + 60`), audit-log
       `AUDIT PAIR LOCKOUT from <ip> cooldown=60s` (never the PIN or proof),
       and return `429 {"ok": false, "error": "too many attempts", "retryAfter": 60}`.
     - **Match**: consume the PIN and `pairNonce` immediately (one-shot; any
       subsequent redemption gets `403`), mint a 64-lowercase-hex CSPRNG token
       (32 random bytes) and a lowercase UUIDv4 `clientId`, persist the SHA-256
       hash in `paired_devices.json`, best-effort mint a relay `deviceToken`
       inline when `relayEnabled` is true and the agent is registered (~3 s
       timeout, non-fatal on failure; when minted, record `deviceTokenId` in
       `relayDeviceTokenIds` on the device entry), audit-log
       `AUDIT PAIR ok: clientId=<id> label=<label> from <ip>` (never logging
       the PIN, proof, token, or `deviceToken`), and return `200`:
       ```json
       {
         "ok": true,
         "version": 1,
         "token": "<64 lowercase hex>",
         "clientId": "<lowercase uuid4>",
         "pcName": "DESKTOP-XXXX",
         "agentId": "3f2b9c7e-... (uuid4)",
         "relayUrl": "https://relay.coregauge.app",
         "deviceToken": "<64 hex>"
       }
       ```
       `relayUrl` and `deviceToken` are included together only when the inline
       relay mint succeeded, and omitted together otherwise (helper-only
       `deviceTokenId` is not forwarded). (`503 {"ok": false, "error": "pairing store unavailable"}`
       if the store is uninitialized.)

### Rate-limit rules

- Validly formatted wrong proofs with a matching active `nonce` count toward a
  5-attempt budget for the active session: attempts 1–4 answer `401` with
  `remainingAttempts` `4`, `3`, `2`, `1`.
- The 5th wrong attempt clears the active PIN and `pairNonce` immediately and
  starts a 60 s lockout cooldown (`429` with `retryAfter: 60`).
- During cooldown, `GET /pair/discover` reports `pairing: false, expiresIn: 0`
  (omitting `pairNonce`), and validly formatted `POST /pair` calls answer `429`
  with `retryAfter` (preceding the `403` inactive check).
- After cooldown expires, the PIN remains cleared (`403 "pairing not active"`)
  until a new session is started.
- Malformed requests (bare `"code"`, bad `proof`/`nonce` shape, non-string
  `label`, bad JSON) return `400` and never burn an attempt; stale/mismatched
  `nonce` returns `403 "pairing session changed"` and never burns an attempt.
- Calling loopback `POST /pair/start` replaces the PIN and `pairNonce` and
  resets both `failedAttempts` and any active cooldown.

### Scoped tokens (`paired_devices.json`)

- **Location & permissions**: `paired_devices.json` next to `agent.py`
  (`~/.local/share/pulse-agent/paired_devices.json` when installed), file mode
  `0600`, git-ignored, written atomically via a `0600` temp file + `fsync` +
  `os.replace`.
- **Hash-only schema**: plaintext tokens are NEVER stored on disk — only the
  lowercase hex `SHA-256` digest of the UTF-8 token string (plus optional
  `relayDeviceTokenIds` list of positive integers recorded when relay device
  tokens are minted for that device):
  ```json
  {
    "version": 1,
    "devices": [
      {
        "id": "<lowercase uuid4 clientId>",
        "label": "Liam's iPhone",
        "tokenSha256": "<64 lowercase hex>",
        "createdAt": "2026-12-31T20:00:00Z",
        "lastUsedAt": "2026-12-31T20:05:00Z",
        "ip": "192.168.1.45",
        "relayDeviceTokenIds": [7]
      }
    ]
  }
  ```
- **Preservation**: if an existing `paired_devices.json` is unreadable or
  corrupt, the agent logs the error and leaves the file untouched (never
  overwrites or deletes it).
- **Auth acceptance**: any non-revoked scoped token presented in `X-Pulse-Token`
  is accepted wherever the master `config.json` token is accepted (`/snapshot`,
  `/history`, `/processes/kill`, `/power`, `/relay/device-token`, `/view-link`,
  and loopback `/pair/start` and `/pair/revoke`). The agent hashes the presented token and compares
  the digest in constant time (`hmac.compare_digest`) across all entries with no
  early exit; non-ASCII or malformed header values return `401` and never crash.
- **Usage updates**: `lastUsedAt` and `ip` update in memory on match (relay
  loopback frames do not overwrite the stored LAN `ip`) and flush to disk at
  most once every 60 s (plus immediately on add, revoke, or clean shutdown) so
  1 Hz polling does not churn the disk.

Pinned by `test_pairing_store.py`, `test_pairing_session.py`,
`test_pairing.py`, and `test_pair_client.py`.

## LAN discovery (mDNS)
Optional (`discoveryEnabled`, default on). The agent answers DNS-SD queries for
`_coregauge._tcp.local` on UDP 5353 of every LAN interface: PTR to
`<PC name>._coregauge._tcp.local`, SRV with the HTTP port, an empty TXT, and A
with that interface's own address. The SRV host is `coregauge-<agentId prefix>.local`,
so it never clashes with the system's own `.local` name. If two PCs share a name, the id prefix is added:
`PC (3f2b)`. Only senders on the same subnet are answered. Nothing beyond the
name, address and port is announced (the PIN pairing code MUST NEVER appear in
mDNS TXT); the token is still needed for every
endpoint except `/health`, `/pair/discover`, and `/pair`. Pinned by `test_discovery.py`.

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
set or clear it) so LAN-only routes such as `/relay/device-token`, `/view-link`,
and `/pair*` can refuse tunnel traffic. Per-request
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