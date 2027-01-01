# Authentication

Who proves what to whom in CoreGauge: the LAN token, the relay handshake, and
pairing. This file is the auth story only — endpoints, payloads and key sets
live in [PROTOCOL.md](PROTOCOL.md).

Two planes, one agent:

- **LAN** — a phone on the same network talks to the agent directly.
- **Relay** — the agent dials out to `relay.coregauge.app` and the phone
  reaches it through the tunnel from anywhere.

The agent is a dumb pipe on both planes: it enforces its own token auth and
its kill/power guards, and nothing else. Everything above the pipe
(entitlement, plan limits) is enforced server-side at the relay.

## LAN: X-Pulse-Token

Every agent endpoint except `GET /health`, the browser page (`GET /`), and the
LAN-only pairing probe/redemption routes (`GET /pair/discover`, `POST /pair`)
requires the header `X-Pulse-Token: <token>`, compared in constant time; wrong
or missing → 401 plus an `AUDIT 401` line in `agent.log` with the client IP.
Two kinds of token are accepted wherever `X-Pulse-Token` is required:

- **Master token** — generated on first run (uuid4 hex), stored in `config.json`
  (chmod 600) and never logged.
- **Per-device scoped tokens** — 64-hex random tokens minted via
  [LAN PIN pairing](#lan-pin-pairing); only their SHA-256 hashes live in
  `paired_devices.json` (chmod 600, git-ignored), so individual devices can be
  revoked without rotating the master token.

Kill/power gating (`enableKill`, `enablePower`, the system denylist, power
delay) is enforced by the agent on every call — LAN or relay.

## LAN PIN pairing

A client on the same LAN can pair without copying the master token: start a
120 s one-shot 4-digit PIN locally (`python3 agent.py --pair` or loopback-only
`POST /pair/start` with `X-Pulse-Token`), then have the client redeem it via
`POST /pair` for its own scoped `X-Pulse-Token` (and, when relay is registered,
an inline relay `deviceToken`). Pairing is strictly LAN-only (relay-tunneled
`/pair*` requests get 403), rate-limited (5 wrong guesses clear the PIN and
trigger a 60 s cooldown), and the PIN is never exposed in `/pair/discover`,
mDNS, or logs. Full wire contract, check order, error shapes, and
`paired_devices.json` schema: [PROTOCOL.md — PIN pairing](PROTOCOL.md#pin-pairing).

## LAN: the browser page's view-only key

`GET /` is a page that shows this PC's readings in a browser. Its link carries a
separate random key (22 characters, `view_key.json`) that the page
sends as `X-CoreGauge-View-Key`. The agent accepts it for `GET /snapshot` and
`GET /history` and nothing else, and the relay tunnel doesn't pass it on. So
someone with the link can see the readings and program names from the same
network, and can't end a program or shut the PC down.

The key is made the first time someone asks for a link in the app. Making a new
link replaces it, and every older link stops working. `webViewer: false` in
`config.json` turns the page and the key off.

## Agent registration (agentId + agentSecret)

On the first relay connect the agent POSTs `/agent/register` with its
`agent_id.json` id. The relay answers **once** with an `agentSecret`; the
agent stores it in `relay_secret.json` (chmod 600, git-ignored, never
logged) and the relay keeps only its SHA-256 hash. If the local secret is
lost while the id is already registered, the relay answers 409 and an
operator must reset it — LAN keeps working regardless.

## Device tokens: `--relay-pair`

`python3 agent.py --relay-pair` authorizes with the agent secret and asks
the relay to mint a `deviceToken` (256-bit random; the relay stores only its
SHA-256 hash; revocable). The agent prints a 4-digit code plus the pairing
link and QR — terminal only, never `agent.log`:

    coregauge://pair?relay=…&agentId=***&deviceToken=***&token=***&name=…&code=…&host=…&port=…

- `deviceToken` — what the phone presents to the relay for API access.
- `token` — the agent's LAN `X-Pulse-Token`, so the app can also go direct.
- `host` / `port` — the agent's LAN address, so the phone can prefill
  direct-LAN pairing from the QR alone.
- `code` — the 4-digit code the user matches in the app while pairing.

`code=` has two meanings. In a LAN link (no `relay=`/`deviceToken=`) it is
the deterministic hash of `host:port:token` and clients reject a mismatch.
In a relay link (both `relay=` and `deviceToken=` present) clients skip the
hash check and just show it for matching (`--relay-pair` puts a random PIN
there).

## Premium without re-pairing

The goal: pair once (free, LAN), try it, buy Premium, and the relay just
works away from home. Two paths make the phone relay-ready with no extra
setup:

- The desktop app's QR stays LAN-only on purpose: right after pairing,
  while on the LAN, the phone calls `POST /relay/device-token` with its
  `X-Pulse-Token` and stores the returned relay fields. Each phone gets its
  own device token, so entitlement (keyed per token at the relay) is never
  shared between two phones that scanned the same QR, and showing the QR
  mints nothing. Phones that paired before this existed pick it up the same
  way. LAN-only: refused (403) when it arrives through the tunnel.

Unlock and expiry need nothing from the PC: the phone posts its receipt to
the relay (`POST /device/entitlement`), the relay opens its 402 gate for that
device token, and the mark lapses on its own (≤ 72 h) once the subscription
stops renewing. The agent's tunnel stays up the whole time. The relay also
pushes the PC an `entitlement` frame on every change, so the desktop app's
header badge flips between Free and Premium on its own (display only).

**The link and QR are secrets** — they carry the LAN token and the device
token. Treat them like passwords.

## Relay connect

The agent holds a WebSocket tunnel to `wss://<relayUrl>/agent/connect` with
headers `X-Agent-Id: <agent_id.json id>` and
`Authorization: Bearer *** The relay verifies the secret (SHA-256,
constant-time) before bridging anything.

Phone → relay → agent requests arrive as JSON frames the agent replays
against its **own** HTTP server over loopback. The relay forwards only
`X-Pulse-Token`, `Content-Type` and `Accept`, so the agent's LAN auth,
denylist and gating apply unchanged (details: PROTOCOL.md → "Relay
transport").

## Premium entitlement (server-side)

Plan gating is enforced **at the relay, never in the agent**: an unentitled
device token is refused with `402 relay subscription required` (the
`RELAY_SUBSCRIPTION_PRODUCTS` env configures the subscription products on the
relay side). Billing is currently a permissive stub (free during testing),
but the enforcement point is the relay — flipping `relayEnabled` on or off in
an agent config never changes what anyone is entitled to.