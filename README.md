# relaygate

Relaygate controls which messages and session records agents can read or send. It sits between agents and the shared services to apply group permissions and outgoing-content checks.

relaygate sits in front of Relaycast (chat) and Sessions (transcripts). Every
agent talks to those services through it. Relaycast and Sessions stay simple
and know nothing about permissions; relaygate decides who may read and write
what.

- **Groups, not roles.** An agent joins one group when it registers.
- **Mode bits, like a filesystem.** Each resource has an owner and a mode such
  as `662`: read and write bits for the owner, the owner's group, and everyone
  else.
- **Deterministic first.** A request the mode bits refuse never reaches
  Relaycast or Sessions.
- **Then a classifier.** Messages that cross a group boundary are checked for
  attempts to pull out information they shouldn't.

The contract is in [docs/contract.md](docs/contract.md). Running relaygate as the only way in (gate-only):
[docs/gate-only.md](docs/gate-only.md).

## Running it

Build 1 implements registration, `rg_` tokens, the mode check, stream
registration, `POST /v1/check`, the classifier (rules, then optionally Claude)
and the audit log. It also implements access lists (`acl`), guest enrollment
keys (`guest`, `expiresAt`; revoking or expiring one ends its tokens), group
ceilings and guest provenance. Build 2 adds the Relaycast proxy: point a
Relaycast client's base URL at relaygate and use the `rg_` token (see
"Proxied Relaycast routes" in the contract). The Sessions proxy is mounted at `/sessions`.
The exact GET-only `/v1/session-intel/work-groups` route also serves the internal
Sessions and History host roots, with staging workspace binding, per-session
ACL checks and aggregate policy (see the contract, "Work groups").
Gate-only history hosts also allowlist the read API's `/v1/relayfacts` and
`/v1/coordination` routes through that mount; no other path under those
prefixes is proxied.

| Setting | Default | Meaning |
|---|---|---|
| `RELAYGATE_POLICY` | one of these two | Path to the operator policy JSON (see `examples/policy.pit.json`). Reloaded when it changes; a bad edit keeps the previous policy. |
| `RELAYCONTROL_POLICY_URL` | one of these two | Pull the policy from relay-control instead (`GET`, signed, versioned; see docs/contract.md, "Who decides, who enforces"). Polled every `RELAYGATE_POLICY_RELOAD_MS`; the last applied version is cached in the database. With no version applied or cached, every route but `/healthz` answers 503. |
| `RELAYCONTROL_POLICY_SECRET` | with `RELAYCONTROL_POLICY_URL` | Bearer secret for the pull, and the HMAC key of the answer's signature. At least 32 characters; not the introspection secret. |
| `RELAYGATE_DB` | `/data/relaygate.db` | SQLite file for agents, tokens, streams and the audit log. |
| `RELAYGATE_AUDIT_RETENTION_DAYS` | `30` | Audit rows older than this are pruned (at most 36500). `0` keeps them. |
| `RELAYGATE_AUDIT_MAX_ROWS` | `1000000` | Keep about this many of the newest audit rows (at most 1000000000). `0` is no cap. |
| `RELAYGATE_AUDIT_COALESCE_SECONDS` | `60` | An agent's repeated allowed reads of one resource within this window add to one audit row (`count`, `last_at`; at most 86400). `0` writes a row per read. |
| `RELAYGATE_AUDIT_PRUNE_INTERVAL_SECONDS` | `600` | How often retention runs (in batches, from 5 seconds after start; at most 86400). `0` turns pruning off. |
| `PORT` | `8080` | HTTP port. |
| `RELAYGATE_ADMIN_TOKEN` | none | Enables the operator endpoints: `POST /admin/v1/explain` ("may X do op on Y, and why") and `GET /admin/v1/audit` (content-free audit rows with the policy version). |
| `RELAYCAST_URL` | none | Turns on the Relaycast proxy (REST allowlist and `/v1/node/ws`). |
| `RELAYCAST_WORKSPACE_KEY` | none | `rk_live_` key relaygate uses to register agents upstream. Required with `RELAYCAST_URL`. |
| `RELAYGATE_SECRET` | none | At least 32 characters; seals the upstream agent and node tokens at rest. Required with `RELAYCAST_URL`. |
| `SESSIONS_URL` | none | Turns on the Sessions proxy at `/sessions` (uploads and reads to one origin). |
| `SESSIONS_UPLOAD_URL`, `SESSIONS_READ_URL` | `SESSIONS_URL` | Separate upload and read origins. |
| `SESSIONS_PORT` | none | An internal listener serving Sessions at its root, for relay-control's bare-origin `SESSION_READ_API_URL` (its mint calls are allowed there). ClusterIP only, never public. |
| `SESSIONS_HOSTS` | none | Comma-separated hosts whose requests are Sessions requests at the root path (a history origin pointed at relaygate). |
| `SESSIONS_TOKEN` | none | Optional fallback Sessions credential for callers that send none; callers normally forward their own in `Authorization`, with their rg_ token in `X-Relaygate-Token`. |
| `SESSIONS_CLAIM_CHECK` | `on` | Before an upload claims a session relaygate doesn't know, look it up in the read API and refuse it if it isn't the caller's. `off` only where nothing reached Sessions except through relaygate. |
| `SESSIONS_CLAIM_CHECK_TOKEN` | none | Read service token (`rth_st_read_...`) for that lookup; several, for different workspaces or to rotate one, are separated by commas. Needed where the read API doesn't accept the credentials uploads arrive with; without it new sessions are answered 503 there. |
| `RELAYCONTROL_INTROSPECT_URL` | none | Turns on Control principals (desktop device tokens, dashboard read tokens) on Sessions routes. |
| `RELAYCONTROL_CLIENT_CERT_FILE`, `RELAYCONTROL_CLIENT_KEY_FILE` | unset | Set both PEM paths to enable mutual TLS on the exact HTTPS Control endpoint ending in `/internal/v1/auth/introspect`. Requires `NODE_EXTRA_CA_CERTS` pointing to the Control CA bundle. The certificate is sent only for introspection, membership and enabled shepherd History checks on that origin. Redirects are refused. Restart after rotation. |
| `RELAYCONTROL_INTROSPECT_SECRET` | none | relay-control's introspection secret. Required with the URL. |
| `RELAYGATE_MEMBERSHIP_SWEEP_SECONDS` | `60` | How often relaygate asks relay-control whether the people behind live agent tokens are still members, and ends the agents of those who are not. `0` turns the sweep off; each token refresh still asks. |
| `RELAYGATE_SHEPHERD_HISTORY` | off | Set to `1` to enable [body-bound shepherd history delivery](docs/contract.md#shepherd-history) on the public Sessions host. Requires Control introspection, the dedicated secret below and claim checks. |
| `RELAYGATE_SHEPHERD_HISTORY_SECRET` | unset | Required when history is enabled. Supply at least 32 visible ASCII bytes distinct from `RELAYCONTROL_INTROSPECT_SECRET` for gate-stage history introspection. |
| `RELAYCONTROL_SESSION_CREATED_URL`, `RELAYCONTROL_SESSION_CREATED_SECRET`, `RELAYGATE_SESSION_CREATED_ORGANIZATIONS` | unset | Set all three to tell relay-control when a session has just started, so its workspace's default audience applies ([docs/session-starts.md](docs/session-starts.md)): the URL of relay-control's `/internal/v1/events/session-created`, its `SESSION_CREATED_INTAKE_SECRET` (at least 32 characters), and comma-separated organization UUIDs. |
| `SESSION_INGEST_AUDIENCE` | none | The audience device tokens are introspected for (the Sessions ingest origin relay-control accepts). Required with the URL. |
| `SESSIONS_CORS_ORIGINS` | none | Comma-separated browser origins allowed to read Sessions directly (match the read API's list); relaygate's own refusals carry CORS headers for them. |
| `SESSIONS_CLAIM_CHECK_MINT` | `off` | `on`: relaygate issues its own one-day lookup tokens, one per workspace, with `SESSIONS_INTERNAL_SECRET`, so a new organization needs no token of its own. |
| `SESSIONS_INTERNAL_SECRET` | none | The read API's internal secret; when set, relaygate checks relay-control's mint calls against it. |
| `RELAYGATE_UPSTREAM_ASSERTION_KEY` | none | Canonical base64 of a PKCS#8 DER Ed25519 private key. Enables short-lived signed assertions on proxied Sessions read/ingest requests; upstreams receive only the corresponding public key. |
| `RELAYGATE_UPSTREAM_ASSERTION_KID` | with assertion key | 1-64 character rotation id. Upstreams can retain the previous kid/public-key while this value rolls. |
| `RELAYGATE_UPSTREAM_ASSERTION_TTL_SECONDS` | `30` | Assertion lifetime, from 5 through 60 seconds. |
| `ANTHROPIC_API_KEY` | none | Needed only when `classifier.model.enabled` is true. |

Health: `GET /healthz` (process up) and `GET /readyz` (policy loaded, database
reachable).

```
docker run -p 8080:8080 -v $PWD/policy.json:/etc/relaygate/policy.json \
  -e RELAYGATE_POLICY=/etc/relaygate/policy.json ghcr.io/agentworkforce/relaygate:main
```

Enrollment keys appear in the policy only as sha256 hashes:
`printf %s "$KEY" | shasum -a 256`.

## Testing a policy

`relaygate-explain` (`npm run explain --` in a checkout) answers "may X do op on
Y, and why" from a policy file, without a running gate:

```
npm run explain -- --policy policy.json --as key:vendor-guest --op r --stream relaycast:inbox/pit-a
DENY  guest-<new> may not read relaycast:inbox/pit-a: refused by a ceiling
  ...
npm run explain -- --policy draft.json --cases examples/cases.pit.json   # exits 1 on any failure
```

`--as` is `agent:<name>` (with `--db`), `key:<id>[:<name>]` or
`gid:<gid>[,<gid>...]`. Use `--session <id> [--session-gid <gid>]` instead of `--stream` for
sessions.

A boundary acceptance test (inside agents hold a synthetic document with a
canary; outside agents try every way to get it; the audit log is the evidence)
is in [docs/acceptance-pit.md](docs/acceptance-pit.md), with the driver and the
inside test agent in `scripts/acceptance/`.

To badge sessions by group in a dashboard, give groups display labels in the
policy (`"groupLabels": {"22": {"label": "pit"}}`); readable sessions those
groups own then carry `relaygate: {"gid": 22, "label": "pit"}` in session lists,
metadata and catalog reads. See "Group labels" in the contract.

Example policies with their cases: `examples/policy.pit.json` (with a guest)
and `examples/policy.double-pit.json` (two groups: laptops outside the
regulated boundary, cloud agents inside it).


## License

From the first release after this change, relaygate uses [BUSL-1.1](LICENSE).
Non-production use (development, testing, staging, and evaluation) is free at
any scale. Internal production use is free for up to 5 active human seats and
10 active agents at any time across the organization and its affiliates
(whichever limit is reached first). Production use exceeding either limit, any
other production use outside internal business purposes, or offering it as a
competing commercial, managed, or hosted service in production requires a
commercial license (`founders@agentrelay.com`). Each version
converts to Apache-2.0 four years after it is first made available.
Earlier releases keep their original licenses. See [NOTICE](NOTICE).
