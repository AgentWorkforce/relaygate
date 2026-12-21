# A deny-only writer for session access recovery

Status: design only. Nothing here is implemented. This is relaygate
prerequisite 3 of relay-control #546 (`docs/proposals/session-created-v1-control.md`,
"Relaygate changes this needs"). It builds on the fence and private marker of
prerequisite 1 ([session-access-fence.md](session-access-fence.md)).
Default-audience wiring stays off, and new sessions stay private, until all
four prerequisites and the #546 race tests are reviewed and pass.

## The problem

Control's recovery finishes access work that a person started when the
person's credential is gone: after a crash, a lost response or an expired
token. Recovery never stores or replays a user token. It needs its own
credential that can:

- make a session's access narrower, at whatever version it is at;
- write a same-policy fence, so a pending version-0 default can't land;
- write private for an erase (the `revoke` obligation);
- read the current policy and its history, to prove what it wrote.

It must never grant. If a recovery replay is wrong, the worst case is that a
session is more private than intended.

Nothing in relaygate fits today:

- A **narrower** (`sessionAccessNarrowers`) must be a person acting through
  their own browser or device sign-in, and can't read history.
- **`sessionAccessAdmins`** can widen, regroup and relabel. A service
  credential there would be a standing grant authority.
- A service read token mapped through `controlPrincipals` would get every
  read its gid has on every Sessions route.

## Proposal

A dedicated service principal with its own secret, served on dedicated
routes that only the internal listener can reach. It can do exactly the four
things above and nothing else. Prerequisite 4
([session-access-erase.md](session-access-erase.md)) adds a fifth: writing an
erase tombstone for a session relaygate hasn't seen, which also only denies.

### Credential

- **`RELAYGATE_SESSION_RECOVERY_SECRET`:** at least 32 characters. When it's
  unset, the routes answer 404 `relaygate_route_not_proxied`, never
  `missing`, so Control can't mistake "feature off" for "no such session". relaygate refuses to start if it equals any
  other secret it holds:
  - `SESSIONS_INTERNAL_SECRET`, `RELAYGATE_ADMIN_TOKEN` and `RELAYGATE_SECRET`;
  - `SESSIONS_TOKEN` and each `SESSIONS_CLAIM_CHECK_TOKEN`;
  - the introspection and policy secrets;
  - the defaults writer's secret from prerequisite 2.

  `RELAYGATE_SESSION_RECOVERY_SECRET_PREVIOUS` (see Rotation) is held to the
  same rule.
- **Comparison** is constant-time (`timingSafeEqual` over equal-length
  digests).
- **Rotation:** `RELAYGATE_SESSION_RECOVERY_SECRET_PREVIOUS` is accepted
  alongside the current secret for an overlap window. Environment variables
  are read at startup, so rotation means:
  1. Restart relaygate with the new secret, and the old one as previous.
  2. Switch Control to the new secret.
  3. Restart relaygate without the previous secret.
- **Blast radius:** the caller names the workspace. Anyone holding the secret
  can narrow any session in any workspace, and read every session's access
  history, which includes Control user ids and reasons. It can't grant or
  read content. Control keeps the secret in the recovery worker only.

### Reachable only on the internal listener

The directory routes' guard isn't enough. It refuses only requests marked
`x-relaygate-host-mounted`, which `routeSessionsHosts` sets for public
Sessions hosts. The main `PORT` listener still serves `/sessions/internal/*`
for any other host, and authentication skips those paths (`src/app.ts`,
`authenticate`). Today that leaves the directory routes reachable on the main
listener, behind only `SESSIONS_INTERNAL_SECRET`.

These routes use a positive marker instead:

1. `sessionsAtRoot` (the `SESSIONS_PORT` listener) strips any client copy of
   `x-relaygate-internal-listener`, then sets it.
2. The main listener gets a fetch wrapper that always strips it, whether or
   not `SESSIONS_HOSTS` is set. Today `src/main.ts` wraps `app.fetch` only
   when hosts are configured, so that wrapper is new.
3. The new routes answer 404 `relaygate_route_not_proxied` without it,
   before they look at the secret.

Moving the directory routes onto the same marker is a separate fix. It's
pre-existing and out of scope here.

### Identity

- relaygate creates the agent `svc:session-recovery`, with key id `service`,
  on first use. Its `gid` is 999999 (`agents.gid` is `NOT NULL`). That's
  below `DIRECTORY_GID_FLOOR` (1,000,000), which directory allocation counts
  up from, and policy validation refuses a group with it. No route authorizes
  by this agent's groups.
- The `svc:` prefix is reserved everywhere `ctl:` is: registration,
  enrollment name prefixes, and `personNames.prefix`. The enrollment key id
  `service` is reserved too.
- Following `ensureControlAgent`'s pattern, an existing `svc:` agent whose
  key id isn't `service` is an error. The migration that adds the
  reservation refuses to complete if such an agent exists, and the first-use
  lookup throws rather than adopt one.
- `agentInbox` excludes key id `service` as well as `control`, so the agent
  has no inbox.
- The routes set the request's agent to `svc:session-recovery` before
  calling `audit()`. History and the operator audit log name it, which tells
  it apart from people and from the defaults writer.
- No other route accepts the secret. The agent can't read events, turns,
  summaries or lists.

### Routes

```http
GET  /sessions/internal/v1/session-access/<id>?workspace=<w>
GET  /sessions/internal/v1/session-access/<id>/history?workspace=<w>&after=<seq>&limit=<n>
POST /sessions/internal/v1/session-access/<id>/narrow
Authorization: Bearer <RELAYGATE_SESSION_RECOVERY_SECRET>
```

- The GET card has the same shape and meaning as `GET .../access`. It's the
  read-back for proofs.
- History has the same rows as `GET .../access/history`. `publicSessionAccess`
  carries the `private` column, so a history `after` row tells a private
  marker apart from a reset marker.
- `POST .../narrow` takes either a narrowing:

  ```json
  {"workspaceId": "<w>", "expectedVersion": 4, "reason": "<opaque>", "mode": "600", "acl": [], "users": []}
  ```

  or a fence:

  ```json
  {"workspaceId": "<w>", "expectedVersion": 4, "reason": "<opaque>", "fence": true}
  ```

  `workspaceId`, `expectedVersion` and `reason` are required. In a
  narrowing, an omitted `mode`, `acl` or `users` keeps its current value.
  A body with `fence: true` plus an access field gets a 400, and so does a
  body naming `gid` or `label`. ACL entries the session already has are
  accepted even when their gid has since left `policy.groups`. The PATCH
  route's "unknown gid" check doesn't apply, because nothing is being added.

The caller is a trusted service, so refusals name their cause. That way a
stuck obligation is diagnosable rather than an endless 404:

| Answer | Meaning |
| --- | --- |
| 404 `missing` | relaygate has no such session |
| 404 `other_workspace` | The session is bound to, or claimed only in, other workspaces |
| 409 `unscoped` | It's unbound and has no claim, or is claimed in several workspaces including `w` |
| 403 `not_a_subset` | The write would grant something |
| 409 `currentVersion` | Stale `expectedVersion` |

### Workspace scope

Session ids are chosen by the uploader, and the same id can be another
workspace's session (`claimedWorkspaces`). A deny-only write to the wrong one
would grant nothing, but it would still take access away from someone else.
So the writer acts only when one of these holds:

- the session is bound to `workspaceId`, and if it has claims, they include
  `workspaceId`;
- it's unbound and claimed in exactly `[workspaceId]`.

That's the narrower's rule from `accessActor`. A session that's unbound with
no claim (legacy, or uploaded with the claim check off), or unbound and
claimed in several workspaces, gets `unscoped`. #546 applies defaults only
to sessions with `live` provenance after the cutover, and those are claimed.
For an `unscoped` session, Control records the obligation as needing an
administrator and reports it. It doesn't retry forever. The writer never
binds a session and never adds a claim.

### The subset rule

The new write must be a subset of the session's current effective policy:
the live runtime row, or otherwise the resolved defaults and override, or a
private marker's private reading of them.

- **Mode:** the owner digit is unchanged. Each group and other digit clears
  bits and never sets one (`modeNarrows`).
- **ACL:** after `combinePolicyAcl` on both sides, every entry is already
  present with the same or fewer bits (`grantsNarrow`). An entry may be
  removed, or lowered from `rw` to `r` or `w`, but never added or raised.
  This covers policy groups and directory groups, retired or not.
- **Per-person grants:** the same rule, keyed by `userId`.
- **Owner, gid and label:** taken from the current policy. The body can't
  name them. #546's intersection is computed the same way: mode, ACL and
  grants intersected, and the rest kept from current.

"Equal to the current policy" means:

- an equal mode;
- equal ACL sets after `combinePolicyAcl`, ignoring order;
- equal per-person grant sets keyed by `userId`.

An ACL that differs only in order is equal, so it doesn't create a runtime
row.

### One transaction

A new store method, `narrowSessionAccess`, does the following in a single
`BEGIN IMMEDIATE` transaction, against rows and policy read inside it:

1. The workspace-scope check. `claimSessions` can add a claim concurrently,
   and the check must see it.
2. The version check. Any value is allowed, including 0. A mismatch returns
   `currentVersion`, and recovery re-reads, recomputes and tries again, as
   #546 describes.
3. The subset check.
4. The write and its history row. Nothing else gates the write.

It does **not** call `directoryAclAllowed`. That check would refuse exactly
the writes this principal exists for:

- any change to directory grants without a directory version is `required`;
- lowering `rw` to `r` counts as an increase of the `r` key, so it's
  `inactive` for a retired gid, or `expired` once the lease has ended.

A subset write can't add a grant or bind a session, so none of those checks
protects anything here. The route reads policy and calls the store with no
`await` in between.

### What a write leaves

- **A strictly narrower result:** a live runtime row at version + 1. It
  freezes a value no wider than the session had, as every runtime row
  written by an owner, narrower or admin does.
- **A private result** (group and other digits 0, no ACL, no grants), on a
  session with no row, a reset marker or a private marker: a private
  marker, as prerequisite 1 defines it. A later widening of defaults can't
  reach it. A later owner-digit narrowing, lock or relabel can.
- **A result equal to current, or `{fence: true}`:** a fence, exactly as
  prerequisite 1 defines it:
  - a live row is copied at version + 1;
  - a private effective policy gets a private marker;
  - anything else gets a reset marker, which keeps following defaults as
    the untouched session did, in both directions.

  When #546's computed intersection equals the current policy, the write is
  the fence #546 needs, with no special case.

The response is the card, plus `fence: true` when the write was a fence. The
operator audit log records `session.access.update`, with reason
`narrow:version:<n>` or `fence:version:<n>`, and actor `svc:session-recovery`.

### Revoke for an erase

#546's `revoke` is "private: mode 600, no ACL, no per-person grants". As a
deny-only write, it clears the group and other digits, sends `acl: []` and
`users: []`, and leaves the owner digit unchanged. On a live row it writes a
live row. Otherwise it writes a private marker, which a later widening of
defaults can't reopen. It equals 600 whenever the owner digit is 6, and the
writer can't raise a lower one. #546 should say "group and other cleared"
rather than "600". #546's read-back should treat a private marker as private,
even if a later owner-digit narrowing changes the mode after the write.

When relaygate has no session at all (`missing`), a revoke can't write. A
later upload could then create the session, and a delayed default could land
at version 0. Closing that needs prerequisite 4 (erase keeps the version),
which must cover the missing case with a tombstone.

## What this does not do

- It never grants, binds, relabels or regroups, and it never reads content.
- It doesn't act for a person, and relaygate links none of its writes to a
  person's credential.
- It doesn't change the person-facing PATCH, reset, or who may read history
  through the public routes.

## Tests

| Case | Expected |
| --- | --- |
| Secret unset | All three routes 404 |
| Wrong or missing secret, or another service's secret (internal, admin, defaults writer) | 401, nothing written |
| Previous secret within the overlap window | Accepted; refused once it's removed |
| Request on the main `PORT` listener, any host, with or without a forged marker, with `SESSIONS_HOSTS` both set and unset | 404 `relaygate_route_not_proxied` |
| An existing `svc:` agent with another key id | Migration refuses; first use throws |
| `svc:session-recovery` created, then relaygate restarts | Starts normally and reuses the agent |
| Request through a public Sessions host mount | 404 |
| Registering or enrolling a `svc:` name, including through a person-name prefix | Refused |
| The secret on any other Sessions route (summary, events, list, public PATCH) | Not accepted as a principal |
| Narrow: remove a directory read grant, remove a person grant, `rw` to `r`, clear the other digit | 200, version + 1, history actor `svc:session-recovery`, exact `reason` |
| Remove a directory grant with a stale directory version, or after the lease expired | 200 |
| Lower a retired directory gid from `rw` to `r` | 200; raising it is 403 |
| Keep an ACL entry whose gid has left `policy.groups` | 200 |
| Add an ACL entry, raise `r` to `rw`, add a person, set a group bit, change the owner digit | 403 `not_a_subset`, nothing written |
| A body naming `gid` or `label`; `fence` together with access fields | 400 |
| An ACL that differs only in order | Treated as equal: a fence, no runtime row |
| `{fence: true}` on an untouched session with private defaults, at version 0 | Private marker at version 1; then a version-0 default gets a 409 |
| `{fence: true}` on an untouched session with shared defaults | Reset marker at version 1 |
| Same on a live runtime row | Row copied at version + 1 |
| A default lands at version 0, then recovery narrows to private at version 1 | 200; nobody but the owner can read the session |
| Revoke on an untouched session, then the operator widens defaults | Stays private |
| Stale `expectedVersion` | 409 `currentVersion`, nothing written |
| A policy reload between the recovery GET and the POST | The subset is checked against the policy in force at the write |
| A claim in another workspace lands concurrently | The write sees it and answers `unscoped` or `other_workspace`, without writing |
| Session bound to another workspace | 404 `other_workspace` |
| Unbound and claimed in two workspaces; unbound with no claim | 409 `unscoped` |
| Unknown session | 404 `missing` |
| Unbound session claimed in one workspace | Narrowed, and still unbound afterwards |
| GET card and history | Same as the public routes; 404 for another workspace |
| Two recovery writes racing at the same version | One 200, one 409 |
| `svc:session-recovery` inbox | None |

## Rollout

The change is additive and does nothing until the secret is set. Setting it
is a secret change with its own approval. A brief 401 during rotation sends
recovery back to retry, which is safe because the writer only narrows.

## Open questions

1. **Reason length.** As in prerequisite 1, open question 1, Control should
   put a fixed-length digest of the key in `reason`.
2. **A second principal for the defaults writer.** Prerequisite 2 needs a
   different actor and different rules. This design assumes a separate
   secret and a separate `svc:` agent for it, so neither credential can act
   as the other.
