# A deny-only writer for session access recovery

Status: design only. Nothing here is implemented. This is relaygate
prerequisite 3 of relay-control #546 (`docs/proposals/session-created-v1-control.md`,
"Relaygate changes this needs"). It builds on the fence of prerequisite 1
([session-access-fence.md](session-access-fence.md)). Default-audience wiring
stays off, and new sessions stay private, until all four prerequisites and
the #546 race tests are reviewed and pass.

## The problem

Control's recovery finishes access work that a person started when the
person's credential is gone: after a crash, a lost response or an expired
token. Recovery never stores or replays a user token. It needs its own
credential that can:

- make a session's access narrower, at whatever version it is at;
- write a same-policy fence, so that a pending version-0 default can't land;
- write private for an erase (the `revoke` obligation);
- read the current policy and its history, to prove what it wrote.

It must never grant. If a recovery replay is wrong, the worst case is that a
session is more private than intended.

Nothing in relaygate fits today:

- A **narrower** (`sessionAccessNarrowers`) must be a person acting through
  their own browser or device sign-in. It can't fence an untouched session
  (prerequisite 1 fixes that for people) and can't read history.
- **`sessionAccessAdmins`** can widen, regroup and relabel. A service
  credential in that group would be a standing grant authority.
- A service read token (`rth_st_read_…`) mapped through `controlPrincipals`
  would get every read its gid has on every Sessions route.

## Proposal

A dedicated service principal with its own secret, served on dedicated
internal routes. It can do exactly the four things above and nothing else.

### Credential and identity

- **Secret:** `RELAYGATE_SESSION_RECOVERY_SECRET`, at least 32 characters. It
  is distinct from `SESSIONS_INTERNAL_SECRET`, `RELAYGATE_ADMIN_TOKEN`, the
  introspection secret and the policy secret, and relaygate refuses to start
  if it equals any of them. When it's unset, the routes answer 404.
  Comparison is constant-time (`timingSafeEqual`).
- **Where it's served:** only on the internal Sessions listener. A request
  that arrived through a public host mount gets the same 404 as the
  directory routes (`relaygate_route_not_proxied`).
- **Actor:** relaygate creates the agent `svc:session-recovery` (key id
  `service`) on first use. The `svc:` prefix becomes reserved, as `ctl:` is:
  no enrollment key or registration may take it. History rows name this
  agent, so they tell it apart from people and from the defaults writer of
  prerequisite 2.
- **No groups, no reads:** the agent is in no group, and no other route
  accepts the secret. It can't read events, turns, summaries or lists.

### Routes

All three take the session id in the path and a required `workspace`, and
answer the same 404 when the session is missing or isn't in that workspace,
so a wrong workspace can't learn that the session exists.

```http
GET  /sessions/internal/v1/session-access/<id>?workspace=<w>
GET  /sessions/internal/v1/session-access/<id>/history?workspace=<w>&after=<seq>&limit=<n>
POST /sessions/internal/v1/session-access/<id>/narrow
Authorization: Bearer <RELAYGATE_SESSION_RECOVERY_SECRET>
```

- The GET card has the same shape and meaning as `GET .../access`: the
  effective policy and its version. That's the read-back for proofs.
- History has the same rows as `GET .../access/history`.
- `POST .../narrow` takes this body:

  ```json
  {"workspaceId": "<w>", "expectedVersion": 4, "reason": "<opaque>",
   "mode": "600", "acl": [], "users": [], "fence": true}
  ```

  `workspaceId`, `expectedVersion` and `reason` are required. `mode`, `acl`
  and `users` are optional, and an omitted one keeps its current value.
  `fence: true` takes no access fields. `gid` and `label` are not accepted:
  either one gets a 400.

### Workspace scope

Session ids are chosen by the uploader, and the same id can be another
workspace's session (`claimedWorkspaces`). A deny-only write to the wrong one
would grant nothing, but it would still take access away from someone else.
The writer therefore follows the narrower's rule: the session is bound to
`workspaceId`, or it's unbound and claimed in exactly that one workspace.
Anything else gets the 404 above. The writer never binds a session and never
adds a claim.

### The subset rule

The new write must be a subset of the session's current effective policy:
the runtime row when it's live, otherwise the resolved `sessionDefaults` and
`sessionOverrides`, with `combinePolicyAcl` applied to both sides.

- **Mode:** the owner digit is unchanged. Each group and other digit clears
  bits and never sets one (`modeNarrows`).
- **ACL:** every entry is already in the current ACL with the same or fewer
  bits (`grantsNarrow`): removed, or lowered from `rw` to `r` or `w`, never
  added or raised. This covers policy groups and directory groups alike,
  including retired directory groups, which may be removed or lowered.
- **Per-person grants:** the same rule, keyed by `userId`.
- **Owner, gid and label:** unchanged. The body can't name them.

The check runs inside the write's `BEGIN IMMEDIATE` transaction, against
the row read under the lock, and so does the version comparison. A new store
method, `narrowSessionAccess`, holds both. A write that is not a subset gets
a 403 `relaygate_denied` with `detail: "not_a_subset"`, and nothing is
written.

Removing or lowering a grant needs no directory version and no open lease.
`directoryAclAllowed` already treats removal that way. So the writer neither
sends nor checks a directory version.

### What a write does

- `expectedVersion` must equal the stored version (0 when there is no row).
  Any value is allowed. A mismatch gets a 409 with `currentVersion`, and
  recovery re-reads, recomputes and tries again, as #546 describes.
- **The result is strictly narrower:** a live runtime row at version + 1,
  with a history row.
- **The result equals the current policy, or the body is
  `{fence: true}`:** a fence, exactly as prerequisite 1 defines it. A live
  row is copied at version + 1. With no row or a reset marker, the fence
  writes a reset marker, so nothing is frozen. #546's recovery sends the
  intersection it computed, and when that equals the current policy, the
  write is the fence it needs, without a special case.
- The response is the card plus `fence: true` when the write was a fence.
  The operator audit log records `session.access.narrow` or
  `session.access.fence`, with actor `svc:session-recovery`.

### Revoke for an erase

#546's `revoke` writes "private: mode 600, no ACL, no per-person grants". As a
deny-only write, that is: owner digit unchanged, group and other digits 0,
`acl: []`, `users: []`. That equals 600 whenever the owner digit is 6. When
the owner digit is lower, the writer can't raise it, and doesn't need to.
#546 should say "group and other cleared" rather than "600".

## What this does not do

- It never grants, binds, relabels or regroups, and never reads content.
- It doesn't act for a person, and nothing in relaygate links its writes to
  a person's credential.
- It doesn't change `resolveSession`, the person-facing PATCH, reset, or who
  may read history through the public routes.

A strictly narrower write creates a runtime row, and a runtime row replaces
the policy defaults for that session. A later operator change to
`sessionDefaults` therefore doesn't reach it. That's already true of every
runtime row an owner, narrower or admin writes. The frozen value is never
wider than what the session had, so the failure is toward private.

## Tests

| Case | Expected |
| --- | --- |
| Secret unset | All three routes 404 |
| Wrong, missing or other-service secret (internal, admin) | 401, nothing written |
| Request through a public host mount | 404 `relaygate_route_not_proxied` |
| Registration or enrollment of a `svc:` name | Refused |
| Secret on any other Sessions route (summary, events, list, public PATCH) | Not accepted as a principal |
| Narrow: remove a directory read grant, remove a person grant, `rw` to `r`, clear the other digit | 200, version + 1, history actor `svc:session-recovery`, exact `reason` |
| Add an ACL entry, raise `r` to `rw`, add a person, set a group bit, change the owner digit | 403 `not_a_subset`, nothing written |
| Body naming `gid` or `label`; `fence` with access fields | 400 |
| Same-policy body, or `{fence: true}`, on an untouched session at version 0 | Fence: reset marker at version 1; then a version-0 default gets a 409 |
| Same on a live runtime row | Row copied at version + 1 |
| Stale `expectedVersion` | 409 `currentVersion`, nothing written |
| A default lands at version 0, then recovery narrows to private at version 1 | 200; the session is private for every reader except the owner |
| Session bound to another workspace; unbound and claimed in two; unbound with no claim | 404, nothing written |
| Retired directory group already on the session | It may be removed or lowered, never raised |
| Unbound session claimed in one workspace | Narrowed, and still unbound afterwards |
| GET card and history | Same as the public routes; 404 for the wrong workspace |
| Two recovery writes racing at the same version | One 200, one 409 |

## Rollout

The change is additive and does nothing until the secret is set, and setting
it is a secret change with its own approval. Control holds the secret only in
the recovery worker. Rotation: set the new value on relaygate and Control
together. A brief 401 sends recovery back to retry, which is safe because the
writer only narrows.

## Open questions

1. **Sessions with no binding and no claim.** These are legacy sessions, or
   ones uploaded with the claim check off. This design refuses them, so
   recovery can't fence them. #546 only applies defaults to sessions with
   `live` provenance after the cutover, and those are claimed. Confirm that
   no recovery path needs the legacy case.
2. **Reason length.** As in prerequisite 1, open question 1, Control should
   put a fixed-length digest of the key in `reason`.
3. **One secret or two.** The defaults writer (prerequisite 2) needs a
   different actor and different rules. This design assumes a separate
   secret and a separate `svc:` agent for it, so that neither credential can
   act as the other.
