# A defaults writer for a session's first audience

Status: design. This is relaygate prerequisite 2 of relay-control #546
(`docs/proposals/session-created-v1-control.md`, "Relaygate changes this
needs"). It reuses the credential, listener and identity rules of
prerequisite 3 ([session-access-deny-only-writer.md](session-access-deny-only-writer.md)).
Default-audience wiring stays off until both halves of #546 and its race
tests pass.

## The problem

Control applies a workspace's default audience to a new session once, when
it consumes `session.created.v1`. It writes as no person: the uploader may
have no live credential, and Control never stores or replays one. Today the
only non-person writer is `sessionAccessAdmins`, and that can widen anything
on any session. Control needs a writer that can apply exactly one default,
and only once.

## What a default looks like

`defaultAudienceFor` in relay-control returns one of three audiences. Control
maps them onto relaygate through `audience.ts`:

| Audience | Relaygate policy |
| --- | --- |
| `private` | Group and other digits cleared, no ACL, no grants. Untouched sessions are already private, so #546 writes nothing |
| `teams` (exactly one team, `single_team`) | Group and other cleared, ACL `[{gid: <the team's directory gid>, perm: "r"}]` |
| `workspace` | Group and other cleared, ACL `[{gid: <the workspace members group's directory gid>, perm: "r"}]` |

So every default relaygate can be asked to write has the same shape:

- the owner digit kept;
- group and other digits 0;
- exactly one ACL entry, a read grant to an **active directory group of the
  session's workspace**;
- no per-person grants;
- gid and label unchanged.

Relaygate can't tell a team group from the workspace members group. It
also doesn't know the workspace's default setting, so it can't decide
`single_team` again. Control makes those decisions as of `accepted_at`.

What relaygate can check is that the grant is plausible for **this
uploader**:

- the session belongs to the uploader;
- the uploader is in the named directory group now.

A team the owner isn't in is refused. So is the members group for a guest,
since a guest isn't a member of it. If membership changed after
`accepted_at`, the write fails closed: the session stays private.

On top of that, relaygate enforces the shape, the workspace and the
one-time window.

## Proposal

### Credential and identity

The same as prerequisite 3, with its own values:

- the secret `RELAYGATE_SESSION_DEFAULTS_SECRET`, with
  `..._PREVIOUS` for rotation, distinct from every other secret, including
  the recovery secret;
- the routes only on the internal listener, behind the
  `x-relaygate-internal-listener` marker;
- the agent `svc:session-defaults`, key id `service`, gid 999998;
- no inbox, no reads, no other route.

### Routes

```http
GET  /sessions/internal/v1/session-defaults/<id>?workspace=<w>
GET  /sessions/internal/v1/session-defaults/<id>/history?workspace=<w>&after=<seq>&limit=<n>
POST /sessions/internal/v1/session-defaults/<id>
Authorization: Bearer <RELAYGATE_SESSION_DEFAULTS_SECRET>

{"workspaceId": "<w>", "userId": "<uploader>", "expectedVersion": 0,
 "expectedDirectoryVersion": 12, "directoryGid": 1000042, "reason": "<opaque>"}
```

The GET card and history are the same as the recovery principal's. The
defaults writer proves its own `default_write` obligation from them.

The POST body names exactly one `directoryGid` and the event's uploader,
`userId` (the event's `creator_user_id`). relaygate builds the whole policy
itself:

- the owner digit from the current effective mode, with group and other 0;
- `acl: [{gid: directoryGid, perm: "r"}]`;
- `users: []`;
- the owning gid and label from the current policy.

Instead of `directoryGid`, the body may name `directoryGids`, 1 to 64 distinct
gids, for a default that shares with several of the uploader's groups. Every
check below then applies to each gid, one refusal refuses the whole write, and
`acl` gets one read grant per gid. relaygate can't tell why a group was chosen
or what role the uploader has: leaving out an owner's sessions, or the workspace
members group, is Control's decision.

The body can't name a mode, an ACL, grants, a label or an owning gid. Any
other field gets a 400. A `directoryGid` that isn't a directory gid, such
as a policy gid, gets a 400 from the writer's own check.
`directoryAclAllowed` ignores non-directory gids, so it can't be relied on
for this.

### Checks, in one transaction

A new store method, `applySessionDefault`, runs every check in one
`BEGIN IMMEDIATE` transaction:

1. **The session exists.** If relaygate has no such session, the answer is
   404 `missing`, before any other check. That includes a session that
   exists only as an erase tombstone (prerequisite 4).
2. **Not erased.** If any workspace has an erase tombstone for the id, the
   answer is 409 `tombstoned`. #546 records that as suppressed, not
   `manual`.
3. **Version 0 only.** `expectedVersion` must be 0, and the stored version
   must be 0. Otherwise the answer is 409 with `currentVersion`. Any earlier
   write, by anyone, closes the window for good, including a fence, a
   reset and a recovery write.
4. **No operator override.** If `sessionOverrides` names the session, the
   answer is 409 `override`, and nothing is written. A live row would
   replace the override, and with it any operator lock such as `"000"`.
5. **The uploader's session.** The session's owner is `ctl:<userId>`, or an
   agent enrolled for that person (key id `device:<userId>`,
   `launch:<userId>` or `hosted:<userId>`). Otherwise the answer is 409
   `not_uploader`.
6. **Workspace.** The session is bound to `w` (with claims, if any,
   including `w`), or it's unbound and claimed in exactly `[w]`. Otherwise
   the answer is 404 `other_workspace` or 409 `unscoped`, as in
   prerequisite 3. This is how the write is "only on sessions bound to the
   event's workspace".

   The defaults writer binds on the claim, which an authenticated upload
   into `w` recorded under the scoped claim check. Owner, narrower and admin
   writes now do the same when the session has exactly one claim (#76), and
   fall back to a scoped metadata read otherwise.
   That's a contract change, and `docs/contract.md` ("Runtime session
   access") will say so when this is implemented. Where the claim check is
   off, sessions have no claims, so the writer refuses them as `unscoped`.
7. **Directory.** `directoryGid` is an active directory group of `w`, and it
   is among `directoryGidsForUser(userId)`: the uploader is a member now,
   under an open lease. Otherwise the answer is 409 `not_member`. The
   workspace's directory version must equal `expectedDirectoryVersion`,
   and its lease must still be open. A stale version is 409 `directory_stale`, an
   expired lease is 409 `directory_expired`, and an inactive or
   other-workspace gid is 400. These are the same checks `directoryAclAllowed`
   makes for an owner adding a grant. `directory_stale` and
   `directory_expired` are refused before any write, so Control's single
   retry (#546, step 3) is safe.
8. **Write.** A live runtime row at version 1, with `private = 0`, and its
   history row. Then bind the session to `w` if it was unbound. A first
   directory grant binds the session for an owner too.

The default write is never a fence and never writes a marker. There is no
`fence` field.

### Answers

| Answer | Meaning |
| --- | --- |
| 200 | Written at version 1; the card |
| 409 `currentVersion` | Something wrote first. #546 marks the intent `manual` |
| 409 `directory_stale`, `directory_expired` | Nothing written; Control may make its one new attempt |
| 409 `override`, `not_uploader`, `not_member` | Nothing written; terminal, so the session stays private |
| 409 `tombstoned` | Erased; nothing written; terminal |
| 404 `missing` | relaygate hasn't seen the session; nothing written; terminal |
| 404 `other_workspace`, 409 `unscoped` | Wrong or unknown workspace; nothing written |
| 400 | Bad body or gid |

Every refusal is made before anything is written, so none can land later.
`missing` is terminal like the others. Control records the intent as
`private`, with the reason, and doesn't retry. A session the pipeline
accepted without relaygate having seen it gets no default. That fails
closed.

## What this does not do

- It never writes after version 0, so it can't undo a person's choice, a
  recovery write or an erase.
- It never names people, never grants write, never touches mode bits beyond
  clearing them, and never widens a session that already has a policy.
- It doesn't decide which team. Control does.

## Tests

| Case | Expected |
| --- | --- |
| Secret unset; wrong secret; recovery or internal secret; main listener; forged marker | 404 or 401, as in prerequisite 3 |
| Untouched session, claimed in `w`, active team gid of `w`, current directory version | 200, version 1, `acl: [{gid, perm: "r"}]`, mode `600`, bound to `w`, history actor `svc:session-defaults` |
| The same POST again | 409 `currentVersion: 1` |
| After a person's fence (version 1) | 409 |
| After a recovery write or a reset | 409 `currentVersion` |
| An id that exists only as an erase tombstone | 404 `missing` |
| An id uploaded after an erase tombstone | 409 `tombstoned` |
| `expectedVersion` other than 0 | 409 |
| Body naming `mode`, `acl`, `users`, `label` or an owning gid, or two gids | 400 |
| A policy gid, an inactive directory gid, or another workspace's gid | 400 |
| A directory group the uploader isn't in, including the members group for a guest | 409 `not_member` |
| A session owned by someone other than `userId`, or by a key-enrolled agent | 409 `not_uploader` |
| A session named in `sessionOverrides` | 409 `override` |
| The uploader's own launched agent owns the session | 200 |
| Stale directory version; expired lease | 409, nothing written, still version 0 |
| Session bound to another workspace; unbound and claimed in two; no claim | 404 or 409, nothing written |
| Unknown session | 404 `missing` |
| Default and fence racing at version 0 | One 200 and one 409, whichever commits first |
| Owner digit 4 in the defaults | Mode `400` |

## Rollout

The change is additive and does nothing until the secret is set and Control
turns default wiring on.
