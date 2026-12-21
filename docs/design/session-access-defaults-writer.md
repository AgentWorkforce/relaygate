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

Relaygate can't tell a team group from the workspace members group, and
doesn't need to. It never sees team membership, so it can't decide
`single_team` again, and it can't tell a guest from a member. Those
decisions are Control's, made as of `accepted_at`. Relaygate enforces the
shape, the workspace and the one-time window.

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

{"workspaceId": "<w>", "expectedVersion": 0, "expectedDirectoryVersion": 12,
 "gid": 1000042, "reason": "<opaque>"}
```

The GET card and history are the same as the recovery principal's. The
defaults writer proves its own `default_write` obligation from them.

The POST body names exactly one directory `gid`. relaygate builds the whole
policy itself: owner digit from the current effective mode, group and other
0, `acl: [{gid, perm: "r"}]`, `users: []`, gid and label from the current
policy. The body can't name a mode, an ACL, grants, a label or an owning
gid. Any other field gets a 400.

### Checks, in one transaction

A new store method, `applySessionDefault`, runs every check in one
`BEGIN IMMEDIATE` transaction:

1. **Version 0 only.** `expectedVersion` must be 0, and the stored version
   must be 0: there's no access row and no tombstone (prerequisite 4).
   Otherwise the answer is 409 with `currentVersion`. Any earlier write, by
   anyone, closes the window for good, including a fence, a reset, a
   recovery write and an erase tombstone.
2. **Workspace.** The session is bound to `w` (with claims, if any,
   including `w`), or it's unbound and claimed in exactly `[w]`. Otherwise
   the answer is 404 `other_workspace` or 409 `unscoped`, as in
   prerequisite 3. This is how the write is "only on sessions bound to the
   event's workspace". The claim comes from the authenticated upload, so it
   stands in for the person's workspace attestation that an owner write
   carries.
3. **Directory.** `gid` is an active directory group of `w`, and the
   workspace's directory version equals `expectedDirectoryVersion`, with
   its lease still open. A stale version is 409 `directory_stale`, an
   expired lease is 409 `directory_expired`, and an inactive or
   other-workspace gid is 400. These are the same checks `directoryAclAllowed`
   makes for an owner adding a grant. `directory_stale` and
   `directory_expired` are refused before any write, so Control's single
   retry (#546, step 3) is safe.
4. **Write.** A live runtime row at version 1, with `private = 0`, and its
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
| 404 `missing` | relaygate hasn't seen the session yet |
| 404 `other_workspace`, 409 `unscoped` | Wrong or unknown workspace; nothing written |
| 400 | Bad body or gid |

On `missing`, Control leaves the `default_write` obligation open, and
recovery doesn't retry it (#546). The session hasn't been uploaded through
relaygate yet. Once it is, the default may arrive later. If something
earlier has fenced the key in the meantime, the 409 settles it.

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
| After a recovery write, a reset, or an erase tombstone | 409 |
| `expectedVersion` other than 0 | 409 |
| Body naming `mode`, `acl`, `users`, `label` or an owning gid, or two gids | 400 |
| A policy gid, an inactive directory gid, or another workspace's gid | 400 |
| Stale directory version; expired lease | 409, nothing written, still version 0 |
| Session bound to another workspace; unbound and claimed in two; no claim | 404 or 409, nothing written |
| Unknown session | 404 `missing` |
| Default and fence racing at version 0 | One 200 and one 409, whichever commits first |
| Owner digit 4 in the defaults | Mode `400` |

## Rollout

The change is additive and does nothing until the secret is set and Control
turns default wiring on.
