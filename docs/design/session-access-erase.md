# Erase keeps a session's access version

Status: design. This is relaygate prerequisite 4 of relay-control #546
(`docs/proposals/session-created-v1-control.md`, "Relaygate changes this
needs", and "Erasure"). It uses the recovery principal of prerequisite 3
([session-access-deny-only-writer.md](session-access-deny-only-writer.md)).

## The problem

#546 reports an erase as complete only after a `revoke` obligation is proven,
so that no delayed default can land on the erased session afterwards. A
delayed default writes at `expectedVersion: 0`. The erased session's access
version must therefore stay at 1 or more for good, including when:

- relaygate had the session: the version must survive the erase;
- relaygate never saw the session: an erase before first admission, then an
  upload, then a delayed version-0 PATCH, then a replayed creation event.
  This is the race layered-sessions-pipeline raised.

## What relaygate does today

- Control's erase doesn't go through relaygate. It calls the upstream
  `/internal/v1/session-erase/*` family directly (`docs/contract.md`,
  "Signed upstream authorization").
- relaygate never deletes a `sessions`, `session_access` or
  `session_access_audit` row. No code path does (`src/store.ts`).
- A re-upload of an existing id keeps the existing `sessions` row and owner
  (`claimSessions`), and its access row.

So the first case already holds: after an erase, the access row and its
version stay. A revoke through the recovery principal writes version + 1,
and a delayed default gets a 409. This design makes that a contract and adds
a test that would fail if a future change deleted those rows.

The second case doesn't hold. With no `sessions` row there is nothing to
write: the recovery principal answers 404 `missing`, and #546 must leave the
revoke pending. A later upload would create the session at version 0, and a
delayed default would land.

## Proposal

### Never delete access state

`docs/contract.md` ("Runtime session access") gains a rule: relaygate keeps
`sessions`, `session_access` and `session_access_audit` rows for good. An
erase upstream doesn't remove them, and no relaygate route or job may. A test
erases a session's content upstream, re-uploads the same id, and checks that
the version and history survive and that a version-0 default gets a 409.

### Tombstones for sessions relaygate hasn't seen

A new table:

```sql
CREATE TABLE IF NOT EXISTS session_access_tombstones (
  session_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  created_by TEXT NOT NULL REFERENCES agents(id),
  created_at TEXT NOT NULL,
  PRIMARY KEY (session_id, workspace_id)
);
```

A tombstone is keyed by session id **and** workspace. Two workspaces can
each erase the same unseen id, and each proves its own tombstone. There's
one tombstone per relaygate id: Control resolves aliases to the canonical id
first, as #546 requires.

The recovery principal writes it through a new route, under the same
secret, listener and identity as prerequisite 3:

```http
POST /sessions/internal/v1/session-access/<id>/tombstone
{"workspaceId": "<w>", "expectedVersion": 0, "reason": "<opaque>"}
```

In one `BEGIN IMMEDIATE` transaction:

- If relaygate **has** the session, the answer is 409 `exists`, with
  `scope`: `in_workspace`, `other_workspace` or `unscoped`, from the same
  rule as prerequisite 3. Nothing is written.
  - **`in_workspace`:** Control uses the ordinary revoke (`POST .../narrow`
    to private).
  - **`other_workspace` or `unscoped`:** this is itself proof that no
    default can land for `w`. The defaults writer (prerequisite 2) needs
    the session bound to `w`, or claimed in exactly `[w]`. Claims only
    grow, and binding takes a write that advances the version past 0. So
    the revoke obligation is proven by that answer, and Control doesn't
    loop between the two routes.
- If it **doesn't**, `expectedVersion` is compared with the version of this
  workspace's tombstone, or 0 when there is none. A match writes the tombstone at
  version + 1 and appends a `session_access_audit` row (the audit table has
  no foreign key on `session_id`). The actor is `svc:session-recovery`, and
  the row carries the reason. A mismatch is 409 `currentVersion`.

A repeated tombstone write with the current version is a fence. It advances
the version, so each revoke revision can prove its own write.

### A tombstone becomes a private marker on first upload

When `claimSessions` first inserts a `sessions` row for an id that has any
tombstone, in any workspace, the same transaction also inserts a
`session_access` row. It's the only place relaygate inserts a `sessions`
row, so this covers uploads, adoption and held sessions.

That row is a private marker (`reset = 1`, `private = 1`, prerequisite 1).
Its version is one more than the highest tombstone version for the id, so
it follows every tombstone row. Two workspaces' tombstones for the same id can
share a version, so the internal history route shows a workspace only its own
tombstone rows (their `after` snapshot names the workspace). Its actor is `svc:session-recovery`,
and its history row's reason is `tombstone`. `claimSessions` holds no
policy, so the marker's informational fields are placeholders: the
session's gid, mode `600`, no ACL or grants, and no label.
`resolveSession` reads a private marker from the policy in force, so the
placeholders never decide anything. So the session's first effective policy is
private, and its version is already 1 or more. A delayed version-0 default,
or a write by the defaults writer at version 0 (prerequisite 2), gets a 409.

The tombstone row is kept. Before the upload the defaults writer gets 404
`missing` anyway, so it never writes, whatever the version.

### Workspace

The tombstone records the erasing workspace. Session ids are chosen by the
uploader, so a different workspace could later upload the same id. That
session then starts as a private marker and can't receive a default. That
fails closed: it's private, which is the default anyway, and its owner can
still share it. The history row names the tombstone, so it can be diagnosed.
A tombstone never grants anything to anyone.

### Reads for proof

- `GET /sessions/internal/v1/session-access/<id>?workspace=<w>` on a
  session that is only a tombstone answers
  `{"tombstone": true, "version": n}` with that workspace's own tombstone
  version, and 404 `missing` when `w` has none.
- The history route returns its history rows.

#546 proves a tombstone revoke from history (actor, reason, version) plus
this read-back.

## What Control must do (for #546)

- **An erase before relaygate has the session:** write the tombstone (with
  `expectedVersion` from the read-back) before erasing, and prove it.
- **An erase of a session relaygate has:** revoke to private through
  `POST .../narrow`, as #546 describes.
- **On `exists` from the tombstone route:** switch to the revoke. On
  `missing` from the narrow route: switch to the tombstone.
- **The ledger:** keep the erased key suppressed for good. Relaygate can
  refuse the stale PATCH, but it can't stop a replayed creation event from
  minting a new default intent in Control.

## Tests

| Case | Expected |
| --- | --- |
| Session with a runtime row; content erased upstream; same id re-uploaded | Version and history unchanged; a version-0 default gets a 409 |
| Revoke through `narrow`, then a delayed default | 409 |
| Tombstone for an unseen id at version 0 | 200, version 1, history row by `svc:session-recovery` |
| Tombstone again at version 1 | Version 2 |
| Tombstone with a stale version | 409 `currentVersion` |
| Tombstone for a session relaygate has | 409 `exists`, nothing written |
| Erase before first admission, then upload, then a version-0 PATCH (admin or the defaults writer), then a replayed event | The upload creates a private marker at the tombstone's version + 1. The admin PATCH gets 409 `currentVersion`, and the defaults writer gets 409 `tombstoned` |
| The upload's readers | Only the owner, and the owner's person's own identities (docs/contract.md, "The check", step 4), read it |
| A tombstone from workspace A, then an upload of the same id in workspace B | Private marker; a default in B gets 409 `tombstoned` |
| Workspaces A and B both tombstone the same unseen id | Each has its own version and read-back |
| The marker's history version after a tombstone at version n | n + 1 |
| A tombstone for an id relaygate has under another workspace | 409 `exists`, `scope: other_workspace`; the revoke is proven |
| GET card for a tombstone, from its own workspace and from another | `tombstone: true` from its own; 404 `missing` from another |
| Recovery secret unset, wrong secret, main listener | As in prerequisite 3 |

## Rollout

The change is additive. With no tombstones, nothing changes. An older gate
ignores the tombstone table, so roll back only after Control stops writing
tombstones. Until then, the tombstoned ids lose this protection.
