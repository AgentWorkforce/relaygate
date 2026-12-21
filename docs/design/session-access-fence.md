# Fencing a session's access version

Status: design only. Nothing here is implemented. This is relaygate
prerequisite 1 of relay-control #546 (`docs/proposals/session-created-v1-control.md`,
"Relaygate changes this needs"). Default-audience wiring stays off, and new
sessions stay private, until all four prerequisites and the #546 race tests
are reviewed and pass.

## The problem

Control applies a workspace's default audience to a new session once, with a
`PATCH .../access` at `expectedVersion: 0`. A person who chooses an audience
first has to close that window, so that the delayed default gets a 409. The
person's choice therefore has to advance the session's access version, even
when it changes nothing.

Today it can't. `ownerAccessChange` and `narrowerAccessChange` in
`src/sessions.ts` end with `changed || Boolean(before && !before.reset)`, so
a PATCH from the owner or a narrower that changes nothing gets 403 whenever
there is no runtime row or the row is a reset marker, at any version. The
untouched session is the case #546 cares about. Where the session's
`sessionDefaults` are private (staging plans 600, and a session with no
default resolves to 600), a manual "Private" changes nothing. The version
stays 0, and a delayed default can still land. `test/directory.test.ts`
asserts that 403 ("A write that changes nothing is refused").

The refusal is deliberate. A runtime row replaces `sessionDefaults` and
`sessionOverrides` for its session (`resolveSession`). If a no-change write
created one, it would freeze the operator's defaults into the session. A
later operator narrowing would never reach it, so the freeze fails toward
open. An administrator's no-change PATCH does that today, because the admin
path runs no change check. A fence must not.

## Proposal

A PATCH may carry `fence: true`. A fence writes a new access version and an
attributed history row, and leaves every reader's effective access as it
was.

```http
PATCH /sessions/v1/sessions/<id>/access
Content-Type: application/json

{"fence": true, "expectedVersion": 0, "workspaceId": "<caller workspace>", "reason": "<opaque>"}
```

### Request

A fence has its own strict schema, and the route takes the fence branch
right after `accessActor`, before the directory block:

- `fence: true` with `expectedVersion` (required) and `reason` (required:
  1 to 200 characters, no control characters, as today). `reason` is how
  Control's obligation proves that this write was its fence.
- `workspaceId` is required from an owner or narrower and must equal the
  caller's authenticated workspace. An admin may omit it.
- Nothing else. `gid`, `mode`, `acl`, `users`, `label` and
  `expectedDirectoryVersion` each get a 400. A fence fetches no upstream
  workspace evidence, checks no directory version and binds nothing.
- `fence: false` and an absent `fence` behave exactly as today. That
  includes the 403 for a no-change write.

A stale `expectedVersion` gets the usual 409 with `currentVersion`, and
nothing is written. A fence is allowed at any version, not only 0. A second
manual "Private" after a first fence, a fence after a reset, and recovery's
same-policy fences all run at version 1 or later.

### Who may fence

- **`sessionAccessAdmins`:** may fence any existing session.
- **The owner and a narrower:** may fence only through a **personal**
  credential, which is the check `canNarrowAccess` already makes: a device
  token, or a read token minted for a browser or device reader. Every
  Control credential of a person maps to the same `ctl:<userId>` agent, and
  `accessActor` returns `owner` without looking at the credential kind. So
  without this check, an agent the owner launched, a hosted connector, or an
  MCP agent-behalf token could fence. That would suppress the workspace
  default under the person's name, and history couldn't tell the two
  apart.
- A narrower also still needs the session bound to their workspace, or
  claimed in exactly that one.

A refusal is the same 403 as today and writes nothing. The fence grants
nothing. Prerequisites 2 and 3 (the defaults writer and the deny-only
recovery writer) reuse these write semantics for their own same-policy
writes, each under its own actor.

### What it writes

A new store method does this in one `BEGIN IMMEDIATE` transaction:
`fenceSessionAccess(id, expectedVersion, actorId, reason, scope)`. It reads
the row under the lock.

1. **Re-check scope.** `scope` carries the caller workspace and whether the
   caller is a narrower. Under the lock, refuse if the session is now bound
   to another workspace, or claimed in workspaces that exclude the caller.
   For a narrower, also refuse if it's now unbound and claimed in more than
   one workspace. `accessActor` read all of this before the transaction,
   and a claim doesn't change the access version. Without the re-check, a
   fence could commit after the session stopped being single-workspace, and
   block another workspace's default.
2. **Compare versions.** Compare `expectedVersion` with the stored version
   (0 when there is no row). On a mismatch, roll back and return the
   current version.
3. **Write version + 1, in the narrowest form that changes no one's
   access:**
   - **A live runtime row** (`reset = 0`): copy it field for field, with a
     new `version`, `updated_by` and `updated_at`.
   - **No row or a reset marker, when the effective policy is private**
     (group and other digits 0, no ACL, no per-person grants): write a
     **private marker**, a reset marker with a new `private = 1` column.
     `resolveSession` reads a private marker as the current defaults and
     override, with the group and other digits cleared and every ACL entry
     and per-person grant dropped. Gid, label and the owner digit come from
     the current policy, as for any reset marker. So the session is never
     wider than private, and never wider than current policy:
     - an operator who later widens `sessionDefaults` no longer widens it;
     - an operator who later narrows the owner digit, or adds a `"000"`
       override lock, still reaches it;
     - a relabel still reaches the badge.

     That's what #546's "manual choices win" needs: a person who made a
     session Private keeps it private. A live row would also have kept it
     private, but would have frozen the owner digit and the label.
   - **No row or a reset marker, when the effective policy is not
     private:** a reset marker (`reset = 1`), whose informational fields are
     the effective policy at that moment, as `POST .../access/reset` writes
     them. `resolveSession` ignores a reset marker, so authorization keeps
     following `sessionDefaults` and `sessionOverrides`, and nothing wider
     than private is ever frozen.
4. **Append history.** One `session_access_audit` row: the caller's agent
   id, the new version, before, after and `reason`.

In every case, each reader's access just after the fence is what it was just
before. A copied row and a reset marker resolve exactly as before. A private
marker is written only when the policy is already private, so clearing group
and other bits and dropping grants removes nothing at that moment. The route
computes the effective policy and calls `fenceSessionAccess` with no `await`
in between, and passes that policy to the store, so a policy reload can't slip
between the "is it private" check and the write.

Every write to `session_access` sets `private` explicitly: ordinary PATCH,
reset and fences. Only a private-marker fence (or prerequisite 3's private
write) sets it to 1, and every other write sets it to 0, so a reset or a live
row never inherits a stale marker. `sessionAccess` reads a missing `private`
column as 0, as it already does for `users` and `reset` on older databases.
`publicSessionAccess` carries `private` as well, so history `before` and
`after` rows tell a private marker apart from a reset marker.

A later owner or narrower write on a private-marked session starts from its
private effective policy, as today's rules start from `resolveSession`. A
share then writes a live row as usual. Reset clears the marker.

### Response

The answer is 200 with the card `GET .../access` would now return, plus
`fence: true`:

```json
{"fence": true, "runtime": true, "access": {"sessionId": "...", "mode": "600", "acl": [], "users": [], "version": 1}}
```

After a reset-marker fence, `runtime` is false and `reset` is true, as on
GET. After a private marker, the card also carries `private: true` and the
private effective policy. The operator audit log records `session.access.update` with reason
`fence:version:<n>`, so consumers that filter on `update` keep working.
`docs/contract.md` ("Runtime session access") gets a paragraph when this is
implemented.

**Advertising support.** `GET .../access` adds `"features": ["fence"]` to its
response. Control sends a fence only to a gate that advertises it, and never
infers support from the text of a 400.

### Side effect on uploads

Write classification snapshots the access version and retries when it changes
(`src/sessions.ts`, the write gate). A fence that lands during an upload
therefore sends that upload through its normal retry, which is harmless.

## How #546 uses it

- A manual choice that equals the current policy becomes
  `{fence: true, expectedVersion: <the version it read>}`, at any version.
  #546 step 2 ("If that version is 0 and the policy is unchanged") should
  drop "that version is 0".
- A manual choice that changes the policy is an ordinary PATCH, which
  advances the version on its own.
- The 200 carries the new version and card. If the response is lost, a
  retry at the same `expectedVersion` gets a 409, so Control proves the fence
  from history plus a read-back. An owner or narrower can't read history
  (`sessionAccessAdmins` only), so Control reads it through the recovery
  principal of prerequisite 3. This design doesn't widen who may read
  history.
- An actor id `ctl:<userId>` on a fence row proves that the person acted,
  because a fence needs a personal credential. On a non-fence row it proves
  only "this user or one of their agents": the owner's ordinary PATCH still
  takes any credential kind. #546 must not read more into it.

## Not changed

Reads, the owner and narrower rules for writes that change something, the
no-change 403 without `fence`, reset and the directory rules all stay as
they are. `resolveSession` changes only to read a private marker. No policy
key is added. `session_access` gains a `private` column, default 0, and
existing rows are unaffected. The owner's non-fence PATCH
still accepts any credential kind. Tightening that is a separate question,
out of scope here.

## Tests

| Case | Expected |
| --- | --- |
| Owner (device or browser token) fences an untouched session with private defaults, at version 0 | 200; a private marker at version 1; effective access unchanged for every reader |
| Then the operator widens `sessionDefaults`, or adds an ACL to the session's override | The session stays private |
| Then the operator narrows the owner digit, or adds a `"000"` override, or relabels the gid | The session follows: owner access narrows, and the badge changes |
| Then the owner shares by read | A live row with that share, version 2 |
| Then an admin resets, and the operator widens `sessionDefaults` | Private marker cleared (`private = 0`); the session widens with the defaults |
| An admin's no-change PATCH on a private marker | A live row with `private = 0` |
| Owner fences an untouched session whose defaults share with a group | 200; a reset marker at version 1; the session follows a later default change |
| Then a version-0 PATCH (the delayed default) | 409 `currentVersion: 1`, nothing written |
| A delayed default paused inside the workspace-evidence fetch, then the fence commits, then the default resumes | 409, and no `session_directory_workspace` row |
| Narrower fences at version 0 (the existing "changes nothing" case) | 200, version 1 |
| A second fence, at version 1 on a reset marker | 200, version 2 |
| The same no-change PATCH without `fence` | 403, as today |
| Fence with an access field or `expectedDirectoryVersion` | 400 |
| Fence without `expectedVersion` or `reason` | 400 |
| Stale `expectedVersion`, including a lost response that is retried | 409, nothing written, no history row |
| Fence on a live runtime row | Row copied, version + 1 |
| Fence on an unbound session | Still unbound, no claim added |
| Owner's launched-agent token, hosted connector, or MCP read token | 403, nothing written |
| Narrower's launched agent; a non-owner member; another workspace's credential; an owner whose credential names another workspace after binding | 403, nothing written |
| Narrower on a session that is unbound and claimed in two workspaces | 403 |
| A claim in a second workspace lands between `accessActor` and the transaction | Narrower fence refused, nothing written |
| Admin fence without `workspaceId` | 200 |
| Fence on a session that doesn't exist | 403 for a non-admin, 404 for an admin, as for other PATCHes |
| History after a fence | One row: the caller, the new version, before and after, the exact `reason` |
| Two fences racing at the same `expectedVersion` | One 200, one 409 |
| GET card | Includes `features: ["fence"]` |

## Rollout

The change is additive. Upgrade the gate first. Control checks `features`
before it sends a fence, and keeps default wiring off where the feature is
missing. To roll back, Control stops sending fences, then the gate is
downgraded. An older gate ignores the `private` column and reads a private
marker as a plain reset marker, which follows defaults. So before any
downgrade, an admin converts each private marker to a live private row: one
admin PATCH per session. No route lists markers, so the operator finds the
sessions with `SELECT session_id FROM session_access WHERE private = 1`. Until that's done, nobody
widens `sessionDefaults`.

## Open questions

1. **Reason length.** #546 tags writes `<kind>:<key>:<revision>`. The key
   holds an org, a workspace (up to 256 characters), a harness and a session
   id (up to 256), so it can exceed the 200-character `reason` limit.
   Proposed: Control puts a fixed-length digest of the key in `reason`,
   since the history row already names the session. This belongs in #546.
2. **Private markers outlast a later widening.** A manual Private outlasts
   any later operator widening of `sessionDefaults` or overrides. That's the
   intent ("manual choices win", "when in doubt, Private"). It means an
   operator can't re-share such sessions by changing defaults: an admin has
   to reset or share them one by one. Narrowing, locks and relabels still
   reach them.
