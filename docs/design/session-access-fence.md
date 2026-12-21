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

Today it can't. A PATCH from the owner or a narrower is refused with 403 when
it changes nothing, and no runtime row exists yet or the row is a reset marker
(`ownerAccessChange` and `narrowerAccessChange` in `src/sessions.ts` end with
`changed || Boolean(before && !before.reset)`). That is exactly the untouched
session: its `sessionDefaults` are already private (600), so a manual
"Private" changes nothing, the version stays 0, and a delayed default can
still land. `test/directory.test.ts` asserts that 403 ("A write that changes
nothing is refused").

The refusal is deliberate, and the fence keeps its reason. A runtime row
replaces `sessionDefaults` and `sessionOverrides` for that session
(`resolveSession`). If a no-change write created one, it would freeze the
operator's defaults into the session, and a later change to the policy would
never reach it. An administrator's no-change PATCH does that today. A fence
must not.

## Proposal

A PATCH may carry `fence: true`. A fence writes a new access version with
the same effective policy and an attributed history row. It changes nothing
else.

```http
PATCH /sessions/v1/sessions/<id>/access
Content-Type: application/json

{"fence": true, "expectedVersion": 0, "workspaceId": "<caller workspace>", "reason": "<opaque>"}
```

### Request

- `fence: true` excludes every access field. A fence body that names `gid`,
  `mode`, `acl`, `users` or `label` gets a 400. It also gets a 400 if it names
  `expectedDirectoryVersion`, because a fence never checks or binds the
  directory (see below).
- `expectedVersion` is required. A fence without it gets a 400. A stale value
  gets the usual 409 with `currentVersion`, and nothing is written.
- `reason` is required, since the reason is how Control's obligation proves
  this write was its fence. It is opaque to relaygate and has the same
  validation as today (1 to 200 characters, no control characters).
- `workspaceId` is required from an owner or narrower and must equal the
  caller's authenticated workspace. That's today's rule for those actors,
  with nothing new.
- `fence: false` and an absent `fence` behave exactly as today.

### Who may fence

Any actor that may PATCH the session today, by the same `accessActor`
decision, may fence it: `sessionAccessAdmins`, the owner, or a narrower
acting through their own browser or device sign-in. The narrower still needs
the session bound to their workspace, or claimed in exactly that one. Agents
a narrower launches, hosted connectors, and MCP or share read tokens still
can't narrow, so they can't fence. A refusal is the same 403 as today and
writes nothing.

The fence grants nothing. Prerequisites 2 and 3 (the defaults writer and the
deny-only recovery writer) reuse these semantics for their own same-policy
writes.

### What it writes

A new store method does this in one `BEGIN IMMEDIATE` transaction:
`fenceSessionAccess(id, expectedVersion, actorId, reason)`. It reads the
current row under the lock rather than taking a row the route read earlier.

1. Compare `expectedVersion` with the stored version (0 when there is no
   row). On a mismatch, roll back and return the current version.
2. Write version + 1:
   - **A live runtime row** (`reset = 0`): the same `gid`, `mode`, `acl`,
     `users`, `label` and `reset`, with a new `version`, `updated_by` and
     `updated_at`.
   - **No row, or a reset marker:** a reset marker (`reset = 1`), whose
     informational fields are the session's effective policy at that moment,
     as `POST .../access/reset` writes them. `resolveSession` ignores a reset
     marker, so authorization keeps following `sessionDefaults` and
     `sessionOverrides`. Nothing is frozen.
3. Append one `session_access_audit` row: the caller's agent id, the new
   version, before, after and `reason`.

The route doesn't call `directoryAclAllowed` and doesn't fetch upstream
workspace evidence. A fence adds no grant, so it needs no directory version
and no lease. It also never inserts a `session_directory_workspace` binding
or a claim: binding a session is a change, and a fence makes none.

By construction, the effective policy before and after a fence is
identical for every reader. A live row is copied field for field, and a reset
marker resolves exactly as no row does.

### Response

The answer is 200 with the same card shape as `GET .../access`, plus
`fence: true`:

```json
{"fence": true, "runtime": false, "reset": true, "access": {"sessionId": "...", "version": 1, "...": "..."}}
```

`runtime` and `reset` mean what they mean on GET: after a fence on an
untouched session, `runtime` is false and the card shows the effective
defaults at the new version. The operator audit log gets
`session.access.fence` with reason `version:<n>`, alongside the existing
`session.access.manage` allow.

## How #546 uses it

- A manual "Private" on an untouched session becomes
  `{fence: true, expectedVersion: 0}`. Whichever commits first, the fence or
  the delayed default, the other gets a 409.
- When a manual choice changes the policy, Control sends the ordinary PATCH,
  which advances the version on its own. A fence is only for a choice that
  equals the current policy.
- The response carries the new version and the card. If the response is
  lost, Control proves the fence from history plus a read-back. An owner or
  narrower cannot read history (it is `sessionAccessAdmins` only), so
  Control reads it through the recovery principal of prerequisite 3. This
  design does not widen who may read history.

## Not changed

Reads, `resolveSession`, the owner and narrower rules for writes that change
something, the 403 for a no-change PATCH without `fence`, reset, and the
directory rules are all unchanged. No policy key is added.

## Tests

Each needs a test before the implementation merges:

| Case | Expected |
| --- | --- |
| Owner fences an untouched session at version 0 | 200, version 1, a reset marker, the card equal to before; every reader's access to summary, events and lists unchanged |
| Then a version-0 PATCH (the delayed default) | 409, `currentVersion: 1`, nothing written |
| Narrower fences at version 0 (the existing "changes nothing" case) | 200, version 1 |
| The same no-change PATCH without `fence` | 403, as today |
| Fence with any access field or `expectedDirectoryVersion` | 400 |
| Fence without `expectedVersion` or `reason` | 400 |
| Fence with a stale `expectedVersion` | 409, nothing written, no history row |
| Fence on a live runtime row | Row copied, version + 1, `runtime: true` |
| Fence on an untouched session, then the operator changes `sessionDefaults` | The session follows the new defaults |
| Fence on an unbound session | Still unbound, no claim added |
| Member who isn't owner, narrower or admin; narrower's launched agent; another workspace's credential; MCP read token | 403, nothing written |
| Narrower on a session claimed in two workspaces and unbound | 403, as for other narrower writes |
| History after a fence | One row: the caller, the new version, before and after, the exact `reason` |
| Two fences racing at the same `expectedVersion` | One 200, one 409 |

## Rollout

The change is additive. A gate without it rejects `fence` as an unknown key
(the PATCH schema is strict) with a 400. Control treats that 400 as "fence
unsupported" and keeps default wiring off. Upgrade the gate before Control
sends fences. To roll back, Control stops sending them first.

## Open questions

1. Reason length. #546 tags writes `<kind>:<key>:<revision>`. The key holds
   an org, a workspace (up to 256 characters), a harness and a session id
   (up to 256), so it can exceed the 200-character `reason` limit. Proposed:
   Control puts a fixed-length digest of the key in `reason`, since the
   history row already names the session. This belongs in #546.
2. Should a fence on an existing reset marker refresh the marker's
   informational fields, or copy them? This design refreshes them, as reset
   does. Authorization ignores them either way.
