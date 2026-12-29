# Keeping existing sessions readable

Where sessions were readable by the whole workspace before relaygate, adoption
alone hides them: each becomes its uploader's, readable by nobody else unless the
policy's defaults say so. An operator can give the ones nobody has changed a read
grant to one directory group of their own workspace, usually relay-control's
"Workspace members":

```
POST /admin/v1/sessions/access-backfill?dryRun=1
Authorization: Bearer <admin token>
{"workspaceId": "<ws>", "groupId": "<directory group id>", "runId": "<name>", "createdBefore": "<ISO time, UTC>"}
```

- **What it changes.** A session bound to or claimed in this workspace, at access
  version 0, with no `sessionOverrides` entry, gets its present access plus `r` for
  the group, and is bound to the workspace. It has a runtime row from then on, so a
  later change to `sessionDefaults` no longer reaches it. One that already has 64
  grants is skipped (`acl_full`). Any session someone has
  set, reset or fenced is left alone (`changed`).
- **Aggregates.** Reads across all sessions (activity, digests) are refused once
  granted sessions are bound to more than one workspace, as with any group share.
  Rollback removes the bindings its run made.
- **`createdBefore` is required.** New sessions are also at version 0, so without
  it a rerun would open them. It is compared with when relaygate first recorded the
  session (adoption time for adopted ones): use a time after adoption ended and
  before uploads were opened.
- **Uploaders who left.** Their sessions are granted like any other, and the
  uploaders are listed in `uploadersNotInDirectory`. Adoption can leave sessions
  with no owner; the first page counts those, by uploader, in `unreachable.held`.
  `unreachable.noWorkspace` counts sessions with no workspace claim or binding on
  this whole relaygate. Neither kind is changed.
- **Guests** get nothing: relay-control never puts a guest in a directory, and
  mints no session read token for one. Links shared with a guest don't use this
  grant.
- **Resuming.** A page is at most `limit` sessions (default 500, at most 1000). Pass
  `nextAfter` back as `after` until the report has none. Rerunning is safe.
- **Refusals.** `409` if the group isn't an active one of this workspace, the
  directory lease has ended, or `createdBefore` is in the future.

To undo a run, page through:

```
POST /admin/v1/sessions/access-backfill/rollback?dryRun=1
{"workspaceId": "<ws>", "runId": "<name>"}
```

It resets each session that is still exactly as that run left it, so it follows the
policy again. One that someone has changed since is theirs and stays (`changed`).
A rolled-back session is no longer at version 0, so **another backfill skips it**:
check `groupMembers` and the dry run before the first real one. Every grant and
reset is in the session's access history as `svc:session-backfill`, with the reason
`backfill:<runId>` or `backfill-rollback:<runId>`, and in the audit log.
