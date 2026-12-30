# Telling relay-control that a session started

relay-control can share each new session by its workspace's default audience, for
example with the groups its uploader is in. It needs to hear that a session just
started: `session.created.v1`, on `POST /internal/v1/events/session-created`.
relaygate can send it, because every upload of a gated organization passes through
here. It is off unless these are all set:

| Variable | Value |
| --- | --- |
| `RELAYCONTROL_SESSION_CREATED_URL` | relay-control's URL, ending in `/internal/v1/events/session-created` |
| `RELAYCONTROL_SESSION_CREATED_SECRET` | relay-control's `SESSION_CREATED_INTAKE_SECRET`, at least 32 characters and used for nothing else |
| `RELAYGATE_SESSION_CREATED_ORGANIZATIONS` | comma-separated organization UUIDs, or `*` for every organization that uploads through relaygate |

relay-control needs `SESSION_AUDIENCE_FENCES_ENABLED` and
`SESSION_CREATED_INTAKE_ENABLED`, and relaygate its
`RELAYGATE_SESSION_DEFAULTS_SECRET`. relay-control decides who gets the session,
if anyone; relaygate only reports the start. With a Control client certificate,
the event uses it too.

## When a session counts as new

A first upload proves nothing by itself: it can be old history from a new
computer. relaygate sends the event only if all of this holds:

- The upload is a person's own Desktop delivering to `/v1/delivery/batches`, in a
  listed organization.
- The claim check found nothing in Sessions, and relaygate had no row for the id
  and no adoption hold on it. With `SESSIONS_CLAIM_CHECK=off` nothing is ever sent.
- Within 15 minutes of that claim, Sessions accepted the session's own `session`
  record, whose `first_activity_ms` is at most 15 minutes before the claim, and a
  message or event with a time as recent.
- No record seen for it is older than that, more than 2 minutes in the future, or
  from a second harness. This is what stops a session that was resumed or forked
  under a new id with its old messages.
- The harness is `claude`, `codex` or `cursor`, whose start time is the earliest in
  the transcript. Grok's moves forward when it compacts, so its sessions are left out.

Anything else leaves the session private, and it is not looked at again.

These times come from the uploader's computer. relaygate can't detect a client that
lies about them, but a person can only open their own sessions that way, which they
may do anyway.

## Delivery

The claim and the open question are written in one transaction. The event waits 5
seconds after the evidence is complete, so an old record in the next batch can
still stop it. An old record that arrives after the event was sent can't.

The queue is in relaygate's database and survives a restart. The event's id and
bytes are fixed before the first send and never change, so relay-control recognizes
a repeat. No answer, `401`, `404`, `429` and `5xx` are retried with a growing delay
of up to 5 minutes; `409` and `422` end it. An event not delivered in 24 hours is
dropped. Nothing is sent once someone has set the session's access, it was erased,
or its organization is no longer listed.

Each outcome is logged as `session start` with the event id and a reason. Rows are
in `session_starts` and are removed a week after they end.
