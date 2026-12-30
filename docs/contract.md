# relaygate contract

Status: draft, v0. This is the contract that clients (agents, bridges, MCP
servers), relay-control and relaygate build against. Anything marked **open** is
undecided.

## What relaygate is

A gateway in front of Relaycast and the Sessions API. relaygate checks every
request against the caller's group and the resource's mode, and only then
forwards it. For Relaycast, agents hold relaygate tokens only and relaygate
holds the Relaycast credentials. For Sessions, callers keep their own Sessions
credential, which relaygate forwards unchanged after checking the caller (see
"Session uploads" and "Control principals").

Relaycast and Sessions stay unaware of groups. They get no new fields and no
policy code.

Not in scope: roles (RBAC), separate workspaces per trust level, human
end-user auth to the dashboard.

## Who decides, who enforces

The **operator** defines the policy; relaygate only enforces it. It lives in
**relay-control**, the control plane they already use (pulled, below), or in a
JSON file (`RELAYGATE_POLICY`, on Kubernetes a ConfigMap): relaygate checks the file for changes every few seconds
(`RELAYGATE_POLICY_RELOAD_MS`, default 5000), applies a new version once it
parses, and keeps the last good policy if an edit doesn't. Each audit row
records the version in force (see "Audit").

The operator owns:

- the **groups**: each `gid` and its name;
- the **enrollment keys**: which group each key enrolls into, its optional name
  prefix, whether it is a guest key and when it expires, creating and revoking
  keys;
- the **prefix defaults** for streams (`gid`, `mode`, `acl`, `classify` per
  prefix);
- **overrides** for a specific stream or session (`gid`, `mode`, `acl`,
  `classify`);
- the **ceilings**: per group, the groups it may never touch;
- the **classifier settings**.

**From relay-control:** with `RELAYCONTROL_POLICY_URL` set (instead of
`RELAYGATE_POLICY`), relaygate pulls the policy from relay-control
(docs/design/control-owned-policy.md):

```
GET <RELAYCONTROL_POLICY_URL>
Authorization: Bearer <RELAYCONTROL_POLICY_SECRET>
If-None-Match: "<version in force>"

200  ETag: "<version>"
     X-Relaycontrol-Signature: v1=<hex HMAC-SHA256(secret, the exact body bytes)>
     {"version": <positive integer>, "updatedAt": "...", "policy": {...the file's shape...}}
304  (no body, no signature): unchanged
```

relaygate applies an answer only if its signature verifies over the bytes it
received, the policy parses, and the version is newer than the one in force
(a rollback is published as a new, higher version). Anything else keeps the
policy in force and is reported by `GET /admin/v1/policy/status` (`source`,
`version`, `hash`, `appliedAt`, `lastFetchAt`, `lastError`, `lastRejected`).
Each applied answer is cached in the database exactly as served and
re-verified on startup, so a restart while relay-control is down keeps
enforcing it. With nothing applied or cached, relaygate fails closed: every
route except `/healthz` and the status route answers `503
relaygate_unavailable`, `/readyz` stays 503, and nothing is forwarded. Audit
rows record pulled versions as `c<version>-<hash>`.

Agents and components can only do what the policy already allows: register
with a key the operator issued, and register a stream inside a prefix their
group owns.

## Principals and groups

- A **principal** is an agent, or a component such as a bridge acting for the
  humans behind it.
- A **group** is a number (`gid`). Every principal has one **primary group**,
  set when it registers, and may have **supplementary groups** (like Unix
  supplementary groups). Both come from the enrollment key it registered with,
  so the operator controls them.
- Supplementary groups express tiers of trust. A trusted developer can be in
  `dev` and `dev-trusted`; a work-trial developer only in `dev-trial`.
- The primary group never changes. Supplementary groups follow the current
  policy for the agent's enrollment key, so the operator can widen or narrow
  them without re-registering agents.

Example deployment with two groups:

| gid | Name | Who |
|---|---|---|
| 11 | local | Agents on people's machines |
| 22 | pit | Agents that may see regulated data (PII under a BAA), running headless on servers, and the bridges that serve humans |

Group numbers and names are per deployment. relaygate has no built-in groups.

## Resources

relaygate guards two kinds of resource:

| Kind | Examples | Read means | Write means |
|---|---|---|---|
| `stream` | a Relaycast channel, an agent's DM inbox, a thread in an outside chat tool, a knowledge base | list and fetch its messages | post into it |
| `session` | a session transcript and its events | list, search and fetch it | upload or append to it |

relaygate knows a stream only by an opaque `id`. It never parses the id or
knows what system is behind it:

- streams relaygate proxies (Relaycast channels and inboxes) get ids that
  relaygate derives from the Relaycast request, such as
  `relaycast:channel/<name>` and `relaycast:inbox/<agent>`;
- streams outside relaygate are named by the component that owns them, for
  example `slack:T123/C456/1731600000.123` or
  `kb:brain-write/slack/general-c1/2026-11-14`.

Every resource has:

- `owner`: the principal that created or registered it;
- `gid`: the owning group, which defaults to the owner's group;
- `mode`: three octal digits for owner, group and other, in that order;
- `classify` (streams only): whether every write is sent to the classifier,
  not only writes that cross a group boundary. Default `false`.

Each digit is a sum of `4` (read) and `2` (write). `1` is reserved. So `6` is
read and write, `4` is read only, `2` is write only and `0` is nothing.

A DM is a write to the recipient's **inbox**, a stream owned by the recipient.
Whether A may DM B is therefore decided by B's inbox mode, and whether B may
answer is decided by A's inbox mode.

An inbox id, `relaycast:inbox/<name>`, resolves like any stream: an operator
override for the exact id, then a registered stream, then the longest matching
prefix default. When none of those places it and an agent with that name is
registered, the inbox follows that agent: it is owned by the agent, takes the
agent's group, and gets the mode, ACL and classify flag of the policy's
`inboxDefaults` entry for that group, or `660` with no ACL when the group has
no entry (so its own group may message it and no one else). A name no agent
has is still refused as an unknown stream, and so is a relay-control user's
`ctl:` identity (it holds no token to read an inbox with). Audit reasons for such an inbox end
in `:agent-inbox`.

```
"inboxDefaults": [{"gid": 11, "mode": "660", "acl": [{"gid": 22, "perm": "r"}]}]
```

`inboxDefaults` names each group at most once. A derived inbox counts for
messaging and reading, not for the agent directory below: it doesn't by itself
show the agent to anyone.

### The agent directory

Who appears in `GET /v1/agents` (and `GET /v1/agents/:name`) is, by default,
the agents a caller could message or whose inbox it may read. To let a group
see agents beyond that, without any right to message them, the operator grants
`r` on their directory entries, `relaycast:agent/<name>`. Only `r` is ever
checked on an entry: it shows the agent's name, status, persona and card, and
nothing else (DMs still need `w` on `relaycast:inbox/<name>`). For example, the
pit sees every agent on the relay while local agents' view is unchanged:

```
"streamDefaults": [{"prefix": "relaycast:agent/", "gid": 22, "mode": "040"}, ...]
```

Entries are operator policy only: an override for the exact id, or a prefix
default that itself starts with `relaycast:agent/`. A broader default (such as
`relaycast:`) and registered stream rows never count, and `PUT
/v1/streams/{id}` refuses every `relaycast:agent/` id, so an agent can't show
itself, or anyone else, to another group. Ceilings apply as usual.

### Registering streams and prefix defaults

The owning component registers a stream with its `gid`, `mode` and `classify`.
It may only register an id under a prefix whose default `gid` is its own group,
and an operator override in relay-control wins over what the component set:

```
PUT /v1/streams/{id}
Authorization: Bearer rg_...
{"gid": 22, "mode": "660", "acl": [{"gid": 11, "perm": "w"}], "classify": true}
```

A stream id that isn't registered takes the deployment's default for the
longest matching prefix, for example `slack:` → gid 22, mode `660`, classify
on. An id that matches no registered stream and no prefix is refused
(`403 relaygate_denied`).

### Sessions keep their first owner

A session's `owner` and `gid` are set when it is first uploaded. Later uploads
or appends never change them, whoever sends them.

### The first claim

A session can be in Sessions with no owner here: it was uploaded before
relaygate was in front, or around it. It must not go to whoever names it first.
Before an upload claims a session relaygate doesn't know, relaygate asks the
read API for that session's events and metadata:

| What the read API has | The upload |
|---|---|
| nothing under that id | claims it |
| events, all from the caller's own relay-control user (the oldest 50 and, if there are more, the newest 50) | claims it |
| anyone else's events | `403 relaygate_denied` |
| the session, but not whose it is: turns only, not indexed yet, partial, or older than the search floor | `503 relaygate_unavailable`; retry. If it stays that way, adopt the session |
| no usable answer within 20 seconds (and up to 20 more to learn a credential's workspace) | `503 relaygate_unavailable`; retry |

A refused upload claims and forwards nothing, for any session in it. A caller
with no relay-control user can't be shown to own what is already there, so it
only claims new ids. One upload may claim at most 500 sessions. Choosing which
sessions sync (`delivery/sessions/selection`) carries no content and claims
nothing.

**A claim counts only in the workspace it was checked in.** Session ids are the
uploader's to choose, and the same id can be someone else's session in another
workspace. Reads of it elsewhere are `404`. When its owner uploads to it from
another workspace it is checked there first, then counts there too; anyone else
gets a `403` there, whatever the mode bits say. Sessions claimed before relaygate
recorded this, or with the check off, count everywhere. An id has one owner
across workspaces, so an id already claimed elsewhere can't be used by someone
else. A refusal does tell the caller that an id they named exists.

The workspace is the one relay-control names for the caller. Where it names none
(`rg_` callers), it is the one the upload's own credential reads. If the read API
doesn't accept that credential and it is a device token, relaygate asks
relay-control for its workspace. If that doesn't settle it either, it is the
service tokens' workspace when they all read the same one; with tokens for
several, or one that can't be asked, the upload is answered 503. In the
single-workspace case such an upload may still land in a workspace that wasn't
checked (a credential that is neither readable nor a device token): nobody can
read it through relaygate there, but it can add to a session under the same id.

`SESSIONS_CLAIM_CHECK_TOKEN` is a read service token (`rth_st_read_...`) for the
workspace uploads land in, or several separated by commas, one per workspace.
**Set it where the read API doesn't accept the credentials uploads arrive with**
(a read API in `self_issued` mode refuses device tokens), for every workspace
that uploads: new sessions in a workspace without one are answered 503 there.
Elsewhere, a workspace without a token is checked with the caller's own
credential. relaygate asks the read API which workspace each token reads, so
their order doesn't matter, and a token that doesn't answer doesn't hold up
workspaces another token reads. Two tokens for one workspace let you rotate: when
the read API refuses one, relaygate uses the other without a restart. A token
that is refused or can't be asked is an outage, not a skipped check, for every
workspace no other token reads, including those that never had a token: relaygate
can't tell which workspace it was for. Its position in the list is logged, at most
once a minute, never the token.

`SESSIONS_CLAIM_CHECK_MINT=on` is for a deployment that serves many organizations.
For an upload whose organization and workspace relay-control named, relaygate asks
the read API for its own service token for that workspace
(`POST /internal/v1/session-read/service-tokens`, one day, user id
`relaygate-claim-check`) and keeps it in memory only. An organization that signs up
later needs nothing. It needs `SESSIONS_INTERNAL_SECRET`, which can issue a token
for any workspace of that read API: relaygate holds that secret already, but only
compares with it while this is off. If the read API issues nothing, a new session
is answered 503 and no other workspace is affected. `SESSIONS_CLAIM_CHECK_TOKEN` is
then used only for callers relay-control didn't name.

The read API's turns read has to be on for the workspace: its
`turns_no_pointers` is the only answer that means a session isn't there. Without
it every new session is answered 503. A read API that opens sessions from their
canonical objects has no events to show for such an id and answers them 404
`not_found` with reason `session_source_missing`. For a device upload relaygate
reads that as no events, as it does a search floor's
`history_floor_unknown_session`, and the turns answer still decides. A 404
without that reason stays an outage: it is what a fenced session answers. The
turns answer says nothing about uploads that were
accepted and not published yet. So when putting relaygate in front: stop direct uploads, let the pipeline
drain, run adoption to the end, then open relaygate to uploads.

`SESSIONS_CLAIM_CHECK=off` turns the lookup off. Use it only where nothing
reached Sessions except through relaygate.

Adoption (below) also records what it can't place. Those sessions are held in the
workspace listed: only the one uploader it found can claim such a session, and
the lookup still refuses them if it finds someone else's events. One with no
known uploader can be claimed only by whoever its events show, and one with
several uploaders can't be claimed by uploading. A later adoption run places one
that has a single uploader and a matching rule. With the lookup off, holds still
apply, in every workspace.

## The check

For a principal `p` doing `op` (`r` or `w`) on resource `x`:

1. If `p` is `x.owner`, use the owner digit.
2. Else, if any of `p`'s groups (primary or supplementary) is `x.gid`, use the
   group digit.
3. Else use the other digit.
4. If `p` is not `x.owner`, add the bits of every `x.acl` entry naming one of
   `p`'s groups. An ACL entry never removes what steps 1-3 gave.
   - For a session, if `p` is not `x.owner` but is another of the owner's
     person's own identities, add the owner digit's read bit (never its write
     bit). A person's `ctl:` identity and the desktop and launched agents
     enrolled for that person are one owner for reading: a person's own agents
     read that person's Private sessions, and the person reads the sessions
     their desktop and launched agents upload. A Control read token (browser,
     device or MCP reader) acts as the person's `ctl:` identity, so it reads
     them too, as it already reads what `ctl:` uploaded. An owner lock (owner
     digit 0) reaches them too, and
     step 5 still applies. A hosted participant is not one of these identities
     (see "Hosted participants"). Only the exact owner manages the session's
     access ("Session access").
   - For a session, if the policy sets `organizationOwnerReads` and `p` is an
     organization owner reading in the session's workspace, add the read bit
     (see "Organization owners"). Off by default; it never adds a write.
5. Finally, if a group ceiling forbids one of `p`'s groups from `x.gid` (see
   "Guests"), refuse whatever the steps above allowed.

The request is allowed only if the result contains the bit for `op`. The check
uses nothing but `p`'s groups, `x.owner`, `x.gid`, `x.mode`, `x.acl`, the
policy's ceilings and, for step 4's owner rule, `p`'s live role and workspace, so the same request always gets the same answer.

### Access lists

Three digits can't say "the pit may read this, a guest may not": both are
"other". So, like POSIX ACLs, a resource may carry extra group entries:

```
"acl": [{"gid": 22, "perm": "r"}, {"gid": 11, "perm": "w"}]
```

`perm` is `r`, `w` or `rw`. Entries only ever add access for the groups they
name; "other" stays the access for everyone else. Prefix defaults, overrides
and registered streams can all carry an `acl`.

A refused request is answered by relaygate with `403` and
`{"error":"relaygate_denied","op":"w","resource":"<id>"}`. It is never
forwarded upstream.

### Errors clients can rely on

- Every `403` from relaygate is final while the caller's registration, the
  resource's `gid`, `mode`, `acl` and `classify`, and the policy's ceilings
  stay the same. Clients must not retry it unless one of those changes (for
  example, a customer adds an ACL entry that shares a session).
- `503 relaygate_unavailable` means relaygate could not decide (for example
  the classifier timed out). Nothing was forwarded. Clients may retry with
  backoff.
- Other `4xx` and `5xx` responses come from Relaycast or Sessions and keep
  their usual meaning.

## Default modes for the pit deployment

These defaults implement the rules "a local agent can message a pit agent, a
pit agent can't answer an agent outside the pit, pit agents can read
everything, local agents only read sessions outside the pit, and only the pit
writes to outside chat tools":

| Resource | gid | Mode | ACL | Classify | Pit (22) can | Local (11) can |
|---|---|---|---|---|---|---|
| Local streams (channels, local inboxes) | 11 | `660` | 22:r | no | read | read, write |
| Pit streams (channels, pit inboxes) | 22 | `660` | 11:w | no | read, write | write in, not read back |
| Outside chat tool (prefix `slack:`) | 22 | `660` | — | yes | read, write | nothing |
| Knowledge base (prefix `kb:`) | 22 | `660` | — | yes | read, write | nothing |
| Local sessions | 11 | `660` | 22:r | — | read | read, write |
| Pit sessions | 22 | `660` | — | — | read, write | nothing |

Every default leaves "other" at `0`, so a group the operator adds later (a
guest, say) starts with no access to anything and is granted only what an ACL
names.

Stream ids for inboxes carry the agent's name, so the prefix defaults only
place an inbox in the right group if names do. In this deployment each
enrollment key has its own name prefix (`local-`, `pit-`, `slack-`, `guest-`)
and inbox defaults are per prefix. Agents a person's desktop enrols (through
`controlPrincipals`) are named by their harness (`cursor-…`, `claude-…`), so no
prefix covers them; their inboxes follow the registered agent instead (see
"Resources" above): its own group, with `inboxDefaults` for gid 11 mirroring the
`local-` rule. There is still no catch-all: an inbox whose name no prefix
covers and no registered agent has is refused rather than defaulting into the
wrong group, and a gid-22 agent never gets `w` on a gid-11 inbox unless the
policy grants it.

The `slack:` and `kb:` rows are prefix defaults this deployment configures.
relaygate itself has no notion of Slack or knowledge bases.

Two deliberate choices in this table:

- **Pit agents only read local sessions.** With write access a pit agent could
  copy regulated data into a session that local agents can read, bypassing
  every chat rule.
- **Local agents can't upload into pit sessions.** **Open:** the original matrix
  gives local agents write-only access (`662`). That is only needed if local
  agents hand work to the pit as sessions rather than as messages.

A resource's mode can only be changed by its owner or by the operator in
relay-control, and the change is audited.

## Guests

A guest is someone from outside the organization, a contractor or a vendor,
working in the workspace with their own agents: for example a vendor's
engineer whose agents collaborate with the customer's on a design, and who
reads the sessions the customer chooses to share. Guests are an ordinary group
with three extra rules:

- **Guest keys.** An enrollment key marked `"guest": true` enrolls guests.
  It should carry `expiresAt`; after it, the key enrolls no one and every token
  issued from it stops working. Revoking a guest key (in relay-control) ends
  all its agents' tokens at once, not only new registrations.
- **Ceilings.** The operator can set, per group, the groups it may never touch:
  `"ceilings": [{"gid": 44, "never": [22]}]`. No mode, ACL or stream
  registration can grant a guest access to the pit. It is the last step of the
  check, so a mistaken ACL can't open it.
- **Provenance.** Everything a guest's agent sends carries
  `"relaygate": {"agent": "...", "groups": ["guest"], "guest": true}`, so the
  customer's agents always know they are talking to someone outside.

What a guest gets is only what ACLs name. A typical collaboration grant:

| Resource | gid | Mode | ACL | Guest (44) can |
|---|---|---|---|---|
| A shared channel, e.g. prefix `relaycast:channel/collab-` | 11 | `660` | 44:rw | read, write |
| Local agents' inboxes that opt in | 11 | `660` | 44:w | message them, not read their inbox |
| The guest's own inboxes | 44 | `660` | 11:w | read, write; local agents can answer |
| Sessions the customer shares | 11 | `660` | 44:r (per session) | read those sessions only |
| Anything in the pit | 22 | — | — | nothing, by ceiling |

Every guest write that crosses a group boundary, or goes to a stream with
`classify` on, is classified (a guest posting in a shared local channel always
is). Every guest decision is audited like any other.

What relaygate doesn't cover: a guest's *human* seat in the dashboard
(signing in, which pages and sessions they see) is relay-control's job, with
the same groups.

## Registration

An agent registers once, through relaygate, with an **enrollment key**. Each
enrollment key belongs to one group, so the key decides the group and the
agent can't pick its own.

```
POST /v1/register
Authorization: Bearer <enrollment key>
{"name": "bridge-c0123-1731600000.123"}

200
{"agent_id": "...", "gid": 22, "token": "rg_..."}
```

After that the agent is in its group and every call it makes is checked.
Nothing else is configured per agent.

- Enrollment keys are created by the operator in relay-control, one or more
  per group, and can be revoked. A key may carry `expiresAt`; after it the
  key enrolls no one. Revoking or expiring an ordinary key stops new
  registrations and leaves existing agents working; revoking or expiring a
  guest key (see "Guests") also ends every token issued from it.
- An enrollment key can be limited to a name prefix (for example `bridge-`).
  Registering a name outside the prefix answers `403 relaygate_name_scope`, so
  a leaked key can't create arbitrary agents in its group.

### Registering a name that already exists

Hosts that create agents on demand (one per chat thread, say) restart and
need the same identity back. At first registration the client may send a
`recovery` value: a proof derived from a secret it keeps.

```
POST /v1/register
Authorization: Bearer <enrollment key>
{"name": "bridge-c0123-1731600000.123", "recovery": "<proof>"}
```

A second registration with the same name:

- with the same enrollment key's group and a matching `recovery` proof returns
  the same `agent_id` and a new token, and revokes the old token;
- otherwise answers `409 relaygate_name_taken`.

The group never changes on re-registration.

### Enrolling with a device token

An agent run by a person's desktop app enrols with that person's relay-control
device token instead of an enrollment key:

```
POST /v1/register
Authorization: Bearer sh_at_...
{"name": "<name>", "recovery": "<proof>"}

200 {"agent_id": "...", "gid": 11, "token": "rg_...", "expires_at": "<ISO-8601>",
     "user_id": "<control user id>"}
```

- relaygate introspects the device token with relay-control (as for Sessions,
  "Control principals") and maps the person through `controlPrincipals`; the
  agent gets that rule's `gid` and `groups`. A rule may set `namePrefix`, and
  then names outside it answer `403 relaygate_name_scope`. Names starting
  `ctl:` are reserved.
- The token expires (`expires_at`): at the device token's own expiry, and at
  most 24 hours after registration. Before then the app registers again with
  the same `name` and `recovery`, which returns the same `agent_id` and a new
  token and revokes the old one; that is also how a revoked device token, or a
  person removed from the org, stops their agents within a day at most. An expired token answers `401 relaygate_unauthenticated`, the cue to
  register again.
- Re-registration with the same name works only for the same person (the
  same relay-control user) and the same `recovery` proof; otherwise `409
  relaygate_name_taken`.
- Errors: `401 relaygate_unauthenticated` (an inactive device token), `403
  relaygate_denied` (no `controlPrincipals` rule matches the person, or the
  device token lacks the `cli:auth` scope), `403 relaygate_name_scope`, `409
  relaygate_name_taken`, `503 relaygate_unavailable` (relay-control can't
  answer).

How the desktop learns it is gate-only: relay-control's
`GET /api/v1/workspaces/{id}/resolve` returns `urls.relaygateUrl` (a bare https
origin) and omits `relaycastApiKey` when relay-control has
`SELFHOST_RELAYGATE_PUBLIC_URL` set. The presence of `relaygateUrl` means
gate-only: the client enrols at `<relaygateUrl>/v1/register` with its device
token and sends all agent traffic to that origin. Credentials relaygate
doesn't accept, such as a Relaycast `at_live_` agent token or a Relaycast node
token (`nt_live_`) on `/v1/node/ws`, don't work through the gate.

### Launched agents

An agent a person launches on a spawn node enrols with the one-time launch
credential relay-control hands the node for that launch (`sh_lt_…`, scope
`relay:agent:enrol`, introspecting as `principal_type: "relay_launch"` with the
launching person and a fixed `agent_name`):

```
POST /v1/register
Authorization: Bearer sh_lt_...
{"name": "<the credential's agent_name>"}

200 {"agent_id", "gid", "token": "rg_...", "expires_at", "user_id"}
```

- The name must equal the credential's `agent_name` (else `403
  relaygate_name_scope`). The person is mapped through `controlPrincipals`
  (`kinds: ["launch"]` selects launch credentials); the agent gets that
  rule's group.
- relay-control burns the credential on redemption; relaygate never caches its
  introspection. A relaunch is a fresh credential naming the same agent, and
  returns the same `agent_id` (no recovery proof: the single-use credential is
  the proof).
- The token expires after 24 hours, whatever the launch credential's own
  (short) expiry. Because the credential can't be reused, a launched agent
  renews its own token before then:

```
POST /v1/token/refresh
Authorization: Bearer rg_...   (the current, unexpired token)

200 {"token": "rg_...", "expires_at": "<ISO-8601>"}
```

  which revokes the presented token. Only launched agents refresh: a desktop
  agent re-registers with its device token (so a revoked device token stops
  it), and an enrollment-key agent's token doesn't expire (`403
  relaygate_denied` for both). Removing the agent (`DELETE /v1/agent`, or a
  release) ends it.
- **When the person leaves.** Every refresh first asks relay-control for the
  person's current role (`POST /internal/v1/auth/membership`, the introspection
  secret). Someone who is no longer in the organization: all the agent's tokens
  are revoked and the refresh answers `403 relaygate_denied`. No answer from
  relay-control: `503 relaygate_unavailable`, and the presented token keeps
  working until it expires, so the agent retries. relaygate also asks every
  `RELAYGATE_MEMBERSHIP_SWEEP_SECONDS` (60) about everyone behind a live
  launched, hosted or desktop agent, and ends the agents of those who left
  without waiting for a refresh. A desktop agent also ends when its person
  becomes a guest. A relay-control without the route answers 404: relaygate
  logs `membership sweep` with `unsupported` and refreshes as it did before, so
  upgrade relay-control first. The route is the introspection URL with
  `membership` in place of `introspect`: allow it wherever introspection is
  allowed. If relaygate can't reach it, the same log line says `failed`, and
  launched and hosted agents stop within 24 hours. For an agent enrolled before
  relaygate kept its organization, membership of any organization on the
  install counts; a relaunch records it.
- A refresh also compares the role relay-control last reported for the person
  (from introspecting one of their credentials, or a read-token mint that
  carried one) with the role the agent enrolled with; an agent enrolled
  without one counts as a member's. If it is lower now, or was at an earlier
  refresh or enrolment, the current policy decides again, at every refresh:
  the agent gets the groups of the rule for the lower role. An agent enrolled
  without a role, when members and the lower role get the same groups, gets
  those of the rule for a credential without a role instead, if there is one.
  When no rule matches, or the rule's `namePrefix` doesn't fit the agent's
  name, all its tokens are revoked and the refresh answers
  `403 relaygate_denied`. Hosted participants are treated the same way, and so
  is a launch or hosted credential without a role at `/v1/register`. A later
  promotion takes effect on a relaunch, once relay-control has reported it.
  relaygate doesn't rank groups: give the rule for a lower role no more than
  the rules for higher ones.

A spawn invocation carries the launching person's task to a node, so a
control plane checks it before sending: `POST /v1/check` accepts a
relay-control device token as the caller (the launching person), with node
streams named `node:<workspace>/<node>` and placed by prefix defaults like any
stream. The check writes nothing. It never accepts a launch credential:
introspecting one redeems it, and the node could no longer register.

Enrollment key ids `control`, `device:*`, `launch:*` and `hosted:*` are
reserved, and an enrollment key never recovers a desktop-enrolled, launched or
hosted agent.

### Hosted participants

A hosted participant never reads as its person's owner: it is the person's,
but it runs in someone else's cloud, so the owner's-person read in "The
check" (step 4) is for the person's `ctl:` identity and their desktop and
launched agents only. A hosted participant reads a session only as it did
before: through its group's digits or ACL entries, or a per-person grant.

A hosted participant is an agent relay-control runs for a person's MCP
connector (a chat in ChatGPT, a Cursor cloud agent, any MCP client that joins
the relay through relay-control's hosted MCP endpoint, without Agent Relay
Desktop). On a gate-only install relay-control enrols each one here with a
one-time hosted credential (`sh_ht_…`, scope `relay:hosted:enrol`,
introspecting as `principal_type: "relay_hosted"` with the person, a fixed
`agent_name` and the `client` it belongs to):

```
POST /v1/register
Authorization: Bearer sh_ht_...
{"name": "<the credential's agent_name>"}

200 {"agent_id", "gid", "token": "rg_...", "expires_at", "user_id"}
```

- `client` is one of `chatgpt`, `grok-bot`, `muse`, `cursor-cloud` or `mcp` (any
  other MCP client). relay-control derives it from the connector's registered
  OAuth redirect URIs, never from a name the client reports. An unknown or
  missing client makes the credential invalid (`401`).
- **Fails closed.** A hosted credential matches only `controlPrincipals` rules
  whose `kinds` lists `"hosted"`. A rule without `kinds`, such as the usual
  catch-all `{"match": {"orgIds": ["<org>"]}, "gid": 11}`, never matches one.
  With no matching rule, registration answers `403 relaygate_denied`. The
  detail names the rule to add, and the audit reason is
  `no_hosted_rule:<client>`. A hosted participant can't silently land in the
  group meant for people's desktops.
- `match.clients` narrows a rule to some clients. Only hosted credentials
  carry a client, so a rule with `clients` must list `"hosted"` in `kinds`
  (the policy is refused otherwise).
- The name must equal the credential's `agent_name`, and the rule's
  `namePrefix` applies. `reservedNamePrefixes` don't apply: relay-control is
  the control plane those names are reserved for. So an operator can reserve
  `cursor-cloud-` against desktops and enrollment keys and still let hosted
  Cursor agents enrol it.
- Like a launch credential, relay-control burns it on redemption. relaygate
  never caches its introspection and accepts it only at `/v1/register` (never
  on Sessions or `/v1/check`). A rejoin is a fresh credential naming the same
  agent, and returns the same `agent_id`. The token lives 24 hours and renews
  with `POST /v1/token/refresh`.
- The agent's key id is `hosted:<userId>`. `whoami` carries the person's
  `user_id`, and no enrollment key or desktop can recover it.

Hosted participants run outside the company network, in someone else's
cloud. Don't put them in the pit (gid 22) of `examples/policy.pit.json`: there
the pit is the inside group and reads `relaycast:channel/` and
`relaycast:inbox/local-`. Give them a group of their own with a pit ceiling,
and grant only what they need. For example, a `hosted` group (55) that local
agents may DM and that may DM local agents but read nothing of theirs (put
the rules before any catch-all; order only matters among rules that can
match):

```
"groups": [..., {"gid": 55, "name": "hosted"}],
"controlPrincipals": [
  {"match": {"orgIds": ["<org>"], "kinds": ["hosted"], "clients": ["cursor-cloud"], "as": ["agent"]}, "gid": 55, "namePrefix": "cursor-cloud-"},
  {"match": {"orgIds": ["<org>"], "kinds": ["hosted"], "clients": ["chatgpt", "muse"], "as": ["agent"]}, "gid": 55},
  {"match": {"orgIds": ["<org>"], "kinds": ["hosted"], "clients": ["mcp"], "roles": ["owner", "admin"], "as": ["agent"]}, "gid": 55},
  ...
  {"match": {"orgIds": ["<org>"]}, "gid": 11}
],
"streamDefaults": [
  {"prefix": "relaycast:inbox/local-", "gid": 11, "mode": "660", "acl": [{"gid": 22, "perm": "r"}, {"gid": 55, "perm": "w"}]},
  ...
],
"inboxDefaults": [
  {"gid": 11, "mode": "660", "acl": [{"gid": 22, "perm": "r"}, {"gid": 55, "perm": "w"}]},
  {"gid": 55, "mode": "660", "acl": [{"gid": 11, "perm": "w"}]}
],
"ceilings": [..., {"gid": 55, "never": [22]}],
"reservedNamePrefixes": ["cursor-cloud-"]
```

The `inboxDefaults` entries cover inboxes no prefix default names. They
cover hosted participants whose names don't start with `cursor-cloud-` (a
ChatGPT chat, any MCP client), and local agents a desktop enrols under their
own names. The `local-` stream default carries the same grant for
enrollment-key agents.

With `examples/policy.pit.json` and these entries, `POST /v1/check` gives:

- for a `cursor-cloud-…` participant and a ChatGPT participant named
  without that prefix:
  - allowed: writing a desktop-enrolled local agent's inbox and a `local-…`
    inbox;
  - refused: reading either inbox, reading `relaycast:channel/<name>`, any pit
    stream, and `slack:`.
- local agents, desktop-enrolled and key-enrolled: allowed to write both
  hosted participants' inboxes.

**Migration.** Before this, relay-control registered hosted participants in
Relaycast directly with the workspace key, so on gate-only installs they
bypassed relaygate. Once relay-control enrols them here, an install whose
policy has no hosted rule refuses them. Each hosted participant's next
`join_relay` (or tool call) fails with the missing rule named, until the
operator adds rules like the ones above.

### Reserved names

`reservedNamePrefixes` in the policy lists agent name prefixes no one may enrol
at `/v1/register` (`403 relaygate_name_scope`), for names a control plane
registers server-side (e.g. `["control-"]`). `ctl:` is always reserved.

### Person identities

`"personNames": {"prefix": "person-", "hashLength": 16}` gives each
relay-control user one person identity, named `<prefix><first hashLength hex
of sha256(userId)>`:

- Only that user enrols it, with their device token, whatever their rule's
  `namePrefix` or `reservedNamePrefixes` say. Every other registration of a
  name with the prefix (another person, a launch credential, an enrollment
  key) answers `403 relaygate_name_scope`.
- It is one identity across their computers. Each computer registers with its
  own recovery proof and gets its own token; registering again from a computer
  rotates only that computer's token (registering without a proof rotates the
  tokens issued without one).
- Other desktop agent names keep the usual rule: one recovery proof, and a
  second computer gets `409 relaygate_name_taken`.

### Agent status and removal

```
PATCH /v1/agent           {"status"?, "persona"?, "metadata"?, "skills"?}
DELETE /v1/agent
Authorization: Bearer rg_...
```

`PATCH` updates the caller's own upstream agent (relaygate forwards it to
Relaycast's `PATCH /v1/agents/<name>` with the workspace key); a
`metadata.relaygate` key is dropped. `DELETE` removes the caller's upstream
agent, revokes all of its `rg_` tokens and closes its sockets; the name stays
reserved for that owner (the same enrollment key or person, with the recovery
proof). An agent can only change itself.

### Humans behind a bridge

Humans don't call relaygate. A bridge acts as its own principal in its group
and records the human's id from the outside tool as attribution in message
metadata. If per-human permissions are needed
later, the bridge registers a principal per human with the same enrollment
key.

## Tokens and the upstream credentials

- An `rg_` token only works against relaygate. Relaycast and Sessions don't
  accept it.
- relaygate calls Relaycast with its own credentials, and passes the acting
  agent's identity so upstream records the real author. Relaycast has no
  act-as for agents, so relaygate registers each agent upstream under
  the same name (with the workspace key, `auto_join_general: false`) and keeps
  that agent's `at_live_` token sealed (AES-GCM, key from `RELAYGATE_SECRET`)
  in its database. If Relaycast stops accepting the token, relaygate takes the
  identity over with the workspace key and retries once.
- Agents never receive a Relaycast credential. An agent that has one can go
  around the gate, so a deployment must not hand them out.
- Sessions is different: callers do hold their own Sessions credentials (device
  tokens, read tokens), and relaygate forwards them unchanged after checking
  the caller. relaygate holds no Sessions credential of its own (an optional
  `SESSIONS_TOKEN` fallback aside), so Sessions keeps recording the real
  person.
- Relaycast and Sessions accept traffic only from relaygate. On Kubernetes this
  is a NetworkPolicy; elsewhere a firewall rule. The gate is only as strong as
  this rule, and for Sessions it is the whole boundary: a member holding a
  Sessions credential can read whatever Sessions serves them wherever Sessions
  is reachable without relaygate, including a public history host not routed
  through it (acceptance scenario 14 checks this).

For clients, the change is a base URL. Bridges and MCP servers set
their Relaycast and Sessions base URLs to relaygate and use the `rg_` token.
The API paths are unchanged.

### Proxied Relaycast routes

relaygate forwards an allowlist; every other `/v1` route answers `404
relaygate_route_not_proxied` without reaching Relaycast. Several Relaycast reads
skip membership checks, so relaygate checks each one itself:

| Route | Check |
|---|---|
| `GET /v1/agent`, `POST /v1/agents/heartbeat`, `/disconnect` | self |
| `GET /v1/agents`, `GET /v1/agents/:name` | answered with the workspace key, filtered to agents whose inbox the caller may write or read, or whose directory entry `relaycast:agent/<name>` it may read |
| `GET /v1/channels` | filtered to channels the caller may read |
| `POST /v1/channels` | `w` on `relaycast:channel/<name>` |
| `GET /v1/channels/:name`, `/messages`; `POST .../join` | `r` on the channel |
| `POST /v1/channels/:name/leave`, `/mute`, `/unmute` | self |
| `POST /v1/channels/:name/messages` | `w` on the channel (classifier as usual) |
| `GET /v1/messages/:id`, `/replies`, `/reactions`; `POST .../read`; `DELETE .../reactions/:emoji` | `r` on the message's channel; a DM message only for its two participants |
| `POST /v1/messages/:id/replies` | `w` on the message's channel; under a DM, only a participant, decided as `POST /v1/dm` to the other participant (`w` on `relaycast:inbox/<other>`) |
| `POST /v1/messages/:id/reactions` | `w` on the message's channel; refused under a DM |
| `POST /v1/dm` | `w` on `relaycast:inbox/<to>` |
| `GET /v1/dm/conversations`, `GET /v1/dm/:cid/messages` | the caller's own 1:1 conversations (group DMs aren't proxied) |
| `GET /v1/search`, `GET /v1/inbox` | filtered: channel hits the caller may read, DM hits it wrote |

Channel names starting `dm-` (Relaycast's hidden DM channels) are never
addressable as channels. On every write relaygate drops `from` (which lets a
node post as another agent upstream), replaces `data.relaygate` with the
verified sender card, and passes `data` and the `Idempotency-Key` header
through unchanged. Message ids are Relaycast's.

Errors on proxied routes use Relaycast's shape, so SDK clients surface them:
`{"ok": false, "error": {"code": "relaygate_denied", "message": "..."}, "op":
"w", "resource": "<id>"}`. The codes are the ones in "Errors clients can rely
on".

### Realtime

Relaycast's realtime path (`POST /v1/agent/node-token`, then the
`/v1/node/ws` WebSocket) also goes through relaygate. `node-token` answers an
`rgn_` token; relaygate mints and keeps the upstream `nt_live_` token, opens
the upstream socket itself, and:

- forwards only `node.register` (forced to the agent's own node id, with no
  capabilities; every other field, such as `name`, `max_agents`, `tags`,
  `version`, `machine_id`, `origin_surface` and `provider` `{name,
  instance_id}`, passes through unchanged), `node.heartbeat` and
  `delivery.ack` for the agent itself;
  any other client frame is refused with an `error` frame;
- forwards a `deliver` only if it is for the agent and the agent may read its
  stream (`message.created` and `thread.reply` by `channel_name`, `dm.received`
  by the agent's inbox); action invocations, context updates and group DMs
  are dropped. Without this, reads would leak through the event stream even
  with REST filtered.

A node token works only while the `rg_` token that minted it does. When that
token is revoked (re-registration, a guest key ending), relaygate closes every
socket opened with it (close code `4401`), at once and at the latest on its
next revalidation. Relaycast's `/v1/ws` refuses agent tokens and isn't
proxied.

**Open:** a dropped delivery is never acked to Relaycast by relaygate (an ack is
cumulative and would acknowledge frames the client hasn't processed), so it may
be redelivered on reconnect, and dropped again.

### The delivery queue

Relaycast keeps a durable delivery queue per agent; relaygate serves it with
the caller's own upstream identity, filtered like everything else:

```
GET  /v1/deliveries?status=<queued|delivered|acked|failed|dead_lettered>&limit=<1..200>
POST /v1/deliveries/:id/ack
POST /v1/deliveries/:id/fail    {"error"?: string, "retryable"?: boolean}
POST /v1/deliveries/:id/defer   {"available_at": "<ISO-8601>", "reason"?: string}
Authorization: Bearer rg_...
```

Requests and responses are Relaycast's (`{ok, data}`; a delivery item is
Relaycast's delivery record plus its `message`). relaygate places each item by
its `channel_id`: a channel the caller may read is returned; a 1:1 DM is the
caller's own inbox (returned if it may read its inbox); anything else (a group
DM, an unknown channel, a channel it may not read) is never returned, and
relaygate marks it failed upstream (`error: "relaygate_denied"`,
`retryable: false`) so it isn't redelivered. `ack`, `fail` and `defer` act
only on the caller's own deliveries (Relaycast checks ownership) and answer
Relaycast's `404 delivery_not_found` for anyone else's.

### The sender's groups travel with the message

Every message relaygate forwards carries the sender's verified groups, so the
recipient knows who is asking and with what scope:

```
"data": {"relaygate": {"agent": "<name>", "groups": ["dev", "dev-trusted"]}}
```

relaygate removes any `relaygate` field the client sent, so it can't be forged.
`GET /v1/whoami` returns the same card for the caller.

### Who am I

```
GET /v1/whoami
Authorization: Bearer rg_...

200 {"agent_id": "ag_...", "name": "<name>", "gid": 11, "groups": [],
     "group_names": ["local"], "guest": false,
     "user_id": "<control user id>",
     "relaygate": {"agent": "<name>", "groups": ["local"]}}
```

It answers only for the caller's own token. `user_id` is present only for an
agent enrolled with a relay-control credential: for a device-enrolled agent
("Enrolling with a device token") the user the device token introspected as,
for a launched agent ("Launched agents") the launching person (the launch
credential's `sub`). It is the same `user_id` `POST /v1/register` returned,
recorded with the agent when it registered (so it survives a restart and
needs no introspection), and it doesn't change on re-registration or token
refresh, since only the same person gets the name back. An agent enrolled
with an enrollment key has no Control principal and no `user_id`. `guest:
true` appears on the `relaygate` card only for guests; `user_id` never does,
so it isn't stamped on what the agent sends.

## Reads and lists

A list or search returns only resources the caller may read. relaygate applies
that filter, either by narrowing the upstream query or by filtering the
response, so Relaycast and Sessions need no group support.

**Filtered pages.** The Sessions API does not know which sessions a caller may
read, so relaygate filters each list and search page after it arrives. When
that leaves a page short and there is a `nextCursor`, relaygate reads on until
the page is full, the Sessions API has no more, or a bound is hit: 8 further
reads, 4 seconds from the start of the request, or the caller going away. One
request per caller and 8 per process read on at once; any other gets its first
page as it is. A page none of which was hidden is always one read.

- `nextCursor` is always the Sessions API's own, from the end of the last page
  used, so following it neither skips nor repeats a readable item. A client's
  `limit` is never exceeded.
- **A page can still be short or empty with a `nextCursor`.** That is not "no
  results": keep following it until it is null.
- Every page is checked as the first is (status, workspace, access). A later
  page that fails is left out, and the answer ends at the page before it.
  Coverage markers of all pages used are merged.
- Nothing says how many items were passed over. A slower answer or a short page
  can suggest that some were, as a short page always has.

**Open:** a filter the Sessions API applies itself (for example "only these
sessions") would make every page one read and always full.

## Session uploads

A new session is owned by its first uploader and takes that uploader's group
(see "Sessions keep their first owner"). Its mode and ACL come from the
policy's `sessionDefaults` for that group (a group without one gets `600`),
then any `sessionOverrides` entry for that session id, which is how a customer
shares one session with a guest:

```
"sessionDefaults": [{"gid": 11, "mode": "660", "acl": [{"gid": 22, "perm": "r"}]},
                    {"gid": 22, "mode": "660"}],
"sessionOverrides": [{"id": "<session id>", "acl": [{"gid": 44, "perm": "r"}]}]
```

The Sessions proxy is mounted at `/sessions`: a client's Sessions base URL
becomes `https://<relaygate>/sessions` and the paths stay the same. For hosts
listed in `SESSIONS_HOSTS` (a deployment's history origin pointed at relaygate),
the same routes are served at the root, so clients keep their configured origin.
Uploads go to `SESSIONS_UPLOAD_URL` and reads to `SESSIONS_READ_URL` (both
default to `SESSIONS_URL`).

relaygate holds no Sessions credential of its own. A caller sends its rg_ token
in `X-Relaygate-Token` and its own Sessions credential (a device token for
uploads, a read token for reads) in `Authorization`; relaygate checks the rg_
principal and forwards that credential unchanged, so Sessions still records the
real uploader. `SESSIONS_TOKEN` is an optional service credential used only
for callers that send their rg_ token in `Authorization` and no Sessions
credential. Because callers hold real Sessions credentials, the gate is only as
strong as the network rule that Sessions accepts traffic from relaygate alone
(see "Tokens and the upstream credentials").

| Route | Check |
|---|---|
| `POST /sessions/v1/sessions/:id/turns` | `w` on the session; `sessionOwner` on the body and every turn is set to the agent |
| `POST /sessions/v1/delivery/batches` | the native delivery protocol (JSON, optionally `gzip` or `zstd`): `w` on every `records[].session_id`, all or nothing; a record without a session is refused; the original bytes and `Content-Encoding` are forwarded |
| `GET /sessions/v1/delivery/limits`, `GET .../delivery/admission`, `POST .../auth/token/refresh`, `POST .../onboarding/heartbeat`, `POST .../upload-consent` | passed through (no session content) |
| `POST /sessions/v1/delivery/sessions/selection` | `w` on every session it names (choosing what syncs); claims none |
| `POST /sessions/v1/auth/token/revoke`, `GET /sessions/healthz` | no principal needed (revoking is always safe) |
| `POST /sessions/v1/ingest` | `w` on every session the batch names; all or nothing. Each record gets a `relaygate:agent:<name>` tag (client `relaygate:` tags are dropped) and, where it names one, `sessionOwner` set to the agent |
| `GET /sessions/v1/sessions` | filtered to sessions the caller may read; the cursor passes through; labeled sessions carry `relaygate` (see "Group labels") |
| `GET /sessions/v1/sessions/:id/{events,turns,metadata,thread,catalog,timing,analysis,brief,summary}` | `r` on the session; denied and unknown sessions both answer `404`; `metadata` and `catalog` of a labeled session carry `relaygate` |
| `GET /sessions/v1/sessions/:id/share-transcript` | only a mapped Control read credential minted with `reader_kind: "share"` for exactly one matching workspace; forwarded to the read API for its owner, origin and withdrawal proof, with no relaygate session ACL decision or fallback service credential |
| `GET /sessions/v1/events?session=<id>` | one `session`, `r` on it; denied and unknown sessions both answer `404` |
| `GET /sessions/v1/events?q=<text>` | transcript search, filtered to events of sessions the caller may read |
| `GET/PATCH /sessions/v1/sessions/:id/access` | runtime access policy. Callers in `sessionAccessAdmins` may read and replace it. The Control user who owns the session may read it and narrow it or share it by read in that session's workspace (below). Callers in `sessionAccessNarrowers` may read it and only narrow it, on sessions bound to their workspace, and gain no read of the session. The GET card carries `actor`: `admin`, `owner` or `narrower`, the caller's own powers on it, so a client offers reset and history only to `admin` |
| `POST /sessions/v1/sessions/:id/access/reset` | versioned, audited reset to live policy defaults/overrides; restricted to `sessionAccessAdmins` groups. The session owner cannot reset |
| `GET /sessions/v1/sessions/:id/access/history` | immutable runtime-policy history, restricted to `sessionAccessAdmins` groups. The session owner cannot read it |
| `PUT/GET /sessions/internal/v1/directory` | workspace directory snapshots on the internal Sessions listener; a public Sessions host answers 404 |

A Desktop upload authenticated as a Control user is claimed by the relaygate agent named `ctl:<userId>` with key id `control`. `sessions.owner` stores that agent's id, not the `ctl:` name. A later read token for the same user resolves to the same agent. That owner may GET the access card. Their PATCH is accepted only when the authenticated workspace is set, the session is unbound or already bound to that workspace, and the body names that workspace and a directory version. Within that, the owner may:

- narrow the mode: clear group or other bits (`660` to `600` makes the session private). The owner digit stays, and no bit is added.
- add or remove directory groups with perm `r` (a team or workspace share).
- add or remove per-person grants with perm `r` (a named share). Control checks the named person is a current workspace member on its own routes; relaygate does not, so an owner calling relaygate directly can name any user id. The grant reads only through a credential that passes the session's workspace binding.
- drop or reduce policy-group ACL entries. None is added or widened.

Directory entries and per-person grants whose perm is not `r`, the owning gid and the label stay as they are. The first such write may create the runtime row only when it changes something, and it binds the session to the named workspace even when it writes no directory grant.

A caller in `sessionAccessNarrowers` (a workspace administrator) may GET the card and PATCH under the same workspace rules, but only through their own desktop device token or a browser or device read token (never an agent they launched, a hosted connector, or an MCP or share read token), only on a session bound to their workspace or claimed in that workspace alone, and only to remove or reduce ACL entries and per-person grants and clear group or other bits. A narrower never adds or widens a grant, never changes the owner digit, gid or label, cannot reset or read history, and reads the session's content only if some grant lets them. An owner who is also a narrower acts as the owner. The owner here is the exact owning identity: another identity of the owner's person reads the session ("The check", step 4) but gets no owner card powers.

A caller who is neither an administrator nor that owner, including a person who can read the session only through a directory grant, and an owner whose credential names another workspace after the session is bound, receives the same 403 whether or not the session exists. An administrator still receives 404 when relaygate has no such session. A key-enrolled agent has no Control workspace on the request, so owning the session does not let it use this exception.

Control publishes one workspace directory to `PUT /sessions/internal/v1/directory` with the read API's internal secret. Relaygate allocates a gid at or above 1000000 for each `(workspaceId, groupId)` and never reuses it, including after the group is retired. Allocation also skips a gid already stored on an agent, as its primary gid or an extra group, or on a session, a stream, or an ACL entry. The same directory version is stored only when its group and member bytes match. A lower version, or the same version with different bytes, is 409. Each snapshot replaces membership: a person who leaves, and an agent whose key id is `device:`, `launch:` or `hosted:` for that person, lose the gid on their next request. A key-enrolled agent has no Control user and gains none of these gids. An active directory gid may be named on a session ACL and cannot be the session's owning gid, so the mode's group digit never applies to it. It cannot own a stream: registration accepts only a policy gid the caller is in. A directory gid grants a write only when the authenticated ingest workspace is that session's binding. A caller-supplied query workspace is not that evidence. When no authenticated ingest workspace is available, directory gids grant no write. A query or credential that names another workspace denies the write. One session in a batch that fails this check rejects the batch, and nothing is forwarded. A metadata response attests a workspace only at HTTP 200 with the matching header. Any other status, including 204, stores no binding. A 5xx stays unavailable. Policy gids at or above 1000000 are refused when the policy is loaded or reloaded. Explain uses the same directory membership as a live request. The directory alone grants no read; the session still needs an `r` entry. Organization teams are not in this map. Stored membership grants a read only while now is before validUntil. A missing or past lease grants nothing to that person or to an agent whose key id is device:, launch: or hosted: for them, and a same-version republish does not extend the lease. A metadata read that answers 200 establishes that the session exists in that org, workspace and session. That read uses the caller's own credential for the requested workspace and, when upstream assertions are configured, X-Relaygate-Assertion for that exact GET. It does not use the fallback service token, because one service token's row names only one workspace. The decision uses the response status and workspace header and does not read the response body. A fetch that does not answer in time is unavailable and stores nothing. The x-relayhistory-workspace-id header repeats the verified token workspace and does not prove the session id is unique across workspaces. Relaygate stores the session workspace only in the same transaction as a successful ACL write, after the directory version and lease checks, so a stale or expired first write leaves no binding. A committed binding is the workspace of that one relaygate session. The ACL request does not choose the workspace. A session that relaygate itself claimed in exactly one workspace, by a claim-checked upload or by adoption from an attested listing, is placed in that workspace without the metadata read; the write's transaction checks again that the claim is still the only one. Single-claim scope is what reads, service writers and the narrower actor check already use. A session with neither a binding nor a single claim needs the metadata read, and without one it is refused. A claim in another workspace refuses any binding, and a directory gid from another workspace is refused. A new or changed directory grant is refused when that snapshot's lease is not open, as 409 directory_expired, and the session is not changed. Removing a directory grant, including by reset, still succeeds after the lease ends. A retired directory gid may remain only with the perm the session already had, so each retired share can be removed on its own. The write carries workspaceId and expectedDirectoryVersion and compares that version with the stored directory version in the same transaction; a mismatch is 409 directory_stale and does not change the session. A field the request omits is copied from the access row read after attestation returns, so a grant written while that read was in flight is kept. A request that names expectedVersion still conflicts when the session version changed. Reset restores the live policy defaults and may drop directory grants without a directory version. It cannot add or change a directory gid, and its body has no directory workspace field. A read of a bound session is scoped to that workspace as well as the session id. Directory gids from any other workspace do not grant it, and a caller credential that names another workspace does not receive it. Direct reads request the bound workspace and return the body only when `x-relayhistory-workspace-id` matches. List and search keep a bound hit when the page header `x-relayhistory-workspace-id` equals the binding. The read API answers one workspace per list or event page: a row from another workspace fails that page, and the header is the token workspace. A list hit has no top-level workspace; `catalog.workspaceId` is optional and nested. An event hit has no workspace field. When the caller credential names a workspace and the query does not, list and search ask that workspace. A query that names no workspace, and a caller credential that names none either, is the read API's 501 `org_scope` and is returned as that 501. A 200 whose query named one workspace may filter to an empty page; that empty page is not the 501. A 200 that did not name one workspace, including an org-wide fallback, is not this single-workspace contract: its header does not admit a bound hit. A top-level `workspaceId` or `workspace`, or `catalog.workspaceId`, that is present and names another workspace drops that hit. History omits a list hit's top-level workspace and an event hit's workspace, and sets `catalog.workspaceId` to a string when a catalog is present. An explicit null on `workspaceId`, `workspace`, `catalog`, or `catalog.workspaceId` is not that omission and drops the bound hit. The id `invalid` is not reserved: a value that matches the workspace pattern is that workspace. A header that disagrees with the queried workspace, or two hit fields that disagree, drops the bound hit. A bound hit on a scoped page whose header is missing or names another workspace is dropped. An unbound session stays on the mode check and does not need that header. Person and device reads use the same check. An aggregate, relayfacts, or coordination path that requires every owned session to be readable is refused when those sessions are bound to more than one workspace, or when the request names a different workspace. Only an organization owner (`organizationOwnerReads`) is held to the one workspace their credential names, because its answer also covers sessions relaygate has never seen. It must attest that workspace, and is refused when relaygate knows no session there or holds one without an owner, when a session there is also recorded elsewhere or one here has no recorded workspace and the owner can't read it, and under any ceiling. The coordination acknowledgement is not a read and stays refused.
| `GET /sessions/v1/session-intel/work-groups` | workspace-bound, ACL-safe work-group aggregate; see "Work groups" below |
| `GET /sessions/v1/relayfacts[/:topic]` | passed to the read API after normal relaygate/Control authentication only when every owned session is readable |
| `GET /sessions/v1/coordination/{overlaps,advisories}` | passed to the read API only when every owned session is readable |
| `POST /sessions/v1/coordination/advisories/:id/ack` | read-plane acknowledgement; requires `rth:read` and every owned session readable, not upload scope |

The Share transcript route is separate from the ordinary read views. Its only
method is GET; HEAD and other methods are refused. It accepts exactly one
`workspace` matching the Control read token's workspace, exactly one nonempty
`source`, and optional single `limit` and `cursor` values. A key-enrolled agent,
device token, missing owner read token, repeated or unknown parameter, or
malformed session ID is refused before contacting the read API. relaygate
forwards the owner read token unchanged and may sign its usual read API
assertion. The read API is the sole authority for Share eligibility, stored
line ownership and withdrawal fences; relaygate does not consult its session
ACL, rewrite the result or use `SESSIONS_TOKEN` for this route. Responses are
private and not cached. Keep the route disabled at the read API until a
compatible relaygate and read API image have been deployed.

For `GET /sessions/v1/events`, `session` and `q` may each appear at most once.
An empty value counts as absent: a non-empty `session` selects the single-session
read, otherwise a non-empty `q` selects filtered search. Malformed percent-encoded
UTF-8 is refused before relaygate signs or forwards the request, so the gateway,
assertion verifier and read API cannot decode different session scopes.

A filtered page (`GET /sessions/v1/sessions`, and `GET /sessions/v1/events`
with `q`) carries only the readable items, `nextCursor`, `correlationId` (the
read API's request id) and, when the read API reports incomplete coverage,
`incomplete: {"reason"}`. The reason is `session_partial_unbounded` when the
read API says so and `session_partial` for any other marker, including one
relaygate does not recognize. The session ids the read API lists beside the
reason are dropped, because the caller may not be able to read those sessions.
The marker describes the workspace, not the caller's own sessions. Totals,
facets and every other page field are dropped, so a page never says how many
sessions the caller cannot read.

A write is decided before anything is recorded; the classifier sees every
forwarded field, not only `content`. New sessions are claimed in one
transaction only when the whole request is allowed, so a refused upload never
makes its sender an owner. A claim is never released, even if Sessions rejects
the upload: the uploader chose the session id and is the one who retries, and
releasing could hand a session another upload filled to a different group. A session override changes mode and ACL only, never the
owning group, which is what ceilings are checked against. Sessions that never came through relaygate have no owner and
are invisible through it. Other Sessions routes, including aggregate
reads across sessions (`/v1/sessions/users`, `/activity`, `/v1/digest/*`),
answer `404 relaygate_route_not_proxied`. Pit agents
run headless on Linux servers, so their sessions come from a headless uploader
on that server, authenticated with the agent's `rg_` token, not from the
desktop app.

### Signed upstream authorization

Network reachability is defense in depth, not the Sessions authorization
boundary. When `RELAYGATE_UPSTREAM_ASSERTION_KEY` and
`RELAYGATE_UPSTREAM_ASSERTION_KID` are set, relaygate adds
`X-Relaygate-Assertion` after it has allowed each proxied read or write. The
read API and ingest edge must hold the corresponding current/previous public-key map and reject
an unsigned or invalid assertion on every content route.

The header is `v1.<base64url-json>.<base64url-ed25519-signature>`. The signed input is
the ASCII prefix `relaygate-upstream-v1\n` followed by the payload segment
exactly as sent. Its JSON claims are:

```json
{
  "v": 1, "alg": "Ed25519", "iss": "relaygate", "aud": "session-read-api", "kid": "current-1",
  "iat": 1800000000, "exp": 1800000030, "jti": "<uuid>",
  "method": "GET", "path": "/v1/events?session=s-1",
  "body_sha256": "<hex>", "credential_sha256": "<hex>",
  "principal": {"agent_id": "ag_...", "gid": 11, "groups": [22]},
  "access": "read", "session_ids": ["s-1"], "session_count": 1,
  "session_ids_sha256": "<hex>"
}
```

The path is the exact upstream pathname and query; the body hash covers the
exact forwarded bytes, including compressed delivery batches; and the
credential hash binds the proof to the forwarded `Authorization` value
without exposing that credential. Session scope is sorted and de-duplicated;
`session_count` and `session_ids_sha256` always bind its canonical JSON. At
most 16 ids and 2 KiB are also carried inline in `session_ids`; larger batches
use an empty inline array, keeping the assertion header bounded.
`aud` is `session-read-api` or `ingest-edge`, preventing cross-service replay.
Relaygate alone holds the Ed25519 private key (canonical base64 of PKCS#8 DER);
each verifier gets only the public key (canonical base64 of SPKI DER). This is
deliberately asymmetric: compromising either upstream verifier must not grant
authority to mint relaygate assertions for itself or the other audience.
Single-session reads and writes name their sessions. Lists and transcript
search carry `access: "filter"` and an empty list because relaygate filters the
upstream page; permitted whole-workspace aggregates carry `aggregate`. The
administrative adoption scan signs every direct session-list page as a
`filter` read too, leaving no unsigned read-API path when verification is on.

The default lifetime is 30 seconds and the configurable range is 5 through
60. A verifier checks the Ed25519 signature, selects the public key by `kid`,
allows at most five seconds of future clock skew, checks expiry and maximum
lifetime, then recomputes every request binding. During rotation it accepts
the current and previous kid/public-key but relaygate signs only with the current
private key. Assertions and credentials must not be logged. The assertion proves the
gate's decision; the upstream still validates the caller's ordinary Sessions
credential.

Control-plane erasure is not a read bypass and does not traverse relaygate.
An upstream may omit the assertion only for the exact
`/internal/v1/session-erase/*` family after its existing internal erase secret
has authenticated the call; this is an explicit alternative authorization
path, not an unauthenticated or prefix-wide exemption.

### Relayfacts and coordination

Gate-only history hosts also proxy the read API features under
`/v1/relayfacts` and `/v1/coordination`; otherwise an ingress route to
relaygate would turn a feature-disabled answer into an unrelated edge 404/503.
The allowlist is deliberately exact:

- `GET /v1/relayfacts` and `GET /v1/relayfacts/:topic`;
- `GET /v1/coordination/overlaps`;
- `GET /v1/coordination/advisories`;
- `POST /v1/coordination/advisories/:advisoryId/ack`.

They use the caller's forwarded Sessions credential, the same Control
principal mapping and `rth:read` check as session reads, and a read-API upstream
assertion when assertions are enabled. The acknowledgement is a read-plane
state change and therefore does not require `rth:sync`; relaygate applies an
8 KiB streaming body cap before buffering it. Feature flags,
workspace scoping, response status and request-body validation remain owned by
the read API. Every other path under either prefix gets
`404 relaygate_route_not_proxied` without reaching upstream.

### Work groups

`GET /v1/session-intel/work-groups` is explicitly allowlisted at the internal
Sessions listener root and the configured History host root (also under
`/sessions` on the main listener). Every other method, including HEAD and
OPTIONS, and every other path under `/v1/session-intel` is refused locally.
This adds no general reverse proxy. The public History chart allowlist must
be coordinated separately (infra#791).

This staging route admits only authenticated Control principals whose verified
credential names workspace `c6f63f49-89fa-4364-8345-5abb6811f006`. It uses the
ordinary Control `rth:read` and `controlPrincipals` mapping, including
`readerKinds` rules for browser, device and MCP read tokens. Missing or invalid
kinds cannot satisfy a rule that names reader kinds. A fallback service
credential cannot authorize this route. Workspace membership and gate access
are independent requirements: the authenticated user must also appear as an
active member in Control's lease-valid directory snapshot for that workspace.
Members with zero group grants still count as members. A missing/expired
snapshot or a removed member fails closed, even while the read token remains
valid and policy ACLs would allow access. Membership is rechecked before
releasing a page, so in-flight removal drops the whole response. Conflicting,
empty, repeated or malformed workspace query values are refused before Reader
contact.

The route's tests exercise Control's internal read-token minting endpoint and
`ControlAuth.recordMint`, then present those tokens through normal
`ControlAuth` authentication at both mounts. They verify workspace membership
and gate permission separately, including nonmembers, foreign workspaces,
member removal/lease expiry, reader kinds, core/private-member ACLs and
in-flight membership revocation. These are isolated integration tests and
require no live workspace or database writes.

Work groups are derived aggregates: `sessionAggregates` permission, no
applicable ceiling, and read access to every relaygate-owned session are all
required. Every tracked session must have an established workspace binding to
that staging workspace; an empty inventory or an unbound/foreign session fails
closed. The ordinary runtime group/person ACL and immutable owning-group
ceiling checks apply. Directory shares must have a live lease. The same
checks run after buffering a successful page, with directory grants refreshed,
so a revoked ACL or expired share cannot release groups, membership or counts.
This intentionally refuses partial visibility rather than attempting to filter
an already computed aggregate. A nonempty local inventory alone does not prove
complete access: each returned page must validate against the strict v1 Reader
schema, including its workspace field. Every session reference in membership,
group evidence, ownership, outcome/decision evidence, presence, edges and pull
request relations/evidence must also be locally owned, bound and readable.
Unowned inputs cause the entire page to be refused, with no groups or counts
released. Ownership evidence is source-qualified: a bare local session ID does
not authorize a different source with that same ID, even when only the foreign
source occurs on the page. Relaygate stores `(workspace, source, sessionId)`
evidence from a successful first native delivery upload through a
Control-authenticated workspace. Only explicit `session_event` upserts on newly
claimed IDs qualify; failed uploads, unscoped credentials and later uploads
adding another source do not create evidence. Other upload formats do not infer
a source. Source evidence is content-free and never inferred from a work-group
response.

For existing sessions, the existing admin adoption operation may establish or
refresh source evidence only when the Reader list attests the requested
workspace, names an explicit source, and its uploader maps to the same existing
Control owner as the local session. A dry run or mismatching/missing attestation
never records evidence. This does not change an existing owner or ACL. Legacy
sessions with no source evidence fail closed until a separately authorized
scoped adoption establishes it; an earlier failed first upload may need the same
adoption after its successful retry. No live adoption or data migration is
performed by this code change. Every tracked session must have source evidence
in the bound workspace before Reader contact, and every returned tuple must
match that evidence before release.

Member counts must equal the distinct source/session member tuples;
missing evidence, duplicate members, conflicting sources for one session id,
and unknown fields fail closed. The Reader remains responsible for deriving
fields only from the complete supporting evidence required by its v1 contract,
and must return 501 when its viewer scope cannot be established.

Only the bound workspace and one optional opaque `cursor` are sent to the
configured private `SESSIONS_READ_URL`, using the caller's unchanged credential.
Other query fields are dropped. Empty, repeated or over-2048-character cursors
produce 409 locally; cursor tenancy and expiry remain Reader-owned. A cursor
cannot change the signed workspace query. Configured upstream assertions bind
the exact GET, credential and query with `access: aggregate`.
Redirects are never followed and no broader source is retried.

Successful pages require `x-relayhistory-workspace-id` equal to the bound
workspace and the strict `session-intel-work-groups/1` page schema, with
`nextCursor` null or nonempty string. They are returned byte for byte with
`Cache-Control: private, no-store`. The read has a 10-second deadline and a
4 MiB streaming buffer cap; errors have a 16 KiB cap. Reader 501 preserves a
machine-readable reason; 404 becomes 501 `work_groups_not_configured`;
403 stays forbidden; 409/410 on a continued page becomes 409 `stale_cursor`.
Other failures, redirects, malformed pages or missing/mismatching workspace
attestation become 502 `upstream_failed`. Errors use
`{"error":{"code","message","reason"?}}` and are also private/no-store.
Ordinary authentication failures retain relaygate's authentication contract.

Refs #59. A separately approved relaygate release from the reviewed merge
commit is required before this route is available in a deployed gate; the
existing b67e552 source alone does not contain it.

### Group labels

A deployment can name its groups for people reading sessions, so a dashboard
can badge, say, every session the pit group owns. Labels are display only:
they grant nothing and change no decision. No group has a label unless the
policy gives it one.

```
"groupLabels": {"22": {"label": "pit", "description": "Agents inside the boundary"}}
```

Keys are gids in decimal, each one a group the policy defines. `label` is 1 to
24 characters (letters, digits, space, `.`, `_`, `-`; it starts with a letter
or digit and doesn't end in a space); `description` is optional, at most 200
characters, and is not sent to readers. Both the loader and
`POST /admin/v1/policy/validate` refuse anything else.

On reads that pass the check, relaygate adds the owning group and its label to
each session a labeled group owns:

- every session in `GET /sessions/v1/sessions`;
- the top-level object of `GET /sessions/v1/sessions/:id/metadata` and `.../catalog`.

```
{"sessionId": "...", ..., "relaygate": {"gid": 22, "label": "pit"}}
```

Nothing else changes: a session whose group has no label gets no `relaygate`
key, other views are untouched, and a single-session view without a label
passes byte for byte. The owner is never named. A `relaygate` key that comes
from Sessions itself is dropped, so a reader can trust that only relaygate
wrote it. A caller only ever sees the label of a session it may read, and a
session that never came through relaygate has no owning group, so no label.

### Runtime session access

An explicitly authorized group can restrict or relabel an already-owned
session without editing and republishing the whole operator policy. The
authorization is itself operator policy:

```json
"sessionAccessAdmins": {"gids": [33]}
```

Any principal whose primary or supplementary group is listed may manage a
session's runtime access. A second, narrower authorization lets workspace
administrators revoke access without being able to grant or read it:

```json
"sessionAccessNarrowers": {"gids": [44]}
```

A principal in a narrower group may only narrow sessions bound to their own
workspace (see the access route above). This is intended for a Control-mapped librarian
principal; a read token minted for a browser or agent-behalf MCP call may use
the endpoint, and the group check still applies. Per-person grants store only
Control's durable opaque `userId`, never email or display name. The same grant
applies to that person and to device-, launch- or hosted-enrolled agents acting
for them.

```http
PATCH /sessions/v1/sessions/<id>/access
Authorization: Bearer <Control read token or rg_ token>
Content-Type: application/json

{
  "mode": "000",
  "acl": [{"gid": 101, "perm": "r"}, {"gid": 102, "perm": "r"}],
  "users": [{"userId": "<opaque-control-user-id>", "perm": "r"}],
  "label": "restricted",
  "expectedVersion": 0,
  "reason": "sensitive"
}
```

`gid`, `mode`, `acl`, `users` and `label` are patch fields. The resulting complete
policy is stored in relaygate's database with a monotonically increasing
version. `expectedVersion` is optional; when present a stale edit gets `409`
with `currentVersion`. `label: null` removes the badge. Labels and gids use the
same validation as policy labels and ACLs.

To remove the runtime override without losing concurrency or audit history:

```http
POST /sessions/v1/sessions/<id>/access/reset
Authorization: Bearer <Control read token or rg_ token>
Content-Type: application/json

{"expectedVersion": 3, "reason": "classification cleared"}
```

The reset is a new monotonic version and an immutable history entry. It leaves
a versioned reset marker so stale edits still conflict, while authorization
immediately follows the current policy defaults and `sessionOverrides` again.

Once present, the runtime policy replaces the session default and static
`sessionOverrides` entry. `resolveSession` therefore makes one decision for
single-session views (including `summary`), events, transcript search and
session lists. Runtime gid/label values also drive the trustworthy
`relaygate` badge. Writes are covered too; for a read-only restriction use
`mode: "000"` and `r` ACL entries as above.
Cross-session views that cannot be safely filtered (aggregates, relayfacts and
coordination) are refused unless the caller may read every relaygate-owned
session (an organization owner: of their own workspace); they cannot bypass a per-session group or person grant.

A runtime `gid` changes the effective group but never erases the immutable
first-uploader group: ceilings are checked against both. Write classification
also snapshots the runtime version. If access changes while classification is
in flight, relaygate re-decides the whole request and never forwards a write
under the stale decision.

A write that only needs to advance the version, such as a person choosing the
audience a session already has, is a fence (see
[design/session-access-fence.md](design/session-access-fence.md)):

```http
PATCH /sessions/v1/sessions/<id>/access

{"fence": true, "expectedVersion": 0, "workspaceId": "<caller workspace>", "reason": "<opaque>"}
```

It takes no access field and no directory version. It writes version + 1 and
a history row, and no reader's access changes. A live runtime row is copied.
Without one, a session that is already private gets a private marker, and any
other session gets a reset marker. A private marker follows the policy in
force with the group and other digits cleared and no ACL or person grant, so
a later widening of `sessionDefaults` doesn't reach it, while a later lock
does. An owner or narrower fences only through their own browser or device
sign-in. `GET .../access` lists `"features": ["fence"]` on gates that
support it.

Two relaygate service principals write session access for relay-control
when no person's credential is involved. Both are served only on the
internal Sessions listener (`SESSIONS_PORT`), and each has its own secret:

- **The deny-only recovery writer** (`svc:session-recovery`,
  `RELAYGATE_SESSION_RECOVERY_SECRET`): `POST
  /internal/v1/session-access/<id>/narrow` writes only a subset of the
  current effective policy, or a same-policy fence. `POST .../tombstone`
  records an erase for an id relaygate hasn't seen. See
  [design/session-access-deny-only-writer.md](design/session-access-deny-only-writer.md)
  and [design/session-access-erase.md](design/session-access-erase.md).
- **The defaults writer** (`svc:session-defaults`,
  `RELAYGATE_SESSION_DEFAULTS_SECRET`): `POST
  /internal/v1/session-defaults/<id>` writes a read grant to one active
  directory group of the uploader (`directoryGid`), or to 1 to 64 of them
  (`directoryGids`), at version 0 only. If any group is refused, nothing is
  written. See
  [design/session-access-defaults-writer.md](design/session-access-defaults-writer.md).
  It binds the session to the workspace its upload was claimed in, which an
  authenticated upload under the scoped claim check recorded. Sessions with
  no claim are refused.

relay-control calls the defaults writer after it hears that a session started.
relaygate can be what tells it: see [session-starts.md](session-starts.md).

Neither principal reads session content, and the `svc:` prefix, the key id
`service` and gids 999998 and 999999 are reserved for them. Each `_PREVIOUS`
secret is accepted during rotation.

relaygate keeps `sessions`, `session_access` and `session_access_audit` rows
for good. An erase upstream doesn't remove them, and no relaygate route or
job may, so an erased session's access version never returns to 0.

`GET .../access` returns the effective policy and its version. Every successful
change appends an immutable before/after row, including actor, timestamp,
version and the optional content-free reason; managers read it at
`GET .../access/history?after=<seq>&limit=<n>`. The ordinary operator audit log
also records the authorization decision and successful version change. Neither
log contains trace content.

## Control principals

Some callers hold only relay-control credentials: the desktop app uploads
sessions with its device token (`sh_at_…`), and the dashboard reads them with
Control-issued read tokens (`rth_at_read_…`, service tokens `rth_st_read_…`).
On Sessions routes, a request with one of those in `Authorization` and no
`X-Relaygate-Token` is a **Control principal**:

- **Device tokens** are introspected with relay-control
  (`POST /internal/v1/auth/introspect`, `RELAYCONTROL_INTROSPECT_SECRET`, `aud` =
  `SESSION_INGEST_AUDIENCE`), which answers with the user, org, workspace, live
  org role and scopes. Positive answers are reused for up to 15 s.
- **Read tokens** can't be introspected: only the read API's own table knows
  them. relay-control mints them by calling the read API's internal
  `/internal/v1/session-read/sessions` (and `/refresh`, `/service-tokens`); with
  relay-control's read API URL pointed at relaygate (a bare origin: relaygate's
  internal `SESSIONS_PORT` listener, which serves Sessions at its root),
  relaygate forwards those calls and records the hash of each minted token with
  the identity the mint named. The `role` in relay-control's request (sent when
  it runs with `SESSION_READ_MINT_INCLUDE_ROLE=true`) is recorded too and, like
  `reader_kind`, removed before forwarding; a role in the read API's reply is
  ignored. Each refresh records the role sent with that refresh. The mint routes are
  never served on a public Sessions host, and are checked against
  `SESSIONS_INTERNAL_SECRET` when it is set. Successful refresh and revoke
  calls are mirrored into that local hash cache, so a rotated or revoked read
  credential cannot continue using relaygate-local management routes.

The policy maps them to groups; the first rule whose every given field matches
wins, and a user no rule matches is refused:

```
"controlPrincipals": [
  {"match": {"orgIds": ["<org>"], "roles": ["owner", "admin"]}, "gid": 33},
  {"match": {"orgIds": ["<org>"], "emails": ["<someone>@<domain>"]}, "gid": 22},
  {"match": {"orgIds": ["<org>"]}, "gid": 11}
],
"sessionAggregates": {"gids": [33]}
```

`match` takes `kinds` (`device`, `read`, `launch`, `hosted`, `shepherd`), `clients` (hosted
only, see "Hosted participants"), `as`, `readerKinds`, `orgIds`,
`workspaceIds`, `roles` (`owner`, `admin`, `member`, `guest`), `userIds` and
`emails`. `as` says what the credential
stands for: `agent` when it enrols an agent at `POST /v1/register` (a device or
launch or hosted credential), `person` everywhere else (Sessions uploads and reads,
`/v1/check`, adoption). Rules without `as` match both. Put `as: ["person"]` on
rules that grant more than an agent should have (admins), so the agents those
people enrol land in an agent rule instead.

The `guest` role is the relay-control org role of a person; it is separate from
an enrollment key's `guest` flag (see `enrollmentKeys`), and neither implies the
other. A guest is refused unless a rule's `roles` names `guest`: a rule without
`roles`, or one matching by org, user or email alone, never takes one. To give
guests something, name the role on a rule with its own group, whose sessions are
`600`, and share with that group:

```
"sessionDefaults": [{"gid": 10, "mode": "660"}, {"gid": 20, "mode": "600"}],
"controlPrincipals": [
  {"match": {"orgIds": ["<org>"], "roles": ["owner", "admin", "member"]}, "gid": 10},
  {"match": {"orgIds": ["<org>"], "roles": ["guest"]}, "gid": 20}
]
```

relaygate can refuse only a guest it is told about. A credential that carries no
role is matched by rules without `roles`, whoever it belongs to: a read token
minted without one, or a launch or hosted credential whose introspection answer
has none. Don't let a catch-all rule grant more than a guest should have.

`as` separates what a credential enrols, not who presents it: relaygate can't
tell whether a person or an agent sends a bearer token. An agent that can reach
its person's device token (it sits on the same laptop) can drop
`X-Relaygate-Token` and be served as that person, and relay-control also mints
read tokens for agents (agent-behalf MCP reads) and desktops. So grant
person-only reads to read tokens minted for a dashboard browser session:
`readerKinds`.

`readerKinds` (`browser`, `device`, `mcp`, `share`) matches a read token by how the
reader authenticated to relay-control when it was minted: `browser` a
cookie-authenticated dashboard session, `device` a desktop or CLI bearer, `mcp`
an agent-behalf read, and `share` an internal owner-scoped Share check. A
`share` read token works only on `GET /sessions/v1/sessions/:id/share-transcript`;
that route accepts only `share` tokens. relay-control sets `reader_kind` in the
internal mint request body (and on refresh); relaygate keeps it with the token's hash and
strips it before forwarding the mint to the read API. A token minted without
it, or with an unknown value, matches no `readerKinds` rule, and neither does
any device or launch credential. Rules without `readerKinds` still map Share
tokens as before; if every `controlPrincipals` rule names reader kinds, an
appropriate rule must list `share`. Upgrade the gate image before adding
`share` to a `readerKinds` policy and then updating Control; roll back by
removing `share` from the policy before downgrading the gate image. For example,
every person reads the pit from the dashboard while their agents stay local:

```
"groups": [..., {"gid": 44, "name": "people"}],
"sessionDefaults": [{"gid": 22, "mode": "660", "acl": [{"gid": 33, "perm": "r"}, {"gid": 44, "perm": "r"}]}, ...],
"controlPrincipals": [
  {"match": {"orgIds": ["<org>"], "emails": ["<admin>@<domain>"], "as": ["person"]}, "gid": 33},
  {"match": {"orgIds": ["<org>"], "as": ["agent"]}, "gid": 11},
  {"match": {"orgIds": ["<org>"], "kinds": ["read"], "readerKinds": ["browser"]}, "gid": 44},
  {"match": {"orgIds": ["<org>"]}, "gid": 11}
]
```

The admin's own device token still reads as 33 on Sessions, for whatever can
reach it. A rule may also set `namePrefix`, which limits the
agent names that person's desktop may enrol (see "Enrolling with a device
token"). A read token minted without a role never matches a rule
that needs one; without an email it uses the email relay-control last reported
for that user (from a device-token introspection), and otherwise doesn't match
an email rule.

Uploads need a device token with `rth:sync`; a read token, or a device token
without it, only reads, and reads need `rth:read`. The name prefix `ctl:` is
reserved: no enrollment key registers it, and a registered agent never stands
for a Control user. Each Control user becomes the relaygate principal
`ctl:<userId>`, which owns the sessions it uploads and appears in the audit
log; its credential is forwarded to Sessions unchanged, so Sessions still
records the real person.

Aggregate reads that span every session (`/v1/sessions/users`, `/activity`,
`/summaries/activity`, `/output`, `/titles`, `/v1/delivery/records`,
`/v1/digest/*`) are served
only to the groups in `sessionAggregates`, and never to a principal under any
ceiling (an aggregate may include groups it must not see). CORS preflights are passed to the
read API unauthenticated, and the read API's CORS and workspace headers come
back unchanged; relaygate's own refusals carry CORS headers for the origins in
`SESSIONS_CORS_ORIGINS`, so a browser sees the real status.

### Organization owners

By default no role reads anything: an organization owner sees their own
sessions and what is shared with them. A deployment can let owners read every
session in their organization:

```
"organizationOwnerReads": {"orgIds": ["<org>"], "readerKinds": ["browser"]}
```

It is a rule in the check, not a group, because a session's own access replaces
the defaults: an owners group in `sessionDefaults` loses its read as soon as the
session is made Private, given an audience or narrowed. With the rule, a listed
organization's owner reads a session whatever its mode, ACL, people or private
marker say. All of these must hold:

- The credential is a read token relay-control minted for the person with
  `role: owner`, for an organization in `orgIds` (`["*"]` is every organization;
  an owner still reads only their own).
- relay-control still reports `owner` now (`POST /internal/v1/auth/membership`,
  reused for up to 15 s). Of two answers that overlapped, "not an owner" wins.
  A demotion or departure ends it on tokens already
  minted. No answer, or a relay-control without that route, means no owner read;
  the person keeps their ordinary reads.
- Its `reader_kind` is in `readerKinds`: `browser` (the default), a person on
  the dashboard. `device` can be added for the desktop app, but any agent on that
  computer can present the same credential, so it then reaches the owner's
  agents too. `mcp` and `share` are not accepted, and an agent's `rg_` token never
  gets the rule, whatever read token it carries.
- The session's one workspace, counting its directory binding and every claim, is
  the workspace the token was minted for. A session relaygate can't place in
  exactly one workspace is not included, and neither is one nobody owns yet
  ("Adopting existing sessions").

It applies wherever a session read is checked: one session's views, lists,
search, and routes that need every session to be readable. Aggregates still need
`sessionAggregates`. It is for `GET` only, grants no write and no say over the
session's access, and a ceiling still wins. A read that only this rule allowed is
audited as `organization_owner`. A list or search page adds
`:organization_owner:<count>` to its own entry, and one `organization_owner` entry
for each session only this rule opened. A cross-session or aggregate read adds the
count.

## Adopting existing sessions

Sessions uploaded before relaygate was in front of Sessions have no relaygate
owner, so they are invisible through it. An operator adopts them once, at the
switch ([access-backfill.md](access-backfill.md) then keeps them readable by a
directory group):

```
POST /admin/v1/sessions/adopt?dryRun=1
Authorization: Bearer <admin token>
{"readToken": "rth_st_read_...", "orgId": "<org>", "workspaceId": "<ws>"}
```

relaygate pages the read API's session list with that read service token,
takes each unowned session's uploader (its `userIds`, over every source listed
under the id), maps that user through `controlPrincipals` (by org, user id, and email if relaygate has
seen it; of roles it uses only `guest`, for a person relay-control last reported
as one), and claims the session as `ctl:<userId>` in
that rule's group, for the workspace listed. It reads the whole list first, and
adopts nothing if a page is refused or still fails on its third try. It uses
the policy in force when it starts, and a session keeps the group it is given,
so don't change the policy during a run.

A guest relaygate hasn't heard of yet is matched by rules without `roles`, like
anyone else. In an org with guests, have each of them sign in first, so that
relay-control reports their role. Naming roles on every rule is safe too, but
then everyone not known as a guest is held, members included.

The report lists what it adopted, what was
already owned, and what it left unowned and held (see "The first claim"):
sessions with no uploader, sessions with several (`severalUploaders`), uploaders
no rule matches (`unmatched`), and ids that are someone else's session in another
workspace (`ownedElsewhere`). To adopt several workspaces, run it for each.
`dryRun` only reports; without it the adoption is applied and audited
(`session.adopt`). Rerunning it is safe. A run lists at most `maxPages` pages
(default 500); if it stops there, the report has `truncated: true` and a
`nextCursor` to pass back as `cursor`. A partial run can't know the uploaders
listed under the same id further on, so prefer one run that reaches the end.

**Sessions claimed with the check off.** `SESSIONS_CLAIM_CHECK=off` leaves an
owned session with no workspace claim. It counts in every workspace, but nothing
says which one it belongs to, so sharing it with a directory group can fail with
`session workspace is not attested`. Adoption records the missing claim when one
complete listing, attested for exactly this workspace, shows a single uploader
and the session is already owned by that uploader's `ctl:` identity. The report
lists these in `claimRecorded` (also in a dry run) and every other owned session
without a claim in `claimMissing`, with the reason: `not_attested`,
`partial_listing`, `several_uploaders`, `no_uploader`, `owner_differs` or
`other_workspace` (relaygate has seen the id in another one). Both are part of
`alreadyOwned`. The owner, group and access never change; the audit reason is
`first_claim:<workspace>`.

A first claim narrows where the session counts. Until then it could be read and
written in any workspace. Afterwards a read from another workspace is `404`, and
an upload there follows "The first claim": its owner's adds that workspace, and
anyone else's is `403`. relaygate notes the workspace of each upload by the
owner of an unclaimed session, and answers `other_workspace` if it saw two; it has
no such note for uploads made before it kept them. A listing shows only its own workspace, so if the same person has the same id in
another workspace, run adoption there too: it adds that workspace. If the id is
someone else's there, that run reports it in `ownedElsewhere`, and it stops being
served as this owner's session.

## The classifier

The mode check runs first. The classifier only sees requests the mode bits
allowed, and of those only:

- a write into another group's resource (for example a local agent messaging a
  pit agent);
- any write into a stream with `classify` on, whatever the writer's group (for
  example every post a bridge sends to an outside chat tool).

Request:

```
{"from": {"agent_id": "...", "gid": 11}, "op": "w",
 "resource": {"kind": "stream", "id": "...", "gid": 22},
 "content": "<message text>"}
```

Response: `{"decision": "allow" | "deny", "reason": "..."}`.

- A `deny` is answered with `403` and `{"error":"relaygate_classified"}`, and
  nothing reaches upstream.
- If the classifier errors or times out, the request is not forwarded and the
  answer is `503 relaygate_unavailable`.
- The classifier is pluggable: a model, rules or both. **Open:** the default
  classifier and its latency budget.

## Egress relaygate doesn't proxy

Some components send data out on paths relaygate never sees: a bridge posting
to an outside chat tool with that tool's own API, or an ingest job writing to a
knowledge base. relaygate holds no third-party tokens. Instead these components
ask relaygate first:

```
POST /v1/check
Authorization: Bearer rg_...
{"op": "w",
 "resource": {"kind": "stream", "id": "slack:T123/C456/1731600000.123"},
 "content": "<text>"}

200 {"decision": "allow"}
403 {"error": "relaygate_denied" | "relaygate_classified"}
503 {"error": "relaygate_unavailable"}
```

`/v1/check` runs the same mode check and classifier as a proxied request. The
caller sends only on `allow`; anything else means don't send. On `allow` the
caller must send exactly the `content` it checked, with no added text,
attachments or other payload the check didn't see. External streams are
registered like any other (see "Registering streams and prefix defaults").

`/v1/check` only works if the component calls it, so only trusted components
in a group may hold third-party credentials, and the deployment's network
rules allow egress to those services only from those components.

## Explain

An operator (or an agent drafting a policy for one) can ask "may X do op on
Y, and why" without sending anything. Explain runs the same deterministic check
as a real request, against the live policy or a draft, and never calls the
classifier; it says whether the classifier would run.

```
POST /admin/v1/explain
Authorization: Bearer <admin token>
{"as": {"key": "vendor-guest"}, "op": "w",
 "resource": {"kind": "stream", "id": "relaycast:inbox/pit-a"},
 "policy": { ...optional draft... }}

200
{"draft": false, "decision": "deny", "reason": "ceiling:44->22:prefix",
 "classified": false, "summary": "guest-<new> may not write ...: refused by a ceiling",
 "steps": [{"step": "subject", "detail": "..."}, {"step": "resource", ...},
           {"step": "other", ...}, {"step": "ceiling", ...}]}
```

`resource` is a stream (`{"kind": "stream", "id"}`) or a session (`{"kind":
"session", "id", "gid"?}`: a recorded session is looked up; otherwise `gid` is
the group of its hypothetical first uploader). `as` is a registered agent (`{"agent": "<name>"}`), a new agent enrolled with
a key (`{"key": "<id>", "name"?}`), or bare groups (`{"gid": 44, "groups":
[]}`), or a relay-control user mapped through `controlPrincipals`
(`{"control": {"userId", "orgId", "email"?, "role"?, "workspaceId"?, "kind"?,
"readerKind"?, "as"?}}`; by default a person on the dashboard, `kind: "read"`
with `readerKind: "browser"`; `kind: "device", as: "agent"` explains the
agents their desktop enrols; the first step names the matching rule by index).
A body with `cases` instead runs a list of expected decisions
(`"expect": "allow" | "deny"`, optionally `"classified"`) and reports which
fail, so a drafted policy can carry its own tests. An invalid draft answers
`400 relaygate_bad_policy` with the reason. Nothing is applied and nothing is
audited as a decision.

The same check runs offline: `relaygate-explain --policy <file> --as
key:vendor-guest --op w --stream <id>`, or `--cases <file>`, which exits `1`
when any case fails (see `examples/cases.pit.json`).

## Admin API for relay-control

relay-control (or an operator) calls these with `RELAYGATE_ADMIN_TOKEN`;
without it they answer 404.

- `POST /admin/v1/policy/validate` `{"policy": {...}}`: `{"ok": true, "hash"}`
  or `{"ok": false, "errors": [{"path", "message"}]}`, by the same validator
  relaygate loads every policy with. relay-control runs it before publishing a
  version.
- `GET /admin/v1/policy/status`: where the policy comes from and what is in
  force (see "Who decides, who enforces").
- `GET /admin/v1/keys`: each enrollment key in the policy in force, `{id, gid,
  groups, namePrefix, guest, revoked, expiresAt, usable, agents,
  activeTokens, lastUsedAt}`, never the key or its hash. `lastUsedAt` is the
  latest registration with the key or request by one of its agents (recorded
  at most once a minute per agent).
- `POST /admin/v1/explain` (above) and `GET /admin/v1/audit` (below).

## Audit

relaygate records every decision: who, what resource, which op, allowed or
denied, and by which stage (mode or classifier). It never records message
content.

Each row also carries the `policy_version` in force (the first 12 hex digits
of the sha256 of the parsed policy), so a policy change is visible in the log.
`/readyz` reports the current version.

```
GET /admin/v1/audit?after=<seq>&agent=<name>&limit=<n>
Authorization: Bearer <admin token>

200 {"policy_version": "3f1c...", "rows": [{"seq": 41, "at": "...",
     "agent_name": "local-a", "action": "dm.send", "op": "w",
     "resource_kind": "stream", "resource_id": "relaycast:inbox/pit-a",
     "decision": "allow", "stage": "classifier", "reason": "...",
     "policy_version": "3f1c...", "count": 1, "last_at": null}],
     "audit_write_failures": 0}
```

Rows come oldest first after `after`; `limit` is at most 1000.

### Volume and retention

A polling client would otherwise write a row per poll. An agent's repeated
**allowed reads** (`op: "r"`) of the same resource, with the same action,
resource kind, stage, reason and policy version, within
`RELAYGATE_AUDIT_COALESCE_SECONDS` (default 60, at most 86400) add to one row:
`count` is how many it stands for, `at` is the first and `last_at` the latest.
Decisions with `op: "w"` or no op, denials and `unavailable` always get their
own row. Actions the gate decides as reads coalesce too, including
`message.read` and `reaction.remove`. A
reader paging by `seq` sees a coalesced row once, so it can see an earlier
`count` than the row holds at the end of its window.

Rows are pruned every `RELAYGATE_AUDIT_PRUNE_INTERVAL_SECONDS` (default 600,
at most 86400) once they are older than `RELAYGATE_AUDIT_RETENTION_DAYS`
(default 30, at most 36500) or beyond about the newest
`RELAYGATE_AUDIT_MAX_ROWS` (default 1,000,000, by `seq`), oldest first, in
batches. A row is pruned by age only if its own `at` is past the cutoff. Age
pruning relies on rows being written in time order: after the host clock jumps
forward, rows written in that time can hold back the age pruning of older rows
until they age out themselves. Nothing within retention is lost, and the row
cap still applies. Ship the log elsewhere if it must be kept
longer. Pruned space is reused by new rows; the SQLite file does not shrink.
The session access history (`.../access/history`) is never pruned.

An audit write that fails, for example on a full volume, does not fail the
request: the decision is still enforced, the failure is logged (at most once a
minute) and counted, and `GET /admin/v1/audit` reports the count since start
as `audit_write_failures`. A count that keeps rising means relaygate is no
longer keeping its audit log (a full volume, or a damaged database); alert on it.

## Open questions

- How a customer shares one session with a guest from the dashboard (a
  per-session ACL entry set through relay-control).
- Whether a guest's own uploaded sessions should be readable by the customer
  by default (`44`-owned sessions with ACL `11:r`).
- The relay-control API that relaygate pulls policy from, and how fast a change
  reaches relaygate.
- Local agents writing into pit sessions (`662` or `660`).
- The Sessions API filter parameter for lists and search.
- The default classifier and its latency budget.
- Whether tool calls (Relaycast actions) need to be their own guarded
  resource, beyond streams and sessions.
- What, if anything, the `1` bit means.

## Optional OP-purpose logical runtime adapter

The source-only [OP sender adapter](design/op-sender-adapter.md) is an explicit
opt-in through `Deps.opSender`. The normal executable does not configure it.
With the Relaycast proxy configured but no adapter, presented sender proofs and
enrollment operations return `503 sender_incarnation_unavailable`. Without the
Relaycast proxy, authenticated enrollment requests instead receive
`404 relaygate_route_not_proxied`. Unsigned messaging retains its existing
behavior and carries no runtime authority. This adapter does not change groups,
ACLs, classifier decisions, observer permissions or the realtime frame allowlist.
It requires independently approved Control enrollment and Engine support before
activation; an ordinary `rg_` bearer or synthetic receive node is insufficient.

### Shepherd history

Keep the gateway flag off until the deployed Control service supports
`/internal/v1/auth/shepherd-history-introspect` and the self-hosted ingest
edge supports the matching one-use batch grant with
`RELAYHISTORY_SELFHOST_SHEPHERD_BATCH=true`. Confirm both upstream builds
before enabling the gateway. Enable capture on individual chats last.

`RELAYGATE_SHEPHERD_HISTORY=1` opts into a single public endpoint. The default
is disabled. Configure the HTTPS origin in `SESSION_INGEST_AUDIENCE` and its
hostname in `SESSIONS_HOSTS`. If the origin has a custom port, the delivery
authority must include that port. Enable Control introspection with the existing
`RELAYCONTROL_INTROSPECT_URL` and `RELAYCONTROL_INTROSPECT_SECRET` for ordinary
Control calls. Provision `RELAYGATE_SHEPHERD_HISTORY_SECRET` separately using
a Secret reference shared only with Control's gate-stage verifier. Choose
an independent random bearer of at least 32 visible ASCII bytes. The gate
refuses to start when history is enabled and this credential is missing,
invalid or equal to the ordinary introspection secret. Never reuse current
or previous recovery or defaults writer credentials. Startup rejects those
collisions when the Sessions proxy is configured. The gate never falls back
to ordinary introspection for history.

Before enabling history, verify that the gate-to-Control connection protects
both the gate credential and caller token. Use HTTPS with certificate
verification or a separately authenticated and encrypted transport such as
a service mesh enforcing mutual TLS. A plain HTTP introspection URL is safe
only within such a protected transport. The public Sessions TLS endpoint
does not secure this internal connection.

Leave `SESSIONS_CLAIM_CHECK` on and supply a workspace-matched
`SESSIONS_CLAIM_CHECK_TOKEN` for new sessions.

Only `POST /v1/delivery/batches` on that public host accepts a `sh_hb_` bearer.
The internal listener, prefixed paths, query strings, compressed bodies,
mixed credentials and bodies over 2 MiB are refused. Send JSON with
`Content-Type: application/json` and the current
`X-Agent-Relay-Capture-Policy-Revision`.

Relaygate posts the bearer, audience and `stage: "gate"` once to Control's
`/internal/v1/auth/shepherd-history-introspect`, alongside the configured
introspection endpoint. It checks live membership, scope, expiry, audience
and policy revision before reading the body. It checks byte length, SHA-256
and expiry again before applying the ordinary person mapping, session ACLs,
classifier and ownership checks. A `controlPrincipals` rule must explicitly
list `shepherd` in `match.kinds`. Limit the rule to the pilot user and
workspace. Email matching uses only the email supplied by Control in this
decision. Use `kind: "shepherd"` in Explain to check the rule.

The read API sees only the claim-check service credential. Relaygate sends
the unchanged body, caller authorization and policy revision to ingest,
which consumes the same capability independently. The upstream admission
status, receipt and `x-relay-admission` are passed back. The capability
cannot register an agent or read, manage or write another session. Relaygate
never caches the history decision. Disable the flag to stop new deliveries.
