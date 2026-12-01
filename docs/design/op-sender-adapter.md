# OP-purpose logical-runtime adapter (source only)

This optional adapter implements the v3 Core → Gate → Engine sender contract.
It is disabled unless trusted application code supplies `Deps.opSender` with an
`OpSenderAdapter`. `src/main.ts` deliberately does not enable it. There is no
claim that Control's enrollment resolver or the Engine routes are deployed.
No physical host, canonical owner, grant or OP credential is issued by Gate.

Trusted configuration supplies an explicit canonical Engine workspace ID, exact HTTPS
Engine origin, translator ID/key ID, a dedicated 32-byte base64url HMAC key, the
existing protected `Store`/`SecretBox`/`RelaycastUpstream`, and an independent
`EnrollmentResolver`. `opControlHttp` provides the HTTPS, no-redirect, five-second
resolver transport; `opEngineHttp` provides the corresponding pinned actor
transport. Injecting test ports is for tests/trusted source only. Never configure
these from request fields or infer the Engine workspace ID from a Control application
UUID, user/device/org metadata or a workspace key.
Workspace IDs are opaque bounded visible ASCII (1–255 bytes); numeric IDs from
Engine's default workspace creation are valid. No prefix is an authority signal.
Private service configuration and state must be accessible only to the trusted
Gate operator. No keys or token
values belong in CLI arguments, message content or logs.

## Enrollment and continuity

After ordinary Gate registration, Core calls:

- `POST /v1/agent/sender-incarnation/challenge`
- `POST /v1/agent/sender-incarnation/enroll`
- `GET /v1/agent/sender-incarnations/:id`

Challenge/enroll bodies are preserved as received UTF-8 bytes. Each names an
operator-approved enrollment reference and Ed25519 public key. Gate derives the
numeric Engine actor from its stored upstream credential mapping, separately
from its local UUID. Engine owns the challenge, proof verification, incarnation
issuance, durable enrollment retry/CAS and retirement. Gate checks the independent
Control response binds the configured workspace, exact actor/key/reference and
this translator with a positive validity bounded to 60 seconds. Missing,
revoked, ambiguous, expired or mismatched authority fails closed.

A successful explicit enrollment binds that particular Gate token hash to the
Engine-issued epoch/key/reference immutably. It is never stamped from the latest
agent roster. Ordinary token renewal/re-registration returns an **unbound** token.
Core must prove continuity with a fresh Engine challenge using the same persisted
runtime key and expected current epoch, then `renew` preserves the epoch. An
already bound token cannot replace its key/epoch; explicit replacement requires a
fresh unbound Gate token, a separately approved fresh key and Engine's expected-old
CAS. Ordinary reissue itself authorizes nothing. Aliases enroll independently.
Gate durably reserves one proposed family for an unbound token before contacting
Engine, so conflicting local operations cannot both enroll and race to bind it.
Completed enrollment retries return the durable result winner. An expired
approval is rechecked after reservation writes before it is sent to Engine.
Exact enrollment-request retries recover the recorded original result; queued
attempts retain their original fingerprint. Retire reduces authority and still
requires Engine verification of the current-key challenge. Takeover/unregister
retirement is an Engine obligation, not an authority Gate invents.

The existing `rgn_` socket remains receive-only with its existing frame allowlist.
Enrollment is not added as a privileged socket frame.

## Qualified sends and transformations

Only `POST /v1/dm` and DM-thread
`POST /v1/messages/<numeric-parent>/replies` qualify. Core sends all three:
`Idempotency-Key`, `Relay-Sender-Incarnation`, `Relay-Sender-Proof`.
The proof is canonical base64url JSON with exactly
`v, workspace_id, agent_id, incarnation_id, request_key, method, path,
body_sha256, signature`. Ed25519 signs the UTF-8 compact JSON array:

```
["relaycast.op-sender.intent.v3",workspace_id,agent_id,incarnation_id,request_key,"POST",path,body_sha256]
```

Gate preserves that proof and validates the original bytes/key/actor/workspace,
including an immutable binding on the actual presented token. Empty, partial,
invalid, wrong-path, query-bearing or unsupported-operation proofs never fall
back to unsigned sending.
The qualified adapter explicitly refuses a leading UTF-8 BOM before decoding,
so it never strips authenticated bytes. Enrollment bodies follow the same rule.
A caller's translation assertion is never trusted; Gate creates a new one only
after the existing inbox/participant ACL and
classifier checks. Channel sends remain outside this adapter.

The allowed transformation is the existing Gate behavior: normalize the DM
recipient, remove `from`, replace `data.relaygate` with verified provenance, and
serialize JSON. Qualified DM replies preserve their exact numeric parent. Gate
resolves the DM's numeric recipient only after authorization. The first mapping
stores the original intent digest plus sealed exact final bytes, recipient/parent
and mapping revision before dispatch. This is transport/idempotency state, not a
parallel owner/grant store. Provenance is frozen with that first mapping; current
permissions and the classifier are still checked before a retry/outcome lookup.
The revision and provenance come from the exact policy snapshot that authorized
the classifier decision, including its Control source label. Translator identity
is frozen too: authentication keys may rotate, but a different translator can
only resolve a saved outcome, not dispatch the pending original mapping.
Classifier content is saved separately before Gate adds provenance; retries and
outcome lookups use that original classifier input with current permissions.
The principal's groups are refreshed from the same policy snapshot after signed
preflight, so a removed group grant cannot survive through stale authentication.

`Relay-Sender-Translation` binds the original transcript digest to the final
POST path/body digest, numeric recipient or exact parent, first mapping revision,
translator/key ID, exact Engine-origin audience, `op-sender:attest` purpose and
ISO UTC issuance/expiry (at most 30 seconds, clipped to Control validity). It uses
the v3 HMAC-SHA256 transcript and fresh authentication timestamps on retries.
Shared public **test-only** vectors live in `test/fixtures/op-sender-v3.json`.
The unchanged shared fixture's `negative_cases` list names the system contract
matrix; translator verification negatives belong to Engine's consumer tests.
Gate's producer tests assert the exact purpose/audience/key ID and bounded expiry.
The Engine independently checks the original runtime signature, translation,
actual final bytes/target and admission fence. It must not trust a generic header.

All qualified operations, including reply-parent reads, use an already stored
pinned upstream actor credential. They never automatically register, take over
or retry a 401 with workspace authority. Authorization reads and recipient
resolution use the protected HTTPS Engine transport, not the legacy proxy
origin. Explicit `401`/`429` refusals and valid rate-limit backoff survive preflight,
including non-JSON refusal bodies. Unexpected successful statuses fail closed.
Runtime PoP is logical key possession;
a copied ordinary bearer and public epoch cannot create a qualified send.

## Durable retry and outcome recovery

The first mapping is create-only per `(Engine workspace ID, numeric actor,
Idempotency-Key)`, independent of epoch/path. A different original epoch, route
or body with that key conflicts. It survives Gate restart and generic audit
retention; final bytes are sealed at rest. On retry Gate checks the saved target
and bytes, not a newly resolved name or freshly stamped provenance. Concurrent
mappings that disagree fail closed rather than dispatching to a different target.

Before dispatch Gate asks
`POST /v1/agent/sender-incarnation/outcome` for the original epoch/key/transcript
digest. An accepted result is recovered without sending again, even after
retirement, and conveys no current grant. Missing outcomes can be dispatched
only under current independent Control authority and a nonretired public epoch;
network ambiguity never changes the epoch/key or removes proof. Engine owns the
atomic claim/message/epoch fence, deletion tombstones and unsigned/protected
collision handling. Gate also refuses unsigned reuse of locally protected keys.
Accepted/missing outcome forms are validated; an accepted receipt's numeric ID
must match its original message ID. Malformed positive responses and unknown
authority errors become generic unavailable errors, without raw diagnostics.
Recovered raw Engine operation data is wrapped in the ordinary `{ok:true,data}`
response shape. Rate-limit and unauthorized statuses remain refusals, with no
automatic takeover or resend.

Core may explicitly query the outcome route with a newer token of the same
immutable actor. Gate requires its saved mapping and current target permissions;
no local mapping yields `missing`. The Engine rechecks exact original epoch and
digest and returns a tombstone/error for unavailable originals. Never resend an
ambiguous operation under a newer epoch. No legacy event is upgraded.

## Required activation evidence

Source tests use fake Control/Engine ports and public test fixtures. They do not
establish installed runtime authority or independent Control revocation ordering.
A human must apply protected service configuration/keys, approve exact logical
runtime enrollment/policy, seed OP custody separately, and apply deployment.
Engineering owners must integrate and review the canonical Control resolver,
Engine admission/lifecycle/observer behavior and Core persistence/signing paths.
Actual positive and negative canaries, custody checks, Linux checks and the
accepted authority-ordering boundary remain prerequisites. Existing OP grant,
production/IAM/release and infrastructure gates are unchanged.
