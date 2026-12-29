import { acceptsHistory, checkHistory } from "./shepherd-history.js";
import { Hono, type Context } from "hono";
import { z } from "zod";
import { ClassifierUnavailable, type Classifier } from "./classifier.js";
import { allGroups, check, inGroup, type AclEntry, type Guarded, type Op, type Principal } from "./mode.js";
import { AGENT_ENTRY_PREFIX, deny as proxyDeny, mountRelaycast, type RelaycastUpstream } from "./relaycast.js";
import { mountNodeToken } from "./realtime.js";
import { BackfillBody, backfillAccess, RollbackBody, rollbackBackfill } from "./access-backfill.js";
import { adoptSessions, mountSessions, sessionsCors, type SessionsConfig } from "./sessions.js";
import { ControlUnavailable, controlPrincipal, controlTokenKind, demotionAtEnrolment, demotionAtRefresh, enrolledOrg, MEMBERSHIP_BATCH, matchControlRule, recordEnrolment, type ControlAuth, type ControlKind, type ReaderKind } from "./control.js";
import { withDirectoryGroups } from "./directory.js";
import { explain, runCases, CaseSchema, QuerySchema } from "./explain.js";
import { keyUsable, parsePolicy, personNameFor, policyVersion, type EnrollmentKey, type Policy } from "./policy.js";
import { enrolledUser, ownerPerson, sameHash, sha256, type Agent, type Store } from "./store.js";
import type { PolicyStatus } from "./policy-source.js";
import { hasSenderProof, isOpRequest, opFailure, supportedIntent, type OpSenderAdapter } from "./op-sender.js";

export interface Deps {
  store: Store;
  /** Returns the current operator policy (reloaded by the caller when it changes). */
  policy: () => Policy;
  classifier: () => Classifier;
  /** Clock for key expiry; defaults to Date.now. */
  now?: () => number;
  /** Operator token for /admin/v1/*. Unset disables the admin endpoints. */
  adminToken?: string;
  /** The Relaycast upstream; unset disables the Relaycast proxy. */
  relaycast?: RelaycastUpstream;
  /** OP-purpose runtime adapter. No default; ordinary credentials do not enable it. */
  opSender?: OpSenderAdapter;
  /** The Sessions upstream; unset disables the Sessions proxy. */
  sessions?: SessionsConfig;
  /** relay-control, for principals that hold only Control credentials; unset means only rg_ principals. */
  control?: ControlAuth;
  /** Called after tokens are revoked, so open sockets close at once rather than at the next revalidation. */
  onTokensRevoked?: () => void;
  /** Where the policy comes from and what's in force, for /admin/v1/policy/status. */
  policyStatus?: () => PolicyStatus;
}

export type Env = { Variables: { agent: Agent; principal: Principal; tokenHash: string; viaControl: boolean; callerWorkspace: string | undefined; callerOrg: string | undefined; callerReaderKind: ReaderKind | undefined; controlKind: ControlKind | undefined } };

const NAME = /^[A-Za-z0-9._:-]{1,128}$/;
const STREAM_ID = /^[\x21-\x7e]{1,512}$/;
/** Organization-owner reads are for GET only: nothing that changes state is decided by them. */
const onSessionsRead = (c: Context<Env>) => c.req.method === "GET" && c.req.path.startsWith("/sessions/");
const SHARE_TRANSCRIPT_PATH = /^\/sessions\/v1\/sessions\/[^/]+\/share-transcript$/;

const RegisterBody = z.object({
  // `ctl:` names belong to relay-control users (docs/contract.md, "Control principals"); no enrollment key gets them.
  name: z.string().regex(NAME).refine((n) => !n.toLowerCase().startsWith("ctl:"), "names starting ctl: are reserved")
    .refine((n) => !n.toLowerCase().startsWith("svc:"), "names starting svc: are reserved"),
  recovery: z.string().min(16).max(512).optional(),
});
const StreamBody = z.object({
  gid: z.number().int().nonnegative().optional(),
  mode: z.string().regex(/^[0246]{3}$/),
  classify: z.boolean().default(false),
  acl: z.array(z.object({ gid: z.number().int().nonnegative(), perm: z.enum(["r", "w", "rw"]) })).max(64).default([]),
});
const Resource = z.object({ kind: z.literal("stream"), id: z.string().regex(STREAM_ID) });
const CheckBody = z.object({ op: z.enum(["r", "w"]), resource: Resource, content: z.string().max(200_000).optional() });

function bearer(c: Context): string | undefined {
  const h = c.req.header("authorization");
  return h?.startsWith("Bearer ") ? h.slice(7).trim() : undefined;
}

export function deny(c: Context, status: 400 | 401 | 403 | 404 | 409 | 503, error: string, extra: Record<string, unknown> = {}) {
  return c.json({ error, ...extra }, status);
}

export function principalFor(agent: Agent, policy: Policy): Principal {
  const key = policy.enrollmentKeys.find((k) => k.id === agent.keyId);
  const person = ownerPerson(agent.keyId, agent.name);
  return { agentId: agent.id, userId: controlUserId(agent), ...(person ? { ownerPerson: person } : {}), gid: agent.gid, groups: key?.groups ?? agent.groups ?? [] };
}

/** A guest agent, by the key it enrolled with now or the flag recorded when it registered. */
export function isGuest(agent: Agent, policy: Policy): boolean {
  return agent.guest || policy.enrollmentKeys.some((k) => k.id === agent.keyId && k.guest);
}

/**
 * Why a guest agent's tokens have ended, or undefined while they still work. A guest key that is revoked,
 * expired or gone from the policy ends every token issued from it (docs/contract.md, "Guests").
 */
export function guestEnded(agent: Agent, policy: Policy, now: number): string | undefined {
  if (!isGuest(agent, policy)) return undefined;
  const key = policy.enrollmentKeys.find((k) => k.id === agent.keyId);
  if (!key) return "guest_key_removed";
  if (key.revoked) return "guest_key_revoked";
  if (!keyUsable(key, now)) return "guest_key_expired";
  return undefined;
}

/**
 * Records every agent of a guest key as a guest, then revokes every token issued from guest keys that are revoked,
 * expired or gone from the policy. Returns the revoked hashes.
 */
export function sweepGuestKeys(store: Store, policy: Policy, now: number): string[] {
  for (const k of policy.enrollmentKeys) if (k.guest) store.markKeyGuest(k.id);
  return store.guestKeyIds().flatMap((id) => {
    const key = policy.enrollmentKeys.find((k) => k.id === id);
    return key && keyUsable(key, now) ? [] : store.revokeGuestKeyTokens(id);
  });
}

/**
 * The relay-control user behind a device- or launch-enrolled agent: the introspected `sub` its credential carried at
 * registration, persisted as the agent's key id (`device:<userId>` / `launch:<userId>` / `hosted:<userId>`, ids no
 * policy key may use).
 * Undefined for an agent enrolled with a key (or anything else): it has no Control principal.
 */
export function controlUserId(agent: Agent): string | undefined {
  return enrolledUser(agent.keyId);
}

type TokenHolder = Pick<Deps, "store" | "policy" | "onTokensRevoked">;

/** Ends a launched, hosted or desktop agent whose person is no longer in the organization. */
function endDepartedAgent(deps: TokenHolder, agent: Agent, action: string, reason: string, issuedBy?: number): boolean {
  const ended = issuedBy === undefined ? deps.store.revokeTokens(agent.id) : deps.store.revokeTokensIssuedBy(agent.id, issuedBy);
  if (ended.length > 0) deps.onTokensRevoked?.();
  if (ended.length > 0 || issuedBy === undefined) {
    deps.store.audit({ agentId: agent.id, action, op: null, resourceKind: "agent", resourceId: agent.name, decision: "deny", stage: "auth", reason });
  }
  return ended.length > 0;
}

/**
 * Applies a lower role relaygate has heard for the agent's person: the policy decides the group again, or the role it
 * has no rule for, which ends the agent's tokens. Returns that role.
 */
function applyDemotion(deps: TokenHolder, agent: Agent, action: string, issuedBy?: number): string | undefined {
  const demotion = demotionAtRefresh(deps.store, agent, deps.policy());
  if (!demotion) return undefined;
  if (demotion.outcome === "refuse") {
    endDepartedAgent(deps, agent, action, `demoted_no_rule:${demotion.role}`, issuedBy);
    return demotion.role;
  }
  const { gid, groups } = demotion.outcome;
  if (gid !== agent.gid || JSON.stringify(groups) !== JSON.stringify(agent.groups)) {
    deps.store.setAgentGroups(agent.id, gid, groups);
    deps.store.audit({ agentId: agent.id, action: "agent.regroup", op: null, resourceKind: "agent", resourceId: agent.name, decision: "allow", stage: "auth", reason: `demoted:${demotion.role}:gid ${agent.gid}->${gid}` });
  }
  return undefined;
}

/**
 * Asks relay-control whether the people behind every agent with a live token are still members, and ends the agents of
 * those who are not (docs/contract.md, "When the person leaves"). Nothing an enrolled agent presents reaches Control,
 * so without this a removal would only show at its next token refresh. Returns how many agents it ended; undefined when
 * relay-control can't answer this question (an older version). Throws ControlUnavailable when it is unreachable: the
 * tokens then live on until the next sweep or their own expiry, and no refresh succeeds meanwhile.
 */
export async function sweepDepartedOwners(deps: TokenHolder & { control: ControlAuth; now?: () => number }): Promise<number | undefined> {
  const clock = deps.now ?? Date.now;
  const askedAt = clock();
  const agents = deps.store.liveControlAgents(askedAt);
  const people = new Map<string, { userId: string; orgId: string | null; agents: Agent[] }>();
  for (const agent of agents) {
    const userId = controlUserId(agent);
    if (!userId) continue;
    const orgId = enrolledOrg(deps.store, agent.id);
    const key = JSON.stringify([userId, orgId]);
    const person = people.get(key) ?? { userId, orgId, agents: [] };
    person.agents.push(agent);
    people.set(key, person);
  }
  const all = [...people.values()];
  let ended = 0;
  // Batch by batch, so a later batch that fails doesn't throw away the answers already here.
  for (let start = 0; start < all.length; start += MEMBERSHIP_BATCH) {
    const asked = all.slice(start, start + MEMBERSHIP_BATCH);
    const roles = await deps.control.currentRoles(asked);
    if (!roles) return undefined;
    asked.forEach((person, i) => { ended += endIfDeparted(person.agents, person.orgId, roles[i] ?? null); });
  }
  // People who hold only minted read tokens (a browser, an agent-behalf MCP read) have no agent above. Asking for them
  // remembers their current role, which lowers every such token (ControlAuth.readToken), and a departure revokes them.
  const seen = new Set(all.map((person) => JSON.stringify([person.userId, person.orgId])));
  const readers = deps.store.liveControlReadPeople(askedAt).filter((person) => !seen.has(JSON.stringify([person.userId, person.orgId])));
  for (let start = 0; start < readers.length; start += MEMBERSHIP_BATCH) {
    const asked = readers.slice(start, start + MEMBERSHIP_BATCH);
    const roles = await deps.control.currentRoles(asked);
    if (!roles) return ended;
    asked.forEach((person, i) => {
      if ((roles[i] ?? null) !== null) return;
      const revoked = deps.store.revokeControlReadSessions({ orgId: person.orgId, userId: person.userId });
      if (revoked > 0) {
        deps.store.audit({ agentId: null, action: "token.sweep", op: null, resourceKind: "control-read", resourceId: person.userId, decision: "deny", stage: "auth", reason: `owner_left:read_tokens:${revoked}` });
      }
    });
  }
  return ended;

  function endIfDeparted(agents: Agent[], orgId: string | null, role: string | null): number {
    let ended = 0;
    for (const agent of agents) {
      // A guest's device token enrols no agent, so one enrolled before they became a guest ends too.
      if (role === null || (role === "guest" && (agent.keyId.startsWith("device:") || orgId === null))) {
        if (endDepartedAgent(deps, agent, "token.sweep", role === null ? "owner_left" : "owner_guest", askedAt)) ended += 1;
      } else if (!agent.keyId.startsWith("device:") && applyDemotion(deps, agent, "token.sweep", askedAt)) ended += 1;
    }
    return ended;
  }
}

/** The sender card stamped on everything relaygate forwards and returned by /v1/whoami. */
export function provenance(agent: Agent, principal: Principal, policy: Policy) {
  return {
    agent: agent.name,
    groups: allGroups(principal).map((g) => groupName(policy, g)),
    ...(isGuest(agent, policy) ? { guest: true as const } : {}),
  };
}

export interface ResolvedStream extends Guarded {
  id: string;
  classify: boolean;
  acl: AclEntry[];
  source: "override" | "registered" | "prefix" | "agent-inbox";
}

const INBOX_PREFIX = "relaycast:inbox/";

/**
 * Operator override, then the registered stream, then the longest matching prefix default, then (for
 * `relaycast:inbox/<name>` only, unless `agentInboxes` is false) the inbox of the registered agent with that name.
 */
export function resolveStream(
  id: string,
  store: (Pick<Store, "stream"> & Partial<Pick<Store, "agentByName">>) | undefined,
  policy: Policy,
  opts: { agentInboxes?: boolean } = {},
): ResolvedStream | undefined {
  const override = policy.streamOverrides.find((o) => o.id === id);
  if (override) return { id, owner: null, gid: override.gid, mode: override.mode, classify: override.classify, acl: override.acl, source: "override" };
  const row = store?.stream(id);
  if (row) return { id, owner: row.owner, gid: row.gid, mode: row.mode, classify: row.classify, acl: row.acl, source: "registered" };
  const prefix = longestPrefix(id, policy);
  if (prefix) return { id, owner: null, gid: prefix.gid, mode: prefix.mode, classify: prefix.classify, acl: prefix.acl, source: "prefix" };
  if (opts.agentInboxes !== false) return agentInbox(id, store, policy);
  return undefined;
}

/**
 * The inbox of a registered agent that no operator rule places: owned by the agent, in the agent's group, with that
 * group's `inboxDefaults` entry (or `660` and no ACL). A name no agent has, and a relay-control user's synthetic
 * `ctl:` identity, stay unknown.
 */
export function agentInbox(id: string, store: Partial<Pick<Store, "agentByName">> | undefined, policy: Policy): ResolvedStream | undefined {
  if (!id.startsWith(INBOX_PREFIX)) return undefined;
  const name = id.slice(INBOX_PREFIX.length);
  // Only agents that hold a relaygate token can read an inbox: a relay-control user's synthetic `ctl:` identity
  // (keyId `control`, which owns that user's sessions) has none, so it is never a DM recipient through this rule.
  if (name.toLowerCase().startsWith("ctl:") || name.toLowerCase().startsWith("svc:")) return undefined;
  const agent = store?.agentByName?.(name);
  // relaygate's own service principals (key id `service`) have no inbox either.
  if (!agent || agent.keyId === "control" || agent.keyId === "service") return undefined;
  const def = policy.inboxDefaults.find((d) => d.gid === agent.gid);
  return { id, owner: agent.id, gid: agent.gid, mode: def?.mode ?? "660", classify: def?.classify ?? false, acl: def?.acl ?? [], source: "agent-inbox" };
}

export function longestPrefix(id: string, policy: Policy) {
  return policy.streamDefaults
    .filter((d) => id.startsWith(d.prefix))
    .sort((a, b) => b.prefix.length - a.prefix.length)[0];
}

export const groupName = (policy: Policy, gid: number) => policy.groups.find((g) => g.gid === gid)?.name ?? String(gid);

/** Every decision carries the version of the policy it was evaluated under, for the audit row. */
export type Decision = (
  | { status: "allow"; stage: "mode" | "classifier"; reason: string }
  | { status: "deny"; stage: "mode" | "classifier"; error: "relaygate_denied" | "relaygate_classified"; reason: string }
  | { status: "unavailable"; stage: "classifier"; reason: string }
  | { status: "invalid"; reason: string }
) & { policyVersion?: string };

/** The whole decision for one request: mode check first, then the classifier when the contract requires it. */
export async function decide(
  deps: Deps,
  agent: Agent,
  principal: Principal,
  op: Op,
  streamId: string,
  content: string | undefined,
): Promise<Decision> {
  const policy = deps.policy();
  const stream = resolveStream(streamId, deps.store, policy);
  if (!stream) return { status: "deny", stage: "mode", error: "relaygate_denied", reason: "unknown_stream", policyVersion: policyVersion(policy) };
  return decideResource(deps, agent, principal, op, { kind: "stream", ...stream }, content, policy);
}

export interface ResolvedResource extends Guarded {
  kind: "stream" | "session";
  id: string;
  /** Streams only: classify every write. */
  classify?: boolean;
  source: string;
}

/** The decision for a resolved resource: mode check first, then the classifier when the contract requires it. */
export async function decideResource(
  deps: Deps,
  agent: Agent,
  principal: Principal,
  op: Op,
  x: ResolvedResource,
  content: string | undefined,
  snapshot?: Policy,
): Promise<Decision> {
  const policy = snapshot ?? deps.policy();
  const d = await decideWith(deps, agent, principal, op, x, content, policy);
  return { ...d, policyVersion: policyVersion(policy) };
}

async function decideWith(
  deps: Deps,
  agent: Agent,
  principal: Principal,
  op: Op,
  x: ResolvedResource,
  content: string | undefined,
  policy: Policy,
): Promise<Decision> {
  const result = check(principal, x, op, policy.ceilings);
  const modeReason = `${result.reason}:${x.source}`;
  if (!result.allowed) return { status: "deny", stage: "mode", error: "relaygate_denied", reason: modeReason };
  const crossesGroup = !inGroup(principal, x.gid);
  if (op === "w" && (crossesGroup || x.classify === true)) {
    if (content === undefined) return { status: "invalid", reason: "content is required for this write" };
    try {
      const verdict = await deps.classifier().classify({
        from: {
          agentId: agent.id,
          name: agent.name,
          groups: allGroups(principal).map((g) => groupName(policy, g)),
          guest: isGuest(agent, policy),
        },
        op: "w",
        resource: { kind: x.kind, id: x.id, group: groupName(policy, x.gid) },
        content,
      });
      if (verdict.decision === "deny") {
        return { status: "deny", stage: "classifier", error: "relaygate_classified", reason: verdict.reason };
      }
      return { status: "allow", stage: "classifier", reason: verdict.reason };
    } catch (error) {
      if (error instanceof ClassifierUnavailable) return { status: "unavailable", stage: "classifier", reason: error.message };
      throw error;
    }
  }
  return { status: "allow", stage: "mode", reason: modeReason };
}

export function createApp(deps: Deps) {
  const app = new Hono<Env>();
  app.onError((error, c) => {
    // Hono catches route errors before middleware's next() returns. Qualified
    // failures need a sanitized JSON refusal, never a raw authority error/log.
    if (isOpRequest(c.req.path, c.req.raw.headers)) {
      const response = opFailure(error);
      return c.json(response.body as object, response.status as 200, response.retryAfter ? { "retry-after": response.retryAfter } : undefined);
    }
    console.error(error);
    return c.text("Internal Server Error", 500);
  });
  const { store } = deps;
  const now = deps.now ?? Date.now;
  store.clock = now;
  store.policyVersion = () => {
    try {
      return policyVersion(deps.policy());
    } catch {
      return null;
    }
  };

  // Reserve this bearer namespace even while disabled. Never fall through
  // to an rg_ credential, a service token, the read API or internal routes.
  app.use("*", async (c, next) => {
    const auth = c.req.header("authorization") ?? "";
    if (/(?:^|[\s,])sh_hb_/.test(auth) || c.req.header("x-relaygate-token")?.startsWith("sh_hb_")) {
      if (!deps.sessions || deps.sessions.claimCheck === "off" || !acceptsHistory(c.req.raw, deps.control))
        return deny(c, 401, "relaygate_unauthenticated");
    }
    return next();
  });

  app.get("/healthz", (c) => c.json({ ok: true }));
  app.get("/readyz", (c) => {
    try {
      deps.policy();
      return store.ping() ? c.json({ ok: true, policy_version: policyVersion(deps.policy()) }) : c.json({ ok: false }, 503);
    } catch {
      return c.json({ ok: false }, 503);
    }
  });

  // No policy in force (pulling from relay-control, nothing cached yet): refuse everything, forward nothing.
  app.use("*", async (c, next) => {
    // Operators still see why (the status route reports the source's last error).
    if (c.req.path === "/admin/v1/policy/status") return next();
    try {
      deps.policy();
    } catch {
      return deny(c, 503, "relaygate_unavailable", { detail: "no policy in force" });
    }
    await next();
  });
  // This guard precedes registration/check/session handlers as well as the
  // proxy. Presented proof on any unsupported operation is never ignored.
  const proofGuard = async (c: Context<Env>, next: () => Promise<void>) => {
    if (hasSenderProof(c.req.raw.headers)) {
      if (!deps.relaycast || !deps.opSender) return proxyDeny(c, 503, "sender_incarnation_unavailable");
      if (!supportedIntent(c.req.method, c.req.path) || new URL(c.req.url).search) return proxyDeny(c, 403, "sender_incarnation_invalid");
    }
    await next();
  };
  app.use("/v1/*", proofGuard);
  // Wrap early proof refusals as well as auth and proxy responses for browser clients.
  if (deps.sessions?.corsOrigins?.length) app.use("/sessions/*", sessionsCors(deps.sessions));
  app.use("/sessions/*", proofGuard);

  // An agent exists in Relaycast from the moment it registers, so others can DM it and see it before it makes a
  // call of its own. Best effort: a failure here is retried lazily on the agent's first proxied request.
  const enrollUpstream = async (agent: Agent) => {
    if (!deps.relaycast) return;
    try {
      await deps.relaycast.agentToken(agent);
    } catch (error) {
      console.error(JSON.stringify({ msg: "upstream registration deferred", agent: agent.name, error: (error as Error).message }));
    }
  };

  /** Longest a device-enrolled agent's token lives before the desktop must register again (docs/contract.md). */
  const DEVICE_TOKEN_MAX_MS = 24 * 3600 * 1000;

  /** Names the policy reserves for someone else (a control plane's server-side identities). */
  const reservedName = (name: string, policy: Policy) => policy.reservedNamePrefixes.some((p) => name.startsWith(p));
  /** A person-identity name (policy personNames) belongs to one relay-control user; nobody else enrols one. */
  const personPrefixed = (name: string, policy: Policy) => !!policy.personNames && name.startsWith(policy.personNames.prefix);

  /**
   * POST /v1/register with a relay-control credential, identified by relay-control and grouped by
   * controlPrincipals: a person's device token (their desktop's agents), a one-time launch credential (one agent a
   * person launched, whose name the credential fixes), or a one-time hosted credential (one hosted MCP participant of a
   * person's connector, whose name and client the credential fixes; it matches only rules naming the hosted kind).
   */
  const registerWithDevice = async (c: Context<Env>, deviceToken: string) => {
    const control = deps.control!;
    const policy = deps.policy();
    let identity;
    try {
      identity = await control.identify(deviceToken);
    } catch (error) {
      if (error instanceof ControlUnavailable) return deny(c, 503, "relaygate_unavailable");
      throw error;
    }
    const refuse = (status: 401 | 403 | 409, error: string, reason: string, extra: Record<string, unknown> = {}) => {
      store.audit({ agentId: null, action: "register", op: null, resourceKind: "agent", resourceId: identity ? `ctl:${identity.userId}` : null, decision: "deny", stage: "registration", reason });
      return deny(c, status, error, extra);
    };
    if (!identity) return refuse(401, "relaygate_unauthenticated", "control_credential_invalid");
    const hosted = identity.kind === "hosted";
    // Both single-use credentials name exactly one agent and renew with /v1/token/refresh.
    const launch = identity.kind === "launch" || hosted;
    const needed = hosted ? "relay:hosted:enrol" : launch ? "relay:agent:enrol" : "cli:auth";
    if (!identity.scopes.includes(needed)) return refuse(403, "relaygate_denied", `control_credential_no_${needed}`, { detail: `the credential needs ${needed}` });
    let rule = matchControlRule(identity, policy, "agent");
    if (!rule) {
      return refuse(403, "relaygate_denied", hosted ? `no_hosted_rule:${identity.client}` : "no_control_rule", {
        detail: hosted
          ? `no controlPrincipals rule allows hosted ${identity.client} participants: add one with "kinds": ["hosted"] (and "clients": ["${identity.client}"])`
          : "no controlPrincipals rule matches this person",
      });
    }
    const parsed = RegisterBody.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return deny(c, 400, "relaygate_bad_request", { detail: parsed.error.issues[0]?.message });
    const { name, recovery } = parsed.data;
    // The person's own identity: theirs from any computer, whatever their rule's name prefix.
    const ownPerson = !launch && name === personNameFor(policy, identity.userId);
    const binding = recovery === undefined ? null : sha256(recovery);
    if (!ownPerson && personPrefixed(name, policy)) return refuse(403, "relaygate_name_scope", "person_name_not_own", { detail: "this name is another person's identity" });
    if (!ownPerson && rule.namePrefix && !name.startsWith(rule.namePrefix)) return refuse(403, "relaygate_name_scope", "name_scope");
    // Reserved prefixes are for names a control plane registers server-side: relay-control's hosted participants are
    // exactly that, so a hosted credential may use one (its rule's namePrefix still applies).
    if (!ownPerson && !hosted && reservedName(name, policy)) return refuse(403, "relaygate_name_scope", "name_reserved");
    // A launch or hosted credential enrols exactly the agent it names.
    if (launch && name !== identity.agentName) {
      return refuse(403, "relaygate_name_scope", hosted ? "hosted_name_mismatch" : "launch_name_mismatch", {
        detail: `name must equal the ${hosted ? "hosted" : "launch"} credential's agent_name`,
      });
    }
    // relay-control may not say the person's role on these credentials; relaygate may know they are a guest.
    const demotion = launch ? demotionAtEnrolment(store, identity, name, policy) : undefined;
    if (demotion?.outcome === "refuse") return refuse(403, "relaygate_denied", `no_control_rule:${demotion.role}`, { detail: "no controlPrincipals rule matches this person" });
    if (demotion) rule = demotion.outcome;
    const keyId = `${hosted ? "hosted" : launch ? "launch" : "device"}:${identity.userId}`;
    // A desktop agent's token never outlives the device token behind it; a launched agent's is a flat 24 h (it renews
    // with /v1/token/refresh: the single-use launch credential's own short expiry doesn't apply to the agent).
    const expiresAt = launch ? now() + DEVICE_TOKEN_MAX_MS : Math.min(now() + DEVICE_TOKEN_MAX_MS, identity.expiresAt ?? Infinity);
    const answer = (agentId: string, gid: number, token: string) =>
      c.json({ agent_id: agentId, gid, token, expires_at: new Date(expiresAt).toISOString(), user_id: identity!.userId });

    const existing = store.agentByName(name);
    if (existing) {
      // Only the same person gets an existing name back: with the recovery proof, or (a relaunch or a hosted rejoin)
      // with a fresh single-use credential of the same kind naming that very agent.
      // A person identity is one name across their computers: each computer's recovery proof rotates only its own token.
      const recovered =
        existing.keyId === keyId &&
        (launch || ownPerson || (recovery !== undefined && existing.recoveryHash !== null && sameHash(existing.recoveryHash, sha256(recovery))));
      if (!recovered) return refuse(409, "relaygate_name_taken", "name_taken");
      if (ownPerson) store.revokeBoundTokens(existing.id, binding);
      else store.revokeTokens(existing.id);
      deps.onTokensRevoked?.();
      // The person's current rule decides the group (their role or the policy may have changed).
      store.setAgentGroups(existing.id, rule.gid, rule.groups);
      recordEnrolment(store, existing.id, identity);
      const token = store.issueToken(existing.id, expiresAt, launch ? undefined : (binding ?? undefined));
      store.audit({ agentId: existing.id, action: "register", op: null, resourceKind: "agent", resourceId: name, decision: "allow", stage: "registration", reason: `device_recovered:${identity.userId}` });
      await enrollUpstream({ ...existing, gid: rule.gid, groups: rule.groups });
      return answer(existing.id, rule.gid, token);
    }
    const agent = store.createAgent(name, rule.gid, keyId, recovery, false, rule.groups);
    recordEnrolment(store, agent.id, identity);
    const token = store.issueToken(agent.id, expiresAt, launch ? undefined : (binding ?? undefined));
    store.audit({ agentId: agent.id, action: "register", op: null, resourceKind: "agent", resourceId: name, decision: "allow", stage: "registration", reason: hosted ? `hosted:${identity.client}:${identity.userId}` : `device:${identity.userId}` });
    await enrollUpstream(agent);
    return answer(agent.id, rule.gid, token);
  };

  app.post("/v1/register", async (c) => {
    const key = bearer(c);
    const credentialKind = key && deps.control ? controlTokenKind(key) : undefined;
    if (credentialKind === "device" || credentialKind === "launch" || credentialKind === "hosted") return registerWithDevice(c, key!);
    const policy = deps.policy();
    const matches: EnrollmentKey[] = key ? policy.enrollmentKeys.filter((k) => sameHash(k.sha256, sha256(key))) : [];
    const enrollment = matches.find((k) => keyUsable(k, now()));
    const found = matches[0];
    if (!enrollment) {
      const reason = !found ? "bad_enrollment_key" : found.revoked ? `key_revoked:${found.id}` : `key_expired:${found.id}`;
      store.audit({ agentId: null, action: "register", op: null, resourceKind: null, resourceId: null, decision: "deny", stage: "auth", reason });
      return deny(c, 401, "relaygate_unauthenticated");
    }
    const parsed = RegisterBody.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return deny(c, 400, "relaygate_bad_request", { detail: parsed.error.issues[0]?.message });
    const { name, recovery } = parsed.data;
    if ((enrollment.namePrefix && !name.startsWith(enrollment.namePrefix)) || reservedName(name, policy) || personPrefixed(name, policy)) {
      store.audit({ agentId: null, action: "register", op: null, resourceKind: "agent", resourceId: name, decision: "deny", stage: "registration", reason: "name_scope" });
      return deny(c, 403, "relaygate_name_scope");
    }

    const existing = store.agentByName(name);
    if (existing) {
      // Effective guest status, persisted first, so a key that just turned guest can't be escaped by rebinding.
      if (!existing.guest && isGuest(existing, policy)) {
        store.markKeyGuest(existing.keyId);
        existing.guest = true;
      }
      const recovered =
        // A desktop-enrolled or launched agent belongs to its person: only their relay-control credential recovers it.
        !existing.keyId.startsWith("device:") &&
        !existing.keyId.startsWith("launch:") &&
        !existing.keyId.startsWith("hosted:") &&
        existing.gid === enrollment.gid &&
        existing.guest === enrollment.guest &&
        recovery !== undefined &&
        existing.recoveryHash !== null &&
        sameHash(existing.recoveryHash, sha256(recovery));
      if (!recovered) {
        store.audit({ agentId: existing.id, action: "register", op: null, resourceKind: "agent", resourceId: name, decision: "deny", stage: "registration", reason: "name_taken" });
        return deny(c, 409, "relaygate_name_taken");
      }
      store.revokeTokens(existing.id);
      deps.onTokensRevoked?.();
      // The key that recovered the agent now governs it (key rotation: the old key may have expired).
      if (existing.keyId !== enrollment.id) store.setAgentKey(existing.id, enrollment.id, enrollment.guest);
      const token = store.issueToken(existing.id);
      store.audit({ agentId: existing.id, action: "register", op: null, resourceKind: "agent", resourceId: name, decision: "allow", stage: "registration", reason: "recovered" });
      await enrollUpstream(existing);
      return c.json({ agent_id: existing.id, gid: existing.gid, token });
    }

    const agent = store.createAgent(name, enrollment.gid, enrollment.id, recovery, enrollment.guest);
    const token = store.issueToken(agent.id);
    store.audit({ agentId: agent.id, action: "register", op: null, resourceKind: "agent", resourceId: name, decision: "allow", stage: "registration", reason: `key:${enrollment.id}` });
    await enrollUpstream(agent);
    return c.json({ agent_id: agent.id, gid: agent.gid, token });
  });

  // Operator endpoints, authorized with the admin token (never an rg_ token).
  const ExplainBody = z.union([
    QuerySchema.extend({ policy: z.unknown().optional() }),
    z.object({ policy: z.unknown().optional(), cases: z.array(CaseSchema).min(1).max(1000) }),
  ]);
  const adminRefusal = (c: Context) => {
    const token = bearer(c);
    if (!deps.adminToken) return deny(c, 404, "relaygate_not_found");
    if (!token || !sameHash(sha256(token), sha256(deps.adminToken))) return deny(c, 401, "relaygate_unauthenticated");
    return undefined;
  };

  const dryRunAsked = (c: Context) => c.req.query("dryRun") === "1" || c.req.query("dryRun") === "true";

  // The audit log, for operators and acceptance evidence. Rows never contain message content.
  app.get("/admin/v1/audit", (c) => {
    const refused = adminRefusal(c);
    if (refused) return refused;
    const after = Number(c.req.query("after") ?? 0);
    const limit = Math.min(Math.max(Number(c.req.query("limit") ?? 200), 1), 1000);
    if (!Number.isInteger(after) || after < 0 || !Number.isInteger(limit)) return deny(c, 400, "relaygate_bad_request");
    const rows = store.auditSince(after, limit, c.req.query("agent") || undefined);
    return c.json({ policy_version: policyVersion(deps.policy()), audit_write_failures: store.auditWriteFailures, rows });
  });

  app.get("/admin/v1/policy/status", (c) => {
    const refused = adminRefusal(c);
    if (refused) return refused;
    return c.json(deps.policyStatus?.() ?? { source: "file", hash: policyVersion(deps.policy()) });
  });

  // The validator relaygate applies to every policy it loads, for relay-control to run before publishing a version.
  app.post("/admin/v1/policy/validate", async (c) => {
    const refused = adminRefusal(c);
    if (refused) return refused;
    const body = (await c.req.json().catch(() => null)) as { policy?: unknown } | null;
    if (!body || typeof body !== "object" || !("policy" in body)) return deny(c, 400, "relaygate_bad_request", { detail: "body must be {policy}" });
    try {
      const policy = parsePolicy(body.policy);
      return c.json({ ok: true, hash: policyVersion(policy) });
    } catch (error) {
      const issues = (error as { issues?: Array<{ path: PropertyKey[]; message: string }> }).issues;
      const errors = issues
        ? issues.slice(0, 100).map((i) => ({ path: i.path.map(String).join("."), message: i.message }))
        : [{ path: "", message: (error as Error).message.slice(0, 2000) }];
      return c.json({ ok: false, errors });
    }
  });

  // Each enrollment key in the policy in force, with how it is used (never the key or its hash).
  app.get("/admin/v1/keys", (c) => {
    const refused = adminRefusal(c);
    if (refused) return refused;
    const at = now();
    const usage = store.keyUsage(at);
    const keys = deps.policy().enrollmentKeys.map((k) => {
      const u = usage.get(k.id);
      return {
        id: k.id,
        gid: k.gid,
        groups: k.groups,
        namePrefix: k.namePrefix ?? null,
        guest: k.guest,
        revoked: k.revoked,
        expiresAt: k.expiresAt ?? null,
        usable: keyUsable(k, at),
        agents: u?.agents ?? 0,
        activeTokens: u?.activeTokens ?? 0,
        lastUsedAt: u?.lastUsedAt ? new Date(u.lastUsedAt).toISOString() : null,
      };
    });
    return c.json({ keys });
  });

  // Gives sessions uploaded before relaygate an owner, by their uploader (docs/contract.md, "Adopting existing sessions").
  const AdoptBody = z.object({
    readToken: z.string().min(8),
    orgId: z.string().min(1),
    workspaceId: z.string().min(1),
    /** Continue a run that stopped at maxPages (its report's nextCursor). */
    cursor: z.string().min(1).optional(),
    maxPages: z.number().int().positive().max(5000).optional(),
  });
  app.post("/admin/v1/sessions/adopt", async (c) => {
    const refused = adminRefusal(c);
    if (refused) return refused;
    if (!deps.sessions) return deny(c, 404, "relaygate_not_found");
    const parsed = AdoptBody.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return deny(c, 400, "relaygate_bad_request", { detail: parsed.error.issues[0]?.message });
    return c.json(await adoptSessions(deps, deps.sessions, { ...parsed.data, dryRun: dryRunAsked(c) }));
  });

  // Keeps existing sessions readable when relaygate goes in front (docs/access-backfill.md).
  app.post("/admin/v1/sessions/access-backfill", async (c) => {
    const refused = adminRefusal(c);
    if (refused) return refused;
    const parsed = BackfillBody.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return deny(c, 400, "relaygate_bad_request", { detail: parsed.error.issues[0]?.message });
    const report = backfillAccess(store, deps.policy(), parsed.data, dryRunAsked(c));
    return "refuse" in report ? deny(c, 409, "relaygate_conflict", { detail: report.refuse }) : c.json(report);
  });
  app.post("/admin/v1/sessions/access-backfill/rollback", async (c) => {
    const refused = adminRefusal(c);
    if (refused) return refused;
    const parsed = RollbackBody.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return deny(c, 400, "relaygate_bad_request", { detail: parsed.error.issues[0]?.message });
    return c.json(rollbackBackfill(store, deps.policy(), parsed.data, dryRunAsked(c)));
  });

  app.post("/admin/v1/explain", async (c) => {
    const refused = adminRefusal(c);
    if (refused) return refused;
    const parsed = ExplainBody.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return deny(c, 400, "relaygate_bad_request", { detail: parsed.error.issues[0]?.message });
    let policy: Policy;
    try {
      // A draft policy is checked exactly like a file the operator would load; nothing is applied.
      policy = parsed.data.policy === undefined ? deps.policy() : parsePolicy(parsed.data.policy);
    } catch (error) {
      return deny(c, 400, "relaygate_bad_policy", { detail: (error as Error).message.slice(0, 2000) });
    }
    const draft = parsed.data.policy !== undefined;
    if ("cases" in parsed.data) {
      const results = runCases(policy, store, parsed.data.cases, now());
      const failed = results.filter((r) => !r.pass).length;
      return c.json({ draft, passed: results.length - failed, failed, results });
    }
    return c.json({ draft, ...explain(policy, store, parsed.data, now()) });
  });

  // Everything below needs an rg_ token.
  /** A caller holding only a relay-control credential (Sessions routes only): identified, then mapped by policy. */
  const authenticateControl = async (c: Context<Env>, token: string, checkOnly = false): Promise<Response | undefined> => {
    const control = deps.control!;
    let identity;
    try {
      if (token.startsWith("sh_hb_")) {
        const checked = await checkHistory(control, token, c.req.raw);
        if (checked === "too_large") return c.json({ error: "relaygate_bad_request" }, 413);
        if (!checked) return deny(c, 401, "relaygate_unauthenticated");
        identity = checked.identity;
        c.req.raw = new Request(c.req.raw, { body: new Uint8Array(checked.raw) });
      } else {
        identity = await control.identify(token);
      }
    } catch (error) {
      if (error instanceof ControlUnavailable) {
        if (!token.startsWith("sh_hb_")) console.error(JSON.stringify({ msg: "control introspection unavailable", error: error.message }));
        return deny(c, 503, "relaygate_unavailable");
      }
      throw error;
    }
    if (!identity) {
      store.audit({ agentId: null, action: "auth", op: null, resourceKind: null, resourceId: null, decision: "deny", stage: "auth", reason: `control_${controlTokenKind(token)}_invalid` });
      return deny(c, 401, "relaygate_unauthenticated");
    }
    if (identity.readerKind === "share" &&
        (c.req.method !== "GET" || !SHARE_TRANSCRIPT_PATH.test(c.req.path))) {
      return deny(c, 403, "relaygate_denied");
    }
    const policy = deps.policy();
    const rule = matchControlRule(identity, policy, "person");
    if (!rule) {
      store.audit({ agentId: null, action: "auth", op: null, resourceKind: "agent", resourceId: `ctl:${identity.userId}`, decision: "deny", stage: "auth", reason: "no_control_rule" });
      return deny(c, 403, "relaygate_denied", { detail: "no controlPrincipals rule matches this user" });
    }
    // Apart from the exact body-bound shepherd request above, uploads need a device token that may sync; a read token (or a device token without rth:sync) only reads.
    // These are read-plane actions, not uploads: a librarian may manage access with an agent-behalf/browser read
    // credential, and the coordination acknowledgement uses the read API's ordinary rth:read authorization.
    const managesSessionAccess = /^\/sessions\/v1\/sessions\/[^/]+\/access(?:\/(?:history|reset))?$/.test(c.req.path);
    const acknowledgesAdvisory = /^\/sessions\/v1\/coordination\/advisories\/[A-Za-z0-9_-]+\/ack$/.test(c.req.path);
    const writes = !checkOnly && !managesSessionAccess && !acknowledgesAdvisory && c.req.method !== "GET" && c.req.method !== "HEAD";
    if (writes && identity.kind !== "shepherd" && (identity.kind !== "device" || !identity.scopes.includes("rth:sync"))) {
      store.audit({ agentId: null, action: "auth", op: "w", resourceKind: "agent", resourceId: `ctl:${identity.userId}`, decision: "deny", stage: "auth", reason: `control_${identity.kind}_cannot_write` });
      return deny(c, 403, "relaygate_denied", { detail: "uploads need a device token with rth:sync" });
    }
    if (!checkOnly && !writes && !identity.scopes.includes("rth:read")) {
      return deny(c, 403, "relaygate_denied", { detail: "this credential has no rth:read" });
    }
    let resolved;
    try {
      resolved = controlPrincipal(store, identity, rule);
    } catch (error) {
      console.error(JSON.stringify({ msg: "control identity refused", error: (error as Error).message }));
      return deny(c, 403, "relaygate_denied", { detail: "this identity collides with a registered agent" });
    }
    const { agent, principal } = resolved;
    c.set("agent", agent);
    const ownerWorkspace = onSessionsRead(c) ? await control.ownerReadWorkspace(identity, policy) : undefined;
    c.set("principal", withDirectoryGroups(ownerWorkspace ? { ...principal, orgOwnerWorkspace: ownerWorkspace } : principal, store));
    c.set("tokenHash", sha256(token));
    c.set("viaControl", true);
    c.set("callerWorkspace", identity.workspaceId);
    c.set("callerOrg", identity.orgId);
    c.set("callerReaderKind", identity.readerKind);
    c.set("controlKind", identity.kind);
    return undefined;
  };

  const authenticate = async (c: Context<Env>, next: () => Promise<void>) => {
    const onSessions = c.req.path.startsWith("/sessions/");
    const presented = bearer(c);
    const presentedKind = presented ? controlTokenKind(presented) : undefined;
    // CORS preflights carry no credential, and relay-control's internal mint calls carry the read API's own secret:
    // both are handled by the Sessions proxy itself.
    if (onSessions && (c.req.method === "OPTIONS" || c.req.path.startsWith("/sessions/internal/"))) return next();
    // Token revocation (always safe) and the health check need no principal.
    if (onSessions && (c.req.path === "/sessions/v1/auth/token/revoke" || c.req.path === "/sessions/healthz")) return next();
    // A Share read token never becomes a general Sessions credential, even beside an rg_ token.
    // The read API takes any spelling of the scheme and an rg_ caller's Authorization is forwarded as sent, so look for
    // the token itself, not for our own "Bearer " form.
    const readTokens = onSessions && deps.control && (c.req.method !== "GET" || !SHARE_TRANSCRIPT_PATH.test(c.req.path))
      ? (c.req.header("authorization")?.match(/rth_(?:at|st)_read_[^\s,]+/g) ?? []) : [];
    for (const token of readTokens) if ((await deps.control!.identify(token))?.readerKind === "share") {
      return deny(c, 403, "relaygate_denied");
    }
    const relaygateToken = onSessions ? c.req.header("x-relaygate-token")?.trim() : undefined;
    // /v1/check also answers for a person's device token, e.g. a control plane checking a spawn as the person
    // launching it. Never a launch credential: introspecting it would redeem it before the node can register.
    if (c.req.path === "/v1/check" && deps.control && presented && controlTokenKind(presented) === "device") {
      const refused = await authenticateControl(c, presented, true);
      if (refused) return refused;
      return next();
    }
    // A hosted credential only ever enrols at /v1/register (introspecting it here would redeem it): it falls through to
    // the rg_ check below and is refused.
    if (onSessions && !relaygateToken && deps.control && presented && ((presentedKind && presentedKind !== "hosted") || presented.startsWith("sh_hb_"))) {
      const refused = await authenticateControl(c, presented);
      if (refused) return refused;
      return next();
    }
    // On Sessions routes the caller's Authorization carries its own Sessions credential and the rg_ token comes in
    // X-Relaygate-Token (docs/contract.md, "Session uploads").
    const token = relaygateToken ?? presented;
    const agent = token?.startsWith("rg_") ? store.agentForToken(token) : undefined;
    if (!agent) return deny(c, 401, "relaygate_unauthenticated");
    const policy = deps.policy();
    // A key that became a guest key makes its agents guests for good.
    if (!agent.guest && isGuest(agent, policy)) {
      store.markKeyGuest(agent.keyId);
      agent.guest = true;
    }
    const ended = guestEnded(agent, policy, now());
    if (ended) {
      // Permanent: un-revoking or extending the key later doesn't bring these tokens back.
      store.revokeTokens(agent.id);
      deps.onTokensRevoked?.();
      store.audit({ agentId: agent.id, action: "auth", op: null, resourceKind: null, resourceId: null, decision: "deny", stage: "auth", reason: ended });
      return deny(c, 401, "relaygate_unauthenticated");
    }
    store.touchAgent(agent.id, now());
    c.set("agent", agent);
    c.set("principal", withDirectoryGroups(principalFor(agent, policy), store));
    c.set("tokenHash", sha256(token!));
    c.set("viaControl", false);
    c.set("callerWorkspace", undefined);
    c.set("callerOrg", undefined);
    c.set("callerReaderKind", undefined);
    c.set("controlKind", undefined);
    await next();
  };
  app.use("/v1/*", authenticate);
  app.use("/sessions/*", authenticate);

  // Launched agents and hosted participants can't re-register (their credential is single-use): they refresh before
  // expiry instead.
  app.post("/v1/token/refresh", async (c) => {
    const agent = c.get("agent");
    if (!agent.keyId.startsWith("launch:") && !agent.keyId.startsWith("hosted:")) {
      return deny(c, 403, "relaygate_denied", {
        detail: agent.keyId.startsWith("device:") ? "re-register with your device token" : "this token doesn't expire",
      });
    }
    // The person may have left or been demoted since: relay-control is asked each time, and the policy then decides the
    // group again. Without an answer the token isn't renewed; it keeps working until it expires, so the agent retries.
    const userId = controlUserId(agent);
    const orgId = enrolledOrg(store, agent.id);
    let roles;
    try {
      if (!deps.control || !userId) throw new ControlUnavailable("relay-control is not configured");
      roles = await deps.control.currentRoles([{ userId, orgId }]);
    } catch (error) {
      if (error instanceof ControlUnavailable) return deny(c, 503, "relaygate_unavailable");
      throw error;
    }
    // Revoked or already renewed while Control was answering: a token is only ever exchanged once.
    if (store.agentForTokenHash(c.get("tokenHash"))?.id !== agent.id) return deny(c, 401, "relaygate_unauthenticated");
    if (roles && (roles[0] === null || (roles[0] === "guest" && orgId === null))) {
      endDepartedAgent(deps, agent, "token.refresh", roles[0] === null ? "owner_left" : "owner_guest");
      return deny(c, 403, "relaygate_denied", { detail: "this agent's person is no longer a member of the organization" });
    }
    if (applyDemotion(deps, agent, "token.refresh")) {
      return deny(c, 403, "relaygate_denied", { detail: "no controlPrincipals rule matches this agent's person with their current role" });
    }
    const expiresAt = now() + DEVICE_TOKEN_MAX_MS;
    store.revokeTokenHash(c.get("tokenHash"));
    deps.onTokensRevoked?.();
    const token = store.issueToken(agent.id, expiresAt);
    store.audit({ agentId: agent.id, action: "token.refresh", op: null, resourceKind: "agent", resourceId: agent.name, decision: "allow", stage: "auth", reason: agent.keyId });
    return c.json({ token, expires_at: new Date(expiresAt).toISOString() });
  });

  app.get("/v1/whoami", (c) => {
    const policy = deps.policy();
    const p = c.get("principal");
    const agent = c.get("agent");
    // Self only: the caller's own Control user, never stamped on what it sends (the provenance card stays as it was).
    const userId = controlUserId(agent);
    return c.json({
      agent_id: p.agentId,
      name: agent.name,
      gid: p.gid,
      groups: p.groups,
      group_names: allGroups(p).map((g) => groupName(policy, g)),
      guest: isGuest(agent, policy),
      ...(userId !== undefined ? { user_id: userId } : {}),
      relaygate: provenance(agent, p, policy),
    });
  });

  app.put("/v1/streams/:id", async (c) => {
    const id = c.req.param("id");
    const agent = c.get("agent");
    const principal = c.get("principal");
    const policy = deps.policy();
    if (!STREAM_ID.test(id)) return deny(c, 400, "relaygate_bad_request", { detail: "invalid stream id" });
    const parsed = StreamBody.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return deny(c, 400, "relaygate_bad_request", { detail: parsed.error.issues[0]?.message });
    const gid = parsed.data.gid ?? principal.gid;
    const { mode, classify, acl } = parsed.data;
    const unknownGid = acl.find((e) => !policy.groups.some((g) => g.gid === e.gid));
    if (unknownGid) return deny(c, 400, "relaygate_bad_request", { detail: `acl names unknown gid ${unknownGid.gid}` });

    const refuse = (reason: string) => {
      store.audit({ agentId: agent.id, action: "stream.register", op: "w", resourceKind: "stream", resourceId: id, decision: "deny", stage: "registration", reason });
      return deny(c, 403, "relaygate_denied", { op: "w", resource: id });
    };
    if (policy.streamOverrides.some((o) => o.id === id)) return refuse("operator_override");
    // Agent directory entries are operator policy: an agent registering one could show any agent to any group.
    if (id.startsWith(AGENT_ENTRY_PREFIX)) return refuse("agent_directory_operator_only");
    // The owning gid is a policy group. Directory membership stays on the principal for session reads and does not own a stream.
    if (!policy.groups.some((g) => g.gid === gid) || !inGroup(principal, gid)) return refuse("gid_not_own_group");
    const prefix = longestPrefix(id, policy);
    if (!prefix || !inGroup(principal, prefix.gid)) return refuse("prefix_not_own_group");
    const existing = store.stream(id);
    if (existing && existing.owner !== agent.id) return refuse("not_owner");

    store.putStream({ id, owner: agent.id, gid, mode, classify, acl });
    const aclText = acl.map((e) => `+acl:${e.gid}:${e.perm}`).join("");
    store.audit({ agentId: agent.id, action: "stream.register", op: "w", resourceKind: "stream", resourceId: id, decision: "allow", stage: "registration", reason: `mode:${mode}${aclText}` });
    return c.json({ id, owner: agent.id, gid, mode, classify, acl });
  });

  app.post("/v1/check", async (c) => {
    const agent = c.get("agent");
    const parsed = CheckBody.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return deny(c, 400, "relaygate_bad_request", { detail: parsed.error.issues[0]?.message });
    const { op, resource, content } = parsed.data;
    const d = await decide(deps, agent, c.get("principal"), op, resource.id, content);
    const audit = (decision: "allow" | "deny" | "unavailable", stage: "mode" | "classifier" | null, reason: string) =>
      store.audit({ agentId: agent.id, action: "check", op, resourceKind: resource.kind, resourceId: resource.id, decision, stage, reason, policyVersion: d.policyVersion });

    switch (d.status) {
      case "invalid":
        return deny(c, 400, "relaygate_bad_request", { detail: d.reason });
      case "allow":
        audit("allow", d.stage, d.reason);
        return c.json({ decision: "allow" });
      case "deny":
        audit("deny", d.stage, d.reason);
        return deny(c, 403, d.error, { op, resource: resource.id });
      case "unavailable":
        audit("unavailable", d.stage, d.reason);
        return deny(c, 503, "relaygate_unavailable");
    }
  });

  if (deps.relaycast) {
    mountRelaycast(app, deps, deps.relaycast);
    mountNodeToken(app, deps, deps.relaycast);
  }
  if (deps.sessions) mountSessions(app, deps, deps.sessions);
  // Allowlist only: every other /v1 route is refused before anything reaches upstream.
  app.all("/v1/*", (c) => proxyDeny(c, 404, "relaygate_route_not_proxied", { path: c.req.path }));

  return app;
}
