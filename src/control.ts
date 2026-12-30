import type { Principal } from "./mode.js";
import type { CONTROL_KINDS, Policy } from "./policy.js";
import { lowerControlRole, ownerPerson, sha256, type Agent, type Store } from "./store.js";
import { isHostedClient, type HostedClient } from "./hosted-clients.js";
export { HOSTED_CLIENTS, type HostedClient } from "./hosted-clients.js";

/**
 * Principals that hold only relay-control credentials (docs/contract.md, "Control principals"): the desktop app
 * uploading with its device token (`sh_at_`), and dashboard reads with Control-issued read tokens (`rth_at_read_`,
 * `rth_st_read_`). relaygate learns who they are, then maps them to groups by the policy's `controlPrincipals` rules.
 *
 * - Device tokens are introspected with relay-control (POST /internal/v1/auth/introspect).
 * - Read tokens can't be introspected by anyone but session-read-api, so relaygate learns them as they are minted:
 *   relay-control mints them through relaygate (its Sessions read URL points here), and relaygate records the
 *   token's hash with the identity the mint named.
 */

export interface ControlConfig {
  /** relay-control's POST /internal/v1/auth/introspect URL. */
  introspectUrl: string;
  shepherdHistory?: boolean;
  /** Dedicated credential for the gate stage of shepherd history introspection. */
  shepherdHistorySecret?: string;
  /** relay-control's POST /internal/v1/auth/membership URL. Default: introspectUrl with its last segment replaced. */
  membershipUrl?: string;
  /** RELAYCONTROL_INTROSPECT_SECRET. */
  introspectSecret: string;
  /** The audience device tokens are introspected for (the Sessions ingest origin Control accepts). */
  audience: string;
  fetch?: typeof fetch;
  /** How long a positive introspection is reused (capped at the token's expiry). Default 15 s. */
  cacheMs?: number;
}

/** `guest` is relay-control's default-deny role: see matchControlRule. */
export type ControlRole = "owner" | "admin" | "member" | "guest";

export type ControlKind = (typeof CONTROL_KINDS)[number];

export interface ControlIdentity {
  kind: ControlKind;
  /** Launch and hosted credentials only: the one agent name it may enrol. */
  agentName?: string;
  /** Hosted credentials only: which hosted MCP client the agent belongs to. */
  client?: HostedClient;
  userId: string;
  email?: string;
  orgId: string;
  workspaceId?: string;
  /** The live org role. Device tokens always have it; read tokens only if Control sent it with the mint. */
  role?: ControlRole;
  scopes: string[];
  /** Expiry, ms since the epoch. */
  expiresAt?: number;
  /** Read tokens only: how the reader authenticated to relay-control, as relay-control set it on the mint. */
  readerKind?: ReaderKind;
}

/** browser: dashboard; device: desktop/CLI; mcp: agent-behalf; share: one owner-scoped Share read. */
export const READER_KINDS = ["browser", "device", "mcp", "share"] as const;
export type ReaderKind = (typeof READER_KINDS)[number];
const isReaderKind = (v: unknown): v is ReaderKind => typeof v === "string" && (READER_KINDS as readonly string[]).includes(v);

/** What relay-control says about the reader on a mint request. */
export interface MintClaims {
  readerKind?: ReaderKind;
  role?: ControlRole;
  /** When the request arrived (ms since the epoch). */
  at?: number;
}

/**
 * The reader_kind and role relay-control put on a mint request, and the request with both removed: they are for
 * relaygate, and the read API neither needs nor returns them (it refuses a role or reader_kind it doesn't know).
 * Unknown values are dropped. Unparseable bodies pass through untouched.
 */
export function takeMintClaims(text: string, at = Date.now()): { claims: MintClaims; body: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { claims: {}, body: text };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || !("reader_kind" in parsed || "role" in parsed)) return { claims: {}, body: text };
  const { reader_kind, role, ...rest } = parsed as Record<string, unknown>;
  return { claims: { readerKind: isReaderKind(reader_kind) ? reader_kind : undefined, role: isControlRole(role) ? role : undefined, at }, body: JSON.stringify(rest) };
}

const ownerKey = (userId: string, orgId: string): string => JSON.stringify([userId, orgId]);

export class ControlUnavailable extends Error {}

const ROLES: ReadonlySet<string> = new Set<ControlRole>(["owner", "admin", "member", "guest"]);
const isControlRole = (v: unknown): v is ControlRole => typeof v === "string" && ROLES.has(v);
/** Device-token identities kept in memory at most. */
const CACHE_MAX = 10_000;
/** People per membership request; relay-control takes at most this many. */
export const MEMBERSHIP_BATCH = 100;
/** Longest relaygate remembers a minted read token (service tokens can live 90 days). */
const MAX_READ_TOKEN_MS = 90 * 24 * 3600 * 1000;

/** Which credential a bearer token is, by its prefix. */
export function controlTokenKind(token: string): ControlKind | undefined {
  if (token.startsWith("sh_at_")) return "device";
  if (token.startsWith("sh_lt_")) return "launch";
  if (token.startsWith("sh_ht_")) return "hosted";
  if (token.startsWith("rth_at_read_") || token.startsWith("rth_st_read_")) return "read";
  return undefined;
}

export class ControlAuth {
  readonly historyCredential?: string;
  private cache = new Map<string, { identity: ControlIdentity; until: number }>();
  /**
   * What relay-control last said about who owns an organization, by [user, org]: when that was asked, and when the
   * last "not an owner" arrived (0 for never). Both are `turn`s.
   */
  private owners = new Map<string, { owner: boolean; until: number; asked: number; denied: number }>();
  /** The newest `denied` of any entry dropped to make room. */
  private droppedDenied = 0;
  /** Counts membership questions and answers, so their order is exact even within a millisecond. */
  private turn = 0;
  private doFetch: typeof fetch;

  constructor(
    readonly cfg: ControlConfig,
    private store: Store,
    private now: () => number = Date.now,
  ) {
    if (cfg.shepherdHistory) {
      const secret = cfg.shepherdHistorySecret;
      if (!secret || Buffer.byteLength(secret) < 32 || /[^!-~]/.test(secret) || secret === cfg.introspectSecret.trim()) {
        throw new Error("RELAYGATE_SHEPHERD_HISTORY_SECRET must be at least 32 visible ASCII bytes and distinct from RELAYCONTROL_INTROSPECT_SECRET");
      }
      this.historyCredential = secret;
    }
    this.doFetch = cfg.fetch ?? fetch;
  }

  /** Who holds this token, or undefined if it isn't valid. Throws ControlUnavailable when Control can't answer. */
  async identify(token: string): Promise<ControlIdentity | undefined> {
    const kind = controlTokenKind(token);
    if (kind === "read") return this.readToken(token);
    if (kind === "device" || kind === "launch" || kind === "hosted") return this.introspect(token, kind);
    return undefined;
  }

  /**
   * The people's current organization roles, in the order asked: null for someone who is no longer a member. `org` is
   * null when relaygate never learned it; Control then answers for any organization the person is in. Undefined when
   * this relay-control predates the route (404): the caller then keeps what it did before. Throws ControlUnavailable
   * when Control can't answer. Every role is remembered, so a demotion found here counts like an introspected one.
   */
  async currentRoles(members: Array<{ userId: string; orgId: string | null }>): Promise<Array<ControlRole | null> | undefined> {
    const url = this.cfg.membershipUrl ?? this.cfg.introspectUrl.replace(/\/introspect\/?$/, "/membership");
    const roles: Array<ControlRole | null> = [];
    for (let i = 0; i < members.length; i += MEMBERSHIP_BATCH) {
      const batch = members.slice(i, i + MEMBERSHIP_BATCH);
      const askedAt = this.now();
      const asked = ++this.turn;
      let res: Response;
      let body: { members?: unknown } | null;
      try {
        res = await this.doFetch(url, {
          method: "POST", redirect: "error",
          headers: { authorization: `Bearer ${this.cfg.introspectSecret}`, "content-type": "application/json" },
          body: JSON.stringify({ members: batch.map((m) => ({ user: m.userId, org: m.orgId })) }),
          signal: AbortSignal.timeout(5000),
        });
        if (res.status === 404) return undefined;
        body = res.status === 200 ? ((await res.json()) as { members?: unknown } | null) : null;
      } catch (error) {
        throw new ControlUnavailable(`membership check failed: ${(error as Error).name}`);
      }
      const rows = body?.members;
      if (!Array.isArray(rows) || rows.length !== batch.length) throw new ControlUnavailable(`membership check answered ${res.status}`);
      batch.forEach((m, n) => {
        const row = rows[n] as { user?: unknown; role?: unknown } | null;
        // An answer about someone else, or a role relaygate doesn't know, decides nothing.
        if (row?.user !== m.userId || (row.role !== null && !isControlRole(row.role))) throw new ControlUnavailable("membership answer could not be read");
        roles.push(row.role);
        if (m.orgId) this.rememberOwner(ownerKey(m.userId, m.orgId), row.role === "owner", asked);
        if (m.orgId && row.role) this.store.rememberControlRole(m.userId, m.orgId, row.role, askedAt, this.now());
      });
    }
    return roles;
  }

  /**
   * The workspace this identity reads as an organization owner, or undefined. relay-control is asked for the role now
   * (reused for cacheMs, like an introspection), because the role on a read token is the one it was minted with.
   * Fails closed: no answer, or a relay-control without the membership route, is no owner read.
   */
  async ownerReadWorkspace(identity: ControlIdentity, policy: Policy): Promise<string | undefined> {
    if (!ownerReadEligible(identity, policy)) return undefined;
    const key = ownerKey(identity.userId, identity.orgId);
    const hit = this.owners.get(key);
    if (hit && hit.until > this.now()) return hit.owner ? identity.workspaceId : undefined;
    const asked = this.turn;
    let roles: Array<ControlRole | null> | undefined;
    try {
      // Also remembers the answer, in order (rememberOwner).
      roles = await this.currentRoles([{ userId: identity.userId, orgId: identity.orgId }]);
    } catch (error) {
      if (!(error instanceof ControlUnavailable)) throw error;
      console.error(JSON.stringify({ msg: "organization owner check unavailable; owner reads withheld", error: error.message }));
      return undefined;
    }
    // No membership route: reused too, so ordinary reads don't each wait for another 404. A real answer that came
    // meanwhile stands.
    if (!roles && this.owners.get(key) === hit) this.rememberOwner(key, false, asked);
    // A newer answer may have come while this one was on its way: what is remembered decides, not this reply alone.
    return roles?.[0] === "owner" && this.owners.get(key)?.owner ? identity.workspaceId : undefined;
  }

  /**
   * Remembers an answer about an owner, whoever asked (a read, a token refresh or the sweep). relay-control may have
   * answered an open question from before a departure, so "not an owner" always counts, and "owner" counts only if it
   * was asked after every "not an owner" had arrived and after the answer now held. An expired entry still counts
   * here: it only stops answering reads.
   */
  private rememberOwner(key: string, owner: boolean, asked: number): void {
    const last = this.owners.get(key);
    if (owner && (asked < (last?.denied ?? this.droppedDenied) || asked < (last?.asked ?? 0))) return;
    this.owners.delete(key);
    if (this.owners.size >= CACHE_MAX) {
      const [oldest, dropped] = this.owners.entries().next().value!;
      this.droppedDenied = Math.max(this.droppedDenied, dropped.denied);
      this.owners.delete(oldest);
    }
    const denied = owner ? (last?.denied ?? 0) : ++this.turn;
    this.owners.set(key, { owner, until: this.now() + (this.cfg.cacheMs ?? 15_000), asked, denied });
  }

  private readToken(token: string): ControlIdentity | undefined {
    const row = this.store.controlReadToken(sha256(token), this.now());
    if (!row) return undefined;
    // The mint rarely carries an email; fall back to the one relay-control last reported for this user.
    const email = row.email ?? this.store.controlEmail(row.userId);
    const readerKind = isReaderKind(row.readerKind) ? row.readerKind : undefined;
    // A token never acts above the role relay-control last reported for its person: a demotion seen by
    // introspection or the membership sweep lowers every read token minted before it, for its remaining lifetime.
    const minted = row.role ?? undefined;
    const reported = this.store.controlRole(row.userId, row.orgId);
    // A token minted without a role takes none, unless its person is now a guest: that only narrows what it matches.
    const role = minted === undefined ? (reported === "guest" ? "guest" : undefined) : lowerControlRole(minted, reported);
    return { kind: "read", userId: row.userId, email, orgId: row.orgId, workspaceId: row.workspaceId ?? undefined, role, scopes: ["rth:read"], expiresAt: row.expiresAt ?? undefined, readerKind };
  }

  private async introspect(token: string, kind: "device" | "launch" | "hosted"): Promise<ControlIdentity | undefined> {
    const key = sha256(token);
    const hit = kind === "device" ? this.cache.get(key) : undefined;
    if (hit && hit.until > this.now()) return hit.identity;
    const askedAt = this.now();
    let res: Response;
    try {
      res = await this.doFetch(this.cfg.introspectUrl, {
        method: "POST", redirect: "error",
        headers: { authorization: `Bearer ${this.cfg.introspectSecret}`, "content-type": "application/json" },
        body: JSON.stringify({ token, aud: this.cfg.audience }),
        signal: AbortSignal.timeout(5000),
      });
    } catch (error) {
      throw new ControlUnavailable(`introspection failed: ${(error as Error).name}`);
    }
    // Control answers 200 for every well-formed, authenticated request; anything else means it couldn't decide.
    if (res.status !== 200) throw new ControlUnavailable(`introspection answered ${res.status}`);
    let body: Record<string, unknown> | null;
    try {
      body = (await res.json()) as Record<string, unknown> | null;
    } catch {
      // A 200 that can't be read is Control failing, not the token being bad.
      throw new ControlUnavailable("introspection answer could not be read");
    }
    if (!body || body.active !== true) return undefined;
    // A device token is a person on their desktop; a launch credential is one agent a person launched; a hosted
    // credential is one hosted MCP participant a person's connector (ChatGPT, Cursor cloud agents, ...) joins with.
    const expected = kind === "device" ? "desktop-user" : kind === "launch" ? "relay_launch" : "relay_hosted";
    if (body.principal_type !== expected || typeof body.sub !== "string" || typeof body.org !== "string") return undefined;
    if (kind !== "device" && (typeof body.agent_name !== "string" || !body.agent_name)) return undefined;
    // An unknown client is refused, never treated as a generic one: it would match rules meant for another client.
    if (kind === "hosted" && !isHostedClient(body.client)) return undefined;
    const identity: ControlIdentity = {
      kind,
      ...(kind !== "device" ? { agentName: body.agent_name as string } : {}),
      ...(kind === "hosted" ? { client: body.client as HostedClient } : {}),
      userId: body.sub,
      email: typeof body.email === "string" ? body.email : undefined,
      orgId: body.org,
      workspaceId: typeof body.workspace === "string" ? body.workspace : undefined,
      role: isControlRole(body.role) ? body.role : undefined,
      scopes: Array.isArray(body.scopes) ? body.scopes.filter((s): s is string => typeof s === "string") : [],
      expiresAt: typeof body.exp === "number" ? body.exp * 1000 : undefined,
    };
    if (identity.email) this.store.rememberControlEmail(identity.userId, identity.email);
    if (identity.role) this.store.rememberControlRole(identity.userId, identity.orgId, identity.role, askedAt, this.now());
    // Launch and hosted credentials are single-use (relay-control burns them): never answered from cache.
    if (kind === "device") {
      const until = Math.min(this.now() + (this.cfg.cacheMs ?? 15_000), identity.expiresAt ?? Infinity);
      this.remember(key, { identity, until });
    }
    return identity;
  }

  /** Bounded: expired entries go first, then the oldest, so rotated tokens never pile up. */
  private remember(key: string, entry: { identity: ControlIdentity; until: number }): void {
    const now = this.now();
    if (this.cache.size >= CACHE_MAX) {
      for (const [k, v] of this.cache) if (v.until <= now) this.cache.delete(k);
      while (this.cache.size >= CACHE_MAX) this.cache.delete(this.cache.keys().next().value!);
    }
    this.cache.set(key, entry);
  }

  /**
   * Records a read token relay-control just minted through relaygate (its hash, never the token). `body` is the read
   * API's reply; the role and reader kind come only from relay-control's request (`claims`), never from the reply.
   */
  recordMint(body: unknown, claims: MintClaims = {}, now = this.now()): boolean {
    const b = body as Record<string, unknown> | null;
    const token = typeof b?.accessToken === "string" ? b.accessToken : typeof b?.token === "string" ? b.token : undefined;
    if (!token || controlTokenKind(token) !== "read" || typeof b?.userId !== "string" || typeof b?.orgId !== "string") return false;
    // ISO string or epoch milliseconds; without one, the token is kept until relaygate's own cap (below).
    const raw = b.accessTokenExpiresAt ?? b.expiresAt;
    const parsed = typeof raw === "number" ? raw : typeof raw === "string" ? Date.parse(raw) : NaN;
    const exp = Number.isFinite(parsed) ? Math.min(parsed, now + MAX_READ_TOKEN_MS) : now + MAX_READ_TOKEN_MS;
    this.store.putControlReadToken({
      hash: sha256(token),
      refreshHash: typeof b.refreshToken === "string" && b.refreshToken.startsWith("rth_rt_read_") ? sha256(b.refreshToken) : null,
      sessionId: typeof b.sessionId === "string" ? b.sessionId : null,
      userId: b.userId,
      orgId: b.orgId,
      workspaceId: typeof b.workspaceId === "string" ? b.workspaceId : null,
      role: claims.role ?? null,
      email: typeof b.email === "string" ? b.email : null,
      readerKind: claims.readerKind ?? null,
      expiresAt: exp,
    });
    if (claims.role) this.store.rememberControlRole(b.userId, b.orgId, claims.role, claims.at ?? now);
    this.store.pruneControlReadTokens(now);
    return true;
  }

  /** Mirrors a successful holder revoke so a locally handled management call cannot reuse the old access token. */
  recordClientRevoke(body: unknown): boolean {
    const token = (body as Record<string, unknown> | null)?.token;
    return typeof token === "string" && this.store.revokeControlReadToken(token) > 0;
  }

  /** Mirrors relay-control's successful internal revoke by read-session identity. */
  recordInternalRevoke(body: unknown): boolean {
    const b = body as Record<string, unknown> | null;
    if (typeof b?.orgId !== "string") return false;
    const filter = {
      orgId: b.orgId,
      ...(typeof b.id === "string" ? { sessionId: b.id } : typeof b.sessionId === "string" ? { sessionId: b.sessionId } : {}),
      ...(typeof b.userId === "string" ? { userId: b.userId } : {}),
      ...(typeof b.workspaceId === "string" ? { workspaceId: b.workspaceId } : {}),
    };
    return this.store.revokeControlReadSessions(filter) > 0;
  }
}

export type ControlRule = Policy["controlPrincipals"][number];

const ROLE_RANK: Record<ControlRole, number> = { guest: 0, member: 1, admin: 2, owner: 3 };

/** What relaygate keeps of a launched or hosted agent's credential: only what controlPrincipals rules match on. */
interface Enrolment {
  identity: ControlIdentity;
  /** The lowest role relay-control has reported for the person since, when it is below the one they enrolled with. */
  lowest?: ControlRole;
}

/** The lower of the roles relaygate knows for the person, if it is below `identity`'s (no role counts as member). */
function loweredRole(store: Store, identity: ControlIdentity, lowest?: ControlRole): ControlRole | undefined {
  const reported = store.controlRole(identity.userId, identity.orgId);
  const known = [lowest, isControlRole(reported) ? reported : undefined].filter((r): r is ControlRole => r !== undefined);
  const role = known.sort((a, b) => ROLE_RANK[a] - ROLE_RANK[b])[0];
  return role && ROLE_RANK[role] < ROLE_RANK[identity.role ?? "member"] ? role : undefined;
}

const sameGroups = (a: ControlRule, b: ControlRule) =>
  a.gid === b.gid && a.groups.length === b.groups.length && a.groups.every((g) => b.groups.includes(g));

/**
 * The rule the current policy gives an agent whose person now has a lower role, or `refuse` when none takes it. It is
 * the lower role's rule, except for an agent enrolled without a role when members and the lower role get the same
 * groups: the demotion changes nothing then, so the rule for a credential without a role still decides, and the agent
 * gains no group through a role it never showed.
 */
function ruleAfterDemotion(identity: ControlIdentity, role: ControlRole, name: string, policy: Policy): ControlRule | "refuse" {
  const takes = (rule: ControlRule) => !rule.namePrefix || name.startsWith(rule.namePrefix);
  const lower = matchControlRule({ ...identity, role }, policy, "agent");
  if (!lower) return "refuse";
  if (!identity.role) {
    const member = matchControlRule({ ...identity, role: "member" }, policy, "agent");
    const own = matchControlRule(identity, policy, "agent");
    if (own && member && sameGroups(member, lower) && (member === lower || takes(lower))) return takes(own) ? own : "refuse";
  }
  return takes(lower) ? lower : "refuse";
}

export type DemotionCheck = { role: ControlRole; outcome: ControlRule | "refuse" };

/** At enrolment: a credential that carries no role is checked against the role relaygate last heard for the person. */
export function demotionAtEnrolment(store: Store, identity: ControlIdentity, name: string, policy: Policy): DemotionCheck | undefined {
  const role = identity.role ? undefined : loweredRole(store, identity);
  return role && { role, outcome: ruleAfterDemotion(identity, role, name, policy) };
}

/** Remembers what a launched or hosted agent was enrolled by, for demotionAtRefresh. */
export function recordEnrolment(store: Store, agentId: string, identity: ControlIdentity): void {
  const { kind, client, userId, orgId, workspaceId, email, role } = identity;
  const enrolment: Enrolment = { identity: { kind, client, userId, orgId, workspaceId, email, role, scopes: [] }, lowest: loweredRole(store, identity) };
  store.putControlEnrolment(agentId, JSON.stringify(enrolment));
}

/**
 * At /v1/token/refresh: undefined unless the person's role has been below the one the agent enrolled with. Judged
 * afresh each time, so a policy change applies to agents demoted earlier; a later promotion doesn't (a relaunch does).
 */
export function demotionAtRefresh(store: Store, agent: Agent, policy: Policy): DemotionCheck | undefined {
  const stored = store.controlEnrolment(agent.id);
  if (!stored) return undefined;
  const { identity, lowest } = JSON.parse(stored) as Enrolment;
  const role = loweredRole(store, identity, lowest);
  if (!role) return undefined;
  if (role !== lowest) store.putControlEnrolment(agent.id, JSON.stringify({ identity, lowest: role } satisfies Enrolment));
  return { role, outcome: ruleAfterDemotion(identity, role, agent.name, policy) };
}

/** The organization an agent was enrolled for, or null for one enrolled before relaygate kept it. */
export function enrolledOrg(store: Store, agentId: string): string | null {
  const stored = store.controlEnrolment(agentId);
  return stored ? (JSON.parse(stored) as Enrolment).identity.orgId : null;
}

/** Whether organizationOwnerReads can apply to this credential, before the live role is asked for. People only. */
export function ownerReadEligible(identity: ControlIdentity, policy: Policy): boolean {
  const rule = policy.organizationOwnerReads;
  return rule !== undefined && identity.kind === "read" && identity.role === "owner" && identity.workspaceId !== undefined &&
    (rule.orgIds.includes("*") || rule.orgIds.includes(identity.orgId)) &&
    (identity.readerKind === "browser" || identity.readerKind === "device") && rule.readerKinds.includes(identity.readerKind);
}

/** The first policy rule that matches the identity; undefined means the caller is refused. */
export function matchControlRule(identity: ControlIdentity, policy: Policy, as: "person" | "agent"): ControlRule | undefined {
  return policy.controlPrincipals.find((rule) => {
    const m = rule.match;
    if (m.as && !m.as.includes(as)) return false;
    // Rules written for people and desktops must opt in to a hosted
    // participant or a body-bound shepherd batch by naming that kind.
    if ((identity.kind === "hosted" || identity.kind === "shepherd") && !m.kinds?.includes(identity.kind)) return false;
    // Fails closed the same way: a guest sees nothing until a rule names the guest role, so rules written for
    // members (no `roles`, or matching by org or email) never take one into their group.
    if (identity.role === "guest" && !m.roles?.includes("guest")) return false;
    if (m.kinds && !m.kinds.includes(identity.kind)) return false;
    // Only a hosted credential carries a client; any other credential matches no rule that sets `clients`.
    if (m.clients && (!identity.client || !m.clients.includes(identity.client))) return false;
    // Fails closed: a read token minted without a reader_kind (an older relay-control) matches no readerKinds rule.
    if (m.readerKinds && (!identity.readerKind || !m.readerKinds.includes(identity.readerKind))) return false;
    if (m.orgIds && !m.orgIds.includes(identity.orgId)) return false;
    if (m.workspaceIds && (!identity.workspaceId || !m.workspaceIds.includes(identity.workspaceId))) return false;
    if (m.roles && (!identity.role || !m.roles.includes(identity.role))) return false;
    if (m.userIds && !m.userIds.includes(identity.userId)) return false;
    if (m.emails && (!identity.email || !m.emails.map((e) => e.toLowerCase()).includes(identity.email.toLowerCase()))) return false;
    return true;
  });
}

/** The relaygate agent standing for a Control user (audited, owns what it uploads), and its principal now. */
export function controlPrincipal(store: Store, identity: ControlIdentity, rule: ControlRule): { agent: Agent; principal: Principal } {
  const agent = store.ensureControlAgent(identity.userId, rule.gid);
  const person = ownerPerson(agent.keyId, agent.name);
  return { agent, principal: { agentId: agent.id, userId: identity.userId, ...(person ? { ownerPerson: person } : {}), gid: rule.gid, groups: rule.groups } };
}
