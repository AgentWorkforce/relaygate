import { createHash, timingSafeEqual } from "node:crypto";
import type { Context, Hono } from "hono";
import { z } from "zod";
import type { Env } from "./app.js";
import type { AclEntry } from "./mode.js";
import { groupLabel, type Policy } from "./policy.js";
import { deny } from "./relaycast.js";
import { combinePolicyAcl, grantsNarrow, INTERNAL_LISTENER, modeNarrows, resolveSession } from "./sessions.js";
import {
  enrolledUser,
  isPrivatePolicy,
  ownerPerson,
  SERVICE_DEFAULTS,
  SERVICE_DEFAULTS_GID,
  SERVICE_RECOVERY,
  SERVICE_RECOVERY_GID,
  type SessionAccessRow,
  type Store,
} from "./store.js";

/**
 * relaygate's service writers for session access, served only on the internal listener:
 * - the deny-only recovery writer (docs/design/session-access-deny-only-writer.md);
 * - the defaults writer (docs/design/session-access-defaults-writer.md);
 * - erase tombstones (docs/design/session-access-erase.md), under the recovery secret.
 * Neither principal reads session content, and neither can grant beyond what its design allows.
 */

const HOST_MOUNTED = "x-relaygate-host-mounted";
const SESSION_ID = /^[A-Za-z0-9._:@-]{1,256}$/;
const WORKSPACE = z.string().regex(/^[A-Za-z0-9._:@-]{1,256}$/);
const REASON = z.string().min(1).max(200).regex(/^[^\u0000-\u001f\u007f]+$/u);
const Perm = z.enum(["r", "w", "rw"]);

const NarrowBody = z
  .object({
    workspaceId: WORKSPACE,
    expectedVersion: z.number().int().nonnegative(),
    reason: REASON,
    mode: z.string().regex(/^[0246]{3}$/).optional(),
    acl: z.array(z.object({ gid: z.number().int().nonnegative(), perm: Perm }).strict()).max(64).optional(),
    users: z.array(z.object({ userId: z.string().min(1).max(256).regex(/^[^\u0000-\u001f\u007f]+$/u), perm: Perm }).strict()).max(64).optional(),
    fence: z.literal(true).optional(),
  })
  .strict()
  .refine((b) => !b.fence || (b.mode === undefined && b.acl === undefined && b.users === undefined), "fence takes no access field")
  .refine((b) => b.acl === undefined || new Set(b.acl.map((e) => e.gid)).size === b.acl.length, "acl gid grants must be unique")
  .refine((b) => b.users === undefined || new Set(b.users.map((e) => e.userId)).size === b.users.length, "userId grants must be unique");

const TombstoneBody = z.object({ workspaceId: WORKSPACE, expectedVersion: z.number().int().nonnegative(), reason: REASON }).strict();

const DefaultBody = z
  .object({
    workspaceId: WORKSPACE,
    userId: z.string().min(1).max(256).regex(/^[^\u0000-\u001f\u007f]+$/u),
    expectedVersion: z.number().int().nonnegative(),
    expectedDirectoryVersion: z.number().int().nonnegative(),
    directoryGid: z.number().int().nonnegative().optional(),
    directoryGids: z.array(z.number().int().nonnegative()).min(1).max(64).optional(),
    reason: REASON,
  })
  .strict()
  .refine((b) => (b.directoryGid === undefined) !== (b.directoryGids === undefined), "name directoryGid or directoryGids, not both")
  .refine((b) => new Set(b.directoryGids).size === (b.directoryGids?.length ?? 0), "directoryGids must be unique");

type Card = (id: string, session: { owner: string; gid: number }) => Record<string, unknown>;

export interface AccessWriterSecrets {
  /** Current then previous, for rotation. Empty or absent: the routes answer 404. */
  recovery?: string[];
  defaults?: string[];
}

const digest = (value: string) => createHash("sha256").update(value).digest();

/** Constant-time match of the bearer against any of the accepted secrets. */
function secretMatches(header: string | undefined, secrets: string[]): boolean {
  const presented = header?.match(/^Bearer (.+)$/)?.[1];
  if (!presented) return false;
  const got = digest(presented);
  let ok = false;
  for (const secret of secrets) ok = timingSafeEqual(got, digest(secret)) || ok;
  return ok;
}

const key = (entries: ReadonlyArray<{ perm: string }>, id: (entry: never) => string) =>
  new Set(entries.map((entry) => `${id(entry as never)}:${entry.perm}`));
const sameSet = (a: Set<string>, b: Set<string>) => a.size === b.size && [...a].every((v) => b.has(v));

export function mountAccessWriters(app: Hono<Env>, store: Store, policy: () => Policy, card: Card, secrets: AccessWriterSecrets): void {
  type Ctx = Context<Env>;
  const notProxied = (c: Ctx) => deny(c, 404, "relaygate_route_not_proxied");

  /** Internal listener only, the principal's own secret, and the request attributed to its agent. */
  const authed = (c: Ctx, which: "recovery" | "defaults"): Response | undefined => {
    if (c.req.header(HOST_MOUNTED)) return notProxied(c);
    const accepted = (secrets[which] ?? []).filter(Boolean);
    if (accepted.length === 0 || c.req.header(INTERNAL_LISTENER) !== "1") return notProxied(c);
    if (!secretMatches(c.req.header("authorization"), accepted)) return deny(c, 401, "relaygate_unauthenticated");
    const agent = which === "recovery"
      ? store.ensureServiceAgent(SERVICE_RECOVERY, SERVICE_RECOVERY_GID)
      : store.ensureServiceAgent(SERVICE_DEFAULTS, SERVICE_DEFAULTS_GID);
    c.set("agent", agent);
    return undefined;
  };

  const auditWrite = (c: Ctx, id: string, action: string, version: number) =>
    store.audit({ agentId: c.get("agent").id, action: "session.access.update", op: "w", resourceKind: "session", resourceId: id, decision: "allow", stage: "mode", reason: `${action}:version:${version}` });

  const scopeDeny = (c: Ctx, scope: "missing" | "other_workspace" | "unscoped") =>
    scope === "unscoped" ? deny(c, 409, "relaygate_conflict", { detail: scope }) : deny(c, 404, "relaygate_not_found", { detail: scope });

  /** The GET card and history, for either principal (each proves its own writes). */
  const readRoutes = (base: string, which: "recovery" | "defaults") => {
    app.get(`${base}/:id`, (c) => {
      const refused = authed(c, which);
      if (refused) return refused;
      const id = c.req.param("id");
      const workspace = WORKSPACE.safeParse(c.req.query("workspace"));
      if (!SESSION_ID.test(id) || !workspace.success) return deny(c, 400, "relaygate_bad_request");
      const scope = store.serviceScope(id, workspace.data);
      if (scope === "missing") {
        const tombstone = store.sessionTombstones(id).find((t) => t.workspaceId === workspace.data);
        return tombstone ? c.json({ tombstone: true, version: tombstone.version }) : scopeDeny(c, "missing");
      }
      if (scope !== "in_workspace") return scopeDeny(c, scope);
      return c.json({ ...card(id, store.session(id)!), features: ["fence"] });
    });
    app.get(`${base}/:id/history`, (c) => {
      const refused = authed(c, which);
      if (refused) return refused;
      const id = c.req.param("id");
      const workspace = WORKSPACE.safeParse(c.req.query("workspace"));
      const after = Number(c.req.query("after") ?? 0);
      const limit = Math.min(Math.max(Number(c.req.query("limit") ?? 200), 1), 1000);
      if (!SESSION_ID.test(id) || !workspace.success || !Number.isInteger(after) || after < 0 || !Number.isInteger(limit)) {
        return deny(c, 400, "relaygate_bad_request");
      }
      const scope = store.serviceScope(id, workspace.data);
      const tombstoned = store.sessionTombstones(id).some((t) => t.workspaceId === workspace.data);
      if (scope === "missing" && !tombstoned) return scopeDeny(c, "missing");
      if (scope !== "missing" && scope !== "in_workspace") return scopeDeny(c, scope);
      // A tombstone row belongs to the workspace that wrote it; another workspace's never proves anything here.
      return c.json({ rows: store.sessionAccessAudit(id, after, limit, workspace.data) });
    });
  };
  readRoutes("/sessions/internal/v1/session-access", "recovery");
  readRoutes("/sessions/internal/v1/session-defaults", "defaults");

  // The deny-only writer: a subset of the current effective policy, or a same-policy fence.
  app.post("/sessions/internal/v1/session-access/:id/narrow", async (c) => {
    const refused = authed(c, "recovery");
    if (refused) return refused;
    const id = c.req.param("id");
    if (!SESSION_ID.test(id)) return deny(c, 400, "relaygate_bad_request", { detail: "invalid session id" });
    const parsed = NarrowBody.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return deny(c, 400, "relaygate_bad_request", { detail: parsed.error.issues[0]?.message });
    const body = parsed.data;
    const actorId = c.get("agent").id;
    // The policy in force is read here and used inside the store's transaction, with no await in between.
    const pol = policy();
    const result = store.serviceWriteSessionAccess(id, body.workspaceId, body.expectedVersion, body.reason, (before) =>
      narrowDecision(store.session(id)!, id, pol, before, body, actorId));
    return answer(c, id, result, "narrow");
  });

  app.post("/sessions/internal/v1/session-access/:id/tombstone", async (c) => {
    const refused = authed(c, "recovery");
    if (refused) return refused;
    const id = c.req.param("id");
    if (!SESSION_ID.test(id)) return deny(c, 400, "relaygate_bad_request", { detail: "invalid session id" });
    const parsed = TombstoneBody.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return deny(c, 400, "relaygate_bad_request", { detail: parsed.error.issues[0]?.message });
    const result = store.tombstoneSession(id, parsed.data.workspaceId, parsed.data.expectedVersion, parsed.data.reason);
    if (result.outcome === "exists") return deny(c, 409, "relaygate_conflict", { detail: "exists", scope: result.scope });
    if (result.outcome === "conflict") return deny(c, 409, "relaygate_conflict", { currentVersion: result.currentVersion });
    auditWrite(c, id, "tombstone", result.version);
    return c.json({ tombstone: true, version: result.version });
  });

  // The defaults writer: a read grant to each named active directory group of the uploader, all or none, at version 0 only.
  app.post("/sessions/internal/v1/session-defaults/:id", async (c) => {
    const refused = authed(c, "defaults");
    if (refused) return refused;
    const id = c.req.param("id");
    if (!SESSION_ID.test(id)) return deny(c, 400, "relaygate_bad_request", { detail: "invalid session id" });
    const parsed = DefaultBody.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return deny(c, 400, "relaygate_bad_request", { detail: parsed.error.issues[0]?.message });
    const body = parsed.data;
    const actorId = c.get("agent").id;
    const pol = policy();
    // Version 0 only: a stored row of any version is refused inside the transaction, after the tombstone check.
    const result = store.serviceWriteSessionAccess(
      id,
      body.workspaceId,
      body.expectedVersion,
      body.reason,
      (before) => defaultDecision(store, store.session(id)!, id, pol, before, body, actorId),
      () => (store.sessionTombstones(id).length > 0 ? { refuse: "tombstoned", status: 409 } : undefined),
    );
    return answer(c, id, result, "default");
  });

  const answer = (c: Ctx, id: string, result: ReturnType<Store["serviceWriteSessionAccess"]>, action: string): Response => {
    if (result.outcome === "scope") return scopeDeny(c, result.scope);
    if (result.outcome === "conflict") return deny(c, 409, "relaygate_conflict", { currentVersion: result.currentVersion });
    if (result.outcome === "refused") {
      const error = result.status === 400 ? "relaygate_bad_request" : result.status === 403 ? "relaygate_denied" : "relaygate_conflict";
      return deny(c, result.status, error, { detail: result.refuse });
    }
    auditWrite(c, id, result.fence ? "fence" : action, result.row.version);
    return c.json({ ...(result.fence ? { fence: true } : {}), ...card(id, store.session(id)!), features: ["fence"] });
  };
}

type Access = Omit<SessionAccessRow, "version" | "updatedAt">;
type Decision = { refuse: string; status?: 400 | 403 | 409 } | { access: Access; fence: boolean; bind?: string };

/** The session's effective policy now: mode, combined ACL, grants, owning gid and label. */
export function effectiveNow(id: string, session: { owner: string; gid: number }, pol: Policy, before: SessionAccessRow | undefined) {
  const resolved = resolveSession(id, session, pol, before);
  const live = before !== undefined && !before.reset;
  return {
    live,
    gid: resolved.gid,
    mode: resolved.mode,
    acl: combinePolicyAcl(resolved.acl ?? [], pol),
    users: [...(resolved.users ?? [])],
    label: live ? before!.label : groupLabel(pol, resolved.gid) ?? null,
  };
}

/** A fence as docs/design/session-access-fence.md defines it: a live row copied, else a private or reset marker. */
function fenceAccess(before: SessionAccessRow | undefined, now: ReturnType<typeof effectiveNow>, sessionId: string, actorId: string): Access {
  if (before && now.live) return { ...before, updatedBy: actorId };
  return { sessionId, gid: now.gid, mode: now.mode, acl: now.acl, users: now.users, label: now.label, reset: true, private: isPrivatePolicy(now), updatedBy: actorId };
}

function narrowDecision(
  session: { owner: string; gid: number },
  id: string,
  pol: Policy,
  before: SessionAccessRow | undefined,
  body: z.infer<typeof NarrowBody>,
  actorId: string,
): Decision {
  const now = effectiveNow(id, session, pol, before);
  if (body.fence) return { access: fenceAccess(before, now, id, actorId), fence: true };
  const mode = body.mode ?? now.mode;
  const acl: AclEntry[] = body.acl ? combinePolicyAcl(body.acl, pol) : now.acl;
  const users = body.users ?? now.users;
  const subset =
    mode[0] === now.mode[0] &&
    modeNarrows(mode, now.mode) &&
    grantsNarrow(acl, now.acl, (entry) => String(entry.gid)) &&
    grantsNarrow(users, now.users, (entry) => entry.userId);
  if (!subset) return { refuse: "not_a_subset", status: 403 };
  const equal =
    mode === now.mode &&
    sameSet(key(acl, (e: AclEntry) => String(e.gid)), key(now.acl, (e: AclEntry) => String(e.gid))) &&
    sameSet(key(users, (e: { userId: string }) => e.userId), key(now.users, (e: { userId: string }) => e.userId));
  if (equal) return { access: fenceAccess(before, now, id, actorId), fence: true };
  const result = { mode, acl, users };
  if (!now.live && isPrivatePolicy(result)) {
    // A private result with no live row: a private marker, so a later widening of defaults can't reopen it.
    return { access: { sessionId: id, gid: now.gid, mode, acl: [], users: [], label: now.label, reset: true, private: true, updatedBy: actorId }, fence: false };
  }
  return { access: { sessionId: id, gid: now.gid, mode, acl, users, label: now.label, reset: false, private: false, updatedBy: actorId }, fence: false };
}

function defaultDecision(
  store: Store,
  session: { owner: string; gid: number },
  id: string,
  pol: Policy,
  before: SessionAccessRow | undefined,
  body: z.infer<typeof DefaultBody>,
  actorId: string,
): Decision {
  if (before !== undefined) return { refuse: "not_untouched", status: 409 };
  if (pol.sessionOverrides.some((o) => o.id === id)) return { refuse: "override", status: 409 };
  const owner = store.agentById(session.owner);
  // The uploader: the person's ctl: identity, or any agent enrolled for them (hosted included, as it uploaded this).
  const uploader = owner !== undefined && (ownerPerson(owner.keyId, owner.name) ?? enrolledUser(owner.keyId)) === body.userId;
  if (!uploader) return { refuse: "not_uploader", status: 409 };
  const gids = body.directoryGids ?? [body.directoryGid!];
  if (!gids.every((gid) => store.directoryGidKnown(gid) && store.directoryGidWorkspace(gid) === body.workspaceId && store.directoryGidActive(gid))) {
    return { refuse: "not_a_directory_group", status: 400 };
  }
  const head = store.directoryHead(body.workspaceId);
  if (!head || head.version !== body.expectedDirectoryVersion) return { refuse: "directory_stale", status: 409 };
  if (head.validUntil <= Date.now()) return { refuse: "directory_expired", status: 409 };
  const theirs = store.directoryGidsForUser(body.userId);
  if (!gids.every((gid) => theirs.includes(gid))) return { refuse: "not_member", status: 409 };
  const now = effectiveNow(id, session, pol, before);
  return {
    access: {
      sessionId: id,
      gid: now.gid,
      mode: `${now.mode[0]}00`,
      acl: gids.map((gid) => ({ gid, perm: "r" as const })),
      users: [],
      label: now.label,
      reset: false,
      private: false,
      updatedBy: actorId,
    },
    fence: false,
    bind: body.workspaceId,
  };
}
