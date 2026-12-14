import type { Context, Hono } from "hono";
import type { Env } from "./app.js";
import type { Principal } from "./mode.js";
import type { Store } from "./store.js";

function deny(c: Context, status: 400 | 401 | 404, error: string, extra: Record<string, unknown> = {}) {
  return c.json({ error, ...extra }, status);
}

/**
 * Workspace directory groups (relay-control's group directory) become relaygate
 * gids here. A gid is allocated once for `(workspaceId, groupId)` and kept after
 * the group is retired, so a later group never inherits it. Membership is
 * replaced by each snapshot. A stored member grants nothing once validUntil
 * has passed, so a person who leaves or whose lease ends, and an agent acting
 * for that person, lose the gid on the next principal build.
 *
 * The directory grants nothing by itself. A session read still requires an `r`
 * ACL entry for that gid. Organization teams are not in this map.
 */

export const DIRECTORY_GID_FLOOR = 1_000_000;

const ID = /^[A-Za-z0-9._:@-]{1,256}$/;

export type DirectoryGroup = { groupId: string; state: "active" | "tombstoned" };
export type DirectoryMember = { userId: string; state: "active"; groupRefs: string[] };

export type DirectorySnapshot = {
  workspaceId: string;
  directoryVersion: number;
  /** ISO time. Membership grants nothing at or after this instant. Missing means already expired. */
  validUntil?: string;
  groups: DirectoryGroup[];
  members: DirectoryMember[];
};

/** Milliseconds when the lease ends, or 0 when the snapshot names no usable lease. */
export function directoryLeaseEnd(snapshot: DirectorySnapshot): number {
  const ms = typeof snapshot.validUntil === "string" ? Date.parse(snapshot.validUntil) : Number.NaN;
  return Number.isFinite(ms) ? ms : 0;
}

export type DirectoryApplyResult =
  | { outcome: "applied" | "unchanged" }
  | { outcome: "stale"; directoryVersion: number }
  | { outcome: "invalid"; message: string };

/** Why a snapshot cannot be stored, or null when it can. */
export function invalidDirectory(snapshot: DirectorySnapshot): string | null {
  if (!snapshot || typeof snapshot !== "object") return "directory snapshot is required";
  if (typeof snapshot.workspaceId !== "string" || !ID.test(snapshot.workspaceId)) return "invalid workspace id";
  if (!Number.isSafeInteger(snapshot.directoryVersion) || snapshot.directoryVersion < 0) return "invalid directory version";
  if (!Array.isArray(snapshot.groups) || snapshot.groups.length > 512) return "groups must be a list of at most 512";
  if (!Array.isArray(snapshot.members) || snapshot.members.length > 10_000) return "members must be a list of at most 10000";
  const groups = new Set<string>();
  for (const group of snapshot.groups) {
    if (!group || typeof group.groupId !== "string" || !ID.test(group.groupId)) return "invalid group id";
    if (group.state !== "active" && group.state !== "tombstoned") return "invalid group state";
    if (groups.has(group.groupId)) return "duplicate group id";
    groups.add(group.groupId);
  }
  const members = new Set<string>();
  for (const member of snapshot.members) {
    if (!member || typeof member.userId !== "string" || !ID.test(member.userId)) return "invalid member id";
    if (member.state !== "active") return "invalid member state";
    if (!Array.isArray(member.groupRefs) || member.groupRefs.length > 64) return "invalid group refs";
    if (members.has(member.userId)) return "duplicate member id";
    members.add(member.userId);
    const seen = new Set<string>();
    for (const ref of member.groupRefs) {
      if (typeof ref !== "string" || !groups.has(ref)) return "group ref is not in this workspace";
      if (seen.has(ref)) return "duplicate group ref";
      seen.add(ref);
    }
  }
  return null;
}

/** Same bytes for the same membership, independent of list order and field order. */
export function canonicalDirectory(snapshot: DirectorySnapshot): string {
  const groups = snapshot.groups
    .map((group) => ({ groupId: group.groupId, state: group.state }))
    .sort((a, b) => a.groupId.localeCompare(b.groupId));
  const members = snapshot.members
    .map((member) => ({ userId: member.userId, state: member.state, groupRefs: [...member.groupRefs].sort() }))
    .sort((a, b) => a.userId.localeCompare(b.userId));
  return JSON.stringify({ groups, members });
}

/** Active directory gids for this person, added beside the policy groups. */
export function withDirectoryGroups(
  principal: Principal,
  store: { directoryGidsForUser(userId: string, now?: number): number[] },
  now = Date.now(),
): Principal {
  if (!principal.userId) return principal;
  const extra = store.directoryGidsForUser(principal.userId, now).filter((gid) => gid !== principal.gid && !principal.groups.includes(gid));
  return extra.length === 0 ? principal : { ...principal, groups: [...principal.groups, ...extra] };
}

/**
 * Directory gids count only for the session's attested workspace. A gid from
 * another workspace, and every directory gid when the session has no binding,
 * is removed before the read check. Policy groups stay.
 */
export function principalForSessionWorkspace(
  principal: Principal,
  bound: string | undefined,
  workspaceOf: (gid: number) => string | undefined,
): Principal {
  const keep = (gid: number): boolean => {
    const workspace = workspaceOf(gid);
    return workspace === undefined || (bound !== undefined && workspace === bound);
  };
  const groups = principal.groups.filter(keep);
  const gid = keep(principal.gid) ? principal.gid : -1;
  if (gid === principal.gid && groups.length === principal.groups.length) return principal;
  return { ...principal, gid, groups };
}

const HOST_MOUNTED = "x-relaygate-host-mounted";

/** Internal listener only: Control publishes the directory and reads the gid map. */
export function mountDirectory(app: Hono<Env>, store: Store, internalSecret: string | undefined): void {
  const authed = (c: Context<Env>) => {
    if (c.req.header(HOST_MOUNTED)) return deny(c, 404, "relaygate_route_not_proxied");
    if (!internalSecret || c.req.header("authorization") !== `Bearer ${internalSecret}`) {
      return deny(c, 401, "relaygate_unauthenticated");
    }
    return undefined;
  };

  app.put("/sessions/internal/v1/directory", async (c) => {
    const refused = authed(c);
    if (refused) return refused;
    const body = await c.req.json().catch(() => null) as DirectorySnapshot | null;
    if (!body) return deny(c, 400, "relaygate_bad_request", { detail: "directory snapshot is not JSON" });
    const result = store.applyDirectory(body);
    if (result.outcome === "invalid") return deny(c, 400, "relaygate_bad_request", { detail: result.message });
    if (result.outcome === "stale") return c.json(result, 409);
    return c.json(result);
  });

  app.get("/sessions/internal/v1/directory", (c) => {
    const refused = authed(c);
    if (refused) return refused;
    const workspaceId = c.req.query("workspace") ?? "";
    if (!ID.test(workspaceId)) return deny(c, 400, "relaygate_bad_request", { detail: "invalid workspace id" });
    return c.json(store.directoryView(workspaceId));
  });
}
