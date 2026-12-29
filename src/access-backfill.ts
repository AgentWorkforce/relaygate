import { z } from "zod";
import type { Policy } from "./policy.js";
import { effectiveNow } from "./access-writers.js";
import { enrolledUser, ownerPerson, SERVICE_BACKFILL, SERVICE_DEFAULTS_GID, type SessionAccessRow, type Store } from "./store.js";

/**
 * The operator's one-time access backfill (docs/access-backfill.md): a read grant to
 * one directory group on each session of its workspace that nobody has changed, and its rollback. Each page runs
 * without an await, and each session is one transaction that rechecks its scope and version.
 */

const ID = z.string().regex(/^[A-Za-z0-9._:@-]{1,256}$/);
const Page = {
  workspaceId: ID,
  /** Names this run in every history row; its rollback finds its grants by it. */
  runId: z.string().regex(/^[A-Za-z0-9._-]{1,64}$/),
  /** Resume after this session id (a report's nextAfter). */
  after: ID.optional(),
  limit: z.number().int().min(1).max(1000).default(500),
};
export const BackfillBody = z.object({
  ...Page,
  groupId: ID,
  /** Only sessions relaygate first recorded before this instant, so a new session keeps its private default. */
  createdBefore: z.iso.datetime(),
}).strict();
export const RollbackBody = z.object(Page).strict();

type Skipped = { sessionId: string; reason: string };

export interface BackfillReport {
  dryRun: boolean;
  /** Active members of the group now: check it is the group you mean. */
  groupMembers: number;
  scanned: number;
  granted: string[];
  /** Left as they are: `already_granted` (an earlier page or run), `changed` (someone set its access), `override` (the policy names it), `unscoped` (in several workspaces), `acl_full` (64 grants already). */
  skipped: Skipped[];
  /** Uploaders of this page's sessions who are not in the workspace directory now (left, or a guest). Their sessions are still granted. */
  uploadersNotInDirectory: Array<{ userId: string | null; sessions: number }>;
  /** First page only: sessions this run can never reach. `held` has no owner here; `noWorkspace` is on this whole relaygate. */
  unreachable?: { held: Array<{ userId: string | null; sessions: number }>; noWorkspace: number };
  nextAfter?: string;
}

/** A dry run writes nothing, not even the principal's row. */
const actorFor = (store: Store, dryRun: boolean): string =>
  (dryRun ? store.agentByName(SERVICE_BACKFILL)?.id : store.ensureServiceAgent(SERVICE_BACKFILL, SERVICE_DEFAULTS_GID).id) ?? "";

const reasonOf = (runId: string) => `backfill:${runId}`;

const tally = (counts: Map<string | null, number>) => [...counts].map(([userId, sessions]) => ({ userId, sessions }));

export function backfillAccess(store: Store, policy: Policy, body: z.infer<typeof BackfillBody>, dryRun: boolean): BackfillReport | { refuse: string } {
  const { workspaceId, groupId, runId } = body;
  if (Date.parse(body.createdBefore) > Date.now()) return { refuse: "createdBefore is in the future" };
  const group = store.directoryView(workspaceId).groups.find((g) => g.groupId === groupId);
  if (!group || group.state !== "active") return { refuse: "no active directory group with this id in this workspace" };
  const head = store.directoryHead(workspaceId);
  if (!head || head.validUntil <= Date.now()) return { refuse: "the workspace directory lease has ended; publish it and retry" };

  const report: BackfillReport = { dryRun, groupMembers: store.directoryGroupMembers(workspaceId, groupId), scanned: 0, granted: [], skipped: [], uploadersNotInDirectory: [] };
  if (body.after === undefined) report.unreachable = store.backfillUnreachable(workspaceId);
  const actorId = actorFor(store, dryRun);
  const members = store.directoryMemberIds(workspaceId);
  const gone = new Map<string | null, number>();
  const page = store.workspaceSessionIds(workspaceId, new Date(body.createdBefore).toISOString(), body.after ?? "", body.limit);
  for (const id of page) {
    report.scanned++;
    const session = store.session(id)!;
    const owner = store.agentById(session.owner);
    const userId = owner ? ownerPerson(owner.keyId, owner.name) ?? enrolledUser(owner.keyId) ?? null : null;
    if (userId === null || !members.has(userId)) gone.set(userId, (gone.get(userId) ?? 0) + 1);
    // Version 0 is a session no one has changed: any stored row, a reset or a private marker included, is a conflict.
    const result = store.serviceWriteSessionAccess(id, workspaceId, 0, reasonOf(runId), (before) => {
      if (policy.sessionOverrides.some((o) => o.id === id)) return { refuse: "override" };
      const now = effectiveNow(id, session, policy, before);
      // An access card takes at most 64 grants: one more and nobody could edit it.
      if (now.acl.length >= 64) return { refuse: "acl_full" };
      if (dryRun) return { refuse: "dry_run" };
      return {
        access: { sessionId: id, gid: now.gid, mode: now.mode, acl: [...now.acl, { gid: group.gid, perm: "r" }], users: now.users, label: now.label, reset: false, private: false, updatedBy: actorId },
        fence: false,
        bind: workspaceId,
      };
    });
    if (result.outcome === "written" || (result.outcome === "refused" && result.refuse === "dry_run")) report.granted.push(id);
    else report.skipped.push({ sessionId: id, reason: result.outcome === "conflict" ? (grantedBefore(store.sessionAccess(id), actorId) ? "already_granted" : "changed") : result.outcome === "scope" ? result.scope : result.refuse });
    if (result.outcome === "written") auditWrite(store, actorId, id, "backfill", result.row.version);
  }
  report.uploadersNotInDirectory = tally(gone);
  if (page.length === body.limit) report.nextAfter = page.at(-1)!;
  return report;
}

export interface RollbackReport {
  dryRun: boolean;
  scanned: number;
  removed: string[];
  /** `changed`: someone set the access after the grant, so it is theirs now. `already_removed`: an earlier rollback did it. */
  skipped: Skipped[];
  nextAfter?: string;
}

/** Undoes one run: a session still exactly as that run left it follows the policy defaults again. */
export function rollbackBackfill(store: Store, policy: Policy, body: z.infer<typeof RollbackBody>, dryRun: boolean): RollbackReport {
  const { workspaceId, runId } = body;
  const report: RollbackReport = { dryRun, scanned: 0, removed: [], skipped: [] };
  const actorId = actorFor(store, dryRun);
  const page = store.sessionsWrittenBy(actorId, reasonOf(runId), workspaceId, body.after ?? "", body.limit);
  for (const { sessionId: id, version } of page) {
    report.scanned++;
    const result = store.serviceWriteSessionAccess(id, workspaceId, version, `backfill-rollback:${runId}`, () => {
      if (dryRun) return { refuse: "dry_run" };
      const now = effectiveNow(id, store.session(id)!, policy, undefined);
      return {
        access: { sessionId: id, gid: now.gid, mode: now.mode, acl: now.acl, users: [], label: now.label, reset: true, private: false, updatedBy: actorId },
        fence: false,
        // Only an access write binds a session, and this one had none before the grant: the binding is the run's too.
        unbind: true,
      };
    });
    if (result.outcome === "written" || (result.outcome === "refused" && result.refuse === "dry_run")) report.removed.push(id);
    else {
      const current = store.sessionAccess(id);
      const reason = result.outcome === "scope" ? result.scope : current?.reset && current.updatedBy === actorId ? "already_removed" : "changed";
      report.skipped.push({ sessionId: id, reason });
    }
    if (result.outcome === "written") auditWrite(store, actorId, id, "backfill-rollback", result.row.version);
  }
  if (page.length === body.limit) report.nextAfter = page.at(-1)!.sessionId;
  return report;
}

const grantedBefore = (row: SessionAccessRow | undefined, actorId: string) => row !== undefined && row.updatedBy === actorId && !row.reset;

const auditWrite = (store: Store, agentId: string, id: string, action: string, version: number) =>
  store.audit({ agentId, action: "session.access.update", op: "w", resourceKind: "session", resourceId: id, decision: "allow", stage: "mode", reason: `${action}:version:${version}` });
