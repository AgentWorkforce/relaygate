import { z } from "zod";

/** Strict session-intel-work-groups/1: unknown fields cannot conceal unexamined derived inputs. */
const Id = z.string().min(1);
const Timestamp = z.iso.datetime();
const Session = z.object({ source: Id, sessionId: Id }).strict();
export type WorkGroupSession = z.infer<typeof Session>;
const Evidence = z.object({
  session: Session, eventId: Id, observedAt: Timestamp,
  kind: z.enum(["declaration", "handoff", "inference", "spawn", "delegation", "peer", "fork",
    "reports_to", "unknown", "ownership", "mention", "terminal", "request", "resolved", "reopened", "presence"]),
}).strict();
const EvidenceList = z.array(Evidence).min(1);
const OutcomeState = z.enum(["unknown", "succeeded", "failed", "cancelled"]);
const Group = z.object({
  id: Id, kind: z.enum(["explicit", "suggested"]), evidence: EvidenceList, summary: Id.nullable(),
  outcome: z.object({ state: OutcomeState, reason: Id.nullable(), evidence: z.array(Evidence) }).strict(),
  decisions: z.array(z.object({
    id: Id, owner: Id.nullable(), action: Id, status: z.enum(["pending", "resolved", "reopened"]),
    resolution: Id.nullable(), evidence: EvidenceList,
  }).strict()),
  ownerSessions: z.array(Session), state: z.enum(["open", "completed", "unknown"]),
  memberCount: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  members: z.array(z.object({
    session: Session, displayName: Id.nullable(), registrationRef: Id.nullable(),
    membershipEvidence: EvidenceList, role: z.enum(["owner", "contributor", "unknown"]),
    presence: z.object({ observedAt: Timestamp, expiresAt: Timestamp, evidence: EvidenceList }).strict().nullable(),
    lifecycle: z.enum(["unknown", "running", "ended"]), outcome: OutcomeState,
    humanDecision: z.enum(["unknown", "pending", "approved", "declined"]),
  }).strict()).min(1),
  edges: z.array(z.object({
    kind: z.enum(["spawn", "delegation", "peer", "fork", "reports_to", "unknown"]),
    from: Session, to: Session.nullable(), evidence: EvidenceList,
  }).strict()),
  pullRequests: z.array(z.object({
    repository: Id, number: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
    relations: z.array(z.object({
      session: Session, relation: z.enum(["owner", "mention"]), evidence: EvidenceList,
    }).strict()).min(1),
  }).strict()),
}).strict();
export const WorkGroupsPage = z.object({
  contract: z.literal("session-intel-work-groups/1"), workspace: Id, snapshotId: Id, asOf: Timestamp,
  sourceCoverage: z.array(z.object({
    source: Id, status: z.enum(["complete", "partial", "stale", "missing"]), through: Timestamp.nullable(),
  }).strict()),
  groups: z.array(Group), nextCursor: Id.nullable(),
}).strict();

/** Every session supporting a derived field, not just the membership array. */
export function workGroupSessions(page: z.infer<typeof WorkGroupsPage>): WorkGroupSession[] | undefined {
  for (const group of page.groups) {
    const members = new Set(group.members.map(({ session }) => JSON.stringify([session.source, session.sessionId])));
    if (members.size !== group.memberCount || members.size !== group.members.length) return undefined;
  }
  const refs = new Map<string, WorkGroupSession>();
  const sources = new Map<string, unknown>();
  let conflictingSource = false;
  const visit = (value: unknown): void => {
    if (Array.isArray(value)) { value.forEach(visit); return; }
    if (!value || typeof value !== "object") return;
    const object = value as Record<string, unknown>;
    if (typeof object.sessionId === "string") {
      if (sources.has(object.sessionId) && sources.get(object.sessionId) !== object.source) conflictingSource = true;
      sources.set(object.sessionId, object.source);
      refs.set(object.sessionId, { source: object.source as string, sessionId: object.sessionId });
    }
    Object.values(object).forEach(visit);
  };
  visit(page);
  return conflictingSource ? undefined : [...refs.values()];
}
