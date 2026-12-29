/** The deterministic check from docs/contract.md, "The check". */

export type Op = "r" | "w";
export type Perm = "r" | "w" | "rw";

export interface Principal {
  agentId: string;
  /** Relay-control person behind this principal, including an agent enrolled/hosted for that person. */
  userId?: string;
  /**
   * The person this principal reads as the owner for: set for a `ctl:` identity and for a desktop or launched agent,
   * never for a hosted participant (store.ts ownerPerson). Compared with Guarded.ownerPerson.
   */
  ownerPerson?: string;
  /**
   * The one workspace whose sessions this principal reads as its organization's owner: set per request, only for a
   * person's own read token with a live owner role (app.ts, policy `organizationOwnerReads`). Compared with
   * Guarded.workspace.
   */
  orgOwnerWorkspace?: string;
  /** Primary group, set at registration. */
  gid: number;
  /** Supplementary groups, from the operator's policy. */
  groups: readonly number[];
}

export interface AclEntry {
  gid: number;
  perm: Perm;
}

export interface UserAclEntry {
  userId: string;
  perm: Perm;
}

export interface Ceiling {
  /** The group the ceiling applies to. */
  gid: number;
  /** Groups whose resources it may never touch. */
  never: readonly number[];
}

export interface Guarded {
  /** agent_id of the owner, or null when the resource comes from a policy default or override. */
  owner: string | null;
  /**
   * The person the owner stands for (store.ts ownerPerson). Every identity of that same person (Principal.ownerPerson)
   * reads as the owner does: the owner digit's read bit, never its write bit. Unset for an owner that is no one's.
   */
  ownerPerson?: string;
  /** The workspace this session is known to be in for the request. Unset when relaygate can't name exactly one. */
  workspace?: string;
  gid: number;
  /** Three octal digits: owner, group, other. */
  mode: string;
  /** Extra group entries that only add access (POSIX-ACL style). */
  acl?: readonly AclEntry[];
  /** Per-person grants. Agents enrolled or hosted for the named Control user inherit the grant. */
  users?: readonly UserAclEntry[];
  /** Additional immutable resource groups whose ceilings still apply after a runtime relabel. */
  ceilingGids?: readonly number[];
}

const BIT: Record<Op, number> = { r: 4, w: 2 };
const PERM_BITS: Record<Perm, number> = { r: 4, w: 2, rw: 6 };

export function inGroup(p: Principal, gid: number): boolean {
  return p.gid === gid || p.groups.includes(gid);
}

export const allGroups = (p: Principal): number[] => [p.gid, ...p.groups.filter((g) => g !== p.gid)];

export function isOwner(p: Principal, x: Guarded): boolean {
  return x.owner !== null && p.agentId === x.owner;
}

/** Another identity of the owner's person (their desktop, launched or hosted agent, or the person themselves). */
export function isOwnersPerson(p: Principal, x: Guarded): boolean {
  return !isOwner(p, x) && x.owner !== null && x.ownerPerson !== undefined && p.ownerPerson !== undefined && p.ownerPerson === x.ownerPerson;
}

/** Step 4b: the owner digit's read bit, for another identity of the owner's person. Never the write bit. */
export function ownersPersonBits(p: Principal, x: Guarded): number {
  return isOwnersPerson(p, x) ? Number(x.mode[0]) & BIT.r : 0;
}

/** Step 4c: an organization owner reads every session in their workspace, whatever its mode, ACL or privacy. Never writes. */
export function orgOwnerBits(p: Principal, x: Guarded): number {
  return p.orgOwnerWorkspace !== undefined && p.orgOwnerWorkspace === x.workspace ? BIT.r : 0;
}

/** Steps 1-3: owner, then any group, then other. */
export function digitFor(p: Principal, x: Guarded): number {
  if (isOwner(p, x)) return Number(x.mode[0]);
  if (inGroup(p, x.gid)) return Number(x.mode[1]);
  return Number(x.mode[2]);
}

/** Step 4: the ACL entries naming one of a non-owner's groups. */
export function matchingAcl(p: Principal, x: Guarded): AclEntry[] {
  if (isOwner(p, x)) return [];
  return (x.acl ?? []).filter((e) => inGroup(p, e.gid));
}

export function matchingUsers(p: Principal, x: Guarded): UserAclEntry[] {
  if (isOwner(p, x) || !p.userId) return [];
  return (x.users ?? []).filter((e) => e.userId === p.userId);
}

export function modeAllows(p: Principal, x: Guarded, op: Op): boolean {
  const bits = [...matchingAcl(p, x), ...matchingUsers(p, x)].reduce((acc, e) => acc | PERM_BITS[e.perm], digitFor(p, x)) | ownersPersonBits(p, x) | orgOwnerBits(p, x);
  return (bits & BIT[op]) !== 0;
}

/** Step 5: the first ceiling that forbids one of `p`'s groups from `gid`. */
export function ceilingFor(p: Principal, gid: number, ceilings: readonly Ceiling[]): Ceiling | undefined {
  return ceilings.find((c) => inGroup(p, c.gid) && c.never.includes(gid));
}

export interface CheckStep {
  step: "owner" | "group" | "other" | "acl" | "user_acl" | "owner_person" | "org_owner" | "ceiling";
  detail: string;
}

export interface CheckResult {
  allowed: boolean;
  /** The read/write bits `p` ends up with (0 when a ceiling refused). */
  bits: number;
  /** Content-free, auditable summary, e.g. `mode:660+acl:<gid>:rw` or `ceiling:<gid>-><gid>`. */
  reason: string;
  /** Every step that applied, in order, for operators ("explain"). */
  steps: CheckStep[];
}

const bitsText = (bits: number) => (bits & 4 ? "r" : "-") + (bits & 2 ? "w" : "-");

/** The full deterministic check, with the trace an operator needs to see why. */
export function check(p: Principal, x: Guarded, op: Op, ceilings: readonly Ceiling[] = []): CheckResult {
  const steps: CheckStep[] = [];
  const digit = digitFor(p, x);
  if (isOwner(p, x)) steps.push({ step: "owner", detail: `owner digit ${x.mode[0]} (${bitsText(digit)})` });
  else if (inGroup(p, x.gid)) steps.push({ step: "group", detail: `member of gid ${x.gid}: group digit ${x.mode[1]} (${bitsText(digit)})` });
  else steps.push({ step: "other", detail: `not owner, not in gid ${x.gid}: other digit ${x.mode[2]} (${bitsText(digit)})` });

  let bits = digit;
  const acl = matchingAcl(p, x);
  for (const e of acl) {
    bits |= PERM_BITS[e.perm];
    steps.push({ step: "acl", detail: `acl ${e.gid}:${e.perm} adds ${bitsText(PERM_BITS[e.perm])}` });
  }
  const users = matchingUsers(p, x);
  for (const e of users) {
    bits |= PERM_BITS[e.perm];
    steps.push({ step: "user_acl", detail: `user acl ${e.userId}:${e.perm} adds ${bitsText(PERM_BITS[e.perm])}` });
  }
  const person = ownersPersonBits(p, x);
  if (isOwnersPerson(p, x)) {
    bits |= person;
    steps.push({ step: "owner_person", detail: `acts for the owner's person: owner digit ${x.mode[0]} read bit adds ${bitsText(person)}` });
  }
  const orgOwner = orgOwnerBits(p, x);
  if (orgOwner) {
    bits |= orgOwner;
    steps.push({ step: "org_owner", detail: `organization owner in workspace ${x.workspace}: adds ${bitsText(orgOwner)}` });
  }
  const reason = `mode:${x.mode}${acl.map((e) => `+acl:${e.gid}:${e.perm}`).join("")}${users.map((e) => `+user:${e.perm}`).join("")}${person ? "+owner_person:r" : ""}${orgOwner ? "+org_owner:r" : ""}`;

  for (const gid of [...new Set([x.gid, ...(x.ceilingGids ?? [])])]) {
    const ceiling = ceilingFor(p, gid, ceilings);
    if (ceiling) {
      steps.push({ step: "ceiling", detail: `gid ${ceiling.gid} may never touch gid ${gid}: refused` });
      return { allowed: false, bits: 0, reason: `ceiling:${ceiling.gid}->${gid}`, steps };
    }
  }
  return { allowed: (bits & BIT[op]) !== 0, bits, reason, steps };
}
