import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { RuleClassifier } from "../src/classifier.js";
import { check } from "../src/mode.js";
import { parsePolicy } from "../src/policy.js";
import { resolveSession } from "../src/sessions.js";
import { Store } from "../src/store.js";

const ADMIN = "admin-token-0123456789abcdef";
const later = () => new Date(Date.now() + 600_000).toISOString();

function harness() {
  const store = new Store(":memory:");
  const policy = parsePolicy({
    groups: [{ gid: 11, name: "people" }, { gid: 33, name: "admins" }],
    enrollmentKeys: [],
    sessionDefaults: [{ gid: 11, mode: "600", acl: [{ gid: 33, perm: "r" }] }],
    sessionOverrides: [{ id: "z-override", mode: "000" }],
  });
  const app = createApp({ store, policy: () => policy, classifier: () => new RuleClassifier([]), adminToken: ADMIN });
  const directory = (workspaceId: string, version: number, extra: Record<string, unknown> = {}) => store.applyDirectory({
    workspaceId, directoryVersion: version, validUntil: later(),
    groups: [{ groupId: `members-${workspaceId}`, state: "active" }, { groupId: `old-${workspaceId}`, state: "tombstoned" }],
    members: [{ userId: "ann", state: "active", groupRefs: [`members-${workspaceId}`] }, { userId: "bob", state: "active", groupRefs: [`members-${workspaceId}`] }], ...extra,
  });
  expect(directory("ws-1", 1).outcome).toBe("applied");
  expect(directory("ws-2", 1).outcome).toBe("applied");
  const add = (id: string, user: string, workspace?: string) => {
    const agent = store.ensureControlAgent(user, 11);
    expect(store.claimSessions([id], agent.id, 11, { workspace, scoped: workspace !== undefined }).claimed).toBe(true);
    return agent;
  };
  add("a1", "ann", "ws-1");
  add("a2", "bob", "ws-1");
  add("a3", "left", "ws-1");
  add("b1", "ann", "ws-2");
  const gid = (ws: string) => store.directoryView(ws).groups.find((g) => g.groupId === `members-${ws}`)!.gid;
  const reads = (id: string, user: string) => {
    const groups = store.directoryGidsForUser(user);
    return check({ agentId: `x-${user}`, userId: user, gid: 11, groups }, resolveSession(id, store.session(id)!, policy, store.sessionAccess(id)), "r").allowed;
  };
  const post = async (path: string, body: unknown, token = ADMIN) => {
    const res = await app.request(`/admin/v1/sessions/access-backfill${path}`, { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: JSON.stringify(body) });
    return { status: res.status, body: await res.json() as any };
  };
  const cutoff = new Date(Date.now() + 1).toISOString();
  while (Date.now() < Date.parse(cutoff)) { /* the cutoff is after the rows above and not in the future */ }
  const body = { workspaceId: "ws-1", groupId: "members-ws-1", runId: "run-1", createdBefore: cutoff };
  /** The owner makes it private; dropping a directory grant names the workspace and its directory version. */
  const change = (id: string) => expect(store.putSessionAccess(
    { sessionId: id, gid: 11, mode: "600", acl: [], users: [], label: null, reset: false, private: false, updatedBy: store.session(id)!.owner },
    undefined, undefined, { workspaceId: "ws-1", expectedVersion: 1, attested: "claim" }).updated).toBe(true);
  return { store, policy, directory, add, gid, reads, post, body, change, cutoff };
}

describe("POST /admin/v1/sessions/access-backfill", () => {
  it("a dry run reports the grants and writes nothing", async () => {
    const h = harness();
    const r = await h.post("?dryRun=1", h.body);
    expect(r.body).toMatchObject({ dryRun: true, groupMembers: 2, scanned: 3, granted: ["a1", "a2", "a3"], skipped: [] });
    for (const id of ["a1", "a2", "a3"]) expect(h.store.sessionAccess(id)).toBeUndefined();
    expect(h.store.sessionWorkspace("a1")).toBeUndefined();
    expect(h.store.agentByName("svc:session-backfill")).toBeUndefined();
  });

  it("grants the group read, keeps the rest of the access, and records who did it", async () => {
    const h = harness();
    expect(h.reads("a1", "bob")).toBe(false);
    expect((await h.post("", h.body)).body.granted).toEqual(["a1", "a2", "a3"]);
    expect(h.reads("a1", "bob")).toBe(true);
    expect(h.store.sessionAccess("a1")).toMatchObject({ version: 1, gid: 11, mode: "600", acl: [{ gid: 33, perm: "r" }, { gid: h.gid("ws-1"), perm: "r" }], users: [] });
    expect(h.store.sessionWorkspace("a1")).toBe("ws-1");
    expect(h.store.sessionAccessAudit("a1", 0, 10)).toMatchObject([{ actor_name: "svc:session-backfill", reason: "backfill:run-1", version: 1 }]);
    expect(h.store.recentAudit(10).filter((r) => r.reason === "backfill:version:1")).toHaveLength(3);
  });

  it("reports uploaders who left, and grants their sessions all the same", async () => {
    const h = harness();
    h.store.holdSession("orphan", "ws-1", new Set(["gone"]));
    h.add("nowhere", "ann");
    const r = await h.post("", h.body);
    expect(r.body.uploadersNotInDirectory).toEqual([{ userId: "left", sessions: 1 }]);
    expect(r.body.unreachable).toEqual({ held: [{ userId: "gone", sessions: 1 }], noWorkspace: 1 });
    expect(h.reads("a3", "ann")).toBe(true);
  });

  it("never touches a session someone changed, reset or fenced, or one the policy overrides", async () => {
    const h = harness();
    h.change("a1");
    const owner = h.store.session("a2")!.owner;
    h.store.fenceSessionAccess("a2", 0, owner, "keep private", { gid: 11, mode: "600", acl: [], users: [], label: null });
    h.add("z-override", "ann", "ws-1");
    const before = ["a1", "a2"].map((id) => h.store.sessionAccess(id));
    await new Promise((resolve) => setTimeout(resolve, 3));
    const r = await h.post("", { ...h.body, createdBefore: new Date().toISOString() });
    expect(r.body.granted).toEqual(["a3"]);
    expect(r.body.skipped).toEqual([{ sessionId: "a1", reason: "changed" }, { sessionId: "a2", reason: "changed" }, { sessionId: "z-override", reason: "override" }]);
    expect(["a1", "a2"].map((id) => h.store.sessionAccess(id))).toEqual(before);
  });

  it("skips a session whose card already has 64 grants", async () => {
    const h = harness();
    h.policy.sessionDefaults[0]!.acl = Array.from({ length: 64 }, (_, i) => ({ gid: 5000 + i, perm: "r" as const }));
    for (const query of ["?dryRun=1", ""]) {
      expect((await h.post(query, h.body)).body).toMatchObject({ granted: [], skipped: [{ reason: "acl_full" }, { reason: "acl_full" }, { reason: "acl_full" }] });
    }
  });

  it("leaves sessions recorded after the cutoff private", async () => {
    const h = harness();
    await new Promise((resolve) => setTimeout(resolve, 3));
    h.add("new-1", "ann", "ws-1");
    expect((await h.post("", h.body)).body.granted).not.toContain("new-1");
    expect(h.reads("new-1", "bob")).toBe(false);
  });

  it("never crosses workspaces: neither the sessions nor the group", async () => {
    const h = harness();
    await h.post("", h.body);
    expect(h.store.sessionAccess("b1")).toBeUndefined();
    // Claimed in two workspaces and bound to neither: no one workspace's group may have it.
    const both = h.add("both", "ann", "ws-1");
    h.store.claimSessions(["both"], both.id, 11, { workspace: "ws-2", scoped: true });
    await new Promise((resolve) => setTimeout(resolve, 3));
    const r = await h.post("", { ...h.body, createdBefore: new Date().toISOString() });
    expect(r.body.skipped).toContainEqual({ sessionId: "both", reason: "unscoped" });
    expect((await h.post("", { ...h.body, groupId: "members-ws-2" })).status).toBe(409);
  });

  it("resumes page by page, and a rerun grants nothing twice", async () => {
    const h = harness();
    const first = await h.post("", { ...h.body, limit: 2 });
    expect(first.body).toMatchObject({ granted: ["a1", "a2"], nextAfter: "a2" });
    const second = await h.post("", { ...h.body, limit: 2, after: first.body.nextAfter });
    expect(second.body.granted).toEqual(["a3"]);
    expect(second.body).not.toHaveProperty("nextAfter");
    expect(second.body).not.toHaveProperty("unreachable");
    const again = await h.post("", h.body);
    expect(again.body.granted).toEqual([]);
    expect(again.body.skipped.map((s: any) => s.reason)).toEqual(["already_granted", "already_granted", "already_granted"]);
    expect(h.store.sessionAccess("a1")!.version).toBe(1);
  });

  it("refuses a retired group, an ended lease, a future cutoff, a missing cutoff and the wrong token", async () => {
    const h = harness();
    expect((await h.post("", { ...h.body, groupId: "old-ws-1" })).status).toBe(409);
    expect((await h.post("", { ...h.body, createdBefore: later() })).status).toBe(409);
    expect((await h.post("", { ...h.body, createdBefore: undefined })).status).toBe(400);
    expect((await h.post("", h.body, "rg_nope")).status).toBe(401);
    h.directory("ws-1", 2, { validUntil: new Date(Date.now() - 1).toISOString() });
    expect((await h.post("", h.body)).status).toBe(409);
    expect(h.store.sessionAccess("a1")).toBeUndefined();
  });

  it("rolls back only its own grants, in its own workspace, once", async () => {
    const h = harness();
    await h.post("", h.body);
    await h.post("", { ...h.body, workspaceId: "ws-2", groupId: "members-ws-2" });
    h.change("a2");
    const theirs = h.store.sessionAccess("a2");
    const undo = { workspaceId: "ws-1", runId: "run-1" };
    expect((await h.post("/rollback", { ...undo, runId: "other" })).body).toMatchObject({ scanned: 0, removed: [] });
    expect((await h.post("/rollback?dryRun=1", undo)).body).toMatchObject({ removed: ["a1", "a3"] });
    expect(h.reads("a1", "bob")).toBe(true);
    const page = await h.post("/rollback", { ...undo, limit: 1 });
    expect(page.body).toMatchObject({ removed: ["a1"], nextAfter: "a1" });
    expect((await h.post("/rollback", { ...undo, after: "a1" })).body).toMatchObject({ removed: ["a3"], skipped: [{ sessionId: "a2", reason: "changed" }] });
    expect(h.reads("a1", "bob")).toBe(false);
    expect(h.store.sessionAccess("a1")).toMatchObject({ version: 2, reset: true });
    expect(h.store.sessionAccess("a2")).toEqual(theirs);
    // Its binding goes with its grant; the one someone changed keeps theirs.
    expect(["a1", "a2", "a3", "b1"].map((id) => h.store.sessionWorkspace(id))).toEqual([undefined, "ws-1", undefined, "ws-2"]);
    expect(h.reads("b1", "bob")).toBe(true);
    expect((await h.post("/rollback", undo)).body.skipped).toContainEqual({ sessionId: "a1", reason: "already_removed" });
    // No longer at version 0, so a second backfill leaves it alone.
    expect((await h.post("", { ...h.body, runId: "run-2" })).body.granted).toEqual([]);
  });
});
