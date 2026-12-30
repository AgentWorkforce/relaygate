import { Hono } from "hono";
import { describe, expect, it, vi } from "vitest";
import { createApp } from "../src/app.js";
import { RuleClassifier } from "../src/classifier.js";
import { ControlAuth } from "../src/control.js";
import { explain } from "../src/explain.js";
import { check } from "../src/mode.js";
import { parsePolicy } from "../src/policy.js";
import { sha256, Store } from "../src/store.js";

const INTERNAL = "internal-secret";
const A = "org-a";
const B = "org-b";

function harness(rule: unknown = { orgIds: [A] }, extra: Record<string, unknown> = {}) {
  /** relay-control's live roles, by `user org`. */
  const roles = new Map<string, string | null>([
    [`owner ${A}`, "owner"], [`admin ${A}`, "admin"], [`member ${A}`, "member"], [`uploader ${A}`, "member"],
    [`owner-b ${B}`, "owner"], [`uploader-b ${B}`, "member"],
  ]);
  const state = { now: Date.now(), membershipDown: false, membershipMissing: false, asked: 0, hold: undefined as Promise<void> | undefined };
  const control = new Hono();
  control.post("/internal/v1/auth/membership", async (c) => {
    state.asked++;
    if (state.membershipDown) return c.json({}, 503);
    if (state.membershipMissing) return c.json({}, 404);
    const { members } = await c.req.json();
    // The answer is made now and may arrive later.
    const answer = members.map((m: any) => ({ user: m.user, role: roles.get(`${m.user} ${m.org}`) ?? null }));
    await state.hold;
    return c.json({ members: answer });
  });

  const inventory: Record<string, string[]> = { "ws-a": ["private-a", "fenced-a", "shared-a"], "ws-a2": ["private-a2"], "ws-b": ["private-b"] };
  const read = new Hono();
  let minted = 0;
  read.post("/internal/v1/session-read/sessions", async (c) => {
    const b = await c.req.json();
    return c.json({ userId: b.userId, orgId: b.orgId, workspaceId: b.workspaceId, sessionId: `r-${++minted}`, accessToken: `rth_at_read_${minted}`, accessTokenExpiresAt: new Date(state.now + 3_600_000).toISOString() });
  });
  // The upstream answers for any workspace asked, so only relaygate stands between a caller and another workspace.
  const page = (key: string) => (c: any) => {
    const ws = c.req.query("workspace") ?? "";
    return c.json({ [key]: (inventory[ws] ?? []).map((sessionId) => ({ sessionId })) }, 200, { "x-relayhistory-workspace-id": ws });
  };
  read.get("/v1/sessions", page("sessions"));
  read.get("/v1/events", page("events"));
  for (const path of ["/v1/relayfacts", "/v1/coordination/overlaps", "/v1/coordination/advisories", "/v1/sessions/users"]) read.get(path, page("rows"));
  read.post("/v1/coordination/advisories/:id/ack", (c) => c.json({ ok: true }));
  read.get("/v1/sessions/:id/events", (c) => c.json({ sessionId: c.req.param("id"), events: [] }, 200, { "x-relayhistory-workspace-id": c.req.query("workspace") ?? "" }));

  const toFetch = (app: Hono) => (async (input: RequestInfo | URL, init?: RequestInit) => app.fetch(new Request(input, init))) as typeof fetch;
  const store = new Store(":memory:");
  const policy = parsePolicy({
    groups: [{ gid: 11, name: "people" }, { gid: 12, name: "others" }],
    enrollmentKeys: [{ id: "k", gid: 11, sha256: sha256("enroll-000000000000000000000000") }],
    sessionDefaults: [{ gid: 11, mode: "600" }],
    controlPrincipals: [{ match: { orgIds: [A, B] }, gid: 11 }],
    ...(rule === undefined || rule === null ? {} : { organizationOwnerReads: rule }),
    ...extra,
  });
  const auth = new ControlAuth({ introspectUrl: "http://control.test/internal/v1/auth/introspect", introspectSecret: "s", audience: "aud", fetch: toFetch(control) }, store, () => state.now);
  const app = createApp({
    store, policy: () => policy, classifier: () => new RuleClassifier([]), control: auth,
    sessions: { claimCheck: "off", uploadUrl: "http://ingest.test", readUrl: "http://read.test", fetch: toFetch(read), internalSecret: INTERNAL },
  });
  const claim = (id: string, user: string, workspace?: string) => {
    const agent = store.ensureControlAgent(user, 11);
    expect(store.claimSessions([id], agent.id, 11, { workspace, scoped: workspace !== undefined }).claimed).toBe(true);
  };
  for (const [ws, ids] of Object.entries(inventory)) for (const id of ids) claim(id, ws === "ws-b" ? "uploader-b" : "uploader", ws);

  const call = async (method: string, path: string, token: string, body?: unknown, headers: Record<string, string> = {}) => {
    const res = await app.request(path, { method, headers: { authorization: `Bearer ${token}`, "content-type": "application/json", ...headers }, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: res.status, body: await res.json().catch(() => null) as any };
  };
  const mint = async (userId: string, role: string | undefined, opts: { org?: string; ws?: string; reader?: string | undefined } = {}) =>
    (await call("POST", "/sessions/internal/v1/session-read/sessions", INTERNAL, {
      userId, orgId: opts.org ?? A, workspaceId: opts.ws ?? "ws-a", scopes: ["rth:read"], role, reader_kind: "reader" in opts ? opts.reader : "browser",
    })).body.accessToken as string;
  const open = async (token: string, id: string, query = "") => (await call("GET", `/sessions/v1/sessions/${id}/events${query}`, token)).status;
  const list = async (token: string, path = "/sessions/v1/sessions") => {
    const res = await call("GET", path, token);
    return (res.body?.sessions ?? res.body?.events ?? []).map((s: any) => s.sessionId);
  };
  return { store, policy, roles, state, auth, app, call, mint, open, list, claim, inventory };
}

describe("organization owners read every session (organizationOwnerReads)", () => {
  it("is off by default: an owner reads no one else's private session, and relay-control is not asked", async () => {
    const h = harness(null);
    const token = await h.mint("owner", "owner");
    expect(await h.open(token, "private-a")).toBe(404);
    expect(await h.list(token)).toEqual([]);
    expect(h.state.asked).toBe(0);
  });

  it("opens a private session, and it is in the owner's list and search", async () => {
    const h = harness();
    const token = await h.mint("owner", "owner");
    expect(await h.open(token, "private-a")).toBe(200);
    expect(await h.list(token)).toEqual(["private-a", "fenced-a", "shared-a"]);
    expect(await h.list(token, "/sessions/v1/events?q=x")).toEqual(["private-a", "fenced-a", "shared-a"]);
  });

  it("with *, holds in every organization, and still never across two", async () => {
    const h = harness({ orgIds: ["*"] });
    const a = await h.mint("owner", "owner");
    expect(await h.open(a, "private-a")).toBe(200);
    for (const id of h.inventory["ws-b"]!) expect(await h.open(a, id)).toBe(404);
    expect(() => harness({ orgIds: ["*", A] })).toThrow();
  });

  it("survives a session being narrowed to nothing, which a policy ACL does not", async () => {
    // The alternative this rule replaces: an owners group with a read ACL on every session by default.
    const h = harness({ orgIds: [A] }, {
      groups: [{ gid: 11, name: "people" }, { gid: 33, name: "owners" }],
      sessionDefaults: [{ gid: 11, mode: "600", acl: [{ gid: 33, perm: "r" }] }],
      controlPrincipals: [{ match: { orgIds: [A], roles: ["owner", "admin"] }, gid: 33 }, { match: { orgIds: [A, B] }, gid: 11 }],
    });
    expect(await h.open(await h.mint("admin", "admin"), "fenced-a")).toBe(200);
    const row = h.store.session("fenced-a")!;
    expect(h.store.putSessionAccess({ sessionId: "fenced-a", gid: row.gid, mode: "600", acl: [], users: [], label: null, reset: false, private: false, updatedBy: row.owner }, 0).updated).toBe(true);
    expect(await h.open(await h.mint("admin", "admin"), "fenced-a")).toBe(404);
    expect(await h.open(await h.mint("owner", "owner"), "fenced-a")).toBe(200);
  });

  it("denies admins, members and a mint without a role", async () => {
    const h = harness();
    for (const [user, role] of [["admin", "admin"], ["member", "member"], ["owner", undefined]] as const) {
      const token = await h.mint(user, role);
      expect(await h.open(token, "private-a")).toBe(404);
      expect(await h.list(token)).toEqual([]);
      expect(await h.list(token, "/sessions/v1/events?q=x")).toEqual([]);
    }
  });

  it("never crosses organizations, even with both listed and the workspace named in the query", async () => {
    const h = harness({ orgIds: [A, B] });
    const a = await h.mint("owner", "owner");
    const b = await h.mint("owner-b", "owner", { org: B, ws: "ws-b" });
    for (const q of ["", "?workspace=ws-b"]) expect(await h.open(a, "private-b", q)).toBe(404);
    expect(await h.list(a, "/sessions/v1/sessions?workspace=ws-b")).toEqual([]);
    expect(await h.list(a, "/sessions/v1/events?q=x&workspace=ws-b")).toEqual([]);
    expect(await h.open(b, "private-a")).toBe(404);
    expect(await h.open(b, "private-b")).toBe(200);
  });

  it("covers only the listed organization", async () => {
    const h = harness({ orgIds: [A] });
    expect(await h.open(await h.mint("owner-b", "owner", { org: B, ws: "ws-b" }), "private-b")).toBe(404);
  });

  it("covers only the workspace the credential is for, and no session whose workspace is unknown", async () => {
    const h = harness();
    h.claim("nowhere", "uploader");
    const token = await h.mint("owner", "owner");
    expect(await h.open(token, "private-a2")).toBe(404);
    expect(await h.open(token, "private-a2", "?workspace=ws-a2")).toBe(404);
    expect(await h.open(token, "nowhere")).toBe(404);
    expect(await h.open(await h.mint("owner", "owner", { ws: "ws-a2" }), "private-a2")).toBe(200);
  });

  it("a demoted or departed owner loses it on a token minted while they were owner", async () => {
    for (const role of ["admin", "member", null]) {
      const h = harness();
      const token = await h.mint("owner", "owner");
      expect(await h.open(token, "private-a")).toBe(200);
      h.roles.set(`owner ${A}`, role);
      h.state.now += 15_001;
      expect(await h.open(token, "private-a")).toBe(404);
      expect(await h.list(token)).toEqual([]);
    }
  });

  it("an owner answer that arrives after a newer departure neither restores access nor is used", async () => {
    // The newer answer comes from another read, or from the membership sweep and token refresh (currentRoles).
    for (const newer of ["read", "sweep"] as const) {
      const h = harness();
      const token = await h.mint("owner", "owner");
      let release!: () => void;
      h.state.hold = new Promise<void>((resolve) => { release = resolve; });
      const slow = h.open(token, "private-a");
      while (h.state.asked === 0) await new Promise((r) => setTimeout(r, 1));
      h.state.hold = undefined;
      h.roles.set(`owner ${A}`, null);
      if (newer === "read") expect(await h.open(token, "private-a")).toBe(404);
      else expect(await h.auth.currentRoles([{ userId: "owner", orgId: A }])).toEqual([null]);
      release();
      expect(await slow).toBe(404);
      expect(await h.open(token, "private-a")).toBe(404);
      expect(h.state.asked).toBe(2);
      // Someone made owner again gets it back from a later question.
      h.roles.set(`owner ${A}`, "owner");
      h.state.now += 15_001;
      expect(await h.open(token, "private-a")).toBe(200);
    }
  });

  it("in every order of three overlapping requests, an owner answer counts only if asked after every departure answer", async () => {
    const policy = harness().policy;
    const identity = { kind: "read" as const, userId: "owner", orgId: A, workspaceId: "ws-a", role: "owner" as const, readerKind: "browser" as const, scopes: ["rth:read"] };
    // Each request is asked, then answered: every interleaving of 0, 0, 1, 1, 2, 2.
    const orders: number[][] = [];
    const place = (order: number[]) => {
      if (order.length === 6) return void orders.push(order);
      for (const r of [0, 1, 2]) if (order.filter((x) => x === r).length < 2) place([...order, r]);
    };
    place([]);
    expect(orders).toHaveLength(90);
    for (const order of orders) for (let owners = 0; owners < 8; owners++) {
      const replies: Array<(owner: boolean) => void> = [];
      let live = true;
      const auth = new ControlAuth({ introspectUrl: "http://control.test/introspect", introspectSecret: "s", audience: "aud", fetch: (() => live
        ? new Promise<Response>((resolve) => replies.push((owner) => resolve(Response.json({ members: [{ user: "owner", role: owner ? "owner" : null }] }))))
        : Promise.resolve(new Response(null, { status: 503 }))) as typeof fetch }, new Store(":memory:"), () => 1_000);
      const open = new Map<number, { answer: Promise<unknown>; reply: number; asked: number }>();
      let lastDenied = -1;
      let owner = false;
      for (const [step, r] of order.entries()) {
        const request = open.get(r);
        if (!request) {
          open.set(r, { answer: auth.currentRoles([{ userId: "owner", orgId: A }]), reply: replies.length - 1, asked: step });
          continue;
        }
        const says = (owners & (1 << r)) !== 0;
        replies[request.reply]!(says);
        await request.answer;
        if (!says) [lastDenied, owner] = [step, false];
        else if (request.asked > lastDenied) owner = true;
      }
      live = false;
      const errors = vi.spyOn(console, "error").mockImplementation(() => {});
      expect([order.join(""), owners, await auth.ownerReadWorkspace(identity, policy)]).toEqual([order.join(""), owners, owner ? "ws-a" : undefined]);
      errors.mockRestore();
    }
  });

  it("an older owner answer does not extend a newer one's time, and a full cache forgets no departure", async () => {
    const h = harness();
    const token = await h.mint("owner", "owner");
    const held = () => {
      let release!: () => void;
      h.state.hold = new Promise<void>((resolve) => { release = resolve; });
      const asked = h.auth.currentRoles([{ userId: "owner", orgId: A }]);
      return async () => { release(); await asked; };
    };
    const answerOld = held();
    await new Promise((r) => setTimeout(r, 5));
    h.state.hold = undefined;
    expect(await h.open(token, "private-a")).toBe(200);
    h.roles.set(`owner ${A}`, null);
    h.state.now += 10_000;
    await answerOld();
    h.state.now += 5_001;
    expect(await h.open(token, "private-a")).toBe(404);

    // Owner again, asked before a departure whose entry is then pushed out.
    h.roles.set(`owner ${A}`, "owner");
    const answerStale = held();
    await new Promise((r) => setTimeout(r, 5));
    h.state.hold = undefined;
    h.roles.set(`owner ${A}`, null);
    await h.auth.currentRoles([{ userId: "owner", orgId: A }]);
    await h.auth.currentRoles(Array.from({ length: 10_000 }, (_, i) => ({ userId: `p-${i}`, orgId: A })));
    await answerStale();
    expect(await h.open(token, "private-a")).toBe(404);
  });

  it("a departure the sweep learns ends owner reads at once, without waiting for the cache", async () => {
    const h = harness();
    const token = await h.mint("owner", "owner");
    expect(await h.open(token, "private-a")).toBe(200);
    h.roles.set(`owner ${A}`, null);
    await h.auth.currentRoles([{ userId: "owner", orgId: A }]);
    expect(await h.open(token, "private-a")).toBe(404);
  });

  it("does not cover a session claimed in several workspaces, whichever one is asked for", async () => {
    const h = harness();
    h.claim("both", "uploader", "ws-a");
    h.store.claimSessions(["both"], h.store.ensureControlAgent("uploader", 11).id, 11, { workspace: "ws-a2", scoped: true });
    expect(h.store.claimedWorkspaces("both").sort()).toEqual(["ws-a", "ws-a2"]);
    for (const ws of ["ws-a", "ws-a2"]) {
      h.inventory[ws]!.push("both");
      const token = await h.mint("owner", "owner", { ws });
      for (const q of ["", `?workspace=${ws}`]) expect(await h.open(token, "both", q)).toBe(404);
      expect(await h.list(token)).not.toContain("both");
      expect(await h.list(token, "/sessions/v1/events?q=x")).not.toContain("both");
      const decision = explain(h.policy, h.store, { as: { control: { userId: "owner", orgId: A, role: "owner", workspaceId: ws } }, op: "r", resource: { kind: "session", id: "both" } }).decision;
      expect(decision).toBe("deny");
      // Its uploader still reads it.
      expect(await h.open(await h.mint("uploader", "member", { ws }), "both")).toBe(200);
    }
  });

  it("fails closed when relay-control can't confirm the role", async () => {
    for (const fault of ["membershipDown", "membershipMissing"] as const) {
      const h = harness();
      h.state[fault] = true;
      h.claim("own", "owner", "ws-a");
      const token = await h.mint("owner", "owner");
      expect(await h.open(token, "private-a")).toBe(404);
      expect(await h.open(token, "own")).toBe(200);
      // A missing route is asked for once per cache window; an outage each time.
      expect(h.state.asked).toBe(fault === "membershipMissing" ? 1 : 2);
    }
  });

  it("denies an owner's agents: MCP reads, unlabelled reads, and a registered agent holding the owner's read token", async () => {
    const h = harness();
    for (const reader of ["mcp", "device", undefined]) expect(await h.open(await h.mint("owner", "owner", { reader }), "private-a")).toBe(404);
    const agent = await h.call("POST", "/v1/register", "enroll-000000000000000000000000", { name: "bot" });
    expect(agent.status).toBeLessThan(300);
    const res = await h.call("GET", "/sessions/v1/sessions/private-a/events", await h.mint("owner", "owner"), undefined, { "x-relaygate-token": agent.body.token });
    expect(res.status).toBe(404);
  });

  it("reads through the desktop only when the policy lists device", async () => {
    const h = harness({ orgIds: [A], readerKinds: ["browser", "device"] });
    expect(await h.open(await h.mint("owner", "owner", { reader: "device" }), "private-a")).toBe(200);
    expect(await h.open(await h.mint("owner", "owner", { reader: "mcp" }), "private-a")).toBe(404);
    expect(() => harness({ orgIds: [A], readerKinds: ["mcp"] })).toThrow();
  });

  it("gives no write and no control of the session's access", async () => {
    const h = harness();
    const token = await h.mint("owner", "owner");
    expect((await h.call("PATCH", "/sessions/v1/sessions/private-a/access", token, { gid: 11, mode: "666", acl: [], users: [], label: null })).status).toBe(403);
    const p = { agentId: "o", gid: 1, groups: [], orgOwnerWorkspace: "ws-a" };
    const x = { owner: "u", gid: 2, mode: "600", workspace: "ws-a" };
    expect(check(p, x, "r")).toMatchObject({ allowed: true, bits: 4 });
    expect(check(p, x, "w").allowed).toBe(false);
    expect(check(p, x, "r", [{ gid: 1, never: [2] }]).allowed).toBe(false);
  });

  it("lists, searches and cross-session reads say which sessions only this rule opened", async () => {
    const h = harness(undefined, { sessionAggregates: { gids: [11] } });
    h.claim("own", "owner", "ws-a");
    h.inventory["ws-a"]!.push("own");
    const token = await h.mint("owner", "owner");
    const entries = (action: string) => h.store.recentAudit(200).filter((r: any) => r.action === action).map((r: any) => `${r.resource_id ?? "page"} ${r.reason}`).sort();
    const byOwner = ["fenced-a", "private-a", "shared-a"].map((id) => `${id} organization_owner`);
    expect(await h.list(token)).toHaveLength(4);
    expect(entries("session.list")).toEqual([byOwner[0], "page filtered:4:organization_owner:3", byOwner[1], byOwner[2]]);
    expect(await h.list(token, "/sessions/v1/events?q=x")).toHaveLength(4);
    expect(entries("session.search")).toEqual([byOwner[0], "page filtered:4:organization_owner:3", byOwner[1], byOwner[2]]);
    // Someone the rule doesn't concern is audited as before.
    await h.list(await h.mint("uploader", "member"));
    expect(entries("session.list")).toContain("page filtered:3");
    const one = harness(undefined, { sessionAggregates: { gids: [11] } });
    for (const id of ["private-a2", "private-b"]) one.store["db"].prepare("DELETE FROM session_claims WHERE session_id = ?").run(id), one.store["db"].prepare("DELETE FROM sessions WHERE id = ?").run(id);
    const only = await one.mint("owner", "owner");
    await one.call("GET", "/sessions/v1/relayfacts", only);
    await one.call("GET", "/sessions/v1/sessions/users", only);
    const reasons = one.store.recentAudit(50).filter((r: any) => ["session.cross_view", "session.aggregate"].includes(r.action)).map((r: any) => r.reason).sort();
    expect(reasons).toEqual(["all_sessions_readable:organization_owner:3", "sessionAggregates:organization_owner:3"]);
  });

  describe("cross-session reads with several organizations' sessions here", () => {
    const paths = ["/v1/relayfacts", "/v1/coordination/overlaps", "/v1/coordination/advisories", "/v1/sessions/users"].map((path) => `/sessions${path}`);
    const setup = () => harness({ orgIds: ["*"] }, { sessionAggregates: { gids: [11] } });
    const statuses = async (h: ReturnType<typeof setup>, token: string, query = "") => {
      const out = new Set<number>();
      for (const path of paths) out.add((await h.call("GET", path + query, token)).status);
      return [...out];
    };

    it("refuse a member whose own sessions are the only ones relaygate knows: a colleague's may never have been adopted", async () => {
      const h = setup();
      h.inventory["ws-new"] = ["mine", "colleague-never-adopted"];
      h.claim("mine", "member", "ws-new");
      for (const role of ["member", "admin"]) {
        const token = await h.mint("member", role, { ws: "ws-new" });
        expect(await h.open(token, "mine")).toBe(200);
        for (const path of [...paths, "/v1/relayfacts/any", "/v1/sessions/activity", "/v1/sessions/summaries/activity", "/v1/sessions/output", "/v1/sessions/titles", "/v1/delivery/records", "/v1/digest/daily"].map((p) => p.startsWith("/sessions") ? p : `/sessions${p}`)) {
          expect([path, (await h.call("GET", path, token)).status]).toEqual([path, 403]);
        }
        expect((await h.call("POST", "/sessions/v1/coordination/advisories/a1/ack", token, {})).status).toBe(403);
      }
      // Their organization's owner reads all of it anyway.
      const owner = await h.call("GET", paths[0]!, await h.mint("owner", "owner", { ws: "ws-new" }));
      expect(owner.body.rows.map((r: any) => r.sessionId)).toEqual(["mine", "colleague-never-adopted"]);
      // Someone who only was an owner when the token was made is refused too.
      const former = await h.mint("member", "owner", { ws: "ws-new" });
      expect(await statuses(h, former)).toEqual([403]);
    });

    it("refuse an owner under a ceiling, and one whose workspace shares a session id with another", async () => {
      const capped = harness({ orgIds: ["*"] }, { sessionAggregates: { gids: [11] }, ceilings: [{ gid: 11, never: [12] }] });
      expect(await statuses(capped, await capped.mint("owner", "owner"))).toEqual([403]);
      const h = setup();
      const token = await h.mint("owner", "owner");
      expect(await statuses(h, token)).toEqual([200]);
      h.store["db"].prepare("INSERT INTO session_claims (session_id, workspace_id) VALUES ('private-a', 'ws-b')").run();
      expect(await statuses(h, token)).toEqual([403]);
    });

    it("answer the owner of a workspace, with that workspace's rows only", async () => {
      const h = setup();
      const token = await h.mint("owner", "owner");
      for (const path of paths) {
        const res = await h.call("GET", path, token);
        expect([path, res.status, res.body?.rows?.map((r: any) => r.sessionId)]).toEqual([path, 200, h.inventory["ws-a"]]);
      }
      const b = await h.call("GET", paths[0]!, await h.mint("owner-b", "owner", { org: B, ws: "ws-b" }));
      expect(b.body.rows).toEqual([{ sessionId: "private-b" }]);
    });

    it("still refuse everyone else, another workspace, and what relaygate can't vouch for", async () => {
      const h = setup();
      const owner = await h.mint("owner", "owner");
      expect(await statuses(h, await h.mint("member", "member"))).toEqual([403]);
      expect(await statuses(h, owner, "?workspace=ws-b")).toEqual([403]);
      // Nothing known there: its sessions may just not be adopted yet.
      expect(await statuses(h, await h.mint("member", "member", { ws: "ws-empty" }))).toEqual([403]);
      h.store.holdSession("held", "ws-a", new Set(["uploader"]));
      expect(await statuses(h, owner)).toEqual([403]);
      const other = setup();
      // No recorded workspace: it may be in this one.
      const again = await other.mint("owner", "owner");
      expect(await statuses(other, again)).toEqual([200]);
      other.claim("unplaced", "uploader");
      expect(await statuses(other, again)).toEqual([403]);
      expect(await statuses(other, again)).toEqual([403]);
      other.store["db"].prepare("INSERT INTO session_claims (session_id, workspace_id) VALUES ('unplaced', 'ws-b')").run();
      expect(await statuses(other, again)).toEqual([200]);
      other.claim("uploaded since", "uploader");
      expect(await statuses(other, again)).toEqual([403]);
    });

    it("don't go through each session", async () => {
      const h = setup();
      const token = await h.mint("owner", "owner");
      const all = vi.spyOn(h.store, "sessionIds");
      const read = vi.spyOn(h.store, "session");
      expect(await statuses(h, token)).toEqual([200]);
      expect(all).not.toHaveBeenCalled();
      expect(read).not.toHaveBeenCalled();
      expect(h.store.recentAudit(50).filter((r: any) => ["session.cross_view", "session.aggregate"].includes(r.action)).map((r: any) => r.reason))
        .toEqual(expect.arrayContaining(["all_sessions_readable:organization_owner", "sessionAggregates:organization_owner"]));
    });
  });

  it("is told apart in the audit log and in explain", async () => {
    const h = harness();
    await h.open(await h.mint("owner", "owner"), "private-a");
    await h.open(await h.mint("uploader", "member"), "private-a");
    const reasons = h.store.recentAudit(50).filter((r: any) => r.action === "session.read").map((r: any) => r.reason).sort();
    expect(reasons).toEqual(["organization_owner", "read"]);
    const ask = (role: "owner" | "admin", workspaceId: string) => explain(h.policy, h.store, {
      as: { control: { userId: "owner", orgId: A, role, workspaceId } }, op: "r", resource: { kind: "session", id: "private-a" } }).decision;
    expect([ask("owner", "ws-a"), ask("admin", "ws-a"), ask("owner", "ws-a2")]).toEqual(["allow", "deny", "deny"]);
  });
});
