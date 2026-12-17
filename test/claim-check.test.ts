import { Hono } from "hono";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { RuleClassifier } from "../src/classifier.js";
import { ControlAuth } from "../src/control.js";
import { parsePolicy } from "../src/policy.js";
import { sha256, Store } from "../src/store.js";
import { UPSTREAM_ASSERTION_HEADER, verifyUpstreamAssertion } from "../src/upstream-assertion.js";
import { ASSERTION_PRIVATE_KEY, ASSERTION_PUBLIC_KEY } from "./assertion-fixture.js";

const ADMIN = "admin-token-0123456789abcdef";
const SERVICE = "rth_st_read_svc";
const ENROLL = "enroll-local-0000000000000000";
const WHO: Record<string, { sub: string; workspace: string }> = {
  sh_at_mallory: { sub: "u-mallory", workspace: "ws-1" },
  sh_at_victim: { sub: "u-victim", workspace: "ws-1" },
  sh_at_mallory_ws2: { sub: "u-mallory", workspace: "ws-2" },
};
type Stored = { users: string[]; turns?: boolean; events?: "floor" | "down" | "more"; workspace?: string };

/** A read API that answers as relayhistory-pipeline's does (src/session-read-api/app.ts) for the two reads used. */
function harness(opts: { token?: string | null; readerTakesDevices?: boolean; off?: boolean; policyUsers?: string[]; workspaceHeader?: string; onRead?: (h: { store: Store }) => void } = {}) {
  const sessions = new Map<string, Stored>();
  const reads: Request[] = [];
  const uploads: string[] = [];
  let down = false;
  const store = new Store(":memory:");
  const read = new Hono();
  read.use("*", async (c, next) => {
    reads.push(c.req.raw.clone());
    if (down) return c.json({ error: { code: "backend_unavailable" } }, 503);
    const token = (c.req.header("authorization") ?? "").replace("Bearer ", "");
    const ws = token === SERVICE ? "ws-1" : opts.readerTakesDevices === false ? undefined : WHO[token]?.workspace;
    if (!ws) return c.json({ error: { code: "invalid_token" } }, 401);
    c.header("x-relayhistory-workspace-id", opts.workspaceHeader ?? ws);
    const asked = c.req.query("workspace");
    if (asked === undefined) return c.json({ error: { code: "unsupported_by_backend", reason: "org_scope" } }, 501);
    if (asked !== ws) return c.json({ error: { code: "forbidden" } }, 403);
    opts.onRead?.({ store });
    await next();
  });
  const at = (id: string, ws: string | undefined) => {
    const s = sessions.get(id);
    return s && (s.workspace ?? "ws-1") === ws ? s : undefined;
  };
  const no = (reason: string) => ({ error: { code: "unsupported_by_backend", reason } });
  read.get("/v1/sessions/:id/events", (c) => {
    const s = at(c.req.param("id"), c.req.query("workspace"));
    if (s?.events === "floor") return c.json(no("history_floor"), 501);
    if (s?.events === "down") return c.json({ error: { code: "backend_unavailable" } }, 503);
    return c.json({ events: (s?.users ?? []).map((userId) => ({ userId, content: "secret" })), nextCursor: null });
  });
  read.get("/v1/sessions/:id/metadata", (c) => {
    const s = at(c.req.param("id"), c.req.query("workspace"));
    if (!s) return c.json(no("turns_no_pointers"), 501);
    return s.turns ? c.json({ sessionOwner: "someone" }) : c.json({ error: { code: "not_found" } }, 404);
  });
  read.get("/v1/sessions", (c) =>
    c.json({ sessions: [...sessions].map(([sessionId, s]) => ({ sessionId, source: "claude", userIds: s.users })), nextCursor: null }));
  const ingest = new Hono();
  let ingestStatus = 200;
  ingest.post("*", (c) => {
    uploads.push(c.req.path);
    return c.json({ ok: ingestStatus === 200 }, ingestStatus as 200);
  });
  const control = new Hono();
  control.post("/introspect", async (c) => {
    const who = WHO[(await c.req.json()).token];
    return c.json(who ? { active: true, principal_type: "desktop-user", org: "org-1", role: "member", scopes: ["rth:sync", "rth:read"], ...who } : { active: false });
  });
  const hosts: Record<string, Hono> = { "control.test": control, "read.test": read, "ingest.test": ingest };
  const fetchFn = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = new Request(input, init);
    return hosts[new URL(req.url).host]!.fetch(req);
  }) as typeof fetch;
  let users = opts.policyUsers ?? ["u-mallory", "u-victim"];
  const policy = () =>
    parsePolicy({
      groups: [{ gid: 11, name: "local" }],
      enrollmentKeys: [{ id: "local", gid: 11, sha256: sha256(ENROLL) }],
      sessionDefaults: [{ gid: 11, mode: "600" }],
      controlPrincipals: [{ match: { userIds: users }, gid: 11 }],
    });
  const app = createApp({
    store,
    policy,
    classifier: () => new RuleClassifier([]),
    adminToken: ADMIN,
    control: new ControlAuth({ introspectUrl: "http://control.test/introspect", introspectSecret: "s", audience: "https://history.test", fetch: fetchFn }, store),
    sessions: {
      uploadUrl: "http://ingest.test",
      readUrl: "http://read.test",
      assertion: { key: ASSERTION_PRIVATE_KEY, kid: "k1" },
      claimCheck: opts.off ? "off" : { token: opts.token === null ? undefined : (opts.token ?? SERVICE) },
      fetch: fetchFn,
    },
  });
  const call = async (method: string, path: string, token: string, body?: unknown, headers: Record<string, string> = {}) => {
    const res = await app.request(path, {
      method,
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json", ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    return { status: res.status, body: text ? JSON.parse(text) : undefined };
  };
  const batch = (token: string, ...ids: string[]) =>
    call("POST", "/sessions/v1/delivery/batches", token, { batch: { records: ids.map((session_id) => ({ session_id, source: "claude", kind: "session_event", operation: "upsert" })) } });
  return {
    store, sessions, reads, uploads, call, batch,
    select: (token: string, id: string) => call("POST", "/sessions/v1/delivery/sessions/selection", token, { sessions: [{ source: "claude", session_id: id }], enabled: true }),
    adopt: (dryRun = false) => call("POST", `/admin/v1/sessions/adopt${dryRun ? "?dryRun=1" : ""}`, ADMIN, { readToken: SERVICE, orgId: "org-1", workspaceId: "ws-1" }),
    readDown: () => { down = true; },
    ingestRefuses: () => { ingestStatus = 403; },
    setPolicyUsers: (u: string[]) => { users = u; },
    ownerName: (id: string) => {
      const row = store.session(id);
      return ["ctl:u-mallory", "ctl:u-victim", "robot"].find((name) => row && store.agentByName(name)?.id === row.owner);
    },
  };
}

describe("the first claim of a session", () => {
  it("is given for an id the read API has nothing under, and is not asked about again", async () => {
    const h = harness();
    expect((await h.batch("sh_at_mallory", "new-1", "new-2")).status).toBe(200);
    expect(h.ownerName("new-1")).toBe("ctl:u-mallory");
    expect(h.ownerName("new-2")).toBe("ctl:u-mallory");
    const before = h.reads.length;
    expect((await h.batch("sh_at_mallory", "new-1")).status).toBe(200);
    expect(h.reads.length).toBe(before);
  });

  it("is refused on every upload route when another uploader's session is there", async () => {
    const h = harness();
    h.sessions.set("theirs", { users: ["u-victim"] });
    expect((await h.batch("sh_at_mallory", "fine", "theirs")).status).toBe(403);
    expect((await h.call("POST", "/sessions/v1/ingest", "sh_at_mallory", { records: [{ sessionId: "theirs" }] })).status).toBe(403);
    expect((await h.call("POST", "/sessions/v1/sessions/theirs/turns", "sh_at_mallory", { turns: [{ content: "x" }] })).status).toBe(403);
    expect(h.uploads).toEqual([]);
    expect(h.store.session("theirs")).toBeUndefined();
    expect(h.store.session("fine")).toBeUndefined();
    expect((await h.call("GET", "/sessions/v1/sessions/theirs/events", "sh_at_mallory")).status).toBe(404);
    // Its real uploader still can.
    expect((await h.batch("sh_at_victim", "theirs")).status).toBe(200);
    expect(h.ownerName("theirs")).toBe("ctl:u-victim");
  });

  it.each<[string, Stored]>([
    ["events from several people, the caller among them", { users: ["u-mallory", "u-victim"] }],
    ["turns only", { users: [], turns: true }],
    ["a session with nothing to show yet", { users: [] }],
    ["history older than the search floor", { users: ["u-mallory"], events: "floor" }],
  ])("is refused for %s", async (_name, stored) => {
    const h = harness();
    h.sessions.set("s", stored);
    expect((await h.batch("sh_at_mallory", "s")).status).toBe(403);
    expect(h.store.session("s")).toBeUndefined();
  });

  it("waits when the read API can't answer", async () => {
    const h = harness();
    h.sessions.set("s", { users: [], events: "down" });
    expect((await h.batch("sh_at_mallory", "s")).status).toBe(503);
    h.readDown();
    expect((await h.batch("sh_at_mallory", "new-1")).status).toBe(503);
    expect(h.uploads).toEqual([]);
    expect(h.store.session("s")).toBeUndefined();
    expect(h.store.session("new-1")).toBeUndefined();
  });

  it("waits when the read API names another workspace than the one asked for", async () => {
    const h = harness({ token: null, workspaceHeader: "ws-9" });
    expect((await h.batch("sh_at_mallory", "new-1")).status).toBe(503);
  });

  it("uses the service token where the read API takes no device tokens, and waits without one", async () => {
    const withToken = harness({ readerTakesDevices: false });
    withToken.sessions.set("theirs", { users: ["u-victim"] });
    expect((await withToken.batch("sh_at_mallory", "new-1")).status).toBe(200);
    expect((await withToken.batch("sh_at_mallory", "theirs")).status).toBe(403);
    // The service token reads ws-1 only, so it can't clear an upload into ws-2.
    expect((await withToken.batch("sh_at_mallory_ws2", "new-2")).status).toBe(503);
    const without = harness({ readerTakesDevices: false, token: null });
    expect((await without.batch("sh_at_mallory", "new-1")).status).toBe(503);
  });

  it("uses the caller's credential when there is no service token", async () => {
    const h = harness({ token: null });
    h.sessions.set("theirs", { users: ["u-victim"] });
    expect((await h.batch("sh_at_mallory", "new-1")).status).toBe(200);
    expect((await h.batch("sh_at_mallory", "theirs")).status).toBe(403);
  });

  it("can't be taken through a second workspace, and a dead service token is an outage", async () => {
    const h = harness();
    h.sessions.set("theirs", { users: ["u-victim"] });
    expect((await h.batch("sh_at_mallory_ws2", "theirs")).status).toBe(403);
    expect((await h.batch("sh_at_mallory_ws2", "new-1")).status).toBe(200);
    const dead = harness({ token: "rth_st_read_revoked" });
    expect((await dead.batch("sh_at_mallory", "new-1")).status).toBe(503);
  });

  it("never gives an existing session to a caller with no relay-control user", async () => {
    const h = harness();
    h.sessions.set("theirs", { users: ["u-victim"] });
    const rg = String((await h.call("POST", "/v1/register", ENROLL, { name: "robot" })).body.token);
    const headers = { "x-relaygate-token": rg };
    const turns = (id: string) => h.call("POST", `/sessions/v1/sessions/${id}/turns`, "rth_at_robot", { turns: [{ content: "x" }] }, headers);
    expect((await turns("theirs")).status).toBe(403);
    expect((await turns("new-1")).status).toBe(200);
    expect(h.ownerName("new-1")).toBe("robot");
  });

  it("lets the caller's parallel upload through when that upload is what the check saw", async () => {
    let raced = false;
    const h = harness({
      onRead: ({ store }) => {
        if (raced) return;
        raced = true;
        h.sessions.set("mine", { users: [] });
        const me = store.agentByName("ctl:u-mallory")!;
        store.claimSessions(["mine"], me.id, 11);
      },
    });
    expect((await h.batch("sh_at_mallory", "mine")).status).toBe(200);
  });

  it("signs each lookup as a read of that one session", async () => {
    const h = harness();
    await h.batch("sh_at_mallory", "new-1");
    expect(h.reads.length).toBeGreaterThan(0);
    for (const r of h.reads) {
      const u = new URL(r.url);
      const claims = verifyUpstreamAssertion(r.headers.get(UPSTREAM_ASSERTION_HEADER)!, new Map([["k1", ASSERTION_PUBLIC_KEY]]), {
        method: "GET", path: u.pathname + u.search, credential: r.headers.get("authorization")!, audience: "session-read-api", access: "read", sessionIds: ["new-1"],
      });
      expect(claims.principal.agent_id).toBe("relaygate:session-claim");
    }
  });

  it("is never made by choosing what syncs, whatever Sessions answers", async () => {
    const h = harness();
    h.sessions.set("theirs", { users: ["u-victim"] });
    h.ingestRefuses();
    expect((await h.select("sh_at_mallory", "theirs")).status).toBe(403);
    expect(h.store.session("theirs")).toBeUndefined();
    expect((await h.call("GET", "/sessions/v1/sessions/theirs/events", "sh_at_mallory")).status).toBe(404);
    expect((await h.adopt()).body.adopted).toEqual([{ sessionId: "theirs", owner: "ctl:u-victim", gid: 11 }]);
  });
});

describe("sessions adoption can't place", () => {
  it("are held for their one uploader, or for nobody, even with the lookup off", async () => {
    const h = harness({ off: true, policyUsers: ["u-mallory"] });
    h.sessions.set("theirs", { users: ["u-victim"] });
    h.sessions.set("nobodys", { users: [] });
    h.sessions.set("shared", { users: ["u-mallory2", "u-victim"] });
    await h.adopt(true);
    expect(h.store.heldSession("theirs")).toBeUndefined();
    await h.adopt();
    expect(h.store.heldSession("theirs")).toEqual({ userId: "u-victim" });
    for (const id of ["nobodys", "shared"]) expect(h.store.heldSession(id)).toEqual({ userId: null });
    for (const id of ["theirs", "nobodys", "shared"]) {
      expect((await h.batch("sh_at_mallory", id)).status, id).toBe(403);
      expect((await h.select("sh_at_mallory", id)).status, id).toBe(403);
      expect(h.store.session(id), id).toBeUndefined();
    }
    expect(h.uploads).toEqual([]);
    // Once the policy knows the uploader, they can take their own.
    h.setPolicyUsers(["u-mallory", "u-victim"]);
    expect((await h.batch("sh_at_victim", "nobodys")).status).toBe(403);
    expect((await h.batch("sh_at_victim", "theirs")).status).toBe(200);
    expect(h.ownerName("theirs")).toBe("ctl:u-victim");
    expect(h.store.heldSession("theirs")).toBeUndefined();
  });

  it("are adopted by a later run that can place them", async () => {
    const h = harness({ policyUsers: ["u-mallory"] });
    h.sessions.set("theirs", { users: ["u-victim"] });
    await h.adopt();
    h.setPolicyUsers(["u-mallory", "u-victim"]);
    expect((await h.adopt()).body.adopted).toHaveLength(1);
    expect(h.ownerName("theirs")).toBe("ctl:u-victim");
    expect(h.store.heldSession("theirs")).toBeUndefined();
  });

  it("a hold made while an upload is being decided still wins, and never covers an owned session", () => {
    const store = new Store(":memory:");
    const a = store.ensureControlAgent("u-a", 11);
    store.holdSession("s", "u-b");
    expect(store.claimSessions(["s", "t"], a.id, 11, { userId: "u-a" })).toEqual({ claimed: false, taken: ["s"] });
    expect(store.session("t")).toBeUndefined();
    store.claimSessions(["t"], a.id, 11);
    store.holdSession("t", null);
    expect(store.heldSession("t")).toBeUndefined();
  });
});
