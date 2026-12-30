import { Hono } from "hono";
import { describe, expect, it, vi } from "vitest";
import { createApp } from "../src/app.js";
import { RuleClassifier } from "../src/classifier.js";
import { ControlAuth } from "../src/control.js";
import { parsePolicy } from "../src/policy.js";
import { sha256, Store } from "../src/store.js";
import { UPSTREAM_ASSERTION_HEADER, verifyUpstreamAssertion } from "../src/upstream-assertion.js";
import { ASSERTION_PRIVATE_KEY, ASSERTION_PUBLIC_KEY } from "./assertion-fixture.js";

const ADMIN = "admin-token-0123456789abcdef";
const SERVICE = "rth_st_read_svc";
const SERVICE_WS2 = "rth_st_read_svc2";
/** More tokens, each for the workspace named. */
const SERVICE_SPARE = "rth_st_read_spare";
const SERVICES: Record<string, string> = { [SERVICE]: "ws-1", [SERVICE_SPARE]: "ws-1", [SERVICE_WS2]: "ws-2" };
const ENROLL = "enroll-local-0000000000000000";
const WHO: Record<string, { sub: string; workspace: string }> = {
  sh_at_mallory: { sub: "u-mallory", workspace: "ws-1" },
  sh_at_victim: { sub: "u-victim", workspace: "ws-1" },
  sh_at_mallory_ws2: { sub: "u-mallory", workspace: "ws-2" },
  sh_at_victim_ws2: { sub: "u-victim", workspace: "ws-2" },
  sh_at_mallory_ws3: { sub: "u-mallory", workspace: "ws-3" },
  rth_at_robot_own: { sub: "u-robot", workspace: "ws-own" },
  sessions_fallback: { sub: "svc", workspace: "ws-fb" },
};
type Stored = { users: string[]; turns?: boolean; events?: "floor" | "down" | "partial" | "lag" | "canonical" | "unknown"; buffered?: string; workspace?: string };

/** `listStatus` values for a list page whose connection drops, and for one whose body is cut short. */
const RESET = 599;
const BROKEN = 299;

/** A read API that answers as relayhistory-pipeline's does (src/session-read-api/app.ts) for the two reads used. */
function harness(opts: { mint?: boolean; mintStatus?: (nth: number) => boolean; mintWorkspace?: string; canonicalAbsent?: boolean; canonicalFenced?: boolean; fallback?: string; turnsOff?: boolean; turnsReason?: string; mode?: string; admins?: boolean; hang?: boolean; hangScoped?: boolean; nextCursor?: () => string | null; listStatus?: () => number; floorOn?: boolean; delayMs?: number; list?: any[]; timeoutMs?: number; token?: string | string[] | null; readerTakesDevices?: boolean; off?: boolean; policyUsers?: string[]; rules?: unknown[]; workspaceHeader?: string; onRead?: (h: { store: Store }) => void } = {}) {
  const sessions = new Map<string, Stored>();
  const reads: Request[] = [];
  const uploads: string[] = [];
  /** Tokens the read API stopped accepting, and tokens it never answers. */
  const revoked = new Set<string>();
  const hung = new Set<string>();
  const introspected: string[] = [];
  let controlDown = false;
  let down = false;
  const store = new Store(":memory:");
  const read = new Hono();
  /** Tokens relaygate had the read API issue, and what it asked for. */
  const issued: Record<string, string> = {};
  const mints: any[] = [];
  read.use("*", async (c, next) => {
    if (c.req.path === "/internal/v1/session-read/service-tokens") {
      const body = await c.req.json();
      mints.push({ ...body, authorization: c.req.header("authorization") });
      if (opts.mintStatus?.(mints.length)) return c.json({ error: { code: "token_store_unavailable" } }, 503);
      const token = `rth_st_read_issued${mints.length}`;
      issued[token] = opts.mintWorkspace ?? body.workspaceId;
      return c.json({ id: "t", token, orgId: body.orgId, workspaceId: issued[token] }, 201);
    }
    reads.push(c.req.raw.clone());
    if (opts.hang) await new Promise((_, no) => c.req.raw.signal.addEventListener("abort", () => no(new Error("aborted"))));
    if (opts.delayMs) await new Promise((r) => setTimeout(r, opts.delayMs));
    if (down) return c.json({ error: { code: "backend_unavailable" } }, 503);
    const token = (c.req.header("authorization") ?? "").replace("Bearer ", "");
    if (hung.has(token)) await new Promise(() => {});
    const ws = revoked.has(token) ? undefined : issued[token] ? issued[token] : SERVICES[token] ? SERVICES[token] : opts.readerTakesDevices === false ? undefined : WHO[token]?.workspace;
    if (!ws) return c.json({ error: { code: "invalid_token" } }, 401);
    c.header("x-relayhistory-workspace-id", opts.workspaceHeader ?? ws);
    const asked = c.req.query("workspace");
    if (asked === undefined) return c.json({ error: { code: "unsupported_by_backend", reason: "org_scope" } }, 501);
    if (asked !== ws) return c.json({ error: { code: "forbidden" } }, 403);
    if (opts.hangScoped) await new Promise((_, no) => c.req.raw.signal.addEventListener("abort", () => no(new Error("aborted"))));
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
    if (opts.canonicalFenced) return c.json({ error: { code: "not_found" } }, 404);
    if (opts.canonicalAbsent) return c.json({ error: { code: "not_found", reason: "session_source_missing" } }, 404);
    if (s?.events === "floor") return c.json(no("history_floor"), 501);
    if (s?.events === "partial") return c.json(no("session_partial"), 501);
    if (s?.events === "lag") return c.json({ events: [], nextCursor: null });
    if (s?.events === "unknown" || ((!s || s.buffered) && opts.floorOn)) return c.json(no("history_floor_unknown_session"), 501);
    if (s?.buffered) return c.json({ events: [], nextCursor: null });
    if (s?.events === "down") return c.json({ error: { code: "backend_unavailable" } }, 503);
    if (s?.events === "canonical") return c.json(no("events_canonical_bounds"), 501);
    const all = (s?.users ?? []).map((userId) => ({ userId, content: "secret" }));
    if (c.req.query("order") === "desc") all.reverse();
    const limit = Number(c.req.query("limit") ?? 200);
    return c.json({ events: all.slice(0, limit), nextCursor: all.length > limit ? "more" : null });
  });
  read.get("/v1/sessions/:id/metadata", (c) => {
    const s = at(c.req.param("id"), c.req.query("workspace"));
    if (opts.turnsOff) return c.json(no("turns_not_configured"), 501);
    if (!s) return c.json(no("turns_no_pointers"), 501);
    if (s.buffered) { // owner-only buffered: served to its owner alone (app.ts sessionTurns)
      const who = WHO[(c.req.header("authorization") ?? "").replace("Bearer ", "")]?.sub;
      return who === s.buffered ? c.json({ sessionOwner: "me" }, 200, { "x-relayhistory-buffered": "1" }) : c.json(no("turns_no_pointers"), 501);
    }
    if (opts.turnsReason) return c.json(no(opts.turnsReason), 501);
    return s.turns ? c.json({ sessionOwner: "someone" }) : c.json({ error: { code: "not_found" } }, 404);
  });
  read.get("/v1/digest/daily", (c) => c.json({ digest: [] }));
  read.get("/v1/sessions", (c) => {
    const status = opts.listStatus?.() ?? 200;
    if (status === BROKEN) return c.body('{"sessions": [', 200);
    return c.json({ sessions: opts.list ?? [...sessions].map(([sessionId, s]) => ({ sessionId, source: "claude", userIds: s.users })), nextCursor: opts.nextCursor?.() ?? null }, status as 200, status === 429 ? { "retry-after": "1" } : {});
  });
  const ingest = new Hono();
  let ingestStatus = 200;
  ingest.post("*", (c) => {
    uploads.push(c.req.path);
    return c.json({ ok: ingestStatus === 200 }, ingestStatus as 200);
  });
  const control = new Hono();
  control.post("/introspect", async (c) => {
    const { token } = await c.req.json();
    introspected.push(token);
    if (controlDown) return c.json({}, 503);
    const who = WHO[token];
    return c.json(who ? { active: true, principal_type: "desktop-user", org: "org-1", role: "member", scopes: ["rth:sync", "rth:read"], ...who } : { active: false });
  });
  const hosts: Record<string, Hono> = { "control.test": control, "read.test": read, "ingest.test": ingest };
  const fetchFn = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = new Request(input, init);
    // A Request's own copy of the signal can be garbage-collected before it fires, so the caller's is watched here.
    const aborted = new Promise<never>((_, no) => init?.signal?.addEventListener("abort", () => no(init.signal!.reason)));
    const res = await Promise.race([hosts[new URL(req.url).host]!.fetch(req), aborted]);
    if (res.status === RESET) throw new TypeError("fetch failed");
    return res;
  }) as typeof fetch;
  let users = opts.policyUsers ?? ["u-mallory", "u-victim"];
  const policy = () =>
    parsePolicy({
      groups: [{ gid: 11, name: "local" }, { gid: 20, name: "guests" }],
      enrollmentKeys: [{ id: "local", gid: 11, sha256: sha256(ENROLL) }],
      sessionDefaults: [{ gid: 11, mode: opts.mode ?? "600" }],
      controlPrincipals: opts.rules ?? [{ match: { userIds: users }, gid: 11 }],
      ...(opts.admins ? { sessionAccessAdmins: { gids: [11] }, sessionAggregates: { gids: [11] } } : {}),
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
      token: opts.fallback,
      claimCheck: opts.off ? "off" : { timeoutMs: opts.timeoutMs, mint: opts.mint ? { secret: "internal", audience: "https://history.test" } : undefined, tokens: opts.token === null ? [] : [opts.token ?? SERVICE].flat() },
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
    adopt: (dryRun = false, more: Record<string, unknown> = {}) => call("POST", `/admin/v1/sessions/adopt${dryRun ? "?dryRun=1" : ""}`, ADMIN, { readToken: SERVICE, orgId: "org-1", workspaceId: "ws-1", ...more }),
    revoked, hung, introspected, issued, mints,
    controlDown: () => { controlDown = true; },
    readDown: () => { down = true; },
    ingestRefuses: () => { ingestStatus = 403; },
    setPolicyUsers: (u: string[]) => { users = u; },
    ownerName: (id: string) => {
      const row = store.session(id);
      return ["ctl:u-mallory", "ctl:u-victim", "robot"].find((name) => row && store.agentByName(name)?.id === row.owner);
    },
  };
}


const reasons = (h: { store: Store }) => h.store.auditSince(0, 1000).map((r) => r.reason);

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
    ["turns only", { users: [], turns: true }],
    ["a session with nothing to show yet", { users: [] }],
    ["history older than the search floor", { users: ["u-mallory"], events: "floor" }],
    ["a partly indexed session", { users: ["u-mallory"], events: "partial" }],
    ["a session the canonical read refuses", { users: ["u-mallory"], events: "canonical" }],
  ])("waits for %s, saying an operator may have to adopt it", async (_name, stored) => {
    const h = harness();
    h.sessions.set("s", stored);
    const res = await h.batch("sh_at_mallory", "s");
    expect(res.status).toBe(503);
    expect(res.body.detail).toContain("adopt");
    expect(h.uploads).toEqual([]);
    expect(h.store.session("s")).toBeUndefined();
    expect(reasons(h)).toContain("session_exists_unproven");
  });

  it("is refused when several people's events are there, however many are the caller's first", async () => {
    const h = harness();
    h.sessions.set("few", { users: ["u-mallory", "u-victim"] });
    h.sessions.set("many", { users: [...Array(50).fill("u-mallory"), ...Array(30).fill("u-victim")] });
    h.sessions.set("mine", { users: Array(120).fill("u-mallory") });
    expect((await h.batch("sh_at_mallory", "few")).status).toBe(403);
    expect((await h.batch("sh_at_mallory", "many")).status).toBe(403);
    expect((await h.batch("sh_at_mallory", "mine")).status).toBe(200);
    expect(reasons(h)).toContain("session_exists_unowned");
  });

  it("takes only an answer about the session as proof that it is new", async () => {
    const floor = harness({ floorOn: true });
    expect((await floor.batch("sh_at_mallory", "new-1")).status).toBe(200);
    // Events know this one under another form of its id; the turns read knows it as it is.
    floor.sessions.set("flow:run:1", { users: [], turns: true, events: "unknown" });
    expect((await floor.batch("sh_at_mallory", "flow:run:1")).status).toBe(503);
    const floorOnly = harness({ floorOn: true, turnsOff: true });
    expect((await floorOnly.batch("sh_at_mallory", "new-1")).status).toBe(503);
    const off = harness({ turnsOff: true });
    off.sessions.set("theirs", { users: ["u-victim"], events: "lag" });
    for (const id of ["theirs", "new-1"]) expect((await off.batch("sh_at_mallory", id)).status, id).toBe(503);
  });

  it("gives up on one slow or hung read API within its deadline, and stops at the first session that isn't clear", async () => {
    for (const opts of [{ hang: true }, { hangScoped: true }]) {
      const hung = harness({ ...opts, timeoutMs: 50 });
      const t = Date.now();
      expect((await hung.batch("sh_at_mallory", ...Array.from({ length: 200 }, (_, i) => `n-${i}`))).status).toBe(503);
      expect(Date.now() - t).toBeLessThan(1000);
    }
    const h = harness();
    h.sessions.set("n-0", { users: ["u-victim"] });
    expect((await h.batch("sh_at_mallory", ...Array.from({ length: 400 }, (_, i) => `n-${i}`))).status).toBe(403);
    expect(h.reads.length).toBeLessThan(100);
    expect((await h.batch("sh_at_mallory", ...Array.from({ length: 501 }, (_, i) => `x-${i}`))).status).toBe(400);
  });

  it("lets parallel first uploads of one new session all through", async () => {
    const h = harness({ delayMs: 2 });
    const all = await Promise.all(Array.from({ length: 8 }, () => h.batch("sh_at_mallory", "p")));
    expect(all.map((x) => x.status)).toEqual(Array(8).fill(200));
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

  describe("a read API that opens sessions from their canonical objects", () => {
    // It answers events for a session with no live source 404 not_found session_source_missing.
    it("takes no live source and no turns pointers as a new session for a device upload", async () => {
      const h = harness({ readerTakesDevices: false, canonicalAbsent: true });
      expect((await h.batch("sh_at_mallory", "new-1")).status).toBe(200);
      expect(h.store.session("new-1")?.owner).toBeDefined();
      // A name in the shepherd format is an ordinary session to a device.
      expect((await h.batch("sh_at_mallory", "chatgpt-" + "a".repeat(64))).status).toBe(200);
    });

    it("does not take no live source alone as new: the turns read has to say the session isn't there", async () => {
      const h = harness({ readerTakesDevices: false, canonicalAbsent: true });
      h.sessions.set("known", { users: ["u-alice"], turns: true });
      h.sessions.set("shown-nothing", { users: [] });
      expect((await h.batch("sh_at_mallory", "known")).status).toBe(503);
      expect((await h.batch("sh_at_mallory", "shown-nothing")).status).toBe(503);
      expect(h.store.session("known")).toBeUndefined();
      expect(h.store.session("shown-nothing")).toBeUndefined();
      expect(h.uploads).toEqual([]);
    });

    it("waits where the turns read is off or refuses for another reason", async () => {
      expect((await harness({ readerTakesDevices: false, canonicalAbsent: true, turnsOff: true }).batch("sh_at_mallory", "new-1")).status).toBe(503);
      const h = harness({ readerTakesDevices: false, canonicalAbsent: true, turnsReason: "turns_unknown" });
      h.sessions.set("s", { users: [] });
      expect((await h.batch("sh_at_mallory", "s")).status).toBe(503);
    });

    it("waits on a 404 without the reason, which is what a fenced session answers", async () => {
      const h = harness({ readerTakesDevices: false, canonicalFenced: true });
      expect((await h.batch("sh_at_mallory", "new-1")).status).toBe(503);
      expect(h.store.session("new-1")).toBeUndefined();
    });

    it("waits when the answer names another workspace than the one asked for", async () => {
      const h = harness({ token: null, canonicalAbsent: true, workspaceHeader: "ws-9" });
      expect((await h.batch("sh_at_mallory", "new-1")).status).toBe(503);
    });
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

  it.each([["in order", [SERVICE, SERVICE_WS2]], ["reversed", [SERVICE_WS2, SERVICE]]])("looks each upload up with its own workspace's token (%s)", async (_, token) => {
    const h = harness({ readerTakesDevices: false, token });
    h.sessions.set("theirs", { users: ["u-victim"], workspace: "ws-2" });
    expect((await h.batch("sh_at_mallory", "new-1")).status).toBe(200);
    expect((await h.batch("sh_at_mallory_ws2", "new-2")).status).toBe(200);
    expect((await h.batch("sh_at_mallory_ws2", "theirs")).status).toBe(403);
    expect((await h.batch("sh_at_victim_ws2", "theirs")).status).toBe(200);
    expect(h.store.claimedWorkspaces("new-1")).toEqual(["ws-1"]);
    expect(h.store.claimedWorkspaces("new-2")).toEqual(["ws-2"]);
    // No token reads ws-3, and the read API doesn't take the caller's own.
    expect((await h.batch("sh_at_mallory_ws3", "new-3")).status).toBe(503);
  });

  describe("with tokens relaygate issues itself", () => {
    const fresh = (more = {}) => harness({ readerTakesDevices: false, token: null, mint: true, ...more });

    it("checks a workspace nobody set anything up for, each with its own token, asked for once", async () => {
      const h = fresh();
      h.sessions.set("theirs", { users: ["u-victim"], workspace: "ws-3" });
      expect((await Promise.all(["a", "b", "c"].map((id) => h.batch("sh_at_mallory_ws3", id)))).map((r) => r.status)).toEqual([200, 200, 200]);
      expect((await h.batch("sh_at_mallory_ws3", "theirs")).status).toBe(403);
      expect((await h.batch("sh_at_mallory_ws2", "new-2")).status).toBe(200);
      expect(h.mints).toEqual(["ws-3", "ws-2"].map((workspaceId) => ({
        authorization: "Bearer internal", orgId: "org-1", workspaceId, userId: "relaygate-claim-check", label: "relaygate-claim-check", audience: "https://history.test", scopes: ["rth:read"], expiresInDays: 1,
      })));
      for (const read of h.reads) {
        const token = read.headers.get("authorization")!.replace("Bearer ", "");
        expect(h.issued[token]).toBe(new URL(read.url).searchParams.get("workspace"));
      }
    });

    it("isn't held up by a dead or hung listed token", async () => {
      const h = fresh({ token: ["rth_st_read_revoked", SERVICE], timeoutMs: 1500 });
      h.hung.add(SERVICE);
      expect((await h.batch("sh_at_mallory_ws3", "new-3")).status).toBe(200);
      expect((await h.batch("sh_at_mallory", "new-1")).status).toBe(200);
    });

    it("waits when the read API issues nothing, for another workspace or not at all, and asks again next time", async () => {
      const wrong = fresh({ mintWorkspace: "ws-1" });
      expect((await wrong.batch("sh_at_mallory_ws3", "new-3")).status).toBe(503);
      expect(wrong.uploads).toEqual([]);
      const h = fresh({ mintStatus: (n: number) => n === 1 });
      expect((await h.batch("sh_at_mallory_ws3", "new-3")).status).toBe(503);
      expect((await h.batch("sh_at_mallory_ws3", "new-3")).status).toBe(200);
      expect(h.mints).toHaveLength(2);
    });

    it("replaces a revoked token once, and calls it an outage when the new one is refused too", async () => {
      const h = fresh();
      expect((await h.batch("sh_at_mallory_ws3", "one")).status).toBe(200);
      h.revoked.add("rth_st_read_issued1");
      expect((await h.batch("sh_at_mallory_ws3", "two", "three")).status).toBe(200);
      expect(h.mints).toHaveLength(2);
      h.revoked.add("rth_st_read_issued2").add("rth_st_read_issued3");
      expect((await h.batch("sh_at_mallory_ws3", "four")).status).toBe(503);
      expect(h.mints).toHaveLength(3);
    });

    it("renews a token well before it ends", async () => {
      const h = fresh();
      const now = vi.spyOn(Date, "now");
      try {
        expect((await h.batch("sh_at_mallory_ws3", "one")).status).toBe(200);
        const start = Date.now();
        now.mockReturnValue(start + 13 * 3_600_000);
        expect((await h.batch("sh_at_mallory_ws3", "two")).status).toBe(200);
      } finally {
        now.mockRestore();
      }
      expect(h.mints).toHaveLength(2);
    });
  });

  it("with one of several tokens dead, refuses only the workspaces no other token reads", async () => {
    const h = harness({ token: [SERVICE, "rth_st_read_revoked"] });
    expect((await h.batch("sh_at_mallory", "new-1")).status).toBe(200);
    expect((await h.batch("sh_at_mallory_ws2", "new-2")).status).toBe(503);
  });

  it.each([["first", [SERVICE, SERVICE_WS2]], ["last", [SERVICE_WS2, SERVICE]]])("doesn't wait for a token that never answers when another reads the workspace (hung %s)", async (_, token) => {
    const h = harness({ readerTakesDevices: false, token, timeoutMs: 1500 });
    h.hung.add(SERVICE);
    h.sessions.set("theirs", { users: ["u-victim"], workspace: "ws-2" });
    const started = performance.now();
    expect((await h.batch("sh_at_mallory_ws2", "new-2")).status).toBe(200);
    expect((await h.batch("sh_at_mallory_ws2", "theirs")).status).toBe(403);
    expect(performance.now() - started).toBeLessThan(1000);
    // It may be this workspace's own, so here it is an outage.
    expect((await h.batch("sh_at_mallory", "new-1")).status).toBe(503);
  });

  it("never takes a hung token for one that reads another workspace", async () => {
    const h = harness({ token: [SERVICE, SERVICE_WS2], timeoutMs: 50 });
    h.hung.add(SERVICE_WS2);
    // The read API would take the caller's own credential here.
    expect((await h.batch("sh_at_mallory_ws2", "new-2")).status).toBe(503);
    expect(h.uploads).toEqual([]);
  });

  it("moves on to another token for the workspace when the one in use is revoked, and logs its position only", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const h = harness({ readerTakesDevices: false, token: [SERVICE_WS2, SERVICE, SERVICE_SPARE] });
      const bearer = (r: Request) => r.headers.get("authorization");
      h.sessions.set("theirs", { users: ["u-victim"] });
      expect((await h.batch("sh_at_mallory", "new-1")).status).toBe(200);
      const inUse = bearer(h.reads.at(-1)!)!.replace("Bearer ", "");
      const spare = inUse === SERVICE ? SERVICE_SPARE : SERVICE;
      h.revoked.add(inUse);
      expect((await h.batch("sh_at_mallory", "new-2", "new-3", "new-4")).status).toBe(200);
      expect(bearer(h.reads.at(-1)!)).toBe(`Bearer ${spare}`);
      // The revoked one is forgotten, so later uploads don't try it first.
      const before = h.reads.length;
      expect((await h.batch("sh_at_mallory", "theirs")).status).toBe(403);
      expect(h.reads.slice(before).map(bearer)).not.toContain(`Bearer ${inUse}`);
      const lines = () => log.mock.calls.map((args) => String(args[0])).filter((line) => line.includes("SESSIONS_CLAIM_CHECK_TOKEN"));
      const position = [SERVICE_WS2, SERVICE, SERVICE_SPARE].indexOf(inUse) + 1;
      expect(lines().map((line) => JSON.parse(line))).toEqual([{ msg: "SESSIONS_CLAIM_CHECK_TOKEN not accepted", token: position, status: 401 }]);
      // With both gone it is an outage, for this workspace only.
      h.revoked.add(spare);
      expect((await h.batch("sh_at_mallory", "new-5")).status).toBe(503);
      expect((await h.batch("sh_at_mallory", "new-6")).status).toBe(503);
      expect((await h.batch("sh_at_mallory_ws2", "new-7")).status).toBe(200);
      expect(lines().length).toBe(2);
      expect(JSON.stringify(log.mock.calls)).not.toContain("rth_st_read_");
      // And it recovers without a restart.
      h.revoked.clear();
      expect((await h.batch("sh_at_mallory", "new-5")).status).toBe(200);
    } finally {
      log.mockRestore();
    }
  });

  it("logs the position of a token that can't even be sent", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const h = harness({ readerTakesDevices: false, token: [SERVICE, "rth_st_read_bad\ntoken"] });
      expect((await h.batch("sh_at_mallory_ws2", "new-2")).status).toBe(503);
      expect(log.mock.calls.map((args) => String(args[0])).join()).toContain('"token":2,"status":"no answer"');
      expect(JSON.stringify(log.mock.calls)).not.toContain("rth_st_read_");
    } finally {
      log.mockRestore();
    }
  });

  describe("by an rg_ caller whose credential the read API doesn't take", () => {
    const robot = async (opts: Parameters<typeof harness>[0]) => {
      const h = harness({ readerTakesDevices: false, ...opts });
      const rg = String((await h.call("POST", "/v1/register", ENROLL, { name: "robot" })).body.token);
      const turns = (credential: string, id: string) => h.call("POST", `/sessions/v1/sessions/${id}/turns`, credential, { turns: [{ content: "x" }] }, { "x-relaygate-token": rg });
      return { h, turns };
    };

    it.each([["in order", [SERVICE, SERVICE_WS2]], ["reversed", [SERVICE_WS2, SERVICE]]])("is checked in its device token's workspace (tokens %s)", async (_, token) => {
      const { h, turns } = await robot({ token });
      h.sessions.set("theirs-1", { users: ["u-victim"], workspace: "ws-1" });
      h.sessions.set("theirs-2", { users: ["u-victim"], workspace: "ws-2" });
      expect((await turns("sh_at_mallory", "theirs-1")).status).toBe(403);
      expect((await turns("sh_at_mallory_ws2", "theirs-2")).status).toBe(403);
      expect((await turns("sh_at_mallory", "new-1")).status).toBe(200);
      expect((await turns("sh_at_mallory_ws2", "new-2")).status).toBe(200);
      expect(h.store.claimedWorkspaces("new-1")).toEqual(["ws-1"]);
      expect(h.store.claimedWorkspaces("new-2")).toEqual(["ws-2"]);
      expect((await turns("sh_at_mallory_ws3", "new-3")).status).toBe(503);
    });

    it("is refused where the only token reads another workspace than its device token's", async () => {
      const { h, turns } = await robot({});
      h.sessions.set("theirs", { users: ["u-victim"], workspace: "ws-2" });
      expect((await turns("sh_at_mallory_ws2", "theirs")).status).toBe(503);
      expect(h.uploads).toEqual([]);
    });

    it("waits while relay-control can't name the workspace", async () => {
      const { h, turns } = await robot({});
      h.controlDown();
      expect((await turns("sh_at_mallory", "new-1")).status).toBe(503);
      expect(h.store.session("new-1")).toBeUndefined();
    });

    it("waits when nothing names the workspace and the tokens don't all read one", async () => {
      expect((await (await robot({ token: [SERVICE, SERVICE_WS2] })).turns("junk", "new-1")).status).toBe(503);
      expect((await (await robot({ token: [SERVICE, "rth_st_read_revoked"] })).turns("junk", "new-1")).status).toBe(503);
      const same = await robot({ token: [SERVICE, SERVICE_SPARE] });
      expect((await same.turns("junk", "new-1")).status).toBe(200);
      expect(same.h.store.claimedWorkspaces("new-1")).toEqual(["ws-1"]);
    });

    it("never has a launch or hosted credential introspected, which would redeem it", async () => {
      const { h, turns } = await robot({ token: [SERVICE, SERVICE_WS2] });
      expect((await turns("sh_lt_launch", "new-1")).status).toBe(503);
      expect((await turns("sh_ht_hosted", "new-1")).status).toBe(503);
      expect(h.introspected).toEqual([]);
    });
  });

  it("asks relay-control nothing about an rg_ caller whose credential the read API takes", async () => {
    const h = harness({ token: [SERVICE, SERVICE_WS2] });
    const rg = String((await h.call("POST", "/v1/register", ENROLL, { name: "robot" })).body.token);
    expect((await h.call("POST", "/sessions/v1/sessions/new-1/turns", "sh_at_mallory_ws2", { turns: [{ content: "x" }] }, { "x-relaygate-token": rg })).status).toBe(200);
    expect(h.store.claimedWorkspaces("new-1")).toEqual(["ws-2"]);
    expect(h.introspected).toEqual([]);
  });

  it("uses the caller's credential when there is no service token", async () => {
    const h = harness({ token: null });
    h.sessions.set("theirs", { users: ["u-victim"] });
    expect((await h.batch("sh_at_mallory", "new-1")).status).toBe(200);
    expect((await h.batch("sh_at_mallory", "theirs")).status).toBe(403);
  });

  it.each([["sh_at_mallory", "ws-2", "sh_at_mallory_ws2"], ["sh_at_mallory_ws2", "ws-3", "sh_at_mallory_ws3"]])(
    "counts only in the workspace it was checked in: claimed with %s, the id's session in %s stays its uploader's", async (claim, workspace, reader) => {
      const h = harness();
      h.sessions.set("theirs", { users: ["u-victim"], workspace });
      expect((await h.batch(claim, "theirs")).status).toBe(200);
      for (const path of [`/sessions/v1/sessions/theirs/events?workspace=${workspace}`, "/sessions/v1/sessions/theirs/events", `/sessions/v1/events?session=theirs&workspace=${workspace}`]) {
        expect((await h.call("GET", path, reader)).status, path).toBe(404);
      }
      expect((await h.call("GET", `/sessions/v1/sessions?workspace=${workspace}`, reader)).body.sessions).toEqual([]);
      expect((await h.call("GET", "/sessions/v1/sessions/theirs/access", reader)).status).toBe(403);
      // Nor can the claim be widened to it.
      expect((await h.batch(reader, "theirs")).status).toBe(403);
      expect((await h.call("GET", `/sessions/v1/sessions/theirs/events?workspace=${workspace}`, reader)).status).toBe(404);
    });

  it("follows its owner to another workspace once the id is clear there", async () => {
    const h = harness();
    expect((await h.batch("sh_at_mallory", "mine")).status).toBe(200);
    expect((await h.call("GET", "/sessions/v1/sessions/mine/events?workspace=ws-2", "sh_at_mallory_ws2")).status).toBe(404);
    expect((await h.batch("sh_at_mallory_ws2", "mine")).status).toBe(200);
    expect(h.store.claimedWorkspaces("mine").sort()).toEqual(["ws-1", "ws-2"]);
    for (const [who, ws] of [["sh_at_mallory", "ws-1"], ["sh_at_mallory_ws2", "ws-2"]] as const) {
      expect((await h.call("GET", `/sessions/v1/sessions/mine/events?workspace=${ws}`, who)).status).toBe(200);
    }
  });

  it("reads a session in the one workspace it was claimed in when the request names none", async () => {
    const h = harness();
    const rg = String((await h.call("POST", "/v1/register", ENROLL, { name: "robot" })).body.token);
    const headers = { "x-relaygate-token": rg };
    expect((await h.call("POST", "/sessions/v1/sessions/mine/turns", "rth_at_robot_own", { turns: [{ content: "x" }] }, headers)).status).toBe(200);
    expect((await h.call("GET", "/sessions/v1/sessions/mine/events", "rth_at_robot_own", undefined, headers)).status).toBe(200);
    expect(new URL(h.reads.at(-1)!.url).searchParams.get("workspace")).toBe("ws-own");
    h.store.claimSessions(["mine"], h.store.agentByName("robot")!.id, 11, { workspace: "ws-2", scoped: true });
    expect((await h.call("GET", "/sessions/v1/sessions/mine/events", "rth_at_robot_own", undefined, headers)).status).toBe(404);
  });

  it("doesn't take whole-workspace views away from people whose sessions are in several workspaces", async () => {
    const h = harness({ admins: true });
    await h.batch("sh_at_mallory", "one");
    await h.batch("sh_at_mallory_ws2", "two");
    expect((await h.call("GET", "/sessions/v1/digest/daily?workspace=ws-1", "sh_at_mallory")).status).toBe(200);
  });

  it("can't be bound to another workspace's directory, by an access admin either", async () => {
    const h = harness({ admins: true });
    h.sessions.set("theirs", { users: ["u-victim"], turns: true, workspace: "ws-2" });
    await h.batch("sh_at_mallory", "theirs");
    const res = await h.call("PATCH", "/sessions/v1/sessions/theirs/access", "sh_at_mallory_ws2", { mode: "600", workspaceId: "ws-2", expectedDirectoryVersion: 1 });
    expect(res.status).toBe(400);
    expect(res.body.detail).toBe("directory group is not in this session workspace");
    expect(h.store.sessionWorkspace("theirs")).toBeUndefined();
  });

  it("leaves sessions owned from before the check as they were", async () => {
    const h = harness();
    await h.batch("sh_at_mallory", "warm-up");
    h.store.claimSessions(["old"], h.store.agentByName("ctl:u-mallory")!.id, 11);
    const before = h.reads.length;
    expect((await h.batch("sh_at_mallory_ws2", "old")).status).toBe(200);
    expect(h.reads.length).toBe(before);
    expect(h.store.claimedWorkspaces("old")).toEqual([]);
    expect((await h.call("GET", "/sessions/v1/sessions/old/events?workspace=ws-1", "sh_at_mallory")).status).toBe(200);
  });

  it("treats a dead service token as an outage", async () => {
    const dead = harness({ token: "rth_st_read_revoked" });
    expect((await dead.batch("sh_at_mallory", "new-1")).status).toBe(503);
  });

  it.each<[string, Parameters<typeof harness>[0], string, number]>([
    ["its own credential for another workspace", { token: null, fallback: "sessions_fallback" }, "rth_at_robot_own", 200],
    ["a junk credential", { token: null, fallback: "sessions_fallback" }, "junk", 503],
    ["a junk credential and a service token elsewhere", { fallback: "sessions_fallback" }, "junk", 200],
  ])("an rg_ caller can't claim with %s and read through SESSIONS_TOKEN", async (_name, opts, credential, claimed) => {
    const h = harness(opts);
    h.sessions.set("theirs", { users: ["u-victim"], workspace: "ws-fb" });
    const rg = String((await h.call("POST", "/v1/register", ENROLL, { name: "robot" })).body.token);
    expect((await h.call("POST", "/sessions/v1/sessions/theirs/turns", credential, { turns: [{ content: "x" }] }, { "x-relaygate-token": rg })).status).toBe(claimed);
    for (const query of ["?workspace=ws-fb", ""]) {
      const res = await h.call("GET", `/sessions/v1/sessions/theirs/events${query}`, rg);
      expect(res.status, query).not.toBe(200);
      expect(JSON.stringify(res.body)).not.toContain("secret");
    }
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

  it.each(["600", "660"])("has one winner when two people upload one new id at once (mode %s)", async (mode) => {
    const h = harness({ delayMs: 5, mode });
    const [a, b] = await Promise.all([h.batch("sh_at_victim", "x"), h.batch("sh_at_mallory", "x")]);
    expect([a.status, b.status].sort()).toEqual(mode === "600" ? [200, 403] : [200, 200]);
    expect(h.uploads.length).toBe(mode === "600" ? 1 : 2);
  });

  it.each([["ws-1", 403], ["ws-2", 403]] as const)("is refused when someone else claims the id in %s while it is being checked", async (workspace, status) => {
    let raced = false;
    const h = harness({
      onRead: ({ store }) => {
        if (raced) return;
        raced = true;
        store.claimSessions(["x"], store.ensureControlAgent("u-victim", 11).id, 11, { userId: "u-victim", workspace, scoped: true });
      },
    });
    expect((await h.batch("sh_at_mallory", "x")).status).toBe(status);
    expect(h.uploads).toEqual([]);
    expect(h.store.claimedWorkspaces("x")).toEqual([workspace]);
  });

  it("never opens a workspace to its owner through someone else's upload there", async () => {
    const h = harness({ mode: "660" });
    h.sessions.set("x", { users: ["u-victim"], workspace: "ws-2" });
    expect((await h.batch("sh_at_mallory", "x")).status).toBe(200);
    expect((await h.batch("sh_at_victim_ws2", "x")).status).toBe(403);
    expect(h.store.claimedWorkspaces("x")).toEqual(["ws-1"]);
    expect((await h.call("GET", "/sessions/v1/sessions/x/events?workspace=ws-2", "sh_at_mallory_ws2")).status).toBe(404);
  });

  it("holds an rg_ caller to the workspace its credential reads, asking for that once", async () => {
    const h = harness({ token: null, fallback: "sessions_fallback" });
    h.sessions.set("x", { users: ["u-victim"], workspace: "ws-fb" });
    const rg = String((await h.call("POST", "/v1/register", ENROLL, { name: "robot" })).body.token);
    const turns = (credential: string, headers: Record<string, string> = {}) => h.call("POST", "/sessions/v1/sessions/x/turns", credential, { turns: [{ content: "x" }] }, headers);
    expect((await turns("rth_at_robot_own", { "x-relaygate-token": rg })).status).toBe(200);
    const before = h.reads.length;
    expect((await turns("rth_at_robot_own", { "x-relaygate-token": rg })).status).toBe(200);
    expect(h.reads.length).toBe(before);
    expect((await turns(rg)).status).toBe(403);
    expect(h.uploads.length).toBe(2);
  });

  it("waits when it can't tell where an rg_ caller's upload to a scoped session lands", async () => {
    const h = harness({ token: null });
    const rg = String((await h.call("POST", "/v1/register", ENROLL, { name: "robot" })).body.token);
    h.store.claimSessions(["x"], h.store.agentByName("robot")!.id, 11, { workspace: "ws-own", scoped: true });
    expect((await h.call("POST", "/sessions/v1/sessions/x/turns", "junk", { turns: [{ content: "x" }] }, { "x-relaygate-token": rg })).status).toBe(503);
  });

  it("lists a scoped session only from a page of its workspace", async () => {
    for (const [workspaceHeader, seen] of [["ws-1", 1], ["ws-9", 0]] as const) {
      const h = harness({ workspaceHeader });
      h.sessions.set("x", { users: ["u-victim"] });
      h.store.claimSessions(["x"], h.store.ensureControlAgent("u-victim", 11).id, 11, { workspace: "ws-1", scoped: true });
      expect((await h.call("GET", "/sessions/v1/sessions?workspace=ws-1", "sh_at_victim")).body.sessions).toHaveLength(seen);
    }
  });

  it("keeps a scoped session readable where its owner uploads to it after the check is turned off", async () => {
    const h = harness({ off: true });
    await h.batch("sh_at_mallory", "everywhere");
    expect(h.store.claimedWorkspaces("everywhere")).toEqual([]);
    h.store.claimSessions(["x"], h.store.agentByName("ctl:u-mallory")!.id, 11, { workspace: "ws-1", scoped: true });
    expect((await h.batch("sh_at_mallory_ws2", "x")).status).toBe(200);
    expect((await h.call("GET", "/sessions/v1/sessions/x/events?workspace=ws-2", "sh_at_mallory_ws2")).status).toBe(200);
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
    const open = harness();
    expect((await open.select("sh_at_mallory", "new-1")).status).toBe(200);
    expect(open.store.session("new-1")).toBeUndefined();
    expect(open.reads).toEqual([]);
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
    expect(h.store.heldSession("theirs")).toEqual({ userId: "u-victim", several: false });
    expect(h.store.heldSession("nobodys")).toEqual({ userId: null, several: false });
    expect(h.store.heldSession("shared")).toEqual({ userId: null, several: true });
    expect(h.store.heldSession("shared", "ws-2")).toBeUndefined();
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

  it.each([false, true])("one id listed under two sources is nobody's to take, in either order (reversed: %s)", async (reversed) => {
    const list = [{ sessionId: "dup", source: "claude", userIds: ["u-victim"] }, { sessionId: "dup", source: "codex", userIds: ["u-mallory"] }];
    const h = harness({ policyUsers: ["u-other"], list: reversed ? [...list].reverse() : list });
    h.sessions.set("dup", { users: ["u-victim", "u-mallory"] });
    await h.adopt();
    expect(h.store.heldSession("dup")).toEqual({ userId: null, several: true });
    h.setPolicyUsers(["u-mallory", "u-victim"]);
    expect((await h.batch("sh_at_mallory", "dup")).status).toBe(403);
    // Nor does a later run pick one of them.
    expect((await h.adopt()).body.adopted).toEqual([]);
  });

  it("is never adopted for one uploader while it is held for another", async () => {
    const list = [{ sessionId: "dup", source: "claude", userIds: ["u-victim"] }, { sessionId: "dup", source: "codex", userIds: ["u-mallory"] }];
    const h = harness({ policyUsers: ["u-mallory"], list });
    expect((await h.adopt()).body.adopted).toEqual([]);
    expect(h.store.heldSession("dup")?.several).toBe(true);
  });

  it("still get the lookup, which a hold only helps where the read API can't show the uploader", async () => {
    const h = harness({ policyUsers: ["u-mallory"] });
    h.sessions.set("turns", { users: ["u-victim"], turns: true, events: "lag" });
    h.sessions.set("grown", { users: ["u-victim"] });
    await h.adopt();
    h.sessions.set("grown", { users: ["u-victim", "u-other"] });
    h.setPolicyUsers(["u-mallory", "u-victim"]);
    expect((await h.batch("sh_at_victim", "turns")).status).toBe(200);
    expect((await h.batch("sh_at_victim", "grown")).status).toBe(403);
  });

  it("with no known uploader go to whoever the events show, and wait for anyone else", async () => {
    const h = harness({ list: [{ sessionId: "mine", source: "claude", userIds: [] }, { sessionId: "bare", source: "claude", userIds: [] }] });
    h.sessions.set("mine", { users: ["u-victim"] });
    await h.adopt();
    expect((await h.batch("sh_at_mallory", "mine")).status).toBe(403);
    expect((await h.batch("sh_at_victim", "mine")).status).toBe(200);
    expect(h.store.heldSession("mine")).toBeUndefined();
    // The list named it, so "new" from the lookup doesn't free it.
    expect((await h.batch("sh_at_victim", "bare")).status).toBe(503);
  });

  it("are held in the workspace that was listed only", async () => {
    const h = harness({ policyUsers: ["u-other"], list: [{ sessionId: "x", source: "claude", userIds: ["u-mallory"] }] });
    await h.adopt();
    h.setPolicyUsers(["u-mallory", "u-victim"]);
    h.sessions.set("x", { users: [], turns: true, workspace: "ws-2" });
    expect((await h.batch("sh_at_mallory_ws2", "x")).status).toBe(503);
    expect(h.store.session("x")).toBeUndefined();
  });

  it("include every session with several uploaders, until a full listing shows one", async () => {
    const list: any[] = [
      { sessionId: "x", source: "claude", userIds: ["u-mallory"] },
      { sessionId: "x", source: "codex", userIds: ["u-victim"] },
      { sessionId: "y", source: "claude", userIds: ["u-mallory", "u-victim"] },
    ];
    const h = harness({ list });
    expect((await h.adopt(true)).body.severalUploaders).toEqual(["x", "y"]);
    const run = await h.adopt();
    expect(run.body).toMatchObject({ adopted: [], severalUploaders: ["x", "y"] });
    for (const id of ["x", "y"]) expect((await h.batch("sh_at_mallory", id)).status).toBe(403);
    list.splice(0, 3, { sessionId: "y", source: "claude", userIds: ["u-victim"] });
    expect((await h.adopt()).body.adopted).toEqual([{ sessionId: "y", owner: "ctl:u-victim", gid: 11 }]);
  });

  it("a run that fails partway adopts nothing, and partial runs add to each other's uploaders", async () => {
    const list: any[] = [{ sessionId: "x", source: "claude", userIds: ["u-a"] }];
    let cursor: string | null = "c2";
    let status = 200;
    const h = harness({ policyUsers: ["u-other"], list, nextCursor: () => cursor, listStatus: () => { const now = status; if (failNext) status = 503; return now; } });
    let failNext = true;
    expect((await h.adopt()).body).toMatchObject({ error: "session list answered 503", adopted: [], unmatched: [] });
    expect(h.store.heldSession("x")).toBeUndefined();
    failNext = false;
    status = 200;
    await h.adopt(false, { maxPages: 1 });
    list[0].userIds = ["u-b"];
    await h.adopt(false, { maxPages: 1 });
    expect(h.store.heldSession("x")).toEqual({ userId: null, several: true });
    await h.adopt(false, { maxPages: 1 });
    expect(h.store.heldSession("x")).toEqual({ userId: null, several: true });
    cursor = null;
    await h.adopt();
    expect(h.store.heldSession("x")).toEqual({ userId: "u-b", several: false });
  });

  it("retries a page the read API fails once or twice", async () => {
    const answers = [503, 503, 200];
    const h = harness({ listStatus: () => answers.shift()! });
    h.sessions.set("x", { users: ["u-victim"] });
    expect((await h.adopt()).body.adopted).toHaveLength(1);
    const jti = h.reads.map((r) => r.headers.get(UPSTREAM_ASSERTION_HEADER));
    expect(new Set(jti).size).toBe(3);
  });

  it.each([["a dropped connection", RESET], ["a body cut short", BROKEN]])("retries after %s, and adopts nothing if it lasts", async (_, bad) => {
    const answers = [bad, bad, 200];
    const h = harness({ listStatus: () => answers.shift()! });
    h.sessions.set("x", { users: ["u-victim"] });
    const once = (await h.adopt()).body;
    expect(once.adopted).toHaveLength(1);
    expect(once.error).toBeUndefined();
    const lasting = harness({ listStatus: () => bad });
    lasting.sessions.set("x", { users: ["u-victim"] });
    expect((await lasting.adopt()).body).toMatchObject({ error: expect.stringContaining("session list failed"), adopted: [] });
    expect(lasting.reads).toHaveLength(3);
  });

  it("waits as long as a 429 asks, and tries a refusal only once", async () => {
    const answers = [429, 200];
    const h = harness({ listStatus: () => answers.shift()! });
    h.sessions.set("x", { users: ["u-victim"] });
    const started = performance.now();
    expect((await h.adopt()).body.adopted).toHaveLength(1);
    expect(performance.now() - started).toBeGreaterThan(950);
    for (const status of [400, 501]) {
      const refused = harness({ listStatus: () => status });
      expect((await refused.adopt()).body.error).toBe(`session list answered ${status}`);
      expect(refused.reads).toHaveLength(1);
    }
  });

  it("places a known guest's sessions only by a rule that names guest, and uses no other role", async () => {
    const list = ["u-guest", "u-admin", "u-new"].map((u) => ({ sessionId: `of-${u}`, source: "claude", userIds: [u] }));
    const guestRule = { match: { roles: ["guest"] }, gid: 20 };
    const adopt = async (rules: unknown[]) => {
      const h = harness({ list, rules });
      h.store.rememberControlRole("u-guest", "org-1", "guest", 1);
      h.store.rememberControlRole("u-admin", "org-1", "admin", 1);
      h.store.rememberControlRole("u-new", "org-2", "guest", 1);
      const { adopted, unmatched } = (await h.adopt()).body;
      return { gids: Object.fromEntries(adopted.map((a: any) => [a.sessionId, a.gid])), held: unmatched.map((u: any) => u.userId) };
    };
    expect(await adopt([guestRule, { match: { roles: ["admin"] }, gid: 20 }, { match: {}, gid: 11 }])).toEqual({ gids: { "of-u-guest": 20, "of-u-admin": 11, "of-u-new": 11 }, held: [] });
    expect(await adopt([{ match: {}, gid: 11 }])).toEqual({ gids: { "of-u-admin": 11, "of-u-new": 11 }, held: ["u-guest"] });
    expect(await adopt([guestRule, { match: { roles: ["member"] }, gid: 11 }])).toEqual({ gids: { "of-u-guest": 20 }, held: ["u-admin", "u-new"] });
  });

  it("lets other requests in while it places a long list", async () => {
    const h = harness({ list: Array.from({ length: 1000 }, (_, i) => ({ sessionId: `s-${i}`, source: "claude", userIds: ["u-victim"] })) });
    let turns = 0;
    let done = false;
    const other = (async () => { while (!done) { await new Promise((r) => setImmediate(r)); if (h.store.session("s-0") && !h.store.session("s-999")) turns++; } })();
    expect((await h.adopt()).body.adopted).toHaveLength(1000);
    done = true;
    await other;
    expect(turns).toBeGreaterThan(5);
  });

  it("with the lookup off, are held in every workspace", async () => {
    const h = harness({ off: true, policyUsers: ["u-other"], list: [{ sessionId: "x", source: "claude", userIds: ["u-victim"] }] });
    await h.adopt();
    h.setPolicyUsers(["u-mallory"]);
    expect((await h.batch("sh_at_mallory_ws2", "x")).status).toBe(403);
    expect(h.store.auditSince(0, 1000).some((r) => r.reason === "session_held")).toBe(true);
  });

  it("adopts a person's session in a second workspace too, and reports an id that is someone else's elsewhere", async () => {
    const h = harness({ list: [{ sessionId: "mine", source: "claude", userIds: ["u-mallory"] }, { sessionId: "clash", source: "claude", userIds: ["u-victim"] }] });
    expect((await h.batch("sh_at_mallory_ws2", "mine", "clash")).status).toBe(200);
    for (const dry of [true, false]) {
      expect((await h.adopt(dry)).body).toMatchObject({ adopted: [{ sessionId: "mine" }], ownedElsewhere: [{ sessionId: "clash", userId: "u-victim" }], alreadyOwned: 0 });
    }
    expect(h.store.claimedWorkspaces("mine").sort()).toEqual(["ws-1", "ws-2"]);
    expect(h.store.claimedWorkspaces("clash")).toEqual(["ws-2"]);
    expect((await h.adopt()).body).toMatchObject({ adopted: [], alreadyOwned: 1 });
  });

  it("records the workspace an adopted session was listed in", async () => {
    const h = harness();
    h.sessions.set("theirs", { users: ["u-victim"] });
    await h.adopt();
    expect(h.store.claimedWorkspaces("theirs")).toEqual(["ws-1"]);
  });

  it("a hold made while an upload is being decided still wins, in its own workspace", () => {
    const store = new Store(":memory:");
    const a = store.ensureControlAgent("u-a", 11);
    store.holdSession("s", "ws-1", new Set(["u-b"]));
    expect(store.claimSessions(["s", "t"], a.id, 11, { userId: "u-a" })).toEqual({ claimed: false, taken: ["s"] });
    expect(store.session("t")).toBeUndefined();
    store.holdSession("s", "ws-1", new Set(["u-a"]));
    store.holdSession("s", "ws-2", new Set(["u-c"]));
    expect(store.heldSession("s", "ws-1")).toEqual({ userId: "u-a", several: false });
    expect(store.heldSession("s")).toEqual({ userId: null, several: true });
    // A claim that counts everywhere has every workspace's hold against it; one in ws-1 only that one.
    expect(store.claimSessions(["s"], a.id, 11, { userId: "u-a", workspace: "ws-1" }).claimed).toBe(false);
    expect(store.claimSessions(["s"], a.id, 11, { userId: "u-a", workspace: "ws-1", scoped: true }).claimed).toBe(true);
    expect(store.heldSession("s")).toEqual({ userId: "u-c", several: false });
    expect(store.claimSessions(["s"], a.id, 11, { userId: "u-a", workspace: "ws-2", scoped: true }).claimed).toBe(false);
    store.claimSessions(["t"], a.id, 11);
  });
});
