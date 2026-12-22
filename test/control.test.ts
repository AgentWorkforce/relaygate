import { DatabaseSync } from "node:sqlite";
import { Hono, type Context } from "hono";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ASSERTION_PRIVATE_KEY, ASSERTION_PUBLIC_KEY } from "./assertion-fixture.js";
import { createApp } from "../src/app.js";
import { RuleClassifier } from "../src/classifier.js";
import { ControlAuth, matchControlRule } from "../src/control.js";
import { parsePolicy } from "../src/policy.js";
import { routeSessionsHosts, sessionsAtRoot } from "../src/sessions.js";
import { sha256, Store } from "../src/store.js";
import { verifyUpstreamAssertion, type UpstreamAssertionConfig } from "../src/upstream-assertion.js";

const SECRET = "introspect-secret";
const AUD = "https://history.example.test";
const INTERNAL = "read-api-internal-secret";

/** The users relay-control knows, by device token. */
const DEVICES: Record<string, Record<string, unknown>> = {
  sh_at_member: { active: true, principal_type: "desktop-user", sub: "u-member", email: "dev@example.test", org: "org-1", workspace: "ws-1", role: "member", scopes: ["rth:sync", "rth:read", "cli:auth"], exp: 4_102_444_800 },
  sh_at_member2: { active: true, principal_type: "desktop-user", sub: "u-member2", org: "org-1", workspace: "ws-1", role: "member", scopes: ["cli:auth", "rth:sync"], exp: 4_102_444_800 },
  sh_at_inside: { active: true, principal_type: "desktop-user", sub: "u-inside", email: "inside@example.test", org: "org-1", workspace: "ws-1", role: "member", scopes: ["rth:sync"], exp: 4_102_444_800 },
  sh_at_otherorg: { active: true, principal_type: "desktop-user", sub: "u-x", org: "org-2", role: "owner", scopes: [] },
  sh_at_revoked: { active: false, reason: "revoked" },
  sh_lt_launch: { active: true, principal_type: "relay_launch", sub: "u-member", org: "org-1", workspace: "ws-1", scopes: ["relay:agent:enrol"], agent_name: "launched-1" },
  sh_ht_member: { active: true, principal_type: "relay_hosted", sub: "u-member", email: "dev@example.test", org: "org-1", workspace: "ws-1", role: "member", scopes: ["relay:hosted:enrol"], agent_name: "cursor-cloud-0123456789", client: "cursor-cloud" },
  sh_lt_noscope: { active: true, principal_type: "relay_launch", sub: "u-member", org: "org-1", workspace: "ws-1", scopes: [], agent_name: "launched-2" },
};

function policy() {
  return parsePolicy({
    groups: [
      { gid: 11, name: "local" },
      { gid: 22, name: "pit" },
      { gid: 33, name: "admins" },
    ],
    enrollmentKeys: [{ id: "local", gid: 11, sha256: sha256("enroll-local-0000000000000000") }],
    sessionDefaults: [
      { gid: 11, mode: "660", acl: [{ gid: 22, perm: "r" }, { gid: 33, perm: "r" }] },
      { gid: 22, mode: "660", acl: [{ gid: 11, perm: "w" }, { gid: 33, perm: "r" }] },
    ],
    controlPrincipals: [
      { match: { orgIds: ["org-1"], roles: ["owner", "admin"] }, gid: 33 },
      { match: { orgIds: ["org-1"], emails: ["inside@example.test"] }, gid: 22 },
      { match: { orgIds: ["org-1"], userIds: ["u-inside"] }, gid: 22 },
      { match: { orgIds: ["org-1"] }, gid: 11 },
    ],
    sessionAggregates: { gids: [33] },
    sessionAccessAdmins: { gids: [33] },
    reservedNamePrefixes: ["control-"],
    // Spawn targets: launching onto an inside node is a cross-group write (classified); the inside group owns it.
    streamDefaults: [{ prefix: "node:", gid: 22, mode: "660", acl: [{ gid: 11, perm: "w" }] }],
  });
}

function harness(opts: { mintReply?: Record<string, unknown>; controlDown?: boolean; internalSecret?: string; serviceToken?: string; assertion?: UpstreamAssertionConfig; shareFetch?: typeof fetch; garbled?: boolean; ceilingOnAdmins?: boolean; policy?: ReturnType<typeof parsePolicy>; store?: Store } = {}) {
  const introspections: Array<Record<string, unknown>> = [];
  const control = new Hono();
  control.post("/internal/v1/auth/introspect", async (c) => {
    if (opts.controlDown) return c.json({ error: "down" }, 503);
    if (opts.garbled) return c.body("not json", 200);
    if (c.req.header("authorization") !== `Bearer ${SECRET}`) return c.json({ error: "unauthorized" }, 401);
    const body = await c.req.json();
    introspections.push(body);
    return c.json(DEVICES[body.token] ?? { active: false, reason: "unknown" });
  });

  const calls: Array<{ method: string; path: string; auth: string; headers: Headers; body?: string }> = [];
  const sessions = new Hono();
  sessions.use("*", async (c, next) => {
    calls.push({
      method: c.req.method,
      path: c.req.path + new URL(c.req.url).search,
      auth: c.req.header("authorization") ?? "",
      headers: c.req.raw.headers,
      body: c.req.method === "GET" || c.req.method === "HEAD" ? undefined : await c.req.raw.clone().text(),
    });
    await next();
  });
  let minted = 0;
  const mintBodies: Array<Record<string, unknown>> = [];
  const mintRead = async (c: Context) => {
    if (c.req.header("authorization") !== `Bearer ${INTERNAL}`) return c.json({ error: "unauthorized" }, 401);
    const b = await c.req.json();
    mintBodies.push(b);
    // The read API's strict mint schema: it refuses what it doesn't know, and its reply never carries a role.
    if ("reader_kind" in b || ("role" in b && !["owner", "admin", "member"].includes(b.role))) return c.json({ error: { code: "bad_request" } }, 400);
    const n = ++minted;
    return c.json({
      ...opts.mintReply,
      userId: b.userId,
      orgId: b.orgId,
      workspaceId: b.workspaceId,
      sessionId: `read-session-${n}`,
      accessToken: `rth_at_read_${b.userId}_${n}`,
      refreshToken: `rth_rt_read_${b.userId}_${n}`,
      accessTokenExpiresAt: new Date(Date.now() + 300_000).toISOString(),
    });
  };
  sessions.post("/internal/v1/session-read/sessions", mintRead);
  sessions.post("/internal/v1/session-read/sessions/refresh", mintRead);
  sessions.post("/internal/v1/session-read/revoke", async (c) =>
    c.req.header("authorization") === `Bearer ${INTERNAL}` ? c.json({ revoked: 1 }) : c.json({ error: "unauthorized" }, 401),
  );
  sessions.post("/v1/auth/token/revoke", (c) => c.json({ revoked: true }));
  sessions.post("/v1/delivery/batches", (c) => c.json({ protocolVersion: 1, receiptId: "rhr_1" }));
  sessions.get("/v1/sessions/:id/events", (c) => c.json({ sessionId: c.req.param("id"), events: [] }, 200, { "x-relayhistory-workspace-id": "ws-1", "access-control-allow-origin": "https://app.example.test" }));
  sessions.get("/v1/sessions/:id/share-transcript", (c) => c.json({ sessionId: c.req.param("id"), source: c.req.query("source"), eligible: true, events: [] }, 200, { "x-relayhistory-workspace-id": "ws-1" }));
  sessions.get("/v1/sessions/users", (c) => c.json({ users: [{ userId: "u-member" }] }));
  sessions.get("/v1/relayfacts", (c) => c.json({ topics: ["handoff"] }));
  sessions.get("/v1/relayfacts/:topic", (c) => c.json({ topic: c.req.param("topic"), facts: [] }));
  sessions.get("/v1/coordination/overlaps", (c) => c.json({ overlaps: [] }));
  sessions.get("/v1/coordination/advisories", (c) => c.json({ advisories: [] }));
  sessions.post("/v1/coordination/advisories/:advisoryId/ack", (c) => c.json({ advisoryId: c.req.param("advisoryId"), acknowledged: true }));
  sessions.on("OPTIONS", "*", (c) => c.body(null, 204, { "access-control-allow-origin": "https://app.example.test", "access-control-allow-headers": "authorization" }));

  const toFetch = (app: Hono) => (async (input: RequestInfo | URL, init?: RequestInit) => app.fetch(new Request(input, init))) as typeof fetch;
  const sessionsFetch = toFetch(sessions);
  const fetchSessions = (async (input: RequestInfo | URL, init?: RequestInit) =>
    opts.shareFetch && new URL(input instanceof Request ? input.url : input.toString()).pathname.endsWith("/share-transcript")
      ? opts.shareFetch(input, init)
      : sessionsFetch(input, init)) as typeof fetch;
  const store = opts.store ?? new Store(":memory:");
  const pol = opts.policy ? opts.policy : opts.ceilingOnAdmins ? parsePolicy({ ...policy(), ceilings: [{ gid: 33, never: [22] }] }) : policy();
  const controlAuth = new ControlAuth({ introspectUrl: "http://control.test/internal/v1/auth/introspect", introspectSecret: SECRET, audience: AUD, fetch: toFetch(control) }, store);
  let revocations = 0;
  const app = createApp({
    store,
    onTokensRevoked: () => { revocations++; },
    policy: () => pol,
    classifier: () => new RuleClassifier([]),
    control: controlAuth,
    sessions: { claimCheck: "off", uploadUrl: "http://ingest.test", readUrl: "http://read.test", fetch: fetchSessions, token: opts.serviceToken, assertion: opts.assertion, internalSecret: opts.internalSecret, corsOrigins: ["https://app.example.test"] },
  });
  const call = async (method: string, path: string, token?: string, body?: unknown, headers: Record<string, string> = {}) => {
    const res = await app.request(path, {
      method,
      headers: { ...(body === undefined ? {} : { "content-type": "application/json" }), ...(token ? { authorization: `Bearer ${token}` } : {}), ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let parsed: any = text;
    try {
      parsed = JSON.parse(text);
    } catch {
      /* not JSON */
    }
    return { status: res.status, body: parsed, headers: res.headers };
  };
  const batch = (session_id: string) => ({
    protocolVersion: 1,
    batch: { schema_version: 1, origin_id: "o", batch_id: "b", records: [{ schema_version: 1, record_id: "r", kind: "session_event", source: "claude", session_id, operation: "upsert", payload: { text: "work" } }] },
  });
  const mint = (userId: string, role?: string, extra: Record<string, unknown> = {}) =>
    call("POST", "/sessions/internal/v1/session-read/sessions", INTERNAL, { userId, orgId: "org-1", workspaceId: "ws-1", role, audience: AUD, scopes: ["rth:read"], ...extra });
  return { app, store, call, batch, mint, mintBodies, introspections, calls, controlAuth, policy: pol, revocations: () => revocations };
}

describe("owner-scoped Share transcript proxy", () => {
  const path = "/sessions/v1/sessions/shared-1/share-transcript?workspace=ws-1&source=claude&limit=1";

  it("forwards a mapped Control read token without requiring a relaygate session row", async () => {
    const h = harness({ serviceToken: "fallback-must-not-be-used" });
    const owner = (await h.mint("u-member", undefined, { reader_kind: "share" })).body.accessToken;
    const before = h.calls.length;
    const result = await h.call("GET", path, owner);
    expect(result).toMatchObject({ status: 200, body: { sessionId: "shared-1", eligible: true, events: [] } });
    expect(result.headers.get("cache-control")).toBe("private, no-store");
    expect(h.calls.slice(before)).toHaveLength(1);
    expect(h.calls.at(-1)).toMatchObject({ path: "/v1/sessions/shared-1/share-transcript?workspace=ws-1&source=claude&limit=1", auth: `Bearer ${owner}` });
    expect(h.store.session("shared-1")).toBeUndefined();
  });

  it("keeps two sources with the same session ID distinct at the reader", async () => {
    const h = harness();
    const owner = (await h.mint("u-member", undefined, { reader_kind: "share" })).body.accessToken;
    const before = h.calls.length;
    const claude = await h.call("GET", path, owner);
    const cursor = await h.call("GET", path.replace("source=claude", "source=cursor"), owner);
    expect(claude.body).toMatchObject({ sessionId: "shared-1", source: "claude", eligible: true });
    expect(cursor.body).toMatchObject({ sessionId: "shared-1", source: "cursor", eligible: true });
    expect(h.calls.slice(before).map((call) => call.path)).toEqual([
      "/v1/sessions/shared-1/share-transcript?workspace=ws-1&source=claude&limit=1",
      "/v1/sessions/shared-1/share-transcript?workspace=ws-1&source=cursor&limit=1",
    ]);
  });

  it("accepts Control's single-segment IDs through the reader's 512-byte limit", async () => {
    const h = harness();
    const owner = (await h.mint("u-member", undefined, { reader_kind: "share" })).body.accessToken;
    for (const id of ["space in id", "café", "a".repeat(257), "é".repeat(256)]) {
      const result = await h.call("GET", path.replace("shared-1", encodeURIComponent(id)), owner);
      expect(result).toMatchObject({ status: 200, body: { sessionId: id, source: "claude" } });
      expect(h.calls.at(-1)?.path).toContain(`/sessions/${id}/share-transcript`);
    }
    const before = h.calls.length;
    for (const encoded of [encodeURIComponent("a".repeat(513)), encodeURIComponent("é".repeat(257)), "a%2Fb"]) {
      expect((await h.call("GET", path.replace("shared-1", encoded), owner)).status).toBeGreaterThanOrEqual(400);
    }
    expect(h.calls).toHaveLength(before);
  });

  it("signs a long Unicode session ID into the same upstream assertion scope", async () => {
    const h = harness({ assertion: { key: ASSERTION_PRIVATE_KEY, kid: "share-test" } });
    const owner = (await h.mint("u-member", undefined, { reader_kind: "share" })).body.accessToken;
    const id = "é".repeat(256);
    expect((await h.call("GET", path.replace("shared-1", encodeURIComponent(id)), owner)).status).toBe(200);
    const request = h.calls.at(-1)!;
    const signed = request.headers.get("x-relaygate-assertion");
    expect(signed).toBeTruthy();
    const claims = verifyUpstreamAssertion(signed!, new Map([["share-test", ASSERTION_PUBLIC_KEY]]), {
      method: "GET", path: `/v1/sessions/${encodeURIComponent(id)}/share-transcript?workspace=ws-1&source=claude&limit=1`, credential: `Bearer ${owner}`, audience: "session-read-api",
      access: "read", sessionIds: [id],
    });
    expect(claims.session_ids).toEqual([id]);
  });

  it("accepts only Share reader tokens and confines them to the Share route", async () => {
    const h = harness();
    const share = (await h.mint("u-member", undefined, { reader_kind: "share" })).body.accessToken;
    const browser = (await h.mint("u-member", undefined, { reader_kind: "browser" })).body.accessToken;
    const registered = await h.call("POST", "/v1/register", "sh_at_member", { name: "share-reader", recovery: "recovery-proof-0123456789" });
    const before = h.calls.length;
    expect((await h.call("GET", path, browser)).status).toBe(403);
    expect((await h.call("GET", "/sessions/v1/sessions/shared-1/events?workspace=ws-1", share)).status).toBe(403);
    expect((await h.call("GET", "/sessions/v1/sessions?workspace=ws-1", share)).status).toBe(403);
    expect((await h.call("GET", "/sessions/v1/sessions/shared-1/events?workspace=ws-1", share, undefined,
      { "x-relaygate-token": registered.body.token })).status).toBe(403);
    expect((await h.call("HEAD", path, share)).status).toBe(403);
    expect(h.calls).toHaveLength(before);
    expect((await h.call("GET", path, share)).status).toBe(200);
  });

  it("lets a Share token reach health and revoke its own refresh token", async () => {
    const h = harness();
    const minted = (await h.mint("u-member", undefined, { reader_kind: "share" })).body;
    expect((await h.call("GET", "/sessions/healthz", minted.accessToken)).status).toBe(200);
    expect((await h.call("POST", "/sessions/v1/auth/token/revoke", minted.accessToken,
      { token: minted.refreshToken })).status).toBe(200);
    expect(await h.controlAuth.identify(minted.accessToken)).toBeUndefined();
  });

  it("preserves the Share reader kind on refresh and honors readerKinds policy", async () => {
    const guarded = parsePolicy({ ...policy(), controlPrincipals: [
      { match: { orgIds: ["org-1"], kinds: ["read"], readerKinds: ["share"] }, gid: 11 },
    ] });
    const h = harness({ policy: guarded });
    const refresh = await h.call("POST", "/sessions/internal/v1/session-read/sessions/refresh", INTERNAL,
      { userId: "u-member", orgId: "org-1", workspaceId: "ws-1", scopes: ["rth:read"], reader_kind: "share" });
    expect(refresh.status).toBe(200);
    expect(h.mintBodies.at(-1)).not.toHaveProperty("reader_kind");
    expect((await h.controlAuth.identify(refresh.body.accessToken))?.readerKind).toBe("share");
    expect((await h.call("GET", path, refresh.body.accessToken)).status).toBe(200);
    const browser = (await h.mint("u-member", undefined, { reader_kind: "browser" })).body.accessToken;
    expect((await h.call("GET", path, browser)).status).toBe(403);
  });

  it("propagates cancellation to the reader at both Sessions mounts", async () => {
    for (const mount of ["root", "host"] as const) {
      let started!: () => void;
      const upstreamStarted = new Promise<void>((resolve) => { started = resolve; });
      let readerSignal: AbortSignal | undefined;
      const h = harness({ shareFetch: async (_input, init) => {
        readerSignal = init?.signal ?? undefined;
        started();
        return new Promise<Response>((_resolve, reject) => {
          readerSignal?.addEventListener("abort", () => reject(new DOMException("cancelled", "AbortError")), { once: true });
        });
      } });
      const share = (await h.mint("u-member", undefined, { reader_kind: "share" })).body.accessToken;
      const controller = new AbortController();
      const fetchApp = (req: Request) => h.app.fetch(req);
      const routed = mount === "root" ? sessionsAtRoot(fetchApp) : routeSessionsHosts(fetchApp, ["sessions.test"]);
      const pending = routed(new Request(`http://sessions.test${path.replace(/^\/sessions/, "")}`, {
        headers: { authorization: `Bearer ${share}` }, signal: controller.signal,
      }));
      await upstreamStarted;
      expect(readerSignal?.aborted).toBe(false);
      controller.abort();
      expect(readerSignal?.aborted).toBe(true);
      expect((await pending).status).toBe(502);
    }
  });

  it("refuses agents, devices, absent read credentials, other workspaces and malformed queries before upstream", async () => {
    const h = harness({ serviceToken: "fallback-must-not-be-used" });
    const owner = (await h.mint("u-member", undefined, { reader_kind: "share" })).body.accessToken;
    const registered = await h.call("POST", "/v1/register", "sh_at_member", { name: "share-agent" });
    expect(registered.status).toBe(200);
    const denied = [
      [path, undefined, {}],
      [path, "sh_at_member", {}],
      [path, owner, { "x-relaygate-token": registered.body.token }],
      [path.replace("workspace=ws-1", "workspace=ws-2"), owner, {}],
      [path + "&workspace=ws-1", owner, {}],
      [path + "&source=claude", owner, {}],
      [path + "&unknown=1", owner, {}],
      [path.replace("shared-1", "bad%2Fid"), owner, {}],
      [path.replace("source=claude", "source="), owner, {}],
    ] as const;
    const before = h.calls.length;
    for (const [url, token, headers] of denied) {
      expect((await h.call("GET", url, token, undefined, headers)).status).toBeGreaterThanOrEqual(400);
    }
    expect((await h.call("HEAD", path, owner)).status).toBe(403);
    // The Control auth layer rejects a read-only credential for POST first.
    expect((await h.call("POST", path, owner)).status).toBe(403);
    expect(h.calls).toHaveLength(before);
  });
});

describe("relay-control principals: desktop device tokens", () => {
  it("introspects a device token, maps it by policy, and forwards the token unchanged", async () => {
    const h = harness();
    const up = await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", h.batch("s-dev"));
    expect(up.status).toBe(200);
    expect(h.introspections[0]).toEqual({ token: "sh_at_member", aud: AUD });
    expect(h.calls.at(-1)).toMatchObject({ path: "/v1/delivery/batches", auth: "Bearer sh_at_member" });
    // The session belongs to the Control user, in the group its rule gave.
    const agent = h.store.agentByName("ctl:u-member")!;
    expect(h.store.session("s-dev")).toMatchObject({ owner: agent.id, gid: 11 });
    // Positive answers are cached briefly.
    await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", h.batch("s-dev"));
    expect(h.introspections).toHaveLength(1);
  });

  it("the same policy rules apply: an outside member can't write an inside session", async () => {
    const h = harness();
    expect((await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_inside", h.batch("s-pit"))).status).toBe(200);
    expect(h.store.session("s-pit")?.gid).toBe(22);
    // The outside member may write into the inside session (11:w)...
    expect((await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", h.batch("s-pit"))).status).toBe(200);
    // ...but the inside member can't write the outside member's session.
    await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", h.batch("s-out"));
    expect((await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_inside", h.batch("s-out"))).status).toBe(403);
  });

  it("refuses invalid tokens, unmatched users, and fails closed when Control can't answer", async () => {
    const h = harness();
    expect((await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_revoked", h.batch("s1"))).status).toBe(401);
    expect((await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_nobody", h.batch("s1"))).status).toBe(401);
    const unmatched = await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_otherorg", h.batch("s1"));
    expect(unmatched.status).toBe(403);
    expect(h.store.session("s1")).toBeUndefined();
    const down = harness({ controlDown: true });
    expect((await down.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", down.batch("s1"))).status).toBe(503);
  });

  it("denies a guest by default: only a rule that names the guest role takes one in", async () => {
    const h = harness();
    // The catch-all org rule takes the member, with the same request, and never the guest.
    expect((await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", h.batch("s-member"))).status).toBe(200);
    const before = h.calls.length;
    expect((await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_guest", h.batch("s-guest"))).status).toBe(403);
    const read = (await h.mint("u-guest", "guest")).body.accessToken;
    const afterMint = h.calls.length;
    expect((await h.call("GET", "/sessions/v1/sessions/s-member/events", read)).status).toBe(403);
    expect(h.calls).toHaveLength(afterMint);
    expect(h.calls.slice(before).map((call) => call.path)).toEqual(["/internal/v1/session-read/sessions"]);

    const identity = { kind: "read" as const, userId: "u-guest", email: "guest@example.test", orgId: "org-1", role: "guest" as const, scopes: ["rth:read"] };
    const rules = (match: Record<string, unknown>) => parsePolicy({ ...policy(), controlPrincipals: [{ match, gid: 11 }] });
    for (const match of [{}, { orgIds: ["org-1"] }, { userIds: ["u-guest"] }, { emails: ["guest@example.test"] }, { roles: ["member"] }]) {
      expect(matchControlRule(identity, rules(match), "person")).toBeUndefined();
    }
    expect(matchControlRule(identity, rules({ roles: ["guest"], userIds: ["u-guest"] }), "person")?.gid).toBe(11);
  });

  it("only applies on Sessions routes: a device token is no relaygate token elsewhere", async () => {
    const h = harness();
    expect((await h.call("GET", "/v1/whoami", "sh_at_member")).status).toBe(401);
  });
});

describe("relay-control principals: dashboard read tokens", () => {
  it("learns read tokens as relay-control mints them through relaygate", async () => {
    const h = harness();
    const minted = await h.mint("u-member");
    expect(minted.status).toBe(200);
    expect(h.calls.at(-1)).toMatchObject({ path: "/internal/v1/session-read/sessions", auth: `Bearer ${INTERNAL}` });
    const token = minted.body.accessToken;
    // Never the token itself at rest.
    expect(JSON.stringify(h.store.controlReadToken(sha256(token), Date.now()))).not.toContain(token);

    await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", h.batch("s-mine"));
    const read = await h.call("GET", "/sessions/v1/sessions/s-mine/events?workspace=ws-1", token);
    expect(read.status).toBe(200);
    expect(read.headers.get("x-relayhistory-workspace-id")).toBe("ws-1");
    expect(h.calls.at(-1)).toMatchObject({ auth: `Bearer ${token}` });
    // An unknown read token is refused.
    expect((await h.call("GET", "/sessions/v1/sessions/s-mine/events", "rth_at_read_forged")).status).toBe(401);
  });

  it("an outside member's read token can't read inside sessions; an admin's (role in the mint) can, and reads aggregates", async () => {
    const h = harness();
    await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_inside", h.batch("s-pit"));
    const member = (await h.mint("u-member")).body.accessToken;
    const admin = (await h.mint("u-admin", "admin")).body.accessToken;
    expect((await h.call("GET", "/sessions/v1/sessions/s-pit/events", member)).status).toBe(404);
    expect((await h.call("GET", "/sessions/v1/sessions/s-pit/events", admin)).status).toBe(200);
    expect((await h.call("GET", "/sessions/v1/sessions/users?workspace=ws-1", admin)).status).toBe(200);
    expect((await h.call("GET", "/sessions/v1/sessions/users?workspace=ws-1", member)).status).toBe(403);
  });

  it("lets a mapped librarian group manage runtime access with an agent-behalf/read credential", async () => {
    const h = harness();
    await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", h.batch("s-sensitive"));
    const member = (await h.mint("u-member")).body.accessToken;
    const admin = (await h.mint("u-admin", "admin")).body.accessToken;
    expect((await h.call("PATCH", "/sessions/v1/sessions/s-sensitive/access", member, { mode: "000" })).status).toBe(403);
    const changed = await h.call("PATCH", "/sessions/v1/sessions/s-sensitive/access", admin, {
      mode: "000",
      acl: [{ gid: 33, perm: "r" }],
      label: "restricted",
      expectedVersion: 0,
    });
    expect(changed).toMatchObject({ status: 200, body: { access: { version: 1, label: "restricted" } } });
    expect((await h.call("GET", "/sessions/v1/sessions/s-sensitive/events", member)).status).toBe(404);
    expect((await h.call("GET", "/sessions/v1/sessions/s-sensitive/events", admin)).status).toBe(200);
  });

  it("grants one Control user and every agent acting for that user, while hiding denied sessions", async () => {
    const h = harness();
    await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", h.batch("s-personal"));
    const member = (await h.mint("u-member")).body.accessToken;
    const named = (await h.mint("u-member2")).body.accessToken;
    const admin = (await h.mint("u-admin", "admin")).body.accessToken;
    const changed = await h.call("PATCH", "/sessions/v1/sessions/s-personal/access", admin, {
      mode: "000",
      acl: [],
      users: [{ userId: "u-member2", perm: "r" }],
      expectedVersion: 0,
    });
    expect(changed).toMatchObject({ status: 200, body: { access: { users: [{ userId: "u-member2", perm: "r" }] } } });
    expect((await h.call("GET", "/sessions/v1/sessions/s-personal/events", member)).status).toBe(404);
    expect((await h.call("GET", "/sessions/v1/sessions/s-personal/events", named)).status).toBe(200);

    const registered = await h.call("POST", "/v1/register", "sh_at_member2", { name: "member2-agent" });
    expect(registered.status).toBe(200);
    expect(
      (
        await h.call("GET", "/sessions/v1/sessions/s-personal/events", "rth_at_read_upstream", undefined, {
          "x-relaygate-token": registered.body.token,
        })
      ).status,
    ).toBe(200);

    // An aggregate cannot bypass one session's per-person restriction, even for an aggregate-enabled group.
    expect((await h.call("GET", "/sessions/v1/sessions/users", admin)).status).toBe(403);
    expect((await h.call("GET", "/sessions/v1/relayfacts", admin)).status).toBe(403);
  });

  it("proxies only the read API's relayfacts and coordination allowlist, including read-scoped acknowledgements", async () => {
    const h = harness();
    const token = (await h.mint("u-member")).body.accessToken;
    for (const path of [
      "/sessions/v1/relayfacts?limit=10",
      "/sessions/v1/relayfacts/handoff",
      "/sessions/v1/coordination/overlaps",
      "/sessions/v1/coordination/advisories",
    ]) {
      expect((await h.call("GET", path, token)).status, path).toBe(200);
      expect(h.calls.at(-1)).toMatchObject({ path: path.replace(/^\/sessions/, ""), auth: `Bearer ${token}` });
    }
    const ack = await h.call("POST", "/sessions/v1/coordination/advisories/abc123/ack", token, { seen: true });
    expect(ack).toMatchObject({ status: 200, body: { advisoryId: "abc123", acknowledged: true } });
    expect(h.calls.at(-1)).toMatchObject({ path: "/v1/coordination/advisories/abc123/ack", auth: `Bearer ${token}`, body: '{"seen":true}' });
    const afterAck = h.calls.length;
    expect((await h.call("POST", "/sessions/v1/coordination/advisories/abc123/ack", token, "x".repeat(9_000))).status).toBe(413);
    expect(h.calls).toHaveLength(afterAck);

    let pulls = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulls++;
        controller.enqueue(new Uint8Array(1024));
        if (pulls === 100) controller.close();
      },
    });
    const streamed = await h.app.fetch(
      new Request("http://relaygate.test/sessions/v1/coordination/advisories/abc123/ack", {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/octet-stream" },
        body: stream,
        duplex: "half",
      } as RequestInit),
    );
    expect(streamed.status).toBe(413);
    expect(pulls).toBeLessThan(20);
    expect(h.calls).toHaveLength(afterAck);

    const before = h.calls.length;
    for (const path of ["/sessions/v1/relayfacts/a/b", "/sessions/v1/coordination/unknown", "/sessions/v1/coordination/advisories/abc123/delete"]) {
      expect((await h.call("GET", path, token)).status, path).toBe(404);
    }
    expect(h.calls).toHaveLength(before);
  });

  it("forgets a read credential after a successful holder or internal revoke", async () => {
    const h = harness({ internalSecret: INTERNAL });
    await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", h.batch("s-sensitive"));

    const first = await h.mint("u-admin", "admin");
    expect((await h.call("PATCH", "/sessions/v1/sessions/s-sensitive/access", first.body.accessToken, { mode: "000", expectedVersion: 0 })).status).toBe(200);
    expect((await h.call("POST", "/sessions/v1/auth/token/revoke", undefined, { token: first.body.refreshToken })).status).toBe(200);
    expect((await h.call("PATCH", "/sessions/v1/sessions/s-sensitive/access", first.body.accessToken, { mode: "660", expectedVersion: 1 })).status).toBe(401);

    const second = await h.mint("u-admin", "admin");
    expect((await h.call("POST", "/sessions/internal/v1/session-read/revoke", INTERNAL, { orgId: "org-1", sessionId: second.body.sessionId })).status).toBe(200);
    expect((await h.call("PATCH", "/sessions/v1/sessions/s-sensitive/access", second.body.accessToken, { mode: "660", expectedVersion: 1 })).status).toBe(401);
  });

  it("mints only off the internal path: never through a public Sessions host, and with the internal secret when configured", async () => {
    const h = harness({ internalSecret: INTERNAL });
    const viaHost = routeSessionsHosts(h.app.fetch, ["history.example.test"]);
    const res = await viaHost(
      new Request("http://history.example.test/internal/v1/session-read/sessions", {
        method: "POST",
        headers: { authorization: `Bearer ${INTERNAL}`, "content-type": "application/json", "x-relaygate-host-mounted": "" },
        body: JSON.stringify({ userId: "u-x", orgId: "org-1" }),
      }),
    );
    expect(res.status).toBe(404);
    expect((await h.call("POST", "/sessions/internal/v1/session-read/sessions", "wrong-secret", { userId: "u-x", orgId: "org-1" })).status).toBe(401);
    expect((await h.mint("u-member")).status).toBe(200);
  });

  it("a client can't claim to be host-mounted or not: the marker is set only by the host router", async () => {
    const h = harness();
    const viaHost = routeSessionsHosts(h.app.fetch, ["history.example.test"]);
    // A direct (non-history-host) call with a forged marker still reaches the mint, because the router strips it.
    const res = await viaHost(
      new Request("http://relaygate.test/sessions/internal/v1/session-read/sessions", {
        method: "POST",
        headers: { authorization: `Bearer ${INTERNAL}`, "content-type": "application/json", "x-relaygate-host-mounted": "1" },
        body: JSON.stringify({ userId: "u-member", orgId: "org-1", workspaceId: "ws-1" }),
      }),
    );
    expect(res.status).toBe(200);
  });

  it("passes CORS preflights through for browsers reading Sessions directly", async () => {
    const h = harness();
    const res = await h.call("OPTIONS", "/sessions/v1/sessions/s1/events", undefined, undefined, {
      origin: "https://app.example.test",
      "access-control-request-method": "GET",
      "access-control-request-headers": "authorization",
    });
    expect(res.status).toBe(204);
    expect(res.headers.get("access-control-allow-origin")).toBe("https://app.example.test");
    expect(h.calls.at(-1)).toMatchObject({ method: "OPTIONS", auth: "" });
  });
});

describe("relay-control principals: review regressions", () => {
  it("reserves the ctl: namespace: no enrollment key registers one, and a registered agent never stands for a Control user", async () => {
    const h = harness();
    const reg = await h.call("POST", "/v1/register", "enroll-local-0000000000000000", { name: "ctl:u-member" });
    expect(reg.status).toBe(400);
    // Even an agent that predates the reservation (same name, a real enrollment key) is never reused.
    h.store.createAgent("ctl:u-x2", 11, "local", undefined);
    DEVICES.sh_at_x2 = { active: true, principal_type: "desktop-user", sub: "u-x2", org: "org-1", role: "member", scopes: ["rth:sync"] };
    expect((await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_x2", h.batch("s-x2"))).status).toBe(403);
    expect(h.store.agentByName("ctl:u-x2")?.gid).toBe(11);
  });

  it("read tokens never upload, and credentials without rth:read never read", async () => {
    const h = harness();
    const token = (await h.mint("u-member")).body.accessToken;
    expect((await h.call("POST", "/sessions/v1/delivery/batches", token, h.batch("s-claim"))).status).toBe(403);
    expect(h.store.session("s-claim")).toBeUndefined();
    // sh_at_inside has rth:sync only.
    expect((await h.call("GET", "/sessions/v1/sessions/s1/events", "sh_at_inside")).status).toBe(403);
  });

  it("a read token minted without an email still matches email rules, from the email relay-control reported for the user", async () => {
    const h = harness();
    await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_inside", h.batch("s-pit"));
    const token = (await h.mint("u-inside")).body.accessToken;
    expect((await h.controlAuth.identify(token))?.email).toBe("inside@example.test");
  });

  it("an aggregate is never served to a principal under a ceiling", async () => {
    const h = harness({ ceilingOnAdmins: true });
    const admin = (await h.mint("u-admin", "admin")).body.accessToken;
    expect((await h.call("GET", "/sessions/v1/sessions/users", admin)).status).toBe(403);
  });

  it("relaygate's own refusals carry CORS headers for allowed origins", async () => {
    const h = harness();
    const res = await h.call("GET", "/sessions/v1/sessions/s1/events", "rth_at_read_forged", undefined, { origin: "https://app.example.test" });
    expect(res.status).toBe(401);
    expect(res.headers.get("access-control-allow-origin")).toBe("https://app.example.test");
    const other = await h.call("GET", "/sessions/v1/sessions/s1/events", "rth_at_read_forged", undefined, { origin: "https://evil.example.test" });
    expect(other.headers.get("access-control-allow-origin")).toBeNull();
  });

  it("an unreadable introspection answer is Control failing (503), not a bad token", async () => {
    const h = harness({ garbled: true });
    expect((await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", h.batch("s1"))).status).toBe(503);
  });
});

describe("desktop enrolment: POST /v1/register with a device token", () => {
  it("enrols an agent in the person's group with an expiring token, and recovers it for the same person only", async () => {
    const h = harness();
    const proof = "recovery-proof-0123456789";
    const first = await h.call("POST", "/v1/register", "sh_at_member", { name: "desk-a", recovery: proof });
    expect(first.status).toBe(200);
    expect(first.body).toMatchObject({ gid: 11, user_id: "u-member" });
    expect(String(first.body.token)).toMatch(/^rg_/);
    const exp = Date.parse(first.body.expires_at);
    expect(exp).toBeGreaterThan(Date.now());
    expect(exp).toBeLessThanOrEqual(Date.now() + 24 * 3600 * 1000 + 1000);
    expect((await h.call("GET", "/v1/whoami", first.body.token)).body).toMatchObject({ gid: 11 });
    // Same person, same proof: same agent, new token, old one revoked.
    const again = await h.call("POST", "/v1/register", "sh_at_member", { name: "desk-a", recovery: proof });
    expect(again.body.agent_id).toBe(first.body.agent_id);
    expect((await h.call("GET", "/v1/whoami", first.body.token)).status).toBe(401);
    // Another person, even with the proof, can't take the name; nor can an enrollment key.
    expect((await h.call("POST", "/v1/register", "sh_at_member2", { name: "desk-a", recovery: proof })).status).toBe(409);
    expect((await h.call("POST", "/v1/register", "enroll-local-0000000000000000", { name: "desk-a", recovery: proof })).status).toBe(409);
  });

  it("an expired device-enrolled token is refused", async () => {
    const h = harness();
    const r = await h.call("POST", "/v1/register", "sh_at_member", { name: "desk-b" });
    const agent = h.store.agentByName("desk-b")!;
    const stale = h.store.issueToken(agent.id, Date.now() - 1000);
    expect((await h.call("GET", "/v1/whoami", stale)).status).toBe(401);
    expect((await h.call("GET", "/v1/whoami", r.body.token)).status).toBe(200);
  });

  it("refuses device tokens without cli:auth, people no rule matches, invalid tokens and reserved names", async () => {
    const h = harness();
    expect((await h.call("POST", "/v1/register", "sh_at_inside", { name: "desk-c" })).status).toBe(403);
    expect((await h.call("POST", "/v1/register", "sh_at_otherorg", { name: "desk-c" })).status).toBe(403);
    expect((await h.call("POST", "/v1/register", "sh_at_revoked", { name: "desk-c" })).status).toBe(401);
    expect((await h.call("POST", "/v1/register", "sh_at_member", { name: "ctl:u-member" })).status).toBe(400);
  });
});

describe("person vs agent: match.as", () => {
  // Every person may read the pit as a person; the agents they enrol stay local.
  const peoplePolicy = () =>
    parsePolicy({
      ...policy(),
      groups: [...policy().groups, { gid: 44, name: "people" }],
      sessionDefaults: [
        { gid: 11, mode: "660", acl: [{ gid: 22, perm: "r" }, { gid: 33, perm: "r" }] },
        { gid: 22, mode: "660", acl: [{ gid: 33, perm: "r" }, { gid: 44, perm: "r" }] },
      ],
      controlPrincipals: [
        { match: { orgIds: ["org-1"], userIds: ["u-inside"] }, gid: 22 },
        { match: { orgIds: ["org-1"], roles: ["owner", "admin"], as: ["person"] }, gid: 33 },
        { match: { orgIds: ["org-1"], as: ["agent"] }, gid: 11 },
        { match: { orgIds: ["org-1"], kinds: ["read"] }, gid: 44 },
        { match: { orgIds: ["org-1"] }, gid: 11 },
      ],
    });

  it("the same user reads the pit from the dashboard, and the agent their desktop enrols can't", async () => {
    const h = harness({ policy: peoplePolicy() });
    expect((await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_inside", h.batch("pit-1"))).status).toBe(200);
    const read = (await h.mint("u-member")).body.accessToken;
    expect((await h.call("GET", "/sessions/v1/sessions/pit-1/events", read)).status).toBe(200);
    // The device token sits where the person's agents can reach it: it gets no more than an agent.
    expect((await h.call("GET", "/sessions/v1/sessions/pit-1/events", "sh_at_member")).status).toBe(404);
    // The person's own uploads still land in the local group.
    expect((await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", h.batch("mine-1"))).status).toBe(200);
    expect(h.store.session("mine-1")).toMatchObject({ gid: 11 });
    const agent = await h.call("POST", "/v1/register", "sh_at_member", { name: "desk-p", recovery: "recovery-proof-0123456789" });
    expect(agent.body).toMatchObject({ gid: 11 });
    expect((await h.call("GET", "/v1/whoami", agent.body.token)).body.group_names).toEqual(["local"]);
    const asAgent = await h.call("GET", "/sessions/v1/sessions/pit-1/events", undefined, undefined, { "x-relaygate-token": agent.body.token, authorization: `Bearer ${read}` });
    expect(asAgent.status).toBe(404);
  });

  it("a rule limited to agents never maps a person, and the reverse", async () => {
    const only = (as: "person" | "agent") => parsePolicy({ ...policy(), controlPrincipals: [{ match: { as: [as] }, gid: 11 }] });
    const agents = harness({ policy: only("agent") });
    expect((await agents.call("POST", "/v1/register", "sh_at_member", { name: "desk-q", recovery: "recovery-proof-0123456789" })).status).toBe(200);
    expect((await agents.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", agents.batch("x-1"))).status).toBe(403);
    const people = harness({ policy: only("person") });
    expect((await people.call("POST", "/v1/register", "sh_at_member", { name: "desk-r", recovery: "recovery-proof-0123456789" })).status).toBe(403);
    expect((await people.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", people.batch("x-2"))).status).toBe(200);
  });
});

describe("a person and their own agents: one owner", () => {
  // Private by default, so only the owner (and, now, the owner's person) reads.
  const privatePolicy = (extra: Record<string, unknown> = {}) =>
    parsePolicy({ ...policy(), sessionDefaults: [{ gid: 11, mode: "600" }, { gid: 22, mode: "600" }], ...extra });
  const asAgent = (token: string, read = "rth_at_read_upstream") => ({ "x-relaygate-token": token, authorization: `Bearer ${read}` });

  it("a person's desktop agent reads that person's private session; another person's agent can't", async () => {
    const h = harness({ policy: privatePolicy() });
    expect((await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", h.batch("s-mine"))).status).toBe(200);
    expect(h.store.session("s-mine")).toMatchObject({ owner: expect.any(String), ownerPerson: "u-member" });
    const mine = await h.call("POST", "/v1/register", "sh_at_member", { name: "desk-mine", recovery: "recovery-proof-0123456789" });
    const theirs = await h.call("POST", "/v1/register", "sh_at_member2", { name: "desk-theirs", recovery: "recovery-proof-0123456789" });
    expect([mine.status, theirs.status]).toEqual([200, 200]);
    expect((await h.call("GET", "/sessions/v1/sessions/s-mine/events", undefined, undefined, asAgent(mine.body.token))).status).toBe(200);
    expect((await h.call("GET", "/sessions/v1/sessions/s-mine/events", undefined, undefined, asAgent(theirs.body.token))).status).toBe(404);
    // Another person's read token is still refused.
    const other = (await h.mint("u-member2")).body.accessToken;
    expect((await h.call("GET", "/sessions/v1/sessions/s-mine/events", other)).status).toBe(404);
  });

  it("the person reads the sessions their own agent uploads; nobody else does", async () => {
    const h = harness({ policy: privatePolicy() });
    const agent = await h.call("POST", "/v1/register", "sh_at_member", { name: "desk-up", recovery: "recovery-proof-0123456789" });
    expect(agent.status).toBe(200);
    expect((await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", h.batch("s-agent"), { "x-relaygate-token": agent.body.token })).status).toBe(200);
    expect(h.store.session("s-agent")).toMatchObject({ owner: agent.body.agent_id, ownerPerson: "u-member" });
    const person = (await h.mint("u-member")).body.accessToken;
    const other = (await h.mint("u-member2")).body.accessToken;
    expect((await h.call("GET", "/sessions/v1/sessions/s-agent/events", person)).status).toBe(200);
    expect((await h.call("GET", "/sessions/v1/sessions/s-agent/events", other)).status).toBe(404);
  });

  it("an agent the person launched reads too; a hosted participant of the same person never does", async () => {
    const hostedRule = { match: { orgIds: ["org-1"], kinds: ["hosted"], clients: ["cursor-cloud"], as: ["agent"] }, gid: 22, namePrefix: "cursor-cloud-" };
    const h = harness({ policy: privatePolicy({ controlPrincipals: [hostedRule, ...policy().controlPrincipals], reservedNamePrefixes: ["control-", "cursor-cloud-"] }) });
    expect((await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", h.batch("s-mine"))).status).toBe(200);
    const launched = await h.call("POST", "/v1/register", "sh_lt_launch", { name: "launched-1" });
    const hosted = await h.call("POST", "/v1/register", "sh_ht_member", { name: "cursor-cloud-0123456789" });
    expect([launched.status, hosted.status]).toEqual([200, 200]);
    expect(h.store.agentByName("cursor-cloud-0123456789")?.keyId).toBe("hosted:u-member");
    expect((await h.call("GET", "/sessions/v1/sessions/s-mine/events", undefined, undefined, asAgent(launched.body.token))).status).toBe(200);
    // A hosted participant runs in someone else's cloud: it is the person's, but not one of the person's own identities.
    expect((await h.call("GET", "/sessions/v1/sessions/s-mine/events", undefined, undefined, asAgent(hosted.body.token))).status).toBe(404);
  });

  it("gives the owner digit's read bit only: an owner lock reaches the agents, and they never write", async () => {
    const h = harness({ policy: privatePolicy() });
    expect((await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", h.batch("s-mine"))).status).toBe(200);
    const agent = await h.call("POST", "/v1/register", "sh_at_member", { name: "desk-lock", recovery: "recovery-proof-0123456789" });
    expect((await h.call("GET", "/sessions/v1/sessions/s-mine/events", undefined, undefined, asAgent(agent.body.token))).status).toBe(200);
    // Writing into the person's session is not the owner's to give: the agent is neither owner nor group-writable.
    const write = await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", h.batch("s-mine"), { "x-relaygate-token": agent.body.token });
    expect(write.status).toBe(403);
    // An access admin locks the owner digit: the person's agents lose read with the owner.
    const admin = (await h.mint("u-admin", "admin")).body.accessToken;
    const locked = await h.call("PATCH", "/sessions/v1/sessions/s-mine/access", admin, { mode: "000", acl: [], users: [], expectedVersion: 0 });
    expect(locked.status).toBe(200);
    expect((await h.call("GET", "/sessions/v1/sessions/s-mine/events", undefined, undefined, asAgent(agent.body.token))).status).toBe(404);
  });
});

describe("reader_kind: how the reader authenticated to relay-control", () => {
  const readerPolicy = () =>
    parsePolicy({
      ...policy(),
      groups: [...policy().groups, { gid: 44, name: "people" }],
      sessionDefaults: [
        { gid: 11, mode: "660", acl: [{ gid: 22, perm: "r" }, { gid: 33, perm: "r" }] },
        { gid: 22, mode: "660", acl: [{ gid: 33, perm: "r" }, { gid: 44, perm: "r" }] },
      ],
      controlPrincipals: [
        { match: { orgIds: ["org-1"], userIds: ["u-inside"] }, gid: 22 },
        { match: { orgIds: ["org-1"], kinds: ["read"], readerKinds: ["browser"] }, gid: 44 },
        { match: { orgIds: ["org-1"] }, gid: 11 },
      ],
    });

  it("only a browser mint reads the pit; mcp, device and unlabelled mints don't, and the read API never sees the field", async () => {
    const h = harness({ policy: readerPolicy() });
    expect((await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_inside", h.batch("pit-2"))).status).toBe(200);
    const read = async (extra: Record<string, unknown>) =>
      (await h.call("GET", "/sessions/v1/sessions/pit-2/events", (await h.mint("u-member", undefined, extra)).body.accessToken)).status;
    expect(await read({ reader_kind: "browser" })).toBe(200);
    expect(await read({ reader_kind: "mcp" })).toBe(404);
    expect(await read({ reader_kind: "device" })).toBe(404);
    expect(await read({})).toBe(404);
    expect(await read({ reader_kind: "Browser" })).toBe(404);
    expect(h.mintBodies.length).toBe(5);
    for (const b of h.mintBodies) expect(b).not.toHaveProperty("reader_kind");
    expect(h.mintBodies[0]).toMatchObject({ userId: "u-member", orgId: "org-1", scopes: ["rth:read"] });
  });

  it("a device token never matches a readerKinds rule", async () => {
    const h = harness({ policy: readerPolicy() });
    expect((await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_inside", h.batch("pit-3"))).status).toBe(200);
    expect((await h.call("GET", "/sessions/v1/sessions/pit-3/events", "sh_at_member")).status).toBe(404);
  });
});

describe("person identities (personNames)", () => {
  const personPolicy = () =>
    parsePolicy({
      ...policy(),
      controlPrincipals: [{ match: { orgIds: ["org-1"] }, gid: 11, namePrefix: "desk-" }],
      personNames: { prefix: "person-" },
    });
  const personOf = (userId: string) => `person-${sha256(userId).slice(0, 16)}`;

  it("one person, two computers: one identity, each computer rotating only its own token", async () => {
    const h = harness({ policy: personPolicy() });
    const me = personOf("u-member");
    // Allowed despite the rule's desk- prefix.
    const a = await h.call("POST", "/v1/register", "sh_at_member", { name: me, recovery: "computer-a-proof-0123456789" });
    expect(a.status).toBe(200);
    const b = await h.call("POST", "/v1/register", "sh_at_member", { name: me, recovery: "computer-b-proof-0123456789" });
    expect(b.status).toBe(200);
    expect(b.body.agent_id).toBe(a.body.agent_id);
    expect((await h.call("GET", "/v1/whoami", a.body.token)).status).toBe(200);
    expect((await h.call("GET", "/v1/whoami", b.body.token)).status).toBe(200);
    // Computer A re-registers: its old token ends, B's keeps working.
    const a2 = await h.call("POST", "/v1/register", "sh_at_member", { name: me, recovery: "computer-a-proof-0123456789" });
    expect((await h.call("GET", "/v1/whoami", a.body.token)).status).toBe(401);
    expect((await h.call("GET", "/v1/whoami", a2.body.token)).status).toBe(200);
    expect((await h.call("GET", "/v1/whoami", b.body.token)).status).toBe(200);
  });

  it("refuses a person prefix that can't be an agent name", () => {
    expect(() => parsePolicy({ ...policy(), personNames: { prefix: "person/" } })).toThrow();
    expect(() => parsePolicy({ ...policy(), personNames: { prefix: "ctl:p-" } })).toThrow();
    expect(() => parsePolicy({ ...policy(), personNames: { prefix: "p".repeat(65) } })).toThrow();
  });

  it("nobody else enrols a person name: not another person, not a launch, not an enrollment key", async () => {
    const h = harness({ policy: personPolicy() });
    const me = personOf("u-member");
    expect((await h.call("POST", "/v1/register", "sh_at_member2", { name: me, recovery: "other-proof-0123456789" })).body).toMatchObject({ error: "relaygate_name_scope" });
    expect((await h.call("POST", "/v1/register", "sh_at_member2", { name: "person-anything" })).status).toBe(403);
    expect((await h.call("POST", "/v1/register", "enroll-local-0000000000000000", { name: me })).status).toBe(403);
    // Other desktop agents still follow the rule's prefix, and still need their own recovery proof.
    expect((await h.call("POST", "/v1/register", "sh_at_member", { name: "other-1" })).status).toBe(403);
    expect((await h.call("POST", "/v1/register", "sh_at_member", { name: "desk-1", recovery: "desk-proof-0123456789" })).status).toBe(200);
    expect((await h.call("POST", "/v1/register", "sh_at_member", { name: "desk-1", recovery: "wrong-proof-0123456789" })).status).toBe(409);
  });
});

describe("launched agents (relay-control launch credentials)", () => {
  it("a launch credential enrols exactly the agent it names, in the launching person's group", async () => {
    const h = harness();
    expect((await h.call("POST", "/v1/register", "sh_lt_launch", { name: "someone-else" })).status).toBe(403);
    const ok = await h.call("POST", "/v1/register", "sh_lt_launch", { name: "launched-1" });
    expect(ok.status).toBe(200);
    expect(ok.body).toMatchObject({ gid: 11, user_id: "u-member" });
    expect(h.store.agentByName("launched-1")?.keyId).toBe("launch:u-member");
    // A relaunch (a fresh credential naming the same agent) gets the same agent back, without a recovery proof.
    const again = await h.call("POST", "/v1/register", "sh_lt_launch", { name: "launched-1" });
    expect(again.body.agent_id).toBe(ok.body.agent_id);
    expect((await h.call("POST", "/v1/register", "sh_lt_noscope", { name: "launched-2" })).status).toBe(403);
  });

  it("launched agents refresh their token; desktop and key agents can't", async () => {
    const h = harness();
    const launched = (await h.call("POST", "/v1/register", "sh_lt_launch", { name: "launched-1" })).body.token;
    const refreshed = await h.call("POST", "/v1/token/refresh", launched);
    expect(refreshed.status).toBe(200);
    expect(String(refreshed.body.token)).toMatch(/^rg_/);
    expect((await h.call("GET", "/v1/whoami", launched)).status).toBe(401);
    expect((await h.call("GET", "/v1/whoami", refreshed.body.token)).status).toBe(200);
    const desk = (await h.call("POST", "/v1/register", "sh_at_member", { name: "desk-r" })).body.token;
    expect((await h.call("POST", "/v1/token/refresh", desk)).status).toBe(403);
    const keyed = (await h.call("POST", "/v1/register", "enroll-local-0000000000000000", { name: "keyed-r" })).body.token;
    expect((await h.call("POST", "/v1/token/refresh", keyed)).status).toBe(403);
  });

  it("a launched agent gets 24 h whatever the launch credential's own expiry, and no enrollment key can take it over", async () => {
    DEVICES.sh_lt_short = { active: true, principal_type: "relay_launch", sub: "u-member", org: "org-1", workspace: "ws-1", scopes: ["relay:agent:enrol"], agent_name: "launched-3", exp: Math.floor(Date.now() / 1000) + 60 };
    const h = harness();
    const r = await h.call("POST", "/v1/register", "sh_lt_short", { name: "launched-3", recovery: "recovery-proof-0123456789" });
    expect(Date.parse(r.body.expires_at)).toBeGreaterThan(Date.now() + 23 * 3600 * 1000);
    expect((await h.call("POST", "/v1/register", "enroll-local-0000000000000000", { name: "launched-3", recovery: "recovery-proof-0123456789" })).status).toBe(409);
    expect(() => parsePolicy({ ...policy(), enrollmentKeys: [{ id: "launch:u-member", gid: 11, sha256: sha256("x".repeat(32)) }] })).toThrow(/reserved/);
  });

  it("reserved name prefixes can't be enrolled by anyone", async () => {
    const h = harness();
    expect((await h.call("POST", "/v1/register", "sh_at_member", { name: "control-alice" })).status).toBe(403);
    expect((await h.call("POST", "/v1/register", "enroll-local-0000000000000000", { name: "control-alice" })).status).toBe(403);
  });

  it("a control plane checks a spawn at /v1/check as the launching person", async () => {
    const h = harness();
    const asLauncher = await h.call("POST", "/v1/check", "sh_at_member", { op: "w", resource: { kind: "stream", id: "node:ws-1/inside-node" }, content: "run the tests" });
    expect(asLauncher.status).toBe(200);
    expect(asLauncher.body).toEqual({ decision: "allow" });
    // A launch credential is never accepted here (introspecting it would redeem it).
    expect((await h.call("POST", "/v1/check", "sh_lt_launch", { op: "w", resource: { kind: "stream", id: "node:ws-1/x" }, content: "x" })).status).toBe(401);
    // Reading a node stream isn't something the outside group may do.
    expect((await h.call("POST", "/v1/check", "sh_at_member", { op: "r", resource: { kind: "stream", id: "node:ws-1/inside-node" } })).status).toBe(403);
    expect((await h.call("POST", "/v1/check", "sh_at_revoked", { op: "w", resource: { kind: "stream", id: "node:ws-1/x" }, content: "x" })).status).toBe(401);
  });
});

describe("the guest org role", () => {
  /** owner/admin/member share gid 10 (default-allow); guests get gid 20, 600 and no ACL (default-deny). */
  const raw = (extra: Record<string, unknown> = {}) => ({
    groups: [{ gid: 10, name: "org" }, { gid: 20, name: "guests" }],
    enrollmentKeys: [],
    sessionDefaults: [{ gid: 10, mode: "660" }, { gid: 20, mode: "600" }],
    controlPrincipals: [
      { match: { orgIds: ["org-1"], roles: ["owner", "admin", "member"] }, gid: 10 },
      { match: { orgIds: ["org-1"], roles: ["guest"] }, gid: 20 },
    ],
    ...extra,
  });
  const device = (sub: string, role?: string) => ({ active: true, principal_type: "desktop-user", sub, org: "org-1", workspace: "ws-1", role, scopes: ["rth:sync", "rth:read"], exp: 4_102_444_800 });
  DEVICES.sh_at_role_member = device("u-role-member", "member");
  DEVICES.sh_at_guest = device("u-guest", "guest");
  DEVICES.sh_at_guest2 = device("u-guest2", "guest");
  DEVICES.sh_at_role_unknown = device("u-unknown", "superuser");
  const upload = (h: ReturnType<typeof harness>, token: string, id: string) => h.call("POST", "/sessions/v1/delivery/batches", token, h.batch(id));
  const read = async (h: ReturnType<typeof harness>, token: string, id: string) => (await h.call("GET", `/sessions/v1/sessions/${id}/events`, token)).status;

  it("parses in controlPrincipals roles; unknown roles are still refused, and the enrollment key guest flag is separate", () => {
    const p = parsePolicy(raw({ enrollmentKeys: [{ id: "plain", gid: 20, sha256: "0".repeat(64) }, { id: "vendor", gid: 10, sha256: "1".repeat(64), guest: true }] }));
    expect(p.controlPrincipals.map((r) => r.match.roles)).toEqual([["owner", "admin", "member"], ["guest"]]);
    expect(p.enrollmentKeys.map((k) => k.guest)).toEqual([false, true]);
    for (const role of ["Guest", "guests", "superuser"]) {
      expect(() => parsePolicy(raw({ controlPrincipals: [{ match: { roles: [role] }, gid: 20 }] }))).toThrow();
    }
  });

  it("is kept from device-token introspection and from the mint of a read token; unknown roles are dropped", async () => {
    const h = harness({ policy: parsePolicy(raw()) });
    expect(await h.controlAuth.identify("sh_at_guest")).toMatchObject({ kind: "device", userId: "u-guest", role: "guest" });
    expect((await h.controlAuth.identify("sh_at_role_unknown"))?.role).toBeUndefined();
    const guest = (await h.mint("u-guest", "guest")).body.accessToken;
    expect(h.store.controlReadToken(sha256(guest), Date.now())?.role).toBe("guest");
    expect(await h.controlAuth.identify(guest)).toMatchObject({ kind: "read", userId: "u-guest", role: "guest" });
    const unknown = (await h.mint("u-unknown", "superuser")).body.accessToken;
    expect((await h.controlAuth.identify(unknown))?.role).toBeUndefined();
  });

  it("records the role from relay-control's mint request and strips it: the read API neither sees nor returns it", async () => {
    const h = harness({ policy: parsePolicy(raw()) });
    for (const role of ["owner", "admin", "member", "guest"]) {
      const minted = await h.mint(`u-${role}`, role);
      expect(minted.status).toBe(200);
      expect(h.mintBodies.at(-1)).not.toHaveProperty("role");
      expect(minted.body).not.toHaveProperty("role");
      expect((await h.controlAuth.identify(minted.body.accessToken))?.role).toBe(role);
    }
  });

  it("never takes a role from the read API's reply", async () => {
    const h = harness({ policy: parsePolicy(raw()), mintReply: { role: "owner" } });
    expect((await h.controlAuth.identify((await h.mint("u-guest", "guest")).body.accessToken))?.role).toBe("guest");
    // A role-less mint takes no role from the reply either; its person was last reported as a guest, so it acts as one.
    expect((await h.controlAuth.identify((await h.mint("u-guest")).body.accessToken))?.role).toBe("guest");
    expect((await h.controlAuth.identify((await h.mint("u-other")).body.accessToken))?.role).toBeUndefined();
  });

  it("a refresh records the role sent with it, so a demotion to guest takes effect", async () => {
    const h = harness({ policy: parsePolicy(raw()) });
    await upload(h, "sh_at_role_member", "s-org");
    const first = (await h.mint("u-demoted", "member")).body;
    expect(await read(h, first.accessToken, "s-org")).toBe(200);
    const refreshed = await h.call("POST", "/sessions/internal/v1/session-read/sessions/refresh", INTERNAL, {
      userId: "u-demoted", orgId: "org-1", workspaceId: "ws-1", role: "guest", audience: AUD, scopes: ["rth:read"], refreshToken: first.refreshToken,
    });
    expect(refreshed.status).toBe(200);
    expect(h.mintBodies.at(-1)).not.toHaveProperty("role");
    expect(await read(h, refreshed.body.accessToken, "s-org")).toBe(404);
  });

  it("a launch credential follows the role in its introspection answer, and without one matches no roles rule", async () => {
    // relay-control doesn't send a role for launch credentials yet; this is what relaygate does once it does.
    const launch = (agent_name: string, role?: string) => ({ active: true, principal_type: "relay_launch", sub: "u-guest", org: "org-1", workspace: "ws-1", scopes: ["relay:agent:enrol"], agent_name, role });
    DEVICES.sh_lt_guest = launch("guest-agent", "guest");
    DEVICES.sh_lt_member = launch("member-agent", "member");
    DEVICES.sh_lt_norole = launch("norole-agent");
    const h = harness({ policy: parsePolicy(raw()) });
    expect(await h.call("POST", "/v1/register", "sh_lt_guest", { name: "guest-agent" })).toMatchObject({ status: 200, body: { gid: 20 } });
    expect(await h.call("POST", "/v1/register", "sh_lt_member", { name: "member-agent" })).toMatchObject({ status: 200, body: { gid: 10 } });
    expect((await h.call("POST", "/v1/register", "sh_lt_norole", { name: "norole-agent" })).status).toBe(403);
    // The gap until then: with a catch-all, the guest's agent lands in the catch-all's group.
    const open = harness({ policy: parsePolicy(raw({ controlPrincipals: [{ match: { roles: ["guest"] }, gid: 20 }, { match: {}, gid: 10 }] })) });
    expect(await open.call("POST", "/v1/register", "sh_lt_norole", { name: "norole-agent" })).toMatchObject({ status: 200, body: { gid: 10 } });
  });

  describe("a launched agent whose person is demoted", () => {
    const launchRules = [
      { match: { kinds: ["launch"], roles: ["owner", "admin"] }, gid: 30 },
      { match: { roles: ["guest"] }, gid: 20 },
      { match: {}, gid: 10 },
    ];
    const groups = [{ gid: 10, name: "org" }, { gid: 20, name: "guests" }, { gid: 30, name: "admins" }, { gid: 40, name: "more" }];
    const launched = async (role: string | undefined, rules: unknown[] = launchRules) => {
      DEVICES.sh_lt_demote = { active: true, principal_type: "relay_launch", sub: "u-dem", org: "org-1", workspace: "ws-1", scopes: ["relay:agent:enrol"], agent_name: "dem-agent", role };
      const h = harness({ policy: parsePolicy(raw({ groups, controlPrincipals: rules })) });
      const reg = await h.call("POST", "/v1/register", "sh_lt_demote", { name: "dem-agent" });
      expect(reg.status).toBe(200);
      const refresh = (token: string) => h.call("POST", "/v1/token/refresh", token);
      const gid = async (token: string) => (await h.call("GET", "/v1/whoami", token)).body.gid;
      return { h, reg: reg.body as { token: string; gid: number }, refresh, gid };
    };

    it("moves to the guest group at its next refresh, and stays there", async () => {
      const { h, reg, refresh, gid } = await launched(undefined);
      await upload(h, "sh_at_role_member", "s-org");
      expect(reg.gid).toBe(10);
      const asAgent = async (token: string) => (await h.call("GET", "/sessions/v1/sessions/s-org/events", (await h.mint("u-dem", "guest")).body.accessToken, undefined, { "x-relaygate-token": token })).status;
      const before = (await refresh(reg.token)).body.token;
      expect(await gid(before)).toBe(10);
      expect(await asAgent(before)).toBe(200);
      // The mint above reported the demotion.
      const after = (await refresh(before)).body.token;
      expect(await gid(after)).toBe(20);
      expect(await asAgent(after)).toBe(404);
      expect(h.store.auditSince(0, 100).find((r) => r.action === "agent.regroup")?.reason).toBe("demoted:guest:gid 10->20");
      // Promoted again: a refresh never moves it up, a relaunch does.
      await h.mint("u-dem", "member");
      expect(await gid((await refresh(after)).body.token)).toBe(20);
      expect((await h.call("POST", "/v1/register", "sh_lt_demote", { name: "dem-agent" })).body.gid).toBe(10);
    });

    it("learns the demotion from a device token too, and only in the agent's own org", async () => {
      const { h, reg, refresh, gid } = await launched("admin");
      expect(reg.gid).toBe(30);
      h.store.rememberControlRole("u-dem", "org-2", "guest", Date.now());
      const kept = (await refresh(reg.token)).body.token;
      expect(await gid(kept)).toBe(30);
      DEVICES.sh_at_dem = device("u-dem", "member");
      await h.controlAuth.identify("sh_at_dem");
      expect(await gid((await refresh(kept)).body.token)).toBe(10);
    });

    it("stays in its restricted group when one rule covers members and guests alike", async () => {
      const { h, reg, refresh, gid } = await launched(undefined, [
        { match: { roles: ["owner", "admin", "member", "guest"] }, gid: 10 },
        { match: { kinds: ["launch"] }, gid: 20 },
      ]);
      expect(reg.gid).toBe(20);
      await h.mint("u-dem", "guest");
      expect(await gid((await refresh(reg.token)).body.token)).toBe(20);
      expect((await h.call("POST", "/v1/register", "sh_lt_demote", { name: "dem-agent" })).body.gid).toBe(20);
    });

    it("a known guest's relaunch, or new agent, lands in the guest group, and is refused when no rule takes it", async () => {
      const { h } = await launched(undefined);
      await h.mint("u-dem", "guest");
      expect((await h.call("POST", "/v1/register", "sh_lt_demote", { name: "dem-agent" })).body.gid).toBe(20);
      DEVICES.sh_lt_dem2 = { ...DEVICES.sh_lt_demote, agent_name: "dem-two" };
      expect((await h.call("POST", "/v1/register", "sh_lt_dem2", { name: "dem-two" })).body.gid).toBe(20);
      const strict = await launched(undefined, [{ match: { roles: ["guest"] }, gid: 20, namePrefix: "guest-" }, { match: {}, gid: 10 }]);
      await strict.h.mint("u-dem", "guest");
      expect((await strict.h.call("POST", "/v1/register", "sh_lt_demote", { name: "dem-agent" })).status).toBe(403);
      // Nor may it refresh: the guest rule takes only guest-* names.
      expect((await strict.refresh(strict.reg.token)).status).toBe(403);
    });

    it("a relaunch is what later refreshes compare with", async () => {
      const { h, reg, refresh, gid } = await launched("member");
      expect(reg.gid).toBe(10);
      DEVICES.sh_lt_demote = { ...DEVICES.sh_lt_demote, role: "admin" };
      const again = (await h.call("POST", "/v1/register", "sh_lt_demote", { name: "dem-agent" })).body;
      expect(again.gid).toBe(30);
      await new Promise((r) => setTimeout(r, 2));
      await h.mint("u-dem", "member");
      expect(await gid((await refresh(again.token)).body.token)).toBe(10);
    });

    it("applies a policy published after the demotion, replacing the extra groups too", async () => {
      const rules: any[] = [{ match: { roles: ["member", "guest"] }, gid: 10, groups: [30] }];
      const pol = parsePolicy(raw({ groups, controlPrincipals: rules }));
      DEVICES.sh_lt_demote = { active: true, principal_type: "relay_launch", sub: "u-dem", org: "org-1", role: "member", workspace: "ws-1", scopes: ["relay:agent:enrol"], agent_name: "dem-agent" };
      const h = harness({ policy: pol });
      const reg = (await h.call("POST", "/v1/register", "sh_lt_demote", { name: "dem-agent" })).body;
      await h.mint("u-dem", "guest");
      const kept = (await h.call("POST", "/v1/token/refresh", reg.token)).body.token;
      expect((await h.call("GET", "/v1/whoami", kept)).body).toMatchObject({ gid: 10, groups: [30] });
      // A person-only guest rule doesn't take the agent; the agent rule after it does.
      pol.controlPrincipals.unshift(...parsePolicy(raw({ groups, controlPrincipals: [{ match: { roles: ["guest"], as: ["person"] }, gid: 30 }, { match: { roles: ["guest"] }, gid: 20 }] })).controlPrincipals);
      const moved = (await h.call("POST", "/v1/token/refresh", kept)).body.token;
      expect((await h.call("GET", "/v1/whoami", moved)).body).toMatchObject({ gid: 20, groups: [] });
    });

    it("refuses the refresh once the person is a guest and only a catch-all rule is left to take the agent", async () => {
      const { h, reg, refresh } = await launched(undefined, [{ match: {}, gid: 10 }]);
      expect(reg.gid).toBe(10);
      await h.mint("u-dem", "guest");
      expect((await refresh(reg.token)).status).toBe(403);
      expect((await h.call("GET", "/v1/whoami", reg.token)).status).toBe(401);
    });

    it("keeps the roles in a database from before answers were timed", () => {
      const dir = mkdtempSync(join(tmpdir(), "relaygate-roles-"));
      try {
        const path = join(dir, "r.db");
        const old = new DatabaseSync(path);
        old.exec("CREATE TABLE control_roles (user_id TEXT NOT NULL, org_id TEXT NOT NULL, role TEXT NOT NULL, reported_at INTEGER NOT NULL, PRIMARY KEY (user_id, org_id)); INSERT INTO control_roles VALUES ('u', 'o', 'guest', 200)");
        old.close();
        const store = new Store(path);
        expect(store.controlRole("u", "o")).toBe("guest");
        store.rememberControlRole("u", "o", "admin", 100, 150);
        expect(store.controlRole("u", "o")).toBe("guest");
        store.rememberControlRole("u", "o", "admin", 250, 300);
        expect(store.controlRole("u", "o")).toBe("admin");
        store.close();
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });

    it("ignores a role report that arrives after a newer one", () => {
      const store = new Store(":memory:");
      store.rememberControlRole("u", "o", "guest", 200);
      store.rememberControlRole("u", "o", "member", 100);
      expect(store.controlRole("u", "o")).toBe("guest");
      store.rememberControlRole("u", "o", "member", 300);
      expect(store.controlRole("u", "o")).toBe("member");
    });

    it("keeps the lower of two overlapping role reports, whichever arrives first, until the next one", () => {
      const reports = [["guest", 100, 200], ["member", 110, 120]] as const;
      for (const order of [reports, [...reports].reverse()]) {
        const store = new Store(":memory:");
        for (const [role, asked, answered] of order) store.rememberControlRole("u", "o", role, asked, answered);
        expect(store.controlRole("u", "o")).toBe("guest");
        // Still overlaps the first report.
        store.rememberControlRole("u", "o", "admin", 150, 160);
        expect(store.controlRole("u", "o")).toBe("guest");
        store.rememberControlRole("u", "o", "admin", 200, 210);
        expect(store.controlRole("u", "o")).toBe("admin");
      }
    });

    it("a mint's role carries the time the mint was asked for, not the time it was answered", () => {
      const h = harness();
      h.store.rememberControlRole("u-dem", "org-1", "guest", 1500);
      h.controlAuth.recordMint({ accessToken: "rth_at_read_x", userId: "u-dem", orgId: "org-1" }, { role: "member", at: 1000 }, 2000);
      expect(h.store.controlRole("u-dem", "org-1")).toBe("guest");
    });

    it("stays where it is when separate rules give members and guests the same groups", async () => {
      const { h, reg, refresh, gid } = await launched(undefined, [
        { match: { roles: ["owner", "admin", "member"] }, gid: 10, groups: [30, 40] },
        { match: { roles: ["guest"] }, gid: 10, groups: [40, 30] },
        { match: { kinds: ["launch"] }, gid: 20 },
      ]);
      expect(reg.gid).toBe(20);
      await h.mint("u-dem", "guest");
      expect(await gid((await refresh(reg.token)).body.token)).toBe(20);
      expect((await h.call("POST", "/v1/register", "sh_lt_demote", { name: "dem-agent" })).body.gid).toBe(20);
    });

    describe("follows the current policy when both roles now get the same groups", () => {
      const start = async (role: string | undefined, first: unknown[]) => {
        DEVICES.sh_lt_demote = { active: true, principal_type: "relay_launch", sub: "u-dem", org: "org-1", workspace: "ws-1", scopes: ["relay:agent:enrol"], agent_name: "dem-agent", role };
        const pol = parsePolicy(raw({ groups, controlPrincipals: first }));
        const h = harness({ policy: pol });
        let token = (await h.call("POST", "/v1/register", "sh_lt_demote", { name: "dem-agent" })).body.token;
        return {
          h,
          publish: (rules: unknown[]) => { pol.controlPrincipals = parsePolicy(raw({ groups, controlPrincipals: rules })).controlPrincipals; },
          refresh: async () => {
            const r = await h.call("POST", "/v1/token/refresh", token);
            if (r.status !== 200) return r.status;
            token = r.body.token;
            const { gid, groups: extra } = (await h.call("GET", "/v1/whoami", token)).body;
            return [gid, ...extra];
          },
        };
      };
      const two = [{ match: { roles: ["member"] }, gid: 10 }, { match: { roles: ["guest"] }, gid: 10 }];
      const one = [{ match: { roles: ["member", "guest"] }, gid: 10 }];

      it.each([["two rules", two], ["one rule", one]])("leaves a group that is now the admins' (%s)", async (_, rules) => {
        const a = await start("member", [{ match: { roles: ["member"] }, gid: 30 }]);
        a.publish([{ match: { roles: ["admin"] }, gid: 30 }, ...rules]);
        await a.h.mint("u-dem", "guest");
        expect(await a.refresh()).toEqual([10]);
      });

      it.each([["two rules", two], ["one rule", one]])("leaves the groups an earlier demotion gave it (%s)", async (_, rules) => {
        const a = await start("member", [{ match: { roles: ["member"] }, gid: 40 }, { match: { roles: ["guest"] }, gid: 20, groups: [30] }]);
        await a.h.mint("u-dem", "guest");
        expect(await a.refresh()).toEqual([20, 30]);
        a.publish(rules);
        expect(await a.refresh()).toEqual([10]);
      });

      it("when the role fell in steps", async () => {
        const a = await start("admin", [{ match: { roles: ["admin", "guest"] }, gid: 10 }, { match: { roles: ["member"] }, gid: 30 }]);
        await a.h.mint("u-dem", "member");
        expect(await a.refresh()).toEqual([30]);
        await new Promise((r) => setTimeout(r, 2));
        await a.h.mint("u-dem", "guest");
        expect(await a.refresh()).toEqual([10]);
      });

      it("an agent enrolled without a role follows the rule for such credentials, or the lower role's once there is none", async () => {
        const a = await start(undefined, [...two, { match: {}, gid: 30 }]);
        await a.h.mint("u-dem", "guest");
        expect(await a.refresh()).toEqual([30]);
        a.publish([...two, { match: {}, gid: 20 }]);
        expect(await a.refresh()).toEqual([20]);
        a.publish(two);
        expect(await a.refresh()).toEqual([10]);
      });

      it("an agent enrolled without a role isn't refused over a name prefix members already had", async () => {
        const a = await start(undefined, [{ ...one[0], namePrefix: "other-" }, { match: {}, gid: 20 }]);
        await a.h.mint("u-dem", "guest");
        expect(await a.refresh()).toEqual([20]);
      });

      it.each([["the lower role's rule", [two[0], { ...two[1], namePrefix: "guest-" }, { match: {}, gid: 20 }]], ["the rule without roles", [...two, { match: {}, gid: 20, namePrefix: "other-" }]]])("is refused when %s takes other names only", async (_, rules) => {
        const a = await start(undefined, [...two, { match: {}, gid: 20 }]);
        await a.h.mint("u-dem", "guest");
        a.publish(rules);
        expect(await a.refresh()).toBe(403);
      });
    });

    it.each([[[30], []], [[], [30]], [[30], [40]]])("moves when only the extra groups differ: %j, then %j", async (before, after) => {
      const { h, reg, refresh } = await launched("member", [
        { match: { roles: ["member"] }, gid: 10, groups: before },
        { match: { roles: ["guest"] }, gid: 10, groups: after },
      ]);
      await new Promise((r) => setTimeout(r, 2));
      await h.mint("u-dem", "guest");
      const token = (await refresh(reg.token)).body.token;
      expect((await h.call("GET", "/v1/whoami", token)).body).toMatchObject({ gid: 10, groups: after });
    });

    it("remembers at enrolment that its person was a guest, so a later promotion doesn't hide it from a refresh", async () => {
      const { h, refresh } = await launched(undefined);
      await h.mint("u-dem", "guest");
      const again = (await h.call("POST", "/v1/register", "sh_lt_demote", { name: "dem-agent" })).body;
      expect(again.gid).toBe(20);
      await new Promise((r) => setTimeout(r, 2));
      await h.mint("u-dem", "member");
      h.policy.controlPrincipals.splice(0, Infinity, ...parsePolicy(raw({ groups, controlPrincipals: [{ match: { roles: ["owner", "admin", "member"] }, gid: 10 }] })).controlPrincipals);
      expect((await refresh(again.token)).status).toBe(403);
    });

    it.each([["member", "guest"], ["guest", "member"]])("a slow introspection answering %s overlaps a %s reported while it ran", async (slowRole, reported) => {
      const store = new Store(":memory:");
      let clock = 1000;
      let answer!: () => void;
      const slow = new Promise<void>((r) => { answer = r; });
      const auth = new ControlAuth({ introspectUrl: "http://c.test", introspectSecret: "s", audience: "a", fetch: (async () => { await slow; return Response.json(device("u-dem", slowRole)); }) as typeof fetch }, store, () => clock);
      const pending = auth.identify("sh_at_slow");
      clock = 2000;
      store.rememberControlRole("u-dem", "org-1", reported, 1500);
      answer();
      await pending;
      expect(store.controlRole("u-dem", "org-1")).toBe("guest");
    });

    it("keeps only what rules match on", async () => {
      const { h } = await launched("member");
      const kept = JSON.parse(h.store.controlEnrolment(h.store.agentByName("dem-agent")!.id)!);
      expect(kept).toEqual({ identity: { kind: "launch", userId: "u-dem", orgId: "org-1", workspaceId: "ws-1", role: "member", scopes: [] } });
    });

    it("a partial promotion doesn't lift it: admin, then guest, then member stays a guest's", async () => {
      const { h, reg, refresh, gid } = await launched("admin");
      await new Promise((r) => setTimeout(r, 2));
      await h.mint("u-dem", "guest");
      const asGuest = (await refresh(reg.token)).body.token;
      expect(await gid(asGuest)).toBe(20);
      await h.mint("u-dem", "member");
      expect(await gid((await refresh(asGuest)).body.token)).toBe(20);
    });

    it("never moves an agent up: one enrolled without a role keeps its group when its person is an admin", async () => {
      const { h, reg, refresh, gid } = await launched(undefined);
      await h.mint("u-dem", "admin");
      expect(await gid((await refresh(reg.token)).body.token)).toBe(10);
    });

    it("loses its tokens when no rule matches the new role", async () => {
      const { h, reg, refresh } = await launched("member", [{ match: { roles: ["owner", "admin", "member"] }, gid: 10 }]);
      await h.mint("u-dem", "guest");
      const other = h.store.issueToken(h.store.agentByName("dem-agent")!.id, Date.now() + 60_000);
      const before = h.revocations();
      expect((await refresh(reg.token)).status).toBe(403);
      // Every token of the agent, and its open sockets.
      for (const token of [reg.token, other]) expect((await h.call("GET", "/v1/whoami", token)).status).toBe(401);
      expect(h.revocations()).toBe(before + 1);
    });
  });

  it("owner, admin and member read the org's sessions; a guest reads only their own", async () => {
    const h = harness({ policy: parsePolicy(raw()) });
    expect((await upload(h, "sh_at_role_member", "s-org")).status).toBe(200);
    expect((await upload(h, "sh_at_guest", "s-guest")).status).toBe(200);
    expect((await upload(h, "sh_at_guest2", "s-guest2")).status).toBe(200);
    expect([h.store.session("s-org")?.gid, h.store.session("s-guest")?.gid]).toEqual([10, 20]);

    for (const role of ["owner", "admin", "member"]) {
      const token = (await h.mint(`u-other-${role}`, role)).body.accessToken;
      expect(await read(h, token, "s-org"), role).toBe(200);
      expect(await read(h, token, "s-guest"), role).toBe(404);
    }
    // The same answers for the guest's dashboard read token and their desktop's device token.
    for (const token of [(await h.mint("u-guest", "guest")).body.accessToken, "sh_at_guest"]) {
      expect(await read(h, token, "s-guest")).toBe(200);
      const before = h.calls.length;
      expect(await read(h, token, "s-org")).toBe(404);
      expect(await read(h, token, "s-guest2")).toBe(404);
      // Refused here: the read API never sees the request.
      expect(h.calls.length).toBe(before);
    }
    expect((await upload(h, "sh_at_guest", "s-org")).status).toBe(403);
  });

  it("a credential with no role or an unknown one is refused, not treated as a member", async () => {
    const h = harness({ policy: parsePolicy(raw()) });
    await upload(h, "sh_at_role_member", "s-org");
    for (const role of [undefined, "superuser"]) {
      expect(await read(h, (await h.mint("u-x", role)).body.accessToken, "s-org")).toBe(403);
    }
    expect((await upload(h, "sh_at_role_unknown", "s-new")).status).toBe(403);
  });
});

describe("SESSIONS_PORT: Sessions at the root of an internal listener", () => {
  it("serves Sessions paths at the root and allows relay-control's mint there (a public host never does)", async () => {
    const h = harness();
    const internal = sessionsAtRoot(h.app.fetch);
    const mint = await internal(
      new Request("http://relaygate-sessions:8081/internal/v1/session-read/sessions", {
        method: "POST",
        // A forged host-mounted marker is stripped, so it can't turn this into a public request either.
        headers: { authorization: `Bearer ${INTERNAL}`, "content-type": "application/json", "x-relaygate-host-mounted": "1" },
        body: JSON.stringify({ userId: "u-member", orgId: "org-1", workspaceId: "ws-1" }),
      }),
    );
    expect(mint.status).toBe(200);
    const token = ((await mint.json()) as any).accessToken;
    await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", h.batch("s-root"));
    const read = await internal(new Request("http://relaygate-sessions:8081/v1/sessions/s-root/events?workspace=ws-1", { headers: { authorization: `Bearer ${token}` } }));
    expect(read.status).toBe(200);
  });
});

describe("GET /v1/whoami: the Control user behind the caller", () => {
  it("a device-enrolled agent's whoami carries the device token's user", async () => {
    const h = harness();
    const r = await h.call("POST", "/v1/register", "sh_at_member2", { name: "desk-w", recovery: "recovery-proof-0123456789" });
    const who = await h.call("GET", "/v1/whoami", r.body.token);
    expect(who.status).toBe(200);
    expect(who.body).toMatchObject({ agent_id: r.body.agent_id, name: "desk-w", user_id: "u-member2" });
    // Self only, and never on the provenance card relaygate stamps on what the agent sends.
    expect(who.body.relaygate).not.toHaveProperty("user_id");
  });

  it("a launched agent's whoami carries the launching person's user", async () => {
    const h = harness();
    const r = await h.call("POST", "/v1/register", "sh_lt_launch", { name: "launched-1" });
    expect((await h.call("GET", "/v1/whoami", r.body.token)).body).toMatchObject({ name: "launched-1", user_id: "u-member" });
    // A refreshed token is the same agent, so the same person.
    const refreshed = await h.call("POST", "/v1/token/refresh", r.body.token);
    expect((await h.call("GET", "/v1/whoami", refreshed.body.token)).body).toMatchObject({ user_id: "u-member" });
  });

  it("a key-enrolled agent's whoami has no user_id", async () => {
    const h = harness();
    const r = await h.call("POST", "/v1/register", "enroll-local-0000000000000000", { name: "keyed-w" });
    const who = await h.call("GET", "/v1/whoami", r.body.token);
    expect(who.status).toBe(200);
    expect(who.body).not.toHaveProperty("user_id");
  });

  it("each caller sees only its own user", async () => {
    const h = harness();
    const a = await h.call("POST", "/v1/register", "sh_at_member", { name: "desk-a1" });
    const b = await h.call("POST", "/v1/register", "sh_at_member2", { name: "desk-b1" });
    expect((await h.call("GET", "/v1/whoami", a.body.token)).body.user_id).toBe("u-member");
    expect((await h.call("GET", "/v1/whoami", b.body.token)).body.user_id).toBe("u-member2");
  });

  it("a persisted registration keeps its user_id across a restart", async () => {
    const dir = mkdtempSync(join(tmpdir(), "relaygate-whoami-"));
    try {
      const path = join(dir, "relaygate.db");
      const before = harness({ store: new Store(path) });
      const desk = await before.call("POST", "/v1/register", "sh_at_member", { name: "desk-p", recovery: "recovery-proof-0123456789" });
      const launched = await before.call("POST", "/v1/register", "sh_lt_launch", { name: "launched-1" });
      const keyed = await before.call("POST", "/v1/register", "enroll-local-0000000000000000", { name: "keyed-p" });
      before.store.close();
      // A fresh process: new store on the same file, and no introspection behind the answer.
      const after = harness({ store: new Store(path) });
      expect((await after.call("GET", "/v1/whoami", desk.body.token)).body).toMatchObject({ name: "desk-p", user_id: "u-member" });
      expect((await after.call("GET", "/v1/whoami", launched.body.token)).body).toMatchObject({ name: "launched-1", user_id: "u-member" });
      expect((await after.call("GET", "/v1/whoami", keyed.body.token)).body).not.toHaveProperty("user_id");
      expect(after.introspections).toHaveLength(0);
      after.store.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("an agent uploading with a person's device token as its Sessions credential", () => {
  // A headless uploader (e.g. the Slack app's agent host) sends the agent's rg_ token in X-Relaygate-Token and an
  // uploader user's device token in Authorization. The agent is the principal: the session is the agent's, in the
  // agent's group, even though the device token alone would map to another group.
  it("owns the new session in the agent's group, forwards the device token, and never introspects it", async () => {
    const pol = parsePolicy({
      ...policy(),
      enrollmentKeys: [...policy().enrollmentKeys, { id: "slack-bridge", gid: 22, sha256: sha256("enroll-pit-00000000000000000000") }],
      controlPrincipals: [{ match: { orgIds: ["org-1"], kinds: ["device", "launch"] }, gid: 11 }],
    });
    const h = harness({ policy: pol });
    const reg = await h.call("POST", "/v1/register", "enroll-pit-00000000000000000000", { name: "slack-c1-1", recovery: "recovery-proof-0123456789" });
    expect(reg.status).toBe(200);
    expect(reg.body).toMatchObject({ gid: 22 });
    // The same device token on its own is a local (11) principal: its own upload lands in local.
    expect((await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", h.batch("person-1"))).status).toBe(200);
    expect(h.store.session("person-1")).toMatchObject({ gid: 11 });
    const before = h.introspections.length;
    const up = await h.call("POST", "/sessions/v1/delivery/batches", undefined, h.batch("slack-1"), { "x-relaygate-token": reg.body.token, authorization: "Bearer sh_at_member" });
    expect(up.status).toBe(200);
    expect(h.store.session("slack-1")).toMatchObject({ owner: reg.body.agent_id, gid: 22 });
    expect(h.calls.at(-1)).toMatchObject({ path: "/v1/delivery/batches", auth: "Bearer sh_at_member" });
    expect(h.introspections.length).toBe(before);
    // A later upload by the local person (the pit's sessionDefaults grant 11:w here) never moves it.
    expect((await h.call("POST", "/sessions/v1/delivery/batches", "sh_at_member", h.batch("slack-1"))).status).toBe(200);
    expect(h.store.session("slack-1")).toMatchObject({ owner: reg.body.agent_id, gid: 22 });
  });
});
