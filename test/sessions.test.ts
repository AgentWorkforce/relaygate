import { gzipSync, zstdCompressSync } from "node:zlib";
import { Hono } from "hono";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { routeSessionsHosts } from "../src/sessions.js";
import { ChainClassifier, RuleClassifier, type Classifier } from "../src/classifier.js";
import { parsePolicy } from "../src/policy.js";
import { sha256, Store } from "../src/store.js";
import { UPSTREAM_ASSERTION_HEADER, verifyUpstreamAssertion, type UpstreamAssertionConfig } from "../src/upstream-assertion.js";
import { ASSERTION_PRIVATE_KEY, ASSERTION_PUBLIC_KEY } from "./assertion-fixture.js";

const KEYS = { local: "enroll-local-0000000000000000", pit: "enroll-pit-00000000000000000000", guest: "enroll-guest-0000000000000000000" };
const SERVICE = "rth_st_service";

function policy(shared: string[] = [], mistaken: string[] = [], writable: string[] = [], extra: Record<string, unknown> = {}) {
  return parsePolicy({
    ...extra,
    groups: [
      { gid: 11, name: "local" },
      { gid: 22, name: "pit" },
      { gid: 44, name: "guest" },
    ],
    enrollmentKeys: [
      { id: "local", gid: 11, sha256: sha256(KEYS.local) },
      { id: "pit", gid: 22, sha256: sha256(KEYS.pit) },
      { id: "vendor", gid: 44, sha256: sha256(KEYS.guest), guest: true, expiresAt: "2099-01-01T00:00:00Z" },
    ],
    sessionDefaults: [
      { gid: 11, mode: "660", acl: [{ gid: 22, perm: "r" }] },
      { gid: 22, mode: "660" },
    ],
    sessionOverrides: [
      ...shared.map((id) => ({ id, acl: [{ gid: 44, perm: "r" }] })),
      ...mistaken.map((id) => ({ id, mode: "666", acl: [{ gid: 44, perm: "rw" }] })),
      ...writable.map((id) => ({ id, acl: [{ gid: 44, perm: "rw" }] })),
    ],
    ceilings: [{ gid: 44, never: [22] }],
    classifier: { rules: [{ id: "ssn", pattern: "\\b\\d{3}-\\d{2}-\\d{4}\\b" }] },
  });
}

function harness(pol = policy(), opts: { token?: string; assertion?: UpstreamAssertionConfig; classifier?: Classifier; uploadUrl?: string; readUrl?: string } = { token: SERVICE }) {
  const calls: Array<{ method: string; host: string; path: string; auth: string; body: unknown; raw?: Buffer; headers: Headers }> = [];
  const upstream = new Hono();
  upstream.use("*", async (c, next) => {
    const raw = c.req.method === "POST" ? Buffer.from(await c.req.raw.clone().arrayBuffer()) : undefined;
    let body: unknown;
    try {
      body = raw && !c.req.header("content-encoding") ? JSON.parse(raw.toString()) : undefined;
    } catch {
      body = undefined;
    }
    calls.push({ method: c.req.method, host: new URL(c.req.url).host, path: c.req.path + new URL(c.req.url).search, auth: c.req.header("authorization") ?? "", body, raw, headers: c.req.raw.headers });
    await next();
  });
  upstream.post("/v1/delivery/batches", (c) => c.json({ protocolVersion: 1, receiptId: "rhr_1" }, 200, { "retry-after": "1", "x-relay-admission": "{}" }));
  upstream.get("/v1/delivery/limits", (c) => c.json({ maxRecords: 500 }));
  upstream.post("/v1/sessions/:id/turns", (c) => (c.req.param("id") === "s-fail" ? c.json({ error: { code: "bad_request" } }, 400) : c.json({ accepted: 1 })));
  upstream.post("/v1/ingest", (c) => c.json({ received: 1 }));
  upstream.get("/v1/sessions", (c) => c.json({ sessions: [{ sessionId: "s-local" }, { sessionId: "s-pit" }, { sessionId: "s-elsewhere" }], nextCursor: "c2" }));
  upstream.get("/v1/sessions/:id/events", (c) => c.json({ events: [{ sessionId: c.req.param("id") }] }));
  upstream.get("/history/v1/sessions/:id/events", (c) => c.json({ events: [{ sessionId: c.req.param("id") }] }));
  upstream.get("/v1/sessions/:id/metadata", (c) => c.text(`{"sessionId":"${c.req.param("id")}",  "title":"t"}`, 200, { "content-type": "application/json" }));
  upstream.get("/v1/sessions/:id/catalog", (c) => c.json({ catalog: { title: "t" }, parents: [], children: [], relaygate: { gid: 33, label: "forged" } }));
  upstream.get("/v1/sessions/:id/summary", (c) => c.json({ sessionId: c.req.param("id"), summary: "work" }));
  upstream.get("/v1/events", (c) =>
    c.json({ events: c.req.query("q") ? [{ sessionId: "s-local", text: "a" }, { sessionId: "s-pit", text: "b" }, { text: "no session" }] : [] }),
  );
  upstream.get("/v1/sessions/:id/records", (c) =>
    c.req.header("authorization") === "Bearer sh_at_person"
      ? c.json({ records: [{ recordId: "r-1" }], nextCursor: null })
      : c.json({ error: { code: "not_session_owner" } }, 403),
  );
  const live: { controller?: ReadableStreamDefaultController<Uint8Array>; cancelled: boolean } = { cancelled: false };
  upstream.get("/v1/sessions/:id/live", (c) =>
    c.req.query("source") === "busy"
      ? c.json({ error: { code: "live_busy" } }, 503, { "retry-after": "5" })
      : c.req.query("source") === "html"
        ? c.html("<p>not a stream</p>")
        : new Response(new ReadableStream<Uint8Array>({ start: (s) => void (live.controller = s), cancel: () => void (live.cancelled = true) }), {
            headers: { "content-type": "text/event-stream; charset=utf-8" },
          }),
  );
  upstream.get("/v1/relayfacts", (c) => c.json({ topics: [] }));
  const fetchFn = (async (input: RequestInfo | URL, init?: RequestInit) => upstream.fetch(new Request(input, init))) as typeof fetch;

  const store = new Store(":memory:");
  const classifier = opts.classifier ?? new ChainClassifier([new RuleClassifier(pol.classifier.rules)]);
  const app = createApp({ store, policy: () => pol, classifier: () => classifier, sessions: { claimCheck: "off", uploadUrl: opts.uploadUrl ?? "http://ingest.test", readUrl: opts.readUrl ?? "http://read.test", token: opts.token, assertion: opts.assertion, fetch: fetchFn } });
  const call = async (method: string, path: string, token: string, body?: unknown, headers: Record<string, string> = {}) => {
    const res = await app.request(path, {
      method,
      headers: { "content-type": "application/json", authorization: `Bearer ${token}`, ...headers },
      body: body === undefined ? undefined : typeof body === "string" || body instanceof Uint8Array ? (body as BodyInit) : JSON.stringify(body),
    });
    const text = await res.text();
    let parsed: any = text;
    try {
      parsed = JSON.parse(text);
    } catch {
      /* not JSON */
    }
    return { status: res.status, body: parsed as Record<string, any>, headers: res.headers };
  };
  const token = async (key: string, name: string) => String((await call("POST", "/v1/register", key, { name })).body.token);
  const turns = (tok: string, id: string, content = "worked on it") =>
    call("POST", `/sessions/v1/sessions/${id}/turns`, tok, { sessionOwner: "someone-else", turns: [{ turnIndex: 0, role: "assistant", content, sessionOwner: "forged" }] });
  return { store, call, token, turns, calls, app, live };
}

async function world(pol = policy(), opts?: { token?: string; assertion?: UpstreamAssertionConfig; classifier?: Classifier; uploadUrl?: string; readUrl?: string }) {
  const h = opts ? harness(pol, { token: SERVICE, ...opts }) : harness(pol);
  const local = await h.token(KEYS.local, "local-a");
  const pit = await h.token(KEYS.pit, "pit-a");
  const guest = await h.token(KEYS.guest, "guest-a");
  expect((await h.turns(local, "s-local")).status).toBe(200);
  expect((await h.turns(pit, "s-pit")).status).toBe(200);
  return { ...h, local, pit, guest };
}

describe("Sessions proxy: uploads", () => {
  it("the first uploader owns a session; turns are attributed to it and sent with the service token", async () => {
    const w = await world();
    const sent = w.calls.find((c) => c.path === "/v1/sessions/s-local/turns")!;
    expect(sent.auth).toBe(`Bearer ${SERVICE}`);
    expect(sent.body).toMatchObject({ sessionOwner: "local-a", turns: [{ sessionOwner: "local-a", content: "worked on it" }] });
    expect(w.store.session("s-local")).toMatchObject({ gid: 11 });
  });

  it("pit agents can't write local sessions, and local agents can't write pit sessions", async () => {
    const w = await world();
    const before = w.calls.length;
    expect((await w.turns(w.pit, "s-local")).status).toBe(403);
    expect((await w.turns(w.local, "s-pit")).status).toBe(403);
    expect(w.calls.length).toBe(before);
    // Ownership never moves.
    expect(w.store.session("s-local")?.owner).toBe(w.store.agentByName("local-a")?.id);
  });

  it("a batch is all or nothing, and a refused batch claims no new session", async () => {
    const w = await world();
    const before = w.calls.length;
    const res = await w.call("POST", "/sessions/v1/ingest", w.local, {
      machine: {},
      batchId: "b1",
      records: [
        { v: 1, kind: "turn", source: "cli", sessionId: "s-new", content: "fine" },
        { v: 1, kind: "turn", source: "cli", sessionId: "s-pit", content: "sneak" },
      ],
    });
    expect(res.status).toBe(403);
    expect(w.calls.length).toBe(before);
    expect(w.store.session("s-new")).toBeUndefined();
    expect((await w.call("POST", "/sessions/v1/ingest", w.local, { machine: {}, batchId: "b2", records: [{ v: 1, kind: "turn", source: "cli", sessionId: "s-new", content: "fine" }] })).status).toBe(200);
    expect(w.store.session("s-new")?.gid).toBe(11);
  });
});

describe("Sessions proxy: reads", () => {
  it("pit agents read local sessions; local agents never read pit sessions", async () => {
    const w = await world();
    expect((await w.call("GET", "/sessions/v1/sessions/s-local/events", w.pit)).status).toBe(200);
    expect((await w.call("GET", "/sessions/v1/sessions/s-pit/turns", w.local)).status).toBe(404);
    expect((await w.call("GET", "/sessions/v1/sessions/s-elsewhere/events", w.pit)).status).toBe(404);
  });

  it("a guest reads only the sessions shared with it, and never a pit session even with a mistaken override", async () => {
    const w = await world(policy(["s-local"], ["s-pit"]));
    expect((await w.call("GET", "/sessions/v1/sessions/s-local/events", w.guest)).status).toBe(200);
    expect((await w.turns(w.guest, "s-local")).status).toBe(403);
    expect((await w.call("GET", "/sessions/v1/sessions/s-pit/events", w.guest)).status).toBe(404);
    expect((await w.turns(w.guest, "s-pit")).status).toBe(403);
    // Without the share, the guest sees nothing.
    const plain = await world();
    expect((await plain.call("GET", "/sessions/v1/sessions/s-local/events", plain.guest)).status).toBe(404);
  });

  it("filters lists to readable sessions and keeps the cursor", async () => {
    const w = await world();
    const list = async (tok: string) => (await w.call("GET", "/sessions/v1/sessions?limit=10", tok)).body;
    expect((await list(w.local)).sessions.map((s: any) => s.sessionId)).toEqual(["s-local"]);
    expect((await list(w.pit)).sessions.map((s: any) => s.sessionId)).toEqual(["s-local", "s-pit"]);
    expect((await list(w.guest)).sessions).toEqual([]);
    expect((await list(w.local)).nextCursor).toBe("c2");
    expect(w.calls.at(-1)?.path).toBe("/v1/sessions?limit=10");
  });

  it("GET /events needs exactly one readable session", async () => {
    const w = await world();
    expect((await w.call("GET", "/sessions/v1/events", w.local)).status).toBe(400);
    expect((await w.call("GET", "/sessions/v1/events?session=s-local&session=s-pit", w.local)).status).toBe(400);
    expect((await w.call("GET", "/sessions/v1/events?session=s-pit", w.local)).status).toBe(404);
    expect((await w.call("GET", "/sessions/v1/events?session=s-local", w.local)).status).toBe(200);
  });

  it("refuses unknown routes and unauthenticated calls", async () => {
    const w = await world();
    expect((await w.call("POST", "/sessions/v1/turns/batches", w.local, {})).body.error.code).toBe("relaygate_route_not_proxied");
    expect((await w.call("GET", "/sessions/v1/sessions", "rg_nope")).status).toBe(401);
  });
});

describe("Sessions proxy: group labels", () => {
  const labeled = () => policy([], [], [], { groupLabels: { "22": { label: "pit", description: "Pit crew" } } });

  it("labels each readable session its labeled group owns, and only those", async () => {
    const w = await world(labeled());
    const pit = (await w.call("GET", "/sessions/v1/sessions?limit=10", w.pit)).body;
    expect(pit.sessions).toEqual([{ sessionId: "s-local" }, { sessionId: "s-pit", relaygate: { gid: 22, label: "pit" } }]);
    expect(pit.nextCursor).toBe("c2");
    // A local agent never sees the pit session, so it never sees the label either.
    expect((await w.call("GET", "/sessions/v1/sessions", w.local)).body.sessions).toEqual([{ sessionId: "s-local" }]);
  });

  it("labels one session's metadata and catalog; other views and unlabeled sessions pass byte for byte", async () => {
    const w = await world(labeled());
    expect((await w.call("GET", "/sessions/v1/sessions/s-pit/metadata", w.pit)).body).toEqual({ sessionId: "s-pit", title: "t", relaygate: { gid: 22, label: "pit" } });
    const raw = await w.app.request("/sessions/v1/sessions/s-local/metadata", { headers: { authorization: `Bearer ${w.pit}` } });
    expect(await raw.text()).toBe('{"sessionId":"s-local",  "title":"t"}');
    // A relaygate key from upstream is never passed on as if relaygate said it.
    expect((await w.call("GET", "/sessions/v1/sessions/s-pit/catalog", w.pit)).body.relaygate).toEqual({ gid: 22, label: "pit" });
    expect((await w.call("GET", "/sessions/v1/sessions/s-local/catalog", w.pit)).body).not.toHaveProperty("relaygate");
    expect((await w.call("GET", "/sessions/v1/sessions/s-pit/events", w.pit)).body).toEqual({ events: [{ sessionId: "s-pit" }] });
    expect((await w.call("GET", "/sessions/v1/sessions/s-pit/metadata", w.local)).status).toBe(404);
  });

  it("without groupLabels nothing is labeled", async () => {
    const w = await world();
    expect((await w.call("GET", "/sessions/v1/sessions", w.pit)).body.sessions).toEqual([{ sessionId: "s-local" }, { sessionId: "s-pit" }]);
    expect((await w.call("GET", "/sessions/v1/sessions/s-pit/metadata", w.pit)).body).not.toHaveProperty("relaygate");
  });

  it("validates labels: known groups, short plain text", () => {
    const base = { groups: [{ gid: 22, name: "pit" }], enrollmentKeys: [] };
    expect(parsePolicy({ ...base, groupLabels: { "22": { label: "pit" } } }).groupLabels).toEqual({ "22": { label: "pit" } });
    expect(parsePolicy(base).groupLabels).toBeUndefined();
    expect(() => parsePolicy({ ...base, groupLabels: { "33": { label: "admins" } } })).toThrow(/groupLabels \(gid 33\)/);
    for (const label of ["", " pit", "pit ", "x".repeat(25), "<b>pit</b>", "pit\n"]) {
      expect(() => parsePolicy({ ...base, groupLabels: { "22": { label } } })).toThrow();
    }
    expect(() => parsePolicy({ ...base, groupLabels: { "022": { label: "pit" } } })).toThrow();
    expect(() => parsePolicy({ ...base, groupLabels: { "22": { label: "pit", color: "red" } } })).toThrow();
  });
});

describe("Sessions proxy: runtime session access", () => {
  const managed = () => policy([], [], [], { sessionAccessAdmins: { gids: [22] } });

  it("round trips overlapping policy ACL grants as their combined permission", async () => {
    const pol = managed();
    pol.sessionOverrides.push({ id: "s-local", acl: [{ gid: 22, perm: "w" }] });
    const w = await world(pol);
    const card = await w.call("GET", "/sessions/v1/sessions/s-local/access", w.pit);
    expect(card.body.access.acl).toEqual([{ gid: 22, perm: "rw" }]);
    const edited = await w.call("PATCH", "/sessions/v1/sessions/s-local/access", w.pit, {
      mode: card.body.access.mode,
      acl: card.body.access.acl,
      expectedVersion: card.body.access.version,
    });
    expect(edited.status).toBe(200);
    expect(edited.body.access.acl).toEqual([{ gid: 22, perm: "rw" }]);
  });

  it("round trips a pre-upgrade runtime ACL with repeated policy gids", async () => {
    const w = await world(managed());
    const legacyAcl = [{ gid: 22, perm: "r" as const }, { gid: 44, perm: "r" as const }, { gid: 22, perm: "w" as const }];
    const saved = w.store.putSessionAccess({
      sessionId: "s-local",
      gid: 11,
      mode: "600",
      acl: legacyAcl,
      users: [],
      label: null,
      reset: false,
      updatedBy: w.store.agentByName("pit-a")!.id,
    }, 0);
    expect(saved.updated).toBe(true);
    expect(w.store.sessionAccess("s-local")?.acl).toEqual(legacyAcl);

    const card = await w.call("GET", "/sessions/v1/sessions/s-local/access", w.pit);
    expect(card.body.access.acl).toEqual([{ gid: 22, perm: "rw" }, { gid: 44, perm: "r" }]);
    const edited = await w.call("PATCH", "/sessions/v1/sessions/s-local/access", w.pit, {
      mode: "000",
      acl: card.body.access.acl,
      expectedVersion: card.body.access.version,
    });
    expect(edited.status).toBe(200);
    expect(w.store.sessionAccess("s-local")?.acl).toEqual(card.body.access.acl);
  });

  it("lets only an authorized group replace access, then enforces it on every read shape", async () => {
    const w = await world(managed());
    expect((await w.call("PATCH", "/sessions/v1/sessions/s-local/access", w.local, { mode: "000", acl: [{ gid: 44, perm: "r" }] })).status).toBe(403);

    const changed = await w.call("PATCH", "/sessions/v1/sessions/s-local/access", w.pit, {
      mode: "000",
      acl: [{ gid: 44, perm: "r" }],
      label: "restricted",
      expectedVersion: 0,
      reason: "sensitive",
    });
    expect(changed.status).toBe(200);
    expect(changed.body.access).toMatchObject({ gid: 11, mode: "000", acl: [{ gid: 44, perm: "r" }], label: "restricted", version: 1 });

    // The old owner and old cross-group reader both lose access; the named reader group gains it.
    for (const view of ["events", "turns", "metadata", "thread", "catalog", "timing", "analysis", "brief", "summary"]) {
      expect((await w.call("GET", `/sessions/v1/sessions/s-local/${view}`, w.local)).status, view).toBe(404);
      expect((await w.call("GET", `/sessions/v1/sessions/s-local/${view}`, w.pit)).status, view).toBe(404);
    }
    expect((await w.call("GET", "/sessions/v1/sessions/s-local/summary", w.guest)).status).toBe(200);
    expect((await w.call("GET", "/sessions/v1/events?session=s-local", w.local)).status).toBe(404);
    expect((await w.call("GET", "/sessions/v1/events?q=hello", w.local)).body.events).toEqual([]);
    expect((await w.call("GET", "/sessions/v1/events?q=hello", w.guest)).body.events.map((e: any) => e.sessionId)).toEqual(["s-local"]);
    expect((await w.call("GET", "/sessions/v1/sessions", w.local)).body.sessions).toEqual([]);
    expect((await w.call("GET", "/sessions/v1/sessions", w.guest)).body.sessions).toEqual([
      { sessionId: "s-local", relaygate: { gid: 11, label: "restricted" } },
    ]);
  });

  it("forwards stored records with the caller's own credential only", async () => {
    const w = await world(managed());
    const path = "/sessions/v1/sessions/s-local/records?source=codex&cursor=b96r1%3Aabc";
    const read = (headers: Record<string, string>) => w.app.request(path, { headers });
    const before = w.calls.length;
    // An rg_ token alone would be sent on as the service, which is no session's owner.
    expect((await read({ authorization: `Bearer ${w.local}` })).status).toBe(401);
    expect((await read({ authorization: "Bearer sh_at_person", "x-relaygate-token": w.guest })).status).toBe(404);
    expect(w.calls).toHaveLength(before);

    const own = await read({ authorization: "Bearer sh_at_person", "x-relaygate-token": w.local });
    expect([own.status, await own.json()]).toEqual([200, { records: [{ recordId: "r-1" }], nextCursor: null }]);
    expect(w.calls.at(-1)).toMatchObject({ path: "/v1/sessions/s-local/records?source=codex&cursor=b96r1%3Aabc", auth: "Bearer sh_at_person" });
    const other = await read({ authorization: "Bearer sh_at_colleague", "x-relaygate-token": w.local });
    expect([other.status, await other.json()]).toEqual([403, { error: { code: "not_session_owner" } }]);
  });

  it("passes a live stream on as it is sent, and ends it at the next piece once access is gone", async () => {
    const w = await world(managed());
    const open = (token: string, source = "codex", method = "GET") =>
      w.app.request(`/sessions/v1/sessions/s-local/live?source=${source}`, { method, headers: { authorization: `Bearer ${token}` } });
    const send = (text: string) => w.live.controller!.enqueue(new TextEncoder().encode(text));
    const before = w.calls.length;
    expect((await open(w.guest)).status).toBe(404);
    expect((await open(w.local, "codex", "HEAD")).status).toBe(404);
    expect(w.calls).toHaveLength(before);

    const res = await open(w.local);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("text/event-stream; charset=utf-8");
    expect(res.headers.get("x-accel-buffering")).toBe("no");
    expect(w.calls.at(-1)).toMatchObject({ path: "/v1/sessions/s-local/live?source=codex", auth: `Bearer ${SERVICE}` });
    const reader = res.body!.getReader();
    send("event: ready\n\n");
    expect(new TextDecoder().decode((await reader.read()).value)).toBe("event: ready\n\n");
    expect((await w.call("PATCH", "/sessions/v1/sessions/s-local/access", w.pit, { mode: "000", expectedVersion: 0 })).status).toBe(200);
    send("event: events\ndata: after the change\n\n");
    expect(await reader.read()).toEqual({ done: true, value: undefined });
    await expect.poll(() => w.live.cancelled).toBe(true);
    expect((await open(w.local)).status).toBe(404);
  });

  it("ends a live stream when the agent's token is revoked, and passes refusals through", async () => {
    const w = await world(managed());
    const open = (source: string) => w.app.request(`/sessions/v1/sessions/s-local/live?source=${source}`, { headers: { authorization: `Bearer ${w.local}` } });
    const busy = await open("busy");
    expect([busy.status, busy.headers.get("retry-after"), await busy.json()]).toEqual([503, "5", { error: { code: "live_busy" } }]);
    expect((await open("html")).status).toBe(502);
    const reader = (await open("codex")).body!.getReader();
    w.store.revokeTokenHash(sha256(w.local));
    w.live.controller!.enqueue(new TextEncoder().encode("event: events\n\n"));
    expect((await reader.read()).done).toBe(true);
  });

  it("persists immutable versions, rejects lost updates and exposes a manager-only audit trail", async () => {
    const w = await world(managed());
    expect((await w.call("GET", "/sessions/v1/sessions/s-local/access", w.local)).status).toBe(403);
    expect((await w.call("GET", "/sessions/v1/sessions/s-local/access", w.pit)).body).toMatchObject({ runtime: false, access: { version: 0 } });
    expect((await w.call("PATCH", "/sessions/v1/sessions/s-local/access", w.pit, { mode: "000", expectedVersion: 0 })).status).toBe(200);
    const conflict = await w.call("PATCH", "/sessions/v1/sessions/s-local/access", w.pit, { label: "legal", expectedVersion: 0 });
    expect(conflict).toMatchObject({ status: 409, body: { currentVersion: 1 } });
    expect((await w.call("PATCH", "/sessions/v1/sessions/s-local/access", w.pit, { label: "legal", expectedVersion: 1 })).body.access.version).toBe(2);
    expect((await w.call("PATCH", "/sessions/v1/sessions/s-local/access", w.pit, { label: null, expectedVersion: 2 })).body.access.label).toBeNull();
    const afterModeOnly = await w.call("PATCH", "/sessions/v1/sessions/s-local/access", w.pit, { mode: "600", expectedVersion: 3 });
    expect(afterModeOnly.body.access).toMatchObject({ version: 4, label: null });
    const history = await w.call("GET", "/sessions/v1/sessions/s-local/access/history", w.pit);
    expect(history.body.rows).toHaveLength(4);
    expect(history.body.rows[0]).toMatchObject({ version: 1, before: null, after: { mode: "000", version: 1 } });
    expect(history.body.rows[1]).toMatchObject({ version: 2, before: { version: 1 }, after: { label: "legal", version: 2 } });
  });

  it("audits a versioned reset and immediately restores live policy defaults", async () => {
    const w = await world(managed());
    expect(
      (
        await w.call("PATCH", "/sessions/v1/sessions/s-local/access", w.pit, {
          mode: "000",
          acl: [{ gid: 44, perm: "r" }],
          label: "restricted",
          expectedVersion: 0,
        })
      ).status,
    ).toBe(200);
    expect((await w.call("GET", "/sessions/v1/sessions/s-local/events", w.local)).status).toBe(404);
    expect((await w.call("GET", "/sessions/v1/sessions/s-local/events", w.guest)).status).toBe(200);

    const reset = await w.call("POST", "/sessions/v1/sessions/s-local/access/reset", w.pit, { expectedVersion: 1, reason: "classification cleared" });
    expect(reset).toMatchObject({ status: 200, body: { runtime: false, reset: true, access: { version: 2, reset: true } } });
    expect((await w.call("GET", "/sessions/v1/sessions/s-local/events", w.local)).status).toBe(200);
    expect((await w.call("GET", "/sessions/v1/sessions/s-local/events", w.guest)).status).toBe(404);
    const history = await w.call("GET", "/sessions/v1/sessions/s-local/access/history", w.pit);
    expect(history.body.rows.at(-1)).toMatchObject({ version: 2, reason: "classification cleared", after: { reset: true, version: 2 } });

    // A stale reset or edit cannot reuse version zero, and the next override continues monotonically.
    expect((await w.call("POST", "/sessions/v1/sessions/s-local/access/reset", w.pit, { expectedVersion: 1 })).status).toBe(409);
    expect((await w.call("PATCH", "/sessions/v1/sessions/s-local/access", w.pit, { mode: "600", expectedVersion: 2 })).body.access.version).toBe(3);
  });

  it("validates configured managers and runtime gids and labels", async () => {
    expect(() => parsePolicy({ groups: [{ gid: 1, name: "one" }], enrollmentKeys: [], sessionAccessAdmins: { gids: [2] } })).toThrow(/sessionAccessAdmins/);
    const w = await world(managed());
    expect((await w.call("PATCH", "/sessions/v1/sessions/s-local/access", w.pit, { acl: [{ gid: 999, perm: "r" }] })).status).toBe(400);
    expect((await w.call("PATCH", "/sessions/v1/sessions/s-local/access", w.pit, { label: "<secret>" })).status).toBe(400);
  });

  it("keeps the immutable first-uploader group under its original ceiling after a relabel", async () => {
    const w = await world(policy([], [], [], { sessionAccessAdmins: { gids: [22] } }));
    expect((await w.call("PATCH", "/sessions/v1/sessions/s-pit/access", w.pit, { gid: 11, mode: "000", acl: [{ gid: 44, perm: "r" }], expectedVersion: 0 })).status).toBe(200);
    expect((await w.call("GET", "/sessions/v1/sessions/s-pit/events", w.guest)).status).toBe(404);
  });

  it("re-decides a write if runtime access changes while its classifier is running", async () => {
    let release!: () => void;
    let started!: () => void;
    const waitForRelease = new Promise<void>((resolve) => (release = resolve));
    const didStart = new Promise<void>((resolve) => (started = resolve));
    const classifier: Classifier = {
      async classify() {
        started();
        await waitForRelease;
        return { decision: "allow", reason: "test:allow" };
      },
    };
    const w = await world(policy([], [], ["s-local"], { sessionAccessAdmins: { gids: [22] } }), { classifier });
    const before = w.calls.length;
    const pending = w.turns(w.guest, "s-local");
    await didStart;
    expect((await w.call("PATCH", "/sessions/v1/sessions/s-local/access", w.pit, { mode: "000", acl: [], expectedVersion: 0 })).status).toBe(200);
    release();
    expect((await pending).status).toBe(403);
    expect(w.calls).toHaveLength(before);
  });
});

describe("Sessions proxy: signed upstream assertions", () => {
  const kid = "test-current";
  const at = 1_800_000_000_000;

  it("signs exact write bytes and session scope after the write is allowed", async () => {
    const h = harness(policy(), { token: SERVICE, assertion: { key: ASSERTION_PRIVATE_KEY, kid, now: () => at } });
    const local = await h.token(KEYS.local, "local-signer");
    expect((await h.turns(local, "s-signed")).status).toBe(200);
    const sent = h.calls.at(-1)!;
    const claims = verifyUpstreamAssertion(
      sent.headers.get(UPSTREAM_ASSERTION_HEADER)!,
      new Map([[kid, ASSERTION_PUBLIC_KEY]]),
      {
        method: "POST",
        path: "/v1/sessions/s-signed/turns",
        body: sent.raw!,
        credential: `Bearer ${SERVICE}`,
        audience: "ingest-edge",
        access: "write",
        sessionIds: ["s-signed"],
      },
      at,
    );
    expect(claims.principal).toMatchObject({ agent_id: h.store.agentByName("local-signer")!.id, gid: 11 });
  });

  it("distinguishes a gated single-session read from a relaygate-filtered list/search", async () => {
    const h = harness(policy(), { token: SERVICE, assertion: { key: ASSERTION_PRIVATE_KEY, kid, now: () => at } });
    const local = await h.token(KEYS.local, "local-reader");
    await h.turns(local, "s-signed");
    await h.call("GET", "/sessions/v1/sessions/s-signed/events?limit=5", local);
    let sent = h.calls.at(-1)!;
    expect(verifyUpstreamAssertion(sent.headers.get(UPSTREAM_ASSERTION_HEADER)!, new Map([[kid, ASSERTION_PUBLIC_KEY]]), {
      method: "GET", path: "/v1/sessions/s-signed/events?limit=5", credential: `Bearer ${SERVICE}`, audience: "session-read-api", access: "read", sessionIds: ["s-signed"],
    }, at).session_ids).toEqual(["s-signed"]);

    await h.call("GET", "/sessions/v1/events?q=work&limit=10", local);
    sent = h.calls.at(-1)!;
    expect(verifyUpstreamAssertion(sent.headers.get(UPSTREAM_ASSERTION_HEADER)!, new Map([[kid, ASSERTION_PUBLIC_KEY]]), {
      method: "GET", path: "/v1/events?q=work&limit=10", credential: `Bearer ${SERVICE}`, audience: "session-read-api", access: "filter", sessionIds: [],
    }, at).access).toBe("filter");

    await h.call("GET", "/sessions/v1/relayfacts?limit=5", local);
    sent = h.calls.at(-1)!;
    expect(verifyUpstreamAssertion(sent.headers.get(UPSTREAM_ASSERTION_HEADER)!, new Map([[kid, ASSERTION_PUBLIC_KEY]]), {
      method: "GET", path: "/v1/relayfacts?limit=5", credential: `Bearer ${SERVICE}`, audience: "session-read-api", access: "passthrough", sessionIds: [],
    }, at).access).toBe("passthrough");
  });

  it("matches the verifier's strict event-query classification", async () => {
    const h = harness(policy(), { token: SERVICE, assertion: { key: ASSERTION_PRIVATE_KEY, kid, now: () => at } });
    const local = await h.token(KEYS.local, "event-query-signer");
    await h.turns(local, "s-signed");

    expect((await h.call("GET", "/sessions/v1/events?session=&q=work", local)).status).toBe(200);
    let sent = h.calls.at(-1)!;
    expect(verifyUpstreamAssertion(sent.headers.get(UPSTREAM_ASSERTION_HEADER)!, new Map([[kid, ASSERTION_PUBLIC_KEY]]), {
      method: "GET", path: "/v1/events?session=&q=work", credential: `Bearer ${SERVICE}`, audience: "session-read-api", access: "filter", sessionIds: [],
    }, at).access).toBe("filter");

    expect((await h.call("GET", "/sessions/v1/events?session=s-signed&q=", local)).status).toBe(200);
    sent = h.calls.at(-1)!;
    expect(verifyUpstreamAssertion(sent.headers.get(UPSTREAM_ASSERTION_HEADER)!, new Map([[kid, ASSERTION_PUBLIC_KEY]]), {
      method: "GET", path: "/v1/events?session=s-signed&q=", credential: `Bearer ${SERVICE}`, audience: "session-read-api", access: "read", sessionIds: ["s-signed"],
    }, at).access).toBe("read");

    const before = h.calls.length;
    for (const path of [
      "/sessions/v1/events?session=&q=",
      "/sessions/v1/events?q=one&q=two",
      "/sessions/v1/events?session=s-signed&q=one&q=two",
      "/sessions/v1/events?session=%FF",
      "/sessions/v1/events?q=%E0%A4%A",
    ]) {
      expect((await h.call("GET", path, local)).status, path).toBe(400);
    }
    expect(h.calls).toHaveLength(before);
  });

  it("signs the resolved upstream path when the configured origin has a path prefix", async () => {
    const h = harness(policy(), { token: SERVICE, assertion: { key: ASSERTION_PRIVATE_KEY, kid, now: () => at }, readUrl: "http://read.test/history/" });
    const local = await h.token(KEYS.local, "local-prefixed");
    await h.turns(local, "s-prefixed");
    expect((await h.call("GET", "/sessions/v1/sessions/s-prefixed/events?limit=5", local)).status).toBe(200);
    const sent = h.calls.at(-1)!;
    expect(sent.path).toBe("/history/v1/sessions/s-prefixed/events?limit=5");
    expect(verifyUpstreamAssertion(sent.headers.get(UPSTREAM_ASSERTION_HEADER)!, new Map([[kid, ASSERTION_PUBLIC_KEY]]), {
      method: "GET", path: sent.path, credential: `Bearer ${SERVICE}`, audience: "session-read-api", access: "read", sessionIds: ["s-prefixed"],
    }, at).path).toBe(sent.path);
  });
});

describe("Sessions proxy: review regressions", () => {
  it("a failed first upload keeps the session with its uploader, who can retry; no one else gets it", async () => {
    const w = await world();
    expect((await w.turns(w.local, "s-fail")).status).toBe(400);
    expect(w.store.session("s-fail")?.owner).toBe(w.store.agentByName("local-a")?.id);
    expect((await w.turns(w.pit, "s-fail")).status).toBe(403);
  });

  it("the classifier sees top-level fields too", async () => {
    const w = await world(policy([], [], ["s-local"]));
    const turns = await w.call("POST", "/sessions/v1/sessions/s-local/turns", w.guest, { note: "ssn 123-45-6789", turns: [{ turnIndex: 1, role: "assistant", content: "ok" }] });
    expect(turns.body.error.code).toBe("relaygate_classified");
    const ingest = await w.call("POST", "/sessions/v1/ingest", w.guest, {
      machine: { hostname: "ssn 123-45-6789" },
      batchId: "b",
      records: [{ v: 1, kind: "turn", source: "cli", sessionId: "s-local", content: "ok" }],
    });
    expect(ingest.body.error.code).toBe("relaygate_classified");
  });

  it("claims are all or nothing", () => {
    const store = new Store(":memory:");
    const a = store.createAgent("local-a", 11, "local", undefined);
    const b = store.createAgent("pit-a", 22, "pit", undefined);
    expect(store.claimSessions(["beta"], b.id, 22).claimed).toBe(true);
    expect(store.claimSessions(["alpha", "beta"], a.id, 11)).toEqual({ claimed: false, taken: ["beta"] });
    expect(store.session("alpha")).toBeUndefined();
  });

  it("a session override can't move a session to another group", () => {
    expect(() => policy()).not.toThrow();
    expect(() =>
      parsePolicy({ ...policy(), sessionOverrides: [{ id: "s-pit", gid: 11, acl: [{ gid: 44, perm: "r" }] }] }),
    ).toThrow();
  });

  it("the classifier sees every forwarded field, not only content", async () => {
    const w = await world(policy([], [], ["s-local"]));
    const res = await w.call("POST", "/sessions/v1/sessions/s-local/turns", w.guest, {
      turns: [{ turnIndex: 1, role: "assistant", content: "harmless", metadata: { note: "ssn 123-45-6789" } }],
    });
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe("relaygate_classified");
  });

  it("ingest records carry relaygate's attribution, not the client's", async () => {
    const w = await world();
    await w.call("POST", "/sessions/v1/ingest", w.local, {
      machine: {},
      batchId: "b1",
      records: [{ v: 1, kind: "turn", source: "cli", sessionId: "s-local", sessionOwner: "pit-a", tags: ["x", "relaygate:agent:pit-a"] }],
    });
    const sent = w.calls.at(-1)!.body as any;
    expect(sent.records[0]).toMatchObject({ sessionOwner: "local-a", tags: ["x", "relaygate:agent:local-a"] });
  });
});

describe("Sessions proxy: the caller's own credential", () => {
  const batch = (records: Array<Record<string, unknown>>) => ({
    protocolVersion: 1,
    batch: { schema_version: 1, origin_id: "o", batch_id: "b1", records },
  });
  const rec = (session_id: unknown, payload: unknown = { text: "work" }) => ({ schema_version: 1, record_id: "r", kind: "turn", source: "cli", session_id, operation: "upsert", payload });

  it("forwards the caller's Sessions credential unchanged, to the upload and read origins", async () => {
    const h = harness(policy(), {});
    const local = await h.token(KEYS.local, "local-a");
    const as = (sessionsCred: string) => ({ "x-relaygate-token": local, authorization: `Bearer ${sessionsCred}` });
    const up = await h.call("POST", "/sessions/v1/sessions/s-own/turns", local, { turns: [{ turnIndex: 0, content: "x" }] }, as("sh_at_device"));
    expect(up.status).toBe(200);
    expect(h.calls.at(-1)).toMatchObject({ host: "ingest.test", auth: "Bearer sh_at_device" });
    await h.call("GET", "/sessions/v1/sessions/s-own/events?workspace=w1", local, undefined, as("rth_at_read_user"));
    expect(h.calls.at(-1)).toMatchObject({ host: "read.test", auth: "Bearer rth_at_read_user", path: "/v1/sessions/s-own/events?workspace=w1" });
    // With no service token configured, an rg_ token alone has no Sessions credential to forward.
    expect((await h.call("GET", "/sessions/v1/sessions/s-own/events", local)).status).toBe(401);
    // And without an rg_ principal there is no access at all.
    expect((await h.call("GET", "/sessions/v1/sessions/s-own/events", "sh_at_device")).status).toBe(401);
  });

  it("gates native delivery batches per session_id and forwards the original bytes and encoding", async () => {
    const w = await world();
    for (const [enc, encode] of [
      ["gzip", gzipSync],
      ["zstd", zstdCompressSync],
    ] as const) {
      const before = w.calls.length;
      const mixed = Buffer.from(encode(Buffer.from(JSON.stringify(batch([rec("s-new-" + enc), rec("s-pit")])))));
      const refused = await w.call("POST", "/sessions/v1/delivery/batches", w.local, mixed, { "content-encoding": enc });
      expect(refused.status).toBe(403);
      expect(w.calls.length).toBe(before);
      expect(w.store.session("s-new-" + enc)).toBeUndefined();

      const good = Buffer.from(encode(Buffer.from(JSON.stringify(batch([rec("s-new-" + enc), rec("s-local")])))));
      const res = await w.call("POST", "/sessions/v1/delivery/batches", w.local, good, { "content-encoding": enc, "x-relay-ingest-identity": "forged" });
      expect(res.status).toBe(200);
      expect(res.headers.get("retry-after")).toBe("1");
      const sent = w.calls.at(-1)!;
      expect(sent.path).toBe("/v1/delivery/batches");
      expect(sent.raw!.equals(good)).toBe(true);
      expect(sent.headers.get("content-encoding")).toBe(enc);
      expect(sent.headers.get("x-relay-ingest-identity")).toBeNull();
      expect(w.store.session("s-new-" + enc)?.gid).toBe(11);
    }
  });

  it("labels rewritten bodies as JSON and caps request bodies before buffering them", async () => {
    const w = await world();
    await w.call("POST", "/sessions/v1/sessions/s-local/turns", w.local, JSON.stringify({ turns: [{ turnIndex: 1, content: "x" }] }), { "content-type": "text/plain" });
    expect(w.calls.at(-1)!.headers.get("content-type")).toBe("application/json");
    const big = Buffer.alloc(5 * 1024 * 1024, 32);
    expect((await w.call("POST", "/sessions/v1/delivery/batches", w.local, big, { "content-length": String(big.length) })).status).toBe(413);
  });

  it("refuses records it can't place in a session, and classifies record payloads", async () => {
    const w = await world(policy([], [], ["s-local"]));
    expect((await w.call("POST", "/sessions/v1/delivery/batches", w.local, JSON.stringify(batch([rec(null)])))).status).toBe(400);
    const res = await w.call("POST", "/sessions/v1/delivery/batches", w.guest, JSON.stringify(batch([rec("s-local", { note: "ssn 123-45-6789" })])));
    expect(res.body.error.code).toBe("relaygate_classified");
  });

  it("filters transcript search to readable sessions", async () => {
    const w = await world();
    const res = await w.call("GET", "/sessions/v1/events?q=hello&workspace=w1", w.local);
    expect(res.body.events.map((e: any) => e.sessionId)).toEqual(["s-local"]);
    expect((await w.call("GET", "/sessions/v1/events", w.local)).status).toBe(400);
  });

  it("refuses aggregate reads to groups the policy doesn't name in sessionAggregates", async () => {
    const w = await world();
    for (const path of ["/sessions/v1/sessions/users", "/sessions/v1/digest/daily", "/sessions/v1/sessions/activity"]) {
      expect((await w.call("GET", path, w.local)).status, path).toBe(403);
    }
  });

  it("serves Sessions paths at the root of a configured history host", async () => {
    const w = await world();
    const fetchFn = routeSessionsHosts(w.app.fetch, ["history.example.test"]);
    const res = await fetchFn(new Request("http://history.example.test/v1/sessions?limit=5", { headers: { authorization: `Bearer ${w.local}` } }));
    expect(res.status).toBe(200);
    expect(((await res.json()) as any).sessions.map((s: any) => s.sessionId)).toEqual(["s-local"]);
    // Other hosts keep the normal routes.
    const other = await fetchFn(new Request("http://relaygate.test/healthz"));
    expect(other.status).toBe(200);
  });
});

