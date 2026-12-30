import { createHash } from "node:crypto";
import { Hono } from "hono";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { ChainClassifier } from "../src/classifier.js";
import { parsePolicy } from "../src/policy.js";
import { Store } from "../src/store.js";

const KEY = "rgk_filtered_pages_test_key";
const WS = "ws-1";
type Row = { sessionId: string; at: number };
type Answer = { status?: number; body?: Record<string, unknown>; headers?: Record<string, string>; wait?: number };

/** A read API over `rows`, newest first, whose cursor is the last row of its page, as the real one's is. */
function world(rows: Row[], opts: { mine: (row: Row) => boolean; on?: (call: number, page: { items: Row[]; next: string | null }) => Answer | undefined; fillTimeoutMs?: number; max?: number }) {
  const calls: URLSearchParams[] = [];
  let open = 0;
  let peak = 0;
  const reader = new Hono();
  const page = (key: string) => async (c: any) => {
    const q = new URL(c.req.url).searchParams;
    calls.push(q);
    const call = calls.length;
    peak = Math.max(peak, ++open);
    try {
      const limit = Math.min(Number(q.get("limit") ?? 50), opts.max ?? Infinity);
      const from = q.get("cursor") ? rows.findIndex((r) => `c${r.at}` === q.get("cursor")) + 1 : 0;
      const items = rows.slice(from, from + limit);
      const next = items.length === limit && items.length ? `c${items.at(-1)!.at}` : null;
      const special = opts.on?.(call, { items, next });
      await new Promise((r) => setTimeout(r, special?.wait ?? 0));
      return c.json({ [key]: items, nextCursor: next, correlationId: `corr-${call}`, total: rows.length, ...special?.body }, special?.status ?? 200, { "x-relayhistory-workspace-id": WS, ...special?.headers });
    } finally {
      open--;
    }
  };
  reader.get("/v1/sessions", page("sessions"));
  reader.get("/v1/events", page("events"));
  reader.post("/v1/sessions/:id/turns", (c) => c.json({ accepted: 1 }));
  const policy = parsePolicy({
    groups: [{ gid: 11, name: "local" }],
    enrollmentKeys: [{ id: "local", gid: 11, sha256: createHash("sha256").update(KEY).digest("hex") }],
    sessionDefaults: [{ gid: 11, mode: "660" }],
  });
  const store = new Store(":memory:");
  const app = createApp({
    store, policy: () => policy, classifier: () => new ChainClassifier([]),
    sessions: { claimCheck: "off", uploadUrl: "http://read.test", readUrl: "http://read.test", token: "service", fillTimeoutMs: opts.fillTimeoutMs,
      fetch: (async (input: RequestInfo | URL, init?: RequestInit) => {
        const signal = init?.signal;
        const answer = Promise.resolve(reader.fetch(new Request(input, init)));
        if (!signal) return answer;
        return Promise.race([answer, new Promise<never>((_, no) => signal.addEventListener("abort", () => no(signal.reason)))]);
      }) as typeof fetch },
  });
  const register = async (name: string) =>
    ((await (await app.request("/v1/register", { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${KEY}` }, body: JSON.stringify({ name }) })).json()) as { token: string }).token;
  const ready = (async () => {
    const token = await register("reader");
    for (const id of new Set(rows.filter(opts.mine).map((r) => r.sessionId)))
      await app.request(`/sessions/v1/sessions/${id}/turns`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${token}` }, body: JSON.stringify({ turns: [{ turnIndex: 0, role: "user", content: "hi" }] }) });
    return token;
  })();
  const get = async (path: string, token?: string, signal?: AbortSignal) => {
    const res = await app.request(path, { headers: { authorization: `Bearer ${token ?? (await ready)}` }, signal });
    return { status: res.status, headers: res.headers, body: (await res.json()) as any };
  };
  return { calls, get, register, ready, peak: () => peak };
}

const rows = (n: number): Row[] => Array.from({ length: n }, (_, i) => ({ sessionId: `s-${n - i}`, at: n - i }));
/** The nth row belongs to the caller when `every` divides it. */
const mine = (every: number) => (row: Row) => row.at % every === 0;
const ids = (items: Row[]) => items.map((r) => r.at);

describe.each([["sessions", "/sessions/v1/sessions?", 200], ["events", "/sessions/v1/events?q=a&", 100]] as const)("filtered %s pages", (key, path, max) => {
  it.each([[1, 7], [2, 10], [3, 25], [7, 25], [40, 5], [90, 10], [400, 25]])("walking a workspace where 1 in %i is readable, %i at a time, gives each readable item once", async (every, limit) => {
    const all = rows(1000);
    const w = world(all, { mine: mine(every) });
    const got: number[] = [];
    let cursor: string | null = null;
    let pages = 0;
    do {
      const before = w.calls.length;
      const { body } = await w.get(`${path}limit=${limit}${cursor ? `&cursor=${cursor}` : ""}`);
      expect(body[key].length).toBeLessThanOrEqual(limit);
      expect(w.calls.length - before).toBeLessThanOrEqual(9);
      got.push(...ids(body[key]));
      cursor = body.nextCursor;
    } while (cursor && ++pages < 1000);
    expect(got).toEqual(ids(all.filter(mine(every))));
    expect(w.calls.every((q) => Number(q.get("limit")) <= Math.max(limit, max))).toBe(true);
  });

  it("fills a page that would have come back empty, and says nothing about what it passed", async () => {
    const w = world(rows(150), { mine: (r) => r.at <= 60 });
    const { body } = await w.get(`${path}limit=10`);
    expect(ids(body[key])).toEqual([60, 59, 58, 57, 56, 55, 54, 53, 52, 51]);
    expect(Object.keys(body).sort()).toEqual(["correlationId", key, "nextCursor"].sort());
    expect(body.nextCursor).toBe("c51");
    expect(body.correlationId).toBe("corr-1");
  });

  it("reads once when nothing on the page was hidden, short or not", async () => {
    const w = world(rows(100), { mine: () => true, max: 3 });
    const { body } = await w.get(`${path}limit=10`);
    expect([body[key].length, w.calls.length]).toEqual([3, 1]);
  });

  it("keeps the caller's own query on every read", async () => {
    const w = world(rows(300), { mine: mine(50) });
    await w.get(`${path}limit=5&source=codex&source=claude&since=2026-01-01`);
    expect(w.calls.length).toBeGreaterThan(1);
    for (const q of w.calls) expect([q.getAll("source"), q.get("since"), q.get("q")]).toEqual([["codex", "claude"], "2026-01-01", key === "events" ? "a" : null]);
  });

  it("stops at its bound and gives the cursor to go on from", async () => {
    const w = world(rows(5000), { mine: (r) => r.at === 1 });
    const { body } = await w.get(`${path}limit=10`);
    expect([body[key], w.calls.length, body.nextCursor]).toEqual([[], 9, `c${5000 - 10 - 8 * max + 1}`]);
  });

  it.each([
    ["fails", { status: 503, body: { error: {} } }],
    ["is refused", { status: 403, body: { error: {} } }],
    ["names another workspace", { headers: { "x-relayhistory-workspace-id": "ws-2" } }],
    ["is not a page", { body: { sessions: "x", events: "x" } }],
    ["does not move on", { body: { nextCursor: "c41" } }],
    ["is larger than asked", { body: { sessions: rows(400), events: rows(400) } }],
  ])("ends at the page before one that %s", async (_name, answer) => {
    // 50 rows: 50..41 hold five of the caller's; the next page is the bad one.
    const w = world(rows(50), { mine: mine(2), on: (call) => (call === 2 ? answer : undefined) });
    const { status, body } = await w.get(`${path}limit=10`);
    expect([status, ids(body[key]), body.nextCursor, w.calls.length]).toEqual([200, [50, 48, 46, 44, 42], "c41", 2]);
  });

  it("still reports a failure of the first page", async () => {
    const w = world(rows(50), { mine: mine(2), on: () => ({ status: 503, body: { error: { code: "backend_unavailable" } } }) });
    expect([(await w.get(`${path}limit=10`)).status, w.calls.length]).toEqual([503, 1]);
  });

  it.each([
    [undefined, { reason: "session_partial", sessions: ["s-secret"] }, "session_partial"],
    [{ reason: "session_partial_unbounded" }, { reason: "session_partial", sessions: ["s-secret"] }, "session_partial_unbounded"],
    [{ reason: "session_partial" }, { reason: "session_partial_unbounded" }, "session_partial_unbounded"],
    [{ reason: "session_partial" }, undefined, "session_partial"],
  ])("merges coverage markers (%j then %j)", async (first, second, reason) => {
    const w = world(rows(50), { mine: mine(2), on: (call) => ({ body: { incomplete: call === 1 ? first : second } }) });
    const { body } = await w.get(`${path}limit=10`);
    expect(w.calls.length).toBeGreaterThan(1);
    expect(body.incomplete).toEqual({ reason });
  });

  it("takes the end-of-backend header from the last page it used", async () => {
    const w = world(rows(16), { mine: mine(2), on: (_call, { next }) => (next ? undefined : { headers: { "x-sessions-read-continuation": "history_floor" } }) });
    const res = await w.get(`${path}limit=10`);
    expect([res.body.nextCursor, res.headers.get("x-sessions-read-continuation")]).toEqual([null, "history_floor"]);
  });

  it("answers what it has when time runs out or the first read was slow", async () => {
    const hang = world(rows(50), { mine: mine(2), fillTimeoutMs: 60, on: (call) => (call === 2 ? { wait: 2_000 } : undefined) });
    const started = Date.now();
    const { body } = await hang.get(`${path}limit=10`);
    expect([ids(body[key]), body.nextCursor]).toEqual([[50, 48, 46, 44, 42], "c41"]);
    expect(Date.now() - started).toBeLessThan(1_500);
    const slow = world(rows(50), { mine: mine(2), fillTimeoutMs: 20, on: () => ({ wait: 80 }) });
    expect([(await slow.get(`${path}limit=10`)).body[key].length, slow.calls.length]).toEqual([5, 1]);
  });

  it("stops reading when the caller goes away", async () => {
    const gone = new AbortController();
    const w = world(rows(5000), { mine: (r) => r.at === 1, on: (call) => { if (call === 2) gone.abort(); return undefined; } });
    await w.get(`${path}limit=10`, undefined, gone.signal).catch(() => undefined);
    expect(w.calls.length).toBe(2);
  });

  it("one caller reads on once at a time, and only a few callers do", async () => {
    const w = world(rows(5000), { mine: (r) => r.at === 1, on: () => ({ wait: 5 }) });
    const token = await w.ready;
    await Promise.all(Array.from({ length: 5 }, () => w.get(`${path}limit=10`, token)));
    expect(w.calls.length).toBe(5 + 8);
    w.calls.length = 0;
    const others = await Promise.all(Array.from({ length: 12 }, (_, i) => w.register(`other-${i}`)));
    const pages = await Promise.all(others.map((other) => w.get(`${path}limit=10`, other)));
    expect(w.calls.length).toBe(12 + 8 * 8);
    expect(pages.every((p) => p.status === 200 && p.body.nextCursor)).toBe(true);
    // The places are given back.
    w.calls.length = 0;
    await w.get(`${path}limit=10`, token);
    expect(w.calls.length).toBe(9);
  });
});
