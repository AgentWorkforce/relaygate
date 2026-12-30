import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { FRESH_MS, SessionStartSender, sessionStartsFrom, startCaller, SETTLE_MS } from "../src/session-starts.js";
import { message, removed, sessionRow, startsGate } from "./fakes/session-starts.js";

const id = (n: number) => `${String(n).repeat(8)}-1111-4111-8111-111111111111`;
const [ORG, WS, ANN, BOB] = [id(1), id(2), id(3), id(4)];
const people = { org: ORG, workspace: WS, tokens: { sh_at_ann: ANN, sh_at_bob: BOB } };
const cfg = { url: "http://control.test/internal/v1/events/session-created", secret: "intake-secret-that-is-at-least-32-chars", organizations: new Set([ORG]) };
const ago = (ms: number) => Date.now() - ms;
const HOUR = 3_600_000;

afterEach(() => vi.restoreAllMocks());

/** A sender whose clock is past the settle time, and what Control was sent. */
function sender(store: ReturnType<typeof startsGate>["store"], answer: (n: number) => Response | Promise<Response> = () => Response.json({ outcome: "decided" }), config = cfg) {
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
  const sent: Array<{ headers: Headers; body: string }> = [];
  const clock = { ahead: SETTLE_MS + 1 };
  const s = new SessionStartSender(store, config, {
    now: () => Date.now() + clock.ahead,
    fetch: (async (_url: string, init: RequestInit) => {
      sent.push({ headers: new Headers(init.headers), body: String(init.body) });
      return answer(sent.length);
    }) as typeof fetch,
  });
  return { tick: () => s.tick(), sent, clock };
}

describe("telling relay-control that a session started", () => {
  it("sends one event for a new session, only after it settles, and never again", async () => {
    const h = startsGate(people, cfg);
    expect((await h.deliver("sh_at_ann", [sessionRow("new", ago(3_000)), message("new", ago(2_000)), removed("new")])).status).toBe(200);
    const s = sender(h.store);
    s.clock.ahead = 0;
    await s.tick();
    expect(s.sent).toEqual([]);
    s.clock.ahead = SETTLE_MS + 1;
    await s.tick();
    await h.deliver("sh_at_ann", [message("new", ago(0))]);
    await s.tick();
    expect(s.sent).toHaveLength(1);
    const event = JSON.parse(s.sent[0]!.body);
    expect(event).toEqual({
      type: "session.created.v1", event_id: expect.any(String), org_id: ORG, workspace_id: WS, harness: "claude", canonical_session_id: "new",
      creator_user_id: ANN, attribution: "verified", source: "live", accepted_at: expect.stringMatching(/Z$/),
    });
    expect(s.sent[0]!.headers.get("idempotency-key")).toBe(event.event_id);
    expect(s.sent[0]!.headers.get("authorization")).toBe(`Bearer ${cfg.secret}`);
    expect(h.store.sessionStart("new")).toMatchObject({ state: "sent", reason: "decided" });
  });

  it("with *, delivers the start of a session in an organization nobody named", async () => {
    const every = { ...cfg, organizations: new Set(["*"]) };
    const h = startsGate(people, every);
    await h.deliver("sh_at_ann", [sessionRow("new", ago(3_000)), message("new", ago(2_000))]);
    const s = sender(h.store, undefined, every);
    await s.tick();
    expect(s.sent).toHaveLength(1);
    expect(JSON.parse(s.sent[0]!.body)).toMatchObject({ org_id: ORG, canonical_session_id: "new" });
    expect(h.store.sessionStart("new")).toMatchObject({ state: "sent", reason: "decided" });
  });

  it("takes turns between organizations, so a long queue delays only its own", async () => {
    const every = { ...cfg, organizations: new Set(["*"]) };
    const h = startsGate(people, every);
    const ids = Array.from({ length: 40 }, (_, n) => `busy-${n}`);
    for (const busy of ids) await h.deliver("sh_at_ann", [sessionRow(busy, ago(3_000)), message(busy, ago(2_000))]);
    await h.deliver("sh_at_ann", [sessionRow("quiet", ago(3_000)), message("quiet", ago(2_000))]);
    // The other organization's only start, and the last one due.
    h.store["db"].prepare("UPDATE session_starts SET org_id = ?, next_attempt_at = next_attempt_at + 1 WHERE session_id = 'quiet'").run(id(9));
    const s = sender(h.store, undefined, every);
    s.clock.ahead += 1_000;
    await s.tick();
    expect(s.sent).toHaveLength(16);
    expect(h.store.sessionStart("quiet")!.state).toBe("sent");
    for (let i = 0; i < 2; i++) await s.tick();
    expect(s.sent).toHaveLength(41);
  });

  it("serves every one of many busy organizations in turn, however many there are", async () => {
    const every = { ...cfg, organizations: new Set(["*"]) };
    const h = startsGate(people, every);
    const org = (n: number) => `${String(n).padStart(8, "0")}-1111-4111-8111-111111111111`;
    for (let n = 0; n < 120; n++) {
      await h.deliver("sh_at_ann", [sessionRow(`s-${n}`, ago(3_000)), message(`s-${n}`, ago(2_000))]);
      // 40 organizations with three starts each; the last ones have the newest.
      h.store["db"].prepare("UPDATE session_starts SET org_id = ?, next_attempt_at = ? WHERE session_id = ?").run(org(Math.floor(n / 3)), 1_000 + n, `s-${n}`);
    }
    const served = () => h.store.dueSessionStarts(Date.now(), 16).map((start) => start.orgId);
    // Nothing is delivered here, so the queues stay as they are: three rounds still reach everyone.
    const rounds = [served(), served(), served()];
    for (const round of rounds) expect(new Set(round).size).toBe(16);
    expect(new Set(rounds.flat()).size).toBe(40);
    // Not yet due is not served.
    expect(h.store.dueSessionStarts(1_002, 16).map((start) => start.sessionId)).toEqual(["s-0", "s-1", "s-2"]);
  });

  it("waits for the session's own record when it comes in a later batch", async () => {
    const h = startsGate(people, cfg);
    await h.deliver("sh_at_ann", [message("s", ago(1_000))]);
    expect(h.store.sessionStart("s")).toMatchObject({ state: "waiting", content: true, started: false });
    await h.deliver("sh_at_ann", [sessionRow("s", ago(1_500))]);
    expect(h.store.sessionStart("s")!.state).toBe("queued");
  });

  it.each([
    ["old history", [sessionRow("s", Date.now() - HOUR), message("s", Date.now() - HOUR)], "older_than_upload"],
    ["an old session resumed now", [sessionRow("s", Date.now() - HOUR), message("s", Date.now())], "older_than_upload"],
    ["a new id carrying old messages", [sessionRow("s", Date.now()), message("s", Date.now()), message("s", Date.now() - 24 * HOUR)], "older_than_upload"],
    ["a clock in the future", [sessionRow("s", Date.now() + HOUR), message("s", Date.now())], "time_in_future"],
    ["a time that isn't one", [sessionRow("s", "yesterday" as never), message("s", Date.now())], "unclear_time"],
    ["two harnesses under one id", [sessionRow("s", Date.now()), message("s", Date.now(), "codex")], "several_harnesses"],
    ["a harness whose start can move", [sessionRow("s", Date.now(), "grok"), message("s", Date.now(), "grok")], "harness_not_supported"],
  ])("stays private: %s", async (_name, records, reason) => {
    const h = startsGate(people, cfg);
    await h.deliver("sh_at_ann", records);
    expect(h.store.sessionStart("s")).toMatchObject({ state: "refused", reason });
    // A later clean batch doesn't reopen it.
    await h.deliver("sh_at_ann", [sessionRow("s", Date.now()), message("s", Date.now())]);
    const s = sender(h.store);
    await s.tick();
    expect(s.sent).toEqual([]);
  });

  it("stays private when the start is missing, or shown too late", async () => {
    const h = startsGate(people, cfg);
    await h.deliver("sh_at_ann", [sessionRow("none", null), message("none", ago(0)), message("undated", null), sessionRow("undated", ago(0)), message("late", ago(0))]);
    for (const s of ["none", "undated", "late"]) expect(h.store.sessionStart(s)!.state).toBe("waiting");
    const s = sender(h.store);
    s.clock.ahead = FRESH_MS + 60_000;
    await s.tick();
    expect(s.sent).toEqual([]);
    expect(h.store.sessionStart("late")).toMatchObject({ state: "refused", reason: "no_evidence" });
    await h.deliver("sh_at_ann", [sessionRow("late", ago(0))]);
    expect(h.store.sessionStart("late")!.state).toBe("refused");
  });

  it("an old message in the next batch stops an event that is still settling", async () => {
    const h = startsGate(people, cfg);
    await h.deliver("sh_at_ann", [sessionRow("fork", ago(0)), message("fork", ago(0))]);
    await h.deliver("sh_at_ann", [message("fork", ago(HOUR))]);
    const s = sender(h.store);
    await s.tick();
    expect(s.sent).toEqual([]);
    expect(h.store.sessionStart("fork")).toMatchObject({ state: "refused", reason: "older_than_upload" });
  });

  it("a second harness in the next batch stops it too", async () => {
    const h = startsGate(people, cfg);
    await h.deliver("sh_at_ann", [sessionRow("mixed", ago(0)), message("mixed", ago(0))]);
    await h.deliver("sh_at_ann", [message("mixed", ago(0), "codex")]);
    expect(h.store.sessionStart("mixed")).toMatchObject({ state: "refused", reason: "several_harnesses" });
  });

  it("asks nothing about sessions that already existed, other organizations, or with the feature or claim check off", async () => {
    const fresh = (s: string) => [sessionRow(s, ago(0)), message(s, ago(0))];
    const h = startsGate(people, cfg);
    h.state.sessions.set("there", ANN);
    h.store.holdSession("held", WS, new Set([ANN]));
    expect((await h.deliver("sh_at_ann", [...fresh("there"), ...fresh("held")])).status).toBe(200);
    expect([h.store.sessionStart("there"), h.store.sessionStart("held")]).toEqual([undefined, undefined]);
    for (const other of [startsGate(people, undefined), startsGate(people, { ...cfg, organizations: new Set([BOB]) }), startsGate(people, cfg, { claimCheck: "off" }), startsGate({ ...people, workspace: "ws-1" }, cfg)]) {
      expect((await other.deliver("sh_at_ann", fresh("s"))).status).toBe(200);
      expect(other.store.sessionStart("s")).toBeUndefined();
    }
  });

  it("counts only what Sessions accepted, and a retried batch still gets its answer", async () => {
    const h = startsGate(people, cfg);
    h.state.ingest = 503;
    const batch = [sessionRow("s", ago(0)), message("s", ago(0))];
    await h.deliver("sh_at_ann", batch);
    expect(h.store.sessionStart("s")!.state).toBe("waiting");
    h.state.ingest = 200;
    await h.deliver("sh_at_ann", batch);
    expect(h.store.sessionStart("s")!.state).toBe("queued");
  });

  it("keeps the queue across a restart and repeats the same event until Control answers", async () => {
    const dir = mkdtempSync(join(tmpdir(), "relaygate-starts-"));
    try {
      const db = join(dir, "gate.db");
      const first = startsGate(people, cfg, { db });
      await first.deliver("sh_at_ann", [sessionRow("s", ago(0)), message("s", ago(0)), message("open", ago(0))]);
      // Control takes the event and its answer is lost.
      const lost = sender(first.store, () => { throw new Error("connection reset"); });
      await lost.tick();
      expect(first.store.sessionStart("s")).toMatchObject({ state: "queued", attempts: 1 });
      first.store.close();

      const second = startsGate(people, cfg, { db });
      const answers = [Response.json({ error: "intake_disabled" }, { status: 503 }), Response.json({}, { status: 401 }), Response.json({ outcome: "duplicate" })];
      const s = sender(second.store, (n) => answers[n - 1]!);
      for (let i = 1; i <= 4; i++) {
        s.clock.ahead += 60_000;
        await s.tick();
      }
      expect(s.sent.map((r) => r.body)).toEqual(Array(3).fill(lost.sent[0]!.body));
      expect(second.store.sessionStart("s")).toMatchObject({ state: "sent", reason: "duplicate" });
      // A question still open at the restart is still answered.
      await second.deliver("sh_at_ann", [sessionRow("open", ago(0))]);
      expect(second.store.sessionStart("open")!.state).toBe("queued");
      second.store.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("ends on a permanent answer, a day without one, a choice someone made, or an organization no longer listed", async () => {
    const queued = async () => {
      const h = startsGate(people, cfg);
      await h.deliver("sh_at_ann", [sessionRow("s", ago(0)), message("s", ago(0))]);
      return h;
    };
    for (const status of [409, 422]) {
      const h = await queued();
      const s = sender(h.store, () => Response.json({ error: "key_claimed" }, { status }));
      await s.tick();
      expect(h.store.sessionStart("s")).toMatchObject({ state: "refused", reason: "key_claimed" });
    }
    const old = await queued();
    const late = sender(old.store);
    late.clock.ahead = 25 * HOUR;
    await late.tick();
    expect(old.store.sessionStart("s")).toMatchObject({ state: "refused", reason: "not_delivered" });
    const chosen = await queued();
    chosen.store.putSessionAccess({ sessionId: "s", gid: 11, mode: "600", acl: [], users: [], label: null, reset: true, private: true, updatedBy: chosen.store.session("s")!.owner }, 0);
    const c = sender(chosen.store);
    await c.tick();
    expect(chosen.store.sessionStart("s")).toMatchObject({ state: "refused", reason: "access_already_set" });
    const dropped = await queued();
    const d = sender(dropped.store, undefined, { ...cfg, organizations: new Set([BOB]) });
    await d.tick();
    expect(dropped.store.sessionStart("s")).toMatchObject({ state: "refused", reason: "organization_not_configured" });
    expect([late.sent, c.sent, d.sent]).toEqual([[], [], []]);
  });
});

describe("session start settings", () => {
  const env = { RELAYCONTROL_SESSION_CREATED_URL: cfg.url, RELAYCONTROL_SESSION_CREATED_SECRET: cfg.secret, RELAYGATE_SESSION_CREATED_ORGANIZATIONS: ` ${ORG.toUpperCase()}, ${ORG}` };
  it("are off when unset and need all three", () => {
    expect(sessionStartsFrom({})).toEqual({});
    expect(sessionStartsFrom(env).config).toEqual(cfg);
    // The client-certificate transport takes only the exact path, so the URL is kept as parsed.
    expect(sessionStartsFrom({ ...env, RELAYCONTROL_SESSION_CREATED_URL: cfg.url.replace("/internal", "/x/../internal") }).config).toEqual(cfg);
    for (const key of Object.keys(env)) expect(sessionStartsFrom({ ...env, [key]: "" }).error).toMatch(/together/);
  });
  it("take * for every organization, alone", () => {
    const every = sessionStartsFrom({ ...env, RELAYGATE_SESSION_CREATED_ORGANIZATIONS: "*" }).config!;
    const who = { orgId: "99999999-9999-4999-8999-999999999999", workspaceId: ORG, userId: ORG, kind: "device" };
    expect(startCaller(every, who)).toMatchObject({ orgId: who.orgId });
    expect(startCaller(cfg, who)).toBeUndefined();
    expect(startCaller(every, { ...who, kind: "read" })).toBeUndefined();
    expect(sessionStartsFrom({ ...env, RELAYGATE_SESSION_CREATED_ORGANIZATIONS: `*,${ORG}` }).error).toMatch(/alone/);
  });
  it.each([
    [{ RELAYGATE_SESSION_CREATED_ORGANIZATIONS: "acme" }, /UUIDs/],
    [{ RELAYCONTROL_SESSION_CREATED_URL: "http://control.test/other" }, /ending in/],
    [{ RELAYCONTROL_SESSION_CREATED_URL: "http://user@control.test/internal/v1/events/session-created" }, /ending in/],
    [{ RELAYCONTROL_SESSION_CREATED_SECRET: "short" }, /32 characters/],
    [{ RELAYGATE_SESSION_DEFAULTS_SECRET: cfg.secret }, /differ/],
    [{ RELAYCONTROL_INTROSPECT_SECRET: cfg.secret }, /differ/],
    [{ RELAYCONTROL_CLIENT_CERT_FILE: "/c.pem", RELAYCONTROL_INTROSPECT_URL: "https://other.test/internal/v1/auth/introspect" }, /origin/],
  ])("refuse %o", (over, message) => {
    expect(sessionStartsFrom({ ...env, ...over }).error).toMatch(message);
  });
});
