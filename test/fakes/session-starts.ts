import { Hono } from "hono";
import { createApp } from "../../src/app.js";
import { RuleClassifier } from "../../src/classifier.js";
import { ControlAuth } from "../../src/control.js";
import { parsePolicy } from "../../src/policy.js";
import type { SessionStartsConfig } from "../../src/session-starts.js";
import { Store } from "../../src/store.js";

export const INTERNAL = "session-read-secret-that-is-at-least-32-b";
export const DEFAULTS = "defaults-writer-secret-of-at-least-32-chars";

export interface GatePeople {
  org: string;
  workspace: string;
  /** Device token to Control user id. */
  tokens: Record<string, string>;
  roles?: Record<string, string>;
}

/** relaygate with the real store and app, in front of a read API that has only what `sessions` says and an ingest edge. */
export function startsGate(people: GatePeople, sessionStarts: SessionStartsConfig | undefined, opts: { db?: string; claimCheck?: "off"; token?: string } = {}) {
  const store = new Store(opts.db ?? ":memory:");
  const state = { ingest: 200, sessions: new Map<string, string>() };
  const read = new Hono();
  read.use("*", async (c, next) => {
    c.header("x-relayhistory-workspace-id", people.workspace);
    await next();
  });
  read.get("/v1/sessions/:id/events", (c) => {
    const id = c.req.param("id");
    const who = state.sessions.get(id) ?? (store.session(id) ? "claimed" : undefined);
    return c.json({ events: who ? [{ userId: who }] : [], nextCursor: null });
  });
  read.get("/v1/sessions/:id/metadata", (c) => c.json({ error: { code: "unsupported_by_backend", reason: "turns_no_pointers" } }, 501));
  const ingest = new Hono();
  ingest.post("*", (c) => c.json({ ok: true }, state.ingest as 200));
  const control = new Hono();
  control.post("/introspect", async (c) => {
    const sub = people.tokens[(await c.req.json()).token];
    return c.json(sub ? { active: true, principal_type: "desktop-user", sub, org: people.org, workspace: people.workspace, role: people.roles?.[sub] ?? "member", scopes: ["rth:sync", "rth:read"] } : { active: false });
  });
  const hosts: Record<string, Hono> = { "read.test": read, "ingest.test": ingest, "control.test": control };
  const fetchFn = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = new Request(input, init);
    return hosts[new URL(req.url).host]!.fetch(req);
  }) as typeof fetch;
  const policy = parsePolicy({ groups: [{ gid: 11, name: "people" }], enrollmentKeys: [], sessionDefaults: [{ gid: 11, mode: "600" }], controlPrincipals: [{ match: { orgIds: [people.org] }, gid: 11 }] });
  const app = createApp({
    store,
    policy: () => policy,
    classifier: () => new RuleClassifier([]),
    control: new ControlAuth({ introspectUrl: "http://control.test/introspect", introspectSecret: "s", audience: "https://history.test", fetch: fetchFn }, store),
    sessions: {
      uploadUrl: "http://ingest.test", readUrl: "http://read.test", fetch: fetchFn, internalSecret: INTERNAL,
      claimCheck: opts.claimCheck ?? {}, accessWriters: { recovery: ["r".repeat(32)], defaults: [DEFAULTS] }, sessionStarts,
    },
  });
  const call = async (method: string, path: string, token: string, body?: unknown) => {
    const res = await app.request(path, { method, headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: res.status, body: (await res.json().catch(() => null)) as any };
  };
  const deliver = (token: string, records: unknown[]) => call("POST", "/sessions/v1/delivery/batches", token, { batch: { batch_id: "b", records } });
  const reads = async (token: string, id: string) => (await call("GET", `/sessions/v1/sessions/${id}/events`, token)).status;
  return { app, store, state, call, deliver, reads };
}

const record = (id: string, kind: string, payload: Record<string, unknown>, source = "claude", operation = "upsert") => ({ session_id: id, kind, source, operation, payload });
/** The shape Desktop sends: the session's catalog row, and its messages. */
export const sessionRow = (id: string, startedAt: number | null, source?: string) => record(id, "session", { first_activity_ms: startedAt, last_activity_ms: Date.now() }, source);
export const message = (id: string, at: number | null, source?: string) => record(id, "session_event", { ts_ms: at, text: "x" }, source);
export const removed = (id: string) => ({ ...record(id, "session_event", {}, "claude", "delete"), payload: null });
