import { mkdtempSync, rmSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Hono } from "hono";
import { describe, expect, it } from "vitest";
import { agentInbox, createApp, principalFor } from "../src/app.js";
import { UPSTREAM_ASSERTION_HEADER, verifyUpstreamAssertion } from "../src/upstream-assertion.js";
import { ASSERTION_PRIVATE_KEY, ASSERTION_PUBLIC_KEY } from "./assertion-fixture.js";
import { RuleClassifier } from "../src/classifier.js";
import { ControlAuth } from "../src/control.js";
import { resolveSession, routeSessionsHosts, sessionsAtRoot, stripInternalListener } from "../src/sessions.js";
import { writerSecretsFrom } from "../src/service-principals.js";
import { explain } from "../src/explain.js";
import { parsePolicy } from "../src/policy.js";
import { sha256, Store } from "../src/store.js";
import { withDirectoryGroups, type DirectorySnapshot } from "../src/directory.js";

const SECRET = "directory-internal-secret";
const USER = "usr_alice";
const KEY = "enroll-local-0000000000000000";

function policy() {
  return parsePolicy({
    groups: [
      { gid: 11, name: "local" },
      { gid: 22, name: "pit" },
    ],
    enrollmentKeys: [{ id: "local", gid: 11, sha256: sha256(KEY) }],
    sessionDefaults: [{ gid: 11, mode: "660" }],
    streamDefaults: [{ prefix: "relaycast:channel/", gid: 11, mode: "660" }],
    sessionAccessAdmins: { gids: [22] },
    controlPrincipals: [{ match: { orgIds: ["org-1"] }, gid: 11 }],
  });
}

function snapshot(version: number, members: DirectorySnapshot["members"], groups: DirectorySnapshot["groups"] = [
  { groupId: "grp_founders", state: "active" },
]): DirectorySnapshot {
  return {
    workspaceId: "ws-1",
    directoryVersion: version,
    validUntil: new Date(Date.now() + 60_000).toISOString(),
    groups,
    members,
  };
}

const ASSERTION_KID = "dir-test";
const callerToken = (workspaceId: string) => `rth_at_${workspaceId}`;

/** The list item sessionFromDirectoryRow emits: no top-level workspace. catalog.workspaceId is optional. */
function historySession(sessionId: string, summary: string, catalogWorkspace?: string): Record<string, unknown> {
  const session: Record<string, unknown> = {
    title: summary,
    sessionId,
    userIds: [USER],
    source: "codex",
    projectId: null,
    machineIds: ["m-1"],
    firstTs: "2026-10-01T00:00:00.000Z",
    lastTs: "2026-10-05T12:00:00.000Z",
    workState: { status: "active", updatedAt: "2026-10-05T12:00:00.000Z" },
    eventCount: 1,
    kinds: [],
    models: [],
    taskTitle: null,
    summary,
    taskRefs: [],
    totalCostUsdMicros: null,
    totalInputTokens: 0,
    totalOutputTokens: 0,
    totalReasoningTokens: 0,
    totalCacheReadTokens: 0,
    totalCacheCreateTokens: 0,
    totalCacheCreate5mTokens: null,
    totalCacheCreate1hTokens: null,
  };
  if (catalogWorkspace) {
    session.catalog = {
      workspaceId: catalogWorkspace,
      title: summary,
      gitBranch: null,
      repoUrl: null,
      initialCommit: null,
      projectKey: null,
      projectKeyMethod: null,
      models: [],
      originator: null,
      agentVersion: null,
      firstActivityAt: "2026-10-01T00:00:00.000Z",
      lastActivityAt: "2026-10-05T12:00:00.000Z",
      parentSessionIds: [],
      childSessionCount: 0,
    };
  }
  return session;
}

/** The event item shapeRow emits: sessionId, and no workspace field. */
function historyEvent(sessionId: string, content: string) {
  return {
    eventId: `${sessionId}:${content}`,
    userId: null,
    sessionId,
    source: "codex",
    kind: "message",
    type: "message",
    ts: "2026-10-05T12:00:00.000Z",
    actorName: null,
    actorRole: null,
    subagentId: null,
    machineId: "m-1",
    projectId: null,
    trajectoryId: null,
    taskRef: {},
    taskTitle: null,
    content,
    contentTruncated: false,
    tags: [] as string[],
    toolName: null,
    toolStatus: null,
    filesTouched: [] as string[],
  };
}

function harness(opts: { attestTimeoutMs?: number; policy?: ReturnType<typeof parsePolicy>; roles?: Record<string, string>; accessWriters?: { recovery?: string[]; defaults?: string[] }; dbPath?: string } = {}) {
  const metadataCalls: Array<{ authorization: string; workspace: string }> = [];
  const summaryCalls: Array<{ id: string; workspace: string }> = [];
  const gates = new Map<string, { mark: () => void; wait: Promise<void> }>();
  const holdMetadata = (id: string) => {
    let mark!: () => void;
    let release!: () => void;
    const entered = new Promise<void>((resolve) => {
      mark = resolve;
    });
    const wait = new Promise<void>((resolve) => {
      release = () => resolve();
    });
    gates.set(id, { mark, wait });
    return { entered, release };
  };
  const upstream = new Hono();
  const ingested: Array<{ sessions: string[]; authorization: string }> = [];
  const delivered: Array<{ sessions: string[]; authorization: string }> = [];
  upstream.post("/v1/sessions/:id/turns", (c) => c.json({ accepted: 1 }));
  upstream.post("/v1/ingest", async (c) => {
    const body = await c.req.json() as { records?: Array<{ sessionId?: string }> };
    ingested.push({
      sessions: (body.records ?? []).map((record) => String(record.sessionId)),
      authorization: c.req.header("authorization") ?? "",
    });
    return c.json({ accepted: 1 });
  });
  upstream.post("/v1/delivery/batches", async (c) => {
    const body = await c.req.json() as { batch?: { records?: Array<{ session_id?: string }> } };
    delivered.push({
      sessions: (body.batch?.records ?? []).map((record) => String(record.session_id)),
      authorization: c.req.header("authorization") ?? "",
    });
    return c.json({ accepted: 1 });
  });
  upstream.get("/v1/sessions", (c) => {
    const workspace = c.req.query("workspace") ?? "";
    const evidence = c.req.query("evidence") ?? "";
    if (workspace === "invalid") {
      c.header("x-relayhistory-workspace-id", "invalid");
      if (evidence === "null") {
        return c.json({
          sessions: [
            { ...historySession("s-word", "word-kept"), workspaceId: "invalid" },
            { ...historySession("s-word", "word-null-id"), workspaceId: null },
            { ...historySession("s-word", "word-null-name"), workspace: null },
            { ...historySession("s-word", "word-null-catalog"), catalog: null },
            { ...historySession("s-word", "word-null-nested"), catalog: { workspaceId: null } },
          ],
        });
      }
      return c.json({
        sessions: [
          historySession("s-word", "word-omitted"),
          { ...historySession("s-word", "word-named"), workspaceId: "invalid" },
        ],
      });
    }
    if (workspace !== "ws-1" && workspace !== "ws-2") {
      // An org-wide host can answer 200 with a header. That page is not the scoped contract.
      if (evidence === "org") {
        c.header("x-relayhistory-workspace-id", "ws-1");
        return c.json({
          sessions: [
            historySession("s-dup", "copy-ws-1", "ws-1"),
            historySession("s-dup", "copy-ws-2", "ws-2"),
          ],
        });
      }
      return c.json({ error: { code: "unsupported_by_backend", message: "not served by this backend: org_scope", reason: "org_scope" } }, 501);
    }
    const other = workspace === "ws-1" ? "ws-2" : "ws-1";
    if (evidence !== "missing") c.header("x-relayhistory-workspace-id", evidence === "wrong" ? other : workspace);
    if (evidence === "contradictory") {
      return c.json({
        sessions: [
          historySession("s-dup", `copy-${workspace}`, workspace),
          { ...historySession("s-dup", "copy-foreign"), workspaceId: other },
          { ...historySession("s-dup", "copy-catalog", workspace), workspaceId: other },
          { ...historySession("s-dup", "copy-nested"), catalog: { workspaceId: other } },
        ],
      });
    }
    if (evidence === "null") {
      return c.json({
        sessions: [
          historySession("s-dup", `copy-${workspace}`, workspace),
          { ...historySession("s-dup", "copy-null-id"), workspaceId: null },
          { ...historySession("s-dup", "copy-null-name"), workspace: null },
          { ...historySession("s-dup", "copy-null-catalog"), catalog: null },
          { ...historySession("s-dup", "copy-null-nested"), catalog: { workspaceId: null } },
        ],
      });
    }
    return c.json({
      sessions: [
        historySession("s-dup", `copy-${workspace}`, workspace),
        historySession("s-other", `other-${workspace}`),
      ],
    });
  });
  upstream.get("/v1/events", (c) => {
    const workspace = c.req.query("workspace") ?? "";
    const evidence = c.req.query("evidence") ?? "";
    if (!c.req.query("q")) {
      if (workspace === "ws-1" || workspace === "ws-2" || workspace === "invalid") c.header("x-relayhistory-workspace-id", workspace);
      else return c.json({ error: { code: "unsupported_by_backend", message: "not served by this backend: org_scope", reason: "org_scope" } }, 501);
      return c.json({ events: [] });
    }
    if (workspace === "invalid") {
      c.header("x-relayhistory-workspace-id", "invalid");
      if (evidence === "null") {
        return c.json({
          events: [
            { ...historyEvent("s-word", "word-kept"), workspaceId: "invalid" },
            { ...historyEvent("s-word", "word-null-id"), workspaceId: null },
            { ...historyEvent("s-word", "word-null-name"), workspace: null },
            { ...historyEvent("s-word", "word-null-catalog"), catalog: null },
          ],
        });
      }
      return c.json({
        events: [
          historyEvent("s-word", "word-omitted"),
          { ...historyEvent("s-word", "word-named"), workspaceId: "invalid" },
        ],
      });
    }
    if (workspace !== "ws-1" && workspace !== "ws-2") {
      if (evidence === "org") {
        c.header("x-relayhistory-workspace-id", "ws-1");
        return c.json({
          events: [
            historyEvent("s-dup", "copy-ws-1"),
            historyEvent("s-dup", "copy-ws-2"),
          ],
        });
      }
      return c.json({ error: { code: "unsupported_by_backend", message: "not served by this backend: org_scope", reason: "org_scope" } }, 501);
    }
    const other = workspace === "ws-1" ? "ws-2" : "ws-1";
    if (evidence !== "missing") c.header("x-relayhistory-workspace-id", evidence === "wrong" ? other : workspace);
    if (evidence === "contradictory") {
      return c.json({
        events: [
          historyEvent("s-dup", `copy-${workspace}`),
          { ...historyEvent("s-dup", "copy-foreign"), workspaceId: other },
          { ...historyEvent("s-dup", "copy-alias"), workspace: other },
        ],
      });
    }
    if (evidence === "null") {
      return c.json({
        events: [
          historyEvent("s-dup", `copy-${workspace}`),
          { ...historyEvent("s-dup", "copy-null-id"), workspaceId: null },
          { ...historyEvent("s-dup", "copy-null-name"), workspace: null },
          { ...historyEvent("s-dup", "copy-null-catalog"), catalog: null },
        ],
      });
    }
    return c.json({
      events: [
        historyEvent("s-dup", `copy-${workspace}`),
        historyEvent("s-other", `other-${workspace}`),
      ],
    });
  });
  upstream.get("/v1/relayfacts", (c) => {
    const workspace = c.req.query("workspace") ?? "";
    if (workspace) c.header("x-relayhistory-workspace-id", workspace);
    return c.json({ topic: `agg-${workspace || "none"}` });
  });
  upstream.get("/v1/sessions/:id/summary", (c) => {
    const id = c.req.param("id");
    const workspace = c.req.query("workspace") ?? "";
    summaryCalls.push({ id, workspace });
    if (id === "s-silent") return c.json({ sessionId: id, summary: "hidden-copy" });
    if (id === "s-dup" || id === "s-other") {
      if (workspace !== "ws-1" && workspace !== "ws-2") return c.json({ sessionId: id, summary: "unscoped" });
      c.header("x-relayhistory-workspace-id", workspace);
      return c.json({ sessionId: id, summary: `copy-${workspace}`, workspaceId: workspace });
    }
    if (workspace) c.header("x-relayhistory-workspace-id", workspace);
    return c.json({ sessionId: id, summary: "work" });
  });
  upstream.get("/v1/sessions/:id/metadata", async (c) => {
    const id = c.req.param("id");
    const workspace = c.req.query("workspace") ?? "";
    const authorization = c.req.header("authorization") ?? "";
    metadataCalls.push({ authorization, workspace });
    // The fallback service token is not a workspace caller. An unsigned request is not attested.
    // A Control user's own device or read token is that caller's credential for their workspace.
    const personCredential = workspace === "ws-1"
      ? authorization === "Bearer sh_at_alice" || authorization === "Bearer sh_at_sync_ws1" || authorization === "Bearer sh_at_bob"
      : workspace === "ws-2" && (authorization === "Bearer sh_at_ws2" || authorization === "Bearer sh_at_sync_ws2");
    if (authorization !== `Bearer ${callerToken(workspace)}` && !personCredential) return c.body(null, 401);
    const url = new URL(c.req.url);
    try {
      verifyUpstreamAssertion(c.req.header(UPSTREAM_ASSERTION_HEADER) ?? "", new Map([[ASSERTION_KID, ASSERTION_PUBLIC_KEY]]), {
        method: "GET",
        path: `${url.pathname}${url.search}`,
        credential: authorization,
        audience: "session-read-api",
        access: "read",
        sessionIds: [id],
      });
    } catch {
      return c.body(null, 401);
    }
    const gate = gates.get(id);
    if (gate) {
      gate.mark();
      await new Promise<void>((resolve) => {
        void gate.wait.then(resolve);
        if (c.req.raw.signal.aborted) resolve();
        else c.req.raw.signal.addEventListener("abort", () => resolve(), { once: true });
      });
    }
    if (id === "s-hang") {
      await new Promise<void>((resolve) => {
        if (c.req.raw.signal.aborted) return resolve();
        c.req.raw.signal.addEventListener("abort", () => resolve(), { once: true });
      });
      return c.body(null, 503);
    }
    if (id === "s-stall" && (workspace === "ws-1" || workspace === "ws-2")) {
      return new Response(new ReadableStream({ start() {} }), {
        status: 200,
        headers: { "content-type": "application/json", "x-relayhistory-workspace-id": workspace },
      });
    }
    if (id === "s-down") return c.body(null, 503);
    if (id === "s-unbound") return c.body(null, 404);
    if (id === "s-foreign") {
      c.header("x-relayhistory-workspace-id", "ws-real");
      return c.json({ sessionId: id });
    }
    // The same session id can exist in two workspaces. The header repeats the queried workspace.
    if (id === "s-empty" && (workspace === "ws-1" || workspace === "ws-2")) {
      c.header("x-relayhistory-workspace-id", workspace);
      return c.body(null, 204);
    }
    if (id === "s-word" && workspace === "invalid") {
      c.header("x-relayhistory-workspace-id", "invalid");
      return c.json({ sessionId: id });
    }
    if (id === "s-unavailable" && workspace === "unavailable") {
      c.header("x-relayhistory-workspace-id", "unavailable");
      return c.json({ sessionId: id });
    }
    if (id.startsWith("s-scoped") || id.startsWith("s-caller") || id === "s-dup" || id === "s-other" || id === "s-silent" || id === "s-home" || id === "s-away") {
      if (workspace === "ws-1" || workspace === "ws-2") {
        c.header("x-relayhistory-workspace-id", workspace);
        return c.json({ sessionId: id });
      }
      return c.json({ sessionId: id }, 404);
    }
    if (workspace === "ws-1") {
      c.header("x-relayhistory-workspace-id", "ws-1");
      return c.json({ sessionId: id });
    }
    return c.json({ sessionId: id }, 404);
  });
  const fetchFn = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = new Request(input, init);
    // A Request's own copy of the signal can be garbage-collected before it fires, so the caller's is watched here.
    const aborted = new Promise<never>((_, no) => init?.signal?.addEventListener("abort", () => no(init.signal!.reason)));
    return Promise.race([upstream.fetch(req), aborted]);
  }) as typeof fetch;
  const store = new Store(opts.dbPath ?? ":memory:");
  const pol = opts.policy ?? policy();
  const control = new ControlAuth(
    {
      introspectUrl: "http://control.test/internal/v1/auth/introspect",
      introspectSecret: "introspect",
      audience: "https://history.example.test",
      fetch: (async (_input: RequestInfo | URL, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body)) as { token?: string };
        const known: Record<string, { workspace: string; scopes: string[]; sub?: string; type?: string; agent?: string }> = {
          sh_at_alice: { workspace: "ws-1", scopes: ["rth:read"] },
          sh_at_ws2: { workspace: "ws-2", scopes: ["rth:read"] },
          sh_at_sync_ws1: { workspace: "ws-1", scopes: ["rth:sync", "rth:read"] },
          sh_at_sync_ws2: { workspace: "ws-2", scopes: ["rth:sync", "rth:read"] },
          sh_at_bob: { workspace: "ws-1", scopes: ["rth:read"], sub: "usr_bob" },
          sh_at_carol: { workspace: "ws-1", scopes: ["rth:read"], sub: "usr_carol" },
          sh_at_carol_ws2: { workspace: "ws-2", scopes: ["rth:read"], sub: "usr_carol" },
          sh_lt_carol: { workspace: "ws-1", scopes: ["rth:read"], sub: "usr_carol", type: "relay_launch", agent: "carol-agent" },
          sh_lt_alice: { workspace: "ws-1", scopes: ["rth:read"], type: "relay_launch", agent: "alice-agent" },
        };
        const token = known[body.token ?? ""];
        return new Response(JSON.stringify(token
          ? { active: true, principal_type: token.type ?? "desktop-user", ...(token.agent ? { agent_name: token.agent } : {}), sub: token.sub ?? USER, email: "alice@example.test", org: "org-1", workspace: token.workspace, role: opts.roles?.[body.token ?? ""] ?? "member", scopes: token.scopes, exp: 4_102_444_800 }
          : { active: false }), { status: 200, headers: { "content-type": "application/json" } });
      }) as typeof fetch,
    },
    store,
  );
  const app = createApp({
    store,
    policy: () => pol,
    classifier: () => new RuleClassifier(pol.classifier.rules),
    control,
    sessions: {
      claimCheck: "off",
      uploadUrl: "http://ingest.test",
      readUrl: "http://read.test",
      token: "rth_st_service",
      internalSecret: SECRET,
      fetch: fetchFn,
      assertion: { key: ASSERTION_PRIVATE_KEY, kid: ASSERTION_KID },
      ...(opts.attestTimeoutMs !== undefined ? { attestTimeoutMs: opts.attestTimeoutMs } : {}),
      ...(opts.accessWriters ? { accessWriters: opts.accessWriters } : {}),
    },
  });
  const call = async (method: string, path: string, token: string, body?: unknown, headers: Record<string, string> = {}) => {
    const headerBag: Record<string, string> = { "content-type": "application/json", ...headers };
    if (!headerBag.authorization) headerBag.authorization = token ? `Bearer ${token}` : "";
    const workspaceId = body && typeof body === "object" && !Array.isArray(body) && typeof (body as { workspaceId?: unknown }).workspaceId === "string"
      ? (body as { workspaceId: string }).workspaceId
      : undefined;
    // An access write keeps the rg_ admin token and sends that workspace's caller credential.
    if (method === "PATCH" && /\/access$/.test(path) && workspaceId && token && !headers.authorization && !headers["x-relaygate-token"]) {
      headerBag["x-relaygate-token"] = token;
      headerBag.authorization = `Bearer ${callerToken(workspaceId)}`;
    }
    const res = await app.request(path, {
      method,
      headers: headerBag,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let parsed: any = text;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      /* not JSON */
    }
    return { status: res.status, body: parsed };
  };
  return { store, app, call, metadataCalls, summaryCalls, holdMetadata, ingested, delivered };
}

describe("workspace directory gids", () => {
  it("allocates a gid once, refuses a stale snapshot, and drops a member who leaves", async () => {
    const { store } = harness();
    const first = store.applyDirectory(snapshot(1, [{ userId: USER, state: "active", groupRefs: ["grp_founders"] }]));
    expect(first).toEqual({ outcome: "applied" });
    const view = store.directoryView("ws-1");
    expect(view.groups).toEqual([{ groupId: "grp_founders", gid: 1_000_000, state: "active" }]);
    expect(store.directoryGidsForUser(USER)).toEqual([1_000_000]);

    expect(store.applyDirectory(snapshot(1, [{ userId: USER, state: "active", groupRefs: ["grp_founders"] }]))).toEqual({ outcome: "unchanged" });
    const reordered = snapshot(1, [{ userId: USER, state: "active", groupRefs: ["grp_founders"] }]);
    reordered.groups = [{ state: "active", groupId: "grp_founders" }];
    expect(store.applyDirectory(reordered)).toEqual({ outcome: "unchanged" });
    expect(store.applyDirectory(snapshot(1, []))).toEqual({ outcome: "stale", directoryVersion: 1 });
    expect(store.applyDirectory(snapshot(0, []))).toEqual({ outcome: "stale", directoryVersion: 1 });

    const left = store.applyDirectory(snapshot(2, [{ userId: USER, state: "active", groupRefs: [] }]));
    expect(left).toEqual({ outcome: "applied" });
    expect(store.directoryGidsForUser(USER)).toEqual([]);
    expect(store.directoryGidActive(1_000_000)).toBe(true);

    const retired = store.applyDirectory(snapshot(3, [], [{ groupId: "grp_founders", state: "tombstoned" }, { groupId: "grp_next", state: "active" }]));
    expect(retired).toEqual({ outcome: "applied" });
    const after = store.directoryView("ws-1");
    expect(after.groups.find((group) => group.groupId === "grp_founders")).toMatchObject({ gid: 1_000_000, state: "tombstoned" });
    expect(after.groups.find((group) => group.groupId === "grp_next")?.gid).toBe(1_000_001);
    expect(store.directoryGidActive(1_000_000)).toBe(false);
    expect(store.applyDirectory(snapshot(4, [], [{ groupId: "grp_later", state: "active" }])).outcome).toBe("applied");
    const gids = Object.fromEntries(store.directoryView("ws-1").groups.map((group) => [group.groupId, group.gid]));
    expect(gids).toEqual({ grp_founders: 1_000_000, grp_later: 1_000_002, grp_next: 1_000_001 });
  });

  it("refuses a bad snapshot and a directory call without the internal secret", async () => {
    const { store, call } = harness();
    expect(store.applyDirectory(snapshot(1, [{ userId: USER, state: "active", groupRefs: ["missing"] }])).outcome).toBe("invalid");
    expect((await call("PUT", "/sessions/internal/v1/directory", "", snapshot(1, []))).status).toBe(401);
    expect((await call("PUT", "/sessions/internal/v1/directory", "wrong", snapshot(1, []))).status).toBe(401);
    const applied = await call("PUT", "/sessions/internal/v1/directory", SECRET, snapshot(1, [{ userId: USER, state: "active", groupRefs: ["grp_founders"] }]));
    expect(applied).toMatchObject({ status: 200, body: { outcome: "applied" } });
    const listed = await call("GET", "/sessions/internal/v1/directory?workspace=ws-1", SECRET);
    expect(listed.body.groups[0]).toMatchObject({ groupId: "grp_founders", gid: 1_000_000, state: "active" });
    const oversized = await call("PUT", "/sessions/internal/v1/directory", SECRET, "x".repeat(4 * 1024 * 1024));
    expect(oversized.status).toBe(413);
    expect(oversized.body.detail).toBe("request body too large");
  });

  it("hides the directory on a public Sessions host and serves it at the internal root", async () => {
    const { app } = harness();
    const hosted = routeSessionsHosts(app.fetch.bind(app), ["public.test"]);
    const hidden = await hosted(new Request("http://public.test/internal/v1/directory", {
      method: "PUT",
      headers: { host: "public.test", authorization: `Bearer ${SECRET}`, "content-type": "application/json" },
      body: JSON.stringify(snapshot(1, [])),
    }));
    expect(hidden.status).toBe(404);

    const rooted = sessionsAtRoot(app.fetch.bind(app));
    const shown = await rooted(new Request("http://127.0.0.1/internal/v1/directory?workspace=ws-1", {
      headers: { authorization: `Bearer ${SECRET}` },
    }));
    expect(shown.status).toBe(200);
  });

  it("lets a directory member and their agent read, and takes it away when they leave", async () => {
    const { store, call } = harness();
    const registered = await call("POST", "/v1/register", KEY, { name: "local-a" });
    const local = String(registered.body.token);
    const admin = store.issueToken(store.createAgent("pit-admin", 22, "key:pit", undefined).id);
    expect((await call("POST", "/sessions/v1/sessions/s-sensitive/turns", local, { turns: [{ turnIndex: 0, role: "assistant", content: "worked" }] })).status).toBe(200);

    const published = store.applyDirectory(snapshot(1, [{ userId: USER, state: "active", groupRefs: ["grp_founders"] }]));
    expect(published).toEqual({ outcome: "applied" });
    const gid = store.directoryView("ws-1").groups[0]!.gid;
    expect((await call("PATCH", "/sessions/v1/sessions/s-sensitive/access", admin, {
      mode: "000", acl: [{ gid, perm: "r" }], expectedVersion: 0, workspaceId: "ws-1", expectedDirectoryVersion: 1,
      reason: "share session with workspace group",
    })).status).toBe(200);
    expect((await call("PATCH", "/sessions/v1/sessions/s-sensitive/access", admin, {
      acl: [{ gid: 1_000_099, perm: "r" }], expectedVersion: 1, reason: "no such group",
    })).status).toBe(400);

    const agent = store.createAgent("alice-agent", 11, `device:${USER}`, undefined);
    const agentToken = store.issueToken(agent.id);
    expect((await call("GET", "/sessions/v1/sessions/s-sensitive/summary", "sh_at_alice")).status).toBe(200);
    expect((await call("GET", "/sessions/v1/sessions/s-sensitive/summary", agentToken)).status).toBe(200);
    expect((await call("PATCH", "/sessions/v1/sessions/s-sensitive/access", admin, {
      gid, expectedVersion: 1, reason: "a directory group cannot own a session",
    })).body.detail).toBe("a directory group cannot own a session");
    const explained = explain(policy(), store, {
      as: { control: { userId: USER, orgId: "org-1", kind: "read" } },
      op: "r",
      resource: { kind: "session", id: "s-sensitive" },
    });
    expect(explained.decision).toBe("allow");
    expect(explain(policy(), store, {
      as: { agent: "alice-agent" },
      op: "r",
      resource: { kind: "session", id: "s-sensitive" },
    }).decision).toBe("allow");
    const stranger = store.issueToken(store.createAgent("stranger", 11, "key:stranger", undefined).id);
    expect((await call("GET", "/sessions/v1/sessions/s-sensitive/summary", stranger)).status).toBe(404);
    expect(withDirectoryGroups(principalFor(store.agentByName("stranger")!, policy()), store).groups).toEqual([]);

    expect(store.applyDirectory(snapshot(2, [{ userId: USER, state: "active", groupRefs: [] }]))).toEqual({ outcome: "applied" });
    expect((await call("GET", "/sessions/v1/sessions/s-sensitive/summary", "sh_at_alice")).status).toBe(404);
    expect((await call("GET", "/sessions/v1/sessions/s-sensitive/summary", agentToken)).status).toBe(404);

    expect(store.applyDirectory(snapshot(3, [], [{ groupId: "grp_founders", state: "tombstoned" }]))).toEqual({ outcome: "applied" });
    expect((await call("PATCH", "/sessions/v1/sessions/s-sensitive/access", admin, {
      acl: [], expectedVersion: 1, workspaceId: "ws-1", expectedDirectoryVersion: 3, reason: "remove retired share",
    })).status).toBe(200);
    expect((await call("PATCH", "/sessions/v1/sessions/s-sensitive/access", admin, {
      acl: [{ gid, perm: "r" }], expectedVersion: 2, workspaceId: "ws-1", expectedDirectoryVersion: 3, reason: "retired group",
    })).body.detail).toBe("a retired directory group cannot be added or changed");
  });

  it("drops a person and their agents when the directory lease is missing or past", async () => {
    const { store, call } = harness();
    const registered = await call("POST", "/v1/register", KEY, { name: "local-lease" });
    const local = String(registered.body.token);
    const admin = store.issueToken(store.createAgent("pit-lease", 22, "key:pit-lease", undefined).id);
    expect((await call("POST", "/sessions/v1/sessions/s-lease/turns", local, { turns: [{ turnIndex: 0, role: "assistant", content: "worked" }] })).status).toBe(200);

    const openUntil = Date.now() + 60_000;
    const member = [{ userId: USER, state: "active" as const, groupRefs: ["grp_founders"] }];
    const open = snapshot(1, member);
    open.validUntil = new Date(openUntil).toISOString();
    expect(store.applyDirectory(open)).toEqual({ outcome: "applied" });
    const gid = store.directoryView("ws-1").groups[0]!.gid;
    const extended = snapshot(1, member);
    extended.validUntil = new Date(openUntil + 3_600_000).toISOString();
    expect(store.applyDirectory(extended)).toEqual({ outcome: "unchanged" });
    expect(store.directoryGidsForUser(USER, openUntil - 1)).toEqual([gid]);
    expect(store.directoryGidsForUser(USER, openUntil)).toEqual([]);

    expect((await call("PATCH", "/sessions/v1/sessions/s-lease/access", admin, {
      mode: "000", acl: [{ gid, perm: "r" }], expectedVersion: 0, workspaceId: "ws-1", expectedDirectoryVersion: 1,
      reason: "share session with workspace group",
    })).status).toBe(200);
    const tokens = {
      person: "sh_at_alice",
      device: store.issueToken(store.createAgent("lease-device", 11, `device:${USER}`, undefined).id),
      launch: store.issueToken(store.createAgent("lease-launch", 11, `launch:${USER}`, undefined).id),
      hosted: store.issueToken(store.createAgent("lease-hosted", 11, `hosted:${USER}`, undefined).id),
    };
    for (const token of Object.values(tokens)) {
      expect((await call("GET", "/sessions/v1/sessions/s-lease/summary", token)).status).toBe(200);
    }
    const read = { op: "r" as const, resource: { kind: "session" as const, id: "s-lease" } };
    expect(explain(policy(), store, { as: { control: { userId: USER, orgId: "org-1", kind: "read" } }, ...read }, openUntil - 1).decision).toBe("allow");
    expect(explain(policy(), store, { as: { agent: "lease-device" }, ...read }, openUntil).decision).toBe("deny");
    expect(explain(policy(), store, { as: { agent: "lease-launch" }, ...read }, openUntil).decision).toBe("deny");
    expect(explain(policy(), store, { as: { agent: "lease-hosted" }, ...read }, openUntil).decision).toBe("deny");

    const missing = snapshot(2, member);
    delete missing.validUntil;
    expect(store.applyDirectory(missing)).toEqual({ outcome: "applied" });
    expect(store.directoryGidsForUser(USER, 1)).toEqual([]);
    for (const token of Object.values(tokens)) {
      expect((await call("GET", "/sessions/v1/sessions/s-lease/summary", token)).status).toBe(404);
    }
    expect((await call("GET", "/sessions/v1/sessions/s-lease/access", admin)).body.access.acl).toEqual([{ gid, perm: "r" }]);

    const past = snapshot(3, member);
    const pastUntil = Date.now() - 1_000;
    past.validUntil = new Date(pastUntil).toISOString();
    expect(store.applyDirectory(past)).toEqual({ outcome: "applied" });
    expect(store.directoryGidsForUser(USER, pastUntil - 1)).toEqual([gid]);
    expect(store.directoryGidsForUser(USER, pastUntil)).toEqual([]);
    expect((await call("GET", "/sessions/v1/sessions/s-lease/summary", tokens.person)).status).toBe(404);
    expect((await call("GET", "/sessions/v1/sessions/s-lease/summary", tokens.hosted)).status).toBe(404);
    expect(explain(policy(), store, { as: { agent: "lease-launch" }, ...read }).decision).toBe("deny");
    expect(explain(policy(), store, { as: { control: { userId: USER, orgId: "org-1", kind: "read" } }, ...read }).decision).toBe("deny");
  });

  it("binds the session to one workspace, rejects a stale directory version, and removes retired shares one at a time", async () => {
    const { store, call } = harness();
    const registered = await call("POST", "/v1/register", KEY, { name: "local-bind" });
    const local = String(registered.body.token);
    const admin = store.issueToken(store.createAgent("pit-bind", 22, "key:pit-bind", undefined).id);
    expect((await call("POST", "/sessions/v1/sessions/s-bind/turns", local, { turns: [{ turnIndex: 0, role: "assistant", content: "worked" }] })).status).toBe(200);
    expect((await call("POST", "/sessions/v1/sessions/s-fresh/turns", local, { turns: [{ turnIndex: 0, role: "assistant", content: "worked" }] })).status).toBe(200);

    const members = [{ userId: USER, state: "active" as const, groupRefs: ["grp_founders", "grp_next"] }];
    const groups = [
      { groupId: "grp_founders", state: "active" as const },
      { groupId: "grp_next", state: "active" as const },
    ];
    expect(store.applyDirectory(snapshot(1, members, groups))).toEqual({ outcome: "applied" });
    const view = Object.fromEntries(store.directoryView("ws-1").groups.map((group) => [group.groupId, group.gid]));
    const otherSnapshot = snapshot(1, [{ userId: USER, state: "active", groupRefs: ["grp_other"] }], [{ groupId: "grp_other", state: "active" }]);
    otherSnapshot.workspaceId = "ws-2";
    expect(store.applyDirectory(otherSnapshot).outcome).toBe("applied");
    const other = store.directoryView("ws-2").groups[0]!.gid;
    const both = [{ gid: view.grp_founders, perm: "r" }, { gid: view.grp_next, perm: "r" }];

    const share = await call("PATCH", "/sessions/v1/sessions/s-bind/access", admin, {
      mode: "000", acl: both, expectedVersion: 0, workspaceId: "ws-1", expectedDirectoryVersion: 1,
      reason: "share session with workspace group",
    });
    expect(share.status).toBe(200);

    const crossed = await call("PATCH", "/sessions/v1/sessions/s-bind/access", admin, {
      acl: [{ gid: other, perm: "r" }], expectedVersion: 1, workspaceId: "ws-1", expectedDirectoryVersion: 1,
      reason: "other workspace",
    });
    expect(crossed.status).toBe(400);
    expect(crossed.body.detail).toBe("directory group is not in this session workspace");
    const rebound = await call("PATCH", "/sessions/v1/sessions/s-bind/access", admin, {
      acl: [{ gid: other, perm: "r" }], expectedVersion: 1, workspaceId: "ws-2", expectedDirectoryVersion: 1,
      reason: "rebind",
    });
    expect(rebound.status).toBe(400);
    expect(rebound.body.detail).toBe("directory group is not in this session workspace");
    expect((await call("GET", "/sessions/v1/sessions/s-bind/access", admin)).body.access.acl).toEqual(both);

    expect(store.applyDirectory(snapshot(2, members, groups)).outcome).toBe("applied");
    const stale = await call("PATCH", "/sessions/v1/sessions/s-bind/access", admin, {
      acl: [{ gid: view.grp_founders, perm: "r" }], expectedVersion: 1, workspaceId: "ws-1", expectedDirectoryVersion: 1,
      reason: "stale directory",
    });
    expect(stale.status).toBe(409);
    expect(stale.body.detail).toBe("directory_stale");
    expect(stale.body.directoryVersion).toBe(2);
    expect((await call("GET", "/sessions/v1/sessions/s-bind/access", admin)).body.access).toMatchObject({ version: 1, acl: both });

    const raced = await call("PATCH", "/sessions/v1/sessions/s-fresh/access", admin, {
      acl: [{ gid: other, perm: "r" }], expectedVersion: 0, workspaceId: "ws-2", expectedDirectoryVersion: 99,
      reason: "stale other workspace",
    });
    expect(raced.status).toBe(400);
    expect(raced.body.detail).toBe("session workspace is not attested");
    expect(store.sessionWorkspace("s-fresh")).toBeUndefined();
    expect((await call("GET", "/sessions/v1/sessions/s-fresh/access", admin)).body.access.acl).toEqual([]);
    const recovered = await call("PATCH", "/sessions/v1/sessions/s-fresh/access", admin, {
      mode: "000", acl: [{ gid: view.grp_founders, perm: "r" }], expectedVersion: 0, workspaceId: "ws-1", expectedDirectoryVersion: 2,
      reason: "share session with workspace group",
    });
    expect(recovered.status).toBe(200);
    expect(store.sessionWorkspace("s-fresh")).toBe("ws-1");
    expect(store.sessionWorkspace("s-bind")).toBe("ws-1");

    const half = await call("PATCH", "/sessions/v1/sessions/s-bind/access", admin, {
      acl: both, expectedVersion: 1, workspaceId: "ws-1", reason: "half",
    });
    expect(half.status).toBe(400);
    expect(half.body.detail).toBe("directory workspace and version are required together");
    const bare = await call("PATCH", "/sessions/v1/sessions/s-bind/access", admin, {
      acl: [{ gid: view.grp_founders, perm: "r" }], expectedVersion: 1, reason: "missing directory version",
    });
    expect(bare.status).toBe(400);
    expect(bare.body.detail).toBe("directory workspace and version are required");
    const mode = await call("PATCH", "/sessions/v1/sessions/s-bind/access", admin, {
      mode: "600", expectedVersion: 1, reason: "mode only",
    });
    expect(mode.status).toBe(200);
    expect(mode.body.access.acl).toEqual(both);

    expect(store.applyDirectory(snapshot(3, [], [
      { groupId: "grp_founders", state: "tombstoned" },
      { groupId: "grp_next", state: "tombstoned" },
    ])).outcome).toBe("applied");
    const first = await call("PATCH", "/sessions/v1/sessions/s-bind/access", admin, {
      acl: [{ gid: view.grp_next, perm: "r" }], expectedVersion: 2, workspaceId: "ws-1", expectedDirectoryVersion: 3,
      reason: "remove one retired share",
    });
    expect(first.status).toBe(200);
    expect(first.body.access.acl).toEqual([{ gid: view.grp_next, perm: "r" }]);
    const changed = await call("PATCH", "/sessions/v1/sessions/s-bind/access", admin, {
      acl: [{ gid: view.grp_next, perm: "rw" }], expectedVersion: 3, workspaceId: "ws-1", expectedDirectoryVersion: 3,
      reason: "change retired perm",
    });
    expect(changed.status).toBe(400);
    expect(changed.body.detail).toBe("a retired directory group cannot be added or changed");
    expect((await call("GET", "/sessions/v1/sessions/s-bind/access", admin)).body.access.acl).toEqual([{ gid: view.grp_next, perm: "r" }]);
    const second = await call("PATCH", "/sessions/v1/sessions/s-bind/access", admin, {
      acl: [], expectedVersion: 3, workspaceId: "ws-1", expectedDirectoryVersion: 3,
      reason: "remove the other retired share",
    });
    expect(second.status).toBe(200);
    expect(second.body.access.acl).toEqual([]);
    const again = await call("PATCH", "/sessions/v1/sessions/s-bind/access", admin, {
      acl: [{ gid: view.grp_founders, perm: "r" }], expectedVersion: 4, workspaceId: "ws-1", expectedDirectoryVersion: 3,
      reason: "retired group",
    });
    expect(again.status).toBe(400);
    expect(again.body.detail).toBe("a retired directory group cannot be added or changed");
  });

  it("resets a session that already has a directory grant", async () => {
    const { store, call } = harness();
    const registered = await call("POST", "/v1/register", KEY, { name: "local-reset" });
    const local = String(registered.body.token);
    const adminAgent = store.createAgent("pit-reset", 22, "key:pit-reset", undefined);
    const admin = store.issueToken(adminAgent.id);
    expect((await call("POST", "/sessions/v1/sessions/s-reset/turns", local, { turns: [{ turnIndex: 0, role: "assistant", content: "worked" }] })).status).toBe(200);
    expect(store.applyDirectory(snapshot(1, [{ userId: USER, state: "active", groupRefs: ["grp_founders"] }]))).toEqual({ outcome: "applied" });
    const gid = store.directoryView("ws-1").groups[0]!.gid;
    expect((await call("PATCH", "/sessions/v1/sessions/s-reset/access", admin, {
      mode: "000", acl: [{ gid, perm: "r" }], expectedVersion: 0, workspaceId: "ws-1", expectedDirectoryVersion: 1,
      reason: "share session with workspace group",
    })).status).toBe(200);
    const reader = store.issueToken(store.createAgent("reset-reader", 33, `device:${USER}`, undefined).id);
    expect((await call("GET", "/sessions/v1/sessions/s-reset/summary", reader)).status).toBe(200);

    const extra = await call("POST", "/sessions/v1/sessions/s-reset/access/reset", admin, {
      expectedVersion: 1, workspaceId: "ws-1", expectedDirectoryVersion: 1, reason: "no directory writer",
    });
    expect(extra.status).toBe(400);
    expect((await call("GET", "/sessions/v1/sessions/s-reset/access", admin)).body.access.acl).toEqual([{ gid, perm: "r" }]);

    const reset = await call("POST", "/sessions/v1/sessions/s-reset/access/reset", admin, {
      expectedVersion: 1, reason: "classification cleared",
    });
    expect(reset).toMatchObject({ status: 200, body: { runtime: false, reset: true, access: { version: 2, reset: true, acl: [] } } });
    expect((await call("GET", "/sessions/v1/sessions/s-reset/summary", reader)).status).toBe(404);
    const history = await call("GET", "/sessions/v1/sessions/s-reset/access/history", admin);
    expect(history.body.rows.at(-1)).toMatchObject({ version: 2, reason: "classification cleared", after: { reset: true, acl: [] } });
    expect((await call("POST", "/sessions/v1/sessions/s-reset/access/reset", admin, { expectedVersion: 1 })).status).toBe(409);
    expect(store.sessionAccess("s-reset")?.acl).toEqual([]);

    const install = store.putSessionAccess({
      sessionId: "s-reset",
      gid: 11,
      mode: "660",
      acl: [{ gid, perm: "r" }],
      users: [],
      label: null,
      reset: true,
      updatedBy: adminAgent.id,
    }, 2, "reset would install a directory group");
    expect(install).toMatchObject({ updated: false, directory: "inactive" });
    expect(store.sessionAccess("s-reset")?.acl).toEqual([]);
  });

  it("does not treat a duplicate directory entry as the same grant", async () => {
    const { store, call } = harness();
    const registered = await call("POST", "/v1/register", KEY, { name: "local-dup" });
    const local = String(registered.body.token);
    const adminAgent = store.createAgent("pit-dup", 22, "key:pit-dup", undefined);
    const admin = store.issueToken(adminAgent.id);
    expect((await call("POST", "/sessions/v1/sessions/s-dup/turns", local, { turns: [{ turnIndex: 0, role: "assistant", content: "worked" }] })).status).toBe(200);
    const members = [{ userId: USER, state: "active" as const, groupRefs: ["grp_founders", "grp_next"] }];
    const groups = [
      { groupId: "grp_founders", state: "active" as const },
      { groupId: "grp_next", state: "active" as const },
    ];
    expect(store.applyDirectory(snapshot(1, members, groups))).toEqual({ outcome: "applied" });
    const view = Object.fromEntries(store.directoryView("ws-1").groups.map((group) => [group.groupId, group.gid]));
    const both = [{ gid: view.grp_founders, perm: "r" as const }, { gid: view.grp_next, perm: "r" as const }];
    expect((await call("PATCH", "/sessions/v1/sessions/s-dup/access", admin, {
      mode: "000", acl: both, expectedVersion: 0, workspaceId: "ws-1", expectedDirectoryVersion: 1,
      reason: "share session with workspace group",
    })).status).toBe(200);

    const duplicate = await call("PATCH", "/sessions/v1/sessions/s-dup/access", admin, {
      acl: [{ gid: view.grp_founders, perm: "r" }, { gid: view.grp_founders, perm: "r" }],
      expectedVersion: 1, reason: "duplicate entries",
    });
    expect(duplicate.status).toBe(400);
    expect(duplicate.body.detail).toBe("acl gid grants must be unique");
    const blocked = store.putSessionAccess({
      sessionId: "s-dup",
      gid: 11,
      mode: "000",
      acl: [{ gid: view.grp_founders, perm: "r" }, { gid: view.grp_founders, perm: "r" }],
      users: [],
      label: null,
      reset: false,
      updatedBy: adminAgent.id,
    }, 1, "duplicate entries");
    expect(blocked).toMatchObject({ updated: false, directory: "required" });
    expect((await call("GET", "/sessions/v1/sessions/s-dup/access", admin)).body.access).toMatchObject({ version: 1, acl: both });

    const same = await call("PATCH", "/sessions/v1/sessions/s-dup/access", admin, {
      acl: [both[1], both[0]], expectedVersion: 1, reason: "same grants",
    });
    expect(same.status).toBe(200);
    expect(same.body.access.acl).toEqual([both[1], both[0]]);
  });

  it("attests the literal workspace id unavailable and reuses its stored binding", async () => {
    const { store, call, metadataCalls } = harness();
    const registered = await call("POST", "/v1/register", KEY, { name: "local-unavailable" });
    const local = String(registered.body.token);
    const admin = store.issueToken(store.createAgent("pit-unavailable", 22, "key:pit-unavailable", undefined).id);
    expect((await call("POST", "/sessions/v1/sessions/s-unavailable/turns", local, {
      turns: [{ turnIndex: 0, role: "assistant", content: "worked" }],
    })).status).toBe(200);
    const directory = snapshot(1, [{ userId: USER, state: "active", groupRefs: ["grp_founders"] }]);
    directory.workspaceId = "unavailable";
    expect(store.applyDirectory(directory).outcome).toBe("applied");
    const gid = store.directoryView("unavailable").groups[0]!.gid;
    const first = await call("PATCH", "/sessions/v1/sessions/s-unavailable/access", admin, {
      acl: [{ gid, perm: "r" }], workspaceId: "unavailable", expectedDirectoryVersion: 1,
      expectedVersion: 0,
    });
    expect(first.status).toBe(200);
    expect(store.sessionWorkspace("s-unavailable")).toBe("unavailable");
    expect(metadataCalls).toHaveLength(1);
    const second = await call("PATCH", "/sessions/v1/sessions/s-unavailable/access", admin, {
      mode: "600", workspaceId: "unavailable", expectedDirectoryVersion: 1,
      expectedVersion: 1,
    });
    expect(second.status).toBe(200);
    expect(metadataCalls).toHaveLength(1);
  });

  it("skips a gid already stored on a principal or a resource", () => {
    const { store } = harness();
    const old = store.createAgent("pre-floor", 1_000_000, "key:pre-floor", undefined, false, [1_000_002]);
    expect(store.claimSessions(["s-pre"], old.id, 1_000_003).claimed).toBe(true);
    expect(store.putSessionAccess({
      sessionId: "s-pre",
      gid: 1_000_004,
      mode: "600",
      acl: [{ gid: 1_000_005, perm: "r" }],
      users: [],
      label: null,
      reset: false,
      updatedBy: old.id,
    }, 0, "pre-upgrade access").updated).toBe(true);
    store.putStream({ id: "stream-pre", owner: old.id, gid: 1_000_006, mode: "600", classify: false, acl: [{ gid: 1_000_007, perm: "r" }] });
    expect(store.applyDirectory(snapshot(1, [], [
      { groupId: "grp_founders", state: "active" },
      { groupId: "grp_next", state: "active" },
    ])).outcome).toBe("applied");
    const view = Object.fromEntries(store.directoryView("ws-1").groups.map((group) => [group.groupId, group.gid]));
    expect(view).toEqual({ grp_founders: 1_000_001, grp_next: 1_000_008 });
  });

  it("refuses a share until history attests the session workspace", async () => {
    const { store, call } = harness();
    const registered = await call("POST", "/v1/register", KEY, { name: "local-attest" });
    const local = String(registered.body.token);
    const adminAgent = store.createAgent("pit-attest", 22, "key:pit-attest", undefined);
    const admin = store.issueToken(adminAgent.id);
    for (const id of ["s-unbound", "s-down", "s-foreign"]) {
      expect((await call("POST", `/sessions/v1/sessions/${id}/turns`, local, { turns: [{ turnIndex: 0, role: "assistant", content: "worked" }] })).status).toBe(200);
    }
    expect(store.applyDirectory(snapshot(1, [{ userId: USER, state: "active", groupRefs: ["grp_founders"] }]))).toEqual({ outcome: "applied" });
    const real = snapshot(1, [{ userId: USER, state: "active", groupRefs: ["grp_founders"] }]);
    real.workspaceId = "ws-real";
    expect(store.applyDirectory(real).outcome).toBe("applied");
    const gid = store.directoryView("ws-1").groups[0]!.gid;
    const realGid = store.directoryView("ws-real").groups[0]!.gid;
    const grant = (id: string, workspaceId: string, directoryGid: number, version = 1) => call("PATCH", `/sessions/v1/sessions/${id}/access`, admin, {
      mode: "000", acl: [{ gid: directoryGid, perm: "r" }], expectedVersion: 0, workspaceId, expectedDirectoryVersion: version,
      reason: "share session with workspace group",
    });

    const unbound = await grant("s-unbound", "ws-1", gid);
    expect(unbound.status).toBe(400);
    expect(unbound.body.detail).toBe("session workspace is not attested");
    expect(store.sessionWorkspace("s-unbound")).toBeUndefined();
    expect(store.sessionAccess("s-unbound")).toBeUndefined();
    expect(store.putSessionAccess({
      sessionId: "s-unbound", gid: 11, mode: "000", acl: [{ gid, perm: "r" }], users: [], label: null, reset: false, updatedBy: adminAgent.id,
    }, 0, "share session with workspace group", { workspaceId: "ws-1", expectedVersion: 1 })).toMatchObject({ updated: false, directory: "unbound" });
    expect(store.sessionAccess("s-unbound")).toBeUndefined();

    const down = await grant("s-down", "ws-1", gid);
    expect(down.status).toBe(503);
    expect(down.body.error.code).toBe("relaygate_unavailable");
    expect(store.sessionWorkspace("s-down")).toBeUndefined();
    expect(store.sessionAccess("s-down")).toBeUndefined();

    const foreign = await grant("s-foreign", "ws-1", gid);
    expect(foreign.status).toBe(400);
    expect(foreign.body.detail).toBe("directory group is not in this session workspace");
    expect(store.sessionWorkspace("s-foreign")).toBeUndefined();
    expect(store.sessionAccess("s-foreign")).toBeUndefined();
    const attested = await grant("s-foreign", "ws-real", realGid);
    expect(attested.status).toBe(200);
    expect(store.sessionWorkspace("s-foreign")).toBe("ws-real");
    const rebound = await call("PATCH", "/sessions/v1/sessions/s-foreign/access", admin, {
      acl: [{ gid, perm: "r" }], expectedVersion: 1, workspaceId: "ws-1", expectedDirectoryVersion: 1,
      reason: "rebind",
    });
    expect(rebound.status).toBe(400);
    expect(rebound.body.detail).toBe("directory group is not in this session workspace");
    expect(store.sessionWorkspace("s-foreign")).toBe("ws-real");
    expect((await call("GET", "/sessions/v1/sessions/s-foreign/access", admin)).body.access.acl).toEqual([{ gid: realGid, perm: "r" }]);
  });

  it("takes one checked claim as the session workspace, without a history read", async () => {
    const { store, call, metadataCalls } = harness();
    const adminAgent = store.createAgent("pit-claimed", 22, "key:pit-claimed", undefined);
    const admin = store.issueToken(adminAgent.id);
    const owner = store.createAgent("uploader-claimed", 11, "key:uploader-claimed", undefined);
    expect(store.applyDirectory(snapshot(1, [{ userId: USER, state: "active", groupRefs: ["grp_founders"] }]))).toEqual({ outcome: "applied" });
    const real = snapshot(1, [{ userId: USER, state: "active", groupRefs: ["grp_founders"] }]);
    real.workspaceId = "ws-real";
    expect(store.applyDirectory(real).outcome).toBe("applied");
    const gid = store.directoryView("ws-1").groups[0]!.gid;
    // A claim-checked upload (or attested adoption) in one workspace; one in another; one claimed in two.
    expect(store.claimSessions(["s-claimed"], owner.id, 11, { workspace: "ws-1", scoped: true }).claimed).toBe(true);
    expect(store.claimSessions(["s-claimed-real"], owner.id, 11, { workspace: "ws-real", scoped: true }).claimed).toBe(true);
    expect(store.claimSessions(["s-claimed-two"], owner.id, 11, { workspace: "ws-1", scoped: true }).claimed).toBe(true);
    expect(store.claimSessions(["s-claimed-two"], owner.id, 11, { workspace: "ws-real", scoped: true }).claimed).toBe(true);
    expect(store.claimedWorkspaces("s-claimed-two").sort()).toEqual(["ws-1", "ws-real"]);
    const grant = (id: string) => call("PATCH", `/sessions/v1/sessions/${id}/access`, admin, {
      mode: "000", acl: [{ gid, perm: "r" }], expectedVersion: 0, workspaceId: "ws-1", expectedDirectoryVersion: 1,
      reason: "share session with workspace group",
    });
    const before = metadataCalls.length;

    const shared = await grant("s-claimed");
    expect(shared.status).toBe(200);
    expect(store.sessionWorkspace("s-claimed")).toBe("ws-1");
    expect(store.sessionAccess("s-claimed")?.acl).toEqual([{ gid, perm: "r" }]);

    const elsewhere = await grant("s-claimed-real");
    expect(elsewhere.status).toBe(400);
    expect(elsewhere.body.detail).toBe("directory group is not in this session workspace");
    expect(store.sessionAccess("s-claimed-real")).toBeUndefined();
    expect(metadataCalls.length).toBe(before);

    // Two claims say nothing about which workspace the session is in: only the history read places it.
    const two = await grant("s-claimed-two");
    expect(metadataCalls.slice(before)).toEqual([{ authorization: "Bearer rth_at_ws-1", workspace: "ws-1" }]);
    expect(two.status).toBe(200);
    expect(store.sessionWorkspace("s-claimed-two")).toBe("ws-1");
    // s-claimed has no history at all (metadata would be 404): the single checked claim binds it on purpose.

    // Inside the write's transaction the claim evidence is checked again: a claim added since the request read it
    // refuses a claim-attested binding, and a claim elsewhere refuses any binding.
    expect(store.claimSessions(["s-raced"], owner.id, 11, { workspace: "ws-1", scoped: true }).claimed).toBe(true);
    expect(store.claimSessions(["s-raced"], owner.id, 11, { workspace: "ws-real", scoped: true }).claimed).toBe(true);
    const access = { gid: 11, mode: "000", acl: [{ gid, perm: "r" }], users: [], label: null, reset: false, updatedBy: adminAgent.id };
    expect(store.putSessionAccess({ ...access, sessionId: "s-raced" }, 0, "share session with workspace group",
      { workspaceId: "ws-1", expectedVersion: 1, attested: "claim" })).toMatchObject({ updated: false, directory: "unbound" });
    expect(store.sessionWorkspace("s-raced")).toBeUndefined();
    expect(store.putSessionAccess({ ...access, sessionId: "s-claimed-real" }, 0, "share session with workspace group",
      { workspaceId: "ws-1", expectedVersion: 1, attested: true })).toMatchObject({ updated: false, directory: "workspace" });
    expect(store.sessionWorkspace("s-claimed-real")).toBeUndefined();
  });

  it("refuses a new grant from an expired snapshot and still removes one", async () => {
    const { store, call } = harness();
    const registered = await call("POST", "/v1/register", KEY, { name: "local-expiry" });
    const local = String(registered.body.token);
    const admin = store.issueToken(store.createAgent("pit-expiry", 22, "key:pit-expiry", undefined).id);
    expect((await call("POST", "/sessions/v1/sessions/s-expiry/turns", local, { turns: [{ turnIndex: 0, role: "assistant", content: "worked" }] })).status).toBe(200);
    expect((await call("POST", "/sessions/v1/sessions/s-cold/turns", local, { turns: [{ turnIndex: 0, role: "assistant", content: "worked" }] })).status).toBe(200);
    const members = [{ userId: USER, state: "active" as const, groupRefs: ["grp_founders", "grp_next"] }];
    const groups = [
      { groupId: "grp_founders", state: "active" as const },
      { groupId: "grp_next", state: "active" as const },
    ];
    const open = snapshot(1, members, groups);
    expect(store.applyDirectory(open)).toEqual({ outcome: "applied" });
    const view = Object.fromEntries(store.directoryView("ws-1").groups.map((group) => [group.groupId, group.gid]));
    const founders = [{ gid: view.grp_founders, perm: "r" as const }];
    expect((await call("PATCH", "/sessions/v1/sessions/s-expiry/access", admin, {
      mode: "000", acl: founders, expectedVersion: 0, workspaceId: "ws-1", expectedDirectoryVersion: 1,
      reason: "share session with workspace group",
    })).status).toBe(200);

    const past = snapshot(2, members, groups);
    past.validUntil = new Date(Date.now() - 1_000).toISOString();
    expect(store.applyDirectory(past)).toEqual({ outcome: "applied" });
    const added = await call("PATCH", "/sessions/v1/sessions/s-expiry/access", admin, {
      acl: [...founders, { gid: view.grp_next, perm: "r" }], expectedVersion: 1, workspaceId: "ws-1", expectedDirectoryVersion: 2,
      reason: "share session with workspace group",
    });
    expect(added.status).toBe(409);
    expect(added.body.detail).toBe("directory_expired");
    expect(added.body.directoryVersion).toBe(2);
    expect((await call("GET", "/sessions/v1/sessions/s-expiry/access", admin)).body.access).toMatchObject({ version: 1, acl: founders });
    expect(store.sessionWorkspace("s-expiry")).toBe("ws-1");

    const removed = await call("PATCH", "/sessions/v1/sessions/s-expiry/access", admin, {
      acl: [], expectedVersion: 1, workspaceId: "ws-1", expectedDirectoryVersion: 2,
      reason: "unshare session from workspace group",
    });
    expect(removed.status).toBe(200);
    expect(removed.body.access.acl).toEqual([]);

    const reopened = snapshot(3, members, groups);
    expect(store.applyDirectory(reopened)).toEqual({ outcome: "applied" });
    expect((await call("PATCH", "/sessions/v1/sessions/s-expiry/access", admin, {
      mode: "000", acl: founders, expectedVersion: 2, workspaceId: "ws-1", expectedDirectoryVersion: 3,
      reason: "share session with workspace group",
    })).status).toBe(200);
    const ended = snapshot(4, members, groups);
    ended.validUntil = new Date(Date.now() - 1_000).toISOString();
    expect(store.applyDirectory(ended)).toEqual({ outcome: "applied" });
    const reset = await call("POST", "/sessions/v1/sessions/s-expiry/access/reset", admin, {
      expectedVersion: 3, reason: "classification cleared",
    });
    expect(reset.status).toBe(200);
    expect(reset.body.access.acl).toEqual([]);

    const missing = snapshot(5, members, groups);
    delete missing.validUntil;
    expect(store.applyDirectory(missing)).toEqual({ outcome: "applied" });
    const cold = await call("PATCH", "/sessions/v1/sessions/s-cold/access", admin, {
      mode: "000", acl: founders, expectedVersion: 0, workspaceId: "ws-1", expectedDirectoryVersion: 5,
      reason: "share session with workspace group",
    });
    expect(cold.status).toBe(409);
    expect(cold.body.detail).toBe("directory_expired");
    expect(store.sessionWorkspace("s-cold")).toBeUndefined();
    expect(store.sessionAccess("s-cold")).toBeUndefined();
    const renewed = snapshot(6, members, groups);
    expect(store.applyDirectory(renewed)).toEqual({ outcome: "applied" });
    expect((await call("PATCH", "/sessions/v1/sessions/s-cold/access", admin, {
      mode: "000", acl: founders, expectedVersion: 0, workspaceId: "ws-1", expectedDirectoryVersion: 6,
      reason: "share session with workspace group",
    })).status).toBe(200);
    expect(store.sessionWorkspace("s-cold")).toBe("ws-1");
  });

  it("treats a metadata 200 as scoped existence and does not bind a failed first write", async () => {
    const { store, call } = harness();
    const registered = await call("POST", "/v1/register", KEY, { name: "local-scoped" });
    const local = String(registered.body.token);
    const admin = store.issueToken(store.createAgent("pit-scoped", 22, "key:pit-scoped", undefined).id);
    expect((await call("POST", "/sessions/v1/sessions/s-scoped/turns", local, { turns: [{ turnIndex: 0, role: "assistant", content: "worked" }] })).status).toBe(200);
    expect((await call("POST", "/sessions/v1/sessions/s-scoped-cold/turns", local, { turns: [{ turnIndex: 0, role: "assistant", content: "worked" }] })).status).toBe(200);
    const members = [{ userId: USER, state: "active" as const, groupRefs: ["grp_founders"] }];
    expect(store.applyDirectory(snapshot(1, members))).toEqual({ outcome: "applied" });
    const other = snapshot(1, [{ userId: USER, state: "active", groupRefs: ["grp_other"] }], [{ groupId: "grp_other", state: "active" }]);
    other.workspaceId = "ws-2";
    expect(store.applyDirectory(other).outcome).toBe("applied");
    const gid = store.directoryView("ws-1").groups[0]!.gid;
    const otherGid = store.directoryView("ws-2").groups[0]!.gid;

    const conflict = await call("PATCH", "/sessions/v1/sessions/s-scoped/access", admin, {
      mode: "000", acl: [{ gid, perm: "r" }], expectedVersion: 5, workspaceId: "ws-1", expectedDirectoryVersion: 1,
      reason: "share session with workspace group",
    });
    expect(conflict.status).toBe(409);
    expect(conflict.body.currentVersion).toBe(0);
    expect(store.sessionWorkspace("s-scoped")).toBeUndefined();
    expect(store.sessionAccess("s-scoped")).toBeUndefined();

    const stale = await call("PATCH", "/sessions/v1/sessions/s-scoped/access", admin, {
      mode: "000", acl: [{ gid, perm: "r" }], expectedVersion: 0, workspaceId: "ws-1", expectedDirectoryVersion: 99,
      reason: "share session with workspace group",
    });
    expect(stale.status).toBe(409);
    expect(stale.body.detail).toBe("directory_stale");
    expect(stale.body.directoryVersion).toBe(1);
    expect(store.sessionWorkspace("s-scoped")).toBeUndefined();
    expect(store.sessionAccess("s-scoped")).toBeUndefined();

    const bound = await call("PATCH", "/sessions/v1/sessions/s-scoped/access", admin, {
      mode: "000", acl: [{ gid: otherGid, perm: "r" }], expectedVersion: 0, workspaceId: "ws-2", expectedDirectoryVersion: 1,
      reason: "share session with workspace group",
    });
    expect(bound.status).toBe(200);
    expect(store.sessionWorkspace("s-scoped")).toBe("ws-2");
    expect(bound.body.access.acl).toEqual([{ gid: otherGid, perm: "r" }]);
    const later = await call("PATCH", "/sessions/v1/sessions/s-scoped/access", admin, {
      acl: [{ gid, perm: "r" }], expectedVersion: 1, workspaceId: "ws-1", expectedDirectoryVersion: 1,
      reason: "share session with workspace group",
    });
    expect(later.status).toBe(400);
    expect(later.body.detail).toBe("directory group is not in this session workspace");
    expect(store.sessionWorkspace("s-scoped")).toBe("ws-2");
    expect((await call("GET", "/sessions/v1/sessions/s-scoped/access", admin)).body.access.acl).toEqual([{ gid: otherGid, perm: "r" }]);

    const ended = snapshot(2, members);
    ended.validUntil = new Date(Date.now() - 1_000).toISOString();
    expect(store.applyDirectory(ended)).toEqual({ outcome: "applied" });
    const cold = await call("PATCH", "/sessions/v1/sessions/s-scoped-cold/access", admin, {
      mode: "000", acl: [{ gid, perm: "r" }], expectedVersion: 0, workspaceId: "ws-1", expectedDirectoryVersion: 2,
      reason: "share session with workspace group",
    });
    expect(cold.status).toBe(409);
    expect(cold.body.detail).toBe("directory_expired");
    expect(store.sessionWorkspace("s-scoped-cold")).toBeUndefined();
    expect(store.sessionAccess("s-scoped-cold")).toBeUndefined();
    const opened = snapshot(2, [{ userId: USER, state: "active", groupRefs: ["grp_other"] }], [{ groupId: "grp_other", state: "active" }]);
    opened.workspaceId = "ws-2";
    expect(store.applyDirectory(opened).outcome).toBe("applied");
    const recovered = await call("PATCH", "/sessions/v1/sessions/s-scoped-cold/access", admin, {
      mode: "000", acl: [{ gid: otherGid, perm: "r" }], expectedVersion: 0, workspaceId: "ws-2", expectedDirectoryVersion: 2,
      reason: "share session with workspace group",
    });
    expect(recovered.status).toBe(200);
    expect(store.sessionWorkspace("s-scoped-cold")).toBe("ws-2");
  });

  it("attests each workspace with that caller's credential and assertion, not the fallback token", async () => {
    const { store, app, call, metadataCalls } = harness();
    const registered = await call("POST", "/v1/register", KEY, { name: "local-caller" });
    const local = String(registered.body.token);
    const admin = store.issueToken(store.createAgent("pit-caller", 22, "key:pit-caller", undefined).id);
    expect((await call("POST", "/sessions/v1/sessions/s-caller/turns", local, { turns: [{ turnIndex: 0, role: "assistant", content: "worked" }] })).status).toBe(200);
    expect((await call("POST", "/sessions/v1/sessions/s-caller-b/turns", local, { turns: [{ turnIndex: 0, role: "assistant", content: "worked" }] })).status).toBe(200);
    expect(store.applyDirectory(snapshot(1, [{ userId: USER, state: "active", groupRefs: ["grp_founders"] }]))).toEqual({ outcome: "applied" });
    const other = snapshot(1, [{ userId: USER, state: "active", groupRefs: ["grp_other"] }], [{ groupId: "grp_other", state: "active" }]);
    other.workspaceId = "ws-2";
    expect(store.applyDirectory(other).outcome).toBe("applied");
    const gid = store.directoryView("ws-1").groups[0]!.gid;
    const otherGid = store.directoryView("ws-2").groups[0]!.gid;
    const share = (sessionId: string, workspaceId: string, directoryGid: number) => ({
      mode: "000",
      acl: [{ gid: directoryGid, perm: "r" }],
      expectedVersion: 0,
      workspaceId,
      expectedDirectoryVersion: 1,
      reason: "share session with workspace group",
    });

    const fallback = await app.request("/sessions/v1/sessions/s-caller/access", {
      method: "PATCH",
      headers: { "content-type": "application/json", authorization: `Bearer ${admin}` },
      body: JSON.stringify(share("s-caller", "ws-1", gid)),
    });
    expect(fallback.status).toBe(503);
    expect(metadataCalls).toEqual([]);
    expect(store.sessionWorkspace("s-caller")).toBeUndefined();

    const crossed = await call("PATCH", "/sessions/v1/sessions/s-caller/access", admin, share("s-caller", "ws-2", gid), {
      authorization: `Bearer ${callerToken("ws-1")}`,
      "x-relaygate-token": admin,
    });
    expect(crossed.status).toBe(400);
    expect(crossed.body.detail).toBe("session workspace is not attested");
    expect(metadataCalls).toEqual([{ authorization: `Bearer ${callerToken("ws-1")}`, workspace: "ws-2" }]);
    expect(store.sessionWorkspace("s-caller")).toBeUndefined();

    metadataCalls.length = 0;
    expect((await call("PATCH", "/sessions/v1/sessions/s-caller/access", admin, share("s-caller", "ws-1", gid))).status).toBe(200);
    expect((await call("PATCH", "/sessions/v1/sessions/s-caller-b/access", admin, share("s-caller-b", "ws-2", otherGid))).status).toBe(200);
    expect(metadataCalls).toEqual([
      { authorization: `Bearer ${callerToken("ws-1")}`, workspace: "ws-1" },
      { authorization: `Bearer ${callerToken("ws-2")}`, workspace: "ws-2" },
    ]);
    expect(store.sessionWorkspace("s-caller")).toBe("ws-1");
    expect(store.sessionWorkspace("s-caller-b")).toBe("ws-2");
  });

  it("returns only the bound workspace copy for person and device reads", async () => {
    const { store, call, summaryCalls } = harness();
    const registered = await call("POST", "/v1/register", KEY, { name: "local-copy" });
    const local = String(registered.body.token);
    const admin = store.issueToken(store.createAgent("pit-copy", 22, "key:pit-copy", undefined).id);
    for (const id of ["s-dup", "s-silent"]) {
      expect((await call("POST", `/sessions/v1/sessions/${id}/turns`, local, { turns: [{ turnIndex: 0, role: "assistant", content: "worked" }] })).status).toBe(200);
    }
    const members = [{ userId: USER, state: "active" as const, groupRefs: ["grp_founders"] }];
    expect(store.applyDirectory(snapshot(1, members))).toEqual({ outcome: "applied" });
    const other = snapshot(1, members);
    other.workspaceId = "ws-2";
    expect(store.applyDirectory(other)).toEqual({ outcome: "applied" });
    const ws1 = store.directoryView("ws-1").groups[0]!.gid;
    const ws2 = store.directoryView("ws-2").groups[0]!.gid;
    const device = store.issueToken(store.createAgent("copy-device", 11, `device:${USER}`, undefined).id);
    const readers = { person: "sh_at_alice", device };
    const outsider = store.issueToken(store.createAgent("copy-outsider", 33, "key:copy-outsider", undefined).id);
    // Same id, ordinary policy ACL, no directory binding. Directory membership must not choose a workspace.
    expect((await call("PATCH", "/sessions/v1/sessions/s-dup/access", admin, {
      mode: "000", acl: [{ gid: 11, perm: "r" }], expectedVersion: 0, reason: "ordinary acl",
    })).status).toBe(200);
    expect(store.sessionWorkspace("s-dup")).toBeUndefined();
    expect(store.sessionAccess("s-dup")?.acl).toEqual([{ gid: 11, perm: "r" }]);
    const orgScope = { error: { code: "unsupported_by_backend", message: "not served by this backend: org_scope", reason: "org_scope" } };
    for (const [kind, token] of Object.entries(readers)) {
      const direct = await call("GET", "/sessions/v1/sessions/s-dup/summary", token);
      expect(direct.status, kind).toBe(200);
      expect(direct.body.summary, kind).toBe("unscoped");
    }
    // The person credential names ws-1, so list and search ask for that one page. That is a scoped 200.
    const personList = await call("GET", "/sessions/v1/sessions", readers.person);
    expect(personList.status).toBe(200);
    expect(personList.body.sessions).toEqual([historySession("s-dup", "copy-ws-1", "ws-1")]);
    const personSearch = await call("GET", "/sessions/v1/events?q=copy", readers.person);
    expect(personSearch.status).toBe(200);
    expect(personSearch.body.events).toEqual([historyEvent("s-dup", "copy-ws-1")]);
    // A device names no workspace. The read API answers 501 org_scope, which is not an empty page.
    expect(await call("GET", "/sessions/v1/sessions", readers.device)).toMatchObject({ status: 501, body: orgScope });
    expect(await call("GET", "/sessions/v1/events?q=copy", readers.device)).toMatchObject({ status: 501, body: orgScope });
    // Each scoped page still returns the unbound session. Directory membership does not choose the workspace.
    expect((await call("GET", "/sessions/v1/sessions?workspace=ws-1", readers.device)).body.sessions).toEqual([
      historySession("s-dup", "copy-ws-1", "ws-1"),
    ]);
    expect((await call("GET", "/sessions/v1/sessions?workspace=ws-2", readers.device)).body.sessions).toEqual([
      historySession("s-dup", "copy-ws-2", "ws-2"),
    ]);
    expect((await call("GET", "/sessions/v1/events?q=copy&workspace=ws-1", readers.device)).body.events).toEqual([
      historyEvent("s-dup", "copy-ws-1"),
    ]);
    expect((await call("GET", "/sessions/v1/events?q=copy&workspace=ws-2", readers.device)).body.events).toEqual([
      historyEvent("s-dup", "copy-ws-2"),
    ]);
    const blocked = await call("GET", "/sessions/v1/sessions/s-dup/summary", outsider);
    expect(blocked.status).toBe(404);
    expect(JSON.stringify(blocked.body)).not.toContain("copy-ws");
    expect(await call("GET", "/sessions/v1/sessions", outsider)).toMatchObject({ status: 501, body: orgScope });
    expect(await call("GET", "/sessions/v1/events?q=copy", outsider)).toMatchObject({ status: 501, body: orgScope });
    const outsiderList = await call("GET", "/sessions/v1/sessions?workspace=ws-1", outsider);
    expect(outsiderList.status).toBe(200);
    expect(outsiderList.body.sessions).toEqual([]);
    const outsiderSearch = await call("GET", "/sessions/v1/events?q=copy&workspace=ws-1", outsider);
    expect(outsiderSearch.status).toBe(200);
    expect(outsiderSearch.body.events).toEqual([]);
    expect(summaryCalls.filter((entry) => entry.id === "s-dup").every((entry) => entry.workspace === "")).toBe(true);
    summaryCalls.length = 0;

    const share = (id: string, workspaceId: string, gid: number, expectedVersion = 0) => call("PATCH", `/sessions/v1/sessions/${id}/access`, admin, {
      mode: "000", acl: [{ gid, perm: "r" }], expectedVersion, workspaceId, expectedDirectoryVersion: 1,
      reason: "share session with workspace group",
    });
    expect((await share("s-dup", "ws-1", ws1, 1)).status).toBe(200);
    expect((await share("s-silent", "ws-1", ws1)).status).toBe(200);

    for (const [kind, token] of Object.entries(readers)) {
      const direct = await call("GET", "/sessions/v1/sessions/s-dup/summary?workspace=ws-1", token);
      expect(direct.status, kind).toBe(200);
      expect(direct.body, kind).toMatchObject({ summary: "copy-ws-1", workspaceId: "ws-1" });
      const implied = await call("GET", "/sessions/v1/sessions/s-dup/summary", token);
      expect(implied.status, kind).toBe(200);
      expect(implied.body.summary, kind).toBe("copy-ws-1");
      const crossed = await call("GET", "/sessions/v1/sessions/s-dup/summary?workspace=ws-2", token);
      expect(crossed.status, kind).toBe(404);
      expect(JSON.stringify(crossed.body), kind).not.toContain("copy-ws-2");
    }
    expect(summaryCalls.filter((call) => call.id === "s-dup").every((call) => call.workspace === "ws-1")).toBe(true);
    const boundList = [historySession("s-dup", "copy-ws-1", "ws-1")];
    const boundEvents = [historyEvent("s-dup", "copy-ws-1")];
    expect((await call("GET", "/sessions/v1/sessions", readers.person)).body.sessions).toEqual(boundList);
    expect((await call("GET", "/sessions/v1/events?q=copy", readers.person)).body.events).toEqual(boundEvents);
    // Missing query stays 501. A scoped page that keeps nothing stays 200 and empty.
    expect(await call("GET", "/sessions/v1/sessions", readers.device)).toMatchObject({ status: 501, body: orgScope });
    expect(await call("GET", "/sessions/v1/events?q=copy", readers.device)).toMatchObject({ status: 501, body: orgScope });
    expect((await call("GET", "/sessions/v1/sessions?workspace=ws-1", readers.device)).body.sessions).toEqual(boundList);
    expect((await call("GET", "/sessions/v1/events?q=copy&workspace=ws-1", readers.device)).body.events).toEqual(boundEvents);
    const otherPage = await call("GET", "/sessions/v1/sessions?workspace=ws-2", readers.device);
    expect(otherPage.status).toBe(200);
    expect(otherPage.body.sessions).toEqual([]);
    const otherSearch = await call("GET", "/sessions/v1/events?q=copy&workspace=ws-2", readers.device);
    expect(otherSearch.status).toBe(200);
    expect(otherSearch.body.events).toEqual([]);
    const missingHeader = await call("GET", "/sessions/v1/sessions?workspace=ws-1&evidence=missing", readers.person);
    expect(missingHeader.status).toBe(200);
    expect(missingHeader.body.sessions).toEqual([]);
    const missingSearch = await call("GET", "/sessions/v1/events?q=copy&workspace=ws-1&evidence=missing", readers.device);
    expect(missingSearch.status).toBe(200);
    expect(missingSearch.body.events).toEqual([]);
    // An org-wide 200 carries a header and both copies. The header does not admit the bound hit.
    const orgList = await call("GET", "/sessions/v1/sessions?evidence=org", readers.device);
    expect(orgList.status).toBe(200);
    expect(orgList.body.sessions).toEqual([]);
    expect(JSON.stringify(orgList.body)).not.toContain("copy-ws");
    const orgSearch = await call("GET", "/sessions/v1/events?q=copy&evidence=org", readers.device);
    expect(orgSearch.status).toBe(200);
    expect(orgSearch.body.events).toEqual([]);
    expect((await call("GET", "/sessions/v1/sessions?workspace=ws-1&evidence=wrong", readers.person)).body.sessions).toEqual([]);
    expect((await call("GET", "/sessions/v1/events?q=copy&workspace=ws-1&evidence=wrong", readers.device)).body.events).toEqual([]);
    expect((await call("GET", "/sessions/v1/sessions?workspace=ws-1&evidence=contradictory", readers.person)).body.sessions).toEqual(boundList);
    expect((await call("GET", "/sessions/v1/events?q=copy&workspace=ws-1&evidence=contradictory", readers.device)).body.events).toEqual(boundEvents);
    const nullList = await call("GET", "/sessions/v1/sessions?workspace=ws-1&evidence=null", readers.person);
    expect(nullList.status).toBe(200);
    expect(nullList.body.sessions).toEqual(boundList);
    expect(JSON.stringify(nullList.body)).not.toContain("copy-null");
    const nullSearch = await call("GET", "/sessions/v1/events?q=copy&workspace=ws-1&evidence=null", readers.device);
    expect(nullSearch.status).toBe(200);
    expect(nullSearch.body.events).toEqual(boundEvents);
    expect(JSON.stringify(nullSearch.body)).not.toContain("copy-null");
    const wordBefore = await call("GET", "/sessions/v1/sessions?workspace=invalid", readers.device);
    expect(wordBefore.status).toBe(200);
    expect(wordBefore.body.sessions).toEqual([]);
    expect((await call("GET", "/sessions/v1/events?q=copy&workspace=ws-1", outsider)).body.events).toEqual([]);

    const silent = await call("GET", "/sessions/v1/sessions/s-silent/summary", readers.person);
    expect(silent.status).toBe(404);
    expect(JSON.stringify(silent.body)).not.toContain("hidden-copy");
    const foreignPerson = await call("GET", "/sessions/v1/sessions/s-dup/summary", "sh_at_ws2");
    expect(foreignPerson.status).toBe(404);
    expect(JSON.stringify(foreignPerson.body)).not.toContain("copy-ws-1");
    expect((await call("GET", "/sessions/v1/sessions/s-dup/summary?workspace=not a workspace", readers.device)).status).toBe(400);

    for (const token of Object.values(readers)) {
      const facts = await call("GET", "/sessions/v1/relayfacts", token);
      expect(facts.status).toBe(200);
      expect(facts.body).toEqual({ topic: "agg-ws-1" });
    }
    expect((await call("GET", "/sessions/v1/relayfacts?workspace=ws-2", readers.person)).status).toBe(403);

    expect((await call("POST", "/sessions/v1/sessions/s-other/turns", local, { turns: [{ turnIndex: 0, role: "assistant", content: "worked" }] })).status).toBe(200);
    expect((await share("s-other", "ws-2", ws2)).status).toBe(200);
    expect((await call("GET", "/sessions/v1/sessions/s-dup/summary", readers.device)).body.summary).toBe("copy-ws-1");
    expect((await call("GET", "/sessions/v1/sessions/s-other/summary", readers.device)).body.summary).toBe("copy-ws-2");
    expect((await call("GET", "/sessions/v1/sessions/s-other/summary", readers.person)).status).toBe(404);
    expect((await call("GET", "/sessions/v1/sessions?workspace=ws-1", readers.device)).body.sessions).toEqual(boundList);
    expect((await call("GET", "/sessions/v1/sessions?workspace=ws-2", readers.device)).body.sessions).toEqual([
      historySession("s-other", "other-ws-2"),
    ]);
    expect((await call("GET", "/sessions/v1/events?q=copy&workspace=ws-1", readers.device)).body.events).toEqual(boundEvents);
    expect((await call("GET", "/sessions/v1/events?q=copy&workspace=ws-2", readers.device)).body.events).toEqual([
      historyEvent("s-other", "other-ws-2"),
    ]);
    expect((await call("GET", "/sessions/v1/sessions", readers.person)).body.sessions).toEqual(boundList);
    expect((await call("GET", "/sessions/v1/events?q=copy&workspace=ws-2", readers.person)).body.events).toEqual([]);
    // Two workspaces now: a credential that names one still gets that one's, and one that names none gets nothing.
    for (const [name, token] of Object.entries(readers)) {
      const facts = await call("GET", "/sessions/v1/relayfacts", token);
      expect([name, facts.status]).toEqual([name, name === "person" ? 200 : 403]);
      if (facts.status === 200) expect(facts.body).toEqual({ topic: "agg-ws-1" });
    }

    const wordDir = snapshot(1, members);
    wordDir.workspaceId = "invalid";
    expect(store.applyDirectory(wordDir).outcome).toBe("applied");
    const wordGid = store.directoryView("invalid").groups[0]!.gid;
    expect((await call("POST", "/sessions/v1/sessions/s-word/turns", local, { turns: [{ turnIndex: 0, role: "assistant", content: "worked" }] })).status).toBe(200);
    expect((await share("s-word", "invalid", wordGid)).status).toBe(200);
    expect(store.sessionWorkspace("s-word")).toBe("invalid");
    const wordList = await call("GET", "/sessions/v1/sessions?workspace=invalid", readers.device);
    expect(wordList.status).toBe(200);
    expect(wordList.body.sessions).toEqual([
      historySession("s-word", "word-omitted"),
      { ...historySession("s-word", "word-named"), workspaceId: "invalid" },
    ]);
    const wordSearch = await call("GET", "/sessions/v1/events?q=copy&workspace=invalid", readers.device);
    expect(wordSearch.status).toBe(200);
    expect(wordSearch.body.events).toEqual([
      historyEvent("s-word", "word-omitted"),
      { ...historyEvent("s-word", "word-named"), workspaceId: "invalid" },
    ]);
    const wordNull = await call("GET", "/sessions/v1/sessions?workspace=invalid&evidence=null", readers.device);
    expect(wordNull.status).toBe(200);
    expect(wordNull.body.sessions).toEqual([{ ...historySession("s-word", "word-kept"), workspaceId: "invalid" }]);
    expect(JSON.stringify(wordNull.body)).not.toContain("word-null");
    const wordNullSearch = await call("GET", "/sessions/v1/events?q=copy&workspace=invalid&evidence=null", readers.device);
    expect(wordNullSearch.status).toBe(200);
    expect(wordNullSearch.body.events).toEqual([{ ...historyEvent("s-word", "word-kept"), workspaceId: "invalid" }]);
    expect((await call("GET", "/sessions/v1/sessions/s-word/summary", readers.device)).status).toBe(200);
    expect((await call("GET", "/sessions/v1/sessions?workspace=invalid", readers.person)).body.sessions).toEqual([]);
  });

  it("reads again after the lease only when a newer snapshot is published", async () => {
    const { store, call } = harness();
    const registered = await call("POST", "/v1/register", KEY, { name: "local-renew" });
    const local = String(registered.body.token);
    const admin = store.issueToken(store.createAgent("pit-renew", 22, "key:pit-renew", undefined).id);
    expect((await call("POST", "/sessions/v1/sessions/s-renew/turns", local, { turns: [{ turnIndex: 0, role: "assistant", content: "worked" }] })).status).toBe(200);
    const member = [{ userId: USER, state: "active" as const, groupRefs: ["grp_founders"] }];
    const open = snapshot(1, member);
    expect(store.applyDirectory(open)).toEqual({ outcome: "applied" });
    const gid = store.directoryView("ws-1").groups[0]!.gid;
    expect((await call("PATCH", "/sessions/v1/sessions/s-renew/access", admin, {
      mode: "000", acl: [{ gid, perm: "r" }], expectedVersion: 0, workspaceId: "ws-1", expectedDirectoryVersion: 1,
      reason: "share session with workspace group",
    })).status).toBe(200);
    const reader = store.issueToken(store.createAgent("renew-device", 11, `device:${USER}`, undefined).id);
    expect((await call("GET", "/sessions/v1/sessions/s-renew/summary", "sh_at_alice")).status).toBe(200);
    expect((await call("GET", "/sessions/v1/sessions/s-renew/summary", reader)).status).toBe(200);

    const ended = snapshot(2, member);
    ended.validUntil = new Date(Date.now() - 1_000).toISOString();
    expect(store.applyDirectory(ended)).toEqual({ outcome: "applied" });
    expect((await call("GET", "/sessions/v1/sessions/s-renew/summary", "sh_at_alice")).status).toBe(404);
    expect((await call("GET", "/sessions/v1/sessions/s-renew/summary", reader)).status).toBe(404);
    expect((await call("GET", "/sessions/v1/sessions/s-renew/access", admin)).body.access).toMatchObject({ version: 1, acl: [{ gid, perm: "r" }] });
    expect((await call("GET", "/sessions/v1/sessions/s-renew/summary", reader)).status).toBe(404);

    const renewed = snapshot(3, member);
    expect(store.applyDirectory(renewed)).toEqual({ outcome: "applied" });
    expect((await call("GET", "/sessions/v1/sessions/s-renew/summary", "sh_at_alice")).status).toBe(200);
    expect((await call("GET", "/sessions/v1/sessions/s-renew/summary", reader)).status).toBe(200);
    expect((await call("GET", "/sessions/v1/sessions/s-renew/access", admin)).body.access).toMatchObject({ version: 1, acl: [{ gid, perm: "r" }] });
  });

  it("keeps a person grant written while the first share is attesting", async () => {
    const { store, call, holdMetadata } = harness();
    const registered = await call("POST", "/v1/register", KEY, { name: "local-race" });
    const local = String(registered.body.token);
    const admin = store.issueToken(store.createAgent("pit-race", 22, "key:pit-race", undefined).id);
    for (const id of ["s-race", "s-versioned"]) {
      expect((await call("POST", `/sessions/v1/sessions/${id}/turns`, local, { turns: [{ turnIndex: 0, role: "assistant", content: "worked" }] })).status).toBe(200);
    }
    expect(store.applyDirectory(snapshot(1, [{ userId: USER, state: "active", groupRefs: ["grp_founders"] }]))).toEqual({ outcome: "applied" });
    const gid = store.directoryView("ws-1").groups[0]!.gid;
    const share = {
      mode: "000",
      acl: [{ gid, perm: "r" }],
      workspaceId: "ws-1",
      expectedDirectoryVersion: 1,
      reason: "share session with workspace group",
    };

    const open = holdMetadata("s-race");
    try {
      const shared = call("PATCH", "/sessions/v1/sessions/s-race/access", admin, share);
      await open.entered;
      expect((await call("PATCH", "/sessions/v1/sessions/s-race/access", admin, {
        users: [{ userId: "usr_bob", perm: "r" }],
        expectedVersion: 0,
      })).status).toBe(200);
      open.release();
      const result = await shared;
      expect(result.status).toBe(200);
      expect(result.body.access.users).toEqual([{ userId: "usr_bob", perm: "r" }]);
      expect(result.body.access.acl).toEqual([{ gid, perm: "r" }]);
      expect(store.sessionWorkspace("s-race")).toBe("ws-1");
      const stored = await call("GET", "/sessions/v1/sessions/s-race/access", admin);
      expect(stored.body.access.users).toEqual([{ userId: "usr_bob", perm: "r" }]);
      expect(stored.body.access.acl).toEqual([{ gid, perm: "r" }]);
    } finally {
      open.release();
    }

    const versionedHold = holdMetadata("s-versioned");
    try {
      const versioned = call("PATCH", "/sessions/v1/sessions/s-versioned/access", admin, { ...share, expectedVersion: 0 });
      await versionedHold.entered;
      expect((await call("PATCH", "/sessions/v1/sessions/s-versioned/access", admin, {
        users: [{ userId: "usr_bob", perm: "r" }],
        expectedVersion: 0,
      })).status).toBe(200);
      versionedHold.release();
      const conflict = await versioned;
      expect(conflict.status).toBe(409);
      expect(store.sessionWorkspace("s-versioned")).toBeUndefined();
      const kept = await call("GET", "/sessions/v1/sessions/s-versioned/access", admin);
      expect(kept.body.access.users).toEqual([{ userId: "usr_bob", perm: "r" }]);
      expect(kept.body.access.acl).toEqual([]);
    } finally {
      versionedHold.release();
    }
  });

  it("attests from the workspace header and times out a metadata read that never answers", async () => {
    const { store, call } = harness({ attestTimeoutMs: 40 });
    const registered = await call("POST", "/v1/register", KEY, { name: "local-deadline" });
    const local = String(registered.body.token);
    const admin = store.issueToken(store.createAgent("pit-deadline", 22, "key:pit-deadline", undefined).id);
    for (const id of ["s-stall", "s-hang"]) {
      expect((await call("POST", `/sessions/v1/sessions/${id}/turns`, local, { turns: [{ turnIndex: 0, role: "assistant", content: "worked" }] })).status).toBe(200);
    }
    expect(store.applyDirectory(snapshot(1, [{ userId: USER, state: "active", groupRefs: ["grp_founders"] }]))).toEqual({ outcome: "applied" });
    const gid = store.directoryView("ws-1").groups[0]!.gid;
    const grant = (id: string) => call("PATCH", `/sessions/v1/sessions/${id}/access`, admin, {
      mode: "000",
      acl: [{ gid, perm: "r" }],
      expectedVersion: 0,
      workspaceId: "ws-1",
      expectedDirectoryVersion: 1,
      reason: "share session with workspace group",
    });

    const stall = await grant("s-stall");
    expect(stall.status).toBe(200);
    expect(store.sessionWorkspace("s-stall")).toBe("ws-1");
    expect((await call("GET", "/sessions/v1/sessions/s-stall/access", admin)).body.access.acl).toEqual([{ gid, perm: "r" }]);

    const hang = await grant("s-hang");
    expect(hang.status).toBe(503);
    expect(hang.body.error.code).toBe("relaygate_unavailable");
    expect(store.sessionWorkspace("s-hang")).toBeUndefined();
    expect(store.sessionAccess("s-hang")).toBeUndefined();
  });

  it("allocates every new group in one snapshot without reusing a stored gid", () => {
    const { store } = harness();
    const old = store.createAgent("pre-floor-batch", 11, "key:pre-floor-batch", undefined);
    expect(store.claimSessions(["s-batch"], old.id, 11).claimed).toBe(true);
    expect(store.putSessionAccess({
      sessionId: "s-batch",
      gid: 11,
      mode: "600",
      acl: [{ gid: 1_000_001, perm: "r" }],
      users: [],
      label: null,
      reset: false,
      updatedBy: old.id,
    }, 0, "stored acl gid").updated).toBe(true);
    const groups = ["grp_a", "grp_b", "grp_c", "grp_d"].map((groupId) => ({ groupId, state: "active" as const }));
    expect(store.applyDirectory(snapshot(1, [], groups)).outcome).toBe("applied");
    const gids = store.directoryView("ws-1").groups.map((group) => group.gid);
    expect(gids).toEqual([1_000_000, 1_000_002, 1_000_003, 1_000_004]);
    expect(new Set(gids).size).toBe(gids.length);
    expect(store.applyDirectory(snapshot(2, [], groups)).outcome).toBe("applied");
    expect(store.directoryView("ws-1").groups.map((group) => group.gid)).toEqual(gids);
  });

  it("keeps directory gids off stream ownership, binds only a metadata 200, and confines directory writes to the authenticated workspace", async () => {
    const { store, call, ingested, delivered } = harness();
    const registered = await call("POST", "/v1/register", KEY, { name: "local-writes" });
    const local = String(registered.body.token);
    const admin = store.issueToken(store.createAgent("pit-writes", 22, "key:pit-writes", undefined).id);
    const members = [{ userId: USER, state: "active" as const, groupRefs: ["grp_founders"] }];
    expect(store.applyDirectory(snapshot(1, members)).outcome).toBe("applied");
    const other = snapshot(1, members);
    other.workspaceId = "ws-2";
    expect(store.applyDirectory(other).outcome).toBe("applied");
    const ws1 = store.directoryView("ws-1").groups[0]!.gid;
    const ws2 = store.directoryView("ws-2").groups[0]!.gid;
    const device = store.issueToken(store.createAgent("write-device", 11, `device:${USER}`, undefined).id);

    const owned = await call("PUT", `/v1/streams/${encodeURIComponent("relaycast:channel/dir-owned")}`, device, { gid: ws1, mode: "660" });
    expect(owned.status).toBe(403);
    expect(store.stream("relaycast:channel/dir-owned")).toBeUndefined();
    expect((await call("PUT", `/v1/streams/${encodeURIComponent("relaycast:channel/policy-owned")}`, device, { gid: 11, mode: "660" })).status).toBe(200);
    expect(store.stream("relaycast:channel/policy-owned")?.gid).toBe(11);

    for (const id of ["s-empty", "s-home", "s-away"]) {
      expect((await call("POST", `/sessions/v1/sessions/${id}/turns`, local, { turns: [{ turnIndex: 0, role: "assistant", content: "worked" }] })).status).toBe(200);
    }
    const share = (id: string, workspaceId: string, gid: number) => call("PATCH", `/sessions/v1/sessions/${id}/access`, admin, {
      mode: "000", acl: [{ gid, perm: "rw" }], expectedVersion: 0, workspaceId, expectedDirectoryVersion: 1,
      reason: "share session with workspace group",
    });
    const empty = await share("s-empty", "ws-1", ws1);
    expect(empty.status).toBe(400);
    expect(empty.body.detail).toBe("session workspace is not attested");
    expect(store.sessionWorkspace("s-empty")).toBeUndefined();
    expect((await share("s-home", "ws-1", ws1)).status).toBe(200);
    expect((await share("s-away", "ws-2", ws2)).status).toBe(200);

    const record = (sessionId: string) => ({ sessionId, kind: "message", content: "worked" });
    const batch = (sessionId: string) => ({ batch: { records: [{ session_id: sessionId, kind: "message", content: "worked" }] } });
    // The query names the binding. The rg_ path has no authenticated ingest workspace, so the directory grant stays off.
    const queryOnly = await call("POST", "/sessions/v1/ingest?workspace=ws-1", device, { records: [record("s-home")] });
    expect(queryOnly.status).toBe(403);
    // The query and every session id agree with ws-1. The introspected credential is ws-2, so nothing is forwarded.
    const mismatch = await call("POST", "/sessions/v1/ingest?workspace=ws-1", "sh_at_sync_ws2", { records: [record("s-home")] });
    expect(mismatch.status).toBe(403);
    const mismatchBatch = await call("POST", "/sessions/v1/delivery/batches?workspace=ws-1", "sh_at_sync_ws2", batch("s-home"));
    expect(mismatchBatch.status).toBe(403);
    expect(ingested).toEqual([]);
    expect(delivered).toEqual([]);

    const home = await call("POST", "/sessions/v1/ingest", "sh_at_sync_ws1", { records: [record("s-home")] });
    expect(home.status).toBe(200);
    const mixed = await call("POST", "/sessions/v1/ingest?workspace=ws-1", "sh_at_sync_ws1", { records: [record("s-home"), record("s-away")] });
    expect(mixed.status).toBe(403);
    const away = await call("POST", "/sessions/v1/delivery/batches", "sh_at_sync_ws2", batch("s-away"));
    expect(away.status).toBe(200);
    expect(ingested).toEqual([{ sessions: ["s-home"], authorization: "Bearer sh_at_sync_ws1" }]);
    expect(delivered).toEqual([{ sessions: ["s-away"], authorization: "Bearer sh_at_sync_ws2" }]);
  });

  it("refuses a policy gid in the directory range", () => {
    expect(() => parsePolicy({
      groups: [
        { gid: 11, name: "local" },
        { gid: 1_000_000, name: "reserved" },
      ],
      enrollmentKeys: [{ id: "local", gid: 11, sha256: sha256(KEY) }],
    })).toThrow(/reserved for workspace directory groups/);
  });

  it("lets the owning Control user change directory read grants and refuses every widening", async () => {
    const { store, call } = harness();
    const id = "s-owner-share";
    const uploaded = await call("POST", `/sessions/v1/sessions/${id}/turns`, "sh_at_sync_ws1", {
      turns: [{ turnIndex: 0, role: "assistant", content: "worked" }],
    });
    expect(uploaded.status).toBe(200);
    const owner = store.agentByName(`ctl:${USER}`);
    expect(owner).toMatchObject({ keyId: "control", name: `ctl:${USER}` });
    expect(store.session(id)?.owner).toBe(owner!.id);
    expect(store.session(id)?.owner).not.toBe(`ctl:${USER}`);

    const published = store.applyDirectory(snapshot(1, [
      { userId: USER, state: "active", groupRefs: ["grp_founders"] },
      { userId: "usr_bob", state: "active", groupRefs: ["grp_founders"] },
    ], [
      { groupId: "grp_founders", state: "active" },
      { groupId: "grp_other", state: "active" },
    ]));
    expect(published).toEqual({ outcome: "applied" });
    const view = store.directoryView("ws-1");
    const gid = view.groups.find((group) => group.groupId === "grp_founders")!.gid;
    const other = view.groups.find((group) => group.groupId === "grp_other")!.gid;
    const asPerson = (token: string) => ({ authorization: `Bearer ${token}` });
    const share = (acl: Array<{ gid: number; perm: string }>, expectedVersion: number) => ({
      acl,
      expectedVersion,
      workspaceId: "ws-1",
      expectedDirectoryVersion: 1,
      reason: "share session with workspace group",
    });

    const refusal = (response: { status: number; body: { ok?: boolean; error?: { code?: string; message?: string }; op?: string } }) => ({
      status: response.status,
      ok: response.body.ok,
      code: response.body.error?.code,
      message: response.body.error?.message,
      op: response.body.op,
    });
    const missing = await call("GET", "/sessions/v1/sessions/s-owner-missing/access", "sh_at_bob");
    const hidden = await call("GET", `/sessions/v1/sessions/${id}/access`, "sh_at_bob");
    expect(refusal(hidden)).toEqual(refusal(missing));
    expect(hidden.body.resource).toBe(`session:${id}:access`);
    expect(missing.body.resource).toBe("session:s-owner-missing:access");
    const missingWrite = await call("PATCH", "/sessions/v1/sessions/s-owner-missing/access", "sh_at_bob", share([{ gid, perm: "r" }], 0), asPerson("sh_at_bob"));
    const hiddenWrite = await call("PATCH", `/sessions/v1/sessions/${id}/access`, "sh_at_bob", share([{ gid, perm: "r" }], 0), asPerson("sh_at_bob"));
    expect(refusal(hiddenWrite)).toEqual(refusal(missingWrite));
    expect(refusal(hiddenWrite)).toEqual(refusal(hidden));

    const card = await call("GET", `/sessions/v1/sessions/${id}/access`, "sh_at_alice");
    expect(card.status).toBe(200);
    const refuse = async (body: Record<string, unknown>, version = 0) => {
      const denied = await call("PATCH", `/sessions/v1/sessions/${id}/access`, "sh_at_alice", body, asPerson("sh_at_alice"));
      expect(denied).toEqual(hiddenWrite);
      expect((await call("GET", `/sessions/v1/sessions/${id}/access`, "sh_at_alice")).body.access.version).toBe(version);
    };
    await refuse({ mode: "000", ...share([{ gid, perm: "r" }], 0) });
    await refuse({ users: [{ userId: "usr_bob", perm: "w" }], ...share([{ gid, perm: "r" }], 0) });
    await refuse({ mode: "666", ...share([{ gid, perm: "r" }], 0) });
    await refuse({ mode: "460", ...share([{ gid, perm: "r" }], 0) });
    await refuse({ label: "shared", ...share([{ gid, perm: "r" }], 0) });
    await refuse({ gid: 22, ...share([{ gid, perm: "r" }], 0) });
    await refuse(share([{ gid: 11, perm: "r" }, { gid, perm: "r" }], 0));
    await refuse(share([{ gid, perm: "w" }], 0));
    await refuse({ acl: [{ gid, perm: "r" }], expectedVersion: 0, reason: "share session with workspace group" });

    const granted = await call("PATCH", `/sessions/v1/sessions/${id}/access`, "sh_at_alice", share([{ gid, perm: "r" }], 0), asPerson("sh_at_alice"));
    expect(granted.status).toBe(200);
    expect(granted.body.access).toMatchObject({ version: 1, mode: "660", gid: 11, acl: [{ gid, perm: "r" }] });
    expect((await call("GET", `/sessions/v1/sessions/${id}/summary`, "sh_at_bob")).status).toBe(200);
    const reader = await call("GET", `/sessions/v1/sessions/${id}/access`, "sh_at_bob");
    expect(reader).toEqual(hidden);
    const reshare = await call("PATCH", `/sessions/v1/sessions/${id}/access`, "sh_at_bob", share([{ gid, perm: "r" }, { gid: other, perm: "r" }], 1), asPerson("sh_at_bob"));
    expect(reshare).toEqual(hiddenWrite);
    expect((await call("GET", `/sessions/v1/sessions/${id}/access`, "sh_at_alice")).body.access.acl).toEqual([{ gid, perm: "r" }]);

    const otherWorkspace = await call("GET", `/sessions/v1/sessions/${id}/access`, "sh_at_ws2");
    expect(otherWorkspace).toEqual(hidden);
    const otherWrite = await call("PATCH", `/sessions/v1/sessions/${id}/access`, "sh_at_ws2", {
      ...share([], 1),
      workspaceId: "ws-2",
    }, asPerson("sh_at_ws2"));
    expect(otherWrite).toEqual(hiddenWrite);

    expect((await call("POST", `/sessions/v1/sessions/${id}/access/reset`, "sh_at_alice", { expectedVersion: 1, reason: "reset" }, asPerson("sh_at_alice"))).status).toBe(403);
    expect((await call("GET", `/sessions/v1/sessions/${id}/access/history`, "sh_at_alice")).status).toBe(403);
    expect((await call("GET", `/sessions/v1/sessions/${id}/access`, "sh_at_alice")).body.access.version).toBe(1);

    const removed = await call("PATCH", `/sessions/v1/sessions/${id}/access`, "sh_at_alice", share([], 1), asPerson("sh_at_alice"));
    expect(removed.status).toBe(200);
    expect(removed.body.access.acl).toEqual([]);

    const admin = store.issueToken(store.createAgent("pit-owner-share", 22, "key:pit-owner-share", undefined).id);
    const widened = await call("PATCH", `/sessions/v1/sessions/${id}/access`, admin, {
      acl: [{ gid, perm: "w" }],
      expectedVersion: 2,
      workspaceId: "ws-1",
      expectedDirectoryVersion: 1,
      reason: "administrator write grant",
    });
    expect(widened.status).toBe(200);
    await refuse(share([], 3), 3);
    await refuse(share([{ gid, perm: "r" }], 3), 3);
    const kept = await call("PATCH", `/sessions/v1/sessions/${id}/access`, "sh_at_alice", share([{ gid, perm: "w" }, { gid: other, perm: "r" }], 3), asPerson("sh_at_alice"));
    expect(kept.status).toBe(200);
    expect(kept.body.access.acl).toEqual([{ gid, perm: "w" }, { gid: other, perm: "r" }]);

    const registered = await call("POST", "/v1/register", KEY, { name: "enrolled-owner" });
    const local = String(registered.body.token);
    expect((await call("POST", "/sessions/v1/sessions/s-enrolled-owner/turns", local, { turns: [{ turnIndex: 0, role: "assistant", content: "worked" }] })).status).toBe(200);
    const enrolledMissing = await call("GET", "/sessions/v1/sessions/s-enrolled-missing/access", local);
    const enrolledOwn = await call("GET", "/sessions/v1/sessions/s-enrolled-owner/access", local);
    expect(refusal(enrolledOwn)).toEqual(refusal(enrolledMissing));
    expect(enrolledOwn.body.resource).toBe("session:s-enrolled-owner:access");
    expect((await call("PATCH", "/sessions/v1/sessions/s-enrolled-owner/access", local, share([{ gid, perm: "r" }], 0))).status).toBe(403);
  });

  it("lets the owner make a session private, share it by name or with a team, and never widen it back", async () => {
    const { store, call } = harness();
    const id = "s-audience";
    expect((await call("POST", `/sessions/v1/sessions/${id}/turns`, "sh_at_sync_ws1", {
      turns: [{ turnIndex: 0, role: "assistant", content: "worked" }],
    })).status).toBe(200);
    expect(store.applyDirectory(snapshot(1, [
      { userId: USER, state: "active", groupRefs: ["grp_founders"] },
      { userId: "usr_bob", state: "active", groupRefs: ["grp_founders"] },
    ]))).toEqual({ outcome: "applied" });
    const gid = store.directoryView("ws-1").groups.find((group) => group.groupId === "grp_founders")!.gid;
    const asPerson = (token: string) => ({ authorization: `Bearer ${token}` });
    const scoped = (fields: Record<string, unknown>, expectedVersion: number) => ({
      ...fields,
      expectedVersion,
      workspaceId: "ws-1",
      expectedDirectoryVersion: 1,
      reason: "audience change",
    });
    const patch = (token: string, body: Record<string, unknown>) =>
      call("PATCH", `/sessions/v1/sessions/${id}/access`, token, body, asPerson(token));
    const read = (token: string) => call("GET", `/sessions/v1/sessions/${id}/summary`, token);

    // The policy default is 660 on gid 11, so every org member reads the session at first.
    expect((await read("sh_at_bob")).status).toBe(200);

    // Private: the owner clears the group digit. Bob loses the read; the owner keeps it.
    const priv = await patch("sh_at_alice", scoped({ mode: "600" }, 0));
    expect(priv.status).toBe(200);
    expect(priv.body.access).toMatchObject({ mode: "600", gid: 11, acl: [], users: [], version: 1 });
    expect((await read("sh_at_bob")).status).toBe(404);
    expect((await read("sh_at_alice")).status).toBe(200);
    expect(store.sessionWorkspace(id)).toBe("ws-1");

    // The owner may not widen back: a group or other bit it does not have is refused.
    expect((await patch("sh_at_alice", scoped({ mode: "640" }, 1))).status).toBe(403);
    expect((await patch("sh_at_alice", scoped({ mode: "604" }, 1))).status).toBe(403);

    // A named read share to Bob, and only to Bob.
    const named = await patch("sh_at_alice", scoped({ users: [{ userId: "usr_bob", perm: "r" }] }, 1));
    expect(named.status).toBe(200);
    expect((await read("sh_at_bob")).status).toBe(200);

    // A team (directory) share keeps the session private to everyone else.
    const team = await patch("sh_at_alice", scoped({ users: [], acl: [{ gid, perm: "r" }] }, 2));
    expect(team.status).toBe(200);
    expect(team.body.access).toMatchObject({ mode: "600", acl: [{ gid, perm: "r" }], users: [] });
    expect((await read("sh_at_bob")).status).toBe(200);

    // A narrower gid must be a policy group.
    expect(() => parsePolicy({ groups: [{ gid: 11, name: "local" }], enrollmentKeys: [], sessionAccessNarrowers: { gids: [99] } }))
      .toThrow(/sessionAccessNarrowers \(gid 99\)/);
  });

  it("refuses a narrower that adds or widens, and lets it remove a grant without reading", async () => {
    const pol = parsePolicy({
      groups: [{ gid: 11, name: "local" }, { gid: 22, name: "pit" }, { gid: 33, name: "ws-admins" }],
      enrollmentKeys: [{ id: "local", gid: 11, sha256: sha256(KEY) }],
      sessionDefaults: [{ gid: 11, mode: "600" }],
      sessionAccessAdmins: { gids: [22] },
      sessionAccessNarrowers: { gids: [33] },
      controlPrincipals: [
        { match: { orgIds: ["org-1"], roles: ["admin"] }, gid: 11, groups: [33] },
        { match: { orgIds: ["org-1"] }, gid: 11 },
      ],
    });
    const { store, call } = harness({ policy: pol, roles: { sh_at_carol: "admin" } });
    const id = "s-narrow";
    expect((await call("POST", `/sessions/v1/sessions/${id}/turns`, "sh_at_sync_ws1", {
      turns: [{ turnIndex: 0, role: "assistant", content: "worked" }],
    })).status).toBe(200);
    expect(store.applyDirectory(snapshot(1, [
      { userId: USER, state: "active", groupRefs: ["grp_founders"] },
      { userId: "usr_bob", state: "active", groupRefs: ["grp_founders"] },
    ]))).toEqual({ outcome: "applied" });
    const gid = store.directoryView("ws-1").groups.find((group) => group.groupId === "grp_founders")!.gid;
    const asPerson = (token: string) => ({ authorization: `Bearer ${token}` });
    const scoped = (fields: Record<string, unknown>, expectedVersion: number, workspaceId = "ws-1") => ({
      ...fields, expectedVersion, workspaceId, expectedDirectoryVersion: 1, reason: "audience change",
    });
    const patch = (token: string, body: Record<string, unknown>) =>
      call("PATCH", `/sessions/v1/sessions/${id}/access`, token, body, asPerson(token));

    // A write that changes nothing is refused.
    const unchanged = await patch("sh_at_carol", scoped({ acl: [] }, 0));
    expect(unchanged.status).toBe(403);

    const shared = await patch("sh_at_alice", scoped({ acl: [{ gid, perm: "r" }], users: [{ userId: "usr_bob", perm: "r" }] }, 0));
    expect(shared.status).toBe(200);

    // Carol administers ws-1 but is in no audience: no read.
    expect((await call("GET", `/sessions/v1/sessions/${id}/summary`, "sh_at_carol")).status).toBe(404);
    // She may see the card to know what to revoke, and it says she only narrows.
    const narrowerCard = await call("GET", `/sessions/v1/sessions/${id}/access`, "sh_at_carol");
    expect(narrowerCard.status).toBe(200);
    expect(narrowerCard.body.actor).toBe("narrower");
    expect((await call("GET", `/sessions/v1/sessions/${id}/access`, "sh_at_alice", undefined, asPerson("sh_at_alice"))).body.actor).toBe("owner");
    // She may not add, widen, relabel, regroup or change the owner digit.
    for (const body of [
      scoped({ acl: [{ gid, perm: "rw" }] }, 1),
      scoped({ users: [{ userId: "usr_bob", perm: "r" }, { userId: "usr_carol", perm: "r" }] }, 1),
      scoped({ mode: "660" }, 1),
      scoped({ mode: "400" }, 1),
      scoped({ gid: 22 }, 1),
      scoped({ label: "x" }, 1),
    ]) expect((await patch("sh_at_carol", body)).status).toBe(403);
    // Another workspace's credential is refused.
    expect((await patch("sh_at_carol_ws2", scoped({ acl: [] }, 1, "ws-2"))).status).toBe(403);
    // An agent Carol launched carries her groups but not the narrower power.
    expect((await patch("sh_lt_carol", scoped({ acl: [], users: [] }, 1))).status).toBe(403);
    expect((await call("GET", `/sessions/v1/sessions/${id}/access`, "sh_lt_carol")).status).toBe(403);

    // She may remove the team share and the named share.
    const narrowed = await patch("sh_at_carol", scoped({ acl: [], users: [] }, 1));
    expect(narrowed.status).toBe(200);
    expect(narrowed.body.access).toMatchObject({ mode: "600", acl: [], users: [], version: 2 });
    expect((await call("GET", `/sessions/v1/sessions/${id}/summary`, "sh_at_bob")).status).toBe(404);
    expect((await call("GET", `/sessions/v1/sessions/${id}/summary`, "sh_at_alice")).status).toBe(200);
    // Removal is not a reset: history and reset stay with sessionAccessAdmins.
    expect((await call("POST", `/sessions/v1/sessions/${id}/access/reset`, "sh_at_carol", { expectedVersion: 2, reason: "r" }, asPerson("sh_at_carol"))).status).toBe(403);

    // A session claimed in two workspaces and not yet bound: a narrower write would
    // bind it to ws-1 and shut ws-2 out, so it is refused.
    const shared2 = "s-narrow-two";
    const owner = store.session(id)!.owner;
    for (const workspace of ["ws-1", "ws-2"]) {
      expect(store.claimSessions([shared2], owner, 11, { workspace, scoped: true }).claimed).toBe(true);
    }
    expect(store.claimedWorkspaces(shared2).sort()).toEqual(["ws-1", "ws-2"]);
    expect(store.sessionWorkspace(shared2)).toBeUndefined();
    expect((await call("PATCH", `/sessions/v1/sessions/${shared2}/access`, "sh_at_carol",
      scoped({ mode: "600" }, 0), asPerson("sh_at_carol"))).status).toBe(403);
    expect(store.sessionWorkspace(shared2)).toBeUndefined();
  });
});

// docs/design/session-access-fence.md
describe("fencing a session's access version", () => {
  const policy = (defaults: Array<{ gid: number; mode: string; acl?: Array<{ gid: number; perm: "r" | "w" | "rw" }> }>) => parsePolicy({
    groups: [{ gid: 11, name: "local" }, { gid: 22, name: "pit" }, { gid: 33, name: "ws-admins" }, { gid: 44, name: "readers" }],
    enrollmentKeys: [],
    sessionDefaults: defaults,
    sessionAccessAdmins: { gids: [22] },
    sessionAccessNarrowers: { gids: [33] },
    controlPrincipals: [
      { match: { orgIds: ["org-1"], roles: ["admin"] }, gid: 11, groups: [33] },
      { match: { orgIds: ["org-1"] }, gid: 11 },
    ],
  });
  const setup = async (defaults: Parameters<typeof policy>[0], id = "s-fence") => {
    const pol = policy(defaults);
    const h = harness({ policy: pol, roles: { sh_at_carol: "admin" } });
    expect((await h.call("POST", `/sessions/v1/sessions/${id}/turns`, "sh_at_sync_ws1", {
      turns: [{ turnIndex: 0, role: "assistant", content: "worked" }],
    })).status).toBe(200);
    const asPerson = (token: string) => ({ authorization: `Bearer ${token}` });
    const patch = (token: string, body: Record<string, unknown>, headers = asPerson(token)) =>
      h.call("PATCH", `/sessions/v1/sessions/${id}/access`, token, body, headers);
    const fence = (token: string, expectedVersion: number, extra: Record<string, unknown> = {}) =>
      patch(token, { fence: true, expectedVersion, workspaceId: "ws-1", reason: `fence:${expectedVersion}`, ...extra });
    const read = (token: string) => h.call("GET", `/sessions/v1/sessions/${id}/summary`, token);
    const card = () => h.call("GET", `/sessions/v1/sessions/${id}/access`, "sh_at_alice", undefined, asPerson("sh_at_alice"));
    return { ...h, pol, id, patch, fence, read, card, asPerson };
  };

  it("writes a private marker on an untouched private session and closes the version-0 window", async () => {
    const t = await setup([{ gid: 11, mode: "600" }]);
    expect((await t.read("sh_at_bob")).status).toBe(404);
    const before = await t.card();
    expect(before.body).toMatchObject({ runtime: false, reset: false, actor: "owner", features: ["fence"], access: { mode: "600", version: 0 } });

    const fenced = await t.fence("sh_at_alice", 0);
    expect(fenced.status).toBe(200);
    expect(fenced.body).toMatchObject({ fence: true, runtime: false, reset: true, private: true, access: { mode: "600", acl: [], users: [], version: 1 } });
    expect(t.store.sessionAccess(t.id)).toMatchObject({ reset: true, private: true, version: 1 });
    expect((await t.read("sh_at_alice")).status).toBe(200);
    expect((await t.read("sh_at_bob")).status).toBe(404);

    // A delayed widening write at version 0 (here an administrator's) now conflicts and writes nothing.
    const adminToken = t.store.issueToken(t.store.createAgent("pit-admin", 22, "local", undefined).id);
    const late = await t.call("PATCH", `/sessions/v1/sessions/${t.id}/access`, adminToken, { acl: [{ gid: 44, perm: "r" }], expectedVersion: 0 });
    expect(late.status).toBe(409);
    expect(late.body).toMatchObject({ currentVersion: 1 });
    expect(t.store.sessionAccess(t.id)?.version).toBe(1);

    // An operator widening the defaults does not reach it; narrowing the owner digit does.
    t.pol.sessionDefaults.splice(0, 1, { gid: 11, mode: "660", acl: [{ gid: 44, perm: "r" }] } as never);
    expect((await t.read("sh_at_bob")).status).toBe(404);
    expect(resolveSession(t.id, t.store.session(t.id)!, t.pol, t.store.sessionAccess(t.id))).toMatchObject({ mode: "600", acl: [], users: [] });
    t.pol.sessionDefaults.splice(0, 1, { gid: 11, mode: "000" } as never);
    expect(resolveSession(t.id, t.store.session(t.id)!, t.pol, t.store.sessionAccess(t.id)).mode).toBe("000");

    // History: the person, the version and the exact reason.
    const history = t.store.sessionAccessAudit(t.id, 0, 10);
    expect(history).toHaveLength(1);
    expect(history[0]).toMatchObject({ version: 1, reason: "fence:0", before: null, after: { reset: true, private: true } });
    expect(String(history[0]!.actor_name)).toMatch(/^ctl:/);
  });

  it("writes a reset marker when the effective policy shares, so the session keeps following defaults", async () => {
    const t = await setup([{ gid: 11, mode: "640" }]);
    expect((await t.read("sh_at_bob")).status).toBe(200);
    const fenced = await t.fence("sh_at_alice", 0);
    expect(fenced.status).toBe(200);
    expect(fenced.body).toMatchObject({ fence: true, runtime: false, reset: true, access: { mode: "640", version: 1 } });
    expect(fenced.body.private).toBeUndefined();
    expect((await t.read("sh_at_bob")).status).toBe(200);
    t.pol.sessionDefaults.splice(0, 1, { gid: 11, mode: "600" } as never);
    expect((await t.read("sh_at_bob")).status).toBe(404);
  });

  it("allows a fence at any version, copies a live row, and leaves the session unbound", async () => {
    const t = await setup([{ gid: 11, mode: "600" }]);
    expect((await t.fence("sh_at_alice", 0)).status).toBe(200);
    // A second fence on the marker, at version 1.
    expect((await t.fence("sh_at_alice", 1)).body).toMatchObject({ access: { version: 2 } });
    // A live row (an admin narrowing) is copied as it is.
    const live = t.store.putSessionAccess({ sessionId: t.id, gid: 11, mode: "400", acl: [], users: [], label: null, reset: false, private: false, updatedBy: t.store.session(t.id)!.owner }, 2, "seed");
    expect(live.updated).toBe(true);
    const copied = await t.fence("sh_at_alice", 3);
    expect(copied.body).toMatchObject({ fence: true, runtime: true, access: { mode: "400", version: 4 } });
    expect(t.store.sessionAccess(t.id)).toMatchObject({ reset: false, private: false, mode: "400" });
    expect(t.store.sessionWorkspace(t.id)).toBeUndefined();
  });

  it("refuses a bad fence body, a stale version, and every caller without the person's own sign-in", async () => {
    const t = await setup([{ gid: 11, mode: "600" }]);
    for (const extra of [{ mode: "600" }, { acl: [] }, { users: [] }, { label: null }, { gid: 11 }, { expectedDirectoryVersion: 1 }]) {
      expect((await t.fence("sh_at_alice", 0, extra)).status).toBe(400);
    }
    expect((await t.patch("sh_at_alice", { fence: true, workspaceId: "ws-1", reason: "r" })).status).toBe(400);
    expect((await t.patch("sh_at_alice", { fence: true, expectedVersion: 0, workspaceId: "ws-1" })).status).toBe(400);
    expect((await t.patch("sh_at_alice", { fence: false, expectedVersion: 0, workspaceId: "ws-1", reason: "r" })).status).toBe(400);
    const stale = await t.fence("sh_at_alice", 3);
    expect(stale.status).toBe(409);
    expect(stale.body).toMatchObject({ currentVersion: 0 });
    // The owner's launched agent maps to the same Control user but is not the person.
    expect((await t.fence("sh_lt_alice", 0)).status).toBe(403);
    // Another member, another workspace, a narrower's launched agent.
    expect((await t.fence("sh_at_bob", 0)).status).toBe(403);
    expect((await t.fence("sh_at_alice", 0, { workspaceId: "ws-2" })).status).toBe(403);
    expect((await t.fence("sh_lt_carol", 0)).status).toBe(403);
    expect(t.store.sessionAccess(t.id)).toBeUndefined();
    expect(t.store.sessionAccessAudit(t.id, 0, 10)).toHaveLength(0);
    // Without fence, a write that changes nothing is still refused.
    expect((await t.patch("sh_at_alice", { mode: "600", expectedVersion: 0, workspaceId: "ws-1", expectedDirectoryVersion: 1 })).status).toBe(403);
  });

  it("lets a narrower fence a single-workspace session and re-checks scope under the lock", async () => {
    const t = await setup([{ gid: 11, mode: "600" }]);
    const owner = t.store.session(t.id)!.owner;
    const id = "s-fence-claimed";
    expect(t.store.claimSessions([id], owner, 11, { workspace: "ws-1", scoped: true }).claimed).toBe(true);
    const fence = (expectedVersion: number) => t.call("PATCH", `/sessions/v1/sessions/${id}/access`, "sh_at_carol",
      { fence: true, expectedVersion, workspaceId: "ws-1", reason: "narrower fence" }, t.asPerson("sh_at_carol"));
    expect((await fence(0)).status).toBe(200);
    // A second workspace's claim lands: the narrower may no longer fence it.
    expect(t.store.claimSessions([id], owner, 11, { workspace: "ws-2", scoped: true }).claimed).toBe(true);
    expect((await fence(1)).status).toBe(403);
    expect(t.store.sessionInScope(id, "ws-1", true)).toBe(false);
    expect(t.store.sessionInScope(id, "ws-1", false)).toBe(true);
    expect(t.store.sessionInScope(id, "ws-3", false)).toBe(false);
  });

  it("lets an admin fence without a workspace, and races resolve to one write", async () => {
    const t = await setup([{ gid: 11, mode: "600" }]);
    const admin = t.store.createAgent("pit-admin", 22, "local", undefined);
    const token = t.store.issueToken(admin.id);
    const res = await t.call("PATCH", `/sessions/v1/sessions/${t.id}/access`, token, { fence: true, expectedVersion: 0, reason: "admin fence" });
    expect(res.status).toBe(200);
    const [a, b] = await Promise.all([t.fence("sh_at_alice", 1), t.fence("sh_at_alice", 1)]);
    expect([a.status, b.status].sort()).toEqual([200, 409]);
    expect(t.store.sessionAccess(t.id)?.version).toBe(2);
    // Reset and an ordinary write clear the marker.
    const reset = await t.call("POST", `/sessions/v1/sessions/${t.id}/access/reset`, token, { expectedVersion: 2, reason: "reset" });
    expect(reset.status).toBe(200);
    expect(t.store.sessionAccess(t.id)).toMatchObject({ reset: true, private: false });
    const unknown = await t.call("PATCH", "/sessions/v1/sessions/s-none/access", token, { fence: true, expectedVersion: 0, reason: "r" });
    expect(unknown.status).toBe(404);
  });

  it("re-checks scope inside the write, after a claim lands between the route's checks and the transaction", async () => {
    const t = await setup([{ gid: 11, mode: "600" }]);
    const owner = t.store.session(t.id)!.owner;
    const id = "s-fence-race";
    expect(t.store.claimSessions([id], owner, 11, { workspace: "ws-1", scoped: true }).claimed).toBe(true);
    const effective = { gid: 11, mode: "600", acl: [], users: [], label: null };
    // The route saw one claim; a second lands before the store's transaction.
    expect(t.store.claimSessions([id], owner, 11, { workspace: "ws-2", scoped: true }).claimed).toBe(true);
    expect(t.store.fenceSessionAccess(id, 0, owner, "late", effective, { workspace: "ws-1", narrower: true })).toEqual({ updated: false, currentVersion: 0, scope: true });
    expect(t.store.sessionAccess(id)).toBeUndefined();
    // The owner rule still holds for the session's own workspaces, and refuses any other.
    expect(t.store.fenceSessionAccess(id, 0, owner, "owner", effective, { workspace: "ws-3", narrower: false })).toMatchObject({ updated: false, scope: true });
    expect(t.store.fenceSessionAccess(id, 0, owner, "owner", effective, { workspace: "ws-2", narrower: false })).toMatchObject({ updated: true });
  });

  it("keeps a private marker under later writes, overrides and relabels", async () => {
    const t = await setup([{ gid: 11, mode: "600" }]);
    expect((await t.fence("sh_at_alice", 0)).status).toBe(200);
    // An operator lock on the session's override still reaches it; an override ACL does not.
    t.pol.sessionOverrides.push({ id: t.id, mode: "000", acl: [{ gid: 44, perm: "r" }] } as never);
    expect(resolveSession(t.id, t.store.session(t.id)!, t.pol, t.store.sessionAccess(t.id))).toMatchObject({ mode: "000", acl: [], users: [] });
    t.pol.sessionOverrides.pop();
    // The owner shares by name from the marker: an ordinary write, version 2, a live row.
    const shared = await t.patch("sh_at_alice", { users: [{ userId: "usr_bob", perm: "r" }], expectedVersion: 1, workspaceId: "ws-1", expectedDirectoryVersion: 1 });
    expect(shared.status).toBe(200);
    expect(shared.body.access).toMatchObject({ version: 2, users: [{ userId: "usr_bob", perm: "r" }] });
    expect(t.store.sessionAccess(t.id)).toMatchObject({ reset: false, private: false });
    expect((await t.read("sh_at_bob")).status).toBe(200);
  });

  it("turns a private marker into a live private row on an administrator's no-change write", async () => {
    const t = await setup([{ gid: 11, mode: "600" }]);
    expect((await t.fence("sh_at_alice", 0)).status).toBe(200);
    const adminToken = t.store.issueToken(t.store.createAgent("pit-admin", 22, "local", undefined).id);
    const res = await t.call("PATCH", `/sessions/v1/sessions/${t.id}/access`, adminToken, { mode: "600", expectedVersion: 1 });
    expect(res.status).toBe(200);
    expect(t.store.sessionAccess(t.id)).toMatchObject({ reset: false, private: false, mode: "600", acl: [], version: 2 });
  });

  it("reads a database without the private column as no marker", () => {
    const dir = mkdtempSync(join(tmpdir(), "relaygate-private-"));
    const path = join(dir, "old.db");
    const db = new DatabaseSync(path);
    db.exec(`CREATE TABLE agents (id TEXT PRIMARY KEY, name TEXT, gid INTEGER, key_id TEXT, recovery_hash TEXT);
      CREATE TABLE session_access (session_id TEXT PRIMARY KEY, gid INTEGER NOT NULL, mode TEXT NOT NULL, acl TEXT NOT NULL,
        users TEXT NOT NULL DEFAULT '[]', label TEXT, reset INTEGER NOT NULL DEFAULT 0, version INTEGER NOT NULL,
        updated_by TEXT NOT NULL, updated_at TEXT NOT NULL);
      INSERT INTO session_access VALUES ('s-old', 11, '600', '[]', '[]', NULL, 1, 3, 'ag_x', '2026-01-01T00:00:00Z');`);
    db.close();
    const store = new Store(path, { readOnly: true });
    expect(store.sessionAccess("s-old")).toMatchObject({ reset: true, private: false, version: 3 });
    rmSync(dir, { recursive: true, force: true });
  });
});

// docs/design/session-access-deny-only-writer.md, session-access-defaults-writer.md, session-access-erase.md
describe("session access service writers", () => {
  const RECOVERY = "recovery-secret-0123456789abcdef0123";
  const RECOVERY_OLD = "recovery-secret-old-0123456789abcdef";
  const DEFAULTS = "defaults-secret-0123456789abcdef01234";
  const policy = (defaults: Array<{ gid: number; mode: string; acl?: Array<{ gid: number; perm: "r" | "w" | "rw" }> }> = [{ gid: 11, mode: "600" }]) => parsePolicy({
    groups: [{ gid: 11, name: "local" }, { gid: 22, name: "pit" }, { gid: 44, name: "readers" }],
    enrollmentKeys: [{ id: "local", gid: 11, sha256: sha256(KEY) }],
    sessionDefaults: defaults,
    sessionAccessAdmins: { gids: [22] },
    controlPrincipals: [{ match: { orgIds: ["org-1"] }, gid: 11 }],
  });
  const setup = async (opts: { defaults?: Parameters<typeof policy>[0]; secrets?: { recovery?: string[]; defaults?: string[] }; dbPath?: string } = {}) => {
    const pol = policy(opts.defaults);
    const h = harness({ policy: pol, accessWriters: opts.secrets ?? { recovery: [RECOVERY, RECOVERY_OLD], defaults: [DEFAULTS] }, dbPath: opts.dbPath });
    const internal = async (method: string, path: string, secret: string | undefined, body?: unknown, headers: Record<string, string> = { "x-relaygate-internal-listener": "1" }) => {
      const res = await h.app.request(path, {
        method,
        headers: { "content-type": "application/json", ...(secret ? { authorization: `Bearer ${secret}` } : {}), ...headers },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      const text = await res.text();
      return { status: res.status, body: text ? JSON.parse(text) : null };
    };
    // One session uploaded by Alice in ws-1 and claimed there; Alice and Bob in the founders group.
    const upload = async (id: string) => {
      const owner = h.store.ensureControlAgent(USER, 11);
      expect(h.store.claimSessions([id], owner.id, 11, { workspace: "ws-1", scoped: true }).claimed).toBe(true);
    };
    expect(h.store.applyDirectory(snapshot(1, [
      { userId: USER, state: "active", groupRefs: ["grp_founders"] },
      { userId: "usr_bob", state: "active", groupRefs: ["grp_founders"] },
    ], [{ groupId: "grp_founders", state: "active" }, { groupId: "grp_other", state: "active" }]))).toEqual({ outcome: "applied" });
    const gidOf = (group: string) => h.store.directoryView("ws-1").groups.find((g) => g.groupId === group)!.gid;
    const narrow = (id: string, body: Record<string, unknown>, secret = RECOVERY) =>
      internal("POST", `/sessions/internal/v1/session-access/${id}/narrow`, secret, { workspaceId: "ws-1", reason: "recovery:k:1", ...body });
    const applyDefault = (id: string, body: Record<string, unknown> = {}, secret = DEFAULTS) =>
      internal("POST", `/sessions/internal/v1/session-defaults/${id}`, secret, {
        workspaceId: "ws-1", userId: USER, expectedVersion: 0, expectedDirectoryVersion: 1, directoryGid: gidOf("grp_founders"), reason: "default_write:k:1", ...body,
      });
    const tombstone = (id: string, body: Record<string, unknown> = {}) =>
      internal("POST", `/sessions/internal/v1/session-access/${id}/tombstone`, RECOVERY, { workspaceId: "ws-1", expectedVersion: 0, reason: "revoke:k:1", ...body });
    const read = (id: string, token: string) => h.call("GET", `/sessions/v1/sessions/${id}/summary`, token);
    return { ...h, pol, internal, upload, gidOf, narrow, applyDefault, tombstone, read };
  };

  it("serves the writers only on the internal listener, with each principal's own secret", async () => {
    const t = await setup();
    await t.upload("s-w1");
    const path = "/sessions/internal/v1/session-access/s-w1?workspace=ws-1";
    expect((await t.internal("GET", path, RECOVERY)).status).toBe(200);
    expect((await t.internal("GET", path, RECOVERY_OLD)).status).toBe(200);
    // No marker: the main listener, or a public host, never reaches them.
    expect((await t.internal("GET", path, RECOVERY, undefined, {})).body).toMatchObject({ error: { code: "relaygate_route_not_proxied" } });
    expect((await t.internal("GET", path, RECOVERY, undefined, { "x-relaygate-internal-listener": "1", "x-relaygate-host-mounted": "1" })).status).toBe(404);
    // Wrong secrets, including the other writer's and the internal secret.
    for (const secret of [undefined, "nope", DEFAULTS, SECRET]) expect((await t.internal("GET", path, secret)).status).toBe(401);
    expect((await t.internal("GET", "/sessions/internal/v1/session-defaults/s-w1?workspace=ws-1", RECOVERY)).status).toBe(401);
    // The secret is not a principal anywhere else.
    expect((await t.call("GET", "/sessions/v1/sessions/s-w1/summary", RECOVERY)).status).toBe(401);
    // Unset secrets: 404, not "missing".
    const off = await setup({ secrets: {} });
    await off.upload("s-w1");
    expect((await off.internal("GET", path, RECOVERY)).body).toMatchObject({ error: { code: "relaygate_route_not_proxied" } });
    // Through the real listener wrappers: the main listener strips a forged marker; the internal one sets it.
    const main = stripInternalListener(t.app.fetch);
    const forged = await main(new Request(`http://gate.test${path}`, { headers: { authorization: `Bearer ${RECOVERY}`, "x-relaygate-internal-listener": "1" } }));
    expect(forged.status).toBe(404);
    const root = sessionsAtRoot(t.app.fetch);
    const ok = await root(new Request("http://gate.test/internal/v1/session-access/s-w1?workspace=ws-1", { headers: { authorization: `Bearer ${RECOVERY}` } }));
    expect(ok.status).toBe(200);
    // The service agents have no inbox and their names are reserved.
    expect(t.store.agentByName("svc:session-recovery")).toMatchObject({ keyId: "service", gid: 999_999 });
    expect(agentInbox("inbox:svc:session-recovery", t.store, t.pol)).toBeUndefined();
    expect(() => parsePolicy({ groups: [{ gid: 999_999, name: "x" }], enrollmentKeys: [] })).toThrow(/reserved for relaygate service/);
    expect(() => parsePolicy({ groups: [{ gid: 11, name: "x" }], enrollmentKeys: [{ id: "service", gid: 11, sha256: sha256(KEY) }] })).toThrow(/reserved/);
  });

  it("narrows only to a subset, fences an equal policy, and never binds", async () => {
    const team = (t: Awaited<ReturnType<typeof setup>>) => t.gidOf("grp_founders");
    const t = await setup();
    await t.upload("s-n1");
    const owner = t.store.session("s-n1")!.owner;
    // A live row with a team read, a person grant, and a group write bit.
    expect(t.store.putSessionAccess({ sessionId: "s-n1", gid: 11, mode: "620", acl: [{ gid: team(t), perm: "rw" }], users: [{ userId: "usr_bob", perm: "r" }], label: null, reset: false, private: false, updatedBy: owner }, 0, "seed", { workspaceId: "ws-1", expectedVersion: 1, attested: true }).updated).toBe(true);
    for (const body of [
      { acl: [{ gid: team(t), perm: "rw" }, { gid: t.gidOf("grp_other"), perm: "r" }] },
      { users: [{ userId: "usr_bob", perm: "rw" }] },
      { users: [{ userId: "usr_bob", perm: "r" }, { userId: "usr_carol", perm: "r" }] },
      { mode: "640" },
      { mode: "420" },
    ]) {
      const res = await t.narrow("s-n1", { expectedVersion: 1, ...body });
      expect(res.status, JSON.stringify(body)).toBe(403);
      expect(res.body).toMatchObject({ detail: "not_a_subset" });
    }
    expect((await t.narrow("s-n1", { expectedVersion: 1, gid: 22 })).status).toBe(400);
    expect((await t.narrow("s-n1", { expectedVersion: 1, label: "x" })).status).toBe(400);
    expect((await t.narrow("s-n1", { expectedVersion: 1, fence: true, mode: "600" })).status).toBe(400);
    // Lower rw to r: allowed with no directory version, even after the lease ends.
    const lowered = await t.narrow("s-n1", { expectedVersion: 1, acl: [{ gid: team(t), perm: "r" }] });
    expect(lowered.status).toBe(200);
    expect(lowered.body.access).toMatchObject({ mode: "620", acl: [{ gid: team(t), perm: "r" }], version: 2 });
    // Equal policy in another order: a fence, version + 1.
    const same = await t.narrow("s-n1", { expectedVersion: 2, acl: [{ gid: team(t), perm: "r" }], users: [{ userId: "usr_bob", perm: "r" }] });
    expect(same.body).toMatchObject({ fence: true, access: { version: 3 } });
    // Revoke: group and other cleared, nothing shared. Bob loses the read.
    expect((await t.read("s-n1", "sh_at_bob")).status).toBe(200);
    const revoked = await t.narrow("s-n1", { expectedVersion: 3, mode: "600", acl: [], users: [] });
    expect(revoked.status).toBe(200);
    expect((await t.read("s-n1", "sh_at_bob")).status).toBe(404);
    expect(t.store.sessionWorkspace("s-n1")).toBe("ws-1");
    const stale = await t.narrow("s-n1", { expectedVersion: 1, fence: true });
    expect(stale.status).toBe(409);
    expect(stale.body).toMatchObject({ currentVersion: 4 });
    const history = await t.internal("GET", "/sessions/internal/v1/session-access/s-n1/history?workspace=ws-1", RECOVERY);
    expect(history.body.rows.map((r: { actor_name: string }) => r.actor_name).slice(1)).toEqual(["svc:session-recovery", "svc:session-recovery", "svc:session-recovery"]);
    expect(history.body.rows.at(-1)).toMatchObject({ version: 4, reason: "recovery:k:1" });
  });

  it("writes a private marker for a revoke or fence on an untouched session, and scopes by workspace", async () => {
    const t = await setup({ defaults: [{ gid: 11, mode: "640" }] });
    await t.upload("s-n2");
    expect((await t.read("s-n2", "sh_at_bob")).status).toBe(200);
    const revoked = await t.narrow("s-n2", { expectedVersion: 0, mode: "600" });
    expect(revoked.status).toBe(200);
    expect(t.store.sessionAccess("s-n2")).toMatchObject({ reset: true, private: true, version: 1 });
    expect((await t.read("s-n2", "sh_at_bob")).status).toBe(404);
    expect(t.store.sessionWorkspace("s-n2")).toBeUndefined();
    // A delayed default at version 0 now conflicts.
    expect((await t.applyDefault("s-n2")).status).toBe(409);
    // Workspace scope.
    const owner = t.store.session("s-n2")!.owner;
    expect((await t.narrow("s-none", { expectedVersion: 0, fence: true })).body).toMatchObject({ detail: "missing" });
    expect((await t.narrow("s-n2", { workspaceId: "ws-2", expectedVersion: 1, fence: true })).body).toMatchObject({ detail: "other_workspace" });
    expect(t.store.claimSessions(["s-two"], owner, 11, { workspace: "ws-1", scoped: true }).claimed).toBe(true);
    expect(t.store.claimSessions(["s-two"], owner, 11, { workspace: "ws-2", scoped: true }).claimed).toBe(true);
    const unscoped = await t.narrow("s-two", { expectedVersion: 0, fence: true });
    expect(unscoped.status).toBe(409);
    expect(unscoped.body).toMatchObject({ detail: "unscoped" });
    expect(t.store.sessionAccess("s-two")).toBeUndefined();
  });

  it("applies one default at version 0, for the uploader's own group, and binds the session", async () => {
    const t = await setup();
    await t.upload("s-d1");
    expect((await t.read("s-d1", "sh_at_bob")).status).toBe(404);
    // Bad shapes and gids.
    expect((await t.applyDefault("s-d1", { mode: "640" })).status).toBe(400);
    expect((await t.applyDefault("s-d1", { directoryGid: 44 })).body).toMatchObject({ detail: "not_a_directory_group" });
    expect((await t.applyDefault("s-d1", { userId: "usr_bob" })).body).toMatchObject({ detail: "not_uploader" });
    expect((await t.applyDefault("s-d1", { directoryGid: t.gidOf("grp_other") })).body).toMatchObject({ detail: "not_member" });
    expect((await t.applyDefault("s-d1", { expectedDirectoryVersion: 9 })).body).toMatchObject({ detail: "directory_stale" });
    expect((await t.applyDefault("s-d1", { expectedVersion: 1 })).body).toMatchObject({ currentVersion: 0 });
    expect((await t.applyDefault("s-d1", {}, RECOVERY)).status).toBe(401);
    expect(t.store.sessionAccess("s-d1")).toBeUndefined();
    const applied = await t.applyDefault("s-d1");
    expect(applied.status).toBe(200);
    expect(applied.body.access).toMatchObject({ mode: "600", acl: [{ gid: t.gidOf("grp_founders"), perm: "r" }], users: [], version: 1 });
    expect(t.store.sessionWorkspace("s-d1")).toBe("ws-1");
    expect((await t.read("s-d1", "sh_at_bob")).status).toBe(200);
    // Once only.
    const again = await t.applyDefault("s-d1");
    expect(again.status).toBe(409);
    expect(again.body).toMatchObject({ currentVersion: 1 });
    const history = t.store.sessionAccessAudit("s-d1", 0, 10);
    expect(history).toHaveLength(1);
    expect(history[0]).toMatchObject({ actor_name: "svc:session-defaults", reason: "default_write:k:1", version: 1 });
  });

  it("applies a default to several of the uploader's groups at once, or to none", async () => {
    const t = await setup();
    const groups = [{ groupId: "grp_founders", state: "active" as const }, { groupId: "grp_other", state: "active" as const }, { groupId: "grp_design", state: "active" as const }, { groupId: "grp_old", state: "tombstoned" as const }];
    expect(t.store.applyDirectory(snapshot(2, [
      { userId: USER, state: "active", groupRefs: ["grp_founders", "grp_design"] },
      { userId: "usr_bob", state: "active", groupRefs: ["grp_design"] },
    ], groups))).toEqual({ outcome: "applied" });
    expect(t.store.applyDirectory({ ...snapshot(1, [{ userId: USER, state: "active", groupRefs: ["grp_far"] }], [{ groupId: "grp_far", state: "active" }]), workspaceId: "ws-2" })).toEqual({ outcome: "applied" });
    const far = t.store.directoryView("ws-2").groups[0]!.gid;
    const [founders, design] = [t.gidOf("grp_founders"), t.gidOf("grp_design")];
    const apply = (id: string, directoryGids: unknown, extra: Record<string, unknown> = {}) =>
      t.applyDefault(id, { directoryGid: undefined, directoryGids, expectedDirectoryVersion: 2, ...extra });
    await t.upload("s-m1");
    // One bad group refuses them all: not a member, another workspace's, retired, or a policy gid.
    expect((await apply("s-m1", [founders, t.gidOf("grp_other")])).body).toMatchObject({ detail: "not_member" });
    for (const gid of [far, t.gidOf("grp_old"), 44]) {
      expect((await apply("s-m1", [founders, gid])).body, String(gid)).toMatchObject({ detail: "not_a_directory_group" });
    }
    for (const gids of [[], [founders, founders], Array.from({ length: 65 }, (_, i) => 1_000_000 + i)]) {
      expect((await apply("s-m1", gids)).status).toBe(400);
    }
    expect((await apply("s-m1", [founders], { directoryGid: founders })).status).toBe(400);
    expect((await apply("s-m1", undefined)).status).toBe(400);
    expect((await apply("s-m1", [founders, design], { expectedDirectoryVersion: 1 })).body).toMatchObject({ detail: "directory_stale" });
    expect(t.store.sessionAccess("s-m1")).toBeUndefined();
    expect((await t.read("s-m1", "sh_at_bob")).status).toBe(404);
    const applied = await apply("s-m1", [founders, design]);
    expect(applied.status).toBe(200);
    expect(applied.body.access).toMatchObject({ mode: "600", acl: [{ gid: founders, perm: "r" }, { gid: design, perm: "r" }], users: [], version: 1 });
    expect((await t.read("s-m1", "sh_at_bob")).status).toBe(200);
    expect(t.store.sessionAccessAudit("s-m1", 0, 10)).toHaveLength(1);
    // Never over a person's later choice, or an earlier one.
    const priv = { mode: "600", acl: [], users: [], workspaceId: "ws-1", expectedDirectoryVersion: 2 };
    expect((await t.call("PATCH", "/sessions/v1/sessions/s-m1/access", "sh_at_alice", { ...priv, expectedVersion: 1 }, { authorization: "Bearer sh_at_alice" })).status).toBe(200);
    expect((await apply("s-m1", [founders, design])).body).toMatchObject({ currentVersion: 2 });
    expect((await t.read("s-m1", "sh_at_bob")).status).toBe(404);
    await t.upload("s-m2");
    expect((await t.call("PATCH", "/sessions/v1/sessions/s-m2/access", "sh_at_alice", { fence: true, expectedVersion: 0, workspaceId: "ws-1", reason: "manual private" }, { authorization: "Bearer sh_at_alice" })).status).toBe(200);
    expect((await apply("s-m2", [founders, design])).body).toMatchObject({ currentVersion: 1 });
  });

  it("refuses a default after a fence, on an override, or past the lease", async () => {
    const t = await setup();
    await t.upload("s-d2");
    const fenced = await t.call("PATCH", "/sessions/v1/sessions/s-d2/access", "sh_at_alice",
      { fence: true, expectedVersion: 0, workspaceId: "ws-1", reason: "manual private" }, { authorization: "Bearer sh_at_alice" });
    expect(fenced.status).toBe(200);
    expect((await t.applyDefault("s-d2")).body).toMatchObject({ currentVersion: 1 });
    await t.upload("s-d3");
    t.pol.sessionOverrides.push({ id: "s-d3", mode: "000" } as never);
    expect((await t.applyDefault("s-d3")).body).toMatchObject({ detail: "override" });
    t.pol.sessionOverrides.pop();
    expect(t.store.applyDirectory({ ...snapshot(2, [{ userId: USER, state: "active", groupRefs: ["grp_founders"] }], [{ groupId: "grp_founders", state: "active" }, { groupId: "grp_other", state: "active" }]), validUntil: new Date(Date.now() - 1000).toISOString() })).toMatchObject({ outcome: "applied" });
    expect((await t.applyDefault("s-d3", { expectedDirectoryVersion: 2 })).body).toMatchObject({ detail: "directory_expired" });
    expect((await t.applyDefault("s-none")).body).toMatchObject({ detail: "missing" });
  });

  // The designed race (docs/design/session-access-defaults-writer.md, "Checks, in one transaction"): a default at
  // version 0 and the uploader's own write at version 0 on the same session, sent together. The store is one
  // synchronous SQLite connection, so the requests interleave only at their awaits; random jitter before each lets
  // either reach its transaction first. Run with RELAYGATE_RACE_ITERATIONS=50 for a longer soak.
  const RACES = Number(process.env.RELAYGATE_RACE_ITERATIONS ?? 20);
  const backends = [
    { backend: "in-memory SQLite", file: false },
    { backend: "file-backed SQLite (WAL)", file: true },
  ];
  const manualWrites = [
    // A fence on a private session: a private marker at version 1.
    { manual: "fence", defaults: [{ gid: 11, mode: "600" }], body: { fence: true, expectedVersion: 0, workspaceId: "ws-1", reason: "manual private" } },
    // An explicit private choice on a session whose defaults share with the group.
    { manual: "private write", defaults: [{ gid: 11, mode: "640" }], body: { mode: "600", acl: [], users: [], expectedVersion: 0, workspaceId: "ws-1", expectedDirectoryVersion: 1 } },
  ] as const;
  const jitter = async () => {
    const pick = Math.floor(Math.random() * 4);
    if (pick === 1) await Promise.resolve();
    if (pick === 2) await new Promise((resolve) => setImmediate(resolve));
    if (pick === 3) await new Promise((resolve) => setTimeout(resolve, Math.random() * 2));
  };
  for (const { backend, file } of backends) {
    for (const { manual, defaults, body } of manualWrites) {
      it(`races a default at version 0 against the uploader's ${manual} (${backend}): one lands, never wider than the person's`, async () => {
        const dir = file ? mkdtempSync(join(tmpdir(), "relaygate-race-")) : undefined;
        try {
          const t = await setup({ defaults: [...defaults], dbPath: dir ? join(dir, "gate.db") : undefined });
          const person = { authorization: "Bearer sh_at_alice" };
          const patch = (id: string, b: Record<string, unknown>) => t.call("PATCH", `/sessions/v1/sessions/${id}/access`, "sh_at_alice", b, person);
          const founders = t.gidOf("grp_founders");
          const wins = { default: 0, manual: 0 };
          for (let i = 0; i < RACES; i++) {
            const id = `s-race-${i}`;
            await t.upload(id);
            // Every tenth race gives one side a head start, so both orders are always covered; the rest are random.
            const lead = i % 10 === 0 ? "default" : i % 10 === 5 ? "manual" : undefined;
            const start = (side: "default" | "manual") =>
              lead === undefined ? jitter() : lead === side ? Promise.resolve() : new Promise((resolve) => setTimeout(resolve, 5));
            const [def, mine] = await Promise.all([
              (async () => { await start("default"); return t.applyDefault(id); })(),
              (async () => { await start("manual"); return patch(id, body); })(),
            ]);
            if (lead !== undefined) expect(lead === "default" ? def.status : mine.status, `iteration ${i}`).toBe(200);
            // Exactly one write lands, and the other is told the version that beat it.
            expect([def.status, mine.status].sort(), `iteration ${i}`).toEqual([200, 409]);
            const loser = def.status === 409 ? def : mine;
            expect(loser.body, `iteration ${i}`).toMatchObject({ currentVersion: 1 });
            // The version bumps exactly once, with one history row, by the winner.
            expect(t.store.sessionAccess(id)?.version).toBe(1);
            const history = t.store.sessionAccessAudit(id, 0, 10);
            expect(history).toHaveLength(1);
            const owner = String(history[0]!.actor_name);
            if (mine.status === 200) {
              wins.manual++;
              expect(owner).toMatch(/^ctl:/);
            } else {
              wins.default++;
              expect(owner).toBe("svc:session-defaults");
              // The person retries at the version they were told: a private write over the default, version 2.
              const retry = await patch(id, { mode: "600", acl: [], users: [], expectedVersion: 1, workspaceId: "ws-1", expectedDirectoryVersion: 1 });
              expect(retry.status, `iteration ${i}`).toBe(200);
              expect(t.store.sessionAccess(id)?.version).toBe(2);
              expect(t.store.sessionAccessAudit(id, 0, 10)).toHaveLength(2);
              // And a delayed default stays refused.
              expect((await t.applyDefault(id)).status).toBe(409);
            }
            // Never wider than the person's choice: owner only, no group bit, no directory or person grant.
            const effective = resolveSession(id, t.store.session(id)!, t.pol, t.store.sessionAccess(id));
            expect(effective, `iteration ${i}`).toMatchObject({ mode: "600", acl: [], users: [] });
            expect(effective.acl?.some((entry) => entry.gid === founders)).toBe(false);
            expect((await t.read(id, "sh_at_bob")).status, `iteration ${i}`).toBe(404);
          }
          expect(wins.default + wins.manual).toBe(RACES);
          // Both orders were exercised.
          if (RACES > 5) expect(Math.min(wins.default, wins.manual), JSON.stringify(wins)).toBeGreaterThan(0);
          t.store.close();
        } finally {
          if (dir) rmSync(dir, { recursive: true, force: true });
        }
      });
    }
  }

  it("tombstones an erased session relaygate has not seen, so a later upload starts private and refuses the default", async () => {
    const t = await setup({ defaults: [{ gid: 11, mode: "640" }] });
    // Erase before first admission.
    const first = await t.tombstone("s-e1");
    expect(first.body).toEqual({ tombstone: true, version: 1 });
    expect((await t.tombstone("s-e1")).body).toMatchObject({ currentVersion: 1 });
    expect((await t.tombstone("s-e1", { expectedVersion: 1 })).body).toEqual({ tombstone: true, version: 2 });
    expect((await t.internal("GET", "/sessions/internal/v1/session-access/s-e1?workspace=ws-1", RECOVERY)).body).toEqual({ tombstone: true, version: 2 });
    expect((await t.internal("GET", "/sessions/internal/v1/session-access/s-e1?workspace=ws-2", RECOVERY)).body).toMatchObject({ detail: "missing" });
    // Another workspace keeps its own tombstone.
    expect((await t.tombstone("s-e1", { workspaceId: "ws-2" })).body).toEqual({ tombstone: true, version: 1 });
    // Before the upload, the defaults writer sees no session.
    expect((await t.applyDefault("s-e1")).body).toMatchObject({ detail: "missing" });
    // The upload, then a delayed default and a delayed administrator write at version 0.
    await t.upload("s-e1");
    expect(t.store.sessionAccess("s-e1")).toMatchObject({ reset: true, private: true, version: 3 });
    expect((await t.read("s-e1", "sh_at_bob")).status).toBe(404);
    expect((await t.applyDefault("s-e1")).body).toMatchObject({ detail: "tombstoned" });
    const admin = t.store.issueToken(t.store.createAgent("pit-admin", 22, "local", undefined).id);
    expect((await t.call("PATCH", "/sessions/v1/sessions/s-e1/access", admin, { mode: "660", expectedVersion: 0 })).status).toBe(409);
    // Each workspace's history shows only its own tombstone rows, so their versions never repeat there.
    const ws1 = (await t.internal("GET", "/sessions/internal/v1/session-access/s-e1/history?workspace=ws-1", RECOVERY)).body.rows as Array<{ version: number; after: { tombstone?: boolean; workspaceId?: string } }>;
    expect(ws1.map((r) => r.version)).toEqual([1, 2, 3]);
    expect(ws1.every((r) => !r.after.tombstone || r.after.workspaceId === "ws-1")).toBe(true);
    // Paging one row at a time never stalls on another workspace's tombstone.
    const paged: number[] = [];
    for (let after = 0; ;) {
      const page = (await t.internal("GET", `/sessions/internal/v1/session-access/s-e1/history?workspace=ws-1&limit=1&after=${after}`, RECOVERY)).body.rows as Array<{ seq: number; version: number }>;
      if (page.length === 0) break;
      paged.push(page[0]!.version);
      after = page[0]!.seq;
    }
    expect(paged).toEqual([1, 2, 3]);
    // A tombstone for a session relaygate has answers with its scope.
    await t.upload("s-e2");
    expect((await t.tombstone("s-e2")).body).toMatchObject({ detail: "exists", scope: "in_workspace" });
    expect((await t.tombstone("s-e2", { workspaceId: "ws-2" })).body).toMatchObject({ detail: "exists", scope: "other_workspace" });
  });

  it("keeps a session's access row and version when its content is erased upstream and the id comes back", async () => {
    const t = await setup();
    await t.upload("s-e3");
    expect((await t.narrow("s-e3", { expectedVersion: 0, mode: "600" })).status).toBe(200);
    // Erasure runs upstream and never through relaygate; a re-upload of the id keeps the row.
    await t.upload("s-e3");
    expect(t.store.sessionAccess("s-e3")?.version).toBe(1);
    expect((await t.applyDefault("s-e3")).status).toBe(409);
  });

  it("covers the writers' remaining edges", async () => {
    const t = await setup({ defaults: [{ gid: 11, mode: "400" }] });
    // Owner digit 4: the default is mode 400.
    await t.upload("s-x1");
    expect((await t.applyDefault("s-x1")).body.access).toMatchObject({ mode: "400", version: 1 });
    // The uploader's launched agent owns the session: still the uploader.
    const launched = t.store.createAgent("alice-agent-x", 11, `launch:${USER}`, undefined);
    expect(t.store.claimSessions(["s-x2"], launched.id, 11, { workspace: "ws-1", scoped: true }).claimed).toBe(true);
    expect((await t.applyDefault("s-x2")).status).toBe(200);
    // A key-enrolled agent's session has no Control uploader.
    const keyed = t.store.createAgent("keyed", 11, "local", undefined);
    expect(t.store.claimSessions(["s-x3"], keyed.id, 11, { workspace: "ws-1", scoped: true }).claimed).toBe(true);
    expect((await t.applyDefault("s-x3")).body).toMatchObject({ detail: "not_uploader" });
    // A retired directory gid and another workspace's gid are not default targets.
    await t.upload("s-x4");
    expect(t.store.applyDirectory(snapshot(2, [
      { userId: USER, state: "active", groupRefs: ["grp_founders"] },
    ], [{ groupId: "grp_founders", state: "active" }, { groupId: "grp_other", state: "tombstoned" }]))).toMatchObject({ outcome: "applied" });
    expect((await t.applyDefault("s-x4", { directoryGid: t.gidOf("grp_other"), expectedDirectoryVersion: 2 })).body).toMatchObject({ detail: "not_a_directory_group" });
    // A non-zero expectedVersion on an untouched session conflicts at 0; on a written one it is refused, not applied.
    expect((await t.applyDefault("s-x4", { expectedVersion: 1, expectedDirectoryVersion: 2 })).body).toMatchObject({ currentVersion: 0 });
    expect((await t.applyDefault("s-x1", { expectedVersion: 1, expectedDirectoryVersion: 2 })).body).toMatchObject({ detail: "not_untouched" });
    // Recovery may lower a retired directory gid but never raise it, and keeps an entry whose policy gid left the policy.
    const owner = t.store.session("s-x4")!.owner;
    const retired = t.gidOf("grp_other");
    const seeded = t.store.serviceWriteSessionAccess("s-x4", "ws-1", 0, "seed", () => ({ access: { sessionId: "s-x4", gid: 11, mode: "400", acl: [{ gid: retired, perm: "rw" }, { gid: 77, perm: "r" }], users: [], label: null, reset: false, private: false, updatedBy: owner }, fence: false }));
    expect(seeded.outcome).toBe("written");
    expect((await t.narrow("s-x4", { expectedVersion: 1, acl: [{ gid: retired, perm: "rw" }, { gid: 77, perm: "rw" }] })).status).toBe(403);
    const lowered = await t.narrow("s-x4", { expectedVersion: 1, acl: [{ gid: retired, perm: "r" }, { gid: 77, perm: "r" }] });
    expect(lowered.status).toBe(200);
    expect(lowered.body.access.acl).toEqual(expect.arrayContaining([{ gid: retired, perm: "r" }, { gid: 77, perm: "r" }]));
    // A session bound to another workspace.
    t.store.claimSessions(["s-x5"], owner, 11, { workspace: "ws-2", scoped: true });
    expect((await t.narrow("s-x5", { expectedVersion: 0, fence: true })).body).toMatchObject({ detail: "other_workspace" });
    // A legacy session with no claim is unscoped.
    t.store.claimSessions(["s-x6"], owner, 11, {});
    expect((await t.narrow("s-x6", { expectedVersion: 0, fence: true })).body).toMatchObject({ detail: "unscoped" });
    // Restart reuses the service agent; a svc: registration and a service enrollment key are refused.
    const agent = t.store.agentByName("svc:session-recovery")!;
    expect(t.store.ensureServiceAgent("svc:session-recovery", 999_999).id).toBe(agent.id);
    const register = await t.app.request("/v1/register", { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${KEY}` }, body: JSON.stringify({ name: "svc:sneaky" }) });
    expect(register.status).toBe(400);
  });

  it("revokes an untouched session to a private marker that a later widening can't reopen", async () => {
    const t = await setup({ defaults: [{ gid: 11, mode: "600" }] });
    await t.upload("s-y1");
    const revoked = await t.narrow("s-y1", { expectedVersion: 0, mode: "600", acl: [], users: [] });
    expect(revoked.body).toMatchObject({ fence: true, access: { version: 1 } });
    expect(t.store.sessionAccess("s-y1")).toMatchObject({ private: true });
    t.pol.sessionDefaults.splice(0, 1, { gid: 11, mode: "660" } as never);
    expect((await t.read("s-y1", "sh_at_bob")).status).toBe(404);
    // A policy reload between the recovery read and the write: the write is checked against the policy in force.
    await t.upload("s-y2");
    const card = await t.internal("GET", "/sessions/internal/v1/session-access/s-y2?workspace=ws-1", RECOVERY);
    expect(card.body).toMatchObject({ access: { mode: "660" }, features: ["fence"] });
    t.pol.sessionDefaults.splice(0, 1, { gid: 11, mode: "600" } as never);
    expect((await t.narrow("s-y2", { expectedVersion: 0, mode: "640" })).body).toMatchObject({ detail: "not_a_subset" });
  });

  it("passes a POST through both listener wrappers and strips a forged marker behind routeSessionsHosts", async () => {
    const t = await setup();
    await t.upload("s-z1");
    const body = JSON.stringify({ workspaceId: "ws-1", expectedVersion: 0, reason: "r", fence: true });
    const headers = { authorization: `Bearer ${RECOVERY}`, "content-type": "application/json", "x-relaygate-internal-listener": "1" };
    const main = stripInternalListener(routeSessionsHosts(t.app.fetch, ["sessions.example.test"]));
    for (const url of ["http://gate.test/sessions/internal/v1/session-access/s-z1/narrow", "http://sessions.example.test/internal/v1/session-access/s-z1/narrow"]) {
      const res = await main(new Request(url, { method: "POST", headers, body }));
      expect(res.status, url).toBe(404);
    }
    const root = sessionsAtRoot(t.app.fetch);
    const ok = await root(new Request("http://gate.test/internal/v1/session-access/s-z1/narrow", { method: "POST", headers, body }));
    expect(ok.status).toBe(200);
    expect(t.store.sessionAccess("s-z1")?.version).toBe(1);
    // The previous secret stops working once it is removed.
    const rotated = await setup({ secrets: { recovery: [RECOVERY] } });
    await rotated.upload("s-z2");
    expect((await rotated.internal("GET", "/sessions/internal/v1/session-access/s-z2?workspace=ws-1", RECOVERY_OLD)).status).toBe(401);
    // The recovery secret is not a principal on the public PATCH.
    expect((await t.call("PATCH", "/sessions/v1/sessions/s-z1/access", RECOVERY, { mode: "600", expectedVersion: 1 })).status).toBe(401);
  });

  it("validates writer secrets at startup", () => {
    const strong = "w".repeat(40);
    expect(writerSecretsFrom({ RELAYGATE_SESSION_RECOVERY_SECRET: strong, SESSIONS_PORT: "8081" })).toMatchObject({ errors: [], warnings: [], secrets: { recovery: [strong], defaults: [] } });
    expect(writerSecretsFrom({ RELAYGATE_SESSION_RECOVERY_SECRET: "short" }).errors[0]).toMatch(/at least 32/);
    for (const other of ["SESSIONS_INTERNAL_SECRET", "RELAYGATE_ADMIN_TOKEN", "RELAYCAST_WORKSPACE_KEY", "RELAYGATE_UPSTREAM_ASSERTION_KEY", "RELAYCONTROL_POLICY_SECRET"]) {
      expect(writerSecretsFrom({ RELAYGATE_SESSION_RECOVERY_SECRET: strong, [other]: strong }).errors.join(), other).toMatch(/every other relaygate secret/);
    }
    expect(writerSecretsFrom({ RELAYGATE_SESSION_RECOVERY_SECRET: strong, SESSIONS_CLAIM_CHECK_TOKEN: `a, ${strong}` }).errors.join()).toMatch(/every other/);
    expect(writerSecretsFrom({ RELAYGATE_SESSION_RECOVERY_SECRET: strong, RELAYGATE_SESSION_DEFAULTS_SECRET: strong }).errors.join()).toMatch(/other session access writer/);
    expect(writerSecretsFrom({ RELAYGATE_SESSION_DEFAULTS_SECRET_PREVIOUS: strong }).errors.join()).toMatch(/needs RELAYGATE_SESSION_DEFAULTS_SECRET/);
    expect(writerSecretsFrom({ RELAYGATE_SESSION_DEFAULTS_SECRET: strong }).warnings[0]).toMatch(/SESSIONS_PORT/);
  });

  it("keeps the history credential separate from both writer keys through rotation", () => {
    const history = "h".repeat(32);
    for (const writer of ["RELAYGATE_SESSION_RECOVERY_SECRET", "RELAYGATE_SESSION_DEFAULTS_SECRET"]) {
      const previous = writer + "_PREVIOUS";
      const env = { [writer]: "w".repeat(32), [previous]: "p".repeat(32), RELAYGATE_SHEPHERD_HISTORY_SECRET: history };
      expect(writerSecretsFrom(env).errors).toEqual([]);
      for (const key of [writer, previous]) {
        expect(writerSecretsFrom({ ...env, [key]: history }).errors).toEqual([
          key + " must differ from every other relaygate secret",
        ]);
      }
    }
  });

  it("refuses to open a database where an agent already takes a service principal's name", () => {
    const dir = mkdtempSync(join(tmpdir(), "relaygate-svc-"));
    const path = join(dir, "gate.db");
    const store = new Store(path);
    store.createAgent("svc:session-recovery", 11, "local", undefined);
    store.createAgent("svc:other-old", 11, "local", undefined);
    expect(() => new Store(path)).toThrow(/service principal's name/);
    rmSync(dir, { recursive: true, force: true });
  });
});
