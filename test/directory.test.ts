import { Hono } from "hono";
import { describe, expect, it } from "vitest";
import { createApp, principalFor } from "../src/app.js";
import { RuleClassifier } from "../src/classifier.js";
import { ControlAuth } from "../src/control.js";
import { routeSessionsHosts, sessionsAtRoot } from "../src/sessions.js";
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
    sessionAccessAdmins: { gids: [22] },
    controlPrincipals: [{ match: { orgIds: ["org-1"] }, gid: 11 }],
  });
}

function snapshot(version: number, members: DirectorySnapshot["members"], groups: DirectorySnapshot["groups"] = [
  { groupId: "grp_founders", state: "active" },
]): DirectorySnapshot {
  return { workspaceId: "ws-1", directoryVersion: version, groups, members };
}

function harness() {
  const upstream = new Hono();
  upstream.post("/v1/sessions/:id/turns", (c) => c.json({ accepted: 1 }));
  upstream.get("/v1/sessions/:id/summary", (c) => c.json({ sessionId: c.req.param("id"), summary: "work" }));
  const fetchFn = (async (input: RequestInfo | URL, init?: RequestInit) => upstream.fetch(new Request(input, init))) as typeof fetch;
  const store = new Store(":memory:");
  const pol = policy();
  const control = new ControlAuth(
    {
      introspectUrl: "http://control.test/internal/v1/auth/introspect",
      introspectSecret: "introspect",
      audience: "https://history.example.test",
      fetch: (async (_input: RequestInfo | URL, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body)) as { token?: string };
        const active = body.token === "sh_at_alice";
        return new Response(JSON.stringify(active
          ? { active: true, principal_type: "desktop-user", sub: USER, email: "alice@example.test", org: "org-1", workspace: "ws-1", role: "member", scopes: ["rth:read"], exp: 4_102_444_800 }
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
    sessions: { uploadUrl: "http://ingest.test", readUrl: "http://read.test", token: "rth_st_service", internalSecret: SECRET, fetch: fetchFn },
  });
  const call = async (method: string, path: string, token: string, body?: unknown, headers: Record<string, string> = {}) => {
    const res = await app.request(path, {
      method,
      headers: { "content-type": "application/json", authorization: token ? `Bearer ${token}` : "", ...headers },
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
  return { store, app, call };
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
      mode: "000", acl: [{ gid, perm: "r" }], expectedVersion: 0, reason: "share session with workspace group",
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
      acl: [{ gid, perm: "r" }], expectedVersion: 1, reason: "retired group",
    })).status).toBe(400);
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
});
