import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { RuleClassifier } from "../src/classifier.js";
import { ControlAuth } from "../src/control.js";
import { parsePolicy } from "../src/policy.js";
import { routeSessionsHosts, sessionsAtRoot } from "../src/sessions.js";
import { sha256, Store } from "../src/store.js";
import { WORK_GROUPS_PATH as PATH, WORK_GROUPS_WORKSPACE as WS } from "../src/work-groups.js";
import { ASSERTION_PRIVATE_KEY, ASSERTION_PUBLIC_KEY } from "./assertion-fixture.js";
import { verifyUpstreamAssertion } from "../src/upstream-assertion.js";

const ref = (sessionId = "private") => ({ source: "synthetic", sessionId });
const evidence = (sessionId = "private") => ({
  session: ref(sessionId), eventId: "event", observedAt: "2000-01-01T00:00:00Z", kind: "declaration",
});
const page = () => ({
  contract: "session-intel-work-groups/1", workspace: WS, snapshotId: "snapshot", asOf: "2000-01-01T00:00:00Z",
  sourceCoverage: [{ source: "synthetic", status: "complete", through: "2000-01-01T00:00:00Z" }],
  groups: [{
    id: "topic", kind: "explicit", evidence: [evidence()], summary: "Shared task",
    outcome: { state: "unknown", reason: null, evidence: [] },
    decisions: [], ownerSessions: [ref()], state: "open", memberCount: 1,
    members: [{
      session: ref(), displayName: null, registrationRef: null, membershipEvidence: [evidence()],
      role: "owner", presence: null, lifecycle: "running", outcome: "unknown", humanDecision: "unknown",
    }], edges: [], pullRequests: [],
  }],
  nextCursor: "opaque-next",
});
const PAGE = " " + JSON.stringify(page()) + " ";
const MEMBERS = [
  { userId: "viewer", state: "active" as const, groupRefs: ["share"] },
  { userId: "operator", state: "active" as const, groupRefs: [] },
  { userId: "core", state: "active" as const, groupRefs: [] },
];
const MINT_SECRET = "test-mint-secret";
function harness(opts: { empty?: boolean; sourceEvidence?: boolean; uploadStatus?: number } = {}) {
  const store = new Store(":memory:");
  let policy = parsePolicy({
    enrollmentKeys: [],
    groups: [{ gid: 11, name: "core" }, { gid: 22, name: "private" }, { gid: 33, name: "operators" }],
    controlPrincipals: [
      { match: { orgIds: ["org"], kinds: ["read"], readerKinds: ["browser", "device", "mcp"], roles: ["admin"] }, gid: 33 },
      { match: { orgIds: ["org"], kinds: ["read"], readerKinds: ["browser", "device", "mcp"], roles: ["member"] }, gid: 11 },
      { match: { orgIds: ["org"], kinds: ["device"] }, gid: 33 },
    ],
    sessionAggregates: { gids: [33, 11] },
  });
  const owner = store.ensureControlAgent("owner", 22);
  const directory = (version: number, validUntil = Date.now() + 60_000, members = MEMBERS) => store.applyDirectory({
    workspaceId: WS, directoryVersion: version, validUntil: new Date(validUntil).toISOString(),
    groups: [{ groupId: "share", state: "active" }],
    members,
  });
  directory(1);
  const share = store.directoryGidsForUser("viewer")[0]!;
  const access = (id: string, restricted = false, workspace = WS, sourceEvidence = opts.sourceEvidence !== false) => {
    store.claimSessions([id], owner.id, 22);
    expect(store.putSessionAccess({
      sessionId: id, gid: 22, mode: "000", acl: [{ gid: share, perm: "r" }, ...(restricted ? [] : [{ gid: 33, perm: "r" as const }])],
      users: [], label: null, reset: false, updatedBy: owner.id,
    }, undefined, undefined, { workspaceId: workspace, expectedVersion: 1, attested: true }).updated).toBe(true);
    if (sourceEvidence) store.rememberSessionSources(workspace, [{ sessionId: id, source: "synthetic" }]);
  };
  if (!opts.empty) access("private");
  const token = (kind: string | null = "browser", workspace: string | null = WS, role = "admin", userId = "operator") => {
    const value = `rth_at_read_${kind}_${workspace}_${role}_${userId}`;
    store.putControlReadToken({
      hash: sha256(value), refreshHash: null, sessionId: null, userId, orgId: "org",
      workspaceId: workspace, role, email: null, readerKind: kind, expiresAt: Date.now() + 60_000,
    });
    return value;
  };
  const calls: Request[] = [];
  const mintCalls: Request[] = [];
  const uploadCalls: Request[] = [];
  let respond: (request: Request) => Response | Promise<Response> = () =>
    new Response(PAGE, { headers: { "x-relayhistory-workspace-id": WS } });
  const control = new ControlAuth({
    introspectUrl: "http://control.test", introspectSecret: "test", audience: "history",
    fetch: (async () => Response.json({
      active: true, principal_type: "desktop-user", sub: "uploader", org: "org", workspace: WS,
      role: "admin", scopes: ["rth:sync", "rth:read"], exp: 4_102_444_800,
    })) as typeof fetch,
  }, store);
  const app = createApp({
    store, policy: () => policy, classifier: () => new RuleClassifier([]), control,
    sessions: {
      claimCheck: "off",
      uploadUrl: "http://upload.test", readUrl: "http://private.test", token: "must-never-be-used", internalSecret: MINT_SECRET,
      assertion: { kid: "test", key: ASSERTION_PRIVATE_KEY },
      fetch: (async (input: RequestInfo | URL, init?: RequestInit) => {
        const request = new Request(input, init);
        if (new URL(request.url).pathname === "/v1/delivery/batches") {
          uploadCalls.push(request.clone());
          return new Response("{}", { status: opts.uploadStatus ?? 200 });
        }
        if (new URL(request.url).pathname === "/internal/v1/session-read/sessions") {
          expect(request.headers.get("authorization")).toBe("Bearer " + MINT_SECRET);
          mintCalls.push(request.clone());
          const body = await request.json();
          expect(body).not.toHaveProperty("reader_kind");
          expect(body).not.toHaveProperty("role");
          return Response.json({
            ...body, sessionId: "mint-" + mintCalls.length, accessToken: "rth_at_read_minted_" + mintCalls.length,
            accessTokenExpiresAt: new Date(Date.now() + 60_000).toISOString(),
          });
        }
        calls.push(request);
        return respond(request);
      }) as typeof fetch,
    },
  });
  const root = sessionsAtRoot(app.fetch);
  const host = routeSessionsHosts(app.fetch, ["history.test"]);
  const call = (path = PATH, bearer = token(), method = "GET", mounted = false) =>
    (mounted ? host : root)(new Request(`http://history.test${path}`, { method, headers: { authorization: `Bearer ${bearer}` } }));
  const mint = async (kind: string | null = "browser", workspace = WS, userId = "operator", role = "admin") => {
    const response = await root(new Request("http://internal.test/internal/v1/session-read/sessions", {
      method: "POST", headers: { authorization: "Bearer " + MINT_SECRET, "content-type": "application/json" },
      body: JSON.stringify({ userId, orgId: "org", workspaceId: workspace, role, scopes: ["rth:read"], audience: "history",
        ...(kind === null ? {} : { reader_kind: kind }) }),
    }));
    expect(response.status).toBe(200);
    return (await response.json()).accessToken as string;
  };
  const upload = (sessionId: string, source: string) => root(new Request("http://internal.test/v1/delivery/batches", {
    method: "POST", headers: { authorization: "Bearer sh_at_upload", "content-type": "application/json" },
    body: JSON.stringify({ protocolVersion: 1, batch: { records: [{
      schema_version: 1, record_id: "record", kind: "session_event", operation: "upsert",
      session_id: sessionId, source, payload: { text: "accepted event" },
    }] } }),
  }));
  return { store, calls, call, token, mint, mintCalls, upload, uploadCalls, access, directory, share,
    policy: (change: Partial<typeof policy>) => { policy = parsePolicy({ ...policy, ...change }); },
    respond: (fn: typeof respond) => { respond = fn; },
  };
}

describe("source-qualified ownership evidence", () => {
  it("refuses a foreign source with the same readable local ID even when only that source appears", async () => {
    const h = harness();
    h.respond(() => new Response(PAGE.replaceAll("synthetic", "foreign-private-source"), {
      headers: { "x-relayhistory-workspace-id": WS },
    }));
    const response = await h.call();
    expect(response.status).toBe(403);
    expect(await response.text()).not.toContain("topic");
  });

  it("refuses legacy or foreign-workspace source evidence before Reader contact", async () => {
    const h = harness({ sourceEvidence: false });
    expect((await h.call()).status).toBe(403);
    h.store.rememberSessionSources("foreign", [{ sessionId: "private", source: "synthetic" }]);
    expect((await h.call()).status).toBe(403);
    expect(h.calls).toHaveLength(0);
  });

  it("records the exact source only after an accepted first native upload through Control", async () => {
    const h = harness();
    expect((await h.upload("uploaded", "synthetic")).status).toBe(200);
    expect(h.store.sessionSources(WS, "uploaded")).toEqual(["synthetic"]);
    h.access("uploaded", false, WS, false);
    const body = PAGE.replaceAll("private", "uploaded");
    h.respond(() => new Response(body, { headers: { "x-relayhistory-workspace-id": WS } }));
    expect((await h.call()).status).toBe(200);
    h.respond(() => new Response(body.replaceAll("synthetic", "foreign-private-source"), {
      headers: { "x-relayhistory-workspace-id": WS },
    }));
    expect((await h.call()).status).toBe(403);
  });

  it("does not let a later upload silently adopt a previously unowned same-ID source", async () => {
    const h = harness();
    expect((await h.upload("uploaded", "synthetic")).status).toBe(200);
    expect((await h.upload("uploaded", "foreign-private-source")).status).toBe(200);
    expect(h.store.sessionSources(WS, "uploaded")).toEqual(["synthetic"]);
  });

  it("does not record source proof when upstream refuses the native upload", async () => {
    const h = harness({ uploadStatus: 500 });
    expect((await h.upload("failed", "synthetic")).status).toBe(500);
    expect(h.store.sessionSources(WS, "failed")).toEqual([]);
  });
});

describe("work groups through Control", () => {
  it.each(["browser", "device", "mcp"])("requires workspace membership and gate access for a Control-minted %s reader", async (kind) => {
    const h = harness();
    const bearer = await h.mint(kind);
    // Operator is a live workspace member with zero group grants; membership and ACLs are distinct.
    expect(h.store.directoryGidsForUser("operator")).toEqual([]);
    for (const host of [false, true]) expect((await h.call(PATH, bearer, "GET", host)).status).toBe(200);
    expect(h.mintCalls).toHaveLength(1);
    h.calls.length = 0;
    h.policy({ sessionAggregates: { gids: [] } });
    expect((await h.call(PATH, bearer)).status).toBe(403);
    expect(h.calls).toHaveLength(0);
  });

  it.each([null, "Browser", "invalid"])("refuses a Control mint with missing/invalid reader kind %s", async (kind) => {
    const h = harness();
    expect((await h.call(PATH, await h.mint(kind))).status).toBe(403);
    expect(h.calls).toHaveLength(0);
  });

  it("refuses nonmembers and foreign-workspace Control mints before contacting the Reader", async () => {
    const h = harness();
    expect((await h.call(PATH, await h.mint("browser", WS, "nonmember"))).status).toBe(403);
    expect((await h.call(PATH, await h.mint("browser", "foreign"))).status).toBe(403);
    expect(h.calls).toHaveLength(0);
  });

  it("revokes a workspace member with a still-valid Control credential without Reader contact", async () => {
    const h = harness();
    const bearer = await h.mint();
    expect((await h.call(PATH, bearer)).status).toBe(200);
    h.directory(2, Date.now() + 60_000, MEMBERS.filter((m) => m.userId !== "operator"));
    h.calls.length = 0;
    expect((await h.call(PATH, bearer)).status).toBe(403);
    expect(h.calls).toHaveLength(0);
  });

  it("refuses expired workspace membership even when policy ACLs still grant access", async () => {
    const h = harness();
    const bearer = await h.mint();
    h.directory(2, Date.now() - 1);
    expect((await h.call(PATH, bearer)).status).toBe(403);
    expect(h.calls).toHaveLength(0);
  });

  it("drops a page if workspace membership is removed during a Control-authenticated read", async () => {
    const h = harness();
    const bearer = await h.mint();
    h.respond(() => {
      h.directory(2, Date.now() + 60_000, MEMBERS.filter((m) => m.userId !== "operator"));
      return new Response(PAGE, { headers: { "x-relayhistory-workspace-id": WS } });
    });
    expect((await h.call(PATH, bearer)).status).toBe(403);
    expect(h.calls).toHaveLength(1);
  });

  it("refuses private sessions to a Control-minted core reader; a shared private member can read", async () => {
    const h = harness();
    expect((await h.call(PATH, await h.mint("mcp", WS, "core", "member"))).status).toBe(403);
    expect(h.calls).toHaveLength(0);
    expect((await h.call(PATH, await h.mint("browser", WS, "viewer", "member"))).status).toBe(200);
  });
});

describe("workspace work-group aggregate", () => {
  it.each(["browser", "device", "mcp"])("serves %s Control read tokens on both mounts with a bound signed aggregate request", async (kind) => {
    const h = harness();
    for (const host of [false, true]) {
      const res = await h.call(PATH + "?limit=999&workspace=" + WS, h.token(kind), "GET", host);
      expect(res.status).toBe(200);
      expect(await res.text()).toBe(PAGE);
      expect(res.headers.get("cache-control")).toBe("private, no-store");
      const req = h.calls.at(-1)!;
      expect(req.url).toBe(`http://private.test${PATH}?workspace=${WS}`);
      expect(req.headers.get("authorization")).toBe("Bearer " + h.token(kind));
      expect(req.redirect).toBe("manual");
      expect(verifyUpstreamAssertion(req.headers.get("x-relaygate-assertion")!, new Map([["test", ASSERTION_PUBLIC_KEY]]), {
        method: "GET", path: PATH + "?workspace=" + WS, credential: "Bearer " + h.token(kind),
        audience: "session-read-api", access: "aggregate",
      }).access).toBe("aggregate");
    }
  });

  it.each([null, "Browser", "unknown"])("rejects missing/invalid reader kind %s without Reader contact", async (kind) => {
    const h = harness();
    expect((await h.call(PATH, h.token(kind))).status).toBe(403);
    expect(h.calls).toHaveLength(0);
  });

  it("refuses foreign/missing credentials and conflicting workspace queries without Reader contact", async () => {
    const h = harness();
    for (const workspace of ["other", null]) expect((await h.call(PATH, h.token("browser", workspace))).status).toBe(403);
    for (const query of ["workspace=other", `workspace=${WS}&workspace=${WS}`, "workspace=", "workspace=%FF"]) {
      expect((await h.call(PATH + "?" + query)).status).toBe(403);
    }
    expect((await h.call(PATH, "rth_at_read_unknown")).status).toBe(401);
    expect(h.calls).toHaveLength(0);
  });

  it("requires aggregate permission, every session's ACL, complete bindings, and no ceiling", async () => {
    const h = harness();
    // Core has aggregate permission but cannot read the private session.
    expect((await h.call(PATH, h.token("mcp", WS, "member", "core"))).status).toBe(403);
    h.policy({ sessionAggregates: { gids: [11] } });
    expect((await h.call()).status).toBe(403);
    h.policy({ sessionAggregates: { gids: [33] }, ceilings: [{ gid: 33, never: [11] }] });
    expect((await h.call()).status).toBe(403);
    h.policy({ ceilings: [] });
    h.access("private-member-only", true);
    expect((await h.call()).status).toBe(403);
    expect(h.calls).toHaveLength(0);

    const unbound = harness();
    unbound.store.claimSessions(["unbound"], unbound.store.ensureControlAgent("owner", 22).id, 22);
    expect((await unbound.call()).status).toBe(403);
    expect(unbound.calls).toHaveLength(0);
    // An empty local inventory does not prove complete access.
    const empty = harness({ empty: true });
    expect((await empty.call()).status).toBe(403);
    expect(empty.calls).toHaveLength(0);
  });

  it("honors private member directory shares and refuses expired leases, including expiry in flight", async () => {
    const h = harness();
    const viewer = h.token("browser", WS, "member", "viewer");
    expect((await h.call(PATH, viewer)).status).toBe(200);
    h.directory(2, Date.now() - 1);
    h.calls.length = 0;
    expect((await h.call(PATH, viewer)).status).toBe(403);
    expect(h.calls).toHaveLength(0);
    h.directory(3);
    h.respond(() => {
      h.directory(4, Date.now() - 1);
      return new Response(PAGE, { headers: { "x-relayhistory-workspace-id": WS } });
    });
    expect((await h.call(PATH, viewer)).status).toBe(403);
  });

  it("drops a page when the session ACL changes in flight", async () => {
    const h = harness();
    h.respond(() => {
      h.access("private", true);
      return new Response(PAGE, { headers: { "x-relayhistory-workspace-id": WS } });
    });
    expect((await h.call()).status).toBe(403);
  });

  it("preserves successful continuation and terminal pages byte for byte", async () => {
    const h = harness();
    const final = JSON.stringify({ ...page(), groups: [], nextCursor: null });
    h.respond((req) => {
      expect(new URL(req.url).searchParams.get("cursor")).toBe("opaque-next");
      return new Response(final, { headers: { "x-relayhistory-workspace-id": WS } });
    });
    const res = await h.call(PATH + "?cursor=opaque-next");
    expect(res.status).toBe(200);
    expect(await res.text()).toBe(final);
    expect(h.calls).toHaveLength(1);
  });

  it("refuses a session bound to a second workspace without Reader contact", async () => {
    const h = harness();
    h.store.applyDirectory({
      workspaceId: "other", directoryVersion: 1, validUntil: new Date(Date.now() + 60_000).toISOString(),
      groups: [{ groupId: "other-share", state: "active" }],
      members: [{ userId: "foreign", state: "active", groupRefs: ["other-share"] }],
    });
    const gid = h.store.directoryGidsForUser("foreign")[0]!;
    const owner = h.store.ensureControlAgent("foreign-owner", 22);
    h.store.claimSessions(["foreign-session"], owner.id, 22);
    expect(h.store.putSessionAccess({
      sessionId: "foreign-session", gid: 22, mode: "444", acl: [{ gid, perm: "r" }],
      users: [], label: null, reset: false, updatedBy: owner.id,
    }, undefined, undefined, { workspaceId: "other", expectedVersion: 1, attested: true }).updated).toBe(true);
    expect((await h.call()).status).toBe(403);
    expect(h.calls).toHaveLength(0);
  });

  it("maps expired continued cursors to stale_cursor without a retry", async () => {
    const h = harness();
    h.respond(() => new Response("gone", { status: 410 }));
    const res = await h.call(PATH + "?cursor=expired");
    expect(res.status).toBe(409);
    expect((await res.json()).error.code).toBe("stale_cursor");
    expect(h.calls).toHaveLength(1);
  });

  it("forwards opaque pagination only within the authenticated workspace; Reader rejects a foreign cursor", async () => {
    const h = harness();
    h.respond((req) => {
      expect(new URL(req.url).searchParams.get("workspace")).toBe(WS);
      return new Response('{"error":{"reason":"cursor_workspace_mismatch"}}', { status: 409 });
    });
    const res = await h.call(PATH + "?cursor=foreign%2Bhandle&workspace=" + WS);
    expect(res.status).toBe(409);
    expect((await res.json()).error.code).toBe("stale_cursor");
    expect(new URL(h.calls[0]!.url).searchParams.get("cursor")).toBe("foreign+handle");
    expect(h.calls).toHaveLength(1);
  });

  it.each(["cursor=", "cursor=a&cursor=b", "cursor=" + "a".repeat(2049)])("rejects malformed cursors without Reader contact", async (query) => {
    const h = harness();
    expect((await h.call(PATH + "?" + query)).status).toBe(409);
    expect(h.calls).toHaveLength(0);
  });

  it.each([["POST", PATH], ["HEAD", PATH], ["OPTIONS", PATH], ["DELETE", PATH],
    ["GET", PATH + "/extra"], ["GET", "/v1/session-intel/unknown"]])("denies %s %s without Reader contact", async (method, path) => {
    const h = harness();
    for (const mounted of [false, true]) expect((await h.call(path, h.token(), method, mounted)).status).toBeGreaterThanOrEqual(400);
    expect(h.calls).toHaveLength(0);
  });

  it.each([[501, 501], [404, 501], [403, 403], [401, 502], [500, 502], [302, 502], [409, 502], [410, 502]])("maps first-page Reader %i to %i without fallback", async (status, expected) => {
    const h = harness();
    h.respond(() => new Response('{"error":{"reason":"work_group_viewer_scope_unavailable"}}', { status }));
    const res = await h.call();
    expect(res.status).toBe(expected);
    if (status === 501) expect((await res.json()).error.reason).toBe("work_group_viewer_scope_unavailable");
    expect(h.calls).toHaveLength(1);
  });

  it.each(["missing", "other"])("fails closed on %s workspace attestation", async (workspace) => {
    const h = harness();
    h.respond(() => new Response(PAGE, { headers: workspace === "missing" ? {} : { "x-relayhistory-workspace-id": workspace } }));
    expect((await h.call()).status).toBe(502);
  });

  it.each(["not json", '{"contract":"other","groups":[],"nextCursor":null}', '{"contract":"session-intel-work-groups/1","groups":[]}'])("refuses malformed Reader pages", async (body) => {
    const h = harness();
    h.respond(() => new Response(body, { headers: { "x-relayhistory-workspace-id": WS } }));
    expect((await h.call()).status).toBe(502);
  });

  it.each([
    ["membership", (g: any) => { g.members[0].session = ref("unowned"); }],
    ["group evidence", (g: any) => { g.evidence = [evidence("unowned")]; }],
    ["owner", (g: any) => { g.ownerSessions = [ref("unowned")]; }],
    ["outcome", (g: any) => { g.outcome.evidence = [evidence("unowned")]; }],
    ["decision", (g: any) => { g.decisions = [{ id: "decision", owner: null, action: "review", status: "pending", resolution: null, evidence: [evidence("unowned")] }]; }],
    ["member evidence", (g: any) => { g.members[0].membershipEvidence = [evidence("unowned")]; }],
    ["presence", (g: any) => { g.members[0].presence = { observedAt: "2000-01-01T00:00:00Z", expiresAt: "2000-01-01T00:01:00Z", evidence: [evidence("unowned")] }; }],
    ["edge", (g: any) => { g.edges = [{ kind: "peer", from: ref(), to: ref("unowned"), evidence: [evidence()] }]; }],
    ["edge evidence", (g: any) => { g.edges = [{ kind: "peer", from: ref(), to: null, evidence: [evidence("unowned")] }]; }],
    ["PR relation", (g: any) => { g.pullRequests = [{ repository: "org/repo", number: 1, relations: [{ session: ref("unowned"), relation: "mention", evidence: [evidence()] }] }]; }],
    ["PR evidence", (g: any) => { g.pullRequests = [{ repository: "org/repo", number: 1, relations: [{ session: ref(), relation: "mention", evidence: [evidence("unowned")] }] }]; }],
  ])("drops the whole page for unowned input in %s", async (_name, mutate) => {
    const h = harness();
    const body = page();
    mutate(body.groups[0]);
    h.respond(() => new Response(JSON.stringify(body), { headers: { "x-relayhistory-workspace-id": WS } }));
    const response = await h.call();
    expect(response.status).toBe(403);
    const text = await response.text();
    expect(text).not.toContain("topic");
    expect(text).not.toContain("memberCount");
  });

  it.each([
    ["conflicting sources", (p: any) => { p.groups[0].evidence[0].session.source = "other"; }],
    ["workspace body", (p: any) => { p.workspace = "foreign"; }],
    ["hidden count", (p: any) => { p.groups[0].memberCount = 2; }],
    ["missing members", (p: any) => { delete p.groups[0].members; }],
    ["unknown derived field", (p: any) => { p.groups[0].unverifiedSummary = "secret"; }],
    ["duplicate member", (p: any) => { p.groups[0].members.push(p.groups[0].members[0]); p.groups[0].memberCount = 2; }],
  ])("fails closed for incomplete evidence: %s", async (_name, mutate) => {
    const h = harness();
    const body = page();
    mutate(body);
    h.respond(() => new Response(JSON.stringify(body), { headers: { "x-relayhistory-workspace-id": WS } }));
    expect((await h.call()).status).toBe(502);
  });

  it("handles transport errors and oversized bodies without fallback", async () => {
    const h = harness();
    h.respond(() => { throw new Error("offline"); });
    expect((await h.call()).status).toBe(502);
    h.respond(() => new Response("a".repeat(4 * 1024 * 1024 + 1), { headers: { "x-relayhistory-workspace-id": WS } }));
    expect((await h.call()).status).toBe(502);
    expect(h.calls).toHaveLength(2);
  });
});
