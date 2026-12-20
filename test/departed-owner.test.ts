import { Hono } from "hono";
import { describe, expect, it } from "vitest";
import { createApp, sweepDepartedOwners } from "../src/app.js";
import { RuleClassifier } from "../src/classifier.js";
import { ControlAuth, ControlUnavailable } from "../src/control.js";
import { parsePolicy } from "../src/policy.js";
import { sha256, Store } from "../src/store.js";

const SECRET = "introspect-secret";
const credential = (sub: string, agent: string | null, extra: Record<string, unknown> = {}) => ({
  active: true, principal_type: "relay_launch", sub, org: "org-1", workspace: "ws-1", scopes: ["relay:agent:enrol"], agent_name: agent, ...extra,
});
const CREDENTIALS: Record<string, Record<string, unknown>> = {
  sh_lt_ann: credential("u-ann", "ann-agent"),
  sh_lt_bob: credential("u-bob", "bob-agent"),
  sh_ht_ann: credential("u-ann", "ann-chat", { principal_type: "relay_hosted", client: "chatgpt", scopes: ["relay:hosted:enrol"] }),
  sh_at_ann: credential("u-ann", null, { principal_type: "desktop-user", role: "member", scopes: ["cli:auth"], exp: 4_102_444_800 }),
};
const rules = [{ match: { kinds: ["hosted"] }, gid: 11 }, { match: { orgIds: ["org-1"] }, gid: 11 }];

function harness(controlPrincipals: unknown[] = rules) {
  const roles: Record<string, string | null> = { "u-ann": "member", "u-bob": "member" };
  const state = { mode: "ok" as "ok" | "down" | "old" | "garbled", asked: [] as any[], during: undefined as (() => unknown) | undefined, revoked: 0 };
  const control = new Hono();
  control.post("/internal/v1/auth/introspect", async (c) => c.json(CREDENTIALS[(await c.req.json()).token] ?? { active: false, reason: "unknown" }));
  control.post("/internal/v1/auth/membership", async (c) => {
    if (c.req.header("authorization") !== `Bearer ${SECRET}`) return c.json({ error: "unauthorized" }, 401);
    if (state.mode === "old") return c.json({ error: "not_found" }, 404);
    if (state.mode === "down") return c.json({ error: "unavailable" }, 503);
    const { members } = await c.req.json();
    if (members.length > 100) return c.json({ error: "invalid_request" }, 400);
    state.asked.push(members);
    const answer = members.map((m: any) => ({ ...m, role: state.mode === "garbled" ? "emperor" : (roles[m.user] ?? null) }));
    await state.during?.();
    return c.json({ members: answer });
  });
  const store = new Store(":memory:");
  const policy = parsePolicy({
    groups: [{ gid: 11, name: "local" }, { gid: 22, name: "limited" }],
    enrollmentKeys: [{ id: "local", gid: 11, sha256: sha256("enroll-local-0000000000000000") }],
    controlPrincipals,
  });
  const auth = new ControlAuth({ introspectUrl: "http://control.test/internal/v1/auth/introspect", introspectSecret: SECRET, audience: "https://history.example.test",
    fetch: (async (input: RequestInfo | URL, init?: RequestInit) => control.fetch(new Request(input, init))) as typeof fetch }, store);
  const deps = { store, policy: () => policy, classifier: () => new RuleClassifier([]), control: auth, onTokensRevoked: () => { state.revoked += 1; } };
  const app = createApp(deps);
  const call = async (method: string, path: string, token?: string, body?: unknown) => {
    const res = await app.request(path, { method, headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) }, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: res.status, body: (await res.json()) as any };
  };
  const enrol = async (cred: string, name: string) => {
    const r = await call("POST", "/v1/register", cred, { name });
    expect(r.status).toBe(200);
    // Tokens are stamped to the millisecond; a sweep only judges those issued before it asked.
    await new Promise((resolve) => setTimeout(resolve, 2));
    return r.body.token as string;
  };
  const works = async (token: string) => (await call("GET", "/v1/whoami", token)).status === 200;
  const refresh = (token: string) => call("POST", "/v1/token/refresh", token);
  const reasons = () => store.auditSince(0, 200).filter((row) => row.action.startsWith("token.")).map((row) => `${row.action}:${row.decision}:${row.reason}`);
  return { store, deps, roles, state, call, enrol, works, refresh, reasons, sweep: () => sweepDepartedOwners(deps) };
}

describe("agents of people who left (POST /internal/v1/auth/membership)", () => {
  it.each([["sh_lt_ann", "ann-agent"], ["sh_ht_ann", "ann-chat"]])("%s: the refresh is refused and the token ends once the person has left", async (cred, name) => {
    const h = harness();
    const token = (await h.refresh(await h.enrol(cred, name))).body.token;
    expect(h.state.asked).toEqual([[{ user: "u-ann", org: "org-1" }]]);
    h.roles["u-ann"] = null;
    expect(await h.refresh(token)).toMatchObject({ status: 403, body: { error: "relaygate_denied" } });
    expect(await h.works(token)).toBe(false);
    expect(h.state.revoked).toBeGreaterThan(0);
    expect(h.reasons().at(-1)).toBe("token.refresh:deny:owner_left");
    // Rejoining doesn't bring the token back.
    h.roles["u-ann"] = "member";
    expect((await h.refresh(token)).status).toBe(401);
  });

  it.each(["down", "garbled"] as const)("relay-control %s: the refresh is refused retryably and the token is kept", async (mode) => {
    const h = harness();
    const token = await h.enrol("sh_lt_ann", "ann-agent");
    h.state.mode = mode;
    expect((await h.refresh(token)).status).toBe(503);
    await expect(h.sweep()).rejects.toThrow(ControlUnavailable);
    expect(await h.works(token)).toBe(true);
    h.state.mode = "ok";
    expect((await h.refresh(token)).status).toBe(200);
  });

  it("a relay-control without the route keeps what relaygate did before, and the sweep says so", async () => {
    const h = harness();
    const token = await h.enrol("sh_lt_ann", "ann-agent");
    h.state.mode = "old";
    expect((await h.refresh(token)).status).toBe(200);
    expect(await h.sweep()).toBeUndefined();
  });

  it("two refreshes at once exchange a token only once, and one revoked meanwhile isn't renewed", async () => {
    const h = harness();
    const token = await h.enrol("sh_lt_ann", "ann-agent");
    expect((await Promise.all([h.refresh(token), h.refresh(token)])).map((r) => r.status).sort()).toEqual([200, 401]);
    const bob = await h.enrol("sh_lt_bob", "bob-agent");
    h.state.during = () => h.store.revokeTokens(h.store.agentByName("bob-agent")!.id);
    expect((await h.refresh(bob)).status).toBe(401);
    expect(h.store.liveControlAgents(Date.now()).map((a) => a.name)).toEqual(["ann-agent"]);
  });

  it("the sweep ends every agent of a person who left, and nobody else's", async () => {
    const h = harness();
    const ann = [await h.enrol("sh_lt_ann", "ann-agent"), await h.enrol("sh_ht_ann", "ann-chat"), await h.enrol("sh_at_ann", "ann-desk")];
    const bob = await h.enrol("sh_lt_bob", "bob-agent");
    const keyed = await h.enrol("enroll-local-0000000000000000", "keyed");
    expect(await h.sweep()).toBe(0);
    // One question per person, however many agents.
    expect(h.state.asked[0]).toHaveLength(2);
    h.roles["u-ann"] = null;
    expect(await h.sweep()).toBe(3);
    expect(await Promise.all(ann.map(h.works))).toEqual([false, false, false]);
    expect(await h.works(bob)).toBe(true);
    expect(await h.works(keyed)).toBe(true);
    expect(h.reasons().filter((r) => r === "token.sweep:deny:owner_left")).toHaveLength(3);
    expect(await h.sweep()).toBe(0);
  });

  it("the sweep ends a new guest's agents when no rule takes guests, and regroups them when one does", async () => {
    const none = harness();
    const agent = await none.enrol("sh_lt_ann", "ann-agent");
    const desk = await none.enrol("sh_at_ann", "ann-desk");
    none.roles["u-ann"] = "guest";
    expect(await none.sweep()).toBe(2);
    expect([await none.works(agent), await none.works(desk)]).toEqual([false, false]);

    const some = harness([{ match: { roles: ["guest"] }, gid: 22 }, ...rules]);
    const kept = await some.enrol("sh_lt_ann", "ann-agent");
    some.roles["u-ann"] = "guest";
    expect(await some.sweep()).toBe(0);
    expect((await some.call("GET", "/v1/whoami", kept)).body.gid).toBe(22);
  });

  it("an answer asked for before a relaunch doesn't end the relaunched agent", async () => {
    const h = harness();
    await h.enrol("sh_lt_ann", "ann-agent");
    h.roles["u-ann"] = null;
    let fresh = "";
    h.state.during = async () => {
      h.state.during = undefined;
      h.roles["u-ann"] = "member";
      await new Promise((resolve) => setTimeout(resolve, 5));
      fresh = await h.enrol("sh_lt_ann", "ann-agent");
    };
    await h.sweep();
    expect(await h.works(fresh)).toBe(true);
  });

  it("an agent enrolled before relaygate kept the organization is asked about in any organization", async () => {
    const h = harness();
    const token = await h.enrol("sh_lt_ann", "ann-agent");
    h.store.deleteControlEnrolment(h.store.agentByName("ann-agent")!.id);
    const next = (await h.refresh(token)).body.token;
    expect(h.state.asked.at(-1)).toEqual([{ user: "u-ann", org: null }]);
    h.roles["u-ann"] = "guest";
    expect((await h.refresh(next)).status).toBe(403);
    expect(await h.works(next)).toBe(false);
  });

  it("a batch that fails keeps what earlier batches found", async () => {
    const h = harness();
    for (let i = 0; i < 150; i += 1) h.store.issueToken(h.store.createAgent(`a-${i}`, 11, `launch:u-${i}`).id);
    await new Promise((resolve) => setTimeout(resolve, 2));
    h.state.during = () => { h.state.mode = "down"; };
    await expect(h.sweep()).rejects.toThrow(ControlUnavailable);
    expect(h.store.liveControlAgents(Date.now())).toHaveLength(50);
  });

  it("finding live agents doesn't read every token ever issued", () => {
    const store = new Store(":memory:");
    const db = (store as unknown as { db: { prepare(sql: string): { all(...args: unknown[]): Array<{ detail: string }> } } }).db;
    const plan = db.prepare("EXPLAIN QUERY PLAN SELECT id FROM agents WHERE EXISTS (SELECT 1 FROM tokens t WHERE t.agent_id = agents.id AND t.revoked = 0)").all();
    expect(plan.map((row) => row.detail).join("\n")).toContain("tokens_live_by_agent");
  });

  it("asks about more than 100 people in batches", async () => {
    const h = harness();
    for (let i = 0; i < 205; i += 1) h.store.issueToken(h.store.createAgent(`a-${i}`, 11, `launch:u-${i}`).id);
    await new Promise((resolve) => setTimeout(resolve, 2));
    expect(await h.sweep()).toBe(205);
    expect(h.state.asked.map((batch) => batch.length)).toEqual([100, 100, 5]);
  });

  it("a demotion lowers read tokens minted before it, and a departure revokes them", async () => {
    const h = harness();
    const mint = (token: string, userId: string, role: string | null) => h.store.putControlReadToken({
      hash: sha256(token), refreshHash: null, sessionId: null, userId, orgId: "org-1", workspaceId: "ws-1",
      role, email: null, readerKind: "browser", expiresAt: Date.now() + 86_400_000,
    });
    mint("rth_at_read_admin", "u-carol", "admin");
    mint("rth_at_read_norole", "u-dan", null);
    mint("rth_at_read_leaver", "u-erin", "member");
    expect((await h.deps.control.identify("rth_at_read_admin"))?.role).toBe("admin");

    h.roles["u-carol"] = "member";
    h.roles["u-dan"] = "guest";
    h.roles["u-erin"] = null;
    expect(await h.sweep()).toBe(0);
    // Asked about read-token holders too, once each.
    expect(h.state.asked.flat()).toEqual(expect.arrayContaining([
      { user: "u-carol", org: "org-1" }, { user: "u-dan", org: "org-1" }, { user: "u-erin", org: "org-1" },
    ]));
    // The admin token now acts as a member, a role-less token as a guest, and the leaver's token is gone.
    expect((await h.deps.control.identify("rth_at_read_admin"))?.role).toBe("member");
    expect((await h.deps.control.identify("rth_at_read_norole"))?.role).toBe("guest");
    expect(await h.deps.control.identify("rth_at_read_leaver")).toBeUndefined();
    expect(h.store.auditSince(0, 200).some((row) => row.reason === "owner_left:read_tokens:1")).toBe(true);

    // A re-promotion does not raise a token above the role it was minted with.
    h.roles["u-carol"] = "owner";
    await h.sweep();
    expect((await h.deps.control.identify("rth_at_read_admin"))?.role).toBe("admin");
  });
});
