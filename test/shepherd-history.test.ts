import { createHash, randomUUID } from "node:crypto";
import { expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { RuleClassifier } from "../src/classifier.js";
import { ControlAuth } from "../src/control.js";
import { parsePolicy } from "../src/policy.js";
import { routeSessionsHosts, sessionsAtRoot } from "../src/sessions.js";
import { Store, sha256 } from "../src/store.js";

const audience = "https://history.test";
const path = "/v1/delivery/batches";
const token = "sh_hb_" + "a".repeat(43);
const sessionId = "chatgpt-" + "a".repeat(64);
const body = JSON.stringify({ protocolVersion: 1, batch: { records: [
  { session_id: sessionId, source: "chatgpt", operation: "upsert", kind: "session_event", payload: { text: "🍏" } },
] } }, null, 2);
const historySecret = randomUUID().replaceAll("-", "");
const generalSecret = randomUUID();
const revision = "x-agent-relay-capture-policy-revision";

function setup(opts: { canonical?: { status?: number; code?: string; reason?: string; turns?: string; mismatch?: boolean }; port?:number; emailRule?:boolean; catchAll?:boolean; enabled?: boolean; other?: boolean; claimToken?: boolean; allow?: boolean; status?: number } = {}) {
  const audience = "https://history.test" + (opts.port ? ":" + opts.port : "");
  const store = new Store(":memory:");
  const workspace = randomUUID(), org = randomUUID(), user = randomUUID();
  const claims: Record<string, unknown> = {
    active: true, sub: user, org, workspace, role: "member", aud: audience, exp: Math.floor(Date.now()/1000) + 60,
    scope: "shepherd:batch", capture_policy: { revision: 42 }, bytes: Buffer.byteLength(body),
    sha256: createHash("sha256").update(body).digest("hex"),
  };
  const reads: Request[] = [], writes: Request[] = [], checks: Request[] = [];
  const control = new ControlAuth({
    shepherdHistory: opts.enabled ?? true,
    shepherdHistorySecret: historySecret,
    introspectUrl: "http://control.test/internal/v1/auth/introspect", introspectSecret: generalSecret, audience,
    fetch: async (url, init) => {
      checks.push(new Request(url, init));
      return Response.json(claims, { status: opts.status ?? 200 });
    },
  }, store);
  const policy = parsePolicy({
    groups: [{ gid: 11, name: "staff" }],
    enrollmentKeys: [{ id: "test", gid: 11, sha256: sha256("test-key") }],
    sessionDefaults: [{ gid: 11, mode: "600" }],
    controlPrincipals: [{ match: { orgIds: [org],
      ...(opts.catchAll ? {} : { kinds: [opts.allow === false ? "device" : "shepherd"] }),
      ...(opts.emailRule ? { emails: ["member@example.test"] } : {}),
    }, gid: 11 }],
  });
  const app = createApp({ store, policy: () => policy, classifier: () => new RuleClassifier([]), control,
    sessions: { uploadUrl: "https://ingest.test", readUrl: "https://read.test", token: "no-fallback",
      claimCheck: { tokens: opts.claimToken === false ? [] : ["check-service"] },
      fetch: async (url, init) => {
        const req = new Request(url, init);
        if (new URL(req.url).host === "read.test") {
          reads.push(req);
          const headers = { "x-relayhistory-workspace-id": workspace };
          const missing = opts.canonical;
          if (missing && req.url.includes("/events?")) {
            if (missing.mismatch) headers["x-relayhistory-workspace-id"] = randomUUID();
            return Response.json({ error: { code: missing.code ?? "not_found", reason: missing.reason ?? "session_source_missing" } },
              { status: missing.status ?? 404, headers });
          }
          if (missing) return Response.json({ error: { code: "unsupported_by_backend", reason: missing.turns ?? "turns_no_pointers" } }, { status: 501, headers });
          if (req.url.includes("/events?")) return Response.json({ events: opts.other ? [{ userId: randomUUID() }] : [] }, { headers });
          return Response.json({ error: { reason: "turns_no_pointers" } }, { status: 503, headers });
        }
        writes.push(req);
        return Response.json({ receiptId: "rhr_1" }, { status: 202, headers: { "x-relay-admission": "queued" } });
      },
    },
  });
  const handle = routeSessionsHosts(app.fetch, ["history.test", "other.test"]);
  const request = (url = audience + path, raw = body, headers: Record<string, string> = {}, method = "POST") =>
    new Request(url, { method, headers: { authorization: "Bearer " + token, [revision]: "42", "content-type": "application/json", ...headers },
      body: method === "GET" ? undefined : raw });
  return { store, claims, checks, reads, writes, control, workspace, request, handle, app };
}

it("requires an independent gate credential only when enabled", () => {
  const store = new Store(":memory:");
  const cfg = { introspectUrl: "http://control.test/introspect", introspectSecret: generalSecret, audience };
  expect(new ControlAuth(cfg, store).historyCredential).toBeUndefined();
  for (const shepherdHistorySecret of [undefined, "", historySecret.slice(1), generalSecret, historySecret + "\n", " ".repeat(32)]) {
    expect(() => new ControlAuth({ ...cfg, shepherdHistory: true, shepherdHistorySecret }, store))
      .toThrow(/^RELAYGATE_SHEPHERD_HISTORY_SECRET must be at least 32 visible ASCII bytes and distinct from RELAYCONTROL_INTROSPECT_SECRET$/);
  }
});

it("keeps ordinary Control introspection on its existing credential", async () => {
  const h = setup();
  await h.control.identify("sh_at_test");
  expect(h.checks).toHaveLength(1);
  expect(h.checks[0].url).toBe("http://control.test/internal/v1/auth/introspect");
  expect(h.checks[0].headers.get("authorization")).toBe("Bearer " + generalSecret);
});

it("binds the raw batch and claims its session with a separate reader, then forwards the authorized bytes once", async () => {
  const h = setup();
  expect(await h.control.identify(token)).toBeUndefined();
  const res = await h.handle(h.request());
  expect(res.status).toBe(202);
  expect(res.headers.get("x-relay-admission")).toBe("queued");
  expect(await res.json()).toEqual({ receiptId: "rhr_1" });
  expect(h.checks).toHaveLength(1);
  expect(h.checks[0].url).toBe("http://control.test/internal/v1/auth/shepherd-history-introspect");
  expect(h.checks[0].headers.get("authorization")).toBe("Bearer " + historySecret);
  expect(await h.checks[0].json()).toEqual({ token, aud: audience, stage: "gate" });
  expect(h.reads.length).toBeGreaterThan(0);
  expect(h.reads.every(r => r.headers.get("authorization") === "Bearer check-service")).toBe(true);
  expect(h.writes).toHaveLength(1);
  expect(h.writes[0].url).toBe("https://ingest.test" + path);
  expect(h.writes[0].redirect).toBe("error");
  expect(h.writes[0].headers.get("authorization")).toBe("Bearer " + token);
  expect(h.writes[0].headers.get(revision)).toBe("42");
  expect(await h.writes[0].text()).toBe(body);
  expect(h.store.claimedWorkspaces(sessionId)).toEqual([h.workspace]);
  h.claims.active = false;
  expect((await h.handle(h.request())).status).toBe(401);
  expect(h.checks).toHaveLength(2);
  expect(h.writes).toHaveLength(1);
});

it("rejects disabled, alternate mounts, queries, compression, declared oversize and mixed credentials before introspection", async () => {
  const disabled = setup({enabled:false});
  expect((await disabled.handle(disabled.request())).status).toBe(401);
  expect(disabled.checks).toHaveLength(0);
  const h = setup();
  for (const req of [
    h.request(audience + path + "?workspace=1"), h.request(audience + path + "?"),
    h.request(audience + path + "/"), h.request(audience + "/v1/sessions/other"),
    h.request(audience + path, undefined, {}, "GET"), h.request("https://other.test" + path),
    h.request("https://gate.test/sessions" + path, undefined, {"x-relaygate-host-mounted":"1"}),
    h.request(undefined, undefined, { "content-encoding": "gzip" }),
    h.request(undefined, undefined, { "x-relaygate-token": "rg_unrelated" }),
    h.request(undefined, undefined, {authorization:"Bearer " + token + "x"}),
  ]) expect((await h.handle(req)).status).toBe(401);
  expect((await sessionsAtRoot(h.app.fetch)(h.request())).status).toBe(401);
  expect((await h.handle(h.request(undefined, body, { "content-length": String(2*1024*1024+1) }))).status).toBe(413);
  expect(h.checks).toHaveLength(0);
  expect((await h.handle(h.request(undefined, "x".repeat(2*1024*1024+1)))).status).toBe(413);
  expect(h.checks).toHaveLength(1);
  expect(h.writes).toHaveLength(0);
});

it("checks exact content, policy revision, scope, audience and expiry before any session effects", async () => {
  const h = setup();
  expect((await h.handle(h.request(undefined, body.replace("🍏","🍎")))).status).toBe(401);
  for (const changed of [{bytes:1},{aud:"https://other.test"},{scope:"rth:sync"},{exp:0},{capture_policy:{revision:44}},{role:"guest"}]) {
    const original = {...h.claims};
    Object.assign(h.claims,changed);
    expect((await h.handle(h.request())).ok).toBe(false);
    Object.assign(h.claims,original);
  }
  expect(h.reads).toHaveLength(0);
  expect(h.writes).toHaveLength(0);
  expect(h.store.session(sessionId)).toBeUndefined();
});

it("fails closed on introspection outage, denied policy and unavailable or conflicting ownership", async () => {
  for (const [opts,status] of [[{status:503},503],[{allow:false},403],[{claimToken:false},503],[{other:true},403]] as const) {
    const h = setup(opts);
    expect((await h.handle(h.request())).status).toBe(status);
    expect(h.writes).toHaveLength(0);
    expect(h.store.session(sessionId)).toBeUndefined();
  }
});

it("requires the full audience authority including any custom HTTPS port", async () => {
  const h = setup({ port: 8443 });
  expect((await h.handle(h.request(audience + path))).status).toBe(401);
  expect((await h.handle(h.request(audience + ":9443" + path))).status).toBe(401);
  expect(h.checks).toHaveLength(0);
  expect((await h.handle(h.request())).status).toBe(202);
  expect((await h.checks[0].json()).aud).toBe(audience + ":8443");
  const standard = setup();
  expect((await standard.handle(standard.request(audience + ":8443" + path))).status).toBe(401);
  expect((await standard.handle(standard.request(undefined, body, { host: "history.test:443" }))).status).toBe(202);
});

it("requires an explicit shepherd rule and uses only the current verified email", async () => {
  const catchAll = setup({ catchAll: true });
  expect((await catchAll.handle(catchAll.request())).status).toBe(403);
  const h = setup({ emailRule: true });
  expect((await h.handle(h.request(undefined, body, { "x-email":"member@example.test" }))).status).toBe(403);
  h.claims.email = "Member@example.test";
  expect((await h.handle(h.request())).status).toBe(202);
  delete h.claims.email;
  expect((await h.handle(h.request())).status).toBe(403);
  expect(h.writes).toHaveLength(1);
});

it("checks the bearer before reading any body bytes", async () => {
  const h = setup();
  h.claims.active = false;
  let pulls = 0;
  const raw = new ReadableStream({
    pull(controller) {
      pulls++;
      controller.enqueue(new TextEncoder().encode(body));
      controller.close();
    },
  }, { highWaterMark: 0 });
  const req = new Request(audience + path, { method: "POST", headers: h.request().headers, body: raw, duplex: "half" } as RequestInit);
  expect((await h.handle(req)).status).toBe(401);
  expect(h.checks).toHaveLength(1);
  expect(pulls).toBe(0);
  expect(h.reads).toHaveLength(0);
  expect(h.writes).toHaveLength(0);
});

it("requires both canonical source absence and an independent no-pointers response for the first claim", async () => {
  const h = setup({ canonical: {} });
  expect((await h.handle(h.request())).status).toBe(202);
  expect(h.writes).toHaveLength(1);
  expect(h.store.claimedWorkspaces(sessionId)).toEqual([h.workspace]);
  for (const canonical of [{ status: 503 }, { code: "forbidden" }, { reason: "not_found" },
    { mismatch: true }, { turns: "turns_not_configured" }, { turns: "turns_unknown" }]) {
    const blocked = setup({ canonical });
    expect((await blocked.handle(blocked.request())).ok).toBe(false);
    expect(blocked.writes).toHaveLength(0);
    expect(blocked.store.session(sessionId)).toBeUndefined();
  }
});
