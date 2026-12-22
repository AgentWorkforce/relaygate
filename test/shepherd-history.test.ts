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
const body = JSON.stringify({ protocolVersion: 1, batch: { records: [
  { session_id: "chatgpt-1", source: "chatgpt", operation: "upsert", kind: "session_event", payload: { text: "🍏" } },
] } }, null, 2);
const revision = "x-agent-relay-capture-policy-revision";

function setup(opts: { enabled?: boolean; other?: boolean; claimToken?: boolean; allow?: boolean; status?: number } = {}) {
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
    introspectUrl: "http://control.test/internal/v1/auth/introspect", introspectSecret: "test", audience,
    fetch: async (url, init) => {
      checks.push(new Request(url, init));
      return Response.json(claims, { status: opts.status ?? 200 });
    },
  }, store);
  const policy = parsePolicy({
    groups: [{ gid: 11, name: "staff" }],
    enrollmentKeys: [{ id: "test", gid: 11, sha256: sha256("test-key") }],
    sessionDefaults: [{ gid: 11, mode: "600" }],
    controlPrincipals: [{ match: { orgIds: [org], kinds: [opts.allow === false ? "device" : "shepherd"] }, gid: 11 }],
  });
  const app = createApp({ store, policy: () => policy, classifier: () => new RuleClassifier([]), control,
    sessions: { uploadUrl: "https://ingest.test", readUrl: "https://read.test", token: "no-fallback",
      claimCheck: { tokens: opts.claimToken === false ? [] : ["check-service"] },
      fetch: async (url, init) => {
        const req = new Request(url, init);
        if (new URL(req.url).host === "read.test") {
          reads.push(req);
          const headers = { "x-relayhistory-workspace-id": workspace };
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

it("binds the raw batch and claims its session with a separate reader, then forwards the authorized bytes once", async () => {
  const h = setup();
  expect(await h.control.identify(token)).toBeUndefined();
  const res = await h.handle(h.request());
  expect(res.status).toBe(202);
  expect(res.headers.get("x-relay-admission")).toBe("queued");
  expect(await res.json()).toEqual({ receiptId: "rhr_1" });
  expect(h.checks).toHaveLength(1);
  expect(h.checks[0].url).toBe("http://control.test/internal/v1/auth/shepherd-history-introspect");
  expect(h.checks[0].headers.get("authorization")).toBe("Bearer test");
  expect(await h.checks[0].json()).toEqual({ token, aud: audience, stage: "gate" });
  expect(h.reads.length).toBeGreaterThan(0);
  expect(h.reads.every(r => r.headers.get("authorization") === "Bearer check-service")).toBe(true);
  expect(h.writes).toHaveLength(1);
  expect(h.writes[0].url).toBe("https://ingest.test" + path);
  expect(h.writes[0].redirect).toBe("error");
  expect(h.writes[0].headers.get("authorization")).toBe("Bearer " + token);
  expect(h.writes[0].headers.get(revision)).toBe("42");
  expect(await h.writes[0].text()).toBe(body);
  expect(h.store.claimedWorkspaces("chatgpt-1")).toEqual([h.workspace]);
  h.claims.active = false;
  expect((await h.handle(h.request())).status).toBe(401);
  expect(h.checks).toHaveLength(2);
  expect(h.writes).toHaveLength(1);
});

it("rejects disabled, alternate mounts, queries, compressed or oversized bodies and mixed credentials before introspection", async () => {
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
  expect((await h.handle(h.request(undefined, "x".repeat(2*1024*1024+1)))).status).toBe(413);
  expect(h.checks).toHaveLength(0);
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
  expect(h.store.session("chatgpt-1")).toBeUndefined();
});

it("fails closed on introspection outage, denied policy and unavailable or conflicting ownership", async () => {
  for (const [opts,status] of [[{status:503},503],[{allow:false},403],[{claimToken:false},503],[{other:true},403]] as const) {
    const h = setup(opts);
    expect((await h.handle(h.request())).status).toBe(status);
    expect(h.writes).toHaveLength(0);
    expect(h.store.session("chatgpt-1")).toBeUndefined();
  }
});
