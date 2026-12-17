import { createHash, createHmac, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it, expect, vi } from "vitest";
import { createApp, type Deps } from "../src/app.js";
import { parsePolicy, policyVersion } from "../src/policy.js";
import { OpSenderAdapter, intentTranscript, opControlHttp, opEngineHttp, type EnrollmentResolution, type OpEnginePort, type EngineResponse, type RuntimeProof, type RuntimeRecord } from "../src/op-sender.js";
import { RelaycastUpstream } from "../src/relaycast.js";
import { SecretBox, sha256, Store } from "../src/store.js";
import { fakeRelaycast, WORKSPACE_KEY } from "./fakes/relaycast.js";

const V = JSON.parse(readFileSync(new URL("./fixtures/op-sender-v3.json", import.meta.url), "utf8"));
const privateKey = createPrivateKey({ key: Buffer.from(V.test_private_key_pkcs8, "base64"), format: "der", type: "pkcs8" });
const actor = V.proof.agent_id, worker = "300000000000000002", at = Date.parse("2026-12-01T09:00:00.000Z");
const hash = (s: string) => createHash("sha256").update(s).digest("hex");
const encoded = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
const key = "test-enrollment-key-0000000000000000";

async function harness(enabled = true, workspace = "rw_test") {
  const store = new Store(":memory:");
  const fake = fakeRelaycast();
  const box = new SecretBox("test-only-box-key".repeat(3));
  const policy = parsePolicy({ groups: [{ gid: 1, name: "dev" }, { gid: 2, name: "other" }], enrollmentKeys: [{ id: "test", gid: 1, sha256: sha256(key) }],
    streamDefaults: [{ prefix: "relaycast:inbox/", gid: 1, mode: "660" }, { prefix: "relaycast:channel/", gid: 1, mode: "660" }] });
  const upstream = new RelaycastUpstream({ url: "https://engine.example", workspaceKey: WORKSPACE_KEY, box, fetch: fake.fetchFn }, store);
  let now = at, active = true, translator = "gate-test", authorityActor = actor, authorityWorkspace = workspace, authorityKey = V.public_key, authorityValidity = 30000;
  const records = new Map<string, RuntimeRecord>();
  const accepted = new Map<string, any>();
  const sends: Array<{ path: string; raw: string; proof: RuntimeProof; translation: any }> = [];
  const enrollmentCalls: string[] = [];
  let engineUnavailable = false, loseResult = false, engineError = false, malformedOutcome: unknown, refusal = "", unexpectedStatus = 0;
  let beforeRecord: (() => void) | undefined, approveTestKeys = false;
  let responseTransform: ((path: string, response: EngineResponse) => EngineResponse) | undefined;
  const engine: OpEnginePort = { async request(method, path, token, raw, headers = {}) {
    if (engineUnavailable) throw new Error("test-only upstream unavailable");
    if (engineError) return { status: 503, body: { ok: false, error: { code: "sender_incarnation_unavailable", message: "sensitive-error-sentinel" }, authority: "sensitive-error-sentinel" } };
    if (unexpectedStatus) return { status: unexpectedStatus, body: { status: "pending", diagnostic: "unexpected-success-sentinel" } };
    const isRecipient = path.startsWith("/v1/agents/");
    const isRecord = path.startsWith("/v1/agent/sender-incarnations/");
    if ((refusal.startsWith("record") && isRecord) || (refusal.startsWith("recipient") && isRecipient)) return { status: refusal.endsWith("401") ? 401 : 429, body: { error: { message: "sensitive-refusal-sentinel" } }, retryAfter: "30" };
    // Only the pinned upstream credential, never the caller rg_ token/workspace key.
    expect(token).toBe(isRecipient ? WORKSPACE_KEY : "at_live_pinned_test");
    if (path.endsWith("/challenge")) return { status: 200, body: { challenge_id: V.challenge_id, challenge: V.challenge, expires_at: new Date(now + 60000).toISOString(), workspace_id: workspace, agent_id: actor } };
    if (path.endsWith("/enroll")) {
      enrollmentCalls.push(raw!);
      const b = JSON.parse(raw!);
      const transcript = JSON.stringify(["relaycast.op-sender.enrollment.v3", b.operation, workspace, actor, b.enrollment_request_id, b.approved_enrollment_ref, b.expected_current_id ?? "", b.runtime_public_key, b.challenge_id, V.challenge]);
      const publicKey = createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(b.runtime_public_key, "base64url")]), format: "der", type: "spki" });
      if (!verify(null, Buffer.from(transcript), publicKey, Buffer.from(b.signature, "base64url"))) return { status: 403, body: { error: { code: "sender_incarnation_invalid" } } };
      // Model Engine's current-epoch renewal check, not just proof possession:
      // a valid signature cannot revive a retired or replaced incarnation.
      const current = [...records.values()].find(record => record.workspace_id === workspace && record.agent_id === actor && record.retired_at === null);
      if (b.operation === "renew" && (!current || current.id !== b.expected_current_id || current.runtime_public_key !== b.runtime_public_key || current.approved_enrollment_ref !== b.approved_enrollment_ref)) {
        return { status: 409, body: { ok: false, error: { code: "sender_enrollment_conflict" } } };
      }
      const epoch = b.operation === "renew" ? b.expected_current_id : "si_test";
      const record = { id: epoch, issued_at: new Date(at).toISOString(), workspace_id: workspace, agent_id: actor, approved_enrollment_ref: b.approved_enrollment_ref, runtime_public_key: b.runtime_public_key, retired_at: null };
      records.set(epoch, record);
      return { status: 200, body: { sender_incarnation: record } };
    }
    if (method === "GET") {
      if (isRecord) {
        beforeRecord?.();
        return records.has(path.split("/").at(-1)!) ? { status: 200, body: records.get(path.split("/").at(-1)!) } : { status: 404, body: {} };
      }
      const result = await fake.app.request(path, { headers: { authorization: `Bearer ${token}` } });
      return { status: result.status, body: await result.json() };
    }
    if (path.endsWith("/outcome")) {
      if (malformedOutcome !== undefined) return { status: 200, body: malformedOutcome };
      const b = JSON.parse(raw!), found = accepted.get(b.request_key);
      if (found && (found.fingerprint !== b.original_proof_sha256 || found.epoch !== b.incarnation_id)) return { status: 409, body: { error: { code: "idempotency_key_reused" } } };
      return { status: 200, body: found ? { status: "accepted", message_id: "1000001", outcome: found.response } : { status: "missing" } };
    }
    const p: RuntimeProof = JSON.parse(Buffer.from(headers["relay-sender-proof"], "base64url").toString());
    const t = JSON.parse(Buffer.from(headers["relay-sender-translation"], "base64url").toString());
    expect(headers["relay-sender-incarnation"]).toBe(p.incarnation_id);
    expect(headers["idempotency-key"]).toBe(p.request_key);
    expect(t.original_proof_sha256).toBe(hash(intentTranscript(p)));
    expect(t.v).toBe(3); expect(t.translator_id).toBe("gate-test"); expect(t.key_id).toBe("key-test");
    expect(t.audience).toBe("https://engine.example"); expect(t.purpose).toBe("op-sender:attest");
    expect(Date.parse(t.issued_at)).toBe(now); expect(Date.parse(t.expires_at)).toBeGreaterThan(now); expect(Date.parse(t.expires_at)).toBeLessThanOrEqual(now + 30000);
    expect(t.final_path).toBe(path); expect(t.final_body_sha256).toBe(hash(raw!));
    expect(t.target_kind).toBe(path === "/v1/dm" ? "agent" : "parent");
    expect(t.target_id).toBe(path === "/v1/dm" ? worker : "1000001");
    const transcript = JSON.stringify(["relaycast.op-sender.translation.v3", t.translator_id, t.key_id, t.audience, t.purpose, t.issued_at, t.expires_at, p.workspace_id, p.agent_id, p.incarnation_id, p.request_key, t.original_proof_sha256, "POST", path, t.final_body_sha256, t.target_kind, t.target_id, t.mapping_revision]);
    expect(t.signature).toBe(createHmac("sha256", Buffer.from(V.translation_key, "base64url")).update(transcript).digest("base64url"));
    sends.push({ path, raw: raw!, proof: p, translation: t });
    const original = { id: "1000001", conversation_id: "dm_sender~worker", text: "test accepted" };
    const response = { ok: true, data: original };
    accepted.set(p.request_key, { fingerprint: hash(intentTranscript(p)), epoch: p.incarnation_id, response: original });
    if (loseResult) { loseResult = false; throw new Error("lost response after commit"); }
    return { status: 201, body: response };
  } };
  const controlledEngine: OpEnginePort = { async request(...args) {
    const response = await engine.request(...args);
    return responseTransform ? responseTransform(args[1], response) : response;
  } };
  const control = async (request: any): Promise<EnrollmentResolution> => ({ active: active as true, enrollment_ref: request.approved_enrollment_ref, revision: "control-1", workspace_id: authorityWorkspace, agent_id: authorityActor,
    logical_runtime_id: "logical-runtime-test", runtime_public_key: approveTestKeys ? request.runtime_public_key : authorityKey, allowed_translator_id: translator,
    observed_at: new Date(now).toISOString(), valid_until: new Date(now + authorityValidity).toISOString() });
  const deps: Deps = { store, policy: () => policy, classifier: () => ({ classify: async () => ({ decision: "allow", reason: "test" }) }), relaycast: upstream };
  if (enabled) deps.opSender = new OpSenderAdapter({ workspaceId: workspace, translatorId: "gate-test", keyId: "key-test", key: V.translation_key, engineOrigin: "https://engine.example", store, box, upstream, control, engine: controlledEngine, now: () => now });
  const app = createApp(deps);
  app.post("/sessions/proof-check", (c) => c.json({ ok: true }));
  const call = async (path: string, token: string, body?: unknown, headers: Record<string, string> = {}, method = "POST") => {
    const result = await app.request(path, { method, headers: { authorization: `Bearer ${token}`, "content-type": "application/json", ...headers }, body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body) });
    return { status: result.status, body: await result.json() as any, retryAfter: result.headers.get("retry-after") };
  };
  const registration = (await call("/v1/register", key, { name: "sender", recovery: "test-only-recovery-proof" })).body;
  await call("/v1/register", key, { name: "worker" });
  const agent = store.agentByName("sender")!;
  store.putUpstreamAgent(agent.id, actor, box.seal("at_live_pinned_test"));
  fake.agents.get("sender")!.id = actor; fake.agents.get("worker")!.id = worker;
  fake.agents.get("sender")!.token = "at_live_pinned_test";
  const enrollment = async (token = registration.token, operation = "enroll", expected: string | null = null) => {
    const b = { ...V.enrollment, operation, expected_current_id: expected };
    const challenge = await call("/v1/agent/sender-incarnation/challenge", token, b);
    if (challenge.status !== 200) return challenge;
    const transcript = JSON.stringify(["relaycast.op-sender.enrollment.v3", operation, workspace, actor, b.enrollment_request_id, b.approved_enrollment_ref, expected ?? "", b.runtime_public_key, V.challenge_id, V.challenge]);
    return call("/v1/agent/sender-incarnation/enroll", token, { ...b, challenge_id: V.challenge_id, signature: sign(null, Buffer.from(transcript), privateKey).toString("base64url") });
  };
  const proof = (body = V.body, path = "/v1/dm", requestKey = "request-001", changes: Partial<RuntimeProof> = {}) => {
    const p: RuntimeProof = { ...V.proof, workspace_id: workspace, path, request_key: requestKey, body_sha256: hash(body), ...changes };
    p.signature = sign(null, Buffer.from(intentTranscript(p)), privateKey).toString("base64url");
    return { "relay-sender-incarnation": p.incarnation_id, "relay-sender-proof": encoded(p), "idempotency-key": p.request_key };
  };
  return { store, fake, app, call, registration, agent, enrollment, proof, sends, records, accepted, enrollmentCalls, deps,
    transformResponse: (v?: (path: string, response: EngineResponse) => EngineResponse) => { responseTransform = v; },
    setActive: (v: boolean) => { active = v; }, setTranslator: (v: string) => { translator = v; }, setAuthorityActor: (v: string) => { authorityActor = v; }, setAuthorityWorkspace: (v: string) => { authorityWorkspace = v; }, setAuthorityKey: (v: string) => { authorityKey = v; },
    approveTestKeys: () => { approveTestKeys = true; }, onRecord: (v: () => void) => { beforeRecord = v; }, setRefusal: (v: string) => { refusal = v; }, setUnexpectedStatus: (v: number) => { unexpectedStatus = v; }, setMalformedOutcome: (v: unknown) => { malformedOutcome = v; }, setEngineError: (v: boolean) => { engineError = v; }, setValidity: (v: number) => { authorityValidity = v; }, setUnavailable: (v: boolean) => { engineUnavailable = v; }, loseNextResult: () => { loseResult = true; }, advance: (ms: number) => { now += ms; } };
}

describe("OP sender opt-in Gate adapter", () => {
  it("accepts an explicit numeric Engine workspace while requiring exact authority/intent matching", async () => {
    const workspace = "300000000000000004", h = await harness(true, workspace);
    expect((await h.enrollment()).status).toBe(200);
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(201);
    expect(h.sends[0].proof.workspace_id).toBe(workspace);
    h.setAuthorityWorkspace("300000000000000005");
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof(V.body, "/v1/dm", "numeric-mismatch"))).status).toBe(503);
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof(V.body, "/v1/dm", "wrong-numeric-intent", { workspace_id: "300000000000000005" }))).status).toBe(403);
    for (const bad of ["", "space is invalid", "x".repeat(256)]) expect(() => new OpSenderAdapter({ ...h.deps.opSender!.config, workspaceId: bad })).toThrow();
    expect(h.sends).toHaveLength(1); h.store.close();
  });
  it("shares exact signed intent and enrollment vectors with Engine/Core", () => {
    expect(intentTranscript(V.proof)).toBe(V.intent_transcript);
    expect(hash(intentTranscript(V.proof))).toBe(V.original_proof_sha256);
    expect(sign(null, Buffer.from(V.intent_transcript), privateKey).toString("base64url")).toBe(V.proof.signature);
    expect(sign(null, Buffer.from(V.enrollment_transcript), privateKey).toString("base64url")).toBe(V.enrollment_signature);
    expect(createHmac("sha256", Buffer.from(V.translation_key, "base64url")).update(V.translation_transcript).digest("base64url")).toBe(V.translation.signature);
  });
  it("defaults unavailable for proof/enrollment while preserving unsigned behavior", async () => {
    const h = await harness(false);
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(503);
    expect((await h.call("/v1/agent/sender-incarnation/challenge", h.registration.token, V.enrollment)).status).toBe(503);
    expect((await h.call("/v1/dm", h.registration.token, V.body)).status).toBe(201);
    h.store.close();
  });
  it("requires independent enrollment and runtime key possession, not copied bearer/public ID", async () => {
    const h = await harness();
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(403);
    expect((await h.enrollment()).status).toBe(200);
    const bad = JSON.parse(Buffer.from(h.proof()["relay-sender-proof"], "base64url").toString()); bad.signature = Buffer.alloc(64).toString("base64url");
    expect((await h.call("/v1/dm", h.registration.token, V.body, { ...h.proof(), "relay-sender-proof": encoded(bad) })).status).toBe(403);
    expect(h.sends).toHaveLength(0);
    h.store.close();
  });
  it("verifies raw original intent, authorizes, stamps only allowed provenance and signs final exact bytes", async () => {
    const h = await harness(); expect((await h.enrollment()).status).toBe(200);
    const body = '{ "to":"@worker", "text":"approved dev canary", "from":"forged", "data":{"relaygate":{"agent":"forged"},"tag":"ok"}}';
    const result = await h.call("/v1/dm", h.registration.token, body, { ...h.proof(body), "relay-sender-translation": "forged" });
    expect(result.status).toBe(201); expect(h.sends).toHaveLength(1);
    expect(JSON.parse(h.sends[0].raw)).toEqual({ to: "worker", text: "approved dev canary", data: { tag: "ok", relaygate: { agent: "sender", groups: ["dev"] } } });
    expect(h.sends[0].proof.body_sha256).toBe(hash(body));
    expect(h.sends[0].translation.final_body_sha256).not.toBe(hash(body));
    h.store.close();
  });
  it("refuses wrong actor/workspace/epoch/method/body/path/key and partial proofs without downgrade", async () => {
    const h = await harness(); await h.enrollment();
    for (const change of [{ agent_id: worker }, { workspace_id: "rw_other" }, { incarnation_id: "si_other" }, { method: "GET" as "POST" }, { body_sha256: "0".repeat(64) }, { path: "/v1/messages/2/replies" }, { request_key: "different" }]) {
      const headers = h.proof(V.body, "/v1/dm", "request-001", change);
      if ("request_key" in change) headers["idempotency-key"] = "original-key";
      expect((await h.call("/v1/dm", h.registration.token, V.body, headers)).status).toBe(403);
    }
    expect((await h.call("/v1/dm", h.registration.token, V.body, { "relay-sender-incarnation": "si_test" })).status).toBe(403);
    expect((await h.call("/v1/dm", h.registration.token, V.body, { "relay-sender-translation": "caller-forged" })).status).toBe(403);
    expect((await h.call("/v1/dm", h.registration.token, V.body, { "relay-sender-incarnation": "" })).status).toBe(403);
    expect((await h.call("/v1/dm?unexpected=1", h.registration.token, V.body, h.proof())).status).toBe(403);
    expect(h.sends).toHaveLength(0); h.store.close();
  });
  it("never signs an ACL/classifier refusal or a channel send", async () => {
    const h = await harness(); await h.enrollment();
    h.deps.policy().streamOverrides.push({ id: "relaycast:inbox/worker", gid: 2, mode: "000", classify: false, acl: [] });
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(403);
    h.deps.policy().streamOverrides = [];
    h.deps.policy().streamDefaults[0].classify = true;
    h.deps.classifier = () => ({ classify: async () => ({ decision: "deny", reason: "test" }) });
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(403);
    expect((await h.call("/v1/channels/general/messages", h.registration.token, V.body, h.proof(V.body, "/v1/channels/general/messages"))).status).toBe(403);
    expect(h.sends).toHaveLength(0); h.store.close();
  });
  it("fails closed for wrong/revoked/expired canonical family or unauthorized translator", async () => {
    for (const kind of ["revoked", "translator", "actor", "workspace", "key", "expired", "overlong"]) {
      const h = await harness(); await h.enrollment();
      if (kind === "revoked") h.setActive(false);
      if (kind === "translator") h.setTranslator("different");
      if (kind === "actor") h.setAuthorityActor(worker);
      if (kind === "workspace") h.setAuthorityWorkspace("rw_other");
      if (kind === "key") h.setAuthorityKey(Buffer.alloc(32).toString("base64url"));
      if (kind === "expired") h.setValidity(0);
      if (kind === "overlong") h.setValidity(60001);
      expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(503);
      expect(h.sends).toHaveLength(0); h.store.close();
    }
  });
  it("recovers lost outcomes with original mapping/epoch, never re-resolves after rename or policy revision", async () => {
    const h = await harness(); await h.enrollment(); h.loseNextResult();
    const headers = h.proof();
    expect((await h.call("/v1/dm", h.registration.token, V.body, headers)).status).toBe(503);
    expect(h.sends).toHaveLength(1);
    h.fake.agents.get("worker")!.id = "999999";
    h.deps.policy().groups[0].name = "renamed-group";
    h.records.get("si_test")!.retired_at = new Date(at).toISOString(); h.setActive(false);
    expect((await h.call("/v1/dm", h.registration.token, V.body, headers)).status).toBe(200);
    expect(h.sends).toHaveLength(1);
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof(V.body, "/v1/dm", "request-001", { incarnation_id: "si_new" }))).status).toBe(403);
    expect((await h.call("/v1/dm", h.registration.token, V.body, { "idempotency-key": "request-001" })).status).toBe(409);
    h.store.close();
  });
  it("ordinary token rotation stays unbound; same-key challenge renewal binds same epoch; bound replacement refuses", async () => {
    const h = await harness(); await h.enrollment();
    const callsBeforeReplacement = h.enrollmentCalls.length;
    expect((await h.enrollment()).status).toBe(409);
    expect(h.enrollmentCalls).toHaveLength(callsBeforeReplacement);
    const callsBefore = h.enrollmentCalls.length;
    const rotated = (await h.call("/v1/register", key, { name: "sender", recovery: "test-only-recovery-proof" })).body;
    expect((await h.call("/v1/dm", rotated.token, V.body, h.proof())).status).toBe(403);
    expect((await h.enrollment(rotated.token, "renew", "si_test")).status).toBe(200);
    expect(h.enrollmentCalls.length).toBe(callsBefore + 1);
    expect((await h.call("/v1/dm", rotated.token, V.body, h.proof())).status).toBe(201);
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(401);
    h.store.close();
  });
  it.each(["retired", "replaced"] as const)("preserves Engine's signed stale-renewal refusal after the epoch is %s without binding or fallback", async lifecycle => {
    const h = await harness();
    try {
      expect((await h.enrollment()).status).toBe(200);
      const rotated = (await h.call("/v1/register", key, { name: "sender", recovery: "test-only-recovery-proof" })).body;
      h.records.get("si_test")!.retired_at = new Date(at).toISOString();
      if (lifecycle === "replaced") {
        const replacementKey = generateKeyPairSync("ed25519").publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("base64url");
        h.records.set("si_replacement", { ...h.records.get("si_test")!, id: "si_replacement", runtime_public_key: replacementKey, retired_at: null });
      }
      const recordsBefore = structuredClone([...h.records]);
      const callsBefore = h.enrollmentCalls.length;
      const result = await h.enrollment(rotated.token, "renew", "si_test");
      expect(result).toMatchObject({ status: 409, body: { ok: false, error: { code: "sender_enrollment_conflict" } } });
      expect(h.enrollmentCalls).toHaveLength(callsBefore + 1);
      expect([...h.records]).toEqual(recordsBefore);
      expect(h.store.opSenderBinding(sha256(rotated.token))).toBeUndefined();
      expect(h.store.opSenderEnrollment(sha256(rotated.token), V.enrollment.enrollment_request_id)?.sealedResult).toBe("");
      expect((await h.call("/v1/dm", rotated.token, V.body, h.proof())).status).toBe(403);
      expect(h.sends).toHaveLength(0);
      expect(h.fake.calls.filter(call => call.method === "POST" && call.path === "/v1/dm")).toHaveLength(0);
    } finally {
      h.store.close();
    }
  });
  it("retired epochs and public records missing lifecycle cannot admit a fresh send", async () => {
    const h = await harness(); await h.enrollment();
    delete h.records.get("si_test")!.retired_at;
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(503);
    h.records.get("si_test")!.retired_at = new Date(at).toISOString();
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(409);
    expect(h.sends).toHaveLength(0); h.store.close();
  });
  it("returns the exact enrollment result on retry without rebinding or forwarding again", async () => {
    const h = await harness(); const first = await h.enrollment();
    const raw = h.enrollmentCalls[0];
    h.records.get("si_test")!.retired_at = new Date(at).toISOString();
    const retry = await h.call("/v1/agent/sender-incarnation/enroll", h.registration.token, raw);
    expect(retry).toEqual(first); expect(h.enrollmentCalls).toHaveLength(1);
    const changed = JSON.parse(raw); changed.expected_current_id = "different";
    expect((await h.call("/v1/agent/sender-incarnation/enroll", h.registration.token, changed)).status).toBe(409);
    h.store.close();
  });
  it("qualifies only a participant's exact DM reply parent through the ordinary inbox checks", async () => {
    const h = await harness(); await h.enrollment();
    h.fake.messages.push({ id: "1000001", channel_id: "dmch_sender~worker", agent_name: "worker", text: "parent", metadata: {} });
    const path = "/v1/messages/1000001/replies", raw = '{"text":"approved reply"}';
    const result = await h.call(path, h.registration.token, raw, h.proof(raw, path, "reply-001"));
    expect(result.status).toBe(201); expect(h.sends).toHaveLength(1);
    expect(h.sends[0].translation.target_id).toBe("1000001");
    expect((await h.call("/v1/messages/1000002/replies", h.registration.token, raw, h.proof(raw, path, "reply-001"))).status).toBe(403);
    const missing = "/v1/messages/1000002/replies";
    expect((await h.call(missing, h.registration.token, raw, h.proof(raw, missing, "reply-missing-parent"))).status).toBe(404);
    h.fake.messages.push({ id: "1000003", channel_id: "dmch_worker~stranger", agent_name: "worker", text: "private", metadata: {} });
    const other = "/v1/messages/1000003/replies";
    expect((await h.call(other, h.registration.token, raw, h.proof(raw, other, "reply-002"))).status).toBe(403);
    expect(h.sends).toHaveLength(1); h.store.close();
  });
  it("qualified upstream failure never uses workspace-key takeover or legacy fallback", async () => {
    const h = await harness(); await h.enrollment(); h.setUnavailable(true);
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(503);
    expect(h.fake.calls.some((c) => c.path.endsWith("/takeover"))).toBe(false);
    expect(h.sends).toHaveLength(0); h.store.close();
  });
  it("pins the translator identity for unresolved first mappings across configuration changes", async () => {
    const h = await harness(); await h.enrollment(); h.setActive(false);
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(503);
    h.deps.opSender!.config.translatorId = "gate-replacement"; h.setTranslator("gate-replacement"); h.setActive(true);
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(503);
    expect(h.sends).toHaveLength(0); h.store.close();
  });
  it("labels the first mapping with the exact policy and provenance that authorized the classifier decision", async () => {
    const h = await harness(); await h.enrollment();
    const classifiedPolicy = structuredClone(h.deps.policy());
    classifiedPolicy.streamDefaults[0].classify = true;
    h.deps.policy = () => classifiedPolicy;
    const revision = policyVersion(h.deps.policy());
    h.deps.classifier = () => ({ classify: async () => { h.deps.policy().groups[0].name = "new-policy-group"; return { decision: "allow", reason: "test" }; } });
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(201);
    expect(h.sends[0].translation.mapping_revision).toBe(`${revision}:agent:${worker}`);
    expect(JSON.parse(h.sends[0].raw).data.relaygate.groups).toEqual(["dev"]);
    h.store.close();
  });
  it("scrubs upstream authority error details instead of returning raw error bodies", async () => {
    const h = await harness(); h.setEngineError(true);
    const challenge = await h.call("/v1/agent/sender-incarnation/challenge", h.registration.token, V.enrollment);
    const record = await h.call("/v1/agent/sender-incarnations/si_test", h.registration.token, undefined, {}, "GET");
    expect(challenge.status).toBe(503); expect(record.status).toBe(503);
    expect(JSON.stringify([challenge.body, record.body])).not.toContain("sensitive-error-sentinel");
    h.store.close();
  });
  it("allows a newer same-actor credential to recover only the original authorized outcome", async () => {
    const h = await harness(); await h.enrollment();
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(201);
    const newer = (await h.call("/v1/register", key, { name: "sender", recovery: "test-only-recovery-proof" })).body;
    h.records.get("si_test")!.retired_at = new Date(at).toISOString(); h.setActive(false);
    const result = await h.call("/v1/agent/sender-incarnation/outcome", newer.token, { request_key: "request-001", incarnation_id: "si_test", original_proof_sha256: V.original_proof_sha256 });
    expect(result.status).toBe(200); expect(result.body.data.status).toBe("accepted"); expect(h.sends).toHaveLength(1);
    expect((await h.call("/v1/dm", newer.token, V.body, h.proof())).status).toBe(403);
    h.store.close();
  });
  it("reply-parent reads do not take over an upstream actor on 401", async () => {
    const h = await harness(); await h.enrollment(); h.fake.revokeUpstreamTokens();
    const path = "/v1/messages/1000001/replies", raw = '{"text":"reply"}';
    expect((await h.call(path, h.registration.token, raw, h.proof(raw, path, "reply-unauthorized"))).status).toBe(401);
    expect(h.fake.calls.some((c) => c.path.endsWith("/takeover"))).toBe(false); expect(h.sends).toHaveLength(0);
    h.store.close();
  });
  it("rejects malformed HTTP200 outcome responses without disclosing diagnostics or claiming send success", async () => {
    for (const malformed of [
      { status: "mystery", detail: "sensitive-success-sentinel" },
      { status: "missing", debug: "sensitive-success-sentinel" },
      { status: "accepted", message_id: "1000001", outcome: { error: "sensitive-success-sentinel" } },
      { status: "accepted", message_id: "1000001", outcome: { id: "999999" } },
    ]) {
      const h = await harness(); await h.enrollment(); h.setMalformedOutcome(malformed);
      const send = await h.call("/v1/dm", h.registration.token, V.body, h.proof());
      const lookup = await h.call("/v1/agent/sender-incarnation/outcome", h.registration.token, { request_key: "request-001", incarnation_id: "si_test", original_proof_sha256: V.original_proof_sha256 });
      expect(send.status).toBe(503); expect(lookup.status).toBe(503);
      expect(JSON.stringify([send.body, lookup.body])).not.toContain("sensitive-success-sentinel");
      expect(h.sends).toHaveLength(0); h.store.close();
    }
  });
  it("rejects contradictory OP success envelopes without binding or reporting acceptance", async () => {
    const sentinel = "sensitive-envelope-sentinel";
    const envelopes = [
      (data: unknown) => ({ ok: false, error: { message: sentinel }, data }),
      (data: unknown) => ({ ok: false, data }),
      (data: unknown) => ({ ok: true, error: { message: sentinel }, data }),
      (data: unknown) => ({ error: { message: sentinel }, data }),
      (data: unknown) => ({ ok: "true", data }),
    ];
    for (const envelope of envelopes) {
      for (const phase of ["enrollment", "outcome", "receipt"]) {
        const h = await harness();
        try {
          const unavailable = (result: { status: number; body: any; retryAfter: string | null }) => {
            expect(result.status).toBe(503); expect(result.body.error.code).toBe("sender_incarnation_unavailable");
            expect(result.retryAfter).toBe("1"); expect(JSON.stringify(result.body)).not.toContain(sentinel);
          };
          const wrap = (path: string, response: EngineResponse) => {
            if (path !== (phase === "enrollment" ? "/v1/agent/sender-incarnation/enroll" : phase === "outcome" ? "/v1/agent/sender-incarnation/outcome" : "/v1/dm")) return response;
            const payload = response.body as any;
            return { ...response, body: envelope(payload && "data" in payload ? payload.data : payload) };
          };
          if (phase === "enrollment") {
            h.transformResponse(wrap);
            unavailable(await h.enrollment());
            expect(h.store.opSenderBinding(sha256(h.registration.token))).toBeUndefined();
            expect(h.store.opSenderEnrollment(sha256(h.registration.token), V.enrollment.enrollment_request_id)?.sealedResult).toBe("");
            expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(403);
            expect(h.sends).toHaveLength(0);
          } else {
            expect((await h.enrollment()).status).toBe(200);
            if (phase === "outcome") expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(201);
            h.transformResponse(wrap);
            unavailable(await h.call("/v1/dm", h.registration.token, V.body, h.proof()));
            if (phase === "outcome") unavailable(await h.call("/v1/agent/sender-incarnation/outcome", h.registration.token, { request_key: "request-001", incarnation_id: "si_test", original_proof_sha256: V.original_proof_sha256 }));
            // Receipt refusal is after one actual remote acceptance; recovery
            // must retain the frozen mapping and never send a second message.
            expect(h.sends).toHaveLength(1);
            const mapping = h.store.opSenderMapping("rw_test", actor, "request-001");
            expect(mapping).toBeDefined(); h.transformResponse();
            const recovered = await h.call("/v1/dm", h.registration.token, V.body, h.proof());
            expect(recovered.status).toBe(200); expect(recovered.body.data.id).toBe("1000001");
            expect(h.store.opSenderMapping("rw_test", actor, "request-001")).toEqual(mapping);
            expect(h.sends).toHaveLength(1);
          }
          expect(h.fake.calls.some(c => c.path === "/v1/dm" || c.path.endsWith("/takeover"))).toBe(false);
        } finally { h.store.close(); }
      }
    }
    // Supported raw DTOs and ok:true/data envelopes remain valid.
    const h = await harness();
    try {
      h.transformResponse((_path, response) => {
        const body = response.body as any;
        return response.status >= 200 && response.status < 300 ? { ...response, body: { ok: true, data: body && "data" in body ? body.data : body } } : response;
      });
      expect((await h.enrollment()).status).toBe(200);
      expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(201);
      expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(200);
      expect(h.sends).toHaveLength(1);
    } finally { h.store.close(); }
  });
  it("refuses contradictory successful parent, participant and recipient preflights before translation", async () => {
    for (const phase of ["parent", "participants", "recipient"]) {
      for (const refusal of [{ ok: false, error: { message: "sensitive-preflight-sentinel" } }, { ok: false }, { ok: true, error: "sensitive-preflight-sentinel" }, { error: "sensitive-preflight-sentinel" }, { ok: "true" }]) {
        const h = await harness();
        try {
          expect((await h.enrollment()).status).toBe(200);
          h.fake.messages.push({ id: "1000001", channel_id: "dmch_sender~worker", agent_name: "worker", text: "parent", metadata: {} });
          const target = phase === "parent" ? "/v1/messages/1000001" : phase === "participants" ? "/v1/dm/conversations" : "/v1/agents/worker";
          let matched = 0;
          h.transformResponse((path, response) => {
            if (path !== target || response.status !== 200) return response;
            matched++; const body = response.body as any;
            return { ...response, body: { ...refusal, data: body && "data" in body ? body.data : body } };
          });
          const path = phase === "recipient" ? "/v1/dm" : "/v1/messages/1000001/replies";
          const body = phase === "recipient" ? V.body : '{"text":"reply canary"}';
          const proof = h.proof(body, path, `preflight-${phase}`);
          const failed = await h.call(path, h.registration.token, body, proof);
          expect(matched).toBeGreaterThan(0); expect(failed.status).toBe(503); expect(failed.retryAfter).toBe("1");
          expect(failed.body.error.code).toBe("sender_incarnation_unavailable");
          expect(JSON.stringify(failed.body)).not.toContain("sensitive-preflight-sentinel");
          expect(h.sends).toHaveLength(0); expect(h.accepted.size).toBe(0);
          expect(h.store.opSenderMapping("rw_test", actor, `preflight-${phase}`)).toBeUndefined();
          expect(h.fake.calls.some(c => c.path.endsWith("/takeover") || c.path === "/v1/dm")).toBe(false);
          h.transformResponse();
          expect((await h.call(path, h.registration.token, body, proof)).status).toBe(201);
          expect(h.sends).toHaveLength(1);
        } finally { h.store.close(); }
      }
    }
  });
  it("classifies malformed Engine challenge bytes as unavailable while preserving client refusals", async () => {
    for (const challenge of ["%bad", "AA", Buffer.alloc(31).toString("base64url"), Buffer.alloc(33).toString("base64url")]) {
      const h = await harness();
      try {
        h.transformResponse((path, response) => path.endsWith("/challenge") ? { ...response, body: { ...(response.body as object), challenge } } : response);
        const bad = await h.enrollment();
        expect(bad.status).toBe(503); expect(bad.body.error.code).toBe("sender_incarnation_unavailable"); expect(bad.retryAfter).toBe("1");
        expect(h.enrollmentCalls).toHaveLength(0); expect(h.records.size).toBe(0);
        expect(h.store.opSenderBinding(sha256(h.registration.token))).toBeUndefined();
        expect(h.store.opSenderEnrollment(sha256(h.registration.token), V.enrollment.enrollment_request_id)).toBeUndefined();
        h.transformResponse();
        expect((await h.call("/v1/agent/sender-incarnation/challenge", h.registration.token, { ...V.enrollment, runtime_public_key: "%bad" })).status).toBe(403);
        expect((await h.enrollment()).status).toBe(200);
      } finally { h.store.close(); }
    }
  });
  it("preserves typed unavailable for qualified parent reads and legacy502 for ordinary exceptions", async () => {
    const h = await harness();
    try {
      expect((await h.enrollment()).status).toBe(200);
      h.fake.messages.push({ id: "1000001", channel_id: "dmch_sender~worker", agent_name: "worker", text: "parent", metadata: {} });
      h.transformResponse((path, response) => path === "/v1/messages/1000001" ? { status: 202, body: { diagnostic: "sensitive-parent-success-sentinel" } } : response);
      const path = "/v1/messages/1000001/replies", body = '{"text":"reply canary"}';
      const failed = await h.call(path, h.registration.token, body, h.proof(body, path, "typed-parent"));
      expect(failed.status).toBe(503); expect(failed.body.error.code).toBe("sender_incarnation_unavailable"); expect(failed.retryAfter).toBe("1");
      expect(JSON.stringify(failed.body)).not.toContain("sensitive-parent-success-sentinel"); expect(h.sends).toHaveLength(0);
      expect(h.fake.calls.some(c => c.path.endsWith("/takeover"))).toBe(false);
      h.transformResponse();
      expect((await h.call(path, h.registration.token, body, h.proof(body, path, "typed-parent"))).status).toBe(201);
      const ordinary = vi.spyOn(h.deps.relaycast!, "asAgent").mockRejectedValue(new Error("ordinary-fixture-error"));
      try {
        const legacy = await h.call("/v1/messages/1000001", h.registration.token, undefined, {}, "GET");
        expect(legacy.status).toBe(502); expect(legacy.body.error.code).toBe("relaygate_upstream_unavailable"); expect(legacy.retryAfter).toBeNull();
      } finally { ordinary.mockRestore(); }
    } finally { h.store.close(); }
  });
  it("persists immutable token enrollment and first-mapping receipts across reopen without plaintext content", () => {
    const dir = mkdtempSync(join(tmpdir(), "relaygate-op-test-"));
    try {
      const path = join(dir, "gate.sqlite"), box = new SecretBox("test-only-reopen-key");
      let store = new Store(path);
      const sealed = box.seal(JSON.stringify({ body: "private-message-test-only", targetId: worker }));
      expect(store.bindOpSenderToken("hash-test", "epoch-one")).toBe(true);
      expect(store.bindOpSenderToken("hash-test", "epoch-two")).toBe(false);
      store.putOpSenderEnrollment("hash-test", "request-one", "fingerprint-one", "");
      store.putOpSenderEnrollment("hash-test", "request-one", "fingerprint-one", box.seal("result-one"));
      store.reserveOpSenderMapping("rw_test", actor, "key-one", "fingerprint-one", sealed);
      store.close(); store = new Store(path);
      expect(store.opSenderBinding("hash-test")).toBe("epoch-one");
      expect(box.open(store.opSenderEnrollment("hash-test", "request-one")!.sealedResult)).toBe("result-one");
      expect(store.reserveOpSenderMapping("rw_test", actor, "key-one", "different", box.seal("changed"))).toEqual({ fingerprint: "fingerprint-one", sealed });
      expect(box.open(store.opSenderMapping("rw_test", actor, "key-one")!.sealed)).toContain("private-message-test-only");
      store.close();
      expect(readFileSync(path).includes(Buffer.from("private-message-test-only"))).toBe(false);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
  it("preserves explicit top-level non-success refusal codes before nested data", async () => {
    for (const [code, status] of Object.entries({ sender_incarnation_unavailable: 503, sender_incarnation_invalid: 403, sender_incarnation_stale: 409, sender_enrollment_conflict: 409, idempotency_key_reused: 409, sender_original_unavailable: 410 })) {
      for (const nested of ["record", "conflicting-error"]) {
        const h = await harness();
        try {
          expect((await h.enrollment()).status).toBe(200);
          h.transformResponse((path, response) => path.startsWith("/v1/agent/sender-incarnations/") ? {
            status, body: { ok: false, error: { code, message: "sensitive-top-refusal-sentinel" }, data: nested === "record" ? response.body : { error: { code: code === "sender_incarnation_invalid" ? "sender_original_unavailable" : "sender_incarnation_invalid", message: "sensitive-nested-refusal-sentinel" } } },
          } : response);
          const failed = await h.call("/v1/dm", h.registration.token, V.body, h.proof());
          expect(failed.status).toBe(status); expect(failed.body.error.code).toBe(code);
          expect(failed.retryAfter).toBe(status === 503 ? "1" : null);
          expect(JSON.stringify(failed.body)).not.toContain("sensitive-");
          expect(h.sends).toHaveLength(0); expect(h.accepted.size).toBe(0);
          expect(h.store.opSenderMapping("rw_test", actor, "request-001")).toBeUndefined();
          expect(h.fake.calls.some(c => c.path.endsWith("/takeover") || c.path === "/v1/dm")).toBe(false);
          h.transformResponse(); expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(201);
          expect(h.sends).toHaveLength(1);
        } finally { h.store.close(); }
      }
    }
  });
  it("preserves sanitized401 and429 refusals/backoff during record and recipient preflights", async () => {
    for (const refusal of ["record401", "record429", "recipient401", "recipient429"]) {
      const h = await harness(); await h.enrollment(); h.setRefusal(refusal);
      const result = await h.call("/v1/dm", h.registration.token, V.body, h.proof());
      expect(result.status).toBe(refusal.endsWith("401") ? 401 : 429);
      if (result.status === 429) expect(result.retryAfter).toBe("30");
      expect(JSON.stringify(result.body)).not.toContain("sensitive-refusal-sentinel");
      expect(h.sends).toHaveLength(0); h.store.close();
    }
  });
  it("reuses the original classifier input for signed retries, replies and explicit outcomes", async () => {
    const h = await harness(); await h.enrollment();
    const classified = structuredClone(h.deps.policy()); classified.streamDefaults[0].classify = true;
    classified.groups[0].name = "restricted"; h.deps.policy = () => classified;
    const seen: string[] = [];
    h.deps.classifier = () => ({ classify: async (request) => { seen.push(request.content); return { decision: request.content.includes("restricted") ? "deny" : "allow", reason: "test" }; } });
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(201);
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(200);
    expect((await h.call("/v1/agent/sender-incarnation/outcome", h.registration.token, { request_key: "request-001", incarnation_id: "si_test", original_proof_sha256: V.original_proof_sha256 })).status).toBe(200);
    expect(seen).toEqual(["approved dev canary", "approved dev canary", "approved dev canary"]);
    h.fake.messages.push({ id: "1000001", channel_id: "dmch_sender~worker", agent_name: "worker", text: "parent", metadata: {} });
    const path = "/v1/messages/1000001/replies", raw = '{"text":"reply canary"}';
    expect((await h.call(path, h.registration.token, raw, h.proof(raw, path, "classified-reply"))).status).toBe(201);
    expect((await h.call(path, h.registration.token, raw, h.proof(raw, path, "classified-reply"))).status).toBe(200);
    expect(seen.slice(-2)).toEqual(["reply canary", "reply canary"]); h.store.close();
  });
  it("refreshes group grants from the same policy snapshot after asynchronous signed preflight", async () => {
    const h = await harness(); await h.enrollment();
    const before = structuredClone(h.deps.policy()); before.enrollmentKeys[0].groups = [2];
    before.streamOverrides.push({ id: "relaycast:inbox/worker", gid: 2, mode: "660", classify: false, acl: [] });
    h.deps.policy = () => before;
    h.onRecord(() => { const after = structuredClone(before); after.enrollmentKeys[0].groups = []; h.deps.policy = () => after; });
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(403);
    expect(h.sends).toHaveLength(0); h.store.close();
  });
  it("never uses the legacy proxy for protected authorization reads or recipient credentials", async () => {
    const h = await harness(); await h.enrollment();
    h.deps.relaycast!.cfg.url = "http://legacy-unpinned.example";
    const raw = vi.spyOn(h.deps.relaycast!, "raw").mockImplementation(async () => { throw new Error("legacy transport must not run"); });
    h.fake.messages.push({ id: "1000001", channel_id: "dmch_sender~worker", agent_name: "worker", text: "parent", metadata: {} });
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(201);
    const path = "/v1/messages/1000001/replies", body = '{"text":"reply"}';
    expect((await h.call(path, h.registration.token, body, h.proof(body, path, "pinned-read-reply"))).status).toBe(201);
    expect(raw).not.toHaveBeenCalled(); raw.mockRestore(); h.store.close();
  });
  it("explicitly rejects BOM-prefixed qualified and enrollment JSON instead of stripping signed bytes", async () => {
    const h = await harness(); await h.enrollment(); const body = '\ufeff' + V.body;
    expect((await h.call("/v1/dm", h.registration.token, body, h.proof(body))).status).toBe(403);
    expect((await h.call("/v1/dm", h.registration.token, body, h.proof(V.body))).status).toBe(403);
    expect((await h.call("/v1/agent/sender-incarnation/challenge", h.registration.token, '\ufeff' + JSON.stringify(V.enrollment))).status).toBe(403);
    expect(h.sends).toHaveLength(0); h.store.close();
  });
  it("rejects unexpected non200 successful statuses for outcome and incarnation records", async () => {
    for (const status of [201, 202, 204]) {
      const h = await harness(); await h.enrollment();
      expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(201);
      h.setUnexpectedStatus(status);
      const record = await h.call("/v1/agent/sender-incarnations/si_test", h.registration.token, undefined, {}, "GET");
      const outcome = await h.call("/v1/agent/sender-incarnation/outcome", h.registration.token, { request_key: "request-001", incarnation_id: "si_test", original_proof_sha256: V.original_proof_sha256 });
      expect(record.status).toBe(503); expect(outcome.status).toBe(503);
      expect(JSON.stringify([record.body, outcome.body])).not.toContain("unexpected-success-sentinel"); h.store.close();
    }
  });
  it("configured HTTP ports reject downgrade/redirect and sanitize authority errors", async () => {
    expect(() => opEngineHttp("http://engine.example")).toThrow();
    expect(() => opControlHttp("http://control.example/internal/v1/op-runtime-enrollments/resolve", "test")).toThrow();
    const seen: RequestInit[] = [];
    const port = opEngineHttp("https://engine.example", async (_url, init) => { seen.push(init!); return new Response('{"status":"missing"}'); });
    await port.request("POST", "/v1/agent/sender-incarnation/outcome", "test-only-actor-token", "{}");
    expect(seen[0].redirect).toBe("error"); expect(seen[0].body).toBe("{}");
    const resolver = opControlHttp("https://control.example/internal/v1/op-runtime-enrollments/resolve", "test-only-service", async () => { throw new Error("secret-error-test"); });
    await expect(resolver({} as any)).rejects.toThrow("sender_incarnation_unavailable");
    const limited = opEngineHttp("https://engine.example", async () => new Response("non-JSON refusal", { status: 429, headers: { "retry-after": "30" } }));
    const result = await limited.request("GET", "/v1/agent/sender-incarnations/si_test", "test-only-actor-token");
    expect(result).toEqual({ status: 429, body: null, retryAfter: "30" });
  });
  it("bounds request and response streams before buffering the entire body", async () => {
    let requestPulls = 0, requestCancelled = false;
    const requestBody = new ReadableStream<Uint8Array>({ pull(controller) { requestPulls++; controller.enqueue(new Uint8Array(128000)); if (requestPulls >= 20) controller.close(); }, cancel() { requestCancelled = true; } });
    const h = await harness(); await h.enrollment();
    const request = new Request("http://localhost/v1/dm", { method: "POST", headers: { authorization: `Bearer ${h.registration.token}`, ...h.proof() }, body: requestBody, duplex: "half" } as RequestInit);
    const denied = await h.app.request(request);
    expect(denied.status).toBe(403); expect(requestPulls).toBeLessThan(20); expect(requestCancelled).toBe(true);
    let responsePulls = 0, responseCancelled = false;
    const responseBody = new ReadableStream<Uint8Array>({ pull(controller) { responsePulls++; controller.enqueue(new Uint8Array(128000)); if (responsePulls >= 30) controller.close(); }, cancel() { responseCancelled = true; } });
    const port = opEngineHttp("https://engine.example", async () => new Response(responseBody));
    await expect(port.request("GET", "/v1/agent/sender-incarnations/si_test", "test-only-token")).rejects.toThrow("sender_incarnation_unavailable");
    expect(responsePulls).toBeLessThan(30); expect(responseCancelled).toBe(true); h.store.close();
  });
  it("rejects proof on early non-send routes instead of silently ignoring it", async () => {
    const h = await harness(); await h.enrollment();
    expect((await h.call("/v1/check", h.registration.token, { op: "w", resource: { kind: "stream", id: "relaycast:inbox/worker" }, content: "test" }, h.proof())).status).toBe(403);
    expect((await h.call("/v1/register", key, { name: "unexpected" }, h.proof())).status).toBe(403);
    expect(h.store.agentByName("unexpected")).toBeUndefined(); h.store.close();
  });
  it("rejects dot-segment recipients before a privileged directory request", async () => {
    const h = await harness(); await h.enrollment();
    for (const name of [".", ".."]) {
      const body = JSON.stringify({ to: name, text: "test" });
      expect((await h.call("/v1/dm", h.registration.token, body, h.proof(body, "/v1/dm", `dot-${name}`))).status).toBe(403);
    }
    expect(h.sends).toHaveLength(0); h.store.close();
  });
  it("also rejects sender proof on Sessions routes without affecting unsigned access", async () => {
    const h = await harness();
    expect((await h.call("/sessions/proof-check", h.registration.token, { text: "test" })).status).toBe(200);
    expect((await h.call("/sessions/proof-check", h.registration.token, { text: "test" }, h.proof())).status).toBe(403);
    h.store.close();
  });
  it("includes configured Sessions CORS headers on early proof refusals", async () => {
    for (const enabled of [true, false]) {
      const h = await harness(enabled), origin = "https://dashboard.example";
      const app = createApp({ ...h.deps, sessions: { claimCheck: "off", uploadUrl: "https://sessions.example", readUrl: "https://sessions.example", corsOrigins: [origin] } });
      for (const requestOrigin of [origin, "https://untrusted.example"]) {
        const response = await app.request("/sessions/proof-check", { method: "POST", headers: { authorization: `Bearer ${h.registration.token}`, origin: requestOrigin, ...h.proof() } });
        expect(response.status).toBe(enabled ? 403 : 503);
        expect(response.headers.get("access-control-allow-origin")).toBe(requestOrigin === origin ? origin : null);
        if (requestOrigin === origin) expect(response.headers.get("vary")).toContain("Origin");
      }
      h.store.close();
    }
  });
  it("continues requiring current permissions before recovering an already accepted outcome", async () => {
    const h = await harness(); await h.enrollment();
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(201);
    const next = structuredClone(h.deps.policy()); next.streamOverrides.push({ id: "relaycast:inbox/worker", gid: 2, mode: "000", classify: false, acl: [] }); h.deps.policy = () => next;
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(403);
    expect((await h.call("/v1/agent/sender-incarnation/outcome", h.registration.token, { request_key: "request-001", incarnation_id: "si_test", original_proof_sha256: V.original_proof_sha256 })).status).toBe(403);
    expect(h.sends).toHaveLength(1); h.store.close();
  });
  it("reserves one family before external enrollment and returns the durable completion winner", () => {
    const store = new Store(":memory:");
    expect(store.claimOpSenderToken("token-hash", "family-one")).toBe(true);
    expect(store.claimOpSenderToken("token-hash", "family-two")).toBe(false);
    expect(store.claimOpSenderToken("token-hash", "family-one")).toBe(true);
    const queued = store.putOpSenderEnrollment("token-hash", "request", "fingerprint", ""); expect(queued.sealedResult).toBe("");
    const first = store.putOpSenderEnrollment("token-hash", "request", "fingerprint", "first");
    expect(store.putOpSenderEnrollment("token-hash", "request", "fingerprint", "changed")).toEqual(first);
    expect(store.putOpSenderEnrollment("token-hash", "request", "different", "attacker")).toEqual(first); store.close();
  });
  it("allows only one conflicting same-token enrollment family to reach Engine", async () => {
    const h = await harness(); h.approveTestKeys();
    const secondKey = generateKeyPairSync("ed25519").privateKey;
    const secondPublic = createPublicKey(secondKey).export({ format: "der", type: "spki" }).subarray(-32).toString("base64url");
    const signed = [privateKey, secondKey].map((key, i) => {
      const body = { ...V.enrollment, enrollment_request_id: `race-${i}`, runtime_public_key: i === 0 ? V.public_key : secondPublic };
      const transcript = JSON.stringify(["relaycast.op-sender.enrollment.v3", "enroll", "rw_test", actor, body.enrollment_request_id, body.approved_enrollment_ref, "", body.runtime_public_key, V.challenge_id, V.challenge]);
      return { ...body, challenge_id: V.challenge_id, signature: sign(null, Buffer.from(transcript), key).toString("base64url") };
    });
    const results = await Promise.all(signed.map((body) => h.call("/v1/agent/sender-incarnation/enroll", h.registration.token, body)));
    expect(results.map((r) => r.status).sort()).toEqual([200, 409]);
    expect(h.enrollmentCalls).toHaveLength(1); h.store.close();
  });
  it("refuses an enrollment approval that expires during the local reservation write", async () => {
    const h = await harness(); h.setValidity(1);
    const original = h.store.putOpSenderEnrollment.bind(h.store);
    const reservation = vi.spyOn(h.store, "putOpSenderEnrollment").mockImplementation((...args) => { const result = original(...args); h.advance(2); return result; });
    const result = await h.enrollment(); expect(result.status).toBe(503); expect(h.enrollmentCalls).toHaveLength(0);
    reservation.mockRestore(); h.store.close();
  });
  it("treats malformed Engine metadata as unavailable and logs only a fixed unexpected-failure category", async () => {
    const h = await harness(); await h.enrollment(); h.records.get("si_test")!.workspace_id = "rw_wrong";
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(503);
    h.records.get("si_test")!.workspace_id = "rw_test";
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    h.deps.policy().streamDefaults[0].classify = true;
    h.deps.classifier = () => ({ classify: async () => { throw new Error("private-error-sentinel"); } });
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(503);
    expect(log).toHaveBeenCalled(); expect(JSON.stringify(log.mock.calls)).not.toContain("private-error-sentinel");
    log.mockRestore(); h.store.close();
  });
});
