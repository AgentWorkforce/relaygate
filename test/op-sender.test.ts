import { createHash, createHmac, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it, expect } from "vitest";
import { createApp, type Deps } from "../src/app.js";
import { parsePolicy, policyVersion } from "../src/policy.js";
import { OpSenderAdapter, intentTranscript, opControlHttp, opEngineHttp, type EnrollmentResolution, type OpEnginePort, type RuntimeProof, type RuntimeRecord } from "../src/op-sender.js";
import { RelaycastUpstream } from "../src/relaycast.js";
import { SecretBox, sha256, Store } from "../src/store.js";
import { fakeRelaycast, WORKSPACE_KEY } from "./fakes/relaycast.js";

const V = JSON.parse(readFileSync(new URL("./fixtures/op-sender-v3.json", import.meta.url), "utf8"));
const privateKey = createPrivateKey({ key: Buffer.from(V.test_private_key_pkcs8, "base64"), format: "der", type: "pkcs8" });
const actor = V.proof.agent_id, worker = "300000000000000002", at = Date.parse("2026-12-01T09:00:00.000Z");
const hash = (s: string) => createHash("sha256").update(s).digest("hex");
const encoded = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
const key = "test-enrollment-key-0000000000000000";

async function harness(enabled = true) {
  const store = new Store(":memory:");
  const fake = fakeRelaycast();
  const box = new SecretBox("test-only-box-key".repeat(3));
  const policy = parsePolicy({ groups: [{ gid: 1, name: "dev" }, { gid: 2, name: "other" }], enrollmentKeys: [{ id: "test", gid: 1, sha256: sha256(key) }],
    streamDefaults: [{ prefix: "relaycast:inbox/", gid: 1, mode: "660" }, { prefix: "relaycast:channel/", gid: 1, mode: "660" }] });
  const upstream = new RelaycastUpstream({ url: "https://engine.example", workspaceKey: WORKSPACE_KEY, box, fetch: fake.fetchFn }, store);
  let now = at, active = true, translator = "gate-test", authorityActor = actor, authorityWorkspace = "rw_test", authorityKey = V.public_key, authorityValidity = 30000;
  const records = new Map<string, RuntimeRecord>();
  const accepted = new Map<string, any>();
  const sends: Array<{ path: string; raw: string; proof: RuntimeProof; translation: any }> = [];
  const enrollmentCalls: string[] = [];
  let engineUnavailable = false, loseResult = false, engineError = false, malformedOutcome: unknown;
  const engine: OpEnginePort = { async request(method, path, token, raw, headers = {}) {
    if (engineUnavailable) throw new Error("test-only upstream unavailable");
    if (engineError) return { status: 503, body: { ok: false, error: { code: "sender_incarnation_unavailable", message: "sensitive-error-sentinel" }, authority: "sensitive-error-sentinel" } };
    // Only the pinned upstream credential, never the caller rg_ token/workspace key.
    expect(token).toBe("at_live_pinned_test");
    if (path.endsWith("/challenge")) return { status: 200, body: { challenge_id: V.challenge_id, challenge: V.challenge, expires_at: new Date(now + 60000).toISOString(), workspace_id: "rw_test", agent_id: actor } };
    if (path.endsWith("/enroll")) {
      enrollmentCalls.push(raw!);
      const b = JSON.parse(raw!);
      const transcript = JSON.stringify(["relaycast.op-sender.enrollment.v3", b.operation, "rw_test", actor, b.enrollment_request_id, b.approved_enrollment_ref, b.expected_current_id ?? "", b.runtime_public_key, b.challenge_id, V.challenge]);
      const publicKey = createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(b.runtime_public_key, "base64url")]), format: "der", type: "spki" });
      if (!verify(null, Buffer.from(transcript), publicKey, Buffer.from(b.signature, "base64url"))) return { status: 403, body: { error: { code: "sender_incarnation_invalid" } } };
      const epoch = b.operation === "renew" ? b.expected_current_id : "si_test";
      const record = { id: epoch, issued_at: new Date(at).toISOString(), workspace_id: "rw_test", agent_id: actor, approved_enrollment_ref: b.approved_enrollment_ref, runtime_public_key: b.runtime_public_key, retired_at: null };
      records.set(epoch, record);
      return { status: 200, body: { sender_incarnation: record } };
    }
    if (method === "GET") return records.has(path.split("/").at(-1)!) ? { status: 200, body: records.get(path.split("/").at(-1)!) } : { status: 404, body: {} };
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
  const control = async (request: any): Promise<EnrollmentResolution> => ({ active: active as true, enrollment_ref: request.approved_enrollment_ref, revision: "control-1", workspace_id: authorityWorkspace, agent_id: authorityActor,
    logical_runtime_id: "logical-runtime-test", runtime_public_key: authorityKey, allowed_translator_id: translator,
    observed_at: new Date(now).toISOString(), valid_until: new Date(now + authorityValidity).toISOString() });
  const deps: Deps = { store, policy: () => policy, classifier: () => ({ classify: async () => ({ decision: "allow", reason: "test" }) }), relaycast: upstream };
  if (enabled) deps.opSender = new OpSenderAdapter({ workspaceId: "rw_test", translatorId: "gate-test", keyId: "key-test", key: V.translation_key, engineOrigin: "https://engine.example", store, box, upstream, control, engine, now: () => now });
  const app = createApp(deps);
  const call = async (path: string, token: string, body?: unknown, headers: Record<string, string> = {}, method = "POST") => {
    const result = await app.request(path, { method, headers: { authorization: `Bearer ${token}`, "content-type": "application/json", ...headers }, body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body) });
    return { status: result.status, body: await result.json() as any };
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
    const transcript = JSON.stringify(["relaycast.op-sender.enrollment.v3", operation, "rw_test", actor, b.enrollment_request_id, b.approved_enrollment_ref, expected ?? "", b.runtime_public_key, V.challenge_id, V.challenge]);
    return call("/v1/agent/sender-incarnation/enroll", token, { ...b, challenge_id: V.challenge_id, signature: sign(null, Buffer.from(transcript), privateKey).toString("base64url") });
  };
  const proof = (body = V.body, path = "/v1/dm", requestKey = "request-001", changes: Partial<RuntimeProof> = {}) => {
    const p: RuntimeProof = { ...V.proof, path, request_key: requestKey, body_sha256: hash(body), ...changes };
    p.signature = sign(null, Buffer.from(intentTranscript(p)), privateKey).toString("base64url");
    return { "relay-sender-incarnation": p.incarnation_id, "relay-sender-proof": encoded(p), "idempotency-key": p.request_key };
  };
  return { store, fake, app, call, registration, agent, enrollment, proof, sends, records, accepted, enrollmentCalls, deps,
    setActive: (v: boolean) => { active = v; }, setTranslator: (v: string) => { translator = v; }, setAuthorityActor: (v: string) => { authorityActor = v; }, setAuthorityWorkspace: (v: string) => { authorityWorkspace = v; }, setAuthorityKey: (v: string) => { authorityKey = v; },
    setMalformedOutcome: (v: unknown) => { malformedOutcome = v; }, setEngineError: (v: boolean) => { engineError = v; }, setValidity: (v: number) => { authorityValidity = v; }, setUnavailable: (v: boolean) => { engineUnavailable = v; }, loseNextResult: () => { loseResult = true; }, advance: (ms: number) => { now += ms; } };
}

describe("OP sender opt-in Gate adapter", () => {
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
    expect((await h.enrollment()).status).toBe(409);
    const callsBefore = h.enrollmentCalls.length;
    const rotated = (await h.call("/v1/register", key, { name: "sender", recovery: "test-only-recovery-proof" })).body;
    expect((await h.call("/v1/dm", rotated.token, V.body, h.proof())).status).toBe(403);
    expect((await h.enrollment(rotated.token, "renew", "si_test")).status).toBe(200);
    expect(h.enrollmentCalls.length).toBe(callsBefore + 1);
    expect((await h.call("/v1/dm", rotated.token, V.body, h.proof())).status).toBe(201);
    expect((await h.call("/v1/dm", h.registration.token, V.body, h.proof())).status).toBe(401);
    h.store.close();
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
  it("configured HTTP ports reject downgrade/redirect and sanitize authority errors", async () => {
    expect(() => opEngineHttp("http://engine.example")).toThrow();
    expect(() => opControlHttp("http://control.example/internal/v1/op-runtime-enrollments/resolve", "test")).toThrow();
    const seen: RequestInit[] = [];
    const port = opEngineHttp("https://engine.example", async (_url, init) => { seen.push(init!); return new Response('{"status":"missing"}'); });
    await port.request("POST", "/v1/agent/sender-incarnation/outcome", "test-only-actor-token", "{}");
    expect(seen[0].redirect).toBe("error"); expect(seen[0].body).toBe("{}");
    const resolver = opControlHttp("https://control.example/internal/v1/op-runtime-enrollments/resolve", "test-only-service", async () => { throw new Error("secret-error-test"); });
    await expect(resolver({} as any)).rejects.toThrow("sender_incarnation_unavailable");
  });
});
