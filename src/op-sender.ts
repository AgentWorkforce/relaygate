/** Opt-in OP-purpose logical-runtime adapter. No physical host or grant claims.
 * All ports are trusted deployment configuration; missing configuration stays unavailable.
 */
import { createHash, createHmac, createPublicKey, verify } from "node:crypto";
import type { Agent, SecretBox, Store } from "./store.js";
import type { RelaycastUpstream } from "./relaycast.js";

export const INCARNATION = "relay-sender-incarnation";
export const PROOF = "relay-sender-proof";
export const TRANSLATION = "relay-sender-translation";
export const hasSenderProof = (headers: Headers): boolean => [INCARNATION, PROOF, TRANSLATION].some((name) => headers.has(name));
export const isOpRequest = (path: string, headers: Headers): boolean => hasSenderProof(headers) || path.startsWith("/v1/agent/sender-incarnation");
export const supportedIntent = (method: string, path: string): boolean => method === "POST" && /^\/v1\/(?:dm|messages\/[0-9]{1,32}\/replies)$/.test(path);
const ascii = (s: unknown): s is string => typeof s === "string" && /^[\x21-\x7e]{1,255}$/.test(s);
const numeric = (s: unknown): s is string => typeof s === "string" && /^[0-9]{1,32}$/.test(s);
const digest = (s: string) => createHash("sha256").update(s).digest("hex");
const object = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const exact = (v: Record<string, unknown>, fields: string[]) => Object.keys(v).length === fields.length && fields.every((k) => Object.hasOwn(v, k));
function binary(s: unknown, length?: number): Buffer {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]+$/.test(s)) throw new OpSenderError(403, "sender_incarnation_invalid");
  const b = Buffer.from(s, "base64url");
  if (b.toString("base64url") !== s || (length !== undefined && b.length !== length)) throw new OpSenderError(403, "sender_incarnation_invalid");
  return b;
}
export class OpSenderError extends Error {
  constructor(readonly status: 403 | 409 | 410 | 503, readonly code: string) { super(code); }
}
/** Carries only a response already scrubbed by the protected transport. */
export class OpSenderRefusal extends Error {
  constructor(readonly response: EngineResponse) { super("OP upstream refused"); }
}
const invalid = () => new OpSenderError(403, "sender_incarnation_invalid");
const unavailable = () => new OpSenderError(503, "sender_incarnation_unavailable");
export function opFailure(error: unknown): EngineResponse {
  if (error instanceof OpSenderRefusal) return error.response;
  const typed = error instanceof OpSenderError;
  if (!typed) console.error(JSON.stringify({ msg: "OP adapter failed", kind: "unexpected_failure" }));
  const status = typed ? error.status : 503, code = typed ? error.code : "sender_incarnation_unavailable";
  return { status, body: { ok: false, error: { code, message: code } }, retryAfter: status === 503 ? "1" : undefined };
}
/** Bound memory while reading; callers cancel any other tee branch on failure. */
export async function readOpBytes(stream: ReadableStream<Uint8Array> | null, maximum: number): Promise<Uint8Array> {
  if (!stream) return new Uint8Array();
  const reader = stream.getReader(), chunks: Uint8Array[] = [];
  let length = 0;
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) break;
      length += next.value.byteLength;
      if (length > maximum) throw invalid();
      chunks.push(next.value);
    }
  } catch (error) {
    void reader.cancel().catch(() => {});
    throw error;
  } finally { reader.releaseLock(); }
  const bytes = new Uint8Array(length); let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return bytes;
}

export interface RuntimeProof {
  v: 3; workspace_id: string; agent_id: string; incarnation_id: string; request_key: string;
  method: "POST"; path: string; body_sha256: string; signature: string;
}
export interface RuntimeRecord {
  id: string; issued_at: string; workspace_id: string; agent_id: string;
  approved_enrollment_ref: string; runtime_public_key: string; retired_at?: string | null;
}
export interface EnrollmentRequest {
  operation: "enroll" | "renew" | "retire"; enrollment_request_id: string; approved_enrollment_ref: string;
  runtime_public_key: string; expected_current_id: string | null; challenge_id?: string; signature?: string;
}
export interface EnrollmentResolution {
  active: true; enrollment_ref: string; revision: string; workspace_id: string; agent_id: string;
  logical_runtime_id: string; runtime_public_key: string; allowed_translator_id: string | null;
  observed_at: string; valid_until: string;
}
export interface ResolutionRequest {
  purpose: "op-runtime-enrollment:resolve"; operation: "enroll" | "renew" | "send";
  approved_enrollment_ref: string; workspace_id: string; agent_id: string;
  runtime_public_key: string; sender_incarnation_id: string | null;
}
export type EnrollmentResolver = (request: ResolutionRequest) => Promise<EnrollmentResolution>;
export interface EngineResponse { status: number; body: unknown; retryAfter?: string }
/** Exact bytes, pinned actor credential, no workspace-key recovery and no automatic takeover. */
export interface OpEnginePort {
  request(method: string, path: string, actorToken: string, body?: string, headers?: Record<string, string>): Promise<EngineResponse>;
}
function httpsOrigin(value: string): string {
  const u = new URL(value);
  if (u.protocol !== "https:" || u.origin !== value || u.username || u.password) throw unavailable();
  return value;
}
export function opEngineHttp(origin: string, fetchImpl: typeof fetch = fetch): OpEnginePort {
  httpsOrigin(origin);
  return { async request(method, path, token, body, headers = {}) {
    if (!path.startsWith("/v1/") || /[?#]/.test(path)) throw invalid();
    try {
      const response = await fetchImpl(`${origin}${path}`, { method, redirect: "error", signal: AbortSignal.timeout(5000),
        headers: { ...headers, authorization: `Bearer ${token}`, ...(body === undefined ? {} : { "content-type": "application/json" }) }, body });
      if (response.status === 401 || response.status === 429) {
        await response.body?.cancel().catch(() => {});
        return { status: response.status, body: null, retryAfter: response.headers.get("retry-after") ?? undefined };
      }
      const text = new TextDecoder("utf-8", { fatal: true }).decode(await readOpBytes(response.body, 1_000_000));
      let parsed: unknown = null;
      try { parsed = text ? JSON.parse(text) : null; } catch { if (response.ok) throw unavailable(); }
      return { status: response.status, body: parsed, retryAfter: response.headers.get("retry-after") ?? undefined };
    } catch { throw unavailable(); }
  } };
}
export function opControlHttp(endpoint: string, serviceToken: string, fetchImpl: typeof fetch = fetch): EnrollmentResolver {
  const u = new URL(endpoint);
  if (u.protocol !== "https:" || u.username || u.password || u.search || u.hash || u.pathname !== "/internal/v1/op-runtime-enrollments/resolve" || !serviceToken || /\s/.test(serviceToken)) throw unavailable();
  return async (request) => {
    try {
      const response = await fetchImpl(u, { method: "POST", redirect: "error", signal: AbortSignal.timeout(5000),
        headers: { authorization: `Bearer ${serviceToken}`, "content-type": "application/json" }, body: JSON.stringify(request) });
      if (!response.ok) throw unavailable();
      return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(await readOpBytes(response.body, 64000))) as EnrollmentResolution;
    } catch { throw unavailable(); }
  };
}
export function intentTranscript(p: RuntimeProof): string {
  return JSON.stringify(["relaycast.op-sender.intent.v3", p.workspace_id, p.agent_id, p.incarnation_id, p.request_key, "POST", p.path, p.body_sha256]);
}
export interface FrozenMapping {
  path: string; body: string; targetKind: "agent" | "parent"; targetId: string;
  translatorId: string;
  /** Exact content the first classifier authorized, before Gate stamps provenance. */
  classificationContent: string;
  /** ACL resource at first admission, not a newly resolved name on retry. */
  targetName: string; revision: string;
}
export interface PreparedIntent {
  proof: RuntimeProof; proofHeader: string; fingerprint: string; record: RuntimeRecord;
  mapping?: FrozenMapping; actorToken: string;
}
interface TokenBinding { workspace: string; actor: string; epoch: string; enrollment: string; publicKey: string }
export interface OpSenderConfig {
  workspaceId: string; translatorId: string; keyId: string; key: string; engineOrigin: string;
  store: Store; box: SecretBox; upstream: RelaycastUpstream; control: EnrollmentResolver; engine?: OpEnginePort; now?: () => number;
}
const dataOf = (v: unknown): unknown => {
  if (!object(v)) return v;
  // Never discard an explicit upstream refusal just because its data has
  // the shape of a successful DTO. Raw DTO responses remain supported.
  if ((Object.hasOwn(v, "ok") && v.ok !== true) || (Object.hasOwn(v, "error") && v.error != null)) throw unavailable();
  return Object.hasOwn(v, "data") ? v.data : v;
};

export class OpSenderAdapter {
  private readonly engine: OpEnginePort;
  private readonly now: () => number;
  constructor(readonly config: OpSenderConfig) {
    if (!ascii(config.workspaceId) || !ascii(config.translatorId) || !ascii(config.keyId) || !config.control) throw unavailable();
    httpsOrigin(config.engineOrigin); binary(config.key, 32);
    this.engine = config.engine ?? opEngineHttp(config.engineOrigin);
    this.now = config.now ?? Date.now;
  }
  private async request(method: string, path: string, token: string, body?: string, headers?: Record<string, string>): Promise<EngineResponse> {
    let result: EngineResponse;
    try { result = await this.engine.request(method, path, token, body, headers); } catch { throw unavailable(); }
    if (result.status >= 200 && result.status < 300) {
      // Validate every protected success, including directory/parent preflights
      // whose downstream consumers also serve the legacy unqualified proxy.
      dataOf(result.body);
      return result;
    }
    // Non-success envelopes intentionally carry ok:false/error. Unwrap them
    // only for the existing scrubbed refusal mapping; dataOf validates success.
    const data = object(result.body) && !Object.hasOwn(result.body, "error") && Object.hasOwn(result.body, "data") ? result.body.data : result.body;
    const code = object(data) && object(data.error) && typeof data.error.code === "string" ? data.error.code : "";
    const statuses: Record<string, number> = { sender_incarnation_unavailable: 503, sender_incarnation_invalid: 403, sender_incarnation_stale: 409, sender_enrollment_conflict: 409, idempotency_key_reused: 409, sender_original_unavailable: 410 };
    if (result.status === 429) return { status: 429, body: { ok: false, error: { code: "rate_limited" } }, retryAfter: /^\d{1,4}$/.test(result.retryAfter ?? "") ? result.retryAfter : undefined };
    if (result.status === 401) return { status: 401, body: { ok: false, error: { code: "unauthorized" } } };
    if (result.status === 404) return { status: 404, body: { ok: false, error: { code: "relaygate_not_found" } } };
    const status = Object.hasOwn(statuses, code) ? statuses[code] : 503;
    return { status, body: { ok: false, error: { code: Object.hasOwn(statuses, code) ? code : "sender_incarnation_unavailable" } }, retryAfter: status === 503 ? "1" : undefined };
  }
  private pinned(agent: Agent) {
    const pinned = this.config.upstream.pinnedAgent(agent);
    if (!pinned || !numeric(pinned.id)) throw unavailable();
    return pinned;
  }
  /** Authorization reads use the same protected origin/redirect policy as dispatch. */
  async read(intent: PreparedIntent, path: string): Promise<EngineResponse> {
    const result = await this.request("GET", path, intent.actorToken);
    if (result.status >= 200 && result.status < 300 && result.status !== 200) throw unavailable();
    return result;
  }
  async recipient(intent: PreparedIntent, name: string): Promise<EngineResponse> {
    // Existing directory reads require the workspace credential. Keep it on the
    // explicitly configured HTTPS Engine port, never the legacy proxy origin.
    if (!/^[A-Za-z0-9._:-]{1,128}$/.test(name) || name === "." || name === "..") throw invalid();
    const response = await this.request("GET", `/v1/agents/${encodeURIComponent(name)}`, this.config.upstream.cfg.workspaceKey);
    if (response.status !== 200) {
      if (response.status >= 200 && response.status < 300) throw unavailable();
      throw new OpSenderRefusal(response);
    }
    return response;
  }
  private async resolve(record: RuntimeRecord, operation: "enroll" | "renew" | "send", epoch: string | null): Promise<EnrollmentResolution> {
    const request: ResolutionRequest = { purpose: "op-runtime-enrollment:resolve", operation, approved_enrollment_ref: record.approved_enrollment_ref,
      workspace_id: this.config.workspaceId, agent_id: record.agent_id, runtime_public_key: record.runtime_public_key, sender_incarnation_id: epoch };
    let value: EnrollmentResolution;
    try { value = await this.config.control(request); } catch { throw unavailable(); }
    const fields = ["active", "enrollment_ref", "revision", "workspace_id", "agent_id", "logical_runtime_id", "runtime_public_key", "allowed_translator_id", "observed_at", "valid_until"];
    const at = this.now(), observed = Date.parse(value?.observed_at), until = Date.parse(value?.valid_until);
    if (!object(value) || !exact(value, fields) || value.active !== true || value.enrollment_ref !== record.approved_enrollment_ref || value.workspace_id !== this.config.workspaceId || value.agent_id !== record.agent_id || value.runtime_public_key !== record.runtime_public_key || value.allowed_translator_id !== this.config.translatorId || !ascii(value.revision) || !ascii(value.logical_runtime_id) || !Number.isFinite(observed) || !Number.isFinite(until) || observed > at || until <= at || until - observed > 60000) throw unavailable();
    return value;
  }
  private binding(tokenHash: string): TokenBinding | undefined {
    const value = this.config.store.opSenderBinding(tokenHash);
    return value ? JSON.parse(value) as TokenBinding : undefined;
  }
  private completeEnrollment(tokenHash: string, requestId: string, fingerprint: string, result: EngineResponse): EngineResponse {
    const stored = this.config.store.putOpSenderEnrollment(tokenHash, requestId, fingerprint, this.config.box.seal(JSON.stringify(result)));
    if (stored.fingerprint !== fingerprint || !stored.sealedResult) throw new OpSenderError(409, "sender_enrollment_conflict");
    return JSON.parse(this.config.box.open(stored.sealedResult)) as EngineResponse;
  }
  private validateRecord(v: unknown, actor: string, epoch: string, lifecycle = false): RuntimeRecord {
    const fields = ["id", "issued_at", "workspace_id", "agent_id", "approved_enrollment_ref", "runtime_public_key"];
    if (!object(v) || !exact(v, [...fields, ...(Object.hasOwn(v, "retired_at") ? ["retired_at"] : [])]) || v.id !== epoch || v.workspace_id !== this.config.workspaceId || v.agent_id !== actor || !ascii(v.approved_enrollment_ref) || typeof v.issued_at !== "string" || !Number.isFinite(Date.parse(v.issued_at)) || (v.retired_at !== undefined && v.retired_at !== null && (typeof v.retired_at !== "string" || !Number.isFinite(Date.parse(v.retired_at))))) throw unavailable();
    try { binary(v.runtime_public_key, 32); } catch { throw unavailable(); }
    if (lifecycle && !Object.hasOwn(v, "retired_at")) throw unavailable();
    return v as unknown as RuntimeRecord;
  }
  async enrollment(agent: Agent, tokenHash: string, path: string, raw: string): Promise<EngineResponse> {
    const pinned = this.pinned(agent);
    let body: EnrollmentRequest;
    try { body = JSON.parse(raw) as EnrollmentRequest; } catch { throw invalid(); }
    const challenge = path.endsWith("/challenge");
    if (!object(body) || !exact(body, ["operation", "enrollment_request_id", "approved_enrollment_ref", "runtime_public_key", "expected_current_id", ...(challenge ? [] : ["challenge_id", "signature"])]) || !["enroll", "renew", "retire"].includes(body.operation) || !ascii(body.enrollment_request_id) || !ascii(body.approved_enrollment_ref) || !(body.expected_current_id === null || ascii(body.expected_current_id))) throw invalid();
    binary(body.runtime_public_key, 32);
    if (!challenge) { binary(body.signature, 64); if (!ascii(body.challenge_id)) throw invalid(); }
    const priorResult = this.config.store.opSenderEnrollment(tokenHash, body.enrollment_request_id);
    if (!challenge && priorResult) {
      if (priorResult.fingerprint !== digest(raw)) throw new OpSenderError(409, "sender_enrollment_conflict");
      if (priorResult.sealedResult) return JSON.parse(this.config.box.open(priorResult.sealedResult)) as EngineResponse;
    }
    const prior = this.binding(tokenHash);
    if (prior && !(!challenge && priorResult?.fingerprint === digest(raw)) && (prior.workspace !== this.config.workspaceId || prior.actor !== pinned.id || prior.epoch !== body.expected_current_id || prior.publicKey !== body.runtime_public_key || prior.enrollment !== body.approved_enrollment_ref || body.operation === "enroll")) throw new OpSenderError(409, "sender_enrollment_conflict");
    const record: RuntimeRecord = { id: body.expected_current_id ?? "", issued_at: "", workspace_id: this.config.workspaceId, agent_id: pinned.id, approved_enrollment_ref: body.approved_enrollment_ref, runtime_public_key: body.runtime_public_key };
    // Retirement can always safely reduce authority; Engine verifies the signed current-key challenge.
    const approval = body.operation !== "retire" ? await this.resolve(record, body.operation, body.expected_current_id) : undefined;
    if (!challenge) {
      if (!prior) {
        const family = digest(JSON.stringify([this.config.workspaceId, pinned.id, body.operation, body.approved_enrollment_ref, body.runtime_public_key, body.expected_current_id]));
        if (!this.config.store.claimOpSenderToken(tokenHash, family)) throw new OpSenderError(409, "sender_enrollment_conflict");
      }
      this.config.store.putOpSenderEnrollment(tokenHash, body.enrollment_request_id, digest(raw), "");
      if (this.config.store.opSenderEnrollment(tokenHash, body.enrollment_request_id)?.fingerprint !== digest(raw)) throw new OpSenderError(409, "sender_enrollment_conflict");
    }
    if (approval && Date.parse(approval.valid_until) <= this.now()) throw unavailable();
    const response = await this.request("POST", path, pinned.token, raw);
    if (response.status >= 200 && response.status < 300 && response.status !== 200) throw unavailable();
    if (challenge && response.status >= 200 && response.status < 300) {
      const value = dataOf(response.body);
      if (!object(value) || !exact(value, ["challenge_id", "challenge", "expires_at", "workspace_id", "agent_id"]) || !ascii(value.challenge_id) || value.workspace_id !== this.config.workspaceId || value.agent_id !== pinned.id || typeof value.expires_at !== "string") throw unavailable();
      try { binary(value.challenge, 32); } catch { throw unavailable(); }
      const remaining = Date.parse(value.expires_at) - this.now();
      if (!Number.isFinite(remaining) || remaining <= 0 || remaining > 60000) throw unavailable();
      return { status: response.status, body: { ok: true, data: value } };
    }
    if (response.status < 200 || response.status >= 300) return response;
    const data = dataOf(response.body);
    if (!object(data) || !exact(data, ["sender_incarnation", ...(body.operation === "retire" ? ["retired"] : [])]) || (body.operation === "retire" && data.retired !== true)) throw unavailable();
    const result = object(data) ? data.sender_incarnation : undefined;
    if (!object(result) || !ascii(result.id)) throw unavailable();
    const enrolled = this.validateRecord(result, pinned.id, result.id);
    if (enrolled.runtime_public_key !== body.runtime_public_key || enrolled.approved_enrollment_ref !== body.approved_enrollment_ref || (body.operation !== "enroll" && enrolled.id !== body.expected_current_id)) throw unavailable();
    const normalized = { status: response.status, body: { ok: true, data } };
    if (body.operation === "retire") {
      return this.completeEnrollment(tokenHash, body.enrollment_request_id, digest(raw), normalized);
    }
    const binding: TokenBinding = { workspace: this.config.workspaceId, actor: pinned.id, epoch: enrolled.id, enrollment: enrolled.approved_enrollment_ref, publicKey: enrolled.runtime_public_key };
    if (!this.config.store.bindOpSenderToken(tokenHash, JSON.stringify(binding))) throw new OpSenderError(409, "sender_enrollment_conflict");
    return this.completeEnrollment(tokenHash, body.enrollment_request_id, digest(raw), normalized);
  }
  private validateOutcome(result: EngineResponse): { status: "missing" } | { status: "accepted"; message_id: string; outcome: Record<string, unknown> } {
    const value = dataOf(result.body);
    if (result.status !== 200 || !object(value)) throw unavailable();
    if (value.status === "missing" && exact(value, ["status"])) return { status: "missing" };
    if (value.status === "accepted" && exact(value, ["status", "message_id", "outcome"]) && numeric(value.message_id) && object(value.outcome) && value.outcome.id === value.message_id && !Object.hasOwn(value.outcome, "error")) return value as { status: "accepted"; message_id: string; outcome: Record<string, unknown> };
    throw unavailable();
  }
  async outcome(agent: Agent, raw: string): Promise<EngineResponse> {
    const pinned = this.pinned(agent);
    let body: unknown; try { body = JSON.parse(raw); } catch { throw invalid(); }
    if (!object(body) || !exact(body, ["request_key", "incarnation_id", "original_proof_sha256"]) || !ascii(body.request_key) || !ascii(body.incarnation_id) || typeof body.original_proof_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(body.original_proof_sha256)) throw invalid();
    const result = await this.request("POST", "/v1/agent/sender-incarnation/outcome", pinned.token, raw);
    if (result.status !== 200) {
      if (result.status >= 200 && result.status < 300) throw unavailable();
      return result;
    }
    return { status: 200, body: { ok: true, data: this.validateOutcome(result) } };
  }
  mappingForOutcome(agent: Agent, raw: string): FrozenMapping | undefined {
    const pinned = this.pinned(agent);
    let body: unknown; try { body = JSON.parse(raw); } catch { throw invalid(); }
    if (!object(body) || !exact(body, ["request_key", "incarnation_id", "original_proof_sha256"]) || !ascii(body.request_key) || !ascii(body.incarnation_id) || typeof body.original_proof_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(body.original_proof_sha256)) throw invalid();
    const saved = this.config.store.opSenderMapping(this.config.workspaceId, pinned.id, body.request_key);
    if (!saved) return undefined;
    if (saved.fingerprint !== body.original_proof_sha256) throw new OpSenderError(409, "idempotency_key_reused");
    return JSON.parse(this.config.box.open(saved.sealed)) as FrozenMapping;
  }
  async publicRecord(agent: Agent, epoch: string): Promise<EngineResponse> {
    const pinned = this.pinned(agent);
    if (!ascii(epoch)) throw invalid();
    const result = await this.request("GET", `/v1/agent/sender-incarnations/${encodeURIComponent(epoch)}`, pinned.token);
    if (result.status === 200) return { status: 200, body: { ok: true, data: this.validateRecord(dataOf(result.body), pinned.id, epoch, true) } };
    if (result.status >= 200 && result.status < 300) throw unavailable();
    return result;
  }
  async prepare(agent: Agent, tokenHash: string, headers: Headers, path: string, raw: string): Promise<PreparedIntent> {
    const pinned = this.pinned(agent);
    const encoded = headers.get(PROOF) ?? "";
    if (encoded.length > 8192) throw invalid();
    let proof: RuntimeProof;
    try { proof = JSON.parse(binary(encoded).toString("utf8")) as RuntimeProof; } catch { throw invalid(); }
    if (!object(proof) || !exact(proof, ["v", "workspace_id", "agent_id", "incarnation_id", "request_key", "method", "path", "body_sha256", "signature"]) || proof.v !== 3 || proof.workspace_id !== this.config.workspaceId || proof.agent_id !== pinned.id || proof.incarnation_id !== headers.get(INCARNATION) || !ascii(proof.incarnation_id) || !ascii(proof.request_key) || proof.request_key !== headers.get("idempotency-key") || proof.method !== "POST" || proof.path !== path || !/^\/v1\/(?:dm|messages\/[0-9]{1,32}\/replies)$/.test(path) || proof.body_sha256 !== digest(raw)) throw invalid();
    const bound = this.binding(tokenHash);
    if (!bound || bound.workspace !== proof.workspace_id || bound.actor !== proof.agent_id || bound.epoch !== proof.incarnation_id) throw invalid();
    const response = await this.request("GET", `/v1/agent/sender-incarnations/${encodeURIComponent(proof.incarnation_id)}`, pinned.token);
    if (response.status !== 200) {
      if (response.status >= 200 && response.status < 300) throw unavailable();
      throw new OpSenderRefusal(response);
    }
    const record = this.validateRecord(dataOf(response.body), pinned.id, proof.incarnation_id, true);
    if (record.runtime_public_key !== bound.publicKey || record.approved_enrollment_ref !== bound.enrollment) throw unavailable();
    const key = createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), binary(record.runtime_public_key, 32)]), format: "der", type: "spki" });
    if (!verify(null, Buffer.from(intentTranscript(proof)), key, binary(proof.signature, 64))) throw invalid();
    const fingerprint = digest(intentTranscript(proof));
    const stored = this.config.store.opSenderMapping(proof.workspace_id, proof.agent_id, proof.request_key);
    if (stored && stored.fingerprint !== fingerprint) throw new OpSenderError(409, "idempotency_key_reused");
    const mapping = stored ? JSON.parse(this.config.box.open(stored.sealed)) as FrozenMapping : undefined;
    return { proof, proofHeader: encoded, fingerprint, record, mapping, actorToken: pinned.token };
  }
  legacyConflict(agent: Agent, key: string | undefined): boolean {
    const pinned = this.config.upstream.pinnedAgent(agent);
    return !!key && !!pinned && !!this.config.store.opSenderMapping(this.config.workspaceId, pinned.id, key);
  }
  async send(intent: PreparedIntent, proposed: FrozenMapping): Promise<EngineResponse> {
    const { proof } = intent;
    const saved = this.config.store.reserveOpSenderMapping(proof.workspace_id, proof.agent_id, proof.request_key, intent.fingerprint, this.config.box.seal(JSON.stringify(proposed)));
    if (saved.fingerprint !== intent.fingerprint) throw new OpSenderError(409, "idempotency_key_reused");
    const mapping = JSON.parse(this.config.box.open(saved.sealed)) as FrozenMapping;
    // A concurrent first mapping must never dispatch to a target this request did not authorize.
    if (JSON.stringify(mapping) !== JSON.stringify(proposed)) throw new OpSenderError(409, "idempotency_key_reused");
    const outcome = await this.request("POST", "/v1/agent/sender-incarnation/outcome", intent.actorToken,
      JSON.stringify({ request_key: proof.request_key, incarnation_id: proof.incarnation_id, original_proof_sha256: intent.fingerprint }));
    if (outcome.status !== 200) {
      if (outcome.status >= 200 && outcome.status < 300) throw unavailable();
      return outcome;
    }
    const resolved = this.validateOutcome(outcome);
    if (resolved.status === "accepted") return { status: 200, body: { ok: true, data: resolved.outcome } };
    if (mapping.translatorId !== this.config.translatorId) throw unavailable();
    if (intent.record.retired_at) throw new OpSenderError(409, "sender_incarnation_stale");
    const approval = await this.resolve(intent.record, "send", proof.incarnation_id);
    const at = this.now();
    if (Date.parse(approval.valid_until) <= at) throw unavailable();
    const issued_at = new Date(at).toISOString(), expires_at = new Date(Math.min(at + 30000, Date.parse(approval.valid_until))).toISOString();
    const claims = { v: 3, translator_id: mapping.translatorId, key_id: this.config.keyId, audience: this.config.engineOrigin, purpose: "op-sender:attest", issued_at, expires_at,
      original_proof_sha256: intent.fingerprint, final_path: mapping.path, final_body_sha256: digest(mapping.body), target_kind: mapping.targetKind, target_id: mapping.targetId, mapping_revision: mapping.revision };
    const transcript = JSON.stringify(["relaycast.op-sender.translation.v3", claims.translator_id, claims.key_id, claims.audience, claims.purpose, issued_at, expires_at,
      proof.workspace_id, proof.agent_id, proof.incarnation_id, proof.request_key, intent.fingerprint, "POST", mapping.path, claims.final_body_sha256, mapping.targetKind, mapping.targetId, mapping.revision]);
    const signature = createHmac("sha256", binary(this.config.key, 32)).update(transcript).digest("base64url");
    const translation = Buffer.from(JSON.stringify({ ...claims, signature })).toString("base64url");
    const result = await this.request("POST", mapping.path, intent.actorToken, mapping.body, { "idempotency-key": proof.request_key, [INCARNATION]: proof.incarnation_id, [PROOF]: intent.proofHeader, [TRANSLATION]: translation });
    if (result.status >= 200 && result.status < 300) {
      const receipt = dataOf(result.body);
      if (result.status !== 201 || !object(receipt) || !numeric(receipt.id) || Object.hasOwn(receipt, "error")) throw unavailable();
      return { status: 201, body: { ok: true, data: receipt } };
    }
    return result;
  }
}
