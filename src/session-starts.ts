import { randomUUID } from "node:crypto";
import { otherSecrets } from "./service-principals.js";
import type { SessionStart, Store } from "./store.js";

/**
 * Tells relay-control that a session just started (`session.created.v1`), so its workspace's default audience can
 * apply (docs/session-starts.md). Off unless configured, and only for the organizations named.
 *
 * A first upload does not show that a session is new: it can be old history. So a first claim only opens a question,
 * and the session's own records answer it. Without a clear yes nothing is sent and the session stays private.
 */

const INTAKE_PATH = "/internal/v1/events/session-created";
/** A session started at most this long before relaygate first saw it, and its records say so within the same time. */
export const FRESH_MS = 15 * 60_000;
/** A computer's clock may run this far ahead. */
const SKEW_MS = 2 * 60_000;
/** The event waits this long, so an older record in the next batch can still stop it. */
export const SETTLE_MS = 5_000;
/** An event not delivered by then is dropped: a session isn't opened to a group a day after the fact. */
const GIVE_UP_MS = 24 * 3_600_000;
const KEEP_MS = 7 * 24 * 3_600_000;
const SEND_TIMEOUT_MS = 10_000;
const PARALLEL = 16;
/**
 * Harnesses whose session record keeps the earliest time in the whole transcript. Grok's moves forward when it
 * compacts, so it can make an old session look new; the others haven't been checked.
 */
const HARNESSES = new Set(["claude", "codex", "cursor"]);
/** When a delivery record happened. `updated_ms` and `last_activity_ms` say nothing about a start. */
const TIMES = ["ts_ms", "timestamp_ms", "created_ms", "spawned_at_ms", "first_activity_ms"];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface SessionStartsConfig {
  url: string;
  secret: string;
  /** Organization ids, lowercase, or only `*`: every organization. */
  organizations: ReadonlySet<string>;
}

/** The three settings together, or none of them. Returns the error instead of exiting, so it can be tested. */
export function sessionStartsFrom(env: Record<string, string | undefined>): { config?: SessionStartsConfig; error?: string } {
  const url = (env.RELAYCONTROL_SESSION_CREATED_URL ?? "").trim();
  const secret = (env.RELAYCONTROL_SESSION_CREATED_SECRET ?? "").trim();
  const named = (env.RELAYGATE_SESSION_CREATED_ORGANIZATIONS ?? "").split(",").map((o) => o.trim().toLowerCase()).filter(Boolean);
  if (!url && !secret && named.length === 0) return {};
  if (!url || !secret || named.length === 0) {
    return { error: "session starts need RELAYCONTROL_SESSION_CREATED_URL, RELAYCONTROL_SESSION_CREATED_SECRET and RELAYGATE_SESSION_CREATED_ORGANIZATIONS together" };
  }
  if (!(named.length === 1 && named[0] === "*") && !named.every((o) => UUID.test(o))) return { error: "RELAYGATE_SESSION_CREATED_ORGANIZATIONS must be comma-separated organization UUIDs, or * alone" };
  let target: URL | undefined;
  try {
    target = new URL(url);
  } catch {
    /* reported below */
  }
  if (!target || !/^https?:$/.test(target.protocol) || target.username || target.password || target.search || target.hash || target.pathname !== INTAKE_PATH) {
    return { error: `RELAYCONTROL_SESSION_CREATED_URL must be an http(s) URL ending in ${INTAKE_PATH}` };
  }
  if (secret.length < 32) return { error: "RELAYCONTROL_SESSION_CREATED_SECRET must be at least 32 characters" };
  if (otherSecrets(env, "RELAYCONTROL_SESSION_CREATED_SECRET").includes(secret)) return { error: "RELAYCONTROL_SESSION_CREATED_SECRET must differ from every other relaygate secret" };
  // The client certificate is only ever presented to the Control origin it was issued for.
  if (env.RELAYCONTROL_CLIENT_CERT_FILE && target.origin !== new URL(env.RELAYCONTROL_INTROSPECT_URL ?? url).origin) {
    return { error: "with a Control client certificate, RELAYCONTROL_SESSION_CREATED_URL must have the origin of RELAYCONTROL_INTROSPECT_URL" };
  }
  return { config: { url: target.href, secret, organizations: new Set(named) } };
}

export interface StartCaller {
  orgId: string;
  workspaceId: string;
  userId: string;
}

/** Whether session starts are on for this organization: it is listed, or `*` lists every one. */
const configured = (cfg: SessionStartsConfig, orgId: string): boolean => cfg.organizations.has("*") || cfg.organizations.has(orgId.toLowerCase());

/** Who a first claim can be announced for: a person's own Desktop, in a configured organization, under Control's ids. */
export function startCaller(cfg: SessionStartsConfig | undefined, who: { orgId?: string; workspaceId?: string; userId?: string; kind?: string }): StartCaller | undefined {
  const { orgId, workspaceId, userId } = who;
  if (!cfg || who.kind !== "device" || !orgId || !workspaceId || !userId || !configured(cfg, orgId)) return undefined;
  return [orgId, workspaceId, userId].every((id) => UUID.test(id)) ? { orgId, workspaceId, userId } : undefined;
}

type DeliveryRecord = { session_id?: unknown; kind?: unknown; operation?: unknown; source?: unknown; payload?: Record<string, unknown> | null };

/** Reads an accepted batch for sessions whose start is still open. Old, conflicting or unclear evidence ends it. */
export function noteSessionRecords(store: Store, caller: StartCaller, records: readonly DeliveryRecord[], now = Date.now()): void {
  const bySession = new Map<string, DeliveryRecord[]>();
  for (const r of records) {
    const id = String(r.session_id);
    const group = bySession.get(id);
    if (group) group.push(r);
    else bySession.set(id, [r]);
  }
  for (const [id, own] of bySession) {
    const start = store.sessionStart(id);
    if (!start || (start.state !== "waiting" && start.state !== "queued")) continue;
    const refused = judge(start, caller, own, now);
    if (typeof refused === "string") {
      store.endSessionStart(id, "refused", refused, now);
      continue;
    }
    if (start.state === "queued") continue;
    const { harness, started, content } = refused;
    // Kept with the queued event too: a second harness in a later batch still stops it.
    store.noteSessionStart(id, { harness, started, content });
    if (!started || !content) continue;
    const event = {
      type: "session.created.v1", event_id: randomUUID(), org_id: start.orgId, workspace_id: start.workspaceId, harness,
      canonical_session_id: id, creator_user_id: start.userId, attribution: "verified", source: "live",
      accepted_at: new Date(start.claimedAt).toISOString(),
    };
    store.queueSessionStart(id, event.event_id, JSON.stringify(event), now + SETTLE_MS);
  }
}

/** What is known after these records, or the reason the session is not (surely) new. */
function judge(start: SessionStart, caller: StartCaller, records: readonly DeliveryRecord[], now: number): string | { harness: string | null; started: boolean; content: boolean } {
  if (caller.userId !== start.userId || caller.workspaceId !== start.workspaceId || caller.orgId !== start.orgId) return "another_uploader";
  if (start.state === "waiting" && now - start.claimedAt > FRESH_MS) return "no_evidence";
  let { harness, started, content } = start;
  for (const r of records) {
    // A deleted row carries no content and no time.
    if (r.operation === "delete") continue;
    if (r.operation !== "upsert" || typeof r.source !== "string") return "unclear_record";
    if (harness !== null && harness !== r.source) return "several_harnesses";
    harness = r.source;
    if (!HARNESSES.has(harness)) return "harness_not_supported";
    const times = TIMES.map((field) => r.payload?.[field]).filter((v) => v !== undefined && v !== null && v !== 0);
    for (const t of times) {
      if (typeof t !== "number" || !Number.isFinite(t)) return "unclear_time";
      if (t < start.claimedAt - FRESH_MS) return "older_than_upload";
      if (t > now + SKEW_MS) return "time_in_future";
    }
    if (r.kind === "session" && typeof r.payload?.first_activity_ms === "number" && r.payload.first_activity_ms > 0) started = true;
    if ((r.kind === "session_event" || r.kind === "history") && times.length > 0) content = true;
  }
  return { harness, started, content };
}

/** Delivers queued events, at least once, with the same bytes each time. The queue is in the database. */
export class SessionStartSender {
  private running = false;
  private timer: ReturnType<typeof setInterval> | undefined;

  constructor(private readonly store: Store, private readonly cfg: SessionStartsConfig, private readonly opts: { fetch?: typeof fetch; now?: () => number } = {}) {}

  start(everyMs = 1_000): void {
    this.timer = setInterval(() => void this.tick(), everyMs).unref();
  }

  stop(): void {
    clearInterval(this.timer);
  }

  async tick(): Promise<void> {
    if (this.running) return;
    this.running = true;
    try {
      const at = this.now();
      this.store.expireSessionStarts(at - FRESH_MS, at - KEEP_MS, at);
      await Promise.all(this.store.dueSessionStarts(at, PARALLEL).map((start) => this.send(start)));
    } catch (error) {
      console.error(JSON.stringify({ msg: "session start sweep failed", error: (error as Error).message }));
    } finally {
      this.running = false;
    }
  }

  private now(): number {
    return (this.opts.now ?? Date.now)();
  }

  private async send(start: SessionStart): Promise<void> {
    const { store, cfg } = this;
    const end = (state: "sent" | "refused", reason: string) => {
      store.endSessionStart(start.sessionId, state, reason, this.now());
      console.log(JSON.stringify({ msg: "session start", event: start.eventId, state, reason, attempts: start.attempts + (state === "sent" ? 1 : 0) }));
    };
    if (!configured(cfg, start.orgId)) return end("refused", "organization_not_configured");
    if (this.now() - start.claimedAt > GIVE_UP_MS) return end("refused", "not_delivered");
    // Someone chose this session's access, or it was erased: there is no default left to apply.
    if (store.sessionAccess(start.sessionId) || store.sessionTombstones(start.sessionId).length > 0) return end("refused", "access_already_set");
    let status: number | undefined;
    let outcome = "";
    try {
      const res = await (this.opts.fetch ?? fetch)(cfg.url, {
        method: "POST",
        redirect: "error",
        signal: AbortSignal.timeout(SEND_TIMEOUT_MS),
        headers: { authorization: `Bearer ${cfg.secret}`, "content-type": "application/json", "idempotency-key": start.eventId! },
        body: start.body!,
      });
      status = res.status;
      const answer = (await res.json().catch(() => null)) as { outcome?: unknown; error?: unknown } | null;
      outcome = [answer?.outcome, answer?.error].find((v): v is string => typeof v === "string" && /^[a-z_]{1,64}$/.test(v)) ?? "";
    } catch {
      /* no answer: the same bytes go again */
    }
    if (status !== undefined && status >= 200 && status < 300) return end("sent", outcome || "accepted");
    // Control's permanent answers: another event has this session, or the event is malformed.
    if (status === 409 || status === 422) return end("refused", outcome || `status_${status}`);
    // Everything else can heal: Control down, its intake off, or a secret not rotated yet.
    const wait = Math.min(1_000 * 2 ** Math.min(start.attempts, 9), 300_000);
    store.retrySessionStart(start.sessionId, this.now() + Math.round(wait * (0.5 + Math.random() / 2)));
    if (start.attempts % 10 === 0) console.error(JSON.stringify({ msg: "session start not delivered; will retry", event: start.eventId, status: status ?? "no answer", attempts: start.attempts + 1 }));
  }
}
