import { serve } from "@hono/node-server";
import { createApp, sweepDepartedOwners, sweepGuestKeys } from "./app.js";
import { classifierFromPolicy, type Classifier } from "./classifier.js";
import { policyVersion, type Policy } from "./policy.js";
import { ControlPolicySource, FilePolicySource, type PolicySource } from "./policy-source.js";
import { NodeSockets } from "./realtime.js";
import { RelaycastUpstream } from "./relaycast.js";
import { routeSessionsHosts, sessionsAtRoot, stripInternalListener } from "./sessions.js";
import { writerSecretsFrom } from "./service-principals.js";
import { SessionStartSender, sessionStartsFrom } from "./session-starts.js";
import { controlClientFetch } from "./control-mtls.js";
import { ControlAuth } from "./control.js";
import { SecretBox, Store } from "./store.js";
import { validateUpstreamAssertionKey } from "./upstream-assertion.js";

const controlFetch = controlClientFetch(process.env);
const policyPath = process.env.RELAYGATE_POLICY;
const policyUrl = process.env.RELAYCONTROL_POLICY_URL;
if (!policyPath === !policyUrl) {
  console.error("set exactly one policy source: RELAYGATE_POLICY (a JSON file) or RELAYCONTROL_POLICY_URL (pulled from relay-control)");
  process.exit(1);
}
const policySecret = process.env.RELAYCONTROL_POLICY_SECRET ?? "";
if (policyUrl && policySecret.length < 32) {
  console.error("RELAYCONTROL_POLICY_URL needs RELAYCONTROL_POLICY_SECRET (at least 32 characters)");
  process.exit(1);
}
const dbPath = process.env.RELAYGATE_DB ?? "/data/relaygate.db";
const port = Number(process.env.PORT ?? 8080);
const reloadMs = Number(process.env.RELAYGATE_POLICY_RELOAD_MS ?? 5000);

/** An integer from 0 to `max` from the environment, or the default; anything else stops startup. */
function envCount(name: string, fallback: number, max: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === "") return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 0 || n > max) {
    console.error(`${name} must be an integer from 0 (off) to ${max}`);
    process.exit(1);
  }
  return n;
}
const audit = {
  coalesceSeconds: envCount("RELAYGATE_AUDIT_COALESCE_SECONDS", 60, 86_400),
  retentionDays: envCount("RELAYGATE_AUDIT_RETENTION_DAYS", 30, 36_500),
  maxRows: envCount("RELAYGATE_AUDIT_MAX_ROWS", 1_000_000, 1_000_000_000),
};
const auditPruneSeconds = envCount("RELAYGATE_AUDIT_PRUNE_INTERVAL_SECONDS", 600, 86_400);

const store = new Store(dbPath);
store.configureAudit(audit);
// A file must parse at startup. relay-control may be down: relaygate starts from its cached copy, or refuses
// everything (503) until the first good pull.
const source: PolicySource = policyUrl ? new ControlPolicySource({ url: policyUrl, secret: policySecret }, store) : new FilePolicySource(policyPath!);
const classifiers = new WeakMap<Policy, Classifier>();
const policy = () => source.current();
const classifier = () => {
  const p = policy();
  let c = classifiers.get(p);
  if (!c) classifiers.set(p, (c = classifierFromPolicy(p)));
  return c;
};

const sweep = () => {
  let p: Policy;
  try {
    p = policy();
  } catch {
    return;
  }
  // Guest keys that were revoked or have expired end their tokens even if no one calls with them.
  const ended = sweepGuestKeys(store, p, Date.now());
  if (ended.length > 0) {
    console.log(JSON.stringify({ msg: "guest tokens ended", count: ended.length }));
    sockets?.revalidate();
  }
};
let refreshing = false;
const tick = async () => {
  if (refreshing) return;
  refreshing = true;
  try {
    const before = source.status().lastRejected?.at;
    if (await source.refresh()) {
      const p = policy();
      console.log(JSON.stringify({ msg: "policy applied", version: policyVersion(p), groups: p.groups.length, keys: p.enrollmentKeys.length }));
    } else if (source.status().lastRejected && source.status().lastRejected?.at !== before) {
      // Keep the last good policy if a new one doesn't verify or parse, so a bad edit never opens the gate.
      console.error(JSON.stringify({ msg: "policy rejected; keeping the policy in force", ...source.status().lastRejected }));
    }
    sweep();
  } catch (error) {
    // A poll never takes relaygate down; the policy in force stays.
    console.error(JSON.stringify({ msg: "policy poll failed", error: (error as Error).message }));
  } finally {
    refreshing = false;
  }
};
setInterval(() => void tick(), reloadMs).unref();
if (policyUrl) void tick();

const adminToken = process.env.RELAYGATE_ADMIN_TOKEN || undefined;
if (adminToken !== undefined && adminToken.length < 24) {
  console.error("RELAYGATE_ADMIN_TOKEN must be at least 24 characters");
  process.exit(1);
}
// The Relaycast proxy is on when RELAYCAST_URL is set; it needs the workspace key and a secret to seal agent tokens.
let relaycast: RelaycastUpstream | undefined;
if (process.env.RELAYCAST_URL) {
  const workspaceKey = process.env.RELAYCAST_WORKSPACE_KEY;
  const secret = process.env.RELAYGATE_SECRET;
  if (!workspaceKey || !secret || secret.length < 32) {
    console.error("RELAYCAST_URL needs RELAYCAST_WORKSPACE_KEY and RELAYGATE_SECRET (at least 32 characters)");
    process.exit(1);
  }
  relaycast = new RelaycastUpstream({ url: process.env.RELAYCAST_URL, workspaceKey, box: new SecretBox(secret) }, store);
}
// The Sessions proxy is on when SESSIONS_URL (or SESSIONS_UPLOAD_URL and SESSIONS_READ_URL) is set. relaygate
// forwards each caller's own Sessions credential; SESSIONS_TOKEN is an optional fallback for callers that send none.
let sessions: import("./sessions.js").SessionsConfig | undefined;
const { config: sessionStarts, error: sessionStartsError } = sessionStartsFrom(process.env);
if (sessionStartsError) {
  console.error(sessionStartsError);
  process.exit(1);
}
const uploadUrl = process.env.SESSIONS_UPLOAD_URL || process.env.SESSIONS_URL;
const readUrl = process.env.SESSIONS_READ_URL || process.env.SESSIONS_URL;
if (uploadUrl || readUrl) {
  if (!uploadUrl || !readUrl) {
    console.error("set SESSIONS_URL, or both SESSIONS_UPLOAD_URL and SESSIONS_READ_URL");
    process.exit(1);
  }
  const hosts = (process.env.SESSIONS_HOSTS ?? "").split(",").map((h) => h.trim()).filter(Boolean);
  const assertionKey = process.env.RELAYGATE_UPSTREAM_ASSERTION_KEY;
  const assertionKid = process.env.RELAYGATE_UPSTREAM_ASSERTION_KID;
  const assertionTtl = Number(process.env.RELAYGATE_UPSTREAM_ASSERTION_TTL_SECONDS ?? 30);
  let assertionError = !assertionKey !== !assertionKid || (assertionKid !== undefined && !/^[A-Za-z0-9._-]{1,64}$/.test(assertionKid)) || !Number.isInteger(assertionTtl) || assertionTtl < 5 || assertionTtl > 60;
  if (assertionKey) {
    try {
      validateUpstreamAssertionKey(assertionKey);
    } catch {
      assertionError = true;
    }
  }
  if (assertionError) {
    console.error("upstream assertions need RELAYGATE_UPSTREAM_ASSERTION_KEY (base64 PKCS#8 DER Ed25519 private key), RELAYGATE_UPSTREAM_ASSERTION_KID, and TTL 5..60 seconds");
    process.exit(1);
  }
  const claimCheck = process.env.SESSIONS_CLAIM_CHECK || "on";
  if (claimCheck !== "on" && claimCheck !== "off") {
    console.error("SESSIONS_CLAIM_CHECK is on (the default) or off");
    process.exit(1);
  }
  const mintSetting = process.env.SESSIONS_CLAIM_CHECK_MINT || "off";
  if (mintSetting !== "on" && mintSetting !== "off") {
    console.error("SESSIONS_CLAIM_CHECK_MINT is on or off (the default)");
    process.exit(1);
  }
  let mint: { secret: string; audience: string } | undefined;
  if (mintSetting === "on") {
    const secret = process.env.SESSIONS_INTERNAL_SECRET;
    const audience = process.env.SESSION_INGEST_AUDIENCE;
    if (claimCheck === "off" || !secret || !audience || !process.env.RELAYCONTROL_INTROSPECT_URL) {
      console.error("SESSIONS_CLAIM_CHECK_MINT needs SESSIONS_CLAIM_CHECK on, SESSIONS_INTERNAL_SECRET, RELAYCONTROL_INTROSPECT_URL and SESSION_INGEST_AUDIENCE");
      process.exit(1);
    }
    mint = { secret, audience };
  }
  if (claimCheck === "off") console.error(JSON.stringify({ msg: "SESSIONS_CLAIM_CHECK is off: a session already in Sessions with no owner here goes to whoever uploads to it first" }));
  sessions = {
    claimCheck: claimCheck === "off" ? "off" : { tokens: (process.env.SESSIONS_CLAIM_CHECK_TOKEN ?? "").split(",").map((t) => t.trim()).filter(Boolean), mint },
    uploadUrl,
    readUrl,
    token: process.env.SESSIONS_TOKEN || undefined,
    hosts,
    internalSecret: process.env.SESSIONS_INTERNAL_SECRET || undefined,
    corsOrigins: (process.env.SESSIONS_CORS_ORIGINS ?? "").split(",").map((o) => o.trim()).filter(Boolean),
    assertion: assertionKey && assertionKid ? { key: assertionKey, kid: assertionKid, ttlSeconds: assertionTtl } : undefined,
    accessWriters: accessWriterSecrets(),
    sessionStarts,
  };
}
// relay-control principals (desktop device tokens, dashboard read tokens) are on when the introspection URL is set.
let control: ControlAuth | undefined;
const shepherdHistory = process.env.RELAYGATE_SHEPHERD_HISTORY === "1";
if (shepherdHistory && !process.env.RELAYCONTROL_INTROSPECT_URL) {
  console.error("RELAYGATE_SHEPHERD_HISTORY needs RELAYCONTROL_INTROSPECT_URL");
  process.exit(1);
}
if (process.env.RELAYCONTROL_INTROSPECT_URL) {
  const secret = process.env.RELAYCONTROL_INTROSPECT_SECRET;
  const audience = process.env.SESSION_INGEST_AUDIENCE;
  if (!secret || !audience) {
    console.error("RELAYCONTROL_INTROSPECT_URL needs RELAYCONTROL_INTROSPECT_SECRET and SESSION_INGEST_AUDIENCE");
    process.exit(1);
  }
  control = new ControlAuth({
    fetch: controlFetch,
    shepherdHistory,
    shepherdHistorySecret: shepherdHistory ? process.env.RELAYGATE_SHEPHERD_HISTORY_SECRET : undefined,
    introspectUrl: process.env.RELAYCONTROL_INTROSPECT_URL,
    introspectSecret: secret,
    audience,
  }, store);
}
let sockets: NodeSockets | undefined;
const deps = { store, policy, classifier, policyStatus: () => source.status(), adminToken, relaycast, sessions, control, onTokensRevoked: () => sockets?.revalidate() };
const app = createApp(deps);

// The main listener never carries the internal-listener marker, whatever a client sends.
const fetchFn = stripInternalListener(sessions?.hosts?.length ? routeSessionsHosts(app.fetch, sessions.hosts) : app.fetch);
const server = serve({ fetch: fetchFn, port }, (info) => {
  console.log(JSON.stringify({ msg: "relaygate listening", port: info.port, policy_source: source.status().source, relaycast: !!relaycast, sessions: !!sessions, sessions_hosts: sessions?.hosts ?? [], control_principals: !!control }));
});
// An internal listener serving Sessions at its root, so a control plane that requires a bare-origin Sessions URL can
// point at relaygate (and mint read tokens through it). Keep it off any public route.
const sessionsPort = process.env.SESSIONS_PORT ? Number(process.env.SESSIONS_PORT) : undefined;
let sessionsServer: ReturnType<typeof serve> | undefined;
if (sessions && sessionsPort) {
  sessionsServer = serve({ fetch: sessionsAtRoot(app.fetch), port: sessionsPort }, (info) => {
    console.log(JSON.stringify({ msg: "relaygate sessions listener", port: info.port }));
  });
}
if (relaycast) {
  sockets = new NodeSockets(deps, relaycast);
  sockets.attach(server as unknown as import("node:http").Server);
}

// Sessions that just started, told to relay-control (docs/session-starts.md).
const startSender = sessions && sessionStarts ? new SessionStartSender(store, sessionStarts, { fetch: controlFetch }) : undefined;
startSender?.start();

// Agents of people who left: relay-control is asked about everyone behind a live agent token (docs/contract.md).
const membershipSweepSeconds = envCount("RELAYGATE_MEMBERSHIP_SWEEP_SECONDS", 60, 86_400);
let sweepingOwners = false;
let ownerSweepState = "ok";
async function sweepOwners(): Promise<void> {
  if (sweepingOwners || !control) return;
  sweepingOwners = true;
  let state = "ok";
  try {
    const ended = await sweepDepartedOwners({ ...deps, control });
    if (ended === undefined) state = "unsupported: upgrade relay-control; agents of people who leave keep access until then";
    else if (ended > 0) console.log(JSON.stringify({ msg: "agents of departed people ended", count: ended }));
  } catch (error) {
    state = `failed: ${(error as Error).message}`;
  } finally {
    sweepingOwners = false;
  }
  // Once per change, not once a minute.
  if (state !== ownerSweepState) (state === "ok" ? console.log : console.error)(JSON.stringify({ msg: "membership sweep", state }));
  ownerSweepState = state;
}
const membershipSweepTimer = control && membershipSweepSeconds > 0 ? setInterval(() => void sweepOwners(), membershipSweepSeconds * 1000).unref() : undefined;
if (membershipSweepTimer) void sweepOwners();

// Audit retention: prune in small batches, yielding between them, so a large backlog never stalls requests.
let pruning = false;
async function pruneAudit(): Promise<void> {
  if (pruning) return;
  pruning = true;
  let deleted = 0;
  try {
    for (let n = store.pruneAudit(); n > 0; n = store.pruneAudit()) {
      deleted += n;
      await new Promise((r) => setImmediate(r));
    }
  } catch (err) {
    console.error(JSON.stringify({ msg: "audit prune failed", error: String((err as Error)?.message ?? err), deleted }));
  } finally {
    pruning = false;
  }
  if (deleted) console.log(JSON.stringify({ msg: "audit pruned", deleted, ...audit }));
}
const auditPruneTimer =
  auditPruneSeconds > 0 && (audit.retentionDays > 0 || audit.maxRows > 0)
    ? setInterval(() => void pruneAudit(), auditPruneSeconds * 1000).unref()
    : undefined;
if (auditPruneTimer) setTimeout(() => void pruneAudit(), 5000).unref();

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => {
    if (auditPruneTimer) clearInterval(auditPruneTimer);
    startSender?.stop();
    if (membershipSweepTimer) clearInterval(membershipSweepTimer);
    sockets?.close();
    sessionsServer?.close();
    server.close();
    store.close();
    process.exit(0);
  });
}

/** The session access writers' secrets, validated at startup (src/service-principals.ts). */
function accessWriterSecrets(): { recovery: string[]; defaults: string[] } {
  const { secrets, errors, warnings } = writerSecretsFrom(process.env);
  for (const warning of warnings) console.error(JSON.stringify({ msg: warning }));
  if (errors.length > 0) {
    console.error(errors.join("\n"));
    process.exit(1);
  }
  return secrets;
}
