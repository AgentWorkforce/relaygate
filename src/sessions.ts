import { markDeliveryHost } from "./shepherd-history.js";
import { gunzipSync, zstdDecompressSync } from "node:zlib";
import type { Context, Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { z } from "zod";
import { mountAccessWriters, type AccessWriterSecrets } from "./access-writers.js";
import { decideResource, type Deps, type Env, type ResolvedResource } from "./app.js";
import { claimChecker, MAX_CLAIMS, type ClaimCheckConfig } from "./claim-check.js";
import { controlTokenKind, matchControlRule, takeMintClaims } from "./control.js";
import { mountDirectory, principalForSessionWorkspace, withDirectoryGroups } from "./directory.js";
import { allGroups, check, type CheckResult, type AclEntry, type Op, type Principal } from "./mode.js";
import { groupLabel, GroupLabelSchema, policyVersion, type Policy } from "./policy.js";
import { deny } from "./relaycast.js";
import { noteSessionRecords, startCaller, type SessionStartsConfig, type StartCaller } from "./session-starts.js";
import { readWorkGroups, workGroupsError, WORK_GROUPS_PATH, WORK_GROUPS_WORKSPACE } from "./work-groups.js";
import type { Agent, SessionAccessRow, Store } from "./store.js";
import { signUpstreamAssertion, UPSTREAM_ASSERTION_HEADER, type AssertionAccess, type AssertionAudience, type UpstreamAssertionConfig } from "./upstream-assertion.js";

/**
 * The Sessions proxy (docs/contract.md, "Session uploads" and "Reads and lists"), mounted at /sessions, so a client's
 * Sessions base URL becomes https://<relaygate>/sessions and the paths stay the same (or served at the root for the
 * hosts in `SessionsConfig.hosts`; see `routeSessionsHosts`).
 *
 * relaygate holds no Sessions credential of its own. The caller authenticates to relaygate with its rg_ token in
 * `X-Relaygate-Token` and sends its own Sessions credential in `Authorization`, which is forwarded unchanged, so
 * Sessions records the real uploader. A caller that sends its rg_ token in `Authorization` instead gets the optional
 * configured service credential upstream, or a 401 when there is none.
 *
 * A session is owned by its first uploader and takes that uploader's primary group. Its mode and ACL come from the
 * policy's session defaults for that group, then any per-session override (how a customer shares one session with
 * a guest). Sessions that never came through relaygate have no owner here and are invisible.
 */

export interface SessionsConfig {
  /** Origin that takes uploads (POST). */
  uploadUrl: string;
  /** Origin that serves reads (GET). Often the same as uploadUrl. */
  readUrl: string;
  /** How long after a list or search began it may still read on to fill its page (default 4000). */
  fillTimeoutMs?: number;
  /** Optional service credential, used only for callers that send no Sessions credential of their own. */
  token?: string;
  /**
   * Browser origins allowed to read Sessions directly (the read API's own CORS list). relaygate adds the CORS headers
   * to responses it produces itself (refusals, errors), so the dashboard sees the real status instead of a CORS error.
   */
  corsOrigins?: string[];
  /** Hosts whose requests are Sessions requests at the root path (no /sessions prefix). */
  hosts?: string[];
  /**
   * The read API's internal secret (READ_API_INTERNAL_SECRET). When set, relaygate checks relay-control's mint calls
   * against it before forwarding them; the read API checks it again either way.
   */
  internalSecret?: string;
  /** Signed proof attached after relaygate authorizes an upstream request. Unset keeps legacy unsigned behavior. */
  assertion?: UpstreamAssertionConfig;
  /** Secrets of the internal-only session access writers (src/access-writers.ts). Unset: those routes answer 404. */
  accessWriters?: AccessWriterSecrets;
  /** Tells relay-control about sessions that just started (docs/session-starts.md). Unset is off. */
  sessionStarts?: SessionStartsConfig;
  /**
   * How long attestation waits for response headers. The body is not read.
   * Unset is 10 seconds. A timeout is unavailable and stores nothing.
   */
  attestTimeoutMs?: number;
  /**
   * Whether a session relaygate has no owner for is looked up in the read API before its first uploader owns it.
   * "off" is for installs where nothing reached Sessions except through relaygate.
   */
  claimCheck: ClaimCheckConfig | "off";
  fetch?: typeof fetch;
}

/** Request headers forwarded to Sessions besides Authorization. Trust headers (x-relay-ingest-*) never are. */
const PASS_REQUEST = ["content-type", "content-encoding", "accept", "origin", "x-agent-relay-capture-policy-revision", "x-correlation-id", "idempotency-key"];
/** Response headers passed back to the caller. */
/** Set by the read API, never by the caller. The session's workspace when history attests it. */
const WORKSPACE_ATTESTATION = "x-relayhistory-workspace-id";
const READ_CONTINUATION = "x-sessions-read-continuation";
const PASS_RESPONSE = [
  "content-type",
  "retry-after",
  "x-relay-admission",
  WORKSPACE_ATTESTATION,
  READ_CONTINUATION,
  "x-correlation-id",
  "access-control-allow-origin",
  "access-control-allow-credentials",
  "access-control-allow-headers",
  "access-control-allow-methods",
  "access-control-expose-headers",
  "access-control-max-age",
  "vary",
];
/** Marks a request that arrived on a Sessions host (set by routeSessionsHosts, never trusted from a client). */
const HOST_MOUNTED = "x-relaygate-host-mounted";
/**
 * Marks a request that arrived on the internal Sessions listener (set by sessionsAtRoot after removing any client
 * copy; the main listener always removes it). Routes for relaygate's service principals require it.
 */
export const INTERNAL_LISTENER = "x-relaygate-internal-listener";

/** The main listener's wrapper: no client can claim to have arrived on the internal listener. */
export function stripInternalListener(fetchFn: (req: Request) => Response | Promise<Response>) {
  return (req: Request): Response | Promise<Response> => {
    if (!req.headers.has(INTERNAL_LISTENER)) return fetchFn(req);
    const headers = new Headers(req.headers);
    headers.delete(INTERNAL_LISTENER);
    return fetchFn(new Request(req, { headers }));
  };
}
/** The largest upload body relaygate inspects (wire and decoded); Sessions' own cap is 2 MiB. */
const MAX_UPLOAD = 4 * 1024 * 1024;
const MAX_COORDINATION_ACK = 8 * 1024;

/**
 * Adds CORS headers to Sessions responses relaygate produces itself (refusals, auth errors) for allowed browser
 * origins. Responses from the read API keep its own CORS headers.
 */
export function sessionsCors(cfg: SessionsConfig) {
  const allowed = new Set((cfg.corsOrigins ?? []).map((o) => o.replace(/\/$/, "")));
  return async (c: Context, next: () => Promise<void>) => {
    await next();
    const origin = c.req.header("origin");
    if (!origin || !allowed.has(origin) || c.res.headers.has("access-control-allow-origin")) return;
    c.res.headers.set("access-control-allow-origin", origin);
    c.res.headers.append("vary", "Origin");
  };
}

/** Serves Sessions paths at the root for the configured hosts, by mapping them under /sessions. */
export function routeSessionsHosts(fetchFn: (req: Request) => Response | Promise<Response>, hosts: string[] = []) {
  const set = new Set(hosts.map((h) => h.toLowerCase()));
  return (req: Request): Response | Promise<Response> => {
    const authority = (req.headers.get("host") ?? new URL(req.url).host).toLowerCase();
    const host = authority.replace(/:\d+$/, "");
    const headers = new Headers(req.headers);
    headers.delete(HOST_MOUNTED);
    if (!set.has(host)) return fetchFn(new Request(req, { headers }));
    const url = new URL(req.url);
    url.pathname = `/sessions${url.pathname}`;
    headers.set(HOST_MOUNTED, "1");
    const mapped = new Request(url, { method: req.method, headers, body: req.body, duplex: "half", signal: req.signal } as RequestInit);
    if (req.method === "POST" && url.pathname === "/sessions/v1/delivery/batches" && !/[?#]/.test(req.url)) {
      markDeliveryHost(mapped, authority);
    }
    return fetchFn(mapped);
  };
}

/**
 * Serves every request as a Sessions request at the root (no /sessions prefix), for an internal listener
 * (SESSIONS_PORT) that a control plane can use as a bare-origin Sessions URL. Unlike a public Sessions host, this is
 * not host-mounted: relay-control's internal mint calls are allowed here. Never expose this listener publicly.
 */
export function sessionsAtRoot(fetchFn: (req: Request) => Response | Promise<Response>) {
  return (req: Request): Response | Promise<Response> => {
    const headers = new Headers(req.headers);
    headers.delete(HOST_MOUNTED);
    headers.set(INTERNAL_LISTENER, "1");
    const url = new URL(req.url);
    url.pathname = `/sessions${url.pathname}`;
    return fetchFn(new Request(url, { method: req.method, headers, body: req.body, duplex: "half", signal: req.signal } as RequestInit));
  };
}

const SESSION_ID = /^[A-Za-z0-9._:@-]{1,256}$/;
/** Share uses Control's single-segment rule and the reader's 512 UTF-8 byte bound. */
const shareSessionId = (id: string): boolean =>
  id.length > 0 && id.length <= 512 && Buffer.byteLength(id, "utf8") <= 512 &&
  id !== "." && id !== ".." && !/[\/\\\u0000-\u001f\u007f]/u.test(id);
const READ_VIEWS = ["events", "turns", "metadata", "thread", "catalog", "timing", "analysis", "brief", "summary"] as const;
/** Single-session views that describe the session itself, so they carry its group label (docs/contract.md, "Group labels"). */
const LABELED_VIEWS = new Set<string>(["metadata", "catalog"]);
const SessionAccessPatch = z
  .object({
    gid: z.number().int().nonnegative().optional(),
    mode: z.string().regex(/^[0246]{3}$/).optional(),
    acl: z
      .array(z.object({ gid: z.number().int().nonnegative(), perm: z.enum(["r", "w", "rw"]) }).strict())
      .max(64)
      .refine((rows) => new Set(rows.map((row) => row.gid)).size === rows.length, "acl gid grants must be unique")
      .optional(),
    users: z
      .array(z.object({ userId: z.string().min(1).max(256).regex(/^[^\u0000-\u001f\u007f]+$/u), perm: z.enum(["r", "w", "rw"]) }).strict())
      .max(64)
      .refine((rows) => new Set(rows.map((row) => row.userId)).size === rows.length, "userId grants must be unique")
      .optional(),
    label: GroupLabelSchema.nullable().optional(),
    expectedVersion: z.number().int().nonnegative().optional(),
    workspaceId: z.string().regex(/^[A-Za-z0-9._:@-]{1,256}$/).optional(),
    expectedDirectoryVersion: z.number().int().nonnegative().optional(),
    reason: z.string().min(1).max(200).regex(/^[^\u0000-\u001f\u007f]+$/u).optional(),
  })
  .strict()
  .refine((b) => b.gid !== undefined || b.mode !== undefined || b.acl !== undefined || b.users !== undefined || b.label !== undefined, "one access field is required");
/** `fence: true` takes no access field and no directory version: it changes nothing but the version. */
const SessionAccessFence = z
  .object({
    fence: z.literal(true),
    expectedVersion: z.number().int().nonnegative(),
    reason: z.string().min(1).max(200).regex(/^[^\u0000-\u001f\u007f]+$/u),
    workspaceId: z.string().regex(/^[A-Za-z0-9._:@-]{1,256}$/).optional(),
  })
  .strict();
/** What this gate's access routes support beyond the base contract (docs/design/session-access-fence.md). */
const ACCESS_FEATURES = ["fence"] as const;
const SessionAccessReset = z
  .object({
    expectedVersion: z.number().int().nonnegative().optional(),
    reason: z.string().min(1).max(200).regex(/^[^\u0000-\u001f\u007f]+$/u).optional(),
  })
  .strict();
const WORKSPACE_ID = /^[A-Za-z0-9._:@-]{1,256}$/;
/** Not a workspace id. Distinct from every value WORKSPACE_ID accepts, including the word invalid. */
const MALFORMED_WORKSPACE: unique symbol = Symbol("malformed workspace");

/** The upstream query for a bound session, naming that workspace once. */
function withWorkspaceQuery(path: string, workspace: string): string {
  const split = path.indexOf("?");
  const pathname = split === -1 ? path : path.slice(0, split);
  const params = new URLSearchParams(split === -1 ? "" : path.slice(split + 1));
  params.set("workspace", workspace);
  return `${pathname}?${params.toString()}`;
}

/**
 * A workspace field. Omission is undefined. History omits these fields or sets
 * catalog.workspaceId to a string. Null and any other non-id are malformed.
 * The word invalid is an id when it matches the pattern.
 */
function namedWorkspace(value: unknown): string | undefined | typeof MALFORMED_WORKSPACE {
  if (value === undefined) return undefined;
  return typeof value === "string" && WORKSPACE_ID.test(value) ? value : MALFORMED_WORKSPACE;
}

/**
 * Workspace names carried on one hit. The read API omits a list hit's top-level
 * workspace and an event hit's workspace. catalog.workspaceId is a string when
 * a catalog is present. An explicit null, another malformed value, or two
 * fields that disagree, is not a readable copy.
 */
function hitWorkspaces(item: unknown): string[] | "closed" {
  if (!item || typeof item !== "object" || Array.isArray(item)) return "closed";
  const record = item as Record<string, unknown>;
  const named: string[] = [];
  for (const key of ["workspaceId", "workspace"] as const) {
    if (record[key] === undefined) continue;
    const top = namedWorkspace(record[key]);
    if (top === undefined || top === MALFORMED_WORKSPACE) return "closed";
    named.push(top);
  }
  const catalog = record.catalog;
  if (catalog !== undefined) {
    if (catalog === null || typeof catalog !== "object" || Array.isArray(catalog)) return "closed";
    const nested = namedWorkspace((catalog as Record<string, unknown>).workspaceId);
    if (nested === MALFORMED_WORKSPACE) return "closed";
    if (nested) named.push(nested);
  }
  if (named.some((value) => value !== named[0])) return "closed";
  return named;
}

/**
 * Scoped existence of this session for the workspace on the query. The read
 * uses the caller's own credential for that workspace, never the fallback
 * service token: one service token's row can name only one workspace. When
 * upstream assertions are configured, the request carries X-Relaygate-Assertion
 * for this exact GET. The read API sets x-relayhistory-workspace-id from the
 * verified token workspace. A 200 whose header matches the query is existence
 * in that org, workspace and session. It does not prove the session id is
 * unique across workspaces. The ACL body is not evidence. A 5xx or a failed
 * request is unavailable. Any other miss is no attestation. The decision
 * uses the status and workspace header and does not read the body. A fetch
 * that does not answer in time is unavailable. This read stores nothing.
 */
const ATTEST_DEADLINE_MS = 10_000;
type WorkspaceEvidence = { kind: "attested"; workspaceId: string; via?: "claim" } | { kind: "unavailable" } | null;
const unavailableEvidence: WorkspaceEvidence = { kind: "unavailable" };

async function attestSessionWorkspace(
  cfg: SessionsConfig,
  sessionId: string,
  workspaceId: string,
  caller: { credential: string; principal: Principal },
): Promise<WorkspaceEvidence> {
  if (!cfg.readUrl) return unavailableEvidence;
  const base = cfg.readUrl.endsWith("/") ? cfg.readUrl : `${cfg.readUrl}/`;
  let target: URL;
  let baseUrl: URL;
  try {
    baseUrl = new URL(base);
    target = new URL(`v1/sessions/${encodeURIComponent(sessionId)}/metadata?workspace=${encodeURIComponent(workspaceId)}`, baseUrl);
  } catch {
    return null;
  }
  if (target.origin !== baseUrl.origin) return null;
  const path = `${target.pathname}${target.search}`;
  const headers: Record<string, string> = { authorization: caller.credential, accept: "application/json" };
  if (cfg.assertion) {
    try {
      headers[UPSTREAM_ASSERTION_HEADER] = signUpstreamAssertion(cfg.assertion, {
        method: "GET",
        path,
        credential: caller.credential,
        audience: "session-read-api",
        principal: caller.principal,
        access: "read",
        sessionIds: [sessionId],
      });
    } catch {
      return unavailableEvidence;
    }
  }
  const configured = cfg.attestTimeoutMs;
  const timeoutMs = typeof configured === "number" && Number.isFinite(configured) && configured > 0 ? configured : ATTEST_DEADLINE_MS;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await (cfg.fetch ?? fetch)(target, { redirect: "error", headers, signal: controller.signal });
    clearTimeout(timer);
    const status = res.status;
    const header = res.headers.get(WORKSPACE_ATTESTATION);
    // A stalled body must not decide the read, and a slow cancel must not turn a matching header into a failure.
    try {
      if (res.body) void res.body.cancel().catch(() => undefined);
    } catch {
      /* headers already decided this read */
    }
    if (status >= 500) return unavailableEvidence;
    // Only the documented 200 is existence. A 204 with the same header does not bind.
    if (status !== 200) return null;
    return header !== null && WORKSPACE_ID.test(header) ? { kind: "attested", workspaceId: header } : null;
  } catch {
    return unavailableEvidence;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * A binding already committed for this relaygate session, else the one
 * workspace relaygate checked a claim in, else the workspace named by a scoped
 * metadata read. This does not write. A stored binding is
 * the workspace of this one session and is reused without another history
 * read. A header that names a different workspace is returned as read.
 */
async function sessionWorkspaceEvidence(
  cfg: SessionsConfig,
  store: Store,
  sessionId: string,
  workspaceId: string,
  caller: { credential: string; principal: Principal } | undefined,
): Promise<WorkspaceEvidence> {
  const stored = store.sessionWorkspace(sessionId);
  if (stored) return { kind: "attested", workspaceId: stored };
  // A claim relaygate checked itself (a claim-checked upload, or adoption from an attested listing) places the
  // session in exactly that workspace, as serviceScope and narrower writes already accept. Several claims, or none,
  // still need the history read.
  const claimed = store.claimedWorkspaces(sessionId);
  if (claimed.length === 1) return { kind: "attested", workspaceId: claimed[0]!, via: "claim" };
  if (!caller) return unavailableEvidence;
  return attestSessionWorkspace(cfg, sessionId, workspaceId, caller);
}

function sameGrantKeys(left: string[], right: string[]): boolean {
  if (left.length !== right.length) return false;
  const a = [...left].sort();
  const b = [...right].sort();
  return a.every((value, index) => value === b[index]);
}

type AccessPatchFields = {
  gid?: number;
  mode?: string;
  acl?: ReadonlyArray<{ gid: number; perm: string }>;
  users?: ReadonlyArray<{ userId: string; perm: string }>;
  label?: string | null;
  workspaceId?: string;
  expectedDirectoryVersion?: number;
};

const PERM_BIT: Record<string, number> = { r: 4, w: 2, rw: 6 };

/** Each digit of `next` grants no bit that the same digit of `current` lacks. */
export function modeNarrows(next: string, current: string): boolean {
  return [0, 1, 2].every((i) => (Number(next[i]) & ~Number(current[i])) === 0);
}

/**
 * Every entry of `next` is an entry of `previous` with the same or fewer bits.
 * Entries may be dropped, never added or widened.
 */
export function grantsNarrow<T extends { perm: string }>(next: readonly T[], previous: readonly T[], key: (entry: T) => string): boolean {
  const before = new Map(previous.map((entry) => [key(entry), PERM_BIT[entry.perm] ?? 0]));
  return next.every((entry) => {
    const had = before.get(key(entry));
    return had !== undefined && ((PERM_BIT[entry.perm] ?? 0) & ~had) === 0;
  });
}

/**
 * What the session owner may change: narrow the mode (the owner digit stays),
 * add or remove directory read grants, add or remove per-person read grants,
 * and drop other ACL entries. Nothing else: the owning gid, the label, non-read
 * person grants and non-read directory entries stay, and no policy-group entry
 * is added or widened. The body must name the caller's workspace and a
 * directory version, so the write attests and binds the session workspace.
 * A first write may create the runtime row only when it changes something, so
 * the owner cannot freeze policy defaults without narrowing or sharing.
 */
function ownerAccessChange(
  patch: AccessPatchFields,
  current: { gid: number; mode: string },
  previousAcl: ReadonlyArray<{ gid: number; perm: string }>,
  before: { reset: boolean; users: ReadonlyArray<{ userId: string; perm: string }> } | undefined,
  keptLabel: string | null,
  callerWorkspace: string,
  directoryGid: (gid: number) => boolean,
): boolean {
  if (patch.workspaceId !== callerWorkspace || patch.expectedDirectoryVersion === undefined) return false;
  if (patch.gid !== undefined && patch.gid !== current.gid) return false;
  if (patch.label !== undefined && patch.label !== keptLabel) return false;
  if (patch.mode !== undefined && (patch.mode[0] !== current.mode[0] || !modeNarrows(patch.mode, current.mode))) return false;
  const currentUsers = before && !before.reset ? before.users : [];
  const userKeys = (entries: ReadonlyArray<{ userId: string; perm: string }>, read: boolean) =>
    entries.filter((entry) => (entry.perm === "r") === read).map((entry) => `${entry.userId}:${entry.perm}`);
  const nextUsers = patch.users ?? currentUsers;
  if (!sameGrantKeys(userKeys(currentUsers, false), userKeys(nextUsers, false))) return false;
  const nextAcl = patch.acl ?? previousAcl;
  const keys = (entries: ReadonlyArray<{ gid: number; perm: string }>, take: (entry: { gid: number; perm: string }) => boolean) =>
    entries.filter(take).map((entry) => `${entry.gid}:${entry.perm}`);
  const policyEntry = (entry: { gid: number }) => !directoryGid(entry.gid);
  if (!grantsNarrow(nextAcl.filter(policyEntry), previousAcl.filter(policyEntry), (entry) => String(entry.gid))) return false;
  const directoryWrite = (entry: { gid: number; perm: string }) => directoryGid(entry.gid) && entry.perm !== "r";
  if (!sameGrantKeys(keys(previousAcl, directoryWrite), keys(nextAcl, directoryWrite))) return false;
  const directoryRead = (entry: { gid: number; perm: string }) => directoryGid(entry.gid) && entry.perm === "r";
  const changed =
    (patch.mode !== undefined && patch.mode !== current.mode) ||
    !sameGrantKeys(keys(previousAcl, directoryRead), keys(nextAcl, directoryRead)) ||
    !sameGrantKeys(keys(previousAcl, policyEntry), keys(nextAcl, policyEntry)) ||
    !sameGrantKeys(userKeys(currentUsers, true), userKeys(nextUsers, true));
  return changed || Boolean(before && !before.reset);
}

/**
 * What a member of `sessionAccessNarrowers` (a workspace administrator) may
 * change on a session bound to their workspace: remove or reduce ACL entries
 * and per-person grants, and clear group or other bits. Nothing is added or
 * widened, the owner digit stays, and the owning gid and label stay. Being a
 * narrower grants no read of the session.
 */
function narrowerAccessChange(
  patch: AccessPatchFields,
  current: { gid: number; mode: string },
  previousAcl: ReadonlyArray<{ gid: number; perm: string }>,
  before: { reset: boolean; users: ReadonlyArray<{ userId: string; perm: string }> } | undefined,
  keptLabel: string | null,
  callerWorkspace: string,
): boolean {
  if (patch.workspaceId !== callerWorkspace || patch.expectedDirectoryVersion === undefined) return false;
  if (patch.gid !== undefined && patch.gid !== current.gid) return false;
  if (patch.label !== undefined && patch.label !== keptLabel) return false;
  if (patch.mode !== undefined && (patch.mode[0] !== current.mode[0] || !modeNarrows(patch.mode, current.mode))) return false;
  const currentUsers = before && !before.reset ? before.users : [];
  if (patch.users !== undefined && !grantsNarrow(patch.users, currentUsers, (entry) => entry.userId)) return false;
  if (patch.acl !== undefined && !grantsNarrow(patch.acl, previousAcl, (entry) => String(entry.gid))) return false;
  const changed =
    (patch.mode !== undefined && patch.mode !== current.mode) ||
    (patch.users !== undefined && !sameGrantKeys(patch.users.map((e) => `${e.userId}:${e.perm}`), currentUsers.map((e) => `${e.userId}:${e.perm}`))) ||
    (patch.acl !== undefined && !sameGrantKeys(patch.acl.map((e) => `${e.gid}:${e.perm}`), previousAcl.map((e) => `${e.gid}:${e.perm}`)));
  return changed || Boolean(before && !before.reset);
}

/**
 * A list or search page after filtering carries only the kept items, the cursor, the read API's request id
 * (`correlationId`, which Control requires) and whether coverage was incomplete. Any other page field (a total,
 * a facet count, a per-source tally) describes the unfiltered page, so it would say how many sessions the caller
 * cannot read; it is dropped rather than passed through. A short page still shows that the window held items the
 * caller cannot see; it never says which.
 *
 * The read API's `incomplete` also lists the ids of the sessions it left out or answered from an older index pass,
 * readable or not, so only a reason passes. Control accepts two reasons and refuses the page on any other, so
 * any other marker becomes `session_partial`: never dropped, which would make a partial page look complete.
 */
function filteredPage(page: Record<string, unknown>, key: "sessions" | "events", items: unknown[]): Record<string, unknown> {
  const out: Record<string, unknown> = { [key]: items };
  if ("nextCursor" in page) out.nextCursor = page.nextCursor;
  if (typeof page.correlationId === "string") out.correlationId = page.correlationId;
  if (page.incomplete !== undefined) {
    const reason = (page.incomplete as { reason?: unknown } | null)?.reason;
    out.incomplete = { reason: reason === "session_partial_unbounded" ? reason : "session_partial" };
  }
  return out;
}

/**
 * How far one list or search request reads on when filtering left its page short (docs/contract.md, "Filtered
 * pages"). Past any of these it answers what it has, with the cursor to continue from.
 */
const FILL_READS = 8;
const FILL_DEADLINE_MS = 4_000;
/** Requests reading on at once: one per caller, and this many in all. Any other answers its first page as it is. */
const FILL_CONCURRENCY = 8;
/** The most items the read API gives per page of each route. */
const PAGE_MAX = { sessions: 200, events: 100 } as const;

/** Combine repeated policy grants without changing directory entries or ACL order. */
export function combinePolicyAcl(entries: readonly AclEntry[], policy: Policy): AclEntry[] {
  const policyGids = new Set(policy.groups.map((group) => group.gid));
  const positions = new Map<number, number>();
  const combined: AclEntry[] = [];
  for (const entry of entries) {
    const position = policyGids.has(entry.gid) ? positions.get(entry.gid) : undefined;
    if (position === undefined) {
      if (policyGids.has(entry.gid)) positions.set(entry.gid, combined.length);
      combined.push(entry);
    } else {
      const previous = combined[position]!;
      combined[position] = { gid: entry.gid, perm: previous.perm === entry.perm ? entry.perm : "rw" };
    }
  }
  return combined;
}

/** A session's effective owner, group, mode and ACL. */
export function resolveSession(id: string, row: { owner: string; gid: number; ownerPerson?: string }, policy: Policy, runtime?: SessionAccessRow): ResolvedResource {
  const person = row.ownerPerson ? { ownerPerson: row.ownerPerson } : {};
  if (runtime && !runtime.reset) {
    return {
      kind: "session",
      id,
      owner: row.owner,
      ...person,
      gid: runtime.gid,
      mode: runtime.mode,
      acl: runtime.acl,
      users: runtime.users,
      ceilingGids: runtime.gid === row.gid ? [] : [row.gid],
      source: "session-runtime",
    };
  }
  const def = policy.sessionDefaults.find((d) => d.gid === row.gid);
  const override = policy.sessionOverrides.find((o) => o.id === id);
  // Policy defaults and overrides are additive. Combine repeated gids so a
  // GET access card can be sent back in a PATCH without violating its schema.
  const acl = combinePolicyAcl([...(def?.acl ?? []), ...(override?.acl ?? [])], policy);
  const mode = override?.mode ?? def?.mode ?? "600";
  if (runtime?.private) {
    // A private marker (docs/design/session-access-fence.md): the policy in force, never wider than private. The
    // owner digit still follows it, so a later operator lock reaches the session; a later widening does not.
    return { kind: "session", id, owner: row.owner, ...person, gid: row.gid, mode: `${mode[0]}00`, acl: [], users: [], source: "session-private" };
  }
  return {
    kind: "session",
    id,
    owner: row.owner,
    ...person,
    gid: row.gid,
    mode,
    acl,
    source: override ? "session-override" : def ? "session-default" : "session-600",
  };
}

export function mountSessions(app: Hono<Env>, deps: Deps, cfg: SessionsConfig): void {
  const doFetch = cfg.fetch ?? fetch;
  const slash = (u: string) => (u.endsWith("/") ? u : `${u}/`);
  const { store } = deps;
  const claims = cfg.claimCheck === "off" ? undefined : claimChecker(cfg, cfg.claimCheck);
  type Ctx = Context<Env>;

  const audit = (c: Ctx, action: string, op: Op, id: string | null, decision: "allow" | "deny" | "unavailable", stage: "mode" | "classifier" | null, reason: string, policyVersion?: string) =>
    store.audit({ policyVersion, agentId: c.get("agent").id, action, op, resourceKind: "session", resourceId: id, decision, stage, reason });

  /**
   * The caller's own Sessions credential for a workspace-scoped read.
   * A control principal presents it as Authorization. An agent presents it as
   * Authorization and its rg_ token as X-Relaygate-Token. The fallback service
   * token is not a per-workspace caller credential.
   */
  const callerCredential = (c: Ctx): string | undefined => {
    const auth = c.req.header("authorization");
    if (!auth || !/^Bearer\s+\S/.test(auth)) return undefined;
    if (c.get("viaControl")) return auth;
    if (c.req.header("x-relaygate-token") && !/^Bearer\s+rg_/.test(auth)) return auth;
    return undefined;
  };

  /** The caller's own Sessions credential, or the configured service one, or none. */
  const credential = (c: Ctx): string | undefined => {
    const auth = c.req.header("authorization");
    // A relay-control principal's own credential is what identified it: forward it unchanged.
    if (c.get("viaControl") && auth) return auth;
    if (c.req.header("x-relaygate-token") && auth && !/^Bearer\s+rg_/.test(auth)) return auth;
    return cfg.token ? `Bearer ${cfg.token}` : undefined;
  };

  /**
   * The workspace relay-control names for the device token an upload is forwarded with. Only a device token: asking
   * about a launch or hosted credential would redeem it. Throws ControlUnavailable when relay-control can't answer.
   */
  const deviceWorkspace = async (c: Ctx): Promise<string | undefined> => {
    const token = credential(c)?.match(/sh_at_[^\s,]+/)?.[0];
    return token && deps.control ? (await deps.control.identify(token))?.workspaceId : undefined;
  };

  interface Upstream {
    status: number;
    headers: Headers;
    text: string;
  }

  const upstream = async (
    c: Ctx,
    base: string,
    method: string,
    path: string,
    body: BodyInit | undefined,
    contentType: string | undefined,
    scope: { audience: AssertionAudience; access: AssertionAccess; sessionIds?: string[] },
    callerOnly = false,
    signal?: AbortSignal,
  ): Promise<Upstream | Response> => {
    const auth = callerOnly ? callerCredential(c) : credential(c);
    if (!auth) return deny(c, 401, "relaygate_unauthenticated", { detail: "send your Sessions credential in Authorization and your rg_ token in X-Relaygate-Token" });
    const headers: Record<string, string> = { authorization: auth };
    for (const h of PASS_REQUEST) {
      const v = c.req.header(h);
      if (v) headers[h] = v;
    }
    // A body relaygate rewrote is JSON it serialised itself, whatever the client labelled the original.
    if (contentType) {
      headers["content-type"] = contentType;
      delete headers["content-encoding"];
    }
    const target = new URL(path.replace(/^\//, ""), slash(base));
    if (cfg.assertion) {
      if (body !== undefined && typeof body !== "string" && !(body instanceof Uint8Array)) {
        console.error(JSON.stringify({ msg: "sessions assertion cannot hash body type" }));
        return deny(c, 503, "relaygate_unavailable");
      }
      headers[UPSTREAM_ASSERTION_HEADER] = signUpstreamAssertion(cfg.assertion, {
        method,
        path: `${target.pathname}${target.search}`,
        body: body as string | Uint8Array | undefined,
        credential: auth,
        audience: scope.audience,
        principal: c.get("principal"),
        access: scope.access,
        sessionIds: scope.sessionIds,
      });
    }
    try {
      const res = await doFetch(target, { method, headers, body, ...(signal ? { signal } : {}),
        ...(c.get("controlKind") === "shepherd" ? { redirect: "error" as const } : {}) });
      return { status: res.status, headers: res.headers, text: await res.text() };
    } catch (error) {
      console.error(JSON.stringify({ msg: "sessions upstream error", error: (error as Error).name }));
      return deny(c, 502, "relaygate_upstream_unavailable");
    }
  };

  /** Passes an upstream response back: status, the safe headers, and the body (as is, or replaced). */
  const pass = (r: Upstream | Response, replaced?: unknown): Response => {
    if (r instanceof Response) return r;
    const headers = new Headers();
    for (const h of PASS_RESPONSE) {
      const v = r.headers.get(h);
      if (v) headers.set(h, v);
    }
    if (replaced !== undefined) headers.set("content-type", "application/json");
    return new Response(replaced === undefined ? r.text : JSON.stringify(replaced), { status: r.status, headers });
  };
  const json = (r: Upstream): any => {
    try {
      return r.text ? JSON.parse(r.text) : null;
    } catch {
      return null;
    }
  };
  const upstreamPath = (c: Ctx) => {
    const u = new URL(c.req.url);
    return `${u.pathname.replace(/^\/sessions/, "")}${u.search}`;
  };
  /**
   * Query parameters whose decoded value participates in an assertion scope must have one
   * unambiguous UTF-8 decoding. URLSearchParams replaces malformed UTF-8, which could make the
   * signer, verifier and read API bind three different session ids.
   */
  const scopedQuery = (c: Ctx): URLSearchParams | undefined => {
    const u = new URL(c.req.url);
    try {
      // `+` is a space in URLSearchParams. decodeURIComponent is used only to validate the raw
      // percent-encoded bytes; URLSearchParams remains the single parser for names and values.
      decodeURIComponent(u.search.slice(1).replace(/\+/g, " "));
    } catch {
      return undefined;
    }
    return u.searchParams;
  };

  /**
   * The owning group's display label for a session, as `relaygate: {gid, label}` (docs/contract.md, "Group labels").
   * Only for sessions relaygate owns whose group the policy labels; never names the owner.
   */
  const annotation = (id: string, policy: Policy): { gid: number; label: string } | undefined => {
    const row = store.session(id);
    const runtime = row && store.sessionAccess(id);
    const gid = runtime && !runtime.reset ? runtime.gid : row?.gid;
    const label = runtime && !runtime.reset ? runtime.label : gid === undefined ? undefined : groupLabel(policy, gid);
    return gid !== undefined && label ? { gid, label } : undefined;
  };
  /** A session object with relaygate's annotation set, and any upstream `relaygate` key dropped (only relaygate says it). */
  const annotate = (s: Record<string, unknown>, id: string, policy: Policy): Record<string, unknown> => {
    const { relaygate: _forged, ...rest } = s;
    const a = annotation(id, policy);
    return a ? { ...rest, relaygate: a } : rest;
  };

  /**
   * The workspace a read names, when the query has one well-formed value.
   * More than one value, or a value that is not a workspace id, is invalid.
   */
  const askedWorkspace = (c: Ctx): string | undefined | typeof MALFORMED_WORKSPACE => {
    let params: URLSearchParams;
    try {
      params = new URL(c.req.url).searchParams;
    } catch {
      return MALFORMED_WORKSPACE;
    }
    const values = params.getAll("workspace").filter((value) => value !== "");
    if (values.length > 1) return MALFORMED_WORKSPACE;
    if (values.length === 0) return undefined;
    return WORKSPACE_ID.test(values[0]!) ? values[0] : MALFORMED_WORKSPACE;
  };
  const workspaceRefusal = (c: Ctx): Response | undefined =>
    askedWorkspace(c) === MALFORMED_WORKSPACE ? deny(c, 400, "relaygate_bad_request", { detail: "invalid workspace" }) : undefined;
  /**
   * The workspace a read of this session is held to: its directory binding, else the one this request names among those
   * its owner row was checked in. `none` when the request is for another workspace, or doesn't say which of several.
   */
  const readScope = (c: Ctx, id: string): string | undefined | "none" => {
    const bound = store.sessionWorkspace(id);
    const claimed = store.claimedWorkspaces(id);
    if (claimed.length === 0) return bound;
    const named = [askedWorkspace(c), c.get("callerWorkspace"), bound].filter((w): w is string => typeof w === "string");
    if (named.some((w) => w !== named[0] || !claimed.includes(w))) return "none";
    return named[0] ?? (claimed.length === 1 ? claimed[0] : "none");
  };
  /**
   * Read access for this session id in the attested workspace only.
   * A directory gid from another workspace does not grant it. A directory gid
   * grants nothing when the session has no binding. A request workspace, or a
   * caller credential workspace, that names a different workspace does not grant it.
   */
  const canRead = (c: Ctx, id: string, anyWorkspace = false): boolean => readCheck(c, id, anyWorkspace)?.allowed ?? false;
  const readCheck = (c: Ctx, id: string, anyWorkspace = false, as = c.get("principal")): CheckResult | undefined => {
    const row = store.session(id);
    if (!row) return undefined;
    const asked = askedWorkspace(c);
    if (asked === MALFORMED_WORKSPACE) return undefined;
    const bound = store.sessionWorkspace(id);
    const caller = c.get("callerWorkspace");
    if (bound && ((asked && asked !== bound) || (caller && caller !== bound))) return undefined;
    const scope = readScope(c, id);
    if (!anyWorkspace && scope === "none") return undefined;
    const policy = deps.policy();
    const principal = principalForSessionWorkspace(as, bound, (gid) => store.directoryGidWorkspace(gid));
    // Only a session known to be in exactly one workspace can match an organization owner's: with several claims, the
    // one this request reads is just one copy.
    const workspace = scope === "none" ? undefined : store.soleWorkspace(id);
    return check(principal, { ...resolveSession(id, row, policy, store.sessionAccess(id)), workspace }, "r", policy.ceilings);
  };
  /** Whether the caller reads this session without the organization-owner rule. */
  const ordinarilyReadable = (c: Ctx, id: string, anyWorkspace = false): boolean => {
    const { orgOwnerWorkspace: _owner, ...ordinary } = c.get("principal");
    return readCheck(c, id, anyWorkspace, ordinary)?.allowed ?? false;
  };
  /** Of sessions this read may show, those only the organization-owner rule opens. */
  const openedByOwnerRule = (c: Ctx, ids: Iterable<string>, anyWorkspace = false): string[] =>
    c.get("principal").orgOwnerWorkspace === undefined ? [] : [...new Set(ids)].filter((id) => !ordinarilyReadable(c, id, anyWorkspace));
  /** The audit reason of an allowed read of many sessions, saying so when only the organization-owner rule allowed some. */
  const withOwnerRule = (reason: string, byOwner: string[]): string => byOwner.length > 0 ? `${reason}:organization_owner:${byOwner.length}` : reason;
  /** The audit reason of a cross-session read. An owner's answer for their workspace is allowed as a whole, uncounted. */
  const everyReason = (c: Ctx, reason: string, every: { ids: string[]; asOwner?: true }): string =>
    every.asOwner ? `${reason}:organization_owner` : withOwnerRule(reason, openedByOwnerRule(c, every.ids, true));
  /** A page of many sessions: one entry for the page, and one per session only the organization-owner rule opened. */
  const auditPage = (c: Ctx, action: string, items: Array<Record<string, unknown>>): void => {
    const byOwner = openedByOwnerRule(c, items.map((item) => item.sessionId as string));
    audit(c, action, "r", null, "allow", "mode", withOwnerRule(`filtered:${items.length}`, byOwner));
    for (const id of byOwner) audit(c, action, "r", id, "allow", "mode", "organization_owner");
  };
  /**
   * The sessions a cross-session read spans, when the caller may read every one of them; else undefined.
   *
   * A credential that names a workspace gets that workspace's answer from the read API and no other. That answer also
   * covers sessions relaygate has never seen, which only an owner of that organization may read. So with sessions of
   * several workspaces here, only a live owner is held to their own workspace's sessions. What relaygate can't vouch
   * for still refuses them: no known session there, or one held without an owner. `workspace` is then what the answer
   * must attest. Everyone else needs every session here, whichever workspace it is in, bound to one at most.
   */
  const everyReadableSession = (c: Ctx): { ids: string[]; workspace: string | undefined; asOwner?: true } | undefined => {
    const asked = askedWorkspace(c);
    if (asked === MALFORMED_WORKSPACE) return undefined;
    const readable = (ids: string[]) => ids.every((id) => canRead(c, id, true));
    const caller = c.get("callerWorkspace");
    const principal = c.get("principal");
    if (caller && principal.orgOwnerWorkspace === caller && store.hasSessionsOutside(caller)) {
      if ((asked && asked !== caller) || store.hasHeldSessions(caller) || !store.hasSessionsIn(caller)) return undefined;
      // A ceiling can't be checked on a session never seen here.
      if (deps.policy().ceilings.some((ceiling) => allGroups(principal).includes(ceiling.gid))) return undefined;
      // The owner rule opens every session known only in this workspace. The rest are checked one by one: those also
      // known elsewhere, and those with no recorded workspace.
      const ids = [...store.sharedSessionIdsIn(caller), ...store.unplacedSessionIds()];
      return readable(ids) ? { ids, workspace: caller, asOwner: true } : undefined;
    }
    const bounds = store.boundWorkspaces();
    if (bounds.length > 1 || (asked && bounds.length === 1 && asked !== bounds[0])) return undefined;
    const ids = store.sessionIds();
    return readable(ids) ? { ids, workspace: bounds[0] } : undefined;
  };
  /**
   * A bound session's upstream body is returned only when the read API attests
   * that same workspace. A missing or different header is not the caller's copy.
   */
  const evidenceRefusal = (c: Ctx, res: Upstream | Response, bound: string | undefined, action: string, id: string | null): Upstream | Response => {
    if (!bound || res instanceof Response || res.status !== 200) return res;
    if (res.headers.get(WORKSPACE_ATTESTATION) === bound) return res;
    audit(c, action, "r", id, "deny", "mode", "workspace_evidence");
    return deny(c, 404, "relaygate_not_found");
  };
  /**
   * List and search keep a bound hit when a workspace-scoped page header names
   * that binding. The read API's scoped list and event pages are one workspace.
   * A hit with no workspace field is that page's copy. A field on the hit that
   * names another workspace is a different copy. A missing header, a header
   * that disagrees with the query, or two hit fields that disagree, is not
   * evidence. An unbound session keeps the mode check. A page that was not
   * requested with one workspace is not this contract, header or not.
   */
  const readableCopy = (c: Ctx, id: string, item: unknown, attested: string | undefined): boolean => {
    if (!canRead(c, id)) return false;
    const bound = readScope(c, id);
    if (!bound) return true;
    if (attested !== bound) return false;
    const named = hitWorkspaces(item);
    return named !== "closed" && named.every((value) => value === bound);
  };
  /** The caller's credential workspace, when the query did not name one. */
  const withCallerWorkspace = (c: Ctx, path: string): string => {
    const asked = askedWorkspace(c);
    if (asked) return path;
    const caller = c.get("callerWorkspace");
    return caller ? withWorkspaceQuery(path, caller) : path;
  };
  /** The one workspace on the upstream query, when the request named one. */
  const scopedWorkspace = (path: string): string | undefined => {
    const split = path.indexOf("?");
    if (split === -1) return undefined;
    const values = new URLSearchParams(path.slice(split + 1)).getAll("workspace").filter((value) => value !== "");
    if (values.length !== 1 || !WORKSPACE_ID.test(values[0]!)) return undefined;
    return values[0];
  };
  /**
   * Header evidence for a scoped page only. The header must equal the workspace
   * the request asked for. An unscoped 200, including an org-wide fallback, does
   * not become a single-workspace page because a header arrived.
   */
  const pageWorkspace = (path: string, res: Upstream): string | undefined => {
    const asked = scopedWorkspace(path);
    if (!asked) return undefined;
    const header = res.headers.get(WORKSPACE_ATTESTATION);
    return header === asked ? asked : undefined;
  };

  /**
   * The write decision for one session. A new session is decided as if the caller
   * owned it. A directory gid grants a write only when the authenticated ingest
   * workspace is this session's binding. A caller-supplied query workspace is not
   * that evidence. When no authenticated workspace is available, directory gids
   * grant no write. A query or credential that names another workspace does not.
   */
  const decideWrite = (c: Ctx, id: string, content: string, where = c.get("callerWorkspace"), row = store.session(id)) => {
    const agent: Agent = c.get("agent");
    const asked = askedWorkspace(c);
    const bound = store.sessionWorkspace(id);
    const caller = c.get("callerWorkspace");
    if (
      asked === MALFORMED_WORKSPACE
      || (bound !== undefined && ((asked !== undefined && asked !== bound) || (caller !== undefined && caller !== bound)))
    ) {
      return Promise.resolve({
        status: "deny" as const,
        stage: "mode" as const,
        error: "relaygate_denied" as const,
        reason: "workspace",
        policyVersion: policyVersion(deps.policy()),
      });
    }
    // callerWorkspace is the workspace Control already introspected for this bearer.
    // The rg_ path leaves it unset, and the query must not stand in for it.
    const trusted = bound !== undefined && caller === bound;
    const principal = principalForSessionWorkspace(c.get("principal"), trusted ? bound : undefined, (gid) => store.directoryGidWorkspace(gid));
    const refuse = (reason: string) =>
      Promise.resolve({ status: "deny" as const, stage: "mode" as const, error: "relaygate_denied" as const, reason, policyVersion: policyVersion(deps.policy()) });
    const scoped = store.claimedWorkspaces(id);
    const counts = row !== undefined && (scoped.length === 0 || where === undefined || scoped.includes(where));
    // Claimed in another workspace: here the same id may be someone else's session, so only its owner may go on to have
    // it checked here. Anyone else's upload would be theirs to read.
    if (row && !counts && row.owner !== agent.id) return refuse("workspace");
    // Already in Sessions with an uploader adoption could not place: only that uploader may take it, or whoever the
    // claim check shows its events to belong to.
    const held = counts ? undefined : store.heldSession(id, claims ? where : undefined);
    if (held && (held.several || (held.userId === null ? !claims : held.userId !== c.get("principal").userId))) return refuse("session_held");
    const target = row ?? { owner: agent.id, gid: principal.gid };
    return decideResource(deps, agent, principal, "w", resolveSession(id, target, deps.policy(), row ? store.sessionAccess(id) : undefined), content);
  };

  const refusal = (c: Ctx, id: string, d: Awaited<ReturnType<typeof decideWrite>>): Response | undefined => {
    switch (d.status) {
      case "allow":
        audit(c, "session.write", "w", id, "allow", d.stage, d.reason, d.policyVersion);
        return undefined;
      case "deny":
        audit(c, "session.write", "w", id, "deny", d.stage, d.reason, d.policyVersion);
        return deny(c, 403, d.error, { op: "w", resource: `session:${id}` });
      case "unavailable":
        audit(c, "session.write", "w", id, "unavailable", d.stage, d.reason, d.policyVersion);
        return deny(c, 503, "relaygate_unavailable");
      case "invalid":
        return deny(c, 400, "relaygate_bad_request", { detail: d.reason });
    }
  };

  /** Whether a session has an owner whose claim counts in this workspace (docs/contract.md, "The first claim"). */
  const countsIn = (id: string, where: string | undefined): boolean => {
    if (!store.session(id)) return false;
    const scoped = store.claimedWorkspaces(id);
    return scoped.length === 0 || where === undefined || scoped.includes(where);
  };

  /**
   * Decides every session a request writes, then claims the new ones in one transaction. If another uploader got
   * one of them first (while the classifier ran), nothing is claimed and the whole request is decided again against
   * the real owners. Returns the ids this request claimed. `claim: false` decides the same way and claims nothing.
   */
  const gateWrites = async (c: Ctx, writes: Map<string, string>, opts: { claim: boolean; start?: StartCaller } = { claim: true }, attempt = 0): Promise<Response | string[]> => {
    const fresh: string[] = [];
    const userId = c.get("principal").userId;
    const unavailable = (id: string, reason: string, detail: string) => {
      audit(c, "session.write", "w", id, "unavailable", "mode", reason);
      return deny(c, 503, "relaygate_unavailable", { detail });
    };
    const notChecked = "could not check whether this session already exists; retry";
    // Where this upload lands matters for a session that isn't owned yet, or is owned in some workspaces only.
    const named = c.get("callerWorkspace");
    const asks = claims && opts.claim ? [...writes.keys()].find((id) => !countsIn(id, named) || (named === undefined && store.claimedWorkspaces(id).length > 0)) : undefined;
    // A batch capability is never a read credential. For this caller only a
    // workspace-matched claim-check service token can verify existing owners.
    const reader = asks === undefined ? undefined : await claims!.reader(c.get("controlKind") === "shepherd"
      ? { workspace: named, org: c.get("callerOrg") }
      : { authorization: credential(c), workspace: named, org: c.get("callerOrg"), identify: () => deviceWorkspace(c) }, asks);
    const where = named ?? reader?.workspace;
    if (asks !== undefined && where === undefined) return unavailable(asks, "claim_check_unavailable", notChecked);
    const versions = new Map<string, number>();
    // Adoption can scope a row that counted everywhere while this request waits: it may no longer count here.
    const scopeOf = (id: string) => store.claimedWorkspaces(id).join("\n");
    const scopes = new Map([...writes.keys()].map((id) => [id, scopeOf(id)]));
    const allowed: Array<[string, Awaited<ReturnType<typeof decideWrite>>]> = [];
    const retryChanged = () =>
      attempt >= 2
        ? deny(c, 409, "relaygate_conflict", { detail: "session access changed concurrently; retry" })
        : gateWrites(c, writes, opts, attempt + 1);
    for (const [id, content] of writes) {
      const isNew = !countsIn(id, where);
      const version = store.sessionAccess(id)?.version ?? 0;
      const decision = await decideWrite(c, id, content, where);
      if ((store.sessionAccess(id)?.version ?? 0) !== version) return retryChanged();
      if (decision.status !== "allow") return refusal(c, id, decision)!;
      versions.set(id, version);
      allowed.push([id, decision]);
      if (isNew) fresh.push(id);
    }
    // Sessions may already hold one of these under another uploader, who would lose it to this claim.
    let own: ReadonlySet<string> | undefined;
    if (claims && opts.claim && fresh.length > 0) {
      if (fresh.length > MAX_CLAIMS) return deny(c, 400, "relaygate_bad_request", { detail: `at most ${MAX_CLAIMS} new sessions per upload` });
      if (!reader) return unavailable(fresh[0]!, "claim_check_unavailable", notChecked);
      const held = new Map(fresh.flatMap((id) => { const h = store.heldSession(id, where); return h ? [[id, h] as const] : []; }));
      const found = await claims.check(fresh, reader, userId, held, c.get("controlKind") === "shepherd");
      if (found.verdict !== "clear") {
        // A parallel upload claimed it meanwhile, and what the check saw may be that upload: decide again by its owner.
        if (countsIn(found.id, where)) return retryChanged();
        if (found.verdict === "other") {
          audit(c, "session.write", "w", found.id, "deny", "mode", "session_exists_unowned");
          return deny(c, 403, "relaygate_denied", { op: "w", resource: `session:${found.id}` });
        }
        // Often only until Sessions has indexed it, so the uploader should keep it and retry.
        return found.verdict === "unproven"
          ? unavailable(found.id, "session_exists_unproven", `session ${found.id} already exists and its uploader can't be shown yet; retry, or ask an operator to adopt it`)
          : unavailable(found.id, "claim_check_unavailable", notChecked);
      }
      own = found.own;
    }
    // A policy for an earlier session can change while a later session is being classified. Recheck the whole
    // batch synchronously before any fetch begins, then audit the stable allow decisions.
    const claiming = new Set(fresh);
    if ([...versions].some(([id, version]) => (store.sessionAccess(id)?.version ?? 0) !== version || (!claiming.has(id) && scopeOf(id) !== scopes.get(id)))) return retryChanged();
    for (const [id, decision] of allowed) refusal(c, id, decision);
    if (fresh.length === 0 || !opts.claim) return [];
    const result = store.claimSessions(fresh, c.get("agent").id, c.get("principal").gid, { userId, own, workspace: where, scoped: claims !== undefined, start: opts.start });
    if (result.claimed) return fresh;
    if (attempt > 0) return deny(c, 409, "relaygate_conflict", { detail: "sessions were claimed concurrently; retry" });
    return gateWrites(c, writes, opts, attempt + 1);
  };

  /**
   * Forwards an upload. Claims are never released, even when Sessions rejects the upload: releasing could hand a
   * session that a concurrent upload filled to another group. A failed first upload leaves the session with the
   * agent that will retry it (session ids are chosen by the uploader).
   */
  const upload = async (c: Ctx, path: string, body: unknown, sessionIds: string[]) => {
    const result = await upstream(c, cfg.uploadUrl, "POST", path, JSON.stringify(body), "application/json", { audience: "ingest-edge", access: "write", sessionIds });
    noteWorkspace(c, result, sessionIds);
    return pass(result);
  };

  /** Where the owner of a session no workspace has claimed uploads it: a first claim must not hide a second copy. */
  const noteWorkspace = (c: Ctx, result: Upstream | Response, sessionIds: string[]) => {
    const workspace = c.get("callerWorkspace");
    if (!workspace || result instanceof Response || result.status < 200 || result.status >= 300) return;
    store.noteSessionWorkspace(workspace, sessionIds.filter((id) => store.session(id)?.owner === c.get("agent").id && store.claimedWorkspaces(id).length === 0));
  };

  // Register the tighter acknowledgement cap first: middleware order matters, otherwise the general upload cap
  // would buffer up to 4 MiB before this route could apply its 8 KiB limit.
  app.use(
    "/sessions/v1/coordination/advisories/:advisoryId/ack",
    bodyLimit({ maxSize: MAX_COORDINATION_ACK, onError: (c) => deny(c, 413, "relaygate_bad_request", { detail: "acknowledgement body too large" }) }),
  );
  // No other request body is buffered past the cap (Sessions' own limit is 2 MiB).
  app.use(
    "/sessions/*",
    bodyLimit({ maxSize: MAX_UPLOAD, onError: (c) => deny(c, 413, "relaygate_bad_request", { detail: "request body too large" }) }),
  );
  // After the cap. A route registered earlier would parse its body before this middleware runs.
  mountDirectory(app, store, cfg.internalSecret);

  const gateRead = (c: Ctx, id: string) => {
    const result = SESSION_ID.test(id) ? readCheck(c, id) : undefined;
    const ok = result?.allowed ?? false;
    // An owner's read of a session nothing else opens to them is told apart in the audit log.
    const byOwner = ok && openedByOwnerRule(c, [id]).length > 0;
    audit(c, "session.read", "r", id, ok ? "allow" : "deny", "mode", ok ? (byOwner ? "organization_owner" : "read") : "read_denied");
    return ok ? undefined : deny(c, 404, "relaygate_not_found");
  };

  const canManageAccess = (c: Ctx): boolean => {
    const allowed = new Set(deps.policy().sessionAccessAdmins.gids);
    return allGroups(c.get("principal")).some((gid) => allowed.has(gid));
  };
  const accessDeny = (c: Ctx, id: string): Response => {
    audit(c, "session.access.manage", "w", id, "deny", "mode", "not_in_sessionAccessAdmins");
    return deny(c, 403, "relaygate_denied", { op: "w", resource: `session:${id}:access` });
  };
  /**
   * Administrators manage the whole card. The Control user who owns the session
   * may list it and change directory read grants, and only while their
   * authenticated workspace is the session binding (or, before the first
   * directory grant, any workspace their credential names). The refusal is the
   * same whether or not the session exists.
   */
  /**
   * A narrower is a person acting through their own desktop or browser sign-in.
   * Agents they launch, hosted connectors and MCP or share read tokens carry the
   * same groups but never the narrower power.
   */
  const personalCredential = (c: Ctx): boolean => {
    const kind = c.get("controlKind");
    const reader = c.get("callerReaderKind");
    return Boolean(c.get("viaControl") && (kind === "device" || (kind === "read" && (reader === "browser" || reader === "device"))));
  };
  const canNarrowAccess = (c: Ctx): boolean => {
    if (!personalCredential(c)) return false;
    const allowed = new Set(deps.policy().sessionAccessNarrowers.gids);
    return allGroups(c.get("principal")).some((gid) => allowed.has(gid));
  };
  type AccessActor = "admin" | "owner" | "narrower" | "deny";
  /**
   * The owner and a narrower act only while their authenticated workspace is
   * the session's: its binding, its claims, or, before either, any workspace
   * their credential names. A narrower additionally needs the session to be
   * bound, or claimed in exactly one workspace, so a workspace administrator
   * never narrows a session whose workspace relaygate cannot name or binds a
   * session other workspaces share. An owner who is also a narrower
   * acts as the owner.
   */
  const accessActor = (c: Ctx, id: string): AccessActor => {
    if (canManageAccess(c)) return "admin";
    const caller = c.get("callerWorkspace");
    const session = store.session(id);
    if (!session || typeof caller !== "string") return "deny";
    const bound = store.sessionWorkspace(id);
    if (bound !== undefined && bound !== caller) return "deny";
    const claimed = store.claimedWorkspaces(id);
    if (claimed.length > 0 && !claimed.includes(caller)) return "deny";
    if (session.owner === c.get("agent").id) return "owner";
    // Unbound and claimed in several workspaces: a narrower's write would bind it to
    // theirs and shut the others out, so only a bound or single-workspace session.
    if (canNarrowAccess(c) && (bound !== undefined || claimed.length === 1)) return "narrower";
    return "deny";
  };
  const actorReason: Record<Exclude<AccessActor, "deny">, string> = {
    admin: "sessionAccessAdmins",
    owner: "sessionOwner",
    narrower: "sessionAccessNarrowers",
  };
  const permitAccess = (c: Ctx, id: string, scope: "card" | "admin"): Response | undefined => {
    const actor = accessActor(c, id);
    const ok = actor === "admin" || (scope === "card" && actor !== "deny");
    if (!ok) return accessDeny(c, id);
    audit(c, "session.access.manage", "w", id, "allow", "mode", actorReason[actor as Exclude<AccessActor, "deny">]);
    return undefined;
  };
  /** What `GET .../access` shows: the live row, or the effective policy at the marker's version. */
  const currentCard = (id: string, session: { owner: string; gid: number }) => {
    const runtime = store.sessionAccess(id);
    if (runtime && !runtime.reset) return { runtime: true, access: accessCard(runtime) };
    const resolved = resolveSession(id, session, deps.policy(), runtime);
    return {
      runtime: false,
      reset: runtime?.reset ?? false,
      ...(runtime?.private ? { private: true } : {}),
      access: { sessionId: id, gid: resolved.gid, mode: resolved.mode, acl: resolved.acl, users: [], label: groupLabel(deps.policy(), resolved.gid), version: runtime?.version ?? 0 },
    };
  };
  const accessCard = (row: SessionAccessRow) => ({
    sessionId: row.sessionId,
    gid: row.gid,
    mode: row.mode,
    acl: combinePolicyAcl(row.acl, deps.policy()),
    users: row.users,
    label: row.label,
    reset: row.reset,
    version: row.version,
    updatedAt: row.updatedAt,
  });

  // A librarian/control-plane principal replaces the runtime access policy. Per-person grants use only Control's
  // durable opaque user id; relaygate never stores an email or display name with the session policy.
  const accessPreflight = (c: Ctx) =>
    c.body(null, 204, {
      "access-control-allow-methods": "GET, PATCH, POST, OPTIONS",
      "access-control-allow-headers": "authorization, content-type, x-relaygate-token",
      "access-control-max-age": "600",
    });
  app.options("/sessions/v1/sessions/:id/access", accessPreflight);
  app.options("/sessions/v1/sessions/:id/access/history", accessPreflight);
  app.options("/sessions/v1/sessions/:id/access/reset", accessPreflight);
  app.get("/sessions/v1/sessions/:id/access", (c) => {
    const id = c.req.param("id");
    if (!SESSION_ID.test(id)) return deny(c, 400, "relaygate_bad_request", { detail: "invalid session id" });
    const refused = permitAccess(c, id, "card");
    if (refused) return refused;
    const session = store.session(id);
    if (!session) return deny(c, 404, "relaygate_not_found");
    // The caller's own powers on this card, so a client offers only what will be accepted:
    // admin replaces, resets and reads history; owner narrows and shares by read; narrower only narrows.
    return c.json({ ...currentCard(id, session), actor: accessActor(c, id), features: ACCESS_FEATURES });
  });

  /**
   * `fence: true` (docs/design/session-access-fence.md): version + 1 and a history row, and no reader's access
   * changes. An owner or narrower needs their own sign-in and names their workspace; nothing is bound or granted.
   */
  const fenceAccess = (c: Ctx, id: string, session: { owner: string; gid: number }, actor: Exclude<AccessActor, "deny">, body: object): Response => {
    const parsed = SessionAccessFence.safeParse(body);
    if (!parsed.success) return deny(c, 400, "relaygate_bad_request", { detail: parsed.error.issues[0]?.message });
    let scope: { workspace: string; narrower: boolean } | undefined;
    if (actor !== "admin") {
      const caller = c.get("callerWorkspace");
      if (!personalCredential(c) || typeof caller !== "string" || parsed.data.workspaceId !== caller) return accessDeny(c, id);
      scope = { workspace: caller, narrower: actor === "narrower" };
    }
    // The policy in force is read here and handed to the store with no await in between.
    const policy = deps.policy();
    const current = resolveSession(id, session, policy, store.sessionAccess(id));
    const result = store.fenceSessionAccess(id, parsed.data.expectedVersion, c.get("agent").id, parsed.data.reason, {
      gid: current.gid,
      mode: current.mode,
      acl: [...(current.acl ?? [])],
      users: [...(current.users ?? [])],
      label: groupLabel(policy, current.gid) ?? null,
    }, scope);
    if (!result.updated && result.scope) return accessDeny(c, id);
    if (!result.updated) return deny(c, 409, "relaygate_conflict", { currentVersion: result.currentVersion });
    if (actor !== "admin") audit(c, "session.access.manage", "w", id, "allow", "mode", actorReason[actor]);
    store.audit({
      agentId: c.get("agent").id,
      action: "session.access.update",
      op: "w",
      resourceKind: "session",
      resourceId: id,
      decision: "allow",
      stage: "mode",
      reason: `fence:version:${result.row.version}`,
    });
    return c.json({ fence: true, ...currentCard(id, session) });
  };

  app.patch("/sessions/v1/sessions/:id/access", async (c) => {
    const id = c.req.param("id");
    if (!SESSION_ID.test(id)) return deny(c, 400, "relaygate_bad_request", { detail: "invalid session id" });
    const actor = accessActor(c, id);
    if (actor === "deny") return accessDeny(c, id);
    if (actor === "admin") audit(c, "session.access.manage", "w", id, "allow", "mode", "sessionAccessAdmins");
    const session = store.session(id);
    if (!session) return deny(c, 404, "relaygate_not_found");
    const body: unknown = await c.req.json().catch(() => null);
    if (body && typeof body === "object" && !Array.isArray(body) && "fence" in body) return fenceAccess(c, id, session, actor, body);
    const parsed = SessionAccessPatch.safeParse(body);
    if (!parsed.success) return deny(c, 400, "relaygate_bad_request", { detail: parsed.error.issues[0]?.message });
    const policy = deps.policy();
    if (parsed.data.gid !== undefined && !policy.groups.some((g) => g.gid === parsed.data.gid)) {
      const detail = store.directoryGidKnown(parsed.data.gid)
        ? "a directory group cannot own a session"
        : `unknown gid ${parsed.data.gid}`;
      return deny(c, 400, "relaygate_bad_request", { detail });
    }
    const namedGids = (parsed.data.acl ?? []).map((e) => e.gid);
    const unknown = namedGids.find((gid) => !policy.groups.some((g) => g.gid === gid) && !store.directoryGidKnown(gid));
    if (unknown !== undefined) return deny(c, 400, "relaygate_bad_request", { detail: `unknown gid ${unknown}` });
    const directory = parsed.data.workspaceId !== undefined || parsed.data.expectedDirectoryVersion !== undefined
      ? (parsed.data.workspaceId !== undefined && parsed.data.expectedDirectoryVersion !== undefined
        ? { workspaceId: parsed.data.workspaceId, expectedVersion: parsed.data.expectedDirectoryVersion }
        : null)
      : undefined;
    if (directory === null) return deny(c, 400, "relaygate_bad_request", { detail: "directory workspace and version are required together" });
    let directoryEvidence: WorkspaceEvidence = null;
    if (directory) {
      const presented = callerCredential(c);
      const evidence = await sessionWorkspaceEvidence(
        cfg,
        store,
        id,
        directory.workspaceId,
        presented ? { credential: presented, principal: c.get("principal") } : undefined,
      );
      if (evidence?.kind === "unavailable") return deny(c, 503, "relaygate_unavailable");
      directoryEvidence = evidence;
      const claimed = store.claimedWorkspaces(id);
      if (claimed.length > 0 && !claimed.includes(directory.workspaceId)) {
        return deny(c, 400, "relaygate_bad_request", { detail: "directory group is not in this session workspace" });
      }
      if (evidence?.workspaceId !== directory.workspaceId) {
        const detail = evidence
          ? "directory group is not in this session workspace"
          : "session workspace is not attested";
        return deny(c, 400, "relaygate_bad_request", { detail });
      }
    }
    // Omitted fields come from the row after attestation. A person grant written while that read was in flight stays.
    const before = store.sessionAccess(id);
    const current = resolveSession(id, session, policy, before);
    if (actor === "owner" || actor === "narrower") {
      const caller = c.get("callerWorkspace");
      const keptLabel = before && !before.reset ? before.label : groupLabel(policy, current.gid) ?? null;
      const previousAcl = before && !before.reset ? combinePolicyAcl(current.acl ?? [], policy) : [...(current.acl ?? [])];
      const permitted = typeof caller === "string" && (actor === "owner"
        ? ownerAccessChange(parsed.data, current, previousAcl, before, keptLabel, caller, (gid) => store.directoryGidKnown(gid))
        : narrowerAccessChange(parsed.data, current, previousAcl, before, keptLabel, caller));
      if (!permitted) return accessDeny(c, id);
      audit(c, "session.access.manage", "w", id, "allow", "mode", actorReason[actor]);
    }
    const result = store.putSessionAccess(
      {
        sessionId: id,
        gid: parsed.data.gid ?? current.gid,
        mode: parsed.data.mode ?? current.mode,
        acl: parsed.data.acl ?? [...(current.acl ?? [])],
        users: parsed.data.users ?? (before && !before.reset ? [...before.users] : []),
        label: parsed.data.label === undefined ? (before && !before.reset ? before.label : groupLabel(policy, current.gid) ?? null) : parsed.data.label,
        reset: false,
        private: false,
        updatedBy: c.get("agent").id,
      },
      parsed.data.expectedVersion,
      parsed.data.reason,
      directory ? { ...directory, attested: directoryEvidence?.via === "claim" ? "claim" : true } : undefined,
    );
    if (!result.updated && result.directory === "stale") {
      return deny(c, 409, "relaygate_conflict", { detail: "directory_stale", directoryVersion: result.directoryVersion ?? null });
    }
    if (!result.updated && result.directory === "expired") {
      return deny(c, 409, "relaygate_conflict", { detail: "directory_expired", directoryVersion: result.directoryVersion ?? null });
    }
    if (!result.updated && result.directory === "unbound") {
      return deny(c, 400, "relaygate_bad_request", { detail: "session workspace is not attested" });
    }
    if (!result.updated && result.directory === "workspace") {
      return deny(c, 400, "relaygate_bad_request", { detail: "directory group is not in this session workspace" });
    }
    if (!result.updated && result.directory === "inactive") {
      return deny(c, 400, "relaygate_bad_request", { detail: "a retired directory group cannot be added or changed" });
    }
    if (!result.updated && result.directory === "required") {
      return deny(c, 400, "relaygate_bad_request", { detail: "directory workspace and version are required" });
    }
    if (!result.updated) return deny(c, 409, "relaygate_conflict", { currentVersion: result.currentVersion });
    store.audit({
      agentId: c.get("agent").id,
      action: "session.access.update",
      op: "w",
      resourceKind: "session",
      resourceId: id,
      decision: "allow",
      stage: "mode",
      reason: `version:${result.row.version}`,
    });
    return c.json({ runtime: true, access: accessCard(result.row) });
  });

  app.post("/sessions/v1/sessions/:id/access/reset", async (c) => {
    const id = c.req.param("id");
    if (!SESSION_ID.test(id)) return deny(c, 400, "relaygate_bad_request", { detail: "invalid session id" });
    const refused = permitAccess(c, id, "admin");
    if (refused) return refused;
    const session = store.session(id);
    if (!session) return deny(c, 404, "relaygate_not_found");
    const parsed = SessionAccessReset.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) return deny(c, 400, "relaygate_bad_request", { detail: parsed.error.issues[0]?.message });
    const effective = resolveSession(id, session, deps.policy());
    const result = store.putSessionAccess(
      {
        sessionId: id,
        gid: effective.gid,
        mode: effective.mode,
        acl: [...(effective.acl ?? [])],
        users: [],
        label: groupLabel(deps.policy(), effective.gid) ?? null,
        reset: true,
        private: false,
        updatedBy: c.get("agent").id,
      },
      parsed.data.expectedVersion,
      parsed.data.reason,
    );
    // Reset restores policy defaults. It may drop directory grants, and it takes no directory writer.
    if (!result.updated && result.directory) {
      return deny(c, 400, "relaygate_bad_request", { detail: "reset cannot add or change a directory group" });
    }
    if (!result.updated) return deny(c, 409, "relaygate_conflict", { currentVersion: result.currentVersion });
    store.audit({
      agentId: c.get("agent").id,
      action: "session.access.reset",
      op: "w",
      resourceKind: "session",
      resourceId: id,
      decision: "allow",
      stage: "mode",
      reason: `version:${result.row.version}`,
    });
    return c.json({ runtime: false, reset: true, access: accessCard(result.row) });
  });

  mountAccessWriters(app, store, deps.policy, currentCard, cfg.accessWriters ?? {});

  app.get("/sessions/v1/sessions/:id/access/history", (c) => {
    const id = c.req.param("id");
    if (!SESSION_ID.test(id)) return deny(c, 400, "relaygate_bad_request", { detail: "invalid session id" });
    const refused = permitAccess(c, id, "admin");
    if (refused) return refused;
    if (!store.session(id)) return deny(c, 404, "relaygate_not_found");
    const after = Number(c.req.query("after") ?? 0);
    const limit = Math.min(Math.max(Number(c.req.query("limit") ?? 200), 1), 1000);
    if (!Number.isInteger(after) || after < 0 || !Number.isInteger(limit)) return deny(c, 400, "relaygate_bad_request");
    return c.json({ rows: store.sessionAccessAudit(id, after, limit) });
  });

  // Append turns. Turns are attributed to the agent, whatever the client sent.
  app.post("/sessions/v1/sessions/:id/turns", async (c) => {
    const id = c.req.param("id");
    if (!SESSION_ID.test(id)) return deny(c, 400, "relaygate_bad_request", { detail: "invalid session id" });
    const body = (await c.req.json().catch(() => null)) as { turns?: unknown } | null;
    if (!body || !Array.isArray(body.turns)) return deny(c, 400, "relaygate_bad_request", { detail: "turns[] required" });
    const name = c.get("agent").name;
    const turns: Array<Record<string, unknown>> = (body.turns as Array<Record<string, unknown>>).map((t) => ({ ...t, sessionOwner: name }));
    const forwarded = { ...body, sessionOwner: name, turns };
    // The classifier sees everything that is forwarded, not only `content`.
    const gate = await gateWrites(c, new Map([[id, JSON.stringify(forwarded)]]));
    if (gate instanceof Response) return gate;
    return upload(c, `/v1/sessions/${encodeURIComponent(id)}/turns`, forwarded, [id]);
  });

  // Batch upload. Every session a batch touches must be writable, or nothing is forwarded.
  app.post("/sessions/v1/ingest", async (c) => {
    const body = (await c.req.json().catch(() => null)) as { records?: unknown } | null;
    if (!body || !Array.isArray(body.records)) return deny(c, 400, "relaygate_bad_request", { detail: "records[] required" });
    const name = c.get("agent").name;
    // Attribution relaygate vouches for: a tag naming the agent (client-sent relaygate: tags are dropped), and the
    // agent as sessionOwner wherever a record names one.
    const records: Array<Record<string, unknown>> = (body.records as Array<Record<string, unknown>>).map((r) => {
      const tags = Array.isArray(r.tags) ? r.tags.filter((t) => typeof t === "string" && !t.startsWith("relaygate:")) : [];
      return { ...r, tags: [...tags, `relaygate:agent:${name}`], ...("sessionOwner" in r ? { sessionOwner: name } : {}) };
    });
    const bySession = new Map<string, Array<Record<string, unknown>>>();
    for (const r of records) {
      const id = r.sessionId;
      if (typeof id !== "string" || !SESSION_ID.test(id)) return deny(c, 400, "relaygate_bad_request", { detail: "every record needs a valid sessionId" });
      bySession.set(id, [...(bySession.get(id) ?? []), r]);
    }
    // Each session's classification covers its records and every top-level field the batch forwards.
    const { records: _records, ...envelope } = body as Record<string, unknown>;
    const gate = await gateWrites(c, new Map([...bySession].map(([id, rs]) => [id, JSON.stringify({ ...envelope, records: rs })])));
    if (gate instanceof Response) return gate;
    return upload(c, "/v1/ingest", { ...envelope, records }, [...bySession.keys()]);
  });

  const filling = new Set<string>();
  /**
   * List and search: only the items the caller may read. The read API does not know which those are, so when some of
   * its page were hidden this reads on until the caller's page is full, the read API has no more, or a bound is hit.
   *
   * The read API's cursor is opaque and stands at the end of its page, so only whole pages are taken: every answer
   * ends exactly where its cursor continues. A page with more readable items than still fit is read again, cut after
   * the last one that fits. A later page that fails, or that is not the same workspace's, is not taken: the answer
   * then ends at the page before it.
   */
  const filteredRead = async (c: Ctx, key: "sessions" | "events", action: string, shape: (item: any) => any = (item) => item): Promise<Response> => {
    const path = withCallerWorkspace(c, upstreamPath(c));
    const scope = { audience: "session-read-api", access: "filter" } as const;
    // From before the first read, so a slow one is never made slower. It does not cut that one short.
    const signal = AbortSignal.any([c.req.raw.signal, AbortSignal.timeout(cfg.fillTimeoutMs ?? FILL_DEADLINE_MS)]);
    const first = await upstream(c, cfg.readUrl, "GET", path, undefined, undefined, scope);
    if (first instanceof Response || first.status !== 200) return pass(first);
    const attested = pageWorkspace(path, first);
    const readable = (items: any[]) => items.filter((item) => typeof item?.sessionId === "string" && readableCopy(c, item.sessionId, item, attested));
    const page = json(first) ?? {};
    const items: any[] = Array.isArray(page[key]) ? page[key] : [];
    let kept = readable(items);
    let seen = items.length;
    let last = first;
    const query = new URL(path, "http://relaygate.invalid").searchParams;
    const asked = Number(query.get("limit") || Number.NaN);
    // Without a usable limit the read API applied its own, which is at least what it sent.
    const size = Math.min(Number.isInteger(asked) && asked > 0 ? asked : items.length, PAGE_MAX[key]);
    const more = (cursor: unknown): cursor is string => typeof cursor === "string" && cursor !== "";
    const caller = (c.get("agent") as Agent).id;
    if (kept.length < items.length && kept.length < size && more(page.nextCursor) && query.getAll("limit").length <= 1 && query.getAll("cursor").length <= 1
        && filling.size < FILL_CONCURRENCY && !filling.has(caller)) {
      filling.add(caller);
      try {
        let cut: number | undefined;
        for (let reads = 0; reads < FILL_READS && kept.length < size && more(page.nextCursor) && !signal.aborted; reads++) {
          const room = size - kept.length;
          // As many as should hold what is missing, at the rate readable so far.
          const limit = cut ?? Math.min(PAGE_MAX[key], Math.ceil(room * seen / Math.max(kept.length, 0.1)));
          query.set("cursor", page.nextCursor);
          query.set("limit", String(limit));
          const res = await upstream(c, cfg.readUrl, "GET", `${path.split("?")[0]}?${query}`, undefined, undefined, scope, false, signal);
          if (res instanceof Response || res.status !== 200 || res.headers.get(WORKSPACE_ATTESTATION) !== first.headers.get(WORKSPACE_ATTESTATION)) break;
          const next = json(res);
          // Without a cursor or a plain "no more", the caller could not go on from this page.
          const ends = next?.nextCursor === null || (more(next?.nextCursor) && next.nextCursor.length <= 4096 && next.nextCursor !== page.nextCursor);
          if (!ends || !Array.isArray(next[key]) || next[key].length > limit) break;
          const found = readable(next[key]);
          if (found.length > room) {
            // Read again up to there. Should that hold more than fits too, the list moved: leave it for the next request.
            if (cut !== undefined) break;
            cut = next[key].indexOf(found[room - 1]) + 1;
            continue;
          }
          cut = undefined;
          kept.push(...found);
          seen += next[key].length;
          page.nextCursor = next.nextCursor;
          if (next.incomplete !== undefined && page.incomplete?.reason !== "session_partial_unbounded") page.incomplete = next.incomplete;
          last = res;
        }
      } finally {
        filling.delete(caller);
      }
      // Access, or the caller's place in a directory group, can have been withdrawn while reading on.
      const principal = c.get("principal");
      c.set("principal", withDirectoryGroups({ ...principal, groups: principal.groups.filter((gid) => store.directoryGidWorkspace(gid) === undefined) }, store));
      kept = readable(kept);
    }
    const shown = kept.map(shape);
    auditPage(c, action, shown);
    const out = pass(first, filteredPage(page, key, shown));
    // Where this backend's part ends is the last page's to say.
    const continuation = last.headers.get(READ_CONTINUATION);
    if (continuation) out.headers.set(READ_CONTINUATION, continuation);
    return out;
  };

  // List and search: only sessions the caller may read.
  app.get("/sessions/v1/sessions", async (c) => {
    const invalid = workspaceRefusal(c);
    if (invalid) return invalid;
    const policy = deps.policy();
    return filteredRead(c, "sessions", "session.list", (s) => annotate(s, s.sessionId, policy));
  });

  // This is the read API's owner-and-fence decision for one public Share link.
  // Relaygate's session ACL and fallback credential cannot authorize it.
  app.get("/sessions/v1/sessions/:id/share-transcript", async (c) => {
    if (c.req.method !== "GET") return deny(c, 404, "relaygate_route_not_proxied");
    const id = c.req.param("id");
    const auth = callerCredential(c);
    const workspace = c.get("callerWorkspace");
    if (!c.get("viaControl") || c.get("callerReaderKind") !== "share" || !auth || controlTokenKind(auth.replace(/^Bearer\s+/i, "")) !== "read" ||
        !workspace || !WORKSPACE_ID.test(workspace)) return deny(c, 403, "relaygate_denied");
    if (!shareSessionId(id)) return deny(c, 400, "relaygate_bad_request");
    const params = scopedQuery(c);
    if (!params) return deny(c, 400, "relaygate_bad_request");
    for (const name of params.keys()) {
      if (!["workspace", "source", "limit", "cursor"].includes(name) || params.getAll(name).length !== 1) {
        return deny(c, 400, "relaygate_bad_request");
      }
    }
    if (params.get("workspace") !== workspace || !params.get("source") || params.get("cursor") === "") {
      return deny(c, 400, "relaygate_bad_request");
    }
    const path = `/v1/sessions/${encodeURIComponent(id)}/share-transcript?${params.toString()}`;
    const res = await upstream(c, cfg.readUrl, "GET", path, undefined, undefined,
      { audience: "session-read-api", access: "read", sessionIds: [id] }, true, c.req.raw.signal);
    const out = pass(res);
    out.headers.set("cache-control", "private, no-store");
    return out;
  });

  for (const view of READ_VIEWS) {
    app.get(`/sessions/v1/sessions/:id/${view}`, async (c) => {
      const invalid = workspaceRefusal(c);
      if (invalid) return invalid;
      const id = c.req.param("id");
      const refused = gateRead(c, id);
      if (refused) return refused;
      const bound = readScope(c, id);
      const path = bound ? withWorkspaceQuery(upstreamPath(c), bound) : upstreamPath(c);
      const res = evidenceRefusal(c, await upstream(c, cfg.readUrl, "GET", path, undefined, undefined, { audience: "session-read-api", access: "read", sessionIds: [id] }), bound, "session.read", id);
      if (!LABELED_VIEWS.has(view) || res instanceof Response || res.status !== 200) return pass(res);
      // One session's metadata and catalog carry its group label; otherwise the body passes byte for byte.
      const body = json(res);
      if (!body || typeof body !== "object" || Array.isArray(body)) return pass(res);
      const policy = deps.policy();
      if (!("relaygate" in body) && !annotation(id, policy)) return pass(res);
      return pass(res, annotate(body, id, policy));
    });
  }

  // Events inside one session (gated), or a workspace transcript search (`q`), filtered to readable sessions.
  app.get("/sessions/v1/events", async (c) => {
    const query = scopedQuery(c);
    if (!query) return deny(c, 400, "relaygate_bad_request", { detail: "query must use valid percent-encoded UTF-8" });
    const ids = query.getAll("session");
    const searches = query.getAll("q");
    if (ids.length > 1 || searches.length > 1) {
      return deny(c, 400, "relaygate_bad_request", { detail: "at most one session= and q= through relaygate" });
    }
    const invalid = workspaceRefusal(c);
    if (invalid) return invalid;
    const id = ids[0] ?? "";
    if (id) {
      const refused = gateRead(c, id);
      if (refused) return refused;
      const bound = readScope(c, id);
      const path = bound ? withWorkspaceQuery(upstreamPath(c), bound) : upstreamPath(c);
      return pass(evidenceRefusal(c, await upstream(c, cfg.readUrl, "GET", path, undefined, undefined, { audience: "session-read-api", access: "read", sessionIds: [id] }), bound, "session.read", id));
    }
    if (!(searches[0] ?? "")) return deny(c, 400, "relaygate_bad_request", { detail: "a non-empty session= or q= is required through relaygate" });
    return filteredRead(c, "events", "session.search");
  });

  // Native uploads (the desktop delivery protocol): one JSON batch, possibly gzip or zstd encoded. Every record must
  // name its session, every session must be writable, and the original bytes are forwarded unchanged.
  app.post("/sessions/v1/delivery/batches", async (c) => {
    const raw = Buffer.from(await c.req.arrayBuffer());
    let decoded: Buffer;
    try {
      const enc = (c.req.header("content-encoding") ?? "identity").toLowerCase();
      if (enc === "identity" || enc === "") decoded = raw;
      else if (enc === "gzip") decoded = gunzipSync(raw, { maxOutputLength: MAX_UPLOAD });
      else if (enc === "zstd") decoded = zstdDecompressSync(raw, { maxOutputLength: MAX_UPLOAD });
      else return deny(c, 415, "relaygate_bad_request", { detail: `content-encoding ${enc} not supported` });
    } catch {
      return deny(c, 400, "relaygate_bad_request", { detail: "batch could not be decoded" });
    }
    let body: any;
    try {
      body = JSON.parse(decoded.toString("utf8"));
    } catch {
      return deny(c, 400, "relaygate_bad_request", { detail: "batch is not JSON" });
    }
    const records = body?.batch?.records;
    if (!Array.isArray(records) || records.length === 0) return deny(c, 400, "relaygate_bad_request", { detail: "batch.records[] required" });
    const bySession = new Map<string, unknown[]>();
    for (const r of records) {
      // A record without a session can't be placed in any group, so it is refused rather than let through.
      const id = r?.session_id;
      if (typeof id !== "string" || !SESSION_ID.test(id)) return deny(c, 400, "relaygate_bad_request", { detail: "every record needs a session_id relaygate can gate" });
      const group = bySession.get(id);
      if (group) group.push(r);
      else bySession.set(id, [r]);
    }
    const { records: _r, ...batchEnvelope } = body.batch;
    const starting = startCaller(cfg.sessionStarts, { orgId: c.get("callerOrg"), workspaceId: c.get("callerWorkspace"), userId: c.get("principal").userId, kind: c.get("controlKind") });
    const gate = await gateWrites(c, new Map([...bySession].map(([id, rs]) => [id, JSON.stringify({ ...body, batch: { ...batchEnvelope, records: rs } })])), { claim: true, start: starting });
    if (gate instanceof Response) return gate;
    const result = await upstream(c, cfg.uploadUrl, "POST", "/v1/delivery/batches", raw, undefined, { audience: "ingest-edge", access: "write", sessionIds: [...bySession.keys()] });
    const workspace = c.get("callerWorkspace");
    noteWorkspace(c, result, [...bySession.keys()]);
    if (!(result instanceof Response) && result.status >= 200 && result.status < 300 && workspace && c.get("viaControl")) {
      const refs = records.filter((record: any) => gate.includes(record.session_id) && record.kind === "session_event" && record.operation === "upsert" &&
        typeof record.source === "string" && /^[a-z0-9][a-z0-9._-]{0,63}$/.test(record.source))
        .map((record: any) => ({ sessionId: record.session_id as string, source: record.source as string }));
      store.rememberSessionSources(workspace, refs);
    }
    // Only what Sessions accepted counts, whether this batch or an earlier try of it made the claim.
    if (starting && !(result instanceof Response) && result.status >= 200 && result.status < 300) noteSessionRecords(store, starting, records);
    return pass(result);
  });

  // --- relay-control principals ------------------------------------------------------------------------------
  if (deps.control) {
    const control = deps.control;
    // relay-control mints dashboard read tokens through relaygate (its Sessions read URL points here). The call is
    // forwarded without its reader_kind and role; on success relaygate records the token's hash and the identity the
    // mint named, which is how it later knows who holds the token. Never through a public Sessions host.
    const mint = (path: string, record: boolean) =>
      app.post(`/sessions${path}`, async (c) => {
        if (c.req.header(HOST_MOUNTED)) return deny(c, 404, "relaygate_route_not_proxied");
        const auth = c.req.header("authorization") ?? "";
        if (cfg.internalSecret && auth !== `Bearer ${cfg.internalSecret}`) return deny(c, 401, "relaygate_unauthenticated");
        // relay-control says how the reader authenticated and their org role; relaygate keeps both with the token and the
        // read API never sees them.
        const { claims, body } = takeMintClaims(await c.req.text());
        let res: Response;
        try {
          res = await doFetch(new URL(path.replace(/^\//, ""), slash(cfg.readUrl)), {
            method: "POST",
            headers: { authorization: auth, "content-type": c.req.header("content-type") ?? "application/json" },
            body,
          });
        } catch {
          return deny(c, 502, "relaygate_upstream_unavailable");
        }
        const text = await res.text();
        if (record && res.ok) {
          try {
            control.recordMint(JSON.parse(text), claims);
          } catch {
            /* not JSON: nothing to record */
          }
        } else if (res.ok && path === "/internal/v1/session-read/revoke") {
          try {
            const answer = JSON.parse(text) as { revoked?: unknown };
            if (typeof answer.revoked === "number" && answer.revoked > 0) control.recordInternalRevoke(JSON.parse(body));
          } catch {
            /* not a confirmed revoke: keep the local token record */
          }
        }
        return new Response(text, { status: res.status, headers: { "content-type": res.headers.get("content-type") ?? "application/json" } });
      });
    mint("/internal/v1/session-read/sessions", true);
    mint("/internal/v1/session-read/sessions/refresh", true);
    mint("/internal/v1/session-read/service-tokens", true);
    mint("/internal/v1/session-read/revoke", false);
  }

  // Revoking a token is always safe, whoever asks; the read API checks the token itself.
  app.post("/sessions/v1/auth/token/revoke", async (c) => {
    try {
      const origin = c.req.header("origin");
      const body = await c.req.text();
      const res = await doFetch(new URL("v1/auth/token/revoke", slash(cfg.readUrl)), {
        method: "POST",
        headers: { authorization: c.req.header("authorization") ?? "", "content-type": c.req.header("content-type") ?? "application/json", ...(origin ? { origin } : {}) },
        body,
      });
      // Browsers call this too: the read API's CORS headers come back unchanged.
      const headers = new Headers({ "content-type": res.headers.get("content-type") ?? "application/json" });
      for (const h of PASS_RESPONSE) {
        const v = res.headers.get(h);
        if (v) headers.set(h, v);
      }
      const text = await res.text();
      if (res.ok && deps.control) {
        try {
          if ((JSON.parse(text) as { revoked?: unknown }).revoked === true) deps.control.recordClientRevoke(JSON.parse(body));
        } catch {
          /* not a confirmed revoke: keep the local token record */
        }
      }
      return new Response(text, { status: res.status, headers });
    } catch {
      return deny(c, 502, "relaygate_upstream_unavailable");
    }
  });
  // The history host's health check answers for relaygate itself.
  app.get("/sessions/healthz", (c) => c.json({ ok: true }));

  // Deny HEAD explicitly: Hono otherwise falls back to the GET handler.
  app.get(`/sessions${WORK_GROUPS_PATH}`, async (c) => {
    if (c.req.method !== "GET") {
      return deny(c, 404, "relaygate_route_not_proxied", { path: c.req.path });
    }
    const workspace = c.get("callerWorkspace");
    const params = scopedQuery(c);
    const asked = params?.getAll("workspace") ?? [];
    if (!params || workspace !== WORK_GROUPS_WORKSPACE ||
        asked.length > 1 || (asked.length === 1 && asked[0] !== workspace) ||
        !c.get("viaControl") || !callerCredential(c)) return workGroupsError("forbidden");
    const cursors = params.getAll("cursor");
    if (cursors.length > 1 || (cursors.length === 1 && (!cursors[0] || cursors[0].length > 2048))) {
      return workGroupsError("stale_cursor");
    }
    // Rebuild leased directory grants at both boundaries; an expired grant must not survive in Context.
    const allowed = (additionalIds: string[] = []) => {
      const original = c.get("principal");
      if (!original.userId || !store.directoryHasMember(workspace, original.userId)) return false;
      const base = { ...original, groups: original.groups.filter((gid) => store.directoryGidWorkspace(gid) === undefined) };
      const principal = withDirectoryGroups(base, store);
      const policy = deps.policy();
      if (policy.ceilings.some((cl) => allGroups(principal).includes(cl.gid)) ||
          !policy.sessionAggregates.gids.some((gid) => allGroups(principal).includes(gid))) return false;
      const ids = store.sessionIds();
      // No known inventory, or any unbound session, cannot establish complete access.
      return ids.length > 0 && [...new Set([...ids, ...additionalIds])].every((id) => {
        const row = store.session(id);
        return row && store.sessionWorkspace(id) === workspace && store.sessionSources(workspace, id).length > 0 &&
          check(principalForSessionWorkspace(principal, workspace, (gid) => store.directoryGidWorkspace(gid)),
            resolveSession(id, row, policy, store.sessionAccess(id)), "r", policy.ceilings).allowed;
      });
    };
    const refuse = () => {
      audit(c, "session.aggregate", "r", WORK_GROUPS_PATH, "deny", "mode", "work_groups_scope");
      return workGroupsError("forbidden");
    };
    if (!allowed()) return refuse();
    const query = new URLSearchParams({ workspace });
    if (cursors.length) query.set("cursor", cursors[0]!);
    let target: URL;
    try { target = new URL(`${WORK_GROUPS_PATH.slice(1)}?${query}`, slash(cfg.readUrl)); }
    catch { return workGroupsError("unsupported_by_backend", "work_groups_not_configured"); }
    const auth = callerCredential(c)!;
    const headers: Record<string, string> = { authorization: auth, accept: "application/json" };
    if (cfg.assertion) {
      try {
        headers[UPSTREAM_ASSERTION_HEADER] = signUpstreamAssertion(cfg.assertion, {
          method: "GET", path: `${target.pathname}${target.search}`, credential: auth,
          audience: "session-read-api", principal: c.get("principal"), access: "aggregate",
        });
      } catch { return workGroupsError("upstream_failed"); }
    }
    const response = await readWorkGroups(target, headers, doFetch, cursors.length > 0, (refs) =>
      allowed(refs.map((ref) => ref.sessionId)) &&
      refs.every((ref) => store.sessionSources(workspace, ref.sessionId).includes(ref.source)));
    if (response.status === 200 && !allowed()) return refuse();
    audit(c, "session.aggregate", "r", WORK_GROUPS_PATH, response.status === 200 ? "allow" : "unavailable", "mode", "work_groups");
    return response;
  });

  app.all("/sessions/v1/session-intel/*", (c) =>
    deny(c, 404, "relaygate_route_not_proxied", { path: c.req.path }));

  // CORS preflights for browsers reading Sessions directly: no credential to check, nothing but headers back.
  app.options("/sessions/*", async (c) => {
    const headers: Record<string, string> = {};
    for (const h of ["origin", "access-control-request-method", "access-control-request-headers"]) {
      const v = c.req.header(h);
      if (v) headers[h] = v;
    }
    try {
      const res = await doFetch(new URL(upstreamPath(c).replace(/^\//, ""), slash(cfg.readUrl)), { method: "OPTIONS", headers });
      const out = new Headers();
      for (const h of PASS_RESPONSE) {
        const v = res.headers.get(h);
        if (v) out.set(h, v);
      }
      return new Response(null, { status: res.status, headers: out });
    } catch {
      return new Response(null, { status: 502 });
    }
  });

  // Read-API features that live beside Sessions. Keep this an exact allowlist: unknown relayfacts/coordination
  // paths fall through to relaygate_route_not_proxied instead of turning relaygate into an open reverse proxy.
  const scopedReadPath = (c: Ctx, workspace: string | undefined): string => workspace ? withWorkspaceQuery(upstreamPath(c), workspace) : upstreamPath(c);
  const readFeature = (path: string) =>
    app.get(`/sessions${path}`, async (c) => {
      const invalid = workspaceRefusal(c);
      if (invalid) return invalid;
      const resource = c.req.path.replace(/^\/sessions/, "");
      const every = everyReadableSession(c);
      audit(c, "session.cross_view", "r", resource, every ? "allow" : "deny", "mode", every ? everyReason(c, "all_sessions_readable", every) : "per_session_acl");
      if (!every) return deny(c, 403, "relaygate_denied", { op: "r", resource });
      return pass(evidenceRefusal(c, await upstream(c, cfg.readUrl, "GET", scopedReadPath(c, every.workspace), undefined, undefined, { audience: "session-read-api", access: "passthrough" }), every.workspace, "session.cross_view", resource));
    });
  readFeature("/v1/relayfacts");
  readFeature("/v1/relayfacts/:topic");
  readFeature("/v1/coordination/overlaps");
  readFeature("/v1/coordination/advisories");
  app.post("/sessions/v1/coordination/advisories/:advisoryId/ack", async (c) => {
    const invalid = workspaceRefusal(c);
    if (invalid) return invalid;
    if (!everyReadableSession(c)) {
      audit(c, "session.cross_view", "r", c.req.path.replace(/^\/sessions/, ""), "deny", "mode", "per_session_acl");
      return deny(c, 403, "relaygate_denied", { op: "r", resource: c.req.path.replace(/^\/sessions/, "") });
    }
    const body = Buffer.from(await c.req.arrayBuffer());
    return pass(await upstream(c, cfg.readUrl, "POST", upstreamPath(c), body, undefined, { audience: "session-read-api", access: "passthrough" }));
  });

  // Aggregates over every session (per-person usage, activity, output, digests): only for the groups the policy
  // names in sessionAggregates, because they can't be filtered per session.
  const aggregate = (path: string) =>
    app.get(`/sessions${path}`, async (c) => {
      const principal = c.get("principal");
      const policy = deps.policy();
      // An aggregate spans every session, so a principal under any ceiling never gets one (it may not see all groups).
      const ceilinged = policy.ceilings.some((cl) => cl.gid === principal.gid || principal.groups.includes(cl.gid));
      const aggregateGroup = policy.sessionAggregates.gids.some((g) => principal.gid === g || principal.groups.includes(g));
      const invalid = workspaceRefusal(c);
      if (invalid) return invalid;
      const every = aggregateGroup ? everyReadableSession(c) : undefined;
      const allowed = !ceilinged && every !== undefined;
      const reason = allowed ? everyReason(c, "sessionAggregates", every) : !aggregateGroup ? "not_in_sessionAggregates" : !every ? "per_session_acl" : "ceiling";
      const resource = c.req.path.replace(/^\/sessions/, "");
      audit(c, "session.aggregate", "r", resource, allowed ? "allow" : "deny", "mode", reason);
      if (!allowed) return deny(c, 403, "relaygate_denied", { op: "r", resource: `sessions${path}` });
      return pass(evidenceRefusal(c, await upstream(c, cfg.readUrl, "GET", scopedReadPath(c, every.workspace), undefined, undefined, { audience: "session-read-api", access: "aggregate" }), every.workspace, "session.aggregate", resource));
    });
  for (const path of ["/v1/sessions/users", "/v1/sessions/activity", "/v1/sessions/summaries/activity", "/v1/sessions/output", "/v1/sessions/titles", "/v1/delivery/records", "/v1/digest/*"]) aggregate(path);

  // Upload-side calls the desktop makes that carry no session content.
  app.get("/sessions/v1/delivery/admission", async (c) => pass(await upstream(c, cfg.uploadUrl, "GET", upstreamPath(c), undefined, undefined, { audience: "ingest-edge", access: "passthrough" })));
  app.post("/sessions/v1/upload-consent", async (c) => pass(await upstream(c, cfg.uploadUrl, "POST", "/v1/upload-consent", await c.req.text(), undefined, { audience: "ingest-edge", access: "passthrough" })));
  // Choosing which sessions sync is a write on each session it names.
  app.post("/sessions/v1/delivery/sessions/selection", async (c) => {
    const raw = await c.req.text();
    let body: any;
    try {
      body = JSON.parse(raw);
    } catch {
      return deny(c, 400, "relaygate_bad_request", { detail: "selection is not JSON" });
    }
    const named = Array.isArray(body?.sessions) ? body.sessions : null;
    if (!named || named.some((x: any) => typeof x?.session_id !== "string" || !SESSION_ID.test(x.session_id))) {
      return deny(c, 400, "relaygate_bad_request", { detail: "sessions[] with session_id required" });
    }
    // One serialisation shared by every session the selection names.
    const content = JSON.stringify(body);
    // It carries no session content, so it makes nobody an owner: the first upload does.
    const gate = await gateWrites(c, new Map(named.map((x: any) => [x.session_id, content])), { claim: false });
    if (gate instanceof Response) return gate;
    return pass(await upstream(c, cfg.uploadUrl, "POST", "/v1/delivery/sessions/selection", raw, undefined, { audience: "ingest-edge", access: "write", sessionIds: named.map((x: any) => x.session_id) }));
  });

  // Upload-side housekeeping that carries no session content.
  app.get("/sessions/v1/delivery/limits", async (c) => pass(await upstream(c, cfg.uploadUrl, "GET", "/v1/delivery/limits", undefined, undefined, { audience: "ingest-edge", access: "passthrough" })));
  app.post("/sessions/v1/auth/token/refresh", async (c) => pass(await upstream(c, cfg.uploadUrl, "POST", "/v1/auth/token/refresh", await c.req.text(), undefined, { audience: "ingest-edge", access: "passthrough" })));
  app.post("/sessions/v1/onboarding/heartbeat", async (c) => pass(await upstream(c, cfg.uploadUrl, "POST", "/v1/onboarding/heartbeat", await c.req.text(), undefined, { audience: "ingest-edge", access: "passthrough" })));

  app.all("/sessions/*", (c) => deny(c, 404, "relaygate_route_not_proxied", { path: c.req.path }));
}

const ADOPT_YIELD_EVERY = 100;
const ADOPT_PAGE_TRIES = 3;
const ADOPT_PAGE_TIMEOUT_MS = 30_000;
const ADOPT_MAX_WAIT_MS = 5_000;

export interface AdoptReport {
  dryRun: boolean;
  scanned: number;
  adopted: Array<{ sessionId: string; owner: string; gid: number }>;
  alreadyOwned: number;
  /** Of alreadyOwned: had no workspace claim (claimed with the check off), and this run records the listed one. */
  claimRecorded: string[];
  /** Of alreadyOwned: has no workspace claim and gets none, and why. It still counts in every workspace. */
  claimMissing: Array<{ sessionId: string; reason: string }>;
  /** No uploader in the read API's listing: stays unowned (invisible through relaygate) and held: no upload takes it. */
  noUploader: string[];
  /** More than one uploader: nobody can be shown to own it, so it stays unowned and held, and no upload takes it. */
  severalUploaders: string[];
  /** The same id is someone else's session in another workspace, and an id has one owner: stays invisible here. */
  ownedElsewhere: Array<{ sessionId: string; userId: string }>;
  /** The uploader matches no controlPrincipals rule: stays unowned, held for that uploader. */
  unmatched: Array<{ sessionId: string; userId: string }>;
  /** The list couldn't be read to the end (upstream error): nothing was adopted. Rerun. */
  error?: string;
  /** Set when the run stopped at maxPages with more to list: pass it back as `cursor` to continue. */
  nextCursor?: string;
  truncated: boolean;
}

/**
 * Gives sessions uploaded before relaygate an owner (docs/contract.md, "Adopting existing sessions"): pages the read
 * API's session list with a read service token, maps each session's one uploader through
 * controlPrincipals, and claims it as `ctl:<userId>` in that rule's group. Idempotent; a dry run only reports.
 */
export async function adoptSessions(
  deps: Deps,
  cfg: SessionsConfig,
  opts: { readToken: string; orgId: string; workspaceId: string; dryRun: boolean; maxPages?: number; cursor?: string },
): Promise<AdoptReport> {
  const doFetch = cfg.fetch ?? fetch;
  const base = cfg.readUrl.endsWith("/") ? cfg.readUrl : `${cfg.readUrl}/`;
  const report: AdoptReport = { dryRun: opts.dryRun, scanned: 0, adopted: [], alreadyOwned: 0, claimRecorded: [], claimMissing: [], noUploader: [], severalUploaders: [], unmatched: [], ownedElsewhere: [], truncated: false };
  const listed = new Map<string, { uploaders: Set<string>; sources: Set<string> }>();
  let attested = true;
  const policy = deps.policy();
  let cursor: string | undefined = opts.cursor;
  const maxPages = opts.maxPages ?? 500;
  for (let page = 0; ; page++) {
    if (page >= maxPages) {
      // Stopped by the cap with more to list: say so, and hand back where to continue.
      report.truncated = true;
      report.nextCursor = cursor;
      break;
    }
    const q = new URLSearchParams({ workspace: opts.workspaceId, limit: "200", ...(cursor ? { cursor } : {}) });
    let body: any;
    let attestedWorkspace: string | null = null;
    try {
      const target = new URL(`v1/sessions?${q}`, base);
      const authorization = `Bearer ${opts.readToken}`;
      // Signed anew for each try: an assertion is short-lived and used once.
      const signed = (): Record<string, string> => ({
        authorization,
        ...(cfg.assertion
          ? {
              [UPSTREAM_ASSERTION_HEADER]: signUpstreamAssertion(cfg.assertion, {
                method: "GET",
                path: `${target.pathname}${target.search}`,
                credential: authorization,
                audience: "session-read-api",
                principal: { agentId: "relaygate:session-adopt", gid: 0, groups: [] },
                access: "filter",
                sessionIds: [],
              }),
            }
          : {}),
      });
      // One bad page would discard the whole list, so a read that fails in passing is tried again, its body included.
      for (let attempt = 1; ; attempt++) {
        report.error = undefined;
        let retryAfterMs = 0;
        try {
          const res = await doFetch(target, { headers: signed(), signal: AbortSignal.timeout(ADOPT_PAGE_TIMEOUT_MS) });
          if (res.ok) {
            attestedWorkspace = res.headers.get(WORKSPACE_ATTESTATION);
            body = await res.json();
            break;
          }
          report.error = `session list answered ${res.status}`;
          await res.body?.cancel();
          // 501 is the read API saying it can't, not that it failed.
          if (res.status !== 429 && (res.status < 500 || res.status === 501)) break;
          retryAfterMs = (Number(res.headers.get("retry-after")) || 0) * 1000;
        } catch (error) {
          report.error = `session list failed: ${(error as Error).name}`;
        }
        if (attempt >= ADOPT_PAGE_TRIES) break;
        await new Promise((resolve) => setTimeout(resolve, Math.min(ADOPT_MAX_WAIT_MS, Math.max(attempt * 250, retryAfterMs))));
      }
    } catch (error) {
      report.error = `session list failed: ${(error as Error).name}`;
    }
    if (report.error) break;
    if (attestedWorkspace !== opts.workspaceId) attested = false;
    for (const item of Array.isArray(body?.sessions) ? body.sessions : []) {
      const id = item?.sessionId;
      if (typeof id !== "string" || !SESSION_ID.test(id)) continue;
      report.scanned++;
      const found = listed.get(id) ?? { uploaders: new Set<string>(), sources: new Set<string>() };
      listed.set(id, found);
      const users = (Array.isArray(item.userIds) ? item.userIds : []).filter((u: unknown): u is string => typeof u === "string" && u !== "");
      for (const u of users) found.uploaders.add(u);
      if (users.length > 0 && typeof item.source === "string" && /^[a-z0-9][a-z0-9._-]{0,63}$/.test(item.source)) found.sources.add(item.source);
    }
    cursor = typeof body?.nextCursor === "string" && body.nextCursor ? body.nextCursor : undefined;
    if (!cursor) break;
  }
  // Half a list can't say who a session's only uploader is.
  if (report.error) return report;
  const complete = opts.cursor === undefined && !report.truncated;

  let placed = 0;
  for (const [id, { uploaders, sources }] of listed) {
    // Each placement is its own synchronous transaction: let other requests in between.
    if (++placed % ADOPT_YIELD_EVERY === 0) await new Promise((resolve) => setImmediate(resolve));
    const { store } = deps;
    // A partial listing adds to what earlier ones found; a complete one replaces it.
    const before = complete ? undefined : store.heldSession(id, opts.workspaceId);
    if (before?.userId) uploaders.add(before.userId);
    const several = uploaders.size > 1 || before?.several === true;
    const [userId] = uploaders;
    const hold = () => {
      if (!opts.dryRun) store.holdSession(id, opts.workspaceId, uploaders, several);
    };
    const rememberSources = (ownerId: string) => {
      if (opts.dryRun || !attested || store.session(id)?.owner !== ownerId) return;
      store.rememberSessionSources(opts.workspaceId, [...sources].map((source) => ({ sessionId: id, source })));
    };

    const row = store.session(id);
    const scoped = store.claimedWorkspaces(id);
    if (row && (scoped.length === 0 || scoped.includes(opts.workspaceId) || !attested)) {
      const agent = !several && userId ? store.agentByName(`ctl:${userId}`) : undefined;
      if (scoped.length === 0) {
        // Only a whole, attested listing shows a session's one uploader and its workspace.
        const outcome = !attested ? "not_attested" : !complete ? "partial_listing" : several ? "several_uploaders" : !userId ? "no_uploader"
          : agent?.keyId !== "control" ? "owner_differs" : store.recordFirstClaim(id, agent.id, opts.workspaceId, !opts.dryRun);
        if (outcome === "recorded") {
          report.claimRecorded.push(id);
          if (!opts.dryRun) store.audit({ agentId: agent!.id, action: "session.adopt", op: "w", resourceKind: "session", resourceId: id, decision: "allow", stage: "registration", reason: `first_claim:${opts.workspaceId}` });
        } else report.claimMissing.push({ sessionId: id, reason: outcome });
      }
      if (agent?.keyId === "control") rememberSources(agent.id);
      report.alreadyOwned++;
      continue;
    }
    if (!userId) {
      hold();
      report.noUploader.push(id);
      continue;
    }
    if (several) {
      hold();
      report.severalUploaders.push(id);
      continue;
    }
    // The list carries no roles. A person last reported as a guest is matched as one, so no rule written for members
    // takes their sessions; any other role is left out, since it may no longer be theirs.
    const role = store.controlRole(userId, opts.orgId) === "guest" ? ("guest" as const) : undefined;
    const identity = { kind: "device" as const, userId, email: store.controlEmail(userId), orgId: opts.orgId, workspaceId: opts.workspaceId, role, scopes: [] };
    // Already this person's in another workspace: a whole, attested listing adds this one, with no new owner to place.
    const known = store.agentByName(`ctl:${userId}`);
    const theirs = row && attested && complete && known?.keyId === "control" && known.id === row.owner ? known : undefined;
    const gid = theirs ? row!.gid : matchControlRule(identity, policy, "person")?.gid;
    if (gid === undefined) {
      hold();
      report.unmatched.push({ sessionId: id, userId });
      continue;
    }
    if (!opts.dryRun) {
      let agent;
      try {
        agent = theirs ?? store.ensureControlAgent(userId, gid);
      } catch {
        hold();
        report.unmatched.push({ sessionId: id, userId });
        continue;
      }
      // Owned in another workspace by the same person: the claim counts here now too. By anyone else: it stays theirs.
      const claim = store.claimSessions([id], agent.id, gid, { own: new Set([id]), workspace: opts.workspaceId, scoped: attested });
      if (!claim.claimed) {
        hold();
        report.ownedElsewhere.push({ sessionId: id, userId });
        continue;
      }
      store.audit({ agentId: agent.id, action: "session.adopt", op: "w", resourceKind: "session", resourceId: id, decision: "allow", stage: "registration", reason: `uploader:${userId}` });
      rememberSources(agent.id);
    } else if (row && store.agentByName(`ctl:${userId}`)?.id !== row.owner) {
      report.ownedElsewhere.push({ sessionId: id, userId });
      continue;
    }
    report.adopted.push({ sessionId: id, owner: `ctl:${userId}`, gid });
  }
  return report;
}

