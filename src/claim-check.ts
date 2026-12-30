import type { SessionsConfig } from "./sessions.js";
import { sha256 } from "./store.js";
import { signUpstreamAssertion, UPSTREAM_ASSERTION_HEADER } from "./upstream-assertion.js";

/**
 * Asks the read API whether a session relaygate has no owner for is already there, and whose it is
 * (docs/contract.md, "The first claim"). The read API authorizes by workspace, not by person, so relaygate's owner
 * row is the only thing between one uploader's session and another: a first claim must not be given away.
 */

export interface ClaimCheckConfig {
  /**
   * Read service tokens (`rth_st_read_...`), one per workspace Sessions uploads land in. Needed when the read API does
   * not accept the credentials uploads arrive with. A workspace without one is read with the caller's own credential.
   */
  tokens?: string[];
  /**
   * Issues its own short-lived tokens instead, one per workspace, with the read API's internal secret, so an
   * organization that signs up later needs no operator step. Used whenever relay-control named the caller's
   * organization and workspace; `tokens` then serve only callers it didn't name.
   */
  mint?: { secret: string; audience: string };
  /** For one upload's whole check. Unset is 20 seconds. */
  timeoutMs?: number;
}

/**
 * `new`: not there. `own`: there, and shown to be the caller's. `other`: someone else's events are there. `unproven`:
 * there, and the read API can't show whose. `unavailable`: no usable answer.
 */
export type ClaimVerdict = "new" | "own" | "other" | "unproven" | "unavailable";
type ReaderVerdict = ClaimVerdict | "refused";

const WORKSPACE_HEADER = "x-relayhistory-workspace-id";
const PARALLEL = 32;
/** The most sessions one upload may claim. Sessions itself takes at most 500 records in a batch. */
export const MAX_CLAIMS = 500;
/** Events under an unknown id on a read API with a search floor: no rows. */
const EVENTS_UNKNOWN = "history_floor_unknown_session";
/** Events under an id with no live source on a read API that opens sessions from their canonical objects: no rows. */
const EVENTS_NO_SOURCE = "session_source_missing";
/**
 * The one answer that a session isn't there. Only the turns read looks an id up in every form it is stored in (events
 * know `a:b` as `a_b`), so no events is never enough; `turns_not_configured` and the like say nothing about it.
 */
const TURNS_UNKNOWN = "turns_no_pointers";
/** Refusals the read API only gives for a session it has. */
const EVENTS_KNOWN = /^(history_floor|session_partial|events_canonical_.*)$/;
const TURNS_KNOWN = /^(turns_unknown|turns_harness_bound|turns_truncated|turns_attribution|turns_canonical_.*)$/;

interface Answer {
  status: number;
  workspace: string | null;
  body: any;
}

export interface ClaimCaller {
  /** The Authorization the upload will be forwarded with. */
  authorization?: string;
  /** The workspace relay-control introspected for the caller, when it did. */
  workspace?: string;
  /** The organization relay-control named with it. */
  org?: string;
  /**
   * Asks relay-control for the workspace of the credential being forwarded, where it can say. Used only for a caller
   * with no `workspace` whose credential the read API doesn't accept. Throws when relay-control can't answer.
   */
  identify?: () => Promise<string | undefined>;
}

/** A credential the read API accepts, and the one workspace it reads. */
export interface ClaimReader {
  authorization: string;
  workspace: string;
  /** Set when relaygate issued the token itself, for this organization. */
  mintedFor?: string;
}

/** Who adoption found to have uploaded an unowned session: one person, or nobody known. */
export type HeldFor = { userId: string | null };

export type ClaimAnswer = { verdict: "clear"; own: ReadonlySet<string> } | { verdict: "other" | "unproven" | "unavailable"; id: string };

export interface ClaimChecker {
  /**
   * Who to ask about an upload, and so the workspace it counts in: the one relay-control named for the caller, else
   * the one the upload's own credential reads, else the one relay-control names for that credential, else the service
   * tokens' if they all read the same one. Undefined when none of these settles it.
   */
  reader(caller: ClaimCaller, anyId: string): Promise<ClaimReader | undefined>;
  /** One answer for an upload's unclaimed sessions: clear to claim, or the first that isn't. */
  check(ids: string[], reader: ClaimReader, userId: string | undefined, held: ReadonlyMap<string, HeldFor>, shepherd?: boolean): Promise<ClaimAnswer>;
}

const WORKSPACES_KEPT = 10_000;
/** Issued for a day, the shortest the read API gives, and replaced halfway through it. */
const MINT_DAYS = 1;
const MINT_REUSE_MS = 12 * 3_600_000;
/** The user id on issued tokens. An operator can end them all by it. */
const MINT_USER = "relaygate-claim-check";
/** A service token that keeps failing is logged this often. */
const TOKEN_LOG_MS = 60_000;

export function claimChecker(cfg: SessionsConfig, check: ClaimCheckConfig): ClaimChecker {
  const timeoutMs = check.timeoutMs ?? 20_000;
  const services = (check.tokens ?? []).map((token) => `Bearer ${token}`);
  /** A credential's workspace never changes, so it is asked for once, until the credential is refused. Keyed by hash. */
  const known = new Map<string, string>();
  /** When each service token's failure was last logged. */
  const logged = new Map<string, number>();

  /** Names a failing service token by its position in the list, never by its value. */
  const logToken = (authorization: string, status: number | undefined) => {
    const position = services.indexOf(authorization) + 1;
    if (position === 0 || Date.now() - (logged.get(authorization) ?? -Infinity) < TOKEN_LOG_MS) return;
    logged.set(authorization, Date.now());
    console.error(JSON.stringify({ msg: "SESSIONS_CLAIM_CHECK_TOKEN not accepted", token: position, status: status ?? "no answer" }));
  };

  const ask = async (authorization: string, id: string, view: "events" | "metadata", query: Record<string, string>, signal: AbortSignal): Promise<Answer | undefined> => {
    const base = cfg.readUrl.endsWith("/") ? cfg.readUrl : `${cfg.readUrl}/`;
    const target = new URL(`v1/sessions/${encodeURIComponent(id)}/${view}?${new URLSearchParams(query)}`, base);
    const headers: Record<string, string> = { authorization, accept: "application/json" };
    if (cfg.assertion) {
      headers[UPSTREAM_ASSERTION_HEADER] = signUpstreamAssertion(cfg.assertion, {
        method: "GET",
        path: `${target.pathname}${target.search}`,
        credential: authorization,
        audience: "session-read-api",
        principal: { agentId: "relaygate:session-claim", gid: 0, groups: [] },
        access: "read",
        sessionIds: [id],
      });
    }
    try {
      const res = await (cfg.fetch ?? fetch)(target, { headers, signal });
      const text = await res.text();
      let body: any;
      try {
        body = JSON.parse(text);
      } catch {
        body = undefined;
      }
      return { status: res.status, workspace: res.headers.get(WORKSPACE_HEADER), body };
    } catch (error) {
      // A lookup stopped by another session's answer isn't a failure.
      if (signal.reason?.name !== "AbortError") console.error(JSON.stringify({ msg: "session claim check failed", error: (error as Error).name }));
      return undefined;
    }
  };

  const minted = new Map<string, { until: number; authorization: Promise<string | undefined> }>();

  /** Asks the read API for a token of exactly this workspace. Undefined when it gives none: the upload waits. */
  const issue = async (org: string, workspace: string): Promise<string | undefined> => {
    let failure: string | number = "unexpected answer";
    try {
      const base = cfg.readUrl.endsWith("/") ? cfg.readUrl : `${cfg.readUrl}/`;
      const res = await (cfg.fetch ?? fetch)(new URL("internal/v1/session-read/service-tokens", base), {
        method: "POST",
        headers: { authorization: `Bearer ${check.mint!.secret}`, "content-type": "application/json" },
        body: JSON.stringify({ orgId: org, workspaceId: workspace, userId: MINT_USER, label: MINT_USER, audience: check.mint!.audience, scopes: ["rth:read"], expiresInDays: MINT_DAYS }),
        signal: AbortSignal.timeout(timeoutMs),
      });
      const body: any = await res.json().catch(() => undefined);
      if (res.status === 201 && body?.orgId === org && body.workspaceId === workspace && typeof body.token === "string" && /^rth_st_read_[\w-]+$/.test(body.token)) return `Bearer ${body.token}`;
      if (res.status !== 201) failure = res.status;
    } catch (error) {
      failure = (error as Error).name;
    }
    console.error(JSON.stringify({ msg: "claim check token not issued", workspace, status: failure }));
    return undefined;
  };

  /** This workspace's issued token. Parallel uploads share one; `not` is a token the read API just refused. */
  const mintedFor = (org: string, workspace: string, not?: string): Promise<string | undefined> => {
    const key = JSON.stringify([org, workspace]);
    const kept = minted.get(key);
    if (kept && kept.until > Date.now()) return kept.authorization.then((a) => {
      if (a === undefined || a !== not) return a;
      if (minted.get(key) === kept) minted.delete(key);
      return mintedFor(org, workspace);
    });
    if (minted.size >= WORKSPACES_KEPT) minted.delete(minted.keys().next().value!);
    const entry = { until: Date.now() + MINT_REUSE_MS, authorization: issue(org, workspace) };
    minted.delete(key);
    minted.set(key, entry);
    // A failure is not kept: the next upload asks again.
    void entry.authorization.then((a) => { if (a === undefined && minted.get(key) === entry) minted.delete(key); });
    return entry.authorization;
  };

  const refusedStatus = (a: Answer) => a.status === 401 || a.status === 403;

  /** The workspace a credential reads: the read API names it on every answer to a credential it accepts. */
  const workspaceOf = async (authorization: string, anyId: string, within?: AbortSignal): Promise<string | "refused" | undefined> => {
    const key = sha256(authorization);
    const cached = known.get(key);
    if (cached) return cached;
    const deadline = AbortSignal.timeout(timeoutMs);
    const a = await ask(authorization, anyId, "metadata", {}, within ? AbortSignal.any([within, deadline]) : deadline);
    if (!a?.workspace) {
      if (!within?.aborted) logToken(authorization, a?.status);
      return a && refusedStatus(a) ? "refused" : undefined;
    }
    if (known.size >= WORKSPACES_KEPT) known.delete(known.keys().next().value!);
    known.set(key, a.workspace);
    return a.workspace;
  };

  /**
   * A service token that reads this workspace: one already known to, else the first to say so, without waiting for the
   * others. `none` when every token reads another workspace. `unknown` when one of them didn't say: it may be this
   * workspace's, so that is an outage and not a reason to ask someone else.
   */
  const serviceFor = async (workspace: string, anyId: string, refused: ReadonlySet<string>, within?: AbortSignal): Promise<{ authorization: string } | "none" | "unknown"> => {
    const left = services.filter((service) => !refused.has(service));
    const match = left.find((service) => known.get(sha256(service)) === workspace);
    if (match) return { authorization: match };
    return new Promise((resolve) => {
      const lookups = left.map(async (service) => {
        const reads = await workspaceOf(service, anyId, within);
        if (reads === workspace) resolve({ authorization: service });
        return reads;
      });
      void Promise.all(lookups).then((all) => resolve(all.some((reads) => reads === undefined || reads === "refused") ? "unknown" : "none"));
    });
  };

  const askReader = async ({ authorization, workspace }: ClaimReader, id: string, userId: string | undefined, signal: AbortSignal, shepherd: boolean): Promise<ReaderVerdict> => {
    const query = { workspace, limit: "50", maxContent: "1" };
    const [events, turns] = await Promise.all([ask(authorization, id, "events", { ...query, order: "asc" }, signal), ask(authorization, id, "metadata", { workspace }, signal)]);
    if (!events || !turns) return "unavailable";
    const denied = [events, turns].find(refusedStatus);
    if (denied) {
      logToken(authorization, denied.status);
      return "refused";
    }
    if (events.workspace !== workspace || turns.workspace !== workspace) return "unavailable";

    // Canonical self-host reads report no live source with a specific 404.
    // Only the body-bound shepherd route may pair that result with positive
    // evidence of no turns. Fences, generic 404s and upstream errors stay closed.
    if (shepherd && userId && /^chatgpt-[0-9a-f]{64}$/.test(id) &&
        events.status === 404 && events.body?.error?.code === "not_found" &&
        events.body.error.reason === EVENTS_NO_SOURCE && turns.status === 501 &&
        turns.body?.error?.code === "unsupported_by_backend" && turns.body.error.reason === TURNS_UNKNOWN) {
      return "new";
    }
    const reason = (a: Answer) => (a.status === 501 || a.status === 503 ? String(a.body?.error?.reason ?? "") : "");
    if (EVENTS_KNOWN.test(reason(events))) return "unproven";
    // A canonical open resolves the session's one live source from its pointer rows and says so when there is none:
    // no events to show, exactly as a floor's unknown id. That alone proves nothing (a generic 404 is a fence and
    // stays closed), so the turns answer below still has to say the session isn't there. A shepherd caller is held
    // to its own stricter rule above and never reaches this one.
    const noSource = !shepherd && events.status === 404 && events.body?.error?.code === "not_found" && events.body.error.reason === EVENTS_NO_SOURCE;
    const rows: any[] | undefined = reason(events) === EVENTS_UNKNOWN || noSource ? [] : events.status === 200 && Array.isArray(events.body?.events) ? events.body.events : undefined;
    if (!rows) return "unavailable";
    const mine = (some: any[]) => userId !== undefined && some.every((e) => e?.userId === userId);
    if (rows.length > 0) {
      if (!mine(rows)) return "other";
      if (!events.body.nextCursor) return "own";
      // A long one: its newest events have to be the caller's too.
      const newest = await ask(authorization, id, "events", { ...query, order: "desc" }, signal);
      if (!newest || newest.status !== 200 || newest.workspace !== workspace || !Array.isArray(newest.body?.events)) return "unavailable";
      return newest.body.events.length > 0 && mine(newest.body.events) ? "own" : "other";
    }
    if (reason(turns) === TURNS_UNKNOWN) return "new";
    // Turns name no user. A not_found means the read API knows the session and has nothing to show (yet, or any more).
    if (turns.status === 200 || (turns.status === 404 && turns.body?.error?.code === "not_found") || TURNS_KNOWN.test(reason(turns))) return "unproven";
    return "unavailable";
  };

  return {
    async reader(caller, anyId) {
      let { workspace } = caller;
      if (check.mint && workspace !== undefined && caller.org !== undefined) {
        const authorization = await mintedFor(caller.org, workspace);
        return authorization === undefined ? undefined : { authorization, workspace, mintedFor: caller.org };
      }
      if (workspace === undefined && caller.authorization) {
        const reads = await workspaceOf(caller.authorization, anyId);
        if (reads === undefined) return undefined;
        if (reads !== "refused") return { authorization: caller.authorization, workspace: reads };
        try {
          workspace = await caller.identify?.();
        } catch {
          return undefined;
        }
      }
      if (workspace !== undefined) {
        const service = await serviceFor(workspace, anyId, new Set());
        if (service === "unknown") return undefined;
        if (service !== "none") return { authorization: service.authorization, workspace };
        return caller.authorization ? { authorization: caller.authorization, workspace } : undefined;
      }
      // Nothing names the workspace. With tokens for several, taking one of them would be a guess.
      const [first, ...others] = await Promise.all(services.map((service) => workspaceOf(service, anyId)));
      if (first === undefined || first === "refused" || others.some((other) => other !== first)) return undefined;
      return { authorization: services[0]!, workspace: first };
    },

    async check(ids, reader, userId, held, shepherd = false) {
      const stop = new AbortController();
      const signal = AbortSignal.any([stop.signal, AbortSignal.timeout(timeoutMs)]);
      const own = new Set<string>();
      let next = 0;
      // A credential can be refused after its workspace was learned (revoked, expired). It is then forgotten, and
      // another service token for the workspace takes over. Parallel lookups share the replacement.
      const refused = new Set<string>();
      const replacements = new Map<string, Promise<string | undefined>>();
      const replace = (authorization: string, id: string): Promise<string | undefined> => {
        let replacement = replacements.get(authorization);
        if (!replacement) {
          refused.add(authorization);
          known.delete(sha256(authorization));
          // One replacement: when the read API refuses a token it has just issued, that is an outage.
          replacement = reader.mintedFor !== undefined ? (refused.size > 1 ? Promise.resolve(undefined) : mintedFor(reader.mintedFor, reader.workspace, authorization)) : serviceFor(reader.workspace, id, refused, signal).then((service) => (typeof service === "string" ? undefined : service.authorization));
          replacements.set(authorization, replacement);
        }
        return replacement;
      };
      const askWorking = async (id: string): Promise<ClaimVerdict> => {
        for (let authorization: string | undefined = reader.authorization; authorization; authorization = await replace(authorization, id)) {
          const answer = await askReader({ authorization, workspace: reader.workspace }, id, userId, signal, shepherd);
          if (answer !== "refused") return answer;
        }
        return "unavailable";
      };
      let refusal: { verdict: "other" | "unproven" | "unavailable"; id: string } | undefined;
      const worker = async () => {
        while (next < ids.length && !refusal) {
          const id = ids[next++]!;
          const hold = held.get(id);
          let answer = await askWorking(id);
          if (refusal) return;
          // A held session is there, whatever this read says. Its one known uploader needn't be shown by the events.
          if (answer === "new" && hold) answer = "unproven";
          if (answer === "unproven" && hold && hold.userId !== null && hold.userId === userId) answer = "own";
          if (answer === "own") own.add(id);
          if (answer === "own" || answer === "new") continue;
          refusal = { verdict: answer, id };
          stop.abort();
        }
      };
      await Promise.all(Array.from({ length: Math.min(PARALLEL, ids.length) }, worker));
      return refusal ?? { verdict: "clear", own };
    },
  };
}
