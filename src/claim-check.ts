import type { SessionsConfig } from "./sessions.js";
import { signUpstreamAssertion, UPSTREAM_ASSERTION_HEADER } from "./upstream-assertion.js";

/**
 * Asks the read API whether a session relaygate has no owner for is already there, and whose it is
 * (docs/contract.md, "The first claim"). The read API authorizes by workspace, not by person, so relaygate's owner
 * row is the only thing between one uploader's session and another: a first claim must not be given away.
 */

export interface ClaimCheckConfig {
  /**
   * A read service token (`rth_st_read_...`) for the workspace Sessions uploads land in. Needed when the read API
   * does not accept the credentials uploads arrive with. Without it each caller's own credential is used.
   */
  token?: string;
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
const PARALLEL = 16;
/** The most sessions one upload may claim. Sessions itself takes at most 500 records in a batch. */
export const MAX_CLAIMS = 500;
/** An unknown session on a read API with a search floor: it has no pointer in the workspace. */
const EVENTS_UNKNOWN = "history_floor_unknown_session";
/** The same from the turns read. `turns_not_configured` and the like say nothing about the session. */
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
  /** The relay-control user the caller is, when it is one. */
  userId?: string;
}

/**
 * One verdict for a request's new sessions, in one workspace: the first that isn't clear, with its session.
 * `heldForCaller` are sessions adoption found the caller to be the only uploader of, so `unproven` is enough there.
 * The claim is good only in the workspace returned.
 */
export async function checkClaims(
  cfg: SessionsConfig,
  check: ClaimCheckConfig,
  ids: string[],
  caller: ClaimCaller,
  heldForCaller: ReadonlySet<string> = new Set(),
): Promise<{ verdict: "new"; workspace: string } | { verdict: "other" | "unproven" | "unavailable"; id: string }> {
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(new DOMException("claim check deadline", "TimeoutError")), check.timeoutMs ?? 20_000);
  const ask = async (authorization: string, id: string, view: "events" | "metadata", query: Record<string, string>): Promise<Answer | undefined> => {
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
      const res = await (cfg.fetch ?? fetch)(target, { headers, signal: abort.signal });
      const text = await res.text();
      let body: any;
      try {
        body = JSON.parse(text);
      } catch {
        body = undefined;
      }
      return { status: res.status, workspace: res.headers.get(WORKSPACE_HEADER), body };
    } catch (error) {
      // Workers stopped by another session's answer aren't failures.
      if (!stopped) console.error(JSON.stringify({ msg: "session claim check failed", error: (error as Error).name }));
      return undefined;
    }
  };

  const refusedStatus = (a: Answer) => a.status === 401 || a.status === 403;

  /** The workspace a credential reads: the read API names it on every answer to a credential it accepts. */
  const workspaceOf = async (authorization: string): Promise<string | "refused" | undefined> => {
    const a = await ask(authorization, ids[0]!, "metadata", {});
    if (!a) return undefined;
    if (a.workspace) return a.workspace;
    return refusedStatus(a) ? "refused" : undefined;
  };

  const askReader = async (authorization: string, workspace: string, id: string): Promise<ReaderVerdict> => {
    const query = { workspace, limit: "50", maxContent: "1" };
    const [events, turns] = await Promise.all([ask(authorization, id, "events", { ...query, order: "asc" }), ask(authorization, id, "metadata", { workspace })]);
    if (!events || !turns) return "unavailable";
    if (refusedStatus(events) || refusedStatus(turns)) return "refused";
    if (events.workspace !== workspace || turns.workspace !== workspace) return "unavailable";

    const reason = (a: Answer) => (a.status === 501 || a.status === 503 ? String(a.body?.error?.reason ?? "") : "");
    if (reason(events) === EVENTS_UNKNOWN) return "new";
    if (EVENTS_KNOWN.test(reason(events))) return "unproven";
    if (events.status !== 200 || !Array.isArray(events.body?.events)) return "unavailable";
    const mine = (rows: any[]) => caller.userId !== undefined && rows.every((e) => e?.userId === caller.userId);
    const rows: any[] = events.body.events;
    if (rows.length > 0) {
      if (!mine(rows)) return "other";
      if (!events.body.nextCursor) return "own";
      // A long one: its newest events have to be the caller's too.
      const newest = await ask(authorization, id, "events", { ...query, order: "desc" });
      if (!newest || newest.status !== 200 || newest.workspace !== workspace || !Array.isArray(newest.body?.events)) return "unavailable";
      return newest.body.events.length > 0 && mine(newest.body.events) ? "own" : "other";
    }
    if (reason(turns) === TURNS_UNKNOWN) return "new";
    // Turns name no user. A not_found means the read API knows the session and has nothing to show (yet, or any more).
    if (turns.status === 200 || (turns.status === 404 && turns.body?.error?.code === "not_found") || TURNS_KNOWN.test(reason(turns))) return "unproven";
    return "unavailable";
  };

  let stopped = false;
  try {
    const unavailable = { verdict: "unavailable" as const, id: ids[0]! };
    const service = check.token ? `Bearer ${check.token}` : undefined;
    // The one reader to ask: it has to read the workspace the upload lands in. Where relay-control didn't name that,
    // the upload's own credential does; failing that, the claim is good in the service token's workspace only.
    let reader: { authorization: string; workspace: string } | undefined;
    if (service && caller.workspace !== undefined) {
      const workspace = await workspaceOf(service);
      // A configured token that stopped working is an outage, not a reason to ask someone else.
      if (workspace === undefined || workspace === "refused") return unavailable;
      if (workspace === caller.workspace) reader = { authorization: service, workspace };
    }
    if (!reader && caller.authorization) {
      const workspace = caller.workspace ?? (await workspaceOf(caller.authorization));
      if (workspace === undefined) return unavailable;
      if (workspace !== "refused") reader = { authorization: caller.authorization, workspace };
    }
    if (!reader && service && caller.workspace === undefined) {
      const workspace = await workspaceOf(service);
      if (workspace !== undefined && workspace !== "refused") reader = { authorization: service, workspace };
    }
    if (!reader) return unavailable;

    let next = 0;
    let refusal: { verdict: "other" | "unproven" | "unavailable"; id: string } | undefined;
    const worker = async () => {
      while (next < ids.length && !refusal) {
        const id = ids[next++]!;
        const answer = await askReader(reader.authorization, reader.workspace, id);
        if (refusal || answer === "new" || answer === "own" || (answer === "unproven" && heldForCaller.has(id))) continue;
        refusal = { verdict: answer === "refused" ? "unavailable" : answer, id };
        stopped = true;
        abort.abort();
      }
    };
    await Promise.all(Array.from({ length: Math.min(PARALLEL, ids.length) }, worker));
    return refusal ?? { verdict: "new", workspace: reader.workspace };
  } finally {
    clearTimeout(timer);
  }
}
