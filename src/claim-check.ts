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
  /** Per request to the read API. Unset is 10 seconds. */
  timeoutMs?: number;
}

/** `new`: not there. `own`: there, and only the caller's. `other`: there, and not shown to be the caller's. */
export type ClaimVerdict = "new" | "own" | "other" | "unavailable";
type ReaderVerdict = ClaimVerdict | "refused";

const WORKSPACE_HEADER = "x-relayhistory-workspace-id";
const PARALLEL = 8;
/** The read API's answers that mean it holds nothing under the id. Any other refusal proves nothing. */
const EVENTS_UNKNOWN = new Set(["history_floor_unknown_session"]);
const TURNS_UNKNOWN = new Set(["turns_no_pointers", "turns_not_configured", "turns_workspace_not_enabled"]);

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

/** One verdict for a request's new sessions: the worst of them, with the session it is about. */
export async function checkClaims(cfg: SessionsConfig, check: ClaimCheckConfig, ids: string[], caller: ClaimCaller): Promise<{ verdict: ClaimVerdict; id?: string }> {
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
      const res = await (cfg.fetch ?? fetch)(target, { headers, signal: AbortSignal.timeout(check.timeoutMs ?? 10_000) });
      const text = await res.text();
      let body: any;
      try {
        body = JSON.parse(text);
      } catch {
        body = undefined;
      }
      return { status: res.status, workspace: res.headers.get(WORKSPACE_HEADER), body };
    } catch (error) {
      console.error(JSON.stringify({ msg: "session claim check failed", error: (error as Error).name }));
      return undefined;
    }
  };

  const refusedStatus = (a: Answer) => a.status === 401 || a.status === 403;

  /** The workspace a credential reads: the read API names it on every answer to a credential it accepts. */
  const workspaceOf = async (authorization: string, id: string): Promise<string | "refused" | undefined> => {
    const a = await ask(authorization, id, "metadata", {});
    if (!a) return undefined;
    if (a.workspace) return a.workspace;
    return refusedStatus(a) ? "refused" : undefined;
  };

  const askReader = async (authorization: string, workspace: string, id: string): Promise<ReaderVerdict> => {
    const [events, turns] = await Promise.all([
      ask(authorization, id, "events", { workspace, order: "asc", limit: "50", maxContent: "1" }),
      ask(authorization, id, "metadata", { workspace }),
    ]);
    if (!events || !turns) return "unavailable";
    if (refusedStatus(events) || refusedStatus(turns)) return "refused";
    if (events.workspace !== workspace || turns.workspace !== workspace) return "unavailable";

    const reason = (a: Answer) => (a.status === 501 ? String(a.body?.error?.reason ?? "") : "");
    let rows: any[];
    if (events.status === 200 && Array.isArray(events.body?.events)) rows = events.body.events;
    else if (EVENTS_UNKNOWN.has(reason(events))) rows = [];
    // Older than the read API's search floor: it is there, and this read can't say whose it is.
    else if (reason(events) === "history_floor") return "other";
    else return "unavailable";

    if (rows.length > 0) return caller.userId !== undefined && rows.every((e) => e?.userId === caller.userId) ? "own" : "other";
    if (TURNS_UNKNOWN.has(reason(turns))) return "new";
    // Turns name no user, and a not_found here means the read API knows the session but has nothing to show yet
    // (or it was erased): an unknown session is turns_no_pointers.
    if (turns.status === 200 || (turns.status === 404 && turns.body?.error?.code === "not_found")) return "other";
    return "unavailable";
  };

  const readers: Array<{ authorization: string; workspace: string }> = [];
  const probe = ids[0]!;
  if (check.token) {
    const authorization = `Bearer ${check.token}`;
    const workspace = await workspaceOf(authorization, probe);
    // A configured token that stopped working is an outage, not a reason to check less.
    if (workspace === undefined || workspace === "refused") return { verdict: "unavailable", id: probe };
    readers.push({ authorization, workspace });
  }
  if (caller.authorization && caller.authorization !== readers[0]?.authorization) {
    const workspace = await workspaceOf(caller.authorization, probe);
    if (workspace === undefined) return { verdict: "unavailable", id: probe };
    if (workspace !== "refused") readers.push({ authorization: caller.authorization, workspace });
  }
  // Some reader has to cover the workspace this upload lands in.
  if (!readers.some((r) => caller.workspace === undefined || r.workspace === caller.workspace)) return { verdict: "unavailable", id: probe };

  const jobs = ids.flatMap((id) => readers.map((reader) => ({ id, reader })));
  let next = 0;
  const first = new Map<ClaimVerdict, string>();
  const worker = async () => {
    while (next < jobs.length && !first.has("other")) {
      const { id, reader } = jobs[next++]!;
      const answer = await askReader(reader.authorization, reader.workspace, id);
      const verdict = answer === "refused" ? "unavailable" : answer;
      if (!first.has(verdict)) first.set(verdict, id);
    }
  };
  await Promise.all(Array.from({ length: Math.min(PARALLEL, jobs.length) }, worker));
  for (const verdict of ["other", "unavailable", "own"] as const) if (first.has(verdict)) return { verdict, id: first.get(verdict) };
  return { verdict: "new" };
}
