import { WorkGroupsPage, workGroupSessions, type WorkGroupSession } from "./work-groups-contract.js";

/** The private Reader contract. No fallback to a broader source is safe. */
export const WORK_GROUPS_PATH = "/v1/session-intel/work-groups";
export const WORK_GROUPS_WORKSPACE = "c6f63f49-89fa-4364-8345-5abb6811f006";
const NO_STORE = { "cache-control": "private, no-store" };

export function workGroupsError(code: "forbidden" | "stale_cursor" | "upstream_failed" | "unsupported_by_backend", reason?: string): Response {
  const status = { forbidden: 403, stale_cursor: 409, upstream_failed: 502, unsupported_by_backend: 501 }[code];
  const message = {
    forbidden: "You do not have access to this workspace's work groups.",
    stale_cursor: "This work-groups cursor can no longer be continued. Restart from the first page without a cursor.",
    upstream_failed: "Failed to load work groups.",
    unsupported_by_backend: "Work groups are not available for this workspace.",
  }[code];
  return Response.json({ error: { code, message, ...(reason ? { reason } : {}) } }, { status, headers: NO_STORE });
}

/** Bound buffers, including when Content-Length is absent or false. */
async function readCapped(response: Response, limit: number): Promise<Uint8Array<ArrayBuffer>> {
  const reader = response.body?.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  if (reader) {
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        length += value.byteLength;
        if (length > limit) throw new Error("page too large");
        chunks.push(value);
      }
    } catch (error) {
      void reader.cancel().catch(() => undefined);
      throw error;
    }
  }
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
  return bytes;
}

/** Caller has already authorized this exact workspace and signed these headers. */
export async function readWorkGroups(
  target: URL, headers: Record<string, string>, doFetch: typeof fetch, continued: boolean,
  mayReadSessions: (sessions: WorkGroupSession[]) => boolean,
): Promise<Response> {
  try {
    const response = await doFetch(target, {
      method: "GET", headers, redirect: "manual", signal: AbortSignal.timeout(10_000),
    });
    if (response.status === 200) {
      if (response.headers.get("x-relayhistory-workspace-id") !== WORK_GROUPS_WORKSPACE) {
        void response.body?.cancel().catch(() => undefined);
        return workGroupsError("upstream_failed");
      }
      const bytes = await readCapped(response, 4 * 1024 * 1024);
      const parsed = WorkGroupsPage.safeParse(JSON.parse(new TextDecoder().decode(bytes)));
      if (!parsed.success || parsed.data.workspace !== WORK_GROUPS_WORKSPACE) return workGroupsError("upstream_failed");
      const refs = workGroupSessions(parsed.data);
      if (!refs) return workGroupsError("upstream_failed");
      if (!mayReadSessions(refs)) return workGroupsError("forbidden");
      return new Response(bytes, { headers: { ...NO_STORE, "content-type": "application/json" } });
    }
    const bytes = await readCapped(response, 16 * 1024);
    let reason: unknown;
    try {
      const error = JSON.parse(new TextDecoder().decode(bytes));
      reason = error?.error?.reason ?? error?.reason;
    } catch { /* An error body is optional. */ }
    if (response.status === 404) return workGroupsError("unsupported_by_backend", "work_groups_not_configured");
    if (response.status === 501) return workGroupsError("unsupported_by_backend",
      typeof reason === "string" && /^[a-z][a-z0-9_]{0,63}$/.test(reason) ? reason : "work_groups_not_configured");
    if (response.status === 403) return workGroupsError("forbidden");
    if ((response.status === 409 || response.status === 410) && continued) return workGroupsError("stale_cursor");
    return workGroupsError("upstream_failed");
  } catch {
    return workGroupsError("upstream_failed");
  }
}
