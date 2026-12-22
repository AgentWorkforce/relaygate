import { createHash } from "node:crypto";
import { z } from "zod";
import { ControlUnavailable, type ControlAuth, type ControlIdentity } from "./control.js";

const MAX_BYTES = 2 * 1024 * 1024;
const response = z.object({
  active: z.literal(true),
  scope: z.literal("shepherd:batch"),
  sub: z.string().uuid(),
  org: z.string().uuid(),
  workspace: z.string().uuid(),
  role: z.enum(["owner", "admin", "member"]),
  capture_policy: z.object({ revision: z.number().int().positive() }),
  exp: z.number().int(),
  sha256: z.string().regex(/^[a-f0-9]{64}$/),
  bytes: z.number().int().positive().max(MAX_BYTES),
  aud: z.string(),
});

// Only the public host router marks a bare delivery request. HTTP headers
// cannot confer this privilege, even if the Sessions router is absent.
const mounted = new WeakMap<Request, string>();
export function markDeliveryHost(request: Request, host: string) {
  mounted.set(request, host);
}

export function acceptsHistory(request: Request, control: ControlAuth | undefined) {
  const cfg = control?.cfg;
  if (!cfg?.shepherdHistory || !mounted.has(request) || !URL.canParse(cfg.audience)) return false;
  const origin = new URL(cfg.audience);
  return origin.protocol === "https:" && origin.origin === cfg.audience && mounted.get(request) === origin.host &&
    /^Bearer sh_hb_[A-Za-z0-9_-]{43}$/.test(request.headers.get("authorization") ?? "") &&
    !request.headers.has("x-relaygate-token") &&
    !request.headers.has("content-encoding") &&
    request.headers.get("content-type") === "application/json" &&
    /^[1-9]\d*$/.test(request.headers.get("x-agent-relay-capture-policy-revision") ?? "");
}

/** Bound the actual stream even without a length or with an incorrect one. */
export async function readHistoryBody(request: Request): Promise<Buffer | undefined> {
  if (Number(request.headers.get("content-length")) > MAX_BYTES) return;
  const reader = request.body?.getReader();
  if (!reader) return;
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > MAX_BYTES) {
      void reader.cancel().catch(() => {});
      return;
    }
    chunks.push(value);
  }
  return total ? Buffer.concat(chunks, total) : undefined;
}

/** This single-use stage has no general identify path, role cache or retries. */
export async function checkHistory(control: ControlAuth, token: string, raw: Buffer, revision: string): Promise<ControlIdentity | undefined> {
  const cfg = control.cfg;
  const target = new URL(cfg.introspectUrl);
  if (!cfg.shepherdHistory || !target.pathname.endsWith("/introspect") || target.search || target.hash) return;
  target.pathname = target.pathname.replace(/\/introspect$/, "/shepherd-history-introspect");
  let answer: unknown;
  try {
    const res = await (cfg.fetch ?? fetch)(target, {
      method: "POST", redirect: "error", cache: "no-store", signal: AbortSignal.timeout(5000),
      headers: { authorization: `Bearer ${cfg.introspectSecret}`, "content-type": "application/json" },
      body: JSON.stringify({ token, aud: cfg.audience, stage: "gate" }),
    });
    if (res.status !== 200) throw new Error();
    answer = await res.json();
  } catch {
    throw new ControlUnavailable("history introspection unavailable");
  }
  if (z.object({ active: z.literal(false) }).safeParse(answer).success) return;
  const parsed = response.safeParse(answer);
  if (!parsed.success) throw new ControlUnavailable("invalid history introspection result");
  const a = parsed.data;
  if (a.exp * 1000 <= Date.now() || a.aud !== cfg.audience || String(a.capture_policy.revision) !== revision ||
      a.bytes !== raw.length || a.sha256 !== createHash("sha256").update(raw).digest("hex")) return;
  return { kind: "shepherd", userId: a.sub, orgId: a.org, workspaceId: a.workspace, role: a.role,
    expiresAt: a.exp * 1000, scopes: [a.scope] };
}
