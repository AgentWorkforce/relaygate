import { createHash } from "node:crypto";
import { expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { RuleClassifier } from "../src/classifier.js";
import { ControlAuth } from "../src/control.js";
import { parsePolicy } from "../src/policy.js";
import { Store } from "../src/store.js";

const sha = (value: string) => createHash("sha256").update(value).digest("hex");
const readToken = (kind: string) => `rth_at_read_${kind.padEnd(43, "a")}`;

it("confines a Share token beside an rg_ token for every Authorization scheme spelling", async () => {
  let upstreamCalls = 0;
  const store = new Store(":memory:");
  for (const kind of ["share", "browser"]) {
    store.putControlReadToken({
      hash: sha(readToken(kind)), refreshHash: null, sessionId: null,
      userId: "u", orgId: "org-1", workspaceId: "ws-1", role: "member",
      email: null, expiresAt: Date.now() + 1_000_000, readerKind: kind,
    });
  }
  const policy = parsePolicy({
    groups: [{ gid: 1000, name: "g" }],
    enrollmentKeys: [{ id: "k", sha256: sha("ek"), gid: 1000, groups: [] }],
    controlPrincipals: [{ gid: 1000, match: { orgIds: ["org-1"] } }],
  });
  const app = createApp({
    store, policy: () => policy, classifier: () => new RuleClassifier([]),
    control: new ControlAuth({ introspectUrl: "http://control.test", introspectSecret: "x".repeat(32), audience: "a" }, store),
    sessions: { claimCheck: "off", uploadUrl: "http://ingest.test", readUrl: "http://read.test", fetch: (async () => {
      upstreamCalls++;
      return Response.json({ sessions: [] });
    }) as typeof fetch },
  });
  const registered = await app.request("/v1/register", {
    method: "POST",
    headers: { authorization: "Bearer ek", "content-type": "application/json" },
    body: JSON.stringify({ name: "ag", recovery: "recovery-proof-0123456789" }),
  });
  const agentToken = (await registered.json() as { token: string }).token;
  for (const scheme of ["Bearer ", "bearer ", "BEARER ", "Bearer\t", "Token ", "Bearer x, Bearer "]) {
    for (const path of ["/sessions/v1/sessions?workspace=ws-1", "/sessions/v1/delivery/limits"]) {
      const response = await app.request(path, {
        headers: { authorization: scheme + readToken("share"), "x-relaygate-token": agentToken },
      });
      expect(response.status, scheme + path).toBe(403);
      expect(upstreamCalls).toBe(0);
    }
  }
  const browser = await app.request("/sessions/v1/sessions?workspace=ws-1", {
    headers: { authorization: "bearer " + readToken("browser"), "x-relaygate-token": agentToken },
  });
  expect(browser.status).toBe(200);
});
