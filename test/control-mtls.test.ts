import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, expect, it } from "vitest";
import { ControlAuth, ControlUnavailable } from "../src/control.js";
import { controlClientFetch } from "../src/control-mtls.js";
import { checkHistory } from "../src/shepherd-history.js";
import { SessionStartSender } from "../src/session-starts.js";
import { Store } from "../src/store.js";

const dir = mkdtempSync(join(tmpdir(), "gate-mtls-"));
const env = {
  RELAYCONTROL_INTROSPECT_URL: "",
  RELAYCONTROL_CLIENT_CERT_FILE: join(dir, "client.pem"),
  RELAYCONTROL_CLIENT_KEY_FILE: join(dir, "client.key"),
  NODE_EXTRA_CA_CERTS: join(dir, "ca.pem"),
};
const seen: string[] = [];
const keys: Array<string | undefined> = [];
const general = "fixture-only".repeat(4);
const history = "fixture-history".repeat(3);
let server: ReturnType<typeof createServer>;
let status = 200;
beforeAll(async () => {
  const run = (...args: string[]) => execFileSync("openssl", args, { cwd: dir, stdio: "ignore" });
  run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=Test Root",
    "-keyout", "ca.key", "-out", "ca.pem", "-addext", "basicConstraints=critical,CA:TRUE");
  for (const name of ["client", "server"]) {
    run("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + name, "-keyout", name + ".key", "-out", name + ".csr");
    writeFileSync(join(dir, "extensions"), name === "client" ? "extendedKeyUsage=clientAuth\n"
      : "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n");
    run("x509", "-req", "-in", name + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
      "-days", "1", "-out", name + ".pem", "-extfile", "extensions");
  }
  const read = (name: string) => readFileSync(join(dir, name));
  server = createServer({ cert: read("server.pem"), key: read("server.key"), ca: read("ca.pem"),
    requestCert: true, rejectUnauthorized: true }, (req, res) => {
    const path = req.url!;
    seen.push(path);
    keys.push(req.headers["idempotency-key"] as string | undefined);
    const secret = path.endsWith("shepherd-history-introspect") ? history : general;
    if (req.method !== "POST" || req.headers.authorization !== "Bearer " + secret) return res.writeHead(401).end();
    req.resume();
    if (status === 101) return res.writeHead(101, { connection: "Upgrade", upgrade: "test" }).end();
    res.writeHead(status, { location: "/unexpected", "content-type": "application/json" });
    res.end(JSON.stringify(path.endsWith("membership") ? { members: [{ user: "person", role: "member" }] } : { active: false }));
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("test listener missing");
  env.RELAYCONTROL_INTROSPECT_URL = "https://127.0.0.1:" + addr.port + "/internal/v1/auth/introspect";
}, 15000);

afterAll(() => {
  server?.close();
  rmSync(dir, { recursive: true, force: true });
});

function auth() {
  return new ControlAuth({
    introspectUrl: env.RELAYCONTROL_INTROSPECT_URL, introspectSecret: general,
    audience: "https://history.test", shepherdHistory: true, shepherdHistorySecret: history, fetch: controlClientFetch(env),
  }, new Store(":memory:"));
}

it("leaves unconfigured clients alone and fails closed on partial, mismatched or non-HTTPS setup", () => {
  expect(controlClientFetch({})).toBeUndefined();
  for (const key of Object.keys(env)) expect(() => controlClientFetch({ ...env, [key]: "" })).toThrow();
  for (const url of [env.RELAYCONTROL_INTROSPECT_URL.replace("https:", "http:"), env.RELAYCONTROL_INTROSPECT_URL + "?a",
    "https://host.test/other", "https://user@host.test/internal/v1/auth/introspect"]) {
    expect(() => controlClientFetch({ ...env, RELAYCONTROL_INTROSPECT_URL: url })).toThrow();
  }
  expect(() => controlClientFetch({ ...env, RELAYCONTROL_CLIENT_KEY_FILE: join(dir, "server.key") })).toThrow(/Invalid Control/);
});

it("normalizes host casing and default ports but keeps raw paths and authority boundaries strict", async () => {
  const path = "/internal/v1/auth/introspect";
  const base = "https://Control.Test:443";
  const client = controlClientFetch({ ...env, RELAYCONTROL_INTROSPECT_URL: base + path })!;
  const init = { method: "POST", body: "{}" };
  // Stop before any I/O. Header validation runs only for a permitted target.
  for (const url of [base + path, "https://control.test" + path, "HTTPS://CONTROL.TEST:443/internal/v1/auth/membership",
    new URL(base + "/internal/v1/auth/shepherd-history-introspect")]) {
    await expect(client(url, init)).rejects.toThrow("Invalid Control headers");
  }
  for (const url of [base + "/x/.." + path, base + "/%2e" + path, base + path + "?", base + path + "#",
    base + path + "\n", base + path.toUpperCase(), "https://user@control.test" + path,
    "https://@control.test" + path, "https://control.test:" + path, "https://control.test\\other" + path]) {
    expect(() => controlClientFetch({ ...env, RELAYCONTROL_INTROSPECT_URL: url })).toThrow(/Invalid Control/);
    await expect(client(url, init)).rejects.toThrow("Unsupported Control request");
  }
  await expect(client("https://control.test:8443" + path, init)).rejects.toThrow("Unsupported Control request");
});

it("presents a client certificate for all three Control checks and preserves distinct bearer credentials", async () => {
  seen.length = 0;
  const control = auth();
  await expect(control.identify("sh_at_test")).resolves.toBeUndefined();
  await expect(control.currentRoles([{ userId: "person", orgId: null }])).resolves.toEqual(["member"]);
  await expect(checkHistory(control, "test", new Request("https://history.test"))).resolves.toBeUndefined();
  expect(seen).toEqual(["/internal/v1/auth/introspect", "/internal/v1/auth/membership", "/internal/v1/auth/shepherd-history-introspect"]);
});

it("sends a session start with the client certificate and its idempotency key", async () => {
  const store = new Store(":memory:");
  const org = "11111111-1111-4111-8111-111111111111";
  store.claimSessions(["s"], store.ensureControlAgent(org, 1).id, 1, { workspace: org, scoped: true, start: { orgId: org, workspaceId: org, userId: org } });
  store.queueSessionStart("s", "event-1", "{}", 0);
  seen.length = keys.length = 0;
  const url = env.RELAYCONTROL_INTROSPECT_URL.replace("/auth/introspect", "/events/session-created");
  await new SessionStartSender(store, { url, secret: general, organizations: new Set([org]) }, { fetch: controlClientFetch(env) }).tick();
  expect([seen, keys]).toEqual([["/internal/v1/events/session-created"], ["event-1"]]);
  expect(store.sessionStart("s")!.state).toBe("sent");
});

it("refuses other origins, paths, methods, redirects and a server signed by an untrusted CA", async () => {
  const client = controlClientFetch(env)!;
  const url = env.RELAYCONTROL_INTROSPECT_URL;
  const init = { method: "POST", headers: { authorization: "Bearer " + general, "content-type": "application/json" }, body: "{}" };
  seen.length = 0;
  for (const target of [url.replace("127.0.0.1", "localhost"), url + "?x", url + "/extra", url.replace("https:", "http:")]) {
    await expect(client(target, init)).rejects.toThrow("Unsupported");
  }
  await expect(client(url, { ...init, method: "GET" })).rejects.toThrow("Unsupported");
  const unrelated = controlClientFetch({ ...env, NODE_EXTRA_CA_CERTS: env.RELAYCONTROL_CLIENT_CERT_FILE })!;
  await expect(unrelated(url, init)).rejects.toThrow("Control request failed");
  expect(seen).toEqual([]);
  status = 307;
  try {
    await expect(auth().identify("sh_at_test")).rejects.toThrow(ControlUnavailable);
    expect(seen).toEqual(["/internal/v1/auth/introspect"]);
  } finally { status = 200; }
});

it("rejects protocol upgrades before the request deadline", async () => {
  status = 101;
  try {
    const client = controlClientFetch(env)!;
    await expect(client(env.RELAYCONTROL_INTROSPECT_URL, {
      method: "POST", body: "{}", headers: { authorization: "Bearer " + general, "content-type": "application/json" },
    })).rejects.toThrow("Control request failed");
  } finally { status = 200; }
}, 3000);
