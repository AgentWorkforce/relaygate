import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { serve } from "@hono/node-server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { SessionStartSender, SETTLE_MS } from "../../src/session-starts.js";
import { sessionsAtRoot } from "../../src/sessions.js";
import { DEFAULTS, INTERNAL, message, sessionRow, startsGate } from "../fakes/session-starts.js";

/**
 * From a first upload to a group member's read, with a real relay-control: its intake, decision and engine, over HTTP
 * both ways. Needs a relay-control checkout with `all_teams` (relay-control#751) and its dependencies installed:
 *
 *   RELAY_CONTROL_DIR=/path/to/relay-control npx vitest run test/acceptance/session-starts-control.test.ts
 */
const dir = process.env.RELAY_CONTROL_DIR;
const SECRET = "intake-secret-that-is-at-least-32-chars";
const port = () => new Promise<number>((resolve) => {
  const s = createServer().listen(0, "127.0.0.1", () => {
    const { port } = s.address() as { port: number };
    s.close(() => resolve(port));
  });
});

describe.skipIf(!dir)("a new session, with a real relay-control", () => {
  let control: ChildProcess;
  let gate: ReturnType<typeof startsGate>;
  let server: ReturnType<typeof serve>;
  let sender: SessionStartSender;
  const data = mkdtempSync(join(tmpdir(), "relaygate-starts-"));

  beforeAll(async () => {
    const [gatePort, controlPort] = [await port(), await port()];
    const origin = `http://127.0.0.1:${gatePort}`;
    control = spawn("node", ["--import", "tsx", fileURLToPath(new URL("control-server.ts", import.meta.url))], {
      cwd: dir,
      stdio: ["ignore", "pipe", "inherit"],
      env: {
        PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(controlPort), CONTROL_ALL_TEAMS: "true",
        DATABASE_URL: "postgres://unused:unused@127.0.0.1/unused", SELFHOST_PUBLIC_URL: "https://control.internal.example",
        RELAYCAST_URL: "http://127.0.0.1:9", RELAYCAST_PUBLIC_URL: "https://relaycast.selfhosted.company",
        SESSION_READ_API_URL: origin, SESSION_READ_API_PUBLIC_URL: "https://history.selfhosted.company", SESSION_READ_API_SECRET: INTERNAL,
        RELAYCONTROL_INTROSPECT_SECRET: "i".repeat(32), SELFHOST_BOOTSTRAP_TOKEN: "b".repeat(32), SELFHOST_ENCRYPTION_KEY_ID: "test-key", SELFHOST_ENCRYPTION_KEY: "00".repeat(32),
        SESSION_AUDIENCE_FENCES_ENABLED: "true", SESSION_CREATED_INTAKE_ENABLED: "true", SESSION_CREATED_INTAKE_SECRET: SECRET,
        RELAYGATE_SESSION_RECOVERY_SECRET: "r".repeat(32), RELAYGATE_SESSION_DEFAULTS_SECRET: DEFAULTS,
      },
    });
    const made = await new Promise<{ org: string; workspace: string; people: Record<string, string> }>((resolve, reject) => {
      let out = "";
      control.stdout!.on("data", (chunk) => {
        out += chunk;
        const line = out.split("\n").find((l) => l.startsWith("READY "));
        if (line && out.endsWith("\n")) resolve(JSON.parse(line.slice(6)));
      });
      control.once("exit", (code) => reject(new Error(`relay-control exited: ${code}`)));
    });
    const cfg = { url: `http://127.0.0.1:${controlPort}/internal/v1/events/session-created`, secret: SECRET, organizations: new Set([made.org]) };
    const { ann, bob, owner, other } = made.people as Record<"ann" | "bob" | "owner" | "other", string>;
    gate = startsGate({ org: made.org, workspace: made.workspace, tokens: { sh_at_ann: ann, sh_at_bob: bob, sh_at_owner: owner, sh_at_other: other }, roles: { [owner]: "owner" } }, cfg, { db: join(data, "gate.db") });
    server = serve({ fetch: sessionsAtRoot(gate.app.fetch), port: gatePort, hostname: "127.0.0.1" });
    sender = new SessionStartSender(gate.store, cfg);
    sender.start();
  }, 90_000);

  afterAll(() => {
    sender?.stop();
    server?.close();
    control?.kill();
    rmSync(data, { recursive: true, force: true });
  });

  it("reaches the uploader's groups in seconds, and leaves an owner's sessions and old history private", async () => {
    const hour = 3_600_000;
    const upload = (token: string, id: string, at: number) => gate.deliver(token, [sessionRow(id, at), message(id, at)]);
    expect((await upload("sh_at_owner", "owners", Date.now())).status).toBe(200);
    expect((await upload("sh_at_ann", "old", Date.now() - hour)).status).toBe(200);
    const delays: number[] = [];
    for (let i = 0; i < 3; i++) {
      const id = `new-${i}`;
      const from = performance.now();
      expect((await upload("sh_at_ann", id, Date.now())).status).toBe(200);
      expect(await gate.reads("sh_at_bob", id)).toBe(404);
      while ((await gate.reads("sh_at_bob", id)) !== 200) {
        if (performance.now() - from > 20_000) throw new Error(`not shared: ${JSON.stringify(gate.store.sessionStart(id))}`);
        await new Promise((r) => setTimeout(r, 25));
      }
      delays.push(Math.round(performance.now() - from));
      expect(await gate.reads("sh_at_other", id)).toBe(404);
      expect(gate.store.sessionAccess(id)).toMatchObject({ version: 1, mode: "600", users: [] });
      expect(gate.store.sessionAccess(id)!.acl).toHaveLength(2);
    }
    console.log(`first upload to group read: ${delays.join(", ")} ms, of which ${SETTLE_MS} ms is the settle wait`);
    expect(Math.max(...delays)).toBeLessThan(SETTLE_MS + 5_000);
    expect(gate.store.sessionStart("owners")).toMatchObject({ state: "sent", reason: "decided" });
    expect(gate.store.sessionStart("old")).toMatchObject({ state: "refused", reason: "older_than_upload" });
    for (const id of ["owners", "old"]) {
      expect(gate.store.sessionAccess(id)).toBeUndefined();
      expect(await gate.reads("sh_at_bob", id)).toBe(404);
    }
  }, 90_000);

  it("Control recognizes a repeated event, and refuses a second one for the same session", async () => {
    const id = "repeat";
    await gate.deliver("sh_at_ann", [sessionRow(id, Date.now()), message(id, Date.now())]);
    while (gate.store.sessionStart(id)!.state === "queued") await new Promise((r) => setTimeout(r, 25));
    const { body, eventId } = gate.store.sessionStart(id)!;
    const send = (text: string, key: string) => fetch(sender["cfg"].url, { method: "POST", headers: { authorization: `Bearer ${SECRET}`, "content-type": "application/json", "idempotency-key": key }, body: text });
    const again = await send(body!, eventId!);
    expect([again.status, (await again.json() as { outcome: string }).outcome]).toEqual([200, "duplicate"]);
    const second = crypto.randomUUID();
    const other = await send(JSON.stringify({ ...JSON.parse(body!), event_id: second }), second);
    expect([other.status, (await other.json() as { error: string }).error]).toEqual([409, "key_claimed"]);
  }, 30_000);
});
