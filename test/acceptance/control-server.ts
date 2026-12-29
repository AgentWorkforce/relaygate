/**
 * Runs a relay-control checkout for session-starts-control.test.ts: its real app, schema and audience engine, on PGlite.
 * Started from that checkout (`node --import tsx`), so its own dependencies resolve. Prints the ids it made.
 */
import { randomUUID } from "node:crypto";
import { createServer } from "node:http";

const root = process.cwd();
const load = (path: string) => import(`${root}/${path}`);
const [{ createApp }, { loadConfig }, { migrate }, { ControlPlaneStore }, { PGliteDatabase }, { WorkspaceGroupDirectory }, { setWorkspaceAudienceSettings }] = await Promise.all([
  load("src/app.ts"), load("src/config.ts"), load("src/migrations.ts"), load("src/store.ts"), load("test/support/harness.ts"), load("src/group-directory/store.ts"), load("src/teams/directory-sync.ts"),
]);
const db = new PGliteDatabase();
await migrate(db);
const [org, workspace] = [randomUUID(), randomUUID()];
await db.query("INSERT INTO organizations(id,name) VALUES ($1,'fixture')", [org]);
await db.query("INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext) VALUES ($1,$2,'workspace',$3,'fixture')", [workspace, org, workspace]);
const people: Record<string, string> = {};
for (const [name, role] of [["ann", "member"], ["bob", "member"], ["owner", "owner"], ["other", "member"]]) {
  people[name!] = randomUUID();
  await db.query("INSERT INTO users(id,email,name) VALUES ($1,$2,$3)", [people[name!], `${name}@example.test`, name]);
  await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,$3)", [org, people[name!], role]);
}
const directory = new WorkspaceGroupDirectory(db, workspace);
await directory.createNamedGroup("Design", [people.ann, people.bob, people.owner]);
await directory.createNamedGroup("Launch", [people.ann, people.bob]);
await setWorkspaceAudienceSettings(db, workspace, { teamSync: true, defaultAudience: "all_teams" });
const config = loadConfig(process.env);
const app = createApp({ config, store: new ControlPlaneStore(db, config.encryptionKeyring, 0, { tenancy: "multi" }) });
createServer((req, res) => app(req, res)).listen(Number(process.env.PORT), "127.0.0.1", () => console.log(`READY ${JSON.stringify({ org, workspace, people })}`));
