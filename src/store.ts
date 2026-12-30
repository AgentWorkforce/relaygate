import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { canonicalDirectory, DIRECTORY_GID_FLOOR, directoryLeaseEnd, invalidDirectory, type DirectoryApplyResult, type DirectorySnapshot } from "./directory.js";
import type { AclEntry, UserAclEntry } from "./mode.js";
import { SERVICE_DEFAULTS, SERVICE_KEY_ID, SERVICE_RECOVERY, SERVICE_RECOVERY_GID } from "./service-principals.js";
export { SERVICE_BACKFILL, SERVICE_DEFAULTS, SERVICE_DEFAULTS_GID, SERVICE_RECOVERY, SERVICE_RECOVERY_GID } from "./service-principals.js";

export const sha256 = (value: string): string => createHash("sha256").update(value).digest("hex");

export function sameHash(a: string, b: string): boolean {
  const x = Buffer.from(a, "hex");
  const y = Buffer.from(b, "hex");
  return x.length === y.length && timingSafeEqual(x, y);
}

/** AES-256-GCM for upstream credentials at rest. The key comes from RELAYGATE_SECRET, never the database. */
export class SecretBox {
  private key: Buffer;
  constructor(secret: string) {
    this.key = createHash("sha256").update(secret).digest();
  }
  seal(plain: string): string {
    const iv = randomBytes(12);
    const c = createCipheriv("aes-256-gcm", this.key, iv);
    const body = Buffer.concat([c.update(plain, "utf8"), c.final()]);
    return [iv, c.getAuthTag(), body].map((b) => b.toString("base64url")).join(".");
  }
  open(sealed: string): string {
    const [iv, tag, body] = sealed.split(".").map((p) => Buffer.from(p, "base64url"));
    const d = createDecipheriv("aes-256-gcm", this.key, iv!);
    d.setAuthTag(tag!);
    return Buffer.concat([d.update(body!), d.final()]).toString("utf8");
  }
}

export interface NodeTokenRow {
  agentId: string;
  /** Hash of the rg_ token that minted it; the node token dies with that token. */
  agentTokenHash: string;
  nodeId: string;
  upstreamSealed: string;
}

export interface Agent {
  id: string;
  name: string;
  gid: number;
  /** The enrollment key the agent registered with; its supplementary groups come from the current policy. */
  keyId: string;
  recoveryHash: string | null;
  /** Enrolled with a guest key. Kept on the agent so removing the key from the policy can't make a guest a member. */
  guest: boolean;
  /** Supplementary groups for agents enrolled without a policy key (a person's desktop, via controlPrincipals). */
  groups: number[] | null;
}

export interface StreamRow {
  id: string;
  owner: string;
  gid: number;
  mode: string;
  classify: boolean;
  acl: AclEntry[];
}

/** A runtime access policy for one session. It replaces policy defaults/overrides until changed again. */
export interface SessionAccessRow {
  sessionId: string;
  gid: number;
  mode: string;
  acl: AclEntry[];
  users: UserAclEntry[];
  label: string | null;
  /** A versioned tombstone: policy defaults/overrides are effective while the reset marker is current. */
  reset: boolean;
  /**
   * A private marker (docs/design/session-access-fence.md): with `reset`, the session follows policy defaults and
   * overrides with the group and other digits cleared and no ACL or per-person grant.
   */
  private: boolean;
  version: number;
  updatedBy: string;
  updatedAt: string;
}

export interface AuditEntry {
  agentId: string | null;
  action: string;
  op: string | null;
  resourceKind: string | null;
  resourceId: string | null;
  decision: "allow" | "deny" | "unavailable";
  stage: "auth" | "mode" | "classifier" | "registration" | null;
  reason: string | null;
  /** The policy the decision was evaluated under; defaults to the one in force now (for synchronous decisions). */
  policyVersion?: string;
}

/** relay-control's org roles, lowest first. */
const ROLES_UP = ["guest", "member", "admin", "owner"];

/** The lower of two Control roles; a role relaygate does not know is treated as lower than any. */
export function lowerControlRole<T extends string>(a: T, b: string | undefined): T {
  if (b === undefined) return a;
  return ROLES_UP.indexOf(b) < ROLES_UP.indexOf(a) ? (b as T) : a;
}

/** The relay-control user a desktop, launched or hosted agent was enrolled for (its key id names them). */
export function enrolledUser(keyId: string): string | undefined {
  for (const prefix of ["device:", "launch:", "hosted:"]) {
    if (keyId.startsWith(prefix)) return keyId.slice(prefix.length) || undefined;
  }
  return undefined;
}

/**
 * The person an identity reads as the owner for (docs/contract.md, "The check"): a `ctl:` identity's user (key
 * `control`), or the person a desktop or launched agent was enrolled for. A hosted participant runs in someone else's
 * cloud and is never one of the person's own identities here; service principals and enrollment-key agents name no one.
 */
export function ownerPerson(keyId: string, name: string): string | undefined {
  if (keyId === "control") return name.startsWith("ctl:") ? name.slice(4) || undefined : undefined;
  if (keyId.startsWith("hosted:")) return undefined;
  return enrolledUser(keyId);
}

export class Store {
  private db: DatabaseSync;
  /** Older read-only snapshots predate runtime access; unlike writable stores they are intentionally not migrated. */
  private hasSessionAccess = true;
  /** Writable opens create the directory tables. A read-only database may predate them. */
  private directoryReady = false;
  private sessionSourcesReady = true;
  private sessionAccessHasUsers = true;
  private sessionAccessHasReset = true;
  private sessionAccessHasPrivate = true;
  /** The agent columns this database has (all of them, once migrated). */
  private agentCols = "id, name, gid, key_id, recovery_hash, guest, groups";

  /** `readOnly` opens an existing database without creating or migrating anything (for the explain CLI). */
  constructor(path: string, opts: { readOnly?: boolean } = {}) {
    this.db = new DatabaseSync(path, { readOnly: opts.readOnly ?? false });
    if (opts.readOnly) {
      // A read-only database isn't migrated: read the agent columns it has (an older one lacks guest/groups).
      const cols = new Set(this.db.prepare("PRAGMA table_info(agents)").all().map((c) => String(c.name)));
      this.agentCols = `id, name, gid, key_id, recovery_hash, ${cols.has("guest") ? "guest" : "0 AS guest"}, ${cols.has("groups") ? "groups" : "NULL AS groups"}`;
      this.hasSessionAccess = this.db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'session_access'").get() !== undefined;
      this.directoryReady = this.db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'directory_group_gids'").get() !== undefined;
      this.sessionSourcesReady = this.db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'session_sources'").get() !== undefined;
      if (this.hasSessionAccess) {
        const accessCols = new Set(this.db.prepare("PRAGMA table_info(session_access)").all().map((c) => String(c.name)));
        this.sessionAccessHasUsers = accessCols.has("users");
        this.sessionAccessHasReset = accessCols.has("reset");
        this.sessionAccessHasPrivate = accessCols.has("private");
      }
      return;
    }
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS op_sender_tokens (
        token_hash TEXT PRIMARY KEY,
        binding TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS op_sender_token_claims (
        token_hash TEXT PRIMARY KEY,
        family_fingerprint TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS op_sender_enrollments (
        token_hash TEXT NOT NULL,
        request_id TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        sealed_result TEXT NOT NULL,
        PRIMARY KEY (token_hash, request_id)
      );
      CREATE TABLE IF NOT EXISTS op_sender_mappings (
        workspace_id TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        request_key TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        sealed TEXT NOT NULL,
        PRIMARY KEY (workspace_id, actor_id, request_key)
      );
      CREATE TABLE IF NOT EXISTS agents (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        gid INTEGER NOT NULL,
        key_id TEXT NOT NULL,
        recovery_hash TEXT,
        guest INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS tokens (
        hash TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL REFERENCES agents(id),
        revoked INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS streams (
        id TEXT PRIMARY KEY,
        owner TEXT NOT NULL REFERENCES agents(id),
        gid INTEGER NOT NULL,
        mode TEXT NOT NULL,
        classify INTEGER NOT NULL,
        acl TEXT NOT NULL DEFAULT '[]',
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS upstream_agents (
        agent_id TEXT PRIMARY KEY REFERENCES agents(id),
        upstream_id TEXT NOT NULL,
        token_sealed TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS node_tokens (
        hash TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL REFERENCES agents(id),
        agent_token_hash TEXT NOT NULL,
        node_id TEXT NOT NULL,
        upstream_sealed TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS node_tokens_by_agent_token ON node_tokens (agent_token_hash);
      CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        owner TEXT NOT NULL REFERENCES agents(id),
        gid INTEGER NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS held_sessions (
        session_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        user_id TEXT,
        several INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        PRIMARY KEY (session_id, workspace_id)
      );
      CREATE TABLE IF NOT EXISTS session_claims (
        session_id TEXT NOT NULL REFERENCES sessions(id),
        workspace_id TEXT NOT NULL,
        PRIMARY KEY (session_id, workspace_id)
      );
      CREATE TABLE IF NOT EXISTS session_sources (
        workspace_id TEXT NOT NULL,
        session_id TEXT NOT NULL REFERENCES sessions(id),
        source TEXT NOT NULL,
        PRIMARY KEY (workspace_id, session_id, source)
      );
      CREATE TABLE IF NOT EXISTS session_sightings (
        session_id TEXT NOT NULL REFERENCES sessions(id),
        workspace_id TEXT NOT NULL,
        PRIMARY KEY (session_id, workspace_id)
      );
      CREATE INDEX IF NOT EXISTS session_sources_by_session ON session_sources (session_id, workspace_id);
      CREATE TABLE IF NOT EXISTS session_access (
        session_id TEXT PRIMARY KEY REFERENCES sessions(id),
        gid INTEGER NOT NULL,
        mode TEXT NOT NULL,
        acl TEXT NOT NULL,
        users TEXT NOT NULL DEFAULT '[]',
        label TEXT,
        reset INTEGER NOT NULL DEFAULT 0,
        version INTEGER NOT NULL,
        updated_by TEXT NOT NULL REFERENCES agents(id),
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS session_access_audit (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        at TEXT NOT NULL,
        session_id TEXT NOT NULL,
        actor_id TEXT NOT NULL REFERENCES agents(id),
        version INTEGER NOT NULL,
        before_json TEXT,
        after_json TEXT NOT NULL,
        reason TEXT
      );
      CREATE INDEX IF NOT EXISTS session_access_audit_by_session ON session_access_audit (session_id, seq);
      CREATE TABLE IF NOT EXISTS session_starts (
        session_id TEXT PRIMARY KEY REFERENCES sessions(id),
        org_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        claimed_at INTEGER NOT NULL,
        state TEXT NOT NULL,
        harness TEXT,
        started INTEGER NOT NULL DEFAULT 0,
        content INTEGER NOT NULL DEFAULT 0,
        event_id TEXT,
        body TEXT,
        attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt_at INTEGER,
        reason TEXT,
        ended_at INTEGER
      );
      CREATE INDEX IF NOT EXISTS session_starts_open ON session_starts (state, next_attempt_at);
      CREATE INDEX IF NOT EXISTS session_starts_queued_by_org ON session_starts (org_id, next_attempt_at) WHERE state = 'queued';
      CREATE TABLE IF NOT EXISTS session_access_tombstones (
        session_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        version INTEGER NOT NULL,
        created_by TEXT NOT NULL REFERENCES agents(id),
        created_at TEXT NOT NULL,
        PRIMARY KEY (session_id, workspace_id)
      );
      CREATE TABLE IF NOT EXISTS control_read_tokens (
        hash TEXT PRIMARY KEY,
        refresh_hash TEXT,
        session_id TEXT,
        user_id TEXT NOT NULL,
        org_id TEXT NOT NULL,
        workspace_id TEXT,
        role TEXT,
        email TEXT,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS policy_cache (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        version INTEGER NOT NULL,
        body TEXT NOT NULL,
        signature TEXT NOT NULL,
        fetched_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS control_users (
        user_id TEXT PRIMARY KEY,
        email TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS control_roles (
        user_id TEXT NOT NULL,
        org_id TEXT NOT NULL,
        role TEXT NOT NULL,
        reported_at INTEGER NOT NULL,
        PRIMARY KEY (user_id, org_id)
      );
      CREATE TABLE IF NOT EXISTS control_enrolments (
        agent_id TEXT PRIMARY KEY,
        identity TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS audit (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        at TEXT NOT NULL,
        agent_id TEXT,
        action TEXT NOT NULL,
        op TEXT,
        resource_kind TEXT,
        resource_id TEXT,
        decision TEXT NOT NULL,
        stage TEXT,
        reason TEXT
      );
      CREATE TABLE IF NOT EXISTS directory_workspaces (
        workspace_id TEXT PRIMARY KEY,
        version INTEGER NOT NULL,
        body TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS directory_gid_seq (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        next_gid INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS directory_group_gids (
        workspace_id TEXT NOT NULL,
        group_id TEXT NOT NULL,
        gid INTEGER NOT NULL UNIQUE,
        active INTEGER NOT NULL,
        PRIMARY KEY (workspace_id, group_id)
      );
      CREATE TABLE IF NOT EXISTS directory_members (
        workspace_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        group_id TEXT NOT NULL,
        PRIMARY KEY (workspace_id, user_id, group_id)
      );
      CREATE INDEX IF NOT EXISTS directory_members_by_user ON directory_members (user_id, workspace_id, group_id);
      CREATE TABLE IF NOT EXISTS session_directory_workspace (
        session_id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS session_directory_workspace_by_workspace ON session_directory_workspace (workspace_id, session_id);
      CREATE INDEX IF NOT EXISTS session_claims_by_workspace ON session_claims (workspace_id, session_id);
      CREATE INDEX IF NOT EXISTS held_sessions_by_workspace ON held_sessions (workspace_id);
    `);
    this.directoryReady = true;
    // Databases from build 1 predate these columns.
    this.addColumn("agents", "guest", "INTEGER NOT NULL DEFAULT 0");
    this.addColumn("streams", "acl", "TEXT NOT NULL DEFAULT '[]'");
    this.addColumn("audit", "policy_version", "TEXT");
    this.addColumn("audit", "count", "INTEGER NOT NULL DEFAULT 1");
    this.addColumn("audit", "last_at", "TEXT");
    this.addColumn("control_read_tokens", "email", "TEXT");
    this.addColumn("agents", "groups", "TEXT");
    this.addColumn("tokens", "expires_at", "INTEGER");
    this.addColumn("agents", "last_seen_at", "INTEGER");
    this.addColumn("tokens", "binding", "TEXT");
    this.addColumn("control_read_tokens", "reader_kind", "TEXT");
    this.addColumn("control_read_tokens", "refresh_hash", "TEXT");
    this.addColumn("control_read_tokens", "session_id", "TEXT");
    this.addColumn("session_access", "users", "TEXT NOT NULL DEFAULT '[]'");
    this.addColumn("session_access", "reset", "INTEGER NOT NULL DEFAULT 0");
    this.addColumn("session_access", "private", "INTEGER NOT NULL DEFAULT 0");
    this.addColumn("directory_workspaces", "valid_until", "INTEGER NOT NULL DEFAULT 0");
    this.addColumn("control_roles", "answered_at", "INTEGER");
    // The service principals' exact names must be free (docs/design/session-access-deny-only-writer.md). New `svc:`
    // names are refused at registration; an older one is left alone so an upgrade never stops the gate for it.
    const squatter = this.db.prepare("SELECT name FROM agents WHERE name IN (?, ?) AND key_id <> ? LIMIT 1").get(SERVICE_RECOVERY, SERVICE_DEFAULTS, SERVICE_KEY_ID) as { name: string } | undefined;
    if (squatter) throw new Error(`agent ${squatter.name} takes a relaygate service principal's name; rename it before upgrading`);
    // Tokens are kept after they end, so finding or revoking an agent's live ones must not read them all.
    this.db.exec("CREATE INDEX IF NOT EXISTS tokens_live_by_agent ON tokens (agent_id) WHERE revoked = 0");
  }

  private addColumn(table: string, column: string, decl: string): void {
    const cols = this.db.prepare(`PRAGMA table_info(${table})`).all().map((c) => String(c.name));
    if (!cols.includes(column)) this.db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${decl}`);
  }

  /** Immutable transport binding, populated only after explicit runtime enrollment.
   * Ordinary token issuance/recovery never copies it. No grant authority here.
   */
  opSenderBinding(tokenHash: string): string | undefined {
    const row = this.db.prepare("SELECT binding FROM op_sender_tokens WHERE token_hash = ?").get(tokenHash);
    return row ? String(row.binding) : undefined;
  }

  bindOpSenderToken(tokenHash: string, binding: string): boolean {
    this.db.prepare("INSERT OR IGNORE INTO op_sender_tokens (token_hash, binding) VALUES (?, ?)").run(tokenHash, binding);
    return this.opSenderBinding(tokenHash) === binding;
  }
  /** Reserve one proposed family before external enrollment; conflicting
   * operations cannot both mutate Engine and race to bind this token afterward.
   */
  claimOpSenderToken(tokenHash: string, fingerprint: string): boolean {
    this.db.prepare("INSERT OR IGNORE INTO op_sender_token_claims (token_hash, family_fingerprint) VALUES (?, ?)").run(tokenHash, fingerprint);
    const row = this.db.prepare("SELECT family_fingerprint FROM op_sender_token_claims WHERE token_hash = ?").get(tokenHash);
    return row?.family_fingerprint === fingerprint;
  }

  opSenderEnrollment(tokenHash: string, requestId: string): { fingerprint: string; sealedResult: string } | undefined {
    const row = this.db.prepare("SELECT fingerprint, sealed_result FROM op_sender_enrollments WHERE token_hash = ? AND request_id = ?").get(tokenHash, requestId);
    return row ? { fingerprint: String(row.fingerprint), sealedResult: String(row.sealed_result) } : undefined;
  }

  putOpSenderEnrollment(tokenHash: string, requestId: string, fingerprint: string, sealedResult: string): { fingerprint: string; sealedResult: string } {
    this.db.prepare(`INSERT INTO op_sender_enrollments (token_hash, request_id, fingerprint, sealed_result) VALUES (?, ?, ?, ?)
      ON CONFLICT(token_hash, request_id) DO UPDATE SET sealed_result = excluded.sealed_result
      WHERE op_sender_enrollments.fingerprint = excluded.fingerprint AND op_sender_enrollments.sealed_result = ''`).run(tokenHash, requestId, fingerprint, sealedResult);
    return this.opSenderEnrollment(tokenHash, requestId)!;
  }

  opSenderMapping(workspace: string, actor: string, key: string): { fingerprint: string; sealed: string } | undefined {
    const row = this.db.prepare("SELECT fingerprint, sealed FROM op_sender_mappings WHERE workspace_id = ? AND actor_id = ? AND request_key = ?").get(workspace, actor, key);
    return row ? { fingerprint: String(row.fingerprint), sealed: String(row.sealed) } : undefined;
  }

  /** First mapping wins across processes/restarts. Never pruned by generic audit retention. */
  reserveOpSenderMapping(workspace: string, actor: string, key: string, fingerprint: string, sealed: string): { fingerprint: string; sealed: string } {
    this.db.prepare("INSERT OR IGNORE INTO op_sender_mappings (workspace_id, actor_id, request_key, fingerprint, sealed) VALUES (?, ?, ?, ?, ?)").run(workspace, actor, key, fingerprint, sealed);
    return this.opSenderMapping(workspace, actor, key)!;
  }

  /** The last policy version applied from relay-control, exactly as it was served (re-verified on startup). */
  cachePolicy(row: { version: number; body: string; signature: string; fetchedAt: string }): void {
    this.db
      .prepare(
        `INSERT INTO policy_cache (id, version, body, signature, fetched_at) VALUES (1, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET version = excluded.version, body = excluded.body, signature = excluded.signature, fetched_at = excluded.fetched_at`,
      )
      .run(row.version, row.body, row.signature, row.fetchedAt);
  }

  cachedPolicy(): { version: number; body: string; signature: string; fetchedAt: string } | undefined {
    const row = this.db.prepare("SELECT version, body, signature, fetched_at FROM policy_cache WHERE id = 1").get();
    return row ? { version: Number(row.version), body: String(row.body), signature: String(row.signature), fetchedAt: String(row.fetched_at) } : undefined;
  }

  ping(): boolean {
    return this.db.prepare("SELECT 1 AS ok").get()?.ok === 1;
  }

  agentById(id: string): Agent | undefined {
    const row = this.db.prepare(`SELECT ${this.agentCols} FROM agents WHERE id = ?`).get(id);
    return row ? toAgent(row) : undefined;
  }

  /** A workspace's published directory version and lease, if it has one. */
  directoryHead(workspaceId: string): { version: number; validUntil: number } | undefined {
    if (!this.directoryReady) return undefined;
    const head = this.db.prepare("SELECT version, valid_until FROM directory_workspaces WHERE workspace_id = ?").get(workspaceId) as { version: number; valid_until: number } | undefined;
    return head ? { version: Number(head.version), validUntil: Number(head.valid_until) } : undefined;
  }

  agentByName(name: string): Agent | undefined {
    const row = this.db.prepare(`SELECT ${this.agentCols} FROM agents WHERE name = ?`).get(name);
    return row ? toAgent(row) : undefined;
  }

  createAgent(name: string, gid: number, keyId: string, recovery: string | undefined, guest = false, groups: number[] | null = null): Agent {
    const agent: Agent = {
      id: `ag_${randomUUID()}`,
      name,
      gid,
      keyId,
      recoveryHash: recovery ? sha256(recovery) : null,
      guest,
      groups,
    };
    this.db
      .prepare("INSERT INTO agents (id, name, gid, key_id, recovery_hash, guest, groups, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
      .run(agent.id, agent.name, agent.gid, agent.keyId, agent.recoveryHash, agent.guest ? 1 : 0, groups ? JSON.stringify(groups) : null, now());
    return agent;
  }

  /** Revokes every token the agent holds and returns the hashes that were revoked. */
  /** Revokes an agent's tokens issued under one binding (one computer), leaving its other computers' tokens. */
  revokeBoundTokens(agentId: string, binding: string | null): string[] {
    const where = binding === null ? "binding IS NULL" : "binding = ?";
    const args = binding === null ? [agentId] : [agentId, binding];
    const rows = this.db.prepare(`SELECT hash FROM tokens WHERE agent_id = ? AND revoked = 0 AND ${where}`).all(...args);
    this.db.prepare(`UPDATE tokens SET revoked = 1 WHERE agent_id = ? AND revoked = 0 AND ${where}`).run(...args);
    return rows.map((r) => String(r.hash));
  }

  revokeTokens(agentId: string): string[] {
    const rows = this.db.prepare("SELECT hash FROM tokens WHERE agent_id = ? AND revoked = 0").all(agentId);
    this.db.prepare("UPDATE tokens SET revoked = 1 WHERE agent_id = ? AND revoked = 0").run(agentId);
    return rows.map((r) => String(r.hash));
  }

  /** Revokes the agent's tokens issued up to `at` (ms); one issued later was judged on its own. Returns their hashes. */
  revokeTokensIssuedBy(agentId: string, at: number): string[] {
    return this.db
      .prepare("UPDATE tokens SET revoked = 1 WHERE agent_id = ? AND revoked = 0 AND created_at <= ? RETURNING hash")
      .all(agentId, new Date(at).toISOString())
      .map((r) => String(r.hash));
  }

  /** Agents enrolled by a relay-control person (`device:`, `launch:`, `hosted:`) that hold a token that still works. */
  liveControlAgents(at: number): Agent[] {
    return this.db
      .prepare(
        `SELECT ${this.agentCols} FROM agents WHERE (key_id LIKE 'device:%' OR key_id LIKE 'launch:%' OR key_id LIKE 'hosted:%')
           AND EXISTS (SELECT 1 FROM tokens t WHERE t.agent_id = agents.id AND t.revoked = 0 AND (t.expires_at IS NULL OR t.expires_at > ?))
         ORDER BY id`,
      )
      .all(at)
      .map(toAgent);
  }

  revokeTokenHash(hash: string): void {
    this.db.prepare("UPDATE tokens SET revoked = 1 WHERE hash = ?").run(hash);
  }

  /** Revokes every token issued to guest agents enrolled with the key; returns the revoked hashes. */
  revokeGuestKeyTokens(keyId: string): string[] {
    const agents = "SELECT id FROM agents WHERE key_id = ? AND guest = 1";
    const rows = this.db.prepare(`SELECT hash FROM tokens WHERE revoked = 0 AND agent_id IN (${agents})`).all(keyId);
    this.db.prepare(`UPDATE tokens SET revoked = 1 WHERE revoked = 0 AND agent_id IN (${agents})`).run(keyId);
    return rows.map((r) => String(r.hash));
  }

  /** Records that agents enrolled with this key are guests, so removing the key from the policy can't un-guest them. */
  markKeyGuest(keyId: string): void {
    this.db.prepare("UPDATE agents SET guest = 1 WHERE key_id = ? AND guest = 0").run(keyId);
  }

  /** Enrollment key ids that guest agents registered with. */
  guestKeyIds(): string[] {
    return this.db.prepare("SELECT DISTINCT key_id FROM agents WHERE guest = 1").all().map((r) => String(r.key_id));
  }

  /** Re-associates an agent with the enrollment key that just recovered it (key rotation). */
  setAgentKey(agentId: string, keyId: string, guest: boolean): void {
    this.db.prepare("UPDATE agents SET key_id = ?, guest = MAX(guest, ?) WHERE id = ?").run(keyId, guest ? 1 : 0, agentId);
  }

  /** `binding` ties the token to one computer's recovery proof, so re-registering there rotates only its own token. */
  issueToken(agentId: string, expiresAt?: number, binding?: string): string {
    const token = `rg_${randomBytes(32).toString("base64url")}`;
    this.db.prepare("INSERT INTO tokens (hash, agent_id, created_at, expires_at, binding) VALUES (?, ?, ?, ?, ?)").run(sha256(token), agentId, now(), expiresAt ?? null, binding ?? null);
    this.touchAgent(agentId, this.clock(), true);
    return token;
  }

  /** Milliseconds since the epoch; the app sets its own clock here. */
  clock: () => number = Date.now;
  private seen = new Map<string, number>();

  /** Records that an agent was just active: at most one write a minute per agent unless forced. */
  touchAgent(agentId: string, at: number, force = false): void {
    const last = this.seen.get(agentId);
    if (!force && last !== undefined && at - last < 60_000) return;
    if (this.seen.size > 50_000) this.seen.clear();
    this.seen.set(agentId, at);
    this.db.prepare("UPDATE agents SET last_seen_at = ? WHERE id = ?").run(at, agentId);
  }

  /** Per enrollment key id: its agents, their unexpired unrevoked tokens, and when one of them was last active. */
  keyUsage(at: number): Map<string, { agents: number; activeTokens: number; lastUsedAt: number | null }> {
    const rows = this.db
      .prepare(
        `SELECT a.key_id AS key_id, COUNT(DISTINCT a.id) AS agents, MAX(a.last_seen_at) AS last_seen,
                COUNT(t.hash) AS active
           FROM agents a
           LEFT JOIN tokens t ON t.agent_id = a.id AND t.revoked = 0 AND (t.expires_at IS NULL OR t.expires_at > ?)
          GROUP BY a.key_id`,
      )
      .all(at);
    return new Map(
      rows.map((r) => [String(r.key_id), { agents: Number(r.agents), activeTokens: Number(r.active), lastUsedAt: r.last_seen === null ? null : Number(r.last_seen) }]),
    );
  }

  /** A desktop-enrolled agent's group follows its person's current controlPrincipals rule (set on each registration). */
  setAgentGroups(agentId: string, gid: number, groups: number[]): void {
    this.db.prepare("UPDATE agents SET gid = ?, groups = ? WHERE id = ?").run(gid, JSON.stringify(groups), agentId);
  }

  /** Forgets the upstream credential of a removed agent (the next use registers it upstream afresh). */
  deleteUpstreamAgent(agentId: string): void {
    this.db.prepare("DELETE FROM upstream_agents WHERE agent_id = ?").run(agentId);
  }

  agentForToken(token: string): Agent | undefined {
    return this.agentForTokenHash(sha256(token));
  }

  agentForTokenHash(hash: string): Agent | undefined {
    const row = this.db
      .prepare(
        "SELECT a.id, a.name, a.gid, a.key_id, a.recovery_hash, a.guest, a.groups FROM tokens t JOIN agents a ON a.id = t.agent_id WHERE t.hash = ? AND t.revoked = 0 AND (t.expires_at IS NULL OR t.expires_at > ?)",
      )
      .get(hash, Date.now());
    return row ? toAgent(row) : undefined;
  }

  session(id: string): { id: string; owner: string; gid: number; ownerPerson?: string } | undefined {
    const row = this.db.prepare(
      "SELECT s.id, s.owner, s.gid, a.key_id, a.name FROM sessions s LEFT JOIN agents a ON a.id = s.owner WHERE s.id = ?",
    ).get(id);
    if (!row) return undefined;
    const person = row.key_id == null ? undefined : ownerPerson(String(row.key_id), String(row.name));
    return { id: String(row.id), owner: String(row.owner), gid: Number(row.gid), ...(person ? { ownerPerson: person } : {}) };
  }

  /**
   * A session known to be in Sessions that has no owner here: the one uploader who may take it, or several. Holds are
   * per workspace, as the same id can be different people's elsewhere; with no workspace, all of them count together.
   */
  heldSession(id: string, workspace?: string): { userId: string | null; several: boolean } | undefined {
    const rows = this.db
      .prepare("SELECT user_id, several FROM held_sessions WHERE session_id = ?1 AND (?2 IS NULL OR workspace_id = ?2)")
      .all(id, workspace ?? null);
    if (rows.length === 0) return undefined;
    const users = new Set(rows.map((r) => (r.user_id === null ? null : String(r.user_id))));
    const several = users.size > 1 || rows.some((r) => Number(r.several) === 1);
    return { userId: several ? null : [...users][0]!, several };
  }

  /** Holds an unowned session for its uploaders there (docs/contract.md, "The first claim"), replacing an earlier hold. */
  holdSession(id: string, workspace: string, uploaders: ReadonlySet<string>, several = uploaders.size > 1): void {
    this.db
      .prepare(
        "INSERT INTO held_sessions (session_id, workspace_id, user_id, several, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(session_id, workspace_id) DO UPDATE SET user_id = excluded.user_id, several = excluded.several",
      )
      .run(id, workspace, several ? null : ([...uploaders][0] ?? null), several ? 1 : 0, now());
  }

  /**
   * The workspaces this session's owner row was checked in. Session ids are the uploader's to choose and the same id
   * may be someone else's session in another workspace, so the row grants nothing there. Empty: claimed before relaygate
   * kept this, or with the check off; then it counts everywhere.
   */
  claimedWorkspaces(id: string): string[] {
    return this.db.prepare("SELECT workspace_id FROM session_claims WHERE session_id = ?").all(id).map((row) => String(row.workspace_id));
  }

  /** The one workspace this session is known to be in, counting its binding and every claim; undefined for none or several. */
  soleWorkspace(id: string): string | undefined {
    const known = new Set([this.sessionWorkspace(id), ...this.claimedWorkspaces(id)].filter((w): w is string => w !== undefined));
    return known.size === 1 ? [...known][0] : undefined;
  }

  sessionIds(): string[] {
    return this.db.prepare("SELECT id FROM sessions ORDER BY id").all().map((row) => String(row.id));
  }

  hasSessionsIn(workspaceId: string): boolean {
    return ["session_claims", "session_directory_workspace"].some((table) =>
      this.db.prepare(`SELECT 1 FROM ${table} WHERE workspace_id = ? LIMIT 1`).get(workspaceId) !== undefined);
  }

  /** Of the sessions bound to or claimed in this workspace, those also bound to or claimed in another workspace. */
  sharedSessionIdsIn(workspaceId: string): string[] {
    return this.db.prepare(
      `SELECT id FROM (SELECT session_id AS id FROM session_claims WHERE workspace_id = ?1
                       UNION SELECT session_id FROM session_directory_workspace WHERE workspace_id = ?1)
        WHERE EXISTS (SELECT 1 FROM session_claims c WHERE c.session_id = id AND c.workspace_id <> ?1)
           OR EXISTS (SELECT 1 FROM session_directory_workspace b WHERE b.session_id = id AND b.workspace_id <> ?1)`,
    ).all(workspaceId).map((row) => String(row.id));
  }

  /** What unplacedSessionIds found up to this row, so each session is looked through once. */
  private unplaced = { through: 0, ids: [] as string[] };

  /**
   * Sessions no workspace is recorded for, so they may be in any of them. A claim records it with the session, and only
   * dropping a binding takes it away (which starts this over), so later calls read just the new rows and the ones found
   * before: this is on a request path and there may be hundreds of thousands.
   */
  unplacedSessionIds(): string[] {
    const { through, ids } = this.unplaced;
    const last = Number((this.db.prepare("SELECT MAX(rowid) AS n FROM sessions").get() as { n: number | null }).n ?? 0);
    const found = this.db.prepare(
      `SELECT id FROM sessions s
        WHERE s.rowid > ? AND s.rowid <= ?
          AND NOT EXISTS (SELECT 1 FROM session_claims c WHERE c.session_id = s.id)
          AND NOT EXISTS (SELECT 1 FROM session_directory_workspace b WHERE b.session_id = s.id)`,
    ).all(through, last).map((row) => String(row.id));
    const still = ids.filter((id) => this.sessionWorkspace(id) === undefined && this.claimedWorkspaces(id).length === 0);
    this.unplaced = { through: last, ids: [...still, ...found] };
    return this.unplaced.ids;
  }

  /** Whether any session is bound to or claimed in another workspace. */
  hasSessionsOutside(workspaceId: string): boolean {
    // Two ranges, not <>, so each is one step in the index.
    return ["session_claims", "session_directory_workspace"].some((table) => ["<", ">"].some((side) =>
      this.db.prepare(`SELECT 1 FROM ${table} WHERE workspace_id ${side} ? LIMIT 1`).get(workspaceId) !== undefined));
  }

  hasHeldSessions(workspaceId: string): boolean {
    return this.db.prepare("SELECT 1 FROM held_sessions WHERE workspace_id = ? LIMIT 1").get(workspaceId) !== undefined;
  }

  /** The workspaces sessions are bound to, two at most: enough to tell one from several. */
  boundWorkspaces(): string[] {
    return this.db.prepare("SELECT DISTINCT workspace_id FROM session_directory_workspace LIMIT 2").all().map((row) => String(row.workspace_id));
  }

  /** Sessions bound to or claimed in this workspace and recorded before `createdBefore`, by id, after `after`. */
  workspaceSessionIds(workspaceId: string, createdBefore: string, after: string, limit: number): string[] {
    return this.db.prepare(
      `SELECT s.id FROM sessions s
        WHERE s.id > ?2 AND s.created_at < ?3
          AND (EXISTS (SELECT 1 FROM session_claims c WHERE c.session_id = s.id AND c.workspace_id = ?1)
            OR EXISTS (SELECT 1 FROM session_directory_workspace b WHERE b.session_id = s.id AND b.workspace_id = ?1))
        ORDER BY s.id LIMIT ?4`,
    ).all(workspaceId, after, createdBefore, limit).map((row) => String(row.id));
  }

  /** Each session's first history row by this actor with exactly this reason, in this workspace, by id. */
  sessionsWrittenBy(actorId: string, reason: string, workspaceId: string, after: string, limit: number): Array<{ sessionId: string; version: number }> {
    return this.db.prepare(
      `SELECT h.session_id, MIN(h.version) AS version FROM session_access_audit h
        WHERE h.actor_id = ?1 AND h.reason = ?2 AND h.session_id > ?4
          AND (EXISTS (SELECT 1 FROM session_directory_workspace b WHERE b.session_id = h.session_id AND b.workspace_id = ?3)
            OR EXISTS (SELECT 1 FROM session_claims c WHERE c.session_id = h.session_id AND c.workspace_id = ?3))
        GROUP BY h.session_id ORDER BY h.session_id LIMIT ?5`,
    ).all(actorId, reason, workspaceId, after, limit).map((row) => ({ sessionId: String(row.session_id), version: Number(row.version) }));
  }

  /** What a workspace's access backfill can't reach: sessions held without an owner, and rows no workspace claims. */
  backfillUnreachable(workspaceId: string): { held: Array<{ userId: string | null; sessions: number }>; noWorkspace: number } {
    const held = this.db.prepare("SELECT user_id, COUNT(*) AS n FROM held_sessions WHERE workspace_id = ? GROUP BY user_id ORDER BY user_id").all(workspaceId)
      .map((row) => ({ userId: row.user_id === null ? null : String(row.user_id), sessions: Number(row.n) }));
    const none = this.db.prepare(
      `SELECT COUNT(*) AS n FROM sessions s
        WHERE NOT EXISTS (SELECT 1 FROM session_claims c WHERE c.session_id = s.id)
          AND NOT EXISTS (SELECT 1 FROM session_directory_workspace b WHERE b.session_id = s.id)`,
    ).get() as { n: number };
    return { held, noWorkspace: Number(none.n) };
  }

  directoryGroupMembers(workspaceId: string, groupId: string): number {
    return Number((this.db.prepare("SELECT COUNT(*) AS n FROM directory_members WHERE workspace_id = ? AND group_id = ?").get(workspaceId, groupId) as { n: number }).n);
  }

  /** Source-qualified ownership evidence from accepted native uploads or scoped admin adoption. */
  rememberSessionSources(workspaceId: string, refs: Array<{ sessionId: string; source: string }>): void {
    if (!this.sessionSourcesReady) return;
    const insert = this.db.prepare("INSERT OR IGNORE INTO session_sources (workspace_id, session_id, source) VALUES (?, ?, ?)");
    this.db.exec("BEGIN IMMEDIATE");
    try {
      for (const ref of refs) insert.run(workspaceId, ref.sessionId, ref.source);
      this.db.exec("COMMIT");
    } catch (error) { this.db.exec("ROLLBACK"); throw error; }
  }

  sessionSources(workspaceId: string, sessionId: string): string[] {
    if (!this.sessionSourcesReady) return [];
    return this.db.prepare("SELECT source FROM session_sources WHERE workspace_id = ? AND session_id = ? ORDER BY source")
      .all(workspaceId, sessionId).map((row) => String(row.source));
  }

  sessionAccess(id: string): SessionAccessRow | undefined {
    if (!this.hasSessionAccess) return undefined;
    const users = this.sessionAccessHasUsers ? "users" : "'[]' AS users";
    const reset = this.sessionAccessHasReset ? "reset" : "0 AS reset";
    const marker = this.sessionAccessHasPrivate ? "private" : "0 AS private";
    const row = this.db
      .prepare(`SELECT session_id, gid, mode, acl, ${users}, label, ${reset}, ${marker}, version, updated_by, updated_at FROM session_access WHERE session_id = ?`)
      .get(id);
    return row ? toSessionAccess(row) : undefined;
  }

  /**
   * Replaces a session's runtime access policy and appends an immutable before/after audit row atomically.
   * `expectedVersion` makes dashboard/MCP edits safe against lost updates; zero means no policy exists yet.
   */
  putSessionAccess(
    access: Omit<SessionAccessRow, "version" | "updatedAt">,
    expectedVersion: number | undefined,
    reason?: string,
    directory?: { workspaceId: string; expectedVersion: number; attested?: boolean | "claim" },
  ): { updated: true; row: SessionAccessRow } | { updated: false; currentVersion: number; directory?: "stale" | "workspace" | "inactive" | "required" | "unbound" | "expired"; directoryVersion?: number } {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const before = this.sessionAccess(access.sessionId);
      const currentVersion = before?.version ?? 0;
      if (expectedVersion !== undefined && expectedVersion !== currentVersion) {
        this.db.exec("ROLLBACK");
        return { updated: false, currentVersion };
      }
      const directoryCheck = this.directoryAclAllowed(access.sessionId, access.acl, before?.acl ?? [], directory, access.reset, Date.now());
      if (directoryCheck !== null) {
        this.db.exec("ROLLBACK");
        return { updated: false, currentVersion, ...directoryCheck };
      }
      const row = this.writeSessionAccess(access, currentVersion + 1, before, reason);
      this.db.exec("COMMIT");
      return { updated: true, row };
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  /**
   * Inside a write transaction: replaces the row and appends its history. Every write names `private` explicitly, so a
   * reset or a live row never inherits a stale private marker.
   */
  private writeSessionAccess(
    access: Omit<SessionAccessRow, "version" | "updatedAt">,
    version: number,
    before: SessionAccessRow | undefined,
    reason: string | undefined,
  ): SessionAccessRow {
    const updatedAt = now();
    this.db
      .prepare(
        `INSERT INTO session_access (session_id, gid, mode, acl, users, label, reset, private, version, updated_by, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(session_id) DO UPDATE SET gid = excluded.gid, mode = excluded.mode, acl = excluded.acl,
           users = excluded.users, label = excluded.label, reset = excluded.reset, private = excluded.private,
           version = excluded.version, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
      )
      .run(access.sessionId, access.gid, access.mode, JSON.stringify(access.acl), JSON.stringify(access.users), access.label, access.reset ? 1 : 0, access.private ? 1 : 0, version, access.updatedBy, updatedAt);
    const row: SessionAccessRow = { ...access, version, updatedAt };
    this.db
      .prepare(
        "INSERT INTO session_access_audit (at, session_id, actor_id, version, before_json, after_json, reason) VALUES (?, ?, ?, ?, ?, ?, ?)",
      )
      .run(updatedAt, access.sessionId, access.updatedBy, version, before ? JSON.stringify(publicSessionAccess(before)) : null, JSON.stringify(publicSessionAccess(row)), reason ?? null);
    return row;
  }

  /**
   * Fences a session's access version (docs/design/session-access-fence.md): version + 1 and a history row, and no
   * reader's access changes. A live row is copied. Otherwise `effective` (the policy in force, resolved by the caller
   * with no await before this call) is written as a private marker when it is already private, else as a reset marker.
   * `scope` repeats the caller's workspace checks under the lock; omitted for an administrator.
   */
  fenceSessionAccess(
    sessionId: string,
    expectedVersion: number,
    actorId: string,
    reason: string,
    effective: { gid: number; mode: string; acl: AclEntry[]; users: UserAclEntry[]; label: string | null },
    scope?: { workspace: string; narrower: boolean },
  ): { updated: true; row: SessionAccessRow } | { updated: false; currentVersion: number; scope?: true } {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      if (scope && !this.sessionInScope(sessionId, scope.workspace, scope.narrower)) {
        this.db.exec("ROLLBACK");
        return { updated: false, currentVersion: 0, scope: true };
      }
      const before = this.sessionAccess(sessionId);
      const currentVersion = before?.version ?? 0;
      if (expectedVersion !== currentVersion) {
        this.db.exec("ROLLBACK");
        return { updated: false, currentVersion };
      }
      const live = before && !before.reset;
      const access: Omit<SessionAccessRow, "version" | "updatedAt"> = live
        ? { ...before, updatedBy: actorId }
        : {
          sessionId,
          gid: effective.gid,
          mode: effective.mode,
          acl: [...effective.acl],
          users: [...effective.users],
          label: effective.label,
          reset: true,
          private: isPrivatePolicy(effective),
          updatedBy: actorId,
        };
      const row = this.writeSessionAccess(access, currentVersion + 1, before, reason);
      this.db.exec("COMMIT");
      return { updated: true, row };
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  /**
   * The workspace rule an owner or narrower write is held to, read inside the caller's transaction: not bound or
   * claimed elsewhere, and for a narrower, bound or claimed in exactly this one workspace.
   */
  sessionInScope(sessionId: string, workspace: string, narrower: boolean): boolean {
    const bound = this.sessionWorkspace(sessionId);
    if (bound !== undefined && bound !== workspace) return false;
    const claimed = this.claimedWorkspaces(sessionId);
    if (claimed.length > 0 && !claimed.includes(workspace)) return false;
    if (narrower && bound === undefined && claimed.length !== 1) return false;
    return true;
  }

  /** relaygate's own service principal (`svc:*`, key id `service`), created on first use. */
  ensureServiceAgent(name: string, gid: number): Agent {
    const existing = this.agentByName(name);
    if (existing) {
      if (existing.keyId !== SERVICE_KEY_ID) throw new Error(`agent ${name} exists and is not a relaygate service principal`);
      return existing;
    }
    return this.createAgent(name, gid, SERVICE_KEY_ID, undefined);
  }

  /** Erase tombstones for an id that relaygate had not seen (docs/design/session-access-erase.md). */
  sessionTombstones(sessionId: string): Array<{ workspaceId: string; version: number }> {
    return (this.db.prepare("SELECT workspace_id, version FROM session_access_tombstones WHERE session_id = ? ORDER BY workspace_id").all(sessionId) as Array<{ workspace_id: string; version: number }>)
      .map((row) => ({ workspaceId: String(row.workspace_id), version: Number(row.version) }));
  }

  /**
   * Inside claimSessions' transaction: a session first inserted for a tombstoned id starts as a private marker one
   * version past its highest tombstone, so a delayed version-0 write conflicts. Its policy fields are placeholders;
   * resolveSession reads a private marker from the policy in force.
   */
  private markTombstoned(sessionId: string, gid: number): void {
    const tombstones = this.sessionTombstones(sessionId);
    if (tombstones.length === 0) return;
    const actor = this.ensureServiceAgent(SERVICE_RECOVERY, SERVICE_RECOVERY_GID);
    const version = Math.max(...tombstones.map((t) => t.version)) + 1;
    this.writeSessionAccess(
      { sessionId, gid, mode: "600", acl: [], users: [], label: null, reset: true, private: true, updatedBy: actor.id },
      version,
      undefined,
      "tombstone",
    );
  }

  /**
   * Where a service write may act (docs/design/session-access-deny-only-writer.md, "Workspace scope"): bound to the
   * workspace with any claims including it, or unbound and claimed in exactly that one.
   */
  serviceScope(sessionId: string, workspace: string): "missing" | "in_workspace" | "other_workspace" | "unscoped" {
    if (!this.session(sessionId)) return "missing";
    const bound = this.sessionWorkspace(sessionId);
    const claimed = this.claimedWorkspaces(sessionId);
    if (bound !== undefined && bound !== workspace) return "other_workspace";
    if (claimed.length > 0 && !claimed.includes(workspace)) return "other_workspace";
    if (bound === undefined && claimed.length !== 1) return "unscoped";
    return "in_workspace";
  }

  /**
   * One service write in one transaction: workspace scope, then the version, then `decide` (which may read more
   * state on this connection and must not await), then the write and its history row, and an optional binding.
   */
  serviceWriteSessionAccess(
    sessionId: string,
    workspace: string,
    expectedVersion: number,
    reason: string,
    decide: (before: SessionAccessRow | undefined) =>
      | { refuse: string; status?: 400 | 403 | 409 }
      | { access: Omit<SessionAccessRow, "version" | "updatedAt">; fence: boolean; bind?: string; unbind?: boolean },
    precheck?: () => { refuse: string; status?: 400 | 403 | 409 } | undefined,
  ):
    | { outcome: "written"; row: SessionAccessRow; fence: boolean }
    | { outcome: "scope"; scope: "missing" | "other_workspace" | "unscoped" }
    | { outcome: "conflict"; currentVersion: number }
    | { outcome: "refused"; refuse: string; status: 400 | 403 | 409 } {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const done = <T>(value: T): T => {
        this.db.exec("ROLLBACK");
        return value;
      };
      const scope = this.serviceScope(sessionId, workspace);
      if (scope === "missing") return done({ outcome: "scope", scope });
      if (scope !== "in_workspace") return done({ outcome: "scope", scope });
      const early = precheck?.();
      if (early) return done({ outcome: "refused", refuse: early.refuse, status: early.status ?? 409 });
      const before = this.sessionAccess(sessionId);
      const currentVersion = before?.version ?? 0;
      if (expectedVersion !== currentVersion) return done({ outcome: "conflict", currentVersion });
      const decision = decide(before);
      if ("refuse" in decision) return done({ outcome: "refused", refuse: decision.refuse, status: decision.status ?? 403 });
      const row = this.writeSessionAccess(decision.access, currentVersion + 1, before, reason);
      if (decision.bind !== undefined && this.directoryReady && this.sessionWorkspace(sessionId) === undefined) {
        this.db.prepare("INSERT INTO session_directory_workspace (session_id, workspace_id) VALUES (?, ?)").run(sessionId, decision.bind);
      }
      if (decision.unbind) this.unplaced = { through: 0, ids: [] };
      if (decision.unbind) this.db.prepare("DELETE FROM session_directory_workspace WHERE session_id = ? AND workspace_id = ?").run(sessionId, workspace);
      this.db.exec("COMMIT");
      return { outcome: "written", row, fence: decision.fence };
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  /**
   * An erase tombstone for an id relaygate does not have (docs/design/session-access-erase.md). With the session
   * present nothing is written and its scope is returned instead.
   */
  tombstoneSession(sessionId: string, workspace: string, expectedVersion: number, reason: string):
    | { outcome: "written"; version: number }
    | { outcome: "exists"; scope: "in_workspace" | "other_workspace" | "unscoped" }
    | { outcome: "conflict"; currentVersion: number } {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const scope = this.serviceScope(sessionId, workspace);
      if (scope !== "missing") {
        this.db.exec("ROLLBACK");
        return { outcome: "exists", scope };
      }
      const current = this.sessionTombstones(sessionId).find((t) => t.workspaceId === workspace)?.version ?? 0;
      if (expectedVersion !== current) {
        this.db.exec("ROLLBACK");
        return { outcome: "conflict", currentVersion: current };
      }
      const actor = this.ensureServiceAgent(SERVICE_RECOVERY, SERVICE_RECOVERY_GID);
      const version = current + 1;
      const at = now();
      this.db
        .prepare(
          `INSERT INTO session_access_tombstones (session_id, workspace_id, version, created_by, created_at) VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(session_id, workspace_id) DO UPDATE SET version = excluded.version`,
        )
        .run(sessionId, workspace, version, actor.id, at);
      this.db
        .prepare("INSERT INTO session_access_audit (at, session_id, actor_id, version, before_json, after_json, reason) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .run(at, sessionId, actor.id, version, current === 0 ? null : JSON.stringify({ tombstone: true, workspaceId: workspace, version: current }), JSON.stringify({ tombstone: true, workspaceId: workspace, version }), reason);
      this.db.exec("COMMIT");
      return { outcome: "written", version };
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  /**
   * A session's access history. With `workspace`, another workspace's erase tombstone rows are left out in the query
   * itself, so a page is never short because of them.
   */
  sessionAccessAudit(id: string, after: number, limit: number, workspace?: string): Array<Record<string, unknown>> {
    const scoped = workspace === undefined ? "" :
      " AND (json_extract(h.after_json, '$.tombstone') IS NULL OR json_extract(h.after_json, '$.workspaceId') = ?)";
    return this.db
      .prepare(
        `SELECT h.seq, h.at, h.session_id, h.actor_id, a.name AS actor_name, h.version,
                h.before_json, h.after_json, h.reason
           FROM session_access_audit h JOIN agents a ON a.id = h.actor_id
          WHERE h.session_id = ? AND h.seq > ?${scoped} ORDER BY h.seq ASC LIMIT ?`,
      )
      .all(...(workspace === undefined ? [id, after, limit] : [id, after, workspace, limit]))
      .map((row) => {
        const { before_json, after_json, ...rest } = row;
        return {
          ...rest,
          before: before_json === null ? null : JSON.parse(String(before_json)),
          after: JSON.parse(String(after_json)),
        };
      }) as Array<Record<string, unknown>>;
  }

  /**
   * Claims every id for `owner` in one transaction, or none: if any is already owned by someone else, nothing is
   * written and the ids that were taken are returned. A held session is taken too, unless `userId` is the uploader it
   * is held for, or the caller is shown to own it (`own`: the claim check's answer, or adoption placing it).
   *
   * `workspace` is where the upload lands. With `scoped` the claim counts only there (see claimedWorkspaces); a row
   * that is already held to some workspaces gets this one added either way, and one that counts everywhere keeps that.
   *
   * `start` opens the question whether a session is new (src/session-starts.ts), in the same transaction, for each id
   * neither relaygate nor Sessions had.
   */
  claimSessions(
    ids: string[],
    owner: string,
    gid: number,
    by: { userId?: string; own?: ReadonlySet<string>; workspace?: string; scoped?: boolean; start?: { orgId: string; workspaceId: string; userId: string } } = {},
  ): { claimed: boolean; taken: string[] } {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const taken = ids.filter((id) => {
        const row = this.session(id);
        if (row && row.owner !== owner) return true;
        if (by.own?.has(id)) return false;
        // An owned session can still be held in a workspace its row doesn't count in.
        if (row && this.claimedWorkspaces(id).length === 0) return false;
        const held = this.heldSession(id, by.scoped ? by.workspace : undefined);
        return held !== undefined && (held.several || held.userId === null || held.userId !== by.userId);
      });
      if (taken.length > 0) {
        this.db.exec("ROLLBACK");
        return { claimed: false, taken };
      }
      const insert = this.db.prepare("INSERT INTO sessions (id, owner, gid, created_at) VALUES (?, ?, ?, ?)");
      const scope = this.db.prepare("INSERT OR IGNORE INTO session_claims (session_id, workspace_id) VALUES (?, ?)");
      const release = this.db.prepare("DELETE FROM held_sessions WHERE session_id = ?1 AND (?2 IS NULL OR workspace_id = ?2)");
      for (const id of ids) {
        const existed = this.session(id) !== undefined;
        if (!existed) {
          insert.run(id, owner, gid, now());
          this.markTombstoned(id, gid);
          if (by.start && by.scoped && by.workspace === by.start.workspaceId && !by.own?.has(id) && !this.heldSession(id, undefined)) {
            this.db.prepare("INSERT INTO session_starts (session_id, org_id, workspace_id, user_id, claimed_at, state) VALUES (?, ?, ?, ?, ?, 'waiting')")
              .run(id, by.start.orgId, by.start.workspaceId, by.start.userId, Date.now());
          }
        }
        if (by.workspace !== undefined && (existed ? this.claimedWorkspaces(id).length > 0 : by.scoped)) scope.run(id, by.workspace);
        release.run(id, by.workspace ?? null);
      }
      this.db.exec("COMMIT");
      return { claimed: true, taken: [] };
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  /**
   * Records the first workspace claim of a session `owner` already owns and that has none (claimed with the check off),
   * or says why not. Its owner and access stay as they are, but the row stops counting everywhere: from now on it
   * counts only in `workspace`. Any sign of another workspace refuses. `commit: false` only answers.
   */
  recordFirstClaim(id: string, owner: string, workspace: string, commit: boolean): "recorded" | "owner_differs" | "already_claimed" | "other_workspace" | "several_uploaders" {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const refusal = this.session(id)?.owner !== owner ? "owner_differs" as const
        : this.claimedWorkspaces(id).length > 0 ? "already_claimed" as const
        : this.seenInOtherWorkspace(id, workspace) ? "other_workspace" as const
        : this.heldSession(id, workspace)?.several ? "several_uploaders" as const : undefined;
      if (!refusal && commit) this.db.prepare("INSERT INTO session_claims (session_id, workspace_id) VALUES (?, ?)").run(id, workspace);
      this.db.exec(!refusal && commit ? "COMMIT" : "ROLLBACK");
      return refusal ?? "recorded";
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  /** Whether relaygate has bound, listed or received this session id in a workspace other than this one. */
  private seenInOtherWorkspace(id: string, workspace: string): boolean {
    const bound = this.sessionWorkspace(id);
    if (bound !== undefined && bound !== workspace) return true;
    return this.db.prepare(
      `SELECT 1 FROM held_sessions WHERE session_id = ?1 AND workspace_id <> ?2
       UNION ALL SELECT 1 FROM session_sightings WHERE session_id = ?1 AND workspace_id <> ?2
       UNION ALL SELECT 1 FROM session_sources WHERE session_id = ?1 AND workspace_id <> ?2 LIMIT 1`,
    ).get(id, workspace) !== undefined;
  }

  /** Where unclaimed sessions were uploaded. Never evidence of ownership, unlike session_sources. */
  noteSessionWorkspace(workspace: string, ids: string[]): void {
    const insert = this.db.prepare("INSERT OR IGNORE INTO session_sightings (session_id, workspace_id) VALUES (?, ?)");
    for (const id of ids) insert.run(id, workspace);
  }

  /** The relaygate agent standing for a relay-control user (`ctl:<userId>`), created on first sight. */
  ensureControlAgent(userId: string, gid: number): Agent {
    const name = `ctl:${userId}`;
    const existing = this.agentByName(name);
    if (existing) {
      // Only an agent relaygate itself created for this Control user stands for it; a registered agent never does.
      if (existing.keyId !== "control") throw new Error(`agent ${name} exists and is not a Control identity`);
      if (existing.gid !== gid) {
        this.db.prepare("UPDATE agents SET gid = ? WHERE id = ?").run(gid, existing.id);
        existing.gid = gid;
      }
      return existing;
    }
    return this.createAgent(name, gid, "control", undefined);
  }

  /** Whether a first claim is a session that just started, and the event that says so (src/session-starts.ts). */
  sessionStart(id: string): SessionStart | undefined {
    const row = this.db.prepare("SELECT * FROM session_starts WHERE session_id = ?").get(id);
    return row ? toSessionStart(row) : undefined;
  }

  noteSessionStart(id: string, seen: { harness: string | null; started: boolean; content: boolean }): void {
    this.db.prepare("UPDATE session_starts SET harness = ?, started = ?, content = ? WHERE session_id = ? AND state = 'waiting'")
      .run(seen.harness, Number(seen.started), Number(seen.content), id);
  }

  /** The event's id and bytes are fixed here, before the first send, so every retry is the same event. */
  queueSessionStart(id: string, eventId: string, body: string, at: number): void {
    this.db.prepare("UPDATE session_starts SET state = 'queued', event_id = ?, body = ?, next_attempt_at = ? WHERE session_id = ? AND state = 'waiting'").run(eventId, body, at, id);
  }

  /** The organization dueSessionStarts served last. */
  private lastStartOrg = "";

  /**
   * Due starts, each organization's oldest first and the organizations in turn, going on after the one served last:
   * neither a long queue nor many busy organizations keep another waiting for more than one round.
   */
  dueSessionStarts(at: number, limit: number): SessionStart[] {
    // Named, because SQLite would otherwise pick the index by state and go through the whole queue.
    const next = this.db.prepare("SELECT org_id FROM session_starts INDEXED BY session_starts_queued_by_org WHERE state = 'queued' AND org_id > ? ORDER BY org_id LIMIT 1");
    const due = this.db.prepare("SELECT * FROM session_starts INDEXED BY session_starts_queued_by_org WHERE state = 'queued' AND org_id = ? AND next_attempt_at <= ? ORDER BY next_attempt_at LIMIT ?");
    const queues: SessionStart[][] = [];
    const last = this.lastStartOrg;
    let org = last;
    for (let wrapped = false; queues.length < limit;) {
      const row = next.get(org);
      if (row && !(wrapped && String(row.org_id) > last)) {
        org = String(row.org_id);
        const starts = due.all(org, at, limit).map(toSessionStart);
        if (starts.length > 0) queues.push(starts);
      } else if (wrapped || last === "") break;
      else {
        wrapped = true;
        org = "";
      }
    }
    const taken: SessionStart[] = [];
    for (let turn = 0; taken.length < limit && queues.some((queue) => queue.length > turn); turn++) {
      taken.push(...queues.flatMap((queue) => queue.slice(turn, turn + 1)).slice(0, limit - taken.length));
    }
    this.lastStartOrg = taken.at(-1)?.orgId ?? last;
    return taken;
  }

  retrySessionStart(id: string, at: number): void {
    this.db.prepare("UPDATE session_starts SET attempts = attempts + 1, next_attempt_at = ? WHERE session_id = ? AND state = 'queued'").run(at, id);
  }

  endSessionStart(id: string, state: "sent" | "refused", reason: string, at: number): void {
    this.db.prepare("UPDATE session_starts SET state = ?, reason = ?, ended_at = ? WHERE session_id = ? AND state IN ('waiting', 'queued')").run(state, reason, at, id);
  }

  /** Ends questions nothing answered in time, and forgets answered ones: a session is claimed first only once. */
  expireSessionStarts(claimedBefore: number, endedBefore: number, at: number): void {
    this.db.prepare("UPDATE session_starts SET state = 'refused', reason = 'no_evidence', ended_at = ? WHERE state = 'waiting' AND claimed_at < ?").run(at, claimedBefore);
    this.db.prepare("DELETE FROM session_starts WHERE state IN ('sent', 'refused') AND ended_at < ?").run(endedBefore);
  }

  putControlReadToken(row: { hash: string; refreshHash: string | null; sessionId: string | null; userId: string; orgId: string; workspaceId: string | null; role: string | null; email: string | null; readerKind: string | null; expiresAt: number }): void {
    // A refresh rotates the access token for this read session. Forget the predecessor locally at the same time.
    if (row.sessionId) this.db.prepare("DELETE FROM control_read_tokens WHERE session_id = ? AND hash <> ?").run(row.sessionId, row.hash);
    this.db
      .prepare(
        `INSERT INTO control_read_tokens (hash, refresh_hash, session_id, user_id, org_id, workspace_id, role, email, reader_kind, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(hash) DO UPDATE SET refresh_hash = excluded.refresh_hash, session_id = excluded.session_id, user_id = excluded.user_id, org_id = excluded.org_id, workspace_id = excluded.workspace_id, role = excluded.role, email = excluded.email, reader_kind = excluded.reader_kind, expires_at = excluded.expires_at`,
      )
      .run(row.hash, row.refreshHash, row.sessionId, row.userId, row.orgId, row.workspaceId, row.role, row.email, row.readerKind, row.expiresAt);
  }

  revokeControlReadToken(token: string): number {
    const hash = sha256(token);
    return Number(this.db.prepare("DELETE FROM control_read_tokens WHERE hash = ? OR refresh_hash = ?").run(hash, hash).changes);
  }

  revokeControlReadSessions(filter: { orgId: string; sessionId?: string; userId?: string; workspaceId?: string }): number {
    const clauses = ["org_id = ?"];
    const params: string[] = [filter.orgId];
    if (filter.sessionId) {
      clauses.push("session_id = ?");
      params.push(filter.sessionId);
    }
    if (filter.userId) {
      clauses.push("user_id = ?");
      params.push(filter.userId);
    }
    if (filter.workspaceId) {
      clauses.push("workspace_id = ?");
      params.push(filter.workspaceId);
    }
    return Number(this.db.prepare(`DELETE FROM control_read_tokens WHERE ${clauses.join(" AND ")}`).run(...params).changes);
  }

  /** A Control user's email, as relay-control last reported it (introspection, or a mint that carried it). */
  rememberControlEmail(userId: string, email: string): void {
    this.db
      .prepare("INSERT INTO control_users (user_id, email, updated_at) VALUES (?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET email = excluded.email, updated_at = excluded.updated_at")
      .run(userId, email, now());
  }

  controlEmail(userId: string): string | undefined {
    const row = this.db.prepare("SELECT email FROM control_users WHERE user_id = ?").get(userId);
    return row ? String(row.email) : undefined;
  }

  /**
   * A Control user's org role, as relay-control last reported it (introspection, or a mint that carried it), between
   * `askedAt` and `answeredAt`. An answer from before the stored one was asked for is dropped. When the two overlap,
   * nothing says which role is the later one, so the lower is kept until the next report.
   */
  rememberControlRole(userId: string, orgId: string, role: string, askedAt: number, answeredAt = askedAt): void {
    const last = this.db.prepare("SELECT role, reported_at, answered_at FROM control_roles WHERE user_id = ? AND org_id = ?").get(userId, orgId);
    if (last) {
      const lastAsked = Number(last.reported_at);
      const lastAnswered = Number(last.answered_at ?? lastAsked);
      if (answeredAt < lastAsked) return;
      if (askedAt < lastAnswered) {
        if (ROLES_UP.indexOf(String(last.role)) < ROLES_UP.indexOf(role)) role = String(last.role);
        askedAt = Math.max(askedAt, lastAsked);
        answeredAt = Math.max(answeredAt, lastAnswered);
      }
    }
    this.db
      .prepare("INSERT INTO control_roles (user_id, org_id, role, reported_at, answered_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(user_id, org_id) DO UPDATE SET role = excluded.role, reported_at = excluded.reported_at, answered_at = excluded.answered_at")
      .run(userId, orgId, role, askedAt, answeredAt);
  }

  controlRole(userId: string, orgId: string): string | undefined {
    const row = this.db.prepare("SELECT role FROM control_roles WHERE user_id = ? AND org_id = ?").get(userId, orgId);
    return row ? String(row.role) : undefined;
  }

  /** What a launched or hosted agent was enrolled by (JSON), for the recheck at /v1/token/refresh. */
  putControlEnrolment(agentId: string, identity: string): void {
    this.db.prepare("INSERT INTO control_enrolments (agent_id, identity) VALUES (?, ?) ON CONFLICT(agent_id) DO UPDATE SET identity = excluded.identity").run(agentId, identity);
  }

  deleteControlEnrolment(agentId: string): void {
    this.db.prepare("DELETE FROM control_enrolments WHERE agent_id = ?").run(agentId);
  }

  controlEnrolment(agentId: string): string | undefined {
    const row = this.db.prepare("SELECT identity FROM control_enrolments WHERE agent_id = ?").get(agentId);
    return row ? String(row.identity) : undefined;
  }

  controlReadToken(hash: string, now: number): { userId: string; orgId: string; workspaceId: string | null; role: "owner" | "admin" | "member" | "guest" | null; email: string | null; readerKind: string | null; expiresAt: number } | undefined {
    const row = this.db.prepare("SELECT user_id, org_id, workspace_id, role, email, reader_kind, expires_at FROM control_read_tokens WHERE hash = ? AND expires_at > ?").get(hash, now);
    return row
      ? {
          userId: String(row.user_id),
          orgId: String(row.org_id),
          workspaceId: row.workspace_id === null ? null : String(row.workspace_id),
          role: row.role === null ? null : (String(row.role) as "owner"),
          email: row.email === null ? null : String(row.email),
          readerKind: row.reader_kind === null || row.reader_kind === undefined ? null : String(row.reader_kind),
          expiresAt: Number(row.expires_at),
        }
      : undefined;
  }

  /** Distinct people (and their org) holding a minted read token that has not expired. */
  liveControlReadPeople(now: number): Array<{ userId: string; orgId: string }> {
    return this.db
      .prepare("SELECT DISTINCT user_id, org_id FROM control_read_tokens WHERE expires_at > ? ORDER BY user_id, org_id")
      .all(now)
      .map((row) => ({ userId: String(row.user_id), orgId: String(row.org_id) }));
  }

  pruneControlReadTokens(now: number): void {
    this.db.prepare("DELETE FROM control_read_tokens WHERE expires_at <= ?").run(now);
  }

  upstreamAgent(agentId: string): { upstreamId: string; tokenSealed: string } | undefined {
    const row = this.db.prepare("SELECT upstream_id, token_sealed FROM upstream_agents WHERE agent_id = ?").get(agentId);
    return row ? { upstreamId: String(row.upstream_id), tokenSealed: String(row.token_sealed) } : undefined;
  }

  putUpstreamAgent(agentId: string, upstreamId: string, tokenSealed: string): void {
    this.db
      .prepare(
        `INSERT INTO upstream_agents (agent_id, upstream_id, token_sealed, updated_at) VALUES (?, ?, ?, ?)
         ON CONFLICT(agent_id) DO UPDATE SET upstream_id = excluded.upstream_id, token_sealed = excluded.token_sealed, updated_at = excluded.updated_at`,
      )
      .run(agentId, upstreamId, tokenSealed, now());
  }

  /**
   * Issues an rgn_ node token bound to the rg_ token that asked for it, and prunes: rows bound to the agent's
   * revoked rg_ tokens go, and only the newest few per rg_ token are kept (a token is used once, to open a socket).
   */
  issueNodeToken(row: NodeTokenRow): string {
    const token = `rgn_${randomBytes(32).toString("base64url")}`;
    this.db
      .prepare("INSERT INTO node_tokens (hash, agent_id, agent_token_hash, node_id, upstream_sealed, created_at) VALUES (?, ?, ?, ?, ?, ?)")
      .run(sha256(token), row.agentId, row.agentTokenHash, row.nodeId, row.upstreamSealed, now());
    this.db
      .prepare("DELETE FROM node_tokens WHERE agent_id = ? AND agent_token_hash IN (SELECT hash FROM tokens WHERE agent_id = ? AND revoked = 1)")
      .run(row.agentId, row.agentId);
    this.db
      .prepare(
        `DELETE FROM node_tokens WHERE agent_token_hash = ? AND rowid NOT IN
           (SELECT rowid FROM node_tokens WHERE agent_token_hash = ? ORDER BY rowid DESC LIMIT ${NODE_TOKENS_KEPT})`,
      )
      .run(row.agentTokenHash, row.agentTokenHash);
    return token;
  }

  nodeToken(token: string): NodeTokenRow | undefined {
    const row = this.db
      .prepare("SELECT agent_id, agent_token_hash, node_id, upstream_sealed FROM node_tokens WHERE hash = ?")
      .get(sha256(token));
    return row
      ? { agentId: String(row.agent_id), agentTokenHash: String(row.agent_token_hash), nodeId: String(row.node_id), upstreamSealed: String(row.upstream_sealed) }
      : undefined;
  }

  stream(id: string): StreamRow | undefined {
    const row = this.db.prepare("SELECT id, owner, gid, mode, classify, acl FROM streams WHERE id = ?").get(id);
    if (!row) return undefined;
    return {
      id: String(row.id),
      owner: String(row.owner),
      gid: Number(row.gid),
      mode: String(row.mode),
      classify: Number(row.classify) === 1,
      acl: JSON.parse(String(row.acl)) as AclEntry[],
    };
  }

  putStream(s: StreamRow): void {
    this.db
      .prepare(
        `INSERT INTO streams (id, owner, gid, mode, classify, acl, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET gid = excluded.gid, mode = excluded.mode, classify = excluded.classify, acl = excluded.acl, updated_at = excluded.updated_at`,
      )
      .run(s.id, s.owner, s.gid, s.mode, s.classify ? 1 : 0, JSON.stringify(s.acl), now());
  }

  /** Version of the policy in force, recorded on every audit row (set by the app). */
  policyVersion: () => string | null = () => null;

  /** Audit retention and coalescing (docs/contract.md, "Audit"). Off until `configureAudit` is called. */
  private auditOpts: Required<AuditOptions> = { coalesceSeconds: 0, retentionDays: 0, maxRows: 0 };
  /** Open coalescing windows: key -> the row absorbing repeats, and when its window closes (epoch ms). */
  private coalescing = new Map<string, { seq: number; until: number }>();
  /** Audit writes that failed (a full disk, a locked database) since start. The decision itself was still enforced. */
  auditWriteFailures = 0;
  private lastAuditFailureLog = 0;

  configureAudit(opts: AuditOptions): void {
    this.auditOpts = { ...this.auditOpts, ...opts };
    this.coalescing.clear();
  }

  /**
   * Records a decision. Never throws: an audit write that fails (for example, a full volume) is counted and logged,
   * and the request carries on with the decision already made. Allowed reads repeated by the same agent on the same
   * resource for the same reason within `coalesceSeconds` add to one row (`count`, `last_at`) instead of a row per poll.
   */
  audit(e: AuditEntry): void {
    try {
      const at = this.clock();
      const policyVersion = e.policyVersion ?? this.policyVersion();
      const window = this.auditOpts.coalesceSeconds * 1000;
      const key =
        window > 0 && e.op === "r" && e.decision === "allow"
          ? JSON.stringify([e.agentId, e.action, e.resourceKind, e.resourceId, e.stage, e.reason, policyVersion])
          : undefined;
      if (key) {
        const open = this.coalescing.get(key);
        if (open && at < open.until) {
          const r = this.db.prepare("UPDATE audit SET count = count + 1, last_at = ? WHERE seq = ?").run(iso(at), open.seq);
          if (Number(r.changes) > 0) return;
        }
      }
      const r = this.db
        .prepare(
          "INSERT INTO audit (at, agent_id, action, op, resource_kind, resource_id, decision, stage, reason, policy_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .run(iso(at), e.agentId, e.action, e.op, e.resourceKind, e.resourceId, e.decision, e.stage, e.reason, policyVersion);
      if (key) {
        if (this.coalescing.size >= COALESCE_KEYS_MAX) this.dropClosedWindows(at);
        this.coalescing.set(key, { seq: Number(r.lastInsertRowid), until: at + window });
      }
    } catch (err) {
      this.auditWriteFailures++;
      const at = Date.now();
      if (at - this.lastAuditFailureLog >= 60_000) {
        this.lastAuditFailureLog = at;
        console.error(JSON.stringify({ msg: "audit write failed", error: String((err as Error)?.message ?? err), failures: this.auditWriteFailures }));
      }
    }
  }

  private dropClosedWindows(at: number): void {
    for (const [k, v] of this.coalescing) if (v.until <= at) this.coalescing.delete(k);
    // Still full: every window is open. Start over rather than grow without bound; repeats then open new rows.
    if (this.coalescing.size >= COALESCE_KEYS_MAX) this.coalescing.clear();
  }

  /**
   * Deletes up to `batch` of the oldest audit rows that are past `retentionDays` or beyond the newest `maxRows`
   * (by seq). Returns how many were deleted; call again while it returns `batch`. The immutable session access
   * history (session_access_audit) is never pruned.
   */
  pruneAudit(batch = 1000): number {
    const { retentionDays, maxRows } = this.auditOpts;
    // Two scalar subqueries, so each is a primary-key endpoint lookup (one MIN, MAX pair would scan the table).
    const bounds = this.db.prepare("SELECT (SELECT MIN(seq) FROM audit) AS lo, (SELECT MAX(seq) FROM audit) AS hi").get() as { lo: number | null; hi: number | null };
    if (bounds.lo === null || bounds.hi === null) return 0;
    // Rows beyond the cap: everything below capBelow, whatever its age.
    const capBelow = maxRows > 0 ? Number(bounds.hi) - maxRows + 1 : 0;
    // Expired rows: rows are appended in time order, so the first row inside the retention window is found by
    // bisecting seq (primary-key lookups) rather than scanning the backlog. A row whose `at` went backwards (a host
    // clock reset) could mislead the bisection, so the delete also checks each row's own `at` against the cutoff.
    let ageBelow = 0;
    let cutoff = "";
    if (retentionDays > 0) {
      cutoff = iso(this.clock() - retentionDays * 86_400_000);
      const atOrAfter = this.db.prepare("SELECT seq, at FROM audit WHERE seq >= ? ORDER BY seq LIMIT 1");
      let lo = Number(bounds.lo);
      let hi = Number(bounds.hi) + 1;
      while (lo < hi) {
        const mid = Math.floor((lo + hi) / 2);
        const row = atOrAfter.get(mid) as { seq: number; at: string } | undefined;
        if (row && row.at < cutoff) lo = Number(row.seq) + 1;
        else hi = mid;
      }
      ageBelow = lo;
    }
    const below = Math.max(capBelow, ageBelow);
    if (below <= Number(bounds.lo)) return 0;
    const r = this.db
      .prepare("DELETE FROM audit WHERE seq IN (SELECT seq FROM audit WHERE seq < ? AND (seq < ? OR at < ?) ORDER BY seq LIMIT ?)")
      .run(below, capBelow, cutoff, batch);
    return Number(r.changes);
  }

  /** Audit rows after `after` (a seq), oldest first, with the agent's name. Never contains message content. */
  auditSince(after: number, limit: number, agentName?: string): Array<Record<string, unknown>> {
    const where = agentName ? "AND g.name = ?" : "";
    const params: Array<string | number> = [after, ...(agentName ? [agentName] : []), limit];
    return this.db
      .prepare(`SELECT a.*, g.name AS agent_name FROM audit a LEFT JOIN agents g ON g.id = a.agent_id WHERE a.seq > ? ${where} ORDER BY a.seq ASC LIMIT ?`)
      .all(...params) as Array<Record<string, unknown>>;
  }

  recentAudit(limit = 100): Array<Record<string, unknown>> {
    return this.db.prepare("SELECT * FROM audit ORDER BY seq DESC LIMIT ?").all(limit) as Array<Record<string, unknown>>;
  }

  close(): void {
    this.db.close();
  }

  /**
   * Store one workspace directory snapshot. A lower version is refused. The
   * same version is stored only when its membership bytes match. A gid allocated
   * for a group is never reused, including after the group is retired.
   */
  applyDirectory(snapshot: DirectorySnapshot): DirectoryApplyResult {
    const invalid = invalidDirectory(snapshot);
    if (invalid) return { outcome: "invalid", message: invalid };
    if (!this.directoryReady) return { outcome: "invalid", message: "directory storage is not available" };
    const body = canonicalDirectory(snapshot);
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const current = this.db.prepare("SELECT version, body FROM directory_workspaces WHERE workspace_id = ?").get(snapshot.workspaceId) as { version: number; body: string } | undefined;
      if (current && snapshot.directoryVersion < Number(current.version)) {
        this.db.exec("ROLLBACK");
        return { outcome: "stale", directoryVersion: Number(current.version) };
      }
      if (current && snapshot.directoryVersion === Number(current.version)) {
        // A retry at the same version does not refresh valid_until. Extending the lease takes a new version.
        this.db.exec("ROLLBACK");
        return current.body === body ? { outcome: "unchanged" } : { outcome: "stale", directoryVersion: Number(current.version) };
      }
      const seen = new Set<string>();
      const reservation: { gids?: Set<number> } = {};
      for (const group of snapshot.groups) {
        seen.add(group.groupId);
        const row = this.db.prepare("SELECT gid FROM directory_group_gids WHERE workspace_id = ? AND group_id = ?").get(snapshot.workspaceId, group.groupId) as { gid: number } | undefined;
        const active = group.state === "active" ? 1 : 0;
        if (!row) {
          const gid = this.allocDirectoryGid(reservation);
          this.db.prepare("INSERT INTO directory_group_gids (workspace_id, group_id, gid, active) VALUES (?, ?, ?, ?)").run(snapshot.workspaceId, group.groupId, gid, active);
        } else {
          this.db.prepare("UPDATE directory_group_gids SET active = ? WHERE workspace_id = ? AND group_id = ?").run(active, snapshot.workspaceId, group.groupId);
        }
      }
      const stored = this.db.prepare("SELECT group_id FROM directory_group_gids WHERE workspace_id = ?").all(snapshot.workspaceId) as Array<{ group_id: string }>;
      for (const row of stored) {
        if (!seen.has(row.group_id)) {
          this.db.prepare("UPDATE directory_group_gids SET active = 0 WHERE workspace_id = ? AND group_id = ?").run(snapshot.workspaceId, row.group_id);
        }
      }
      this.db.prepare("DELETE FROM directory_members WHERE workspace_id = ?").run(snapshot.workspaceId);
      const insertMember = this.db.prepare("INSERT INTO directory_members (workspace_id, user_id, group_id) VALUES (?, ?, ?)");
      for (const member of snapshot.members) {
        for (const ref of member.groupRefs) {
          const group = snapshot.groups.find((item) => item.groupId === ref);
          if (group?.state !== "active") continue;
          insertMember.run(snapshot.workspaceId, member.userId, ref);
        }
      }
      this.db.prepare(
        `INSERT INTO directory_workspaces (workspace_id, version, body, valid_until) VALUES (?, ?, ?, ?)
         ON CONFLICT(workspace_id) DO UPDATE SET version = excluded.version, body = excluded.body, valid_until = excluded.valid_until`,
      ).run(snapshot.workspaceId, snapshot.directoryVersion, body, directoryLeaseEnd(snapshot));
      this.db.exec("COMMIT");
      return { outcome: "applied" };
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  /**
   * The next directory gid at or above the floor. Called inside applyDirectory's
   * transaction. The persisted-gid scan runs on the first new group in that
   * transaction and is reused for the rest; each gid issued here is added to
   * the same set. No new group means no scan. A gid already stored for a
   * directory group, an agent, a session, a stream, or an ACL entry is left
   * for that identity.
   */
  private allocDirectoryGid(reservation: { gids?: Set<number> }): number {
    const row = this.db.prepare("SELECT next_gid FROM directory_gid_seq WHERE id = 1").get() as { next_gid: number } | undefined;
    let gid = row ? Number(row.next_gid) : DIRECTORY_GID_FLOOR;
    if (!Number.isInteger(gid) || gid < DIRECTORY_GID_FLOOR) gid = DIRECTORY_GID_FLOOR;
    if (!reservation.gids) reservation.gids = this.persistedGidsAtOrAbove(DIRECTORY_GID_FLOOR);
    while (reservation.gids.has(gid)) gid++;
    reservation.gids.add(gid);
    this.db.prepare(
      `INSERT INTO directory_gid_seq (id, next_gid) VALUES (1, ?)
       ON CONFLICT(id) DO UPDATE SET next_gid = excluded.next_gid`,
    ).run(gid + 1);
    return gid;
  }

  /** Principal and resource gids that directory allocation must not reuse. */
  private persistedGidsAtOrAbove(floor: number): Set<number> {
    const reserved = new Set<number>();
    const take = (value: unknown) => {
      const gid = typeof value === "number" ? value : Number(value);
      if (Number.isInteger(gid) && gid >= floor) reserved.add(gid);
    };
    for (const [table, column] of [
      ["directory_group_gids", "gid"],
      ["agents", "gid"],
      ["sessions", "gid"],
      ["session_access", "gid"],
      ["streams", "gid"],
    ] as const) {
      const rows = this.db.prepare(`SELECT ${column} AS gid FROM ${table} WHERE ${column} >= ?`).all(floor) as Array<{ gid: number }>;
      for (const row of rows) take(row.gid);
    }
    for (const [table, column] of [
      ["agents", "groups"],
      ["session_access", "acl"],
      ["streams", "acl"],
    ] as const) {
      const rows = this.db.prepare(`SELECT ${column} AS body FROM ${table} WHERE ${column} IS NOT NULL`).all() as Array<{ body: string }>;
      for (const row of rows) {
        for (const gid of persistedGidValues(row.body)) take(gid);
      }
    }
    return reserved;
  }

  /**
   * Active directory gids whose workspace lease is still open. A person and an
   * agent for that person both use this, so both lose a gid when the lease ends.
   */
  directoryGidsForUser(userId: string, now = Date.now()): number[] {
    if (!this.directoryReady) return [];
    const rows = this.db.prepare(
      `SELECT g.gid FROM directory_members m
         JOIN directory_group_gids g ON g.workspace_id = m.workspace_id AND g.group_id = m.group_id
         JOIN directory_workspaces w ON w.workspace_id = m.workspace_id
        WHERE m.user_id = ? AND g.active = 1 AND w.valid_until > ?
        ORDER BY g.gid`,
    ).all(userId, now) as Array<{ gid: number }>;
    return rows.map((row) => Number(row.gid));
  }

  /** Every active member of a live workspace directory, read once for a whole page of sessions. */
  directoryMemberIds(workspaceId: string, now = Date.now()): Set<string> {
    if (!this.directoryReady) return new Set();
    const row = this.db.prepare("SELECT body FROM directory_workspaces WHERE workspace_id = ? AND valid_until > ?").get(workspaceId, now) as { body: string } | undefined;
    const members = row ? (JSON.parse(row.body) as { members: Array<{ userId: string; state: string }> }).members : [];
    return new Set(members.filter((m) => m.state === "active").map((m) => m.userId));
  }

  /** Live workspace membership, including people with no directory group grants. */
  directoryHasMember(workspaceId: string, userId: string, now = Date.now()): boolean {
    if (!this.directoryReady) return false;
    const row = this.db.prepare(
      "SELECT body FROM directory_workspaces WHERE workspace_id = ? AND valid_until > ?",
    ).get(workspaceId, now) as { body: string } | undefined;
    if (!row) return false;
    try {
      const snapshot = JSON.parse(row.body) as { members?: Array<{ userId?: string; state?: string }> };
      return Array.isArray(snapshot.members) &&
        snapshot.members.some((member) => member.userId === userId && member.state === "active");
    } catch { return false; }
  }

  /** Workspace committed with a successful directory ACL write for this relaygate session. */
  sessionWorkspace(sessionId: string): string | undefined {
    if (!this.directoryReady) return undefined;
    const row = this.db.prepare("SELECT workspace_id FROM session_directory_workspace WHERE session_id = ?").get(sessionId) as { workspace_id: string } | undefined;
    return row ? String(row.workspace_id) : undefined;
  }

  /** Workspace that owns this directory gid, including after the group is retired. */
  directoryGidWorkspace(gid: number): string | undefined {
    if (!this.directoryReady) return undefined;
    const row = this.db.prepare("SELECT workspace_id FROM directory_group_gids WHERE gid = ?").get(gid) as { workspace_id: string } | undefined;
    return row ? String(row.workspace_id) : undefined;
  }

  /**
   * Inside the write's transaction, before a first binding: the request's evidence still holds. A claim in another
   * workspace refuses any binding; a binding whose evidence was relaygate's own single claim needs that claim to be
   * the session's only one, as it was when the request read it.
   */
  private bindingRefusal(
    sessionId: string,
    directory: { workspaceId: string; attested?: boolean | "claim" },
  ): { directory: "workspace" | "unbound" } | null {
    if (directory.attested !== true && directory.attested !== "claim") return { directory: "unbound" };
    const claimed = this.claimedWorkspaces(sessionId);
    if (claimed.length > 0 && !claimed.includes(directory.workspaceId)) return { directory: "workspace" };
    if (directory.attested === "claim" && (claimed.length !== 1 || claimed[0] !== directory.workspaceId)) return { directory: "unbound" };
    return null;
  }

  /**
   * Inside putSessionAccess's transaction. A metadata 200 is scoped existence;
   * the header repeats the verified token workspace. This inserts the binding
   * only after the directory version and lease checks pass, and only when this
   * request attested that scope (by a single checked claim or a scoped metadata read). A stale, expired, or unbound decision returns
   * before the insert, so a rollback leaves no row. A committed binding is the
   * workspace of this one relaygate session. A directory gid must belong to
   * that workspace. A retired gid may stay only when the session already had
   * that same perm. Reset may drop directory grants. It cannot add or change one.
   */
  private directoryAclAllowed(
    sessionId: string,
    acl: Array<{ gid: number; perm: string }>,
    previous: Array<{ gid: number; perm: string }>,
    directory: { workspaceId: string; expectedVersion: number; attested?: boolean | "claim" } | undefined,
    reset = false,
    nowMs = Date.now(),
  ): { directory: "stale" | "workspace" | "inactive" | "required" | "unbound" | "expired"; directoryVersion?: number } | null {
    if (!this.directoryReady) return null;
    const lookup = this.db.prepare("SELECT workspace_id, active FROM directory_group_gids WHERE gid = ?");
    const describe = (entries: Array<{ gid: number; perm: string }>) => entries.flatMap((entry) => {
      const row = lookup.get(entry.gid) as { workspace_id: string; active: number } | undefined;
      return row ? [{ gid: entry.gid, perm: entry.perm, workspaceId: String(row.workspace_id), active: Number(row.active) === 1 }] : [];
    });
    const next = describe(acl);
    const prior = describe(previous);
    const nextCounts = directoryGrantCounts(next);
    const priorCounts = directoryGrantCounts(prior);
    const increased = (entry: { gid: number; perm: string }) =>
      (nextCounts.get(`${entry.gid}:${entry.perm}`) ?? 0) > (priorCounts.get(`${entry.gid}:${entry.perm}`) ?? 0);
    // A write that keeps the same directory grants, such as a mode change, does not need a new directory revision.
    if (sameDirectoryGrants(nextCounts, priorCounts) && !directory) return null;
    if (next.length === 0 && prior.length === 0) {
      // No directory grant either side, such as making a session private or sharing it by name. An attested
      // workspace still binds the session, so it never counts in another workspace afterwards.
      if (!directory || reset) return null;
      const held = this.db.prepare("SELECT workspace_id FROM session_directory_workspace WHERE session_id = ?").get(sessionId) as { workspace_id: string } | undefined;
      if (held) return String(held.workspace_id) === directory.workspaceId ? null : { directory: "workspace" };
      const refusal = this.bindingRefusal(sessionId, directory);
      if (refusal) return refusal;
      this.db.prepare("INSERT INTO session_directory_workspace (session_id, workspace_id) VALUES (?, ?)").run(sessionId, directory.workspaceId);
      return null;
    }
    if (reset) {
      for (const entry of next) if (increased(entry)) return { directory: "inactive" };
      return null;
    }
    if (!directory) return { directory: "required" };
    for (const entry of next) {
      if (entry.workspaceId !== directory.workspaceId) return { directory: "workspace" };
      if (!entry.active && increased(entry)) return { directory: "inactive" };
    }
    // The ACL request does not choose the workspace. A single checked claim or a matching scoped read may.
    const bound = this.db.prepare("SELECT workspace_id FROM session_directory_workspace WHERE session_id = ?").get(sessionId) as { workspace_id: string } | undefined;
    if (bound && String(bound.workspace_id) !== directory.workspaceId) return { directory: "workspace" };
    if (!bound) {
      const refusal = this.bindingRefusal(sessionId, directory);
      if (refusal) return refusal;
    }
    const head = this.db.prepare("SELECT version, valid_until FROM directory_workspaces WHERE workspace_id = ?").get(directory.workspaceId) as { version: number; valid_until: number } | undefined;
    if (!head || Number(head.version) !== directory.expectedVersion) {
      return { directory: "stale", directoryVersion: head ? Number(head.version) : undefined };
    }
    // A new or changed grant needs a lease that is still open. Removing one does not.
    if (Number(head.valid_until) <= nowMs && next.some((entry) => increased(entry))) {
      return { directory: "expired", directoryVersion: Number(head.version) };
    }
    if (!bound) {
      this.db.prepare("INSERT INTO session_directory_workspace (session_id, workspace_id) VALUES (?, ?)").run(sessionId, directory.workspaceId);
    }
    return null;
  }

  /** True when this gid is an active workspace directory group. */
  directoryGidActive(gid: number): boolean {
    if (!this.directoryReady) return false;
    return this.db.prepare("SELECT 1 FROM directory_group_gids WHERE gid = ? AND active = 1").get(gid) !== undefined;
  }

  /** True when this gid was allocated for a directory group, including after that group was retired. */
  directoryGidKnown(gid: number): boolean {
    if (!this.directoryReady) return false;
    return this.db.prepare("SELECT 1 FROM directory_group_gids WHERE gid = ?").get(gid) !== undefined;
  }

  directoryView(workspaceId: string): { workspaceId: string; directoryVersion: number | null; groups: Array<{ groupId: string; gid: number; state: "active" | "tombstoned" }> } {
    if (!this.directoryReady) return { workspaceId, directoryVersion: null, groups: [] };
    const head = this.db.prepare("SELECT version FROM directory_workspaces WHERE workspace_id = ?").get(workspaceId) as { version: number } | undefined;
    const rows = this.db.prepare("SELECT group_id, gid, active FROM directory_group_gids WHERE workspace_id = ? ORDER BY group_id").all(workspaceId) as Array<{ group_id: string; gid: number; active: number }>;
    return {
      workspaceId,
      directoryVersion: head ? Number(head.version) : null,
      groups: rows.map((row) => ({ groupId: row.group_id, gid: Number(row.gid), state: Number(row.active) === 1 ? "active" : "tombstoned" })),
    };
  }
}


const now = () => new Date().toISOString();
const iso = (ms: number) => new Date(ms).toISOString();
/** Most coalescing windows held open at once; beyond it closed windows are dropped first. */
const COALESCE_KEYS_MAX = 10_000;

export interface AuditOptions {
  /** Repeated allowed reads within this many seconds add to one row. 0 records every read. */
  coalesceSeconds?: number;
  /** Rows older than this many days are pruned. 0 keeps them. */
  retentionDays?: number;
  /** At most about this many of the newest rows are kept (by seq). 0 is no cap. */
  maxRows?: number;
}
const NODE_TOKENS_KEPT = 5;

function toAgent(row: Record<string, unknown>): Agent {
  return {
    id: String(row.id),
    name: String(row.name),
    gid: Number(row.gid),
    keyId: String(row.key_id),
    recoveryHash: row.recovery_hash === null ? null : String(row.recovery_hash),
    guest: Number(row.guest) === 1,
    groups: row.groups === null || row.groups === undefined ? null : (JSON.parse(String(row.groups)) as number[]),
  };
}

function toSessionAccess(row: Record<string, unknown>): SessionAccessRow {
  return {
    sessionId: String(row.session_id),
    gid: Number(row.gid),
    mode: String(row.mode),
    acl: JSON.parse(String(row.acl)) as AclEntry[],
    users: JSON.parse(String(row.users)) as UserAclEntry[],
    label: row.label === null ? null : String(row.label),
    reset: Number(row.reset) === 1,
    private: Number(row.private) === 1,
    version: Number(row.version),
    updatedBy: String(row.updated_by),
    updatedAt: String(row.updated_at),
  };
}

/** Multiset of directory gid and perm. Equal counts in both directions are the same grant. */
function directoryGrantCounts(entries: Array<{ gid: number; perm: string }>): Map<string, number> {
  const counts = new Map<string, number>();
  for (const entry of entries) {
    const key = `${entry.gid}:${entry.perm}`;
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return counts;
}

function sameDirectoryGrants(next: Map<string, number>, prior: Map<string, number>): boolean {
  if (next.size !== prior.size) return false;
  for (const [key, count] of next) if (prior.get(key) !== count) return false;
  return true;
}

/** Numbers at or above the directory floor stored in an agent group list or an ACL. */
function persistedGidValues(body: string): number[] {
  const parsed = JSON.parse(body) as unknown;
  const found: number[] = [];
  const visit = (value: unknown) => {
    if (typeof value === "number") {
      if (Number.isInteger(value)) found.push(value);
      return;
    }
    if (Array.isArray(value)) {
      for (const item of value) visit(item);
      return;
    }
    if (value && typeof value === "object") {
      for (const item of Object.values(value as Record<string, unknown>)) visit(item);
    }
  };
  visit(parsed);
  return found;
}

function publicSessionAccess(row: SessionAccessRow): Record<string, unknown> {
  return { gid: row.gid, mode: row.mode, acl: row.acl, users: row.users, label: row.label, reset: row.reset, private: row.private, version: row.version };
}

/** Group and other digits clear, no ACL entry and no per-person grant: only the owner reads it. */
export interface SessionStart {
  sessionId: string;
  orgId: string;
  workspaceId: string;
  userId: string;
  claimedAt: number;
  state: "waiting" | "queued" | "sent" | "refused";
  harness: string | null;
  /** The session's own record gave a recent start. */
  started: boolean;
  /** A message or event with a recent time was seen, and none with an old one. */
  content: boolean;
  eventId: string | null;
  body: string | null;
  attempts: number;
  reason: string | null;
}

const toSessionStart = (row: Record<string, unknown>): SessionStart => ({
  sessionId: String(row.session_id), orgId: String(row.org_id), workspaceId: String(row.workspace_id), userId: String(row.user_id),
  claimedAt: Number(row.claimed_at), state: String(row.state) as SessionStart["state"], harness: row.harness === null ? null : String(row.harness),
  started: row.started === 1, content: row.content === 1, eventId: row.event_id === null ? null : String(row.event_id),
  body: row.body === null ? null : String(row.body), attempts: Number(row.attempts), reason: row.reason === null ? null : String(row.reason),
});

export function isPrivatePolicy(policy: { mode: string; acl: readonly unknown[]; users: readonly unknown[] }): boolean {
  return policy.mode[1] === "0" && policy.mode[2] === "0" && policy.acl.length === 0 && policy.users.length === 0;
}
