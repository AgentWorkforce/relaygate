/**
 * relaygate's own service principals for session access (docs/design/session-access-deny-only-writer.md and
 * session-access-defaults-writer.md). Their names, key id and gids are reserved; no decision consults the gids.
 */
export const SERVICE_KEY_ID = "service";
export const SERVICE_RECOVERY = "svc:session-recovery";
export const SERVICE_DEFAULTS = "svc:session-defaults";
/** The operator's access backfill (access-backfill.ts). It has no secret: only the admin token runs it. */
export const SERVICE_BACKFILL = "svc:session-backfill";
/** Below the directory range; policy validation refuses a group with either. */
export const SERVICE_RECOVERY_GID = 999_999;
export const SERVICE_DEFAULTS_GID = 999_998;
export const SERVICE_GIDS: readonly number[] = [SERVICE_DEFAULTS_GID, SERVICE_RECOVERY_GID];

const WRITER_SECRETS = [
  "RELAYGATE_SESSION_RECOVERY_SECRET", "RELAYGATE_SESSION_RECOVERY_SECRET_PREVIOUS",
  "RELAYGATE_SESSION_DEFAULTS_SECRET", "RELAYGATE_SESSION_DEFAULTS_SECRET_PREVIOUS",
];

/** Every other secret in the environment: all but the writers' own, or all but `name`. */
export function otherSecrets(env: Record<string, string | undefined>, name?: string): string[] {
  const named = (n: string) => (env[n] ?? "").trim();
  return [
    "SESSIONS_INTERNAL_SECRET", "RELAYGATE_ADMIN_TOKEN", "RELAYGATE_SECRET", "SESSIONS_TOKEN",
    "RELAYCONTROL_INTROSPECT_SECRET", "RELAYCONTROL_POLICY_SECRET", "RELAYCAST_WORKSPACE_KEY",
    "RELAYGATE_UPSTREAM_ASSERTION_KEY", "RELAYGATE_SHEPHERD_HISTORY_SECRET", "RELAYCONTROL_SESSION_CREATED_SECRET",
    ...(name ? WRITER_SECRETS : []),
  ].filter((n) => n !== name).map(named).concat(named("SESSIONS_CLAIM_CHECK_TOKEN").split(",").map((t) => t.trim())).filter(Boolean);
}

export type WriterSecrets = { recovery: string[]; defaults: string[] };

/**
 * The writers' secrets from the environment (design "Credential"): at least 32 characters, each different from every
 * other secret relaygate holds and from each other. Returns the errors instead of exiting, so it can be tested.
 */
export function writerSecretsFrom(env: Record<string, string | undefined>): { secrets: WriterSecrets; errors: string[]; warnings: string[] } {
  const named = (name: string) => (env[name] ?? "").trim();
  const writers: Record<string, string> = {
    RELAYGATE_SESSION_RECOVERY_SECRET: named("RELAYGATE_SESSION_RECOVERY_SECRET"),
    RELAYGATE_SESSION_RECOVERY_SECRET_PREVIOUS: named("RELAYGATE_SESSION_RECOVERY_SECRET_PREVIOUS"),
    RELAYGATE_SESSION_DEFAULTS_SECRET: named("RELAYGATE_SESSION_DEFAULTS_SECRET"),
    RELAYGATE_SESSION_DEFAULTS_SECRET_PREVIOUS: named("RELAYGATE_SESSION_DEFAULTS_SECRET_PREVIOUS"),
  };
  const others = otherSecrets(env);
  const errors: string[] = [];
  const set = Object.entries(writers).filter(([, value]) => value);
  for (const [name, value] of set) {
    if (value.length < 32) errors.push(`${name} must be at least 32 characters`);
    if (others.includes(value)) errors.push(`${name} must differ from every other relaygate secret`);
    if (set.some(([other, v]) => other !== name && v === value)) errors.push(`${name} must differ from the other session access writer secrets`);
  }
  for (const base of ["RELAYGATE_SESSION_RECOVERY_SECRET", "RELAYGATE_SESSION_DEFAULTS_SECRET"]) {
    if (writers[`${base}_PREVIOUS`] && !writers[base]) errors.push(`${base}_PREVIOUS needs ${base}`);
  }
  const secrets = {
    recovery: [writers.RELAYGATE_SESSION_RECOVERY_SECRET!, writers.RELAYGATE_SESSION_RECOVERY_SECRET_PREVIOUS!].filter(Boolean),
    defaults: [writers.RELAYGATE_SESSION_DEFAULTS_SECRET!, writers.RELAYGATE_SESSION_DEFAULTS_SECRET_PREVIOUS!].filter(Boolean),
  };
  const warnings = (secrets.recovery.length || secrets.defaults.length) && !named("SESSIONS_PORT")
    ? ["session access writer secrets are set but SESSIONS_PORT is not: their routes are served only on the internal listener"]
    : [];
  return { secrets, errors, warnings };
}
