/**
 * Scoped Postgres roles: a login role that exists for minutes and is a member of a base role
 * the operator chose, granted `WITH INHERIT TRUE, SET FALSE` so it has the base role's privileges but can never
 * `SET ROLE` to it (PostgreSQL 16 role-grant options; older servers are refused). The agent never holds the base
 * role's password. Revocation is `revokePostgresRole`: NOLOGIN, terminate every open session, DROP OWNED, DROP ROLE.
 */
import * as crypto from 'node:crypto';
import { credentialHint, type IssuedCredential } from './types';

export type SqlRows = readonly Record<string, unknown>[];
/** Runs one statement over the admin connection; statements that return rows resolve to them. */
export type SqlExec = (sql: string) => Promise<SqlRows | void>;

/** `GRANT … WITH INHERIT TRUE, SET FALSE` needs PostgreSQL 16 (`server_version_num` 160000). */
export const POSTGRES_MIN_VERSION_NUM = 160000;
/** How long `pg_terminate_backend` waits for each session to exit, in milliseconds. */
export const POSTGRES_TERMINATE_TIMEOUT_MS = 5000;

export interface ScopedPostgresRoleInput {
  exec: SqlExec;
  baseRole: string;
  host: string;
  port?: number;
  database: string;
  ttlSeconds: number;
  sslmode?: string;
  now?: Date;
}

const IDENT = /^[a-z_][a-z0-9_]{0,62}$/;
export function quoteIdent(name: string): string {
  if (!IDENT.test(name)) throw new Error(`invalid identifier: ${name}`);
  return `"${name}"`;
}
/** A role name as a string literal; the name is held to the same identifier pattern, so it needs no escaping. */
function quoteRoleLiteral(name: string): string {
  if (!IDENT.test(name)) throw new Error(`invalid identifier: ${name}`);
  return `'${name}'`;
}

export class PostgresVersionRefused extends Error {
  constructor(public readonly versionNum: number | null) {
    super(`broker: postgres-role needs PostgreSQL 16 or later (server_version_num ${versionNum ?? 'unknown'})`);
    this.name = 'PostgresVersionRefused';
  }
}

/** `server_version_num` of the admin connection's server, or null when it could not be read. */
export async function postgresServerVersionNum(exec: SqlExec): Promise<number | null> {
  const rows = await exec(`SELECT current_setting('server_version_num')::int AS v`);
  const v = rows && rows[0] ? Number(rows[0].v) : NaN;
  return Number.isInteger(v) && v > 0 ? v : null;
}

export async function createScopedPostgresRole(input: ScopedPostgresRoleInput): Promise<IssuedCredential> {
  // Fail closed: an unread version is treated as too old.
  const version = await postgresServerVersionNum(input.exec);
  if (version === null || version < POSTGRES_MIN_VERSION_NUM) throw new PostgresVersionRefused(version);
  const role = `sy_${crypto.randomBytes(6).toString('hex')}`;
  const password = crypto.randomBytes(24).toString('base64url');
  const now = input.now ?? new Date();
  const expiresAt = new Date(now.getTime() + Math.max(60, input.ttlSeconds) * 1000);
  // VALID UNTIL only refuses new logins after the expiry: an open session outlives it, which is why revocation
  // terminates sessions. The membership is granted separately so it can carry INHERIT TRUE, SET FALSE.
  await input.exec(`CREATE ROLE ${quoteIdent(role)} LOGIN PASSWORD '${password}' VALID UNTIL '${expiresAt.toISOString()}'`);
  try {
    await input.exec(`GRANT ${quoteIdent(input.baseRole)} TO ${quoteIdent(role)} WITH INHERIT TRUE, SET FALSE`);
  } catch (err) {
    await input.exec(`DROP ROLE IF EXISTS ${quoteIdent(role)}`).catch(() => {});
    throw err;
  }
  const url = new URL(`postgres://${input.host}`);
  url.username = role;
  url.password = password;
  url.port = String(input.port ?? 5432);
  url.pathname = `/${input.database}`;
  if (input.sslmode) url.searchParams.set('sslmode', input.sslmode);
  const secret = url.toString();
  return { provider: 'postgres-role', secret, expiresAt, hint: credentialHint(role, 15), scope: { baseRole: input.baseRole, database: input.database }, cleanup: { role }, inject: null };
}

export type PostgresRevocationStepName = 'lookup' | 'nologin' | 'terminate' | 'drop-owned' | 'drop-role';
export interface PostgresRevocationStep {
  step: PostgresRevocationStepName;
  ok: boolean;
  /** A fixed reason; never the database's message (it can quote the statement). */
  detail: string;
}
export interface PostgresRevocationResult {
  /** True only when DROP ROLE succeeded (or the role was already gone) and no session of the role remains. */
  confirmed: boolean;
  steps: PostgresRevocationStep[];
  /** Sessions of the role still open after termination; null when it could not be read. */
  remainingSessions: number | null;
}

/**
 * Revoke a lease role, in order: `ALTER ROLE … NOLOGIN`, `pg_terminate_backend` for each of its sessions (waiting for
 * each to exit), a recount, `DROP OWNED BY`, `DROP ROLE`. Each step's result is kept. While a session remains the
 * role is not dropped and the result is unconfirmed, so the revocation worker tries again. A role that is already
 * absent is confirmed. `DROP OWNED` acts in the admin connection's database only.
 */
export async function revokePostgresRole(exec: SqlExec, role: string): Promise<PostgresRevocationResult> {
  const ident = quoteIdent(role);
  const lit = quoteRoleLiteral(role);
  const steps: PostgresRevocationStep[] = [];
  const run = async (step: PostgresRevocationStepName, sql: string, okDetail: string, failDetail: string): Promise<SqlRows | void | null> => {
    try {
      const rows = await exec(sql);
      steps.push({ step, ok: true, detail: okDetail });
      return rows;
    } catch {
      steps.push({ step, ok: false, detail: failDetail });
      return null;
    }
  };
  const countSessions = async (): Promise<number | null> => {
    try {
      const rows = await exec(`SELECT count(*)::int AS n FROM pg_stat_activity WHERE usename = ${lit}`);
      const n = rows && rows[0] ? Number(rows[0].n) : NaN;
      return Number.isInteger(n) && n >= 0 ? n : null;
    } catch {
      return null;
    }
  };

  const present = await run('lookup', `SELECT 1 AS present FROM pg_roles WHERE rolname = ${lit}`, 'role looked up', 'role lookup failed');
  if (present === null) return { confirmed: false, steps, remainingSessions: null };
  if (Array.isArray(present) && present.length === 0) {
    const remaining = await countSessions();
    steps.push({ step: 'drop-role', ok: true, detail: 'role already absent' });
    return { confirmed: remaining === 0, steps, remainingSessions: remaining };
  }

  await run('nologin', `ALTER ROLE ${ident} NOLOGIN`, 'logins refused', 'ALTER ROLE NOLOGIN failed');
  await run('terminate', `SELECT pid, pg_terminate_backend(pid, ${POSTGRES_TERMINATE_TIMEOUT_MS}) AS terminated FROM pg_stat_activity WHERE usename = ${lit}`, 'sessions terminated', 'session termination failed');
  const remaining = await countSessions();
  if (remaining !== 0) {
    const last = steps[steps.length - 1]!;
    if (last.ok) {
      last.ok = false;
      last.detail = remaining === null ? 'remaining sessions could not be counted' : `${remaining} session(s) remain`;
    }
    return { confirmed: false, steps, remainingSessions: remaining };
  }
  await run('drop-owned', `DROP OWNED BY ${ident}`, 'owned objects dropped', 'DROP OWNED failed');
  const dropped = await run('drop-role', `DROP ROLE IF EXISTS ${ident}`, 'role dropped', 'DROP ROLE failed');
  return { confirmed: dropped !== null, steps, remainingSessions: 0 };
}

/** The first failed step's reason, for a revocation's fixed `detail`. */
export function postgresRevocationDetail(result: PostgresRevocationResult): string {
  if (result.confirmed) return result.steps.some((s) => s.detail === 'role already absent') ? 'role already absent' : 'role dropped';
  return result.steps.find((s) => !s.ok)?.detail ?? 'role not dropped';
}
