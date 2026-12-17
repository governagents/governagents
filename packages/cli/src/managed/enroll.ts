/**
 * Fleet enrollment from the managed installer (on 5.7.1's `POST /fleet/enroll`).
 *
 *   - **The fleet token** is kept at `/etc/governagents/fleet-token`, owner root, mode 0600, never in a file another
 *     account can read (5.7.1); a later run without `--fleet-token` uses it.
 *   - **The machine id** is 32 random bytes (hex) at `/etc/governagents/machine-id`, root-only 0600, created once. Only
 *     its sha256 leaves the machine (`machineKeyHash`), as on a user install; it is a different id from any
 *     account's `~/.swayantra/machine-id`, so the server never mistakes a managed machine for a user install.
 *   - **The keys.** One Ed25519 key per account and runtime, generated here; only the public half is sent. It is
 *     first written root-only under a pending name, then, once the server holds it, moved to
 *     `/etc/governagents/keys/<uid>/<runtime>.pem`: owned by that account and mode 0400, in a directory owned by root
 *     (0755). So the account's hook can read its key, no other account can, and the account cannot replace, rename or
 *     delete it (the directory is root's). Its owner could still `chmod` and overwrite its own key, which only breaks
 *     its own signature: the server then refuses every call and the hook denies (fail closed inside our code, 1.4).
 *     The file is readable by that account and not writable by it; an ACL would be
 *     stricter, and is not portable between macOS and Linux.
 *   - **One call per account** (one token use per account per machine, 5.7.1), with all of its runtimes, each with
 *     its existing key where it has one. An account whose runtimes all have an agent in the config and a key on disk
 *     is not sent again, so a repeated MDM run spends no token use.
 *
 * HTTP only (`pnpm lint:oss`): no tenant or database code.
 */
import { randomBytes } from 'node:crypto';
import { chmodSync, chownSync, lstatSync, readFileSync, renameSync, unlinkSync } from 'node:fs';
import * as path from 'node:path';
import { generateAgentKeypair, HEADER_KEY_ID, parseOfflineBundleKey, signedHeaders } from '@governagents/agent-identity';
import { machineKeyHash, publicKeyFromPem } from '../agent/keys';
import { atomicWriteFile } from '../writers/common';
import { ensureDirectories, refuseUnsafeDirectories, sysPath, MANAGED_STATE_DIR, type ManagedWriterEnv } from '../writers/managed/common';

export const MANAGED_FLEET_TOKEN_PATH = path.posix.join(MANAGED_STATE_DIR, 'fleet-token');
export const MANAGED_MACHINE_ID_PATH = path.posix.join(MANAGED_STATE_DIR, 'machine-id');
export const MANAGED_KEYS_DIR = path.posix.join(MANAGED_STATE_DIR, 'keys');
/** A managed agent key: the account's own, read-only. */
export const MANAGED_KEY_MODE = 0o400;
const SECRET_MODE = 0o600;
const MACHINE_ID_RE = /^[0-9a-f]{64}\n?$/;

type Env = Pick<ManagedWriterEnv, 'root' | 'fs'>;

const errCode = (e: unknown) => (typeof e === 'object' && e !== null && 'code' in e ? String((e as { code: unknown }).code) : '');

/** A root-only secret file (0600), written atomically under a checked directory. */
export function writeSecretFile(env: Env, p: string, text: string): void {
  refuseUnsafeDirectories(env, p);
  ensureDirectories(env, p);
  atomicWriteFile(sysPath(env, p), text, { mode: SECRET_MODE });
}

/** A regular file's text, or null when it is absent; a symbolic link is refused. */
function readRegular(env: Env, p: string): string | null {
  try {
    const st = lstatSync(sysPath(env, p));
    if (st.isSymbolicLink() || !st.isFile()) throw new Error(`${p} is not a regular file`);
  } catch (e) {
    if (errCode(e) === 'ENOENT' || errCode(e) === 'ENOTDIR') return null;
    throw e;
  }
  return readFileSync(sysPath(env, p), 'utf8');
}

/** The stored fleet token, or null. */
export function readStoredFleetToken(env: Env): string | null {
  const t = readRegular(env, MANAGED_FLEET_TOKEN_PATH);
  return t === null ? null : t.trim() || null;
}

/** Stores the fleet token root-only (unchanged when it is the same). */
export function storeFleetToken(env: Env, token: string): void {
  if (readStoredFleetToken(env) === token) return;
  writeSecretFile(env, MANAGED_FLEET_TOKEN_PATH, `${token}\n`);
}

/** The machine id's sha256 (created once, root-only), and whether this run created it. */
export function ensureManagedMachineId(env: Env, random: (n: number) => Uint8Array = (n) => new Uint8Array(randomBytes(n))): { machineKeyHash: string; created: boolean } {
  const have = readRegular(env, MANAGED_MACHINE_ID_PATH);
  if (have !== null) {
    if (!MACHINE_ID_RE.test(have)) throw new Error(`${MANAGED_MACHINE_ID_PATH} is not a Govern Agents machine id; move it aside and run again`);
    return { machineKeyHash: machineKeyHash(have), created: false };
  }
  const id = Buffer.from(random(32)).toString('hex');
  if (id.length !== 64) throw new Error('the random source gave the wrong number of bytes');
  writeSecretFile(env, MANAGED_MACHINE_ID_PATH, `${id}\n`);
  return { machineKeyHash: machineKeyHash(id), created: true };
}

/** Where an account's key for a runtime lives (7.5.1: `dir` is `MANAGED_DAEMON_KEYS_DIR` for the daemon user's key of that agent). */
export const managedKeyPath = (uid: number, runtime: string, dir: string = MANAGED_KEYS_DIR) => path.posix.join(dir, String(uid), `${runtime}.pem`);

/** The public key of a key file on disk, or null when it is missing or not an Ed25519 key. */
export function existingPublicKey(env: Env, keyPath: string): string | null {
  try {
    const pem = readRegular(env, keyPath);
    return pem === null ? null : publicKeyFromPem(pem);
  } catch {
    return null;
  }
}

/** A key generated for an account and runtime, written root-only under a pending name until the server holds it. */
export interface PendingManagedKey {
  runtime: string;
  publicKey: string;
  pending: string;
  final: string;
}

export function generatePendingKey(env: Env, uid: number, runtime: string, dir: string = MANAGED_KEYS_DIR): PendingManagedKey {
  const final = managedKeyPath(uid, runtime, dir);
  const pending = path.posix.join(path.posix.dirname(final), `.pending-${runtime}.pem`);
  const kp = generateAgentKeypair();
  writeSecretFile(env, pending, kp.privateKeyPem);
  return { runtime, publicKey: kp.publicKey, pending, final };
}

export function discardPendingKey(env: Env, k: PendingManagedKey): void {
  try { unlinkSync(sysPath(env, k.pending)); } catch { /* already gone */ }
}

/**
 * Moves a pending key into place, owned by the account and read-only (0400). 7.5.1: the daemon user's key goes to the
 * daemon user at 0600 (`mode`), in the same kind of root-owned directory, so the developer can neither read nor replace it.
 */
export function installPendingKey(env: Env, k: PendingManagedKey, owner: { uid: number; gid: number }, chown: (p: string, uid: number, gid: number) => void = chownSync, mode: number = MANAGED_KEY_MODE): void {
  const at = sysPath(env, k.pending);
  chown(at, owner.uid, owner.gid);
  chmodSync(at, mode);
  renameSync(at, sysPath(env, k.final));
}

/* ------------------------------------------------------------------ HTTP */

export interface EnrollInput {
  origin: string;
  tenant: string;
  token: string;
  machine: { machineKeyHash: string; hostname: string | null; os: string | null; arch: string | null };
  osUser: string;
  gitEmail: string | null;
  /** 7.5.1: `daemonPublicKey` is the separate daemon user's key for that runtime's agent (`--daemon-user`). */
  runtimes: ReadonlyArray<{ runtime: string; publicKey: string; daemonPublicKey?: string }>;
}

export interface EnrolledAgent {
  runtime: string;
  id: string;
  slug: string | null;
  keyId: string | null;
  created: boolean;
  /** 7.5.1: the daemon key's id, when the runtime carried a daemonPublicKey. */
  daemonKeyId: string | null;
}

export type EnrollResult =
  // `vscode` is the answer's VS Code coverage block, as sent; `../managed/vscode.ts` reads it.
  | { ok: true; status: number; machineId: string; apiBase: string | null; agents: EnrolledAgent[]; usesLeft: number | null; vscode?: unknown }
  // A plan refusal names the runtime outside the plan (`runtime`) or the limit reached (`limit`), as the Problem Details carry them.
  | { ok: false; status: number; reason: string; detail: string; upgradeUrl: string | null; runtime?: string | null; limit?: string | null };

/** Transport options a private control plane needs: its CA, and the CONNECT proxy (Bun's `fetch` options). */
export interface TransportOptions {
  ca?: string[];
  proxy?: string | null;
}

const transport = (t: TransportOptions): Record<string, unknown> => ({ ...(t.ca?.length ? { tls: { rejectUnauthorized: true, ca: t.ca } } : {}), ...(t.proxy ? { proxy: t.proxy } : {}) });
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** `POST /t/{slug}/api/v1/fleet/enroll` with the fleet token, for one account. */
export async function fleetEnroll(fetchImpl: typeof fetch, input: EnrollInput, t: TransportOptions = {}): Promise<EnrollResult> {
  const url = `${input.origin}/t/${encodeURIComponent(input.tenant)}/api/v1/fleet/enroll`;
  const body = { machine: input.machine, osUser: input.osUser, ...(input.gitEmail ? { gitEmail: input.gitEmail } : {}), runtimes: input.runtimes };
  let res: Response;
  try {
    res = await fetchImpl(url, { method: 'POST', headers: { authorization: `Bearer ${input.token}`, 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(30_000), redirect: 'manual', ...transport(t) } as RequestInit);
  } catch (e) {
    return { ok: false, status: 0, reason: 'unreachable', detail: `could not reach ${input.origin}: ${(e as Error).message}`, upgradeUrl: null };
  }
  const answer = (await res.json().catch(() => null)) as unknown;
  if (res.status !== 200 && res.status !== 201) {
    const a = isObject(answer) ? answer : {};
    const reason = typeof a.reason === 'string' ? a.reason : typeof a.code === 'string' ? a.code : `http-${res.status}`;
    const detail = typeof a.detail === 'string' ? a.detail : typeof a.title === 'string' ? a.title : `HTTP ${res.status}`;
    return { ok: false, status: res.status, reason, detail, upgradeUrl: typeof a.upgradeUrl === 'string' ? a.upgradeUrl : null, runtime: typeof a.runtime === 'string' ? a.runtime : null, limit: typeof a.limit === 'string' ? a.limit : null };
  }
  const a = isObject(answer) ? answer : {};
  const machine = isObject(a.machine) ? a.machine : {};
  const machineId = typeof machine.id === 'string' && UUID_RE.test(machine.id) ? machine.id.toLowerCase() : null;
  const agents: EnrolledAgent[] = [];
  for (const x of Array.isArray(a.agents) ? a.agents : []) {
    if (!isObject(x) || typeof x.runtime !== 'string' || typeof x.id !== 'string') continue;
    agents.push({ runtime: x.runtime, id: x.id, slug: typeof x.slug === 'string' ? x.slug : null, keyId: typeof x.keyId === 'string' ? x.keyId : null, created: x.created === true, daemonKeyId: typeof x.daemonKeyId === 'string' && UUID_RE.test(x.daemonKeyId) ? x.daemonKeyId.toLowerCase() : null });
  }
  if (!machineId || agents.length !== input.runtimes.length || !input.runtimes.every((r) => agents.some((x) => x.runtime === r.runtime))) {
    return { ok: false, status: res.status, reason: 'bad-answer', detail: 'the control plane answered without the machine id or an agent for every runtime', upgradeUrl: null };
  }
  // 7.5.1: a daemon key sent and not taken would leave the developer's hook key as the one that fetches leases.
  if (input.runtimes.some((r) => r.daemonPublicKey && !agents.find((x) => x.runtime === r.runtime)?.daemonKeyId)) {
    return { ok: false, status: res.status, reason: 'daemon-key-not-taken', detail: 'the control plane answered without a daemon key for every runtime that sent one (it may be an older version); nothing was put in place', upgradeUrl: null };
  }
  const fleet = isObject(a.fleetToken) ? a.fleetToken : {};
  return { ok: true, status: res.status, machineId, apiBase: typeof a.apiBase === 'string' ? a.apiBase : null, agents, usesLeft: typeof fleet.usesLeft === 'number' ? fleet.usesLeft : null, ...(a.vscode !== undefined ? { vscode: a.vscode } : {}) };
}

/**
 * The offline bundle's signing key, from `GET /t/{slug}/agent/bundle` signed as one of the enrolled agents, as
 * `init` reads it. Null when the server signs no bundle or the request failed (the hook then keeps no bundle).
 */
export async function bundleSigningKey(fetchImpl: typeof fetch, origin: string, slug: string, agent: { agentId: string; keyId: string | null; privateKeyPem: string }, t: TransportOptions = {}): Promise<{ keys: string[] | null; note: string | null }> {
  const apiPath = `/t/${encodeURIComponent(slug)}/agent/bundle`;
  try {
    const res = await fetchImpl(`${origin}${apiPath}`, {
      method: 'GET',
      headers: { accept: 'application/json', ...signedHeaders({ agentId: agent.agentId, method: 'GET', path: apiPath, body: null, privateKeyPem: agent.privateKeyPem }), ...(agent.keyId ? { [HEADER_KEY_ID]: agent.keyId } : {}) },
      signal: AbortSignal.timeout(15_000),
      redirect: 'manual',
      ...transport(t),
    } as RequestInit);
    const body = (await res.json().catch(() => null)) as { signingKey?: { entry?: unknown } } | null;
    if (res.status === 503) return { keys: null, note: 'This control plane signs no offline bundle, so the hook keeps none: with the control plane unreachable, every call is denied.' };
    const entry = body?.signingKey?.entry;
    if (res.ok && typeof entry === 'string' && parseOfflineBundleKey(entry)) return { keys: [entry], note: null };
    return { keys: null, note: `The offline bundle's signing key could not be read (HTTP ${res.status}); the managed file keeps the keys it had.` };
  } catch (e) {
    return { keys: null, note: `The offline bundle's signing key could not be read (${(e as Error).message}); the managed file keeps the keys it had.` };
  }
}
