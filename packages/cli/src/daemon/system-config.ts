/**
 * The separate daemon user's configuration (enterprise part; and "State the same-uid limit honestly").
 *
 * `governagents install --managed --fleet-token … --daemon-user <name>` (macOS and Linux; `../commands/install.ts`) runs
 * one `governagentsd --system` for the machine as that OS user, and writes `/etc/governagents/daemon.json` (root, 0644; no
 * secret: each key is its own file):
 *
 *   {
 *     "version": 1, "tenant": "<slug>", "pinnedHost": "<the managed config's>",
 *     "user": "<daemon user>", "uid": <its uid>, "group": "<socket group>", "gid": <its gid>,
 *     "socket": "<the system socket>",                    // DAEMON_SYSTEM_SOCKET[os]
 *     "accounts": {
 *       "<os user>": { "uid": <uid>, "keys": { "<runtime>": { "agentId": …, "keyPath": "/etc/governagents/daemon-keys/<uid>/<runtime>.pem", "keyId"? } } }
 *     }
 *   }
 *
 * - **The daemon** runs as `user`, reads this file at start and signs `POST /leases/fetch` and `GET /leases/{id}/status`
 *   with the daemon key of the peer account's agent for the call's runtime (`systemDaemonApi` in `./control-plane.ts`):
 *   the second key 0057 gave `agent_keys.purpose`, enrolled through the fleet token, owned by `user` at 0600. While an
 *   agent holds an active daemon key the server takes only it for those two routes (`brokerLeaseKeyAllowed`), so the
 *   developer's hook key, which the developer can read, fetches no lease; and a daemon key signs nothing else.
 * - **The socket** is limited to `group`: the run directory is `user:group` 0750 and the socket 0660, so only the
 *   group's members can connect, and the daemon then serves only a peer whose kernel-reported uid is one of
 *   `accounts` (never its own). The cache is the daemon process's memory, under `user`.
 * - **The helpers and the hook** find the socket here (`daemonSocketFor`): when this file exists they use `socket`,
 *   and a file that exists but cannot be trusted (not root-owned, writable by group or others, malformed) is an error,
 *   never a fall back to the user daemon: no credential is fetched. Without the file, the user daemon's
 *   `~/.governagents/run/governagentsd.sock` as before (7.2.2).
 *
 * The same-uid limit still holds for what a helper is handed: a returned credential goes to the developer's process,
 * which can copy it. What the separate user adds is that the developer's account holds no key that fetches leases.
 *
 * Windows: not built. The daemon runs per user on a named pipe (`./windows-pipe.ts`); a separate service account
 * would need a pipe several users open, which no step builds, so `--daemon-user` refuses there.
 *
 * Open source (`packages/cli`): no tenant or database code.
 */
import { lstatSync, readFileSync, statSync } from 'node:fs';
import * as path from 'node:path';
import { buildTestOverrides, factsOf, managedFileProblem, type FileFacts } from '../hook/config';
import { daemonSocketPath } from './paths';

export const MANAGED_DAEMON_CONFIG_PATH = '/etc/governagents/daemon.json';
/** The daemon user's keys: `<dir>/<developer uid>/<runtime>.pem`, owned by the daemon user, 0600, in root-owned 0755 directories. */
export const MANAGED_DAEMON_KEYS_DIR = '/etc/governagents/daemon-keys';
export const MANAGED_DAEMON_KEY_MODE = 0o600;
/** The system daemon's run directory (`user:group`, 0750) and socket (0660), persistent so a stale socket is handled as 7.2.2 does. */
export const DAEMON_SYSTEM_RUN_DIR: Readonly<Record<'darwin' | 'linux', string>> = Object.freeze({
  darwin: '/Library/Application Support/GovernAgents/run',
  linux: '/var/lib/governagents/run',
});
export const DAEMON_SYSTEM_RUN_DIR_MODE = 0o750;
export const DAEMON_SYSTEM_SOCKET_MODE = 0o660;
export const daemonSystemSocket = (os: 'darwin' | 'linux'): string => path.posix.join(DAEMON_SYSTEM_RUN_DIR[os], 'governagentsd.sock');
/** Largest daemon file read. */
export const MAX_DAEMON_CONFIG_BYTES = 64 * 1024;
/** A service account or group name the unit files can carry unquoted (POSIX portable, `_` first allowed for macOS service accounts). */
export const DAEMON_NAME_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,31}$/;

const AGENT_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const RUNTIME_RE = /^[a-z][a-z0-9-]{0,63}$/;

export interface DaemonKeyEntry {
  agentId: string;
  keyPath: string;
  keyId?: string;
}

export interface ManagedDaemonAccount {
  uid: number;
  keys: Record<string, DaemonKeyEntry>;
}

export interface ManagedDaemonConfig {
  version: 1;
  tenant: string;
  pinnedHost: string;
  user: string;
  uid: number;
  group: string;
  gid: number;
  socket: string;
  accounts: Record<string, ManagedDaemonAccount>;
}

export type DaemonConfigResult = { ok: true; config: ManagedDaemonConfig } | { ok: false; reason: string };

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const isId = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;

/** The file's text (stable key order), after `parseDaemonConfig` accepted it; throws, naming the reason, otherwise. */
export function daemonConfigText(config: ManagedDaemonConfig): string {
  const text = `${JSON.stringify(config, null, 2)}\n`;
  const parsed = parseDaemonConfig(text, MANAGED_DAEMON_CONFIG_PATH);
  if (!parsed.ok) throw new Error(`refusing to write a daemon configuration the daemon would refuse: ${parsed.reason}`);
  return text;
}

/** Parse and validate one file's text. Total: never throws. */
export function parseDaemonConfig(text: string, where: string = MANAGED_DAEMON_CONFIG_PATH): DaemonConfigResult {
  const bad = (what: string): DaemonConfigResult => ({ ok: false, reason: `governagentsd: ${where}: ${what}` });
  let raw: unknown;
  try { raw = JSON.parse(text); } catch { return bad('not valid JSON'); }
  if (!isObject(raw)) return bad('must be a JSON object');
  if (raw.version !== 1) return bad('version must be 1');
  if (typeof raw.tenant !== 'string' || !/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/.test(raw.tenant)) return bad('tenant must be the workspace slug');
  if (typeof raw.pinnedHost !== 'string' || !raw.pinnedHost) return bad('pinnedHost is required');
  if (typeof raw.user !== 'string' || !DAEMON_NAME_RE.test(raw.user)) return bad('user must be the daemon\'s OS account name');
  if (!isId(raw.uid) || raw.uid === 0) return bad('uid must be the daemon user\'s uid, never root\'s');
  if (typeof raw.group !== 'string' || !DAEMON_NAME_RE.test(raw.group)) return bad('group must be the socket group\'s name');
  if (!isId(raw.gid) || raw.gid === 0) return bad('gid must be the socket group\'s gid, never root\'s group');
  if (typeof raw.socket !== 'string' || !path.posix.isAbsolute(raw.socket) || raw.socket.includes('\0') || Buffer.byteLength(raw.socket) >= 104) return bad('socket must be an absolute path shorter than 104 bytes');
  if (!isObject(raw.accounts)) return bad('accounts must list the accounts the daemon serves');
  const accounts: Record<string, ManagedDaemonAccount> = {};
  const uids = new Set<number>();
  for (const [name, a] of Object.entries(raw.accounts)) {
    if (!isObject(a) || !isId(a.uid) || a.uid === 0 || a.uid === raw.uid) return bad(`accounts.${name}.uid must be the account's uid (not root's, not the daemon user's)`);
    if (uids.has(a.uid)) return bad(`accounts.${name}.uid appears twice`);
    uids.add(a.uid);
    if (!isObject(a.keys)) return bad(`accounts.${name}.keys must name the daemon key of each runtime`);
    const keys: Record<string, DaemonKeyEntry> = {};
    for (const [runtime, k] of Object.entries(a.keys)) {
      if (!RUNTIME_RE.test(runtime)) return bad(`accounts.${name}.keys: ${JSON.stringify(runtime.slice(0, 64))} is not a runtime`);
      if (!isObject(k) || typeof k.agentId !== 'string' || !AGENT_ID_RE.test(k.agentId)) return bad(`accounts.${name}.keys.${runtime}.agentId is required`);
      if (typeof k.keyPath !== 'string' || !path.posix.isAbsolute(k.keyPath) || k.keyPath.includes('\0')) return bad(`accounts.${name}.keys.${runtime}.keyPath must be an absolute path`);
      if (k.keyId !== undefined && (typeof k.keyId !== 'string' || !AGENT_ID_RE.test(k.keyId))) return bad(`accounts.${name}.keys.${runtime}.keyId must be the key's id (a uuid)`);
      keys[runtime] = { agentId: k.agentId.toLowerCase(), keyPath: k.keyPath, ...(typeof k.keyId === 'string' ? { keyId: k.keyId.toLowerCase() } : {}) };
    }
    accounts[name] = { uid: a.uid, keys };
  }
  return { ok: true, config: { version: 1, tenant: raw.tenant, pinnedHost: raw.pinnedHost.toLowerCase(), user: raw.user, uid: raw.uid, group: raw.group, gid: raw.gid, socket: raw.socket, accounts } };
}

/** What the loader needs from the file system; tests pass fakes. */
export interface DaemonConfigFs {
  lstat(file: string): FileFacts;
  stat(file: string): FileFacts;
  readFile(file: string): string;
}

export const realDaemonConfigFs: DaemonConfigFs = {
  lstat: (f) => factsOf(lstatSync(f)),
  stat: (f) => factsOf(statSync(f)),
  readFile: (f) => readFileSync(f, 'utf8'),
};

export interface DaemonConfigLocation {
  path: string;
  /** The uid the file and its directory must be owned by: root's (0), except in a test build. */
  ownerUid: number;
}

/** Where the file is: `/etc/governagents/daemon.json` beside the managed config (a test build moves both together). */
export function daemonConfigLocation(): DaemonConfigLocation {
  const o = buildTestOverrides();
  return o?.managedConfigPath
    ? { path: path.join(path.dirname(o.managedConfigPath), 'daemon.json'), ownerUid: typeof o.managedOwnerUid === 'number' ? o.managedOwnerUid : 0 }
    : { path: MANAGED_DAEMON_CONFIG_PATH, ownerUid: 0 };
}

const errCode = (e: unknown) => (typeof e === 'object' && e !== null && 'code' in e ? String((e as { code: unknown }).code) : '');

/**
 * The daemon file: `null` when there is none (a user install, or a managed install without `--daemon-user`); the
 * parsed file when it is root-owned, not writable by group or others, in a directory with the same rules and valid;
 * otherwise the reason, which callers treat as "no credential". Total: never throws.
 */
export function loadDaemonConfig(location: DaemonConfigLocation = daemonConfigLocation(), fs: DaemonConfigFs = realDaemonConfigFs): DaemonConfigResult | null {
  let facts: FileFacts;
  try { facts = fs.lstat(location.path); } catch (e) {
    if (errCode(e) === 'ENOENT' || errCode(e) === 'ENOTDIR') return null;
    return { ok: false, reason: `governagentsd: cannot read ${location.path} (${errCode(e) || 'error'})` };
  }
  let dir: FileFacts;
  try { dir = fs.stat(path.dirname(location.path)); } catch { return { ok: false, reason: `governagentsd: cannot read the directory of ${location.path}` }; }
  const problem = managedFileProblem(facts, dir, location.ownerUid, location.path);
  if (problem) return { ok: false, reason: problem.replace(/^(?:governagents|swayantra) hook: /, 'governagentsd: ') };
  if (facts.size > MAX_DAEMON_CONFIG_BYTES) return { ok: false, reason: `governagentsd: ${location.path} is larger than ${MAX_DAEMON_CONFIG_BYTES} bytes` };
  let text: string;
  try { text = fs.readFile(location.path); } catch (e) { return { ok: false, reason: `governagentsd: cannot read ${location.path} (${errCode(e) || 'error'})` }; }
  return parseDaemonConfig(text, location.path);
}

/**
 * The socket a helper or the hook talks to for this account: the system daemon's when the daemon file exists, else
 * the account's user daemon (7.2.2). A daemon file that exists but cannot be used throws: never a fall back.
 */
export function daemonSocketFor(account: { home: string }, load: () => DaemonConfigResult | null = () => loadDaemonConfig()): string {
  const managed = load();
  if (managed === null) return daemonSocketPath(account.home);
  if (!managed.ok) throw new Error(`${managed.reason}; no credential is fetched (ask your device management admin to run the managed installer again)`);
  return managed.config.socket;
}

/** The account a peer uid is, and its daemon keys; null when the daemon does not serve it. */
export function daemonAccountFor(config: ManagedDaemonConfig, uid: number): { name: string; account: ManagedDaemonAccount } | null {
  if (uid === config.uid || uid === 0) return null;
  for (const [name, account] of Object.entries(config.accounts)) if (account.uid === uid) return { name, account };
  return null;
}

/** The daemon key for an agent of an account (the agent the hook's configuration signs that runtime's calls as). */
export function daemonKeyForAgent(account: ManagedDaemonAccount, agentId: string): DaemonKeyEntry | null {
  const id = agentId.toLowerCase();
  for (const k of Object.values(account.keys)) if (k.agentId === id) return k;
  return null;
}
