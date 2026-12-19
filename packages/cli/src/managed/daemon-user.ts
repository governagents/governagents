/**
 * `governagents install --managed --fleet-token … --daemon-user <name> [--daemon-group <name>]` (enterprise part, built on 5.7.1's fleet enrollment and 5.7.2's installer; macOS and Linux).
 *
 * The lease daemon then runs once for the machine as a separate OS user, not as each developer:
 *
 *   - **The account.** `--daemon-user` names an existing service account (the installer never creates an account or a
 *     group: MDM or the admin does, for example `sysadminctl -addUser _governagentsd …` or `dscl` on macOS and
 *     `useradd --system --no-create-home --shell /usr/sbin/nologin governagentsd` on Linux). It must not be root and
 *     must not be an account the managed hooks cover: the point is that the developer's account cannot read its keys.
 *   - **Its keys.** One per covered account and runtime, a second key on the developer's agent with
 *     `agent_keys.purpose = 'daemon'` (0057), generated here and enrolled through the same fleet-token call as the
 *     hook key (5.7.1's `POST /fleet/enroll`, `daemonPublicKey`). Each lands at
 *     `/etc/governagents/daemon-keys/<developer uid>/<runtime>.pem`, owned by the daemon user, 0600, in root-owned 0755
 *     directories. While an agent holds an active daemon key the server takes only it for `POST /leases/fetch` and
 *     `GET /leases/{id}/status`, so the developer's hook key (still the developer's, 0400, where 5.3 and 5.7.2 put it:
 *     the hook runs as the developer and signs every PreToolUse with it) fetches no lease; a daemon key signs nothing else.
 *   - **The cache** is the daemon process's memory, under the daemon user.
 *   - **The socket** is limited to a group: `--daemon-group`, else the daemon user's primary group. The run directory
 *     (`DAEMON_SYSTEM_RUN_DIR`) is `user:group` 0750 and the socket 0660, so only the group's members connect, and the
 *     daemon serves only a peer whose kernel uid is a covered account. Each covered account must be in the group; one
 *     that is not is reported (its helpers cannot reach the daemon) and the run exits 1: the installer never edits
 *     group membership.
 *   - **The unit.** A launchd daemon (`/Library/LaunchDaemons/dev.governagents.governagentsd.plist`, `UserName`, `GroupName`)
 *     or a systemd system unit (`/etc/systemd/system/governagentsd.service`, `User=`, `Group=`), running
 *     `governagents daemon --system` from the root-owned managed binary, both root-owned 0644, started or restarted here.
 *   - **The daemon file** `/etc/governagents/daemon.json` (`../daemon/system-config.ts`) names the user, the group, the
 *     socket and each account's daemon keys; the helpers and the hook read it to find the socket.
 *
 * The docs state the limit that remains: a helper still hands a returned credential to the developer's process, which
 * can copy it (same-uid statement, `docs/dev/broker.md`). A repeat run without `--daemon-user` keeps the daemon file's
 * user and group for the same workspace, as it keeps the fleet token; nothing here removes a daemon key (an admin
 * revokes it; MDM removes a managed install).
 *
 * Windows: `--daemon-user` refuses ("not supported on Windows"): the daemon runs per user on a named pipe that only
 * that user can open, and a separate service account would need a pipe several users open and per-client caller
 * identification, which no step builds.
 *
 * Open source (`packages/cli`): no tenant or database code.
 */
import { chmodSync, chownSync, lstatSync, mkdirSync } from 'node:fs';
import * as path from 'node:path';
import { DAEMON_NAME_RE, DAEMON_SYSTEM_RUN_DIR, DAEMON_SYSTEM_RUN_DIR_MODE, MANAGED_DAEMON_CONFIG_PATH, MANAGED_DAEMON_KEY_MODE, daemonConfigText, daemonSystemSocket, parseDaemonConfig, type DaemonKeyEntry, type ManagedDaemonConfig } from '../daemon/system-config';
import type { ExecFn, VerifyCheck } from '../writers/types';
import { ensureDirectories, readSystemFile, refuseUnsafeDirectories, sysPath, writeSystemFile, type ManagedWriterEnv } from '../writers/managed/common';
import { lookupAccount, type AccountSystem, type ManagedAccount } from './accounts';

export { MANAGED_DAEMON_CONFIG_PATH };
export const DAEMON_LAUNCHD_LABEL = 'dev.governagents.governagentsd';
export const DAEMON_UNIT_PATH: Readonly<Record<'darwin' | 'linux', string>> = Object.freeze({
  darwin: `/Library/LaunchDaemons/${DAEMON_LAUNCHD_LABEL}.plist`,
  linux: '/etc/systemd/system/governagentsd.service',
});

export interface ManagedGroup { name: string; gid: number }

/** The daemon user and its socket group, as resolved from the account and group databases. */
export interface DaemonUser {
  account: ManagedAccount;
  group: ManagedGroup;
}

type Lookup<T> = { ok: true; value: T } | { ok: false; reason: string };

/** One group-database line (`name:x:gid:members`), or null. */
function parseGroupLine(line: string): ManagedGroup | null {
  const f = line.replace(/\r?\n$/, '').split(':');
  const gid = Number(f[2]);
  return f.length >= 3 && f[0] && Number.isInteger(gid) && gid >= 0 ? { name: f[0], gid } : null;
}

/** `dscacheutil -q group` output (macOS): `name: x`, `gid: n` lines. */
function parseDscache(out: string | null): ManagedGroup | null {
  const name = /^name:\s*(\S+)\s*$/m.exec(out ?? '')?.[1];
  const gid = Number(/^gid:\s*(\d+)\s*$/m.exec(out ?? '')?.[1]);
  return name && Number.isInteger(gid) ? { name, gid } : null;
}

/** A group by name or gid, from the group database (Linux `/etc/group`, then `getent`; macOS `dscacheutil`). */
export function lookupGroup(by: { name: string } | { gid: number }, sys: AccountSystem): Lookup<ManagedGroup> {
  const test = (g: ManagedGroup) => ('name' in by ? g.name === by.name : g.gid === by.gid);
  const what = 'name' in by ? `the group ${by.name}` : `the group with gid ${by.gid}`;
  if ('name' in by && !DAEMON_NAME_RE.test(by.name)) return { ok: false, reason: `${JSON.stringify(by.name)} is not a group name` };
  let g: ManagedGroup | null = null;
  if (sys.platform === 'darwin') {
    g = parseDscache(sys.run('/usr/bin/dscacheutil', ['-q', 'group', '-a', 'name' in by ? 'name' : 'gid', 'name' in by ? by.name : String(by.gid)]));
    if (g && !test(g)) g = null;
  } else if (sys.platform === 'linux') {
    const scan = (out: string | null) => { for (const l of (out ?? '').split('\n')) { const x = parseGroupLine(l); if (x && test(x)) return x; } return null; };
    let local: string | null = null;
    try { local = sys.readFile('/etc/group'); } catch { local = null; }
    const key = 'name' in by ? by.name : String(by.gid);
    g = scan(local) ?? scan(sys.run('/usr/bin/getent', ['group', key])) ?? scan(sys.run('/bin/getent', ['group', key]));
  } else return { ok: false, reason: `${sys.platform} is not supported` };
  if (!g) return { ok: false, reason: `${what} is not in the group database` };
  return { ok: true, value: g };
}

/** Whether an account is in a group (its primary group, or a member by `id -G`); null when the database could not be read. */
export function accountInGroup(account: ManagedAccount, gid: number, sys: AccountSystem): boolean | null {
  if (account.gid === gid) return true;
  const out = sys.run('/usr/bin/id', ['-G', account.name]);
  if (out === null) return null;
  return out.trim().split(/\s+/).map(Number).includes(gid);
}

/**
 * The daemon user and group for `--daemon-user` / `--daemon-group`: an existing account that is not root and not one
 * of the accounts the managed hooks cover (`covered`: this run's and those kept in the managed config), and a group
 * that is not root's. Nothing is created.
 */
export function resolveDaemonUser(input: { user: string; group: string | null }, sys: AccountSystem, covered: { names: readonly string[]; uids: readonly number[] }): Lookup<DaemonUser> {
  if (!DAEMON_NAME_RE.test(input.user)) return { ok: false, reason: `--daemon-user: ${JSON.stringify(input.user)} is not a service account name (letters, digits, _ . -; at most 32)` };
  const a = lookupAccount(input.user, sys);
  if (!a.ok) return { ok: false, reason: `--daemon-user: ${a.reason.includes('is root') ? `${input.user} is root; the lease daemon runs as a separate, unprivileged account` : `${a.reason}; the installer never creates an account: create the service account first (https://governagents.io/docs/cli/install, "Use a separate daemon user")`}` };
  if (covered.names.includes(a.account.name) || covered.uids.includes(a.account.uid)) return { ok: false, reason: `--daemon-user: ${input.user} is an account the managed hooks cover; the daemon user must be a separate account the developers cannot sign in as` };
  const g = input.group ? lookupGroup({ name: input.group }, sys) : lookupGroup({ gid: a.account.gid }, sys);
  if (!g.ok) return { ok: false, reason: `${input.group ? '--daemon-group' : `the primary group of ${input.user}`}: ${g.reason}${input.group ? '' : ' (pass --daemon-group <name>)'}` };
  if (g.value.gid === 0) return { ok: false, reason: `the socket group ${g.value.name} is root's group; pass --daemon-group with a group that holds only the developer accounts` };
  return { ok: true, value: { account: a.account, group: g.value } };
}

/* ---------------------------------------------------------------- the unit */

const xml = (s: string) => s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;').replaceAll("'", '&apos;');

/** The launchd daemon (macOS) or systemd system unit (Linux) that runs `governagents daemon --system` as the daemon user. */
export function daemonUnitText(os: 'darwin' | 'linux', d: { user: string; group: string }, binary: string): string {
  if (!DAEMON_NAME_RE.test(d.user) || !DAEMON_NAME_RE.test(d.group)) throw new Error('daemon user and group names must be service account names');
  if (!path.posix.isAbsolute(binary) || /[\s"'\\%$\0]/.test(binary)) throw new Error(`the managed binary path ${binary} cannot go in a unit file`);
  if (os === 'darwin') {
    return `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<!-- Written by governagents install --managed --daemon-user; the next run replaces it. -->\n<plist version="1.0"><dict><key>Label</key><string>${DAEMON_LAUNCHD_LABEL}</string><key>UserName</key><string>${xml(d.user)}</string><key>GroupName</key><string>${xml(d.group)}</string><key>ProgramArguments</key><array><string>/usr/bin/env</string><string>-i</string><string>${xml(binary)}</string><string>daemon</string><string>--system</string></array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>Umask</key><integer>7</integer></dict></plist>\n`;
  }
  return `# Written by governagents install --managed --daemon-user; the next run replaces it.\n[Unit]\nDescription=Govern Agents lease daemon (separate daemon user)\nAfter=network-online.target\nWants=network-online.target\n[Service]\nType=exec\nUser=${d.user}\nGroup=${d.group}\nExecStart=/usr/bin/env -i ${binary} daemon --system\nRestart=on-failure\nUMask=0007\nNoNewPrivileges=yes\n[Install]\nWantedBy=multi-user.target\n`;
}

/* -------------------------------------------------------------- the install */

/** One account's daemon keys, as this run put them in place (the agents they are for and where the key files are). */
export interface DaemonAccountKeys {
  osUser: string;
  uid: number;
  keys: Record<string, DaemonKeyEntry>;
  /** Runtimes whose key this run generated (the rest were kept). */
  added: string[];
}

export interface DaemonUserSummary {
  user: string;
  uid: number;
  group: string;
  gid: number;
  socket: string;
  unit: string;
  config: string;
  status: 'written' | 'unchanged' | 'failed';
  keys: Array<{ osUser: string; runtime: string; keyPath: string; status: 'added' | 'kept' }>;
  /** Whether each covered account is in the socket group (null: the group database could not be read). */
  accounts: Array<{ osUser: string; inGroup: boolean | null }>;
  /** Checks that failed after the write. */
  problems: string[];
  notes: string[];
  detail?: string;
}

export interface DaemonInstallInput {
  os: 'darwin' | 'linux';
  daemon: DaemonUser;
  tenant: string;
  pinnedHost: string;
  /** The managed binary the unit runs. */
  binary: string;
  accounts: readonly DaemonAccountKeys[];
  /** The covered accounts, for the group check (every account the managed config names). */
  covered: readonly ManagedAccount[];
  sys: AccountSystem;
  chown?: (p: string, uid: number, gid: number) => void;
}

const problemText = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** Runs the service manager: start, or restart after a change. Returns the failure, or null. */
function controlService(exec: ExecFn, os: 'darwin' | 'linux', unit: string, unitChanged: boolean, anyChanged: boolean): string | null {
  const run = (file: string, args: string[]) => exec(file, args, { timeoutMs: 15_000, env: {} });
  const steps: Array<[string, string[]]> = [];
  if (os === 'darwin') {
    const loaded = run('/bin/launchctl', ['print', `system/${DAEMON_LAUNCHD_LABEL}`]).status === 0;
    if (!loaded) steps.push(['/bin/launchctl', ['bootstrap', 'system', unit]]);
    else if (unitChanged) steps.push(['/bin/launchctl', ['bootout', `system/${DAEMON_LAUNCHD_LABEL}`]], ['/bin/launchctl', ['bootstrap', 'system', unit]]);
    else if (anyChanged) steps.push(['/bin/launchctl', ['kickstart', '-k', `system/${DAEMON_LAUNCHD_LABEL}`]]);
  } else {
    if (unitChanged) steps.push(['/usr/bin/systemctl', ['daemon-reload']]);
    steps.push(['/usr/bin/systemctl', ['enable', '--now', 'governagentsd.service']]);
    if (anyChanged) steps.push(['/usr/bin/systemctl', ['restart', 'governagentsd.service']]);
  }
  for (const [file, args] of steps) {
    const r = run(file, args);
    if (r.status !== 0) return `${path.basename(file)} ${args.join(' ')} failed (${(r.stderr || `exit ${r.status}`).trim().slice(0, 200)}); the daemon is not running, so helpers fetch nothing until it does`;
  }
  return null;
}

/** The ownership and mode of a path, from `env.fs` (the facts the managed writers read; a test maps them). */
function facts(env: Pick<ManagedWriterEnv, 'root' | 'fs'>, p: string) {
  try { return env.fs.lstat(sysPath(env, p)); } catch { return null; }
}

/**
 * Puts the separate daemon user in place after enrollment (see the header): the run directory, the daemon keys' owner
 * and mode, `/etc/governagents/daemon.json`, the unit, the service, then checks what it wrote.
 */
export function installDaemonUser(env: ManagedWriterEnv, x: DaemonInstallInput): DaemonUserSummary {
  const d = x.daemon;
  const socket = daemonSystemSocket(x.os);
  const runDir = DAEMON_SYSTEM_RUN_DIR[x.os];
  const unit = DAEMON_UNIT_PATH[x.os];
  const chown = x.chown ?? chownSync;
  const summary: DaemonUserSummary = { user: d.account.name, uid: d.account.uid, group: d.group.name, gid: d.group.gid, socket, unit, config: MANAGED_DAEMON_CONFIG_PATH, status: 'failed', keys: [], accounts: [], problems: [], notes: [] };
  const served = x.accounts.filter((a) => Object.keys(a.keys).length > 0);
  for (const a of x.accounts) for (const [runtime, k] of Object.entries(a.keys)) summary.keys.push({ osUser: a.osUser, runtime, keyPath: k.keyPath, status: a.added.includes(runtime) ? 'added' : 'kept' });
  try {
    // 1. The run directory: its parents root-owned (created 0755), itself the daemon user's and the group's, 0750.
    refuseUnsafeDirectories(env, runDir);
    ensureDirectories(env, runDir);
    const at = sysPath(env, runDir);
    try {
      const st = lstatSync(at);
      if (st.isSymbolicLink() || !st.isDirectory()) throw new Error(`${runDir} is not a directory; move it aside, then run the installer again`);
    } catch (e) {
      if ((e as { code?: string }).code !== 'ENOENT') throw e;
      mkdirSync(at, { mode: DAEMON_SYSTEM_RUN_DIR_MODE });
    }
    chown(at, d.account.uid, d.group.gid);
    chmodSync(at, DAEMON_SYSTEM_RUN_DIR_MODE);

    // 2. Every daemon key is the daemon user's, 0600 (kept keys too: the daemon user may have changed).
    for (const a of x.accounts) for (const k of Object.values(a.keys)) { chown(sysPath(env, k.keyPath), d.account.uid, d.account.gid); chmodSync(sysPath(env, k.keyPath), MANAGED_DAEMON_KEY_MODE); }

    // 3. The daemon file and the unit.
    const config: ManagedDaemonConfig = {
      version: 1, tenant: x.tenant, pinnedHost: x.pinnedHost.toLowerCase(), user: d.account.name, uid: d.account.uid, group: d.group.name, gid: d.group.gid, socket,
      accounts: Object.fromEntries(served.map((a) => [a.osUser, { uid: a.uid, keys: a.keys }])),
    };
    const configText = daemonConfigText(config);
    const unitText = daemonUnitText(x.os, { user: d.account.name, group: d.group.name }, x.binary);
    const configChanged = readSystemFile(env, MANAGED_DAEMON_CONFIG_PATH).text !== configText;
    const unitChanged = readSystemFile(env, unit).text !== unitText;
    if (configChanged) writeSystemFile(env, MANAGED_DAEMON_CONFIG_PATH, configText);
    if (unitChanged) writeSystemFile(env, unit, unitText);
    const anyChanged = configChanged || unitChanged || summary.keys.some((k) => k.status === 'added');

    // 4. The service.
    const control = controlService(env.exec, x.os, unit, unitChanged, anyChanged);
    if (control) { summary.detail = control; return summary; }

    // 5. What it wrote, and the group.
    for (const a of x.covered) {
      const inGroup = accountInGroup(a, d.group.gid, x.sys);
      summary.accounts.push({ osUser: a.name, inGroup });
      if (inGroup !== true) summary.problems.push(`${a.name} is ${inGroup === false ? 'not' : 'not known to be'} in group ${d.group.name}, so its credential helpers cannot reach the daemon: add it (dseditgroup -o edit -a ${a.name} -t user ${d.group.name} on macOS, usermod -aG ${d.group.name} ${a.name} on Linux), then run the installer again`);
    }
    summary.problems.push(...daemonUserChecks(env, x, summary).filter((c) => !c.ok).map((c) => c.detail));
    if (served.length < x.covered.length) {
      const missing = x.covered.filter((c) => !served.some((s) => s.osUser === c.name)).map((c) => c.name);
      summary.notes.push(`${missing.join(', ')} ha${missing.length === 1 ? 's' : 've'} no daemon key yet (not named in this run, or not enrolled): the daemon fetches nothing for ${missing.length === 1 ? 'it' : 'them'} until the installer runs with --user for ${missing.length === 1 ? 'it' : 'them'}`);
    }
    summary.notes.push(`The lease daemon runs as ${d.account.name}; only its daemon keys fetch leases, and the developers' hook keys stay theirs. A helper still hands a returned credential to the developer's process, which can copy it: the separate user protects the keys, not what a helper is given (https://governagents.io/docs/coding-agents/broker).`);
    summary.status = summary.problems.length ? 'failed' : anyChanged ? 'written' : 'unchanged';
    if (summary.problems.length) summary.detail = 'written, but the checks found problems (below)';
    return summary;
  } catch (e) {
    summary.detail = problemText(e);
    return summary;
  }
}

/**
 * The checks behind the summary: the unit runs as the daemon user, the run directory is `user:group` 0750 and every
 * daemon key is the daemon user's at 0600. The hook keys are not re-checked here (5.7.2's `installPendingKey` puts
 * them in place, the developer's at 0400; `install-daemon-user.test.ts` asserts it).
 */
export function daemonUserChecks(env: Pick<ManagedWriterEnv, 'root' | 'fs'>, x: Pick<DaemonInstallInput, 'os' | 'daemon' | 'accounts' | 'covered'>, s: Pick<DaemonUserSummary, 'unit'>): VerifyCheck[] {
  const d = x.daemon;
  const out: VerifyCheck[] = [];
  let unitText: string | null = null;
  try { unitText = readSystemFile(env, s.unit).text; } catch { unitText = null; }
  const runsAs = unitText !== null && (x.os === 'darwin' ? unitText.includes(`<key>UserName</key><string>${d.account.name}</string>`) : unitText.includes(`\nUser=${d.account.name}\n`));
  out.push({ id: 'daemon-unit', ok: runsAs, detail: runsAs ? `${s.unit} runs governagentsd as ${d.account.name}` : `${s.unit} is missing or does not run governagentsd as ${d.account.name}`, path: s.unit });
  const runDir = DAEMON_SYSTEM_RUN_DIR[x.os];
  const r = facts(env, runDir);
  const runOk = !!r && r.isDirectory && !r.isSymlink && r.uid === d.account.uid && (r.gid === undefined || r.gid === d.group.gid) && (r.mode & 0o777) === DAEMON_SYSTEM_RUN_DIR_MODE;
  out.push({ id: 'daemon-run-dir', ok: runOk, detail: runOk ? `${runDir} is ${d.account.name}:${d.group.name}, 0750` : `${runDir} must be ${d.account.name}:${d.group.name}, mode 0750`, path: runDir });
  for (const a of x.accounts) {
    for (const [runtime, k] of Object.entries(a.keys)) {
      const f = facts(env, k.keyPath);
      const ok = !!f && f.isFile && !f.isSymlink && f.uid === d.account.uid && (f.mode & 0o777) === MANAGED_DAEMON_KEY_MODE;
      out.push({ id: `daemon-key:${a.osUser}:${runtime}`, ok, detail: ok ? `${k.keyPath} is ${d.account.name}'s, 0600` : `${k.keyPath} must be a regular file owned by ${d.account.name}, mode 0600`, path: k.keyPath });
    }
  }
  return out;
}

/** The existing daemon file under the root, when it parses (a repeat run keeps its user and group, and its keys for the same agents). */
export function readExistingDaemonConfig(env: Pick<ManagedWriterEnv, 'root'>): ManagedDaemonConfig | null {
  try {
    const t = readSystemFile(env, MANAGED_DAEMON_CONFIG_PATH).text;
    if (t === null) return null;
    const p = parseDaemonConfig(t);
    return p.ok ? p.config : null;
  } catch {
    return null;
  }
}
