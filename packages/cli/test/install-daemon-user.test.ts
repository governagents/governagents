/**
 * `governagents install --managed --fleet-token … --daemon-user <name>` (enterprise part; the 5.7.2
 * installer's managed-install writer test, on fakes: no system account, group or service is created or started).
 *
 * With `--daemon-user`, the daemon unit runs as that user (systemd `User=`/`Group=`, launchd `UserName`/`GroupName`, and
 * `governagents daemon --system`); each account's enrollment carries a daemon key per runtime, which lands owned by the daemon
 * user at 0600; the hook keys stay owned by the developer at 0400; the run directory is the daemon user's and the
 * group's at 0750; `/etc/governagents/daemon.json` names it all; the service is started, and restarted only after a change.
 * Refused before anything is written: a missing account, root, an account the hooks cover, root's group, a
 * `--daemon-group` alone, and Windows. A covered account outside the group fails the run, and so does an answer that
 * did not take the daemon key.
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { chownSync, existsSync, readdirSync, statSync } from 'node:fs';
import { MANAGED_BINARY } from '@governagents/connectors';
import { mintSwyToken } from '@governagents/agent-identity/token-family';
import { publicKeyFromPem } from '../src/agent/keys';
import { installMain, parseInstallArgs, type InstallDeps, type InstallSummary } from '../src/commands/install';
import { parseDaemonConfig } from '../src/daemon/system-config';
import type { DoctorFs } from '../src/doctor/context';
import { PLATFORM_TABLES } from '../src/platform/index';
import type { ExecFn } from '../src/writers/types';
import { GID, UID, managedMachine, rootFs, type ManagedMachine } from './writers/managed/helpers';

const ORIGIN = 'https://app.example.test';
const MACHINE_ID = '7a1e0000-0000-4000-8000-0000000000bb';
const TOKEN = mintSwyToken('fleet');
const RUNTIME_INDEX: Record<string, number> = { 'claude-code': 0, cursor: 1, codex: 2, 'copilot-cli': 3 };
const DAEMON_UID = 991;
const DAEMON_GID = 991;
const SOCKET_GID = 992;
const BASE = ['--managed', '--url', ORIGIN, '--tenant', 'acme', '--user', 'dev', '--json', '--fleet-token', TOKEN];

interface Call { method: string; path: string; body: any }

function stubServer(opts: { takeDaemonKey?: boolean } = {}) {
  const calls: Call[] = [];
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    const body = typeof init?.body === 'string' ? JSON.parse(init.body) : null;
    calls.push({ method: init?.method ?? 'GET', path: url.pathname, body });
    if (url.pathname === '/t/acme/api/v1/fleet/enroll') {
      return json(201, {
        machine: { id: MACHINE_ID, installMode: 'managed', created: true },
        osUser: body.osUser,
        agents: body.runtimes.map((r: { runtime: string; daemonPublicKey?: string }) => {
          const i = RUNTIME_INDEX[r.runtime];
          return { runtime: r.runtime, id: `50000000-0000-4000-8000-00000000000${i}`, slug: `${r.runtime}-dev`, keyId: `60000000-0000-4000-8000-00000000000${i}`, created: true, keyAdded: true, daemonKeyId: r.daemonPublicKey && opts.takeDaemonKey !== false ? `70000000-0000-4000-8000-00000000000${i}` : null };
        }),
        tenant: { slug: 'acme' },
        apiBase: ORIGIN,
        fleetToken: { id: 'ft-1', usesLeft: 9 },
      });
    }
    if (url.pathname === '/t/acme/agent/bundle') return json(503, { error: 'no-bundle-key' });
    return json(404, {});
  }) as typeof fetch;
  return { calls, fetch: fetchImpl };
}

/** Linux and macOS account and group databases with a developer (`dev`, this test's uid), the daemon user and two groups. */
function accounts(platform: 'linux' | 'darwin', opts: { devGroups?: number[] } = {}) {
  const passwd = `root:x:0:0:root:/root:/bin/sh\ndev:x:${UID}:${GID}:Dev:/home/dev:/bin/sh\ngovernagentsd:x:${DAEMON_UID}:${DAEMON_GID}:Govern Agents daemon:/var/empty:/usr/sbin/nologin\n`;
  const groups = `root:x:0:\nwheel:x:0:\ngovernagentsd:x:${DAEMON_GID}:\nswayantra:x:${SOCKET_GID}:dev\n`;
  const devGroups = opts.devGroups ?? [GID, SOCKET_GID];
  const macLine = (n: string) => { const l = passwd.split('\n').find((x) => x.startsWith(`${n}:`)); if (!l) return null; const f = l.split(':'); return `${f[0]}:*:${f[2]}:${f[3]}::0:0:${f[4]}:${f[5]}:${f[6]}\n`; };
  return {
    platform,
    readFile: (f: string) => (f === '/etc/passwd' ? passwd : f === '/etc/group' ? groups : ''),
    run: (cmd: string, args: string[]) => {
      if (cmd === '/usr/bin/id' && args[0] === '-G') return args[1] === 'dev' ? `${devGroups.join(' ')}\n` : null;
      if (cmd === '/usr/bin/id' && args[0] === '-P') return platform === 'darwin' ? macLine(args[1]!) : null;
      if (cmd === '/usr/bin/dscacheutil' && platform === 'darwin') {
        const g = groups.split('\n').map((l) => l.split(':')).find((f) => (args[3] === 'name' ? f[0] === args[4] : f[2] === args[4]));
        return g ? `name: ${g[0]}\npassword: *\ngid: ${g[2]}\nusers: ${g[3] ?? ''}\n` : '';
      }
      return null;
    },
    consoleUid: () => null,
  };
}

let m: ManagedMachine;
let out: string[];
let err: string[];
let owners: Map<string, { uid: number; gid: number }>;
let execs: string[][];
let loaded: boolean;

beforeEach(() => {
  m = managedMachine();
  m.write('/src/swayantra', 'BINARY-v1\n', 0o755);
  out = [];
  err = [];
  owners = new Map();
  execs = [];
  loaded = false;
});
afterEach(() => m.cleanup());

/** Records every chown (a real one only to this test's own uid), so the daemon user's ownership is checked without root. */
const chown = (p: string, uid: number, gid: number) => { owners.set(p, { uid, gid }); if (uid === UID) chownSync(p, uid, gid); };
/** File facts with the recorded owners on top of `rootFs` (this test's uid read as root's). */
function ownedFs(): DoctorFs {
  const base = rootFs();
  const over = (p: string, f: ReturnType<DoctorFs['lstat']>) => { const o = owners.get(p); return o ? { ...f, uid: o.uid, gid: o.gid } : f; };
  return { ...base, lstat: (p) => over(p, base.lstat(p)), stat: (p) => over(p, base.stat(p)) };
}
/** The service manager, faked: launchctl print answers as `loaded`; every other call succeeds and is recorded. */
const exec: ExecFn = (file, args) => {
  execs.push([file, ...args]);
  if (file === '/bin/launchctl' && args[0] === 'print') return { status: loaded ? 0 : 113, stdout: '', stderr: '' };
  if (file === '/bin/launchctl' && args[0] === 'bootstrap') loaded = true;
  return { status: 0, stdout: '', stderr: '' };
};

function deps(server: ReturnType<typeof stubServer>, over: Partial<InstallDeps> & { os?: 'linux' | 'darwin'; devGroups?: number[] } = {}): Partial<InstallDeps> {
  const { os = 'linux', devGroups, ...rest } = over;
  return {
    out: (l) => out.push(l),
    err: (l) => err.push(l),
    root: m.root,
    euid: 0,
    platform: os,
    table: () => PLATFORM_TABLES[os],
    fs: ownedFs(),
    exec,
    fetch: server.fetch,
    sourceBinary: m.sys('/src/swayantra'),
    accounts: accounts(os, devGroups ? { devGroups } : {}),
    readOwned: () => null,
    chown,
    hostname: 'mdm-1',
    arch: 'x64',
    now: () => new Date('2026-10-20T10:00:00.000Z'),
    detectVscode: () => ({ installed: false, version: null, found: [], notes: [] }),
    ...rest,
  };
}

const summaryOf = (): InstallSummary => JSON.parse(out.at(-1)!);
const st = (p: string) => statSync(m.sys(p));
const ownerOf = (p: string) => owners.get(m.sys(p));

describe('install --managed --daemon-user: Linux', () => {
  it('runs the unit as the daemon user, enrolls a daemon key per runtime owned by it at 0600, keeps the hook keys the developer\'s at 0400', async () => {
    const server = stubServer();
    const code = await installMain([...BASE, '--daemon-user', 'governagentsd', '--daemon-group', 'swayantra'], deps(server));
    expect(err).toEqual([]);
    const s = summaryOf();
    expect(code).toBe(0);
    expect(s.daemon).toMatchObject({ user: 'governagentsd', uid: DAEMON_UID, group: 'swayantra', gid: SOCKET_GID, socket: '/var/lib/governagents/run/governagentsd.sock', status: 'written', problems: [] });
    expect(s.daemon!.accounts).toEqual([{ osUser: 'dev', inGroup: true }]);

    // One enrollment call: every runtime carries its own daemon key, never the hook key.
    const enroll = server.calls.filter((c) => c.path.endsWith('/fleet/enroll'));
    expect(enroll).toHaveLength(1);
    const runtimes = enroll[0]!.body.runtimes as Array<{ runtime: string; publicKey: string; daemonPublicKey: string }>;
    expect(runtimes.map((r) => r.runtime)).toEqual(['claude-code', 'cursor', 'codex', 'copilot-cli']);
    expect(new Set(runtimes.map((r) => r.daemonPublicKey)).size).toBe(4);
    for (const r of runtimes) {
      expect(r.daemonPublicKey).not.toBe(r.publicKey);
      // The daemon key: the daemon user's, 0600, matching the key sent; the developer cannot read it.
      const daemonKey = `/etc/governagents/daemon-keys/${UID}/${r.runtime}.pem`;
      expect(ownerOf(daemonKey)).toEqual({ uid: DAEMON_UID, gid: DAEMON_GID });
      expect(st(daemonKey).mode & 0o777).toBe(0o600);
      expect(publicKeyFromPem(m.read(daemonKey))).toBe(r.daemonPublicKey);
      // The hook key: still the developer's, 0400 (the hook runs as the developer and signs every PreToolUse with it).
      const hookKey = `/etc/governagents/keys/${UID}/${r.runtime}.pem`;
      expect({ uid: st(hookKey).uid, mode: st(hookKey).mode & 0o777 }).toEqual({ uid: UID, mode: 0o400 });
      expect(publicKeyFromPem(m.read(hookKey))).toBe(r.publicKey);
    }
    // Nothing under the hook keys' directory was ever given to another owner (the account's own chown is recorded at the pending name).
    expect([...owners].filter(([p]) => p.includes('/etc/governagents/keys/')).map(([, o]) => o)).toEqual(runtimes.map(() => ({ uid: UID, gid: GID })));
    expect(st(`/etc/governagents/daemon-keys/${UID}`).mode & 0o777).toBe(0o755);
    // No pending key is left behind.
    expect(readdirSync(m.sys(`/etc/governagents/daemon-keys/${UID}`)).filter((f) => f.startsWith('.pending'))).toEqual([]);

    // The unit runs `governagents daemon --system` from the managed binary as the daemon user, in the socket group.
    const unit = m.read('/etc/systemd/system/governagentsd.service');
    expect(unit).toContain('\nUser=governagentsd\n');
    expect(unit).toContain('\nGroup=swayantra\n');
    expect(unit).toContain(`\nExecStart=/usr/bin/env -i ${MANAGED_BINARY} daemon --system\n`);
    expect(unit).toContain('\nUMask=0007\n');
    expect(m.mode('/etc/systemd/system/governagentsd.service')).toBe(0o644);
    // The run directory: the daemon user's and the group's, 0750 (only the group's members reach the socket).
    expect(ownerOf('/var/lib/governagents/run')).toEqual({ uid: DAEMON_UID, gid: SOCKET_GID });
    expect(m.mode('/var/lib/governagents/run')).toBe(0o750);
    expect(m.mode('/var/lib/governagents')).toBe(0o755);

    // The daemon file names the user, the group, the socket and the account's daemon keys with the ids the server gave.
    const file = parseDaemonConfig(m.read('/etc/governagents/daemon.json'));
    expect(m.mode('/etc/governagents/daemon.json')).toBe(0o644);
    expect(file.ok).toBe(true);
    if (!file.ok) return;
    expect(file.config).toMatchObject({ tenant: 'acme', pinnedHost: 'app.example.test', user: 'governagentsd', uid: DAEMON_UID, group: 'swayantra', gid: SOCKET_GID, socket: '/var/lib/governagents/run/governagentsd.sock' });
    expect(file.config.accounts.dev!.uid).toBe(UID);
    expect(file.config.accounts.dev!.keys['claude-code']).toEqual({ agentId: '50000000-0000-4000-8000-000000000000', keyPath: `/etc/governagents/daemon-keys/${UID}/claude-code.pem`, keyId: '70000000-0000-4000-8000-000000000000' });

    // The service: reloaded, enabled and started, then restarted for this run's change.
    expect(execs).toEqual([['/usr/bin/systemctl', 'daemon-reload'], ['/usr/bin/systemctl', 'enable', '--now', 'governagentsd.service'], ['/usr/bin/systemctl', 'restart', 'governagentsd.service']]);
    // The hook's own configuration is unchanged by the option (the hook keeps signing with the hook key).
    const config = JSON.parse(m.read('/etc/governagents/config.json'));
    expect(config.agents.dev.keyPath).toBe(`/etc/governagents/keys/${UID}/claude-code.pem`);
    expect(JSON.stringify(config)).not.toContain('daemon-keys');
    expect(out.join('\n')).not.toContain('PRIVATE KEY');
  });

  it('a repeat MDM run without the flag keeps the daemon user, sends nothing and restarts nothing', async () => {
    const server = stubServer();
    expect(await installMain([...BASE, '--daemon-user', 'governagentsd', '--daemon-group', 'swayantra'], deps(server))).toBe(0);
    const before = m.read('/etc/governagents/daemon.json');
    server.calls.length = 0;
    execs.length = 0;
    expect(await installMain(BASE, deps(server))).toBe(0);
    const s = summaryOf();
    expect(server.calls.filter((c) => c.path.endsWith('/fleet/enroll'))).toHaveLength(0);
    expect(s.accounts[0]).toMatchObject({ osUser: 'dev', status: 'already-enrolled' });
    expect(s.daemon).toMatchObject({ user: 'governagentsd', group: 'swayantra', status: 'unchanged' });
    expect(s.daemon!.keys.every((k) => k.status === 'kept')).toBe(true);
    expect(m.read('/etc/governagents/daemon.json')).toBe(before);
    expect(execs).toEqual([['/usr/bin/systemctl', 'enable', '--now', 'governagentsd.service']]);
  });

  it('adding the daemon user to an enrolled machine sends the existing hook keys with new daemon keys, in one call per account', async () => {
    const server = stubServer();
    expect(await installMain(BASE, deps(server))).toBe(0);
    expect(existsSync(m.sys('/etc/governagents/daemon.json'))).toBe(false);
    const hookKeys = (server.calls.find((c) => c.path.endsWith('/fleet/enroll'))!.body.runtimes as Array<{ publicKey: string }>).map((r) => r.publicKey);
    server.calls.length = 0;
    expect(await installMain([...BASE, '--daemon-user', 'governagentsd', '--daemon-group', 'swayantra'], deps(server))).toBe(0);
    const enroll = server.calls.filter((c) => c.path.endsWith('/fleet/enroll'));
    expect(enroll).toHaveLength(1);
    expect((enroll[0]!.body.runtimes as Array<{ publicKey: string }>).map((r) => r.publicKey)).toEqual(hookKeys);
    expect((enroll[0]!.body.runtimes as Array<{ daemonPublicKey?: string }>).every((r) => typeof r.daemonPublicKey === 'string')).toBe(true);
    expect(summaryOf().daemon!.keys.every((k) => k.status === 'added')).toBe(true);
  });

  it('a covered account outside the socket group fails the run and says how to add it; the installer never edits groups', async () => {
    const server = stubServer();
    const code = await installMain([...BASE, '--daemon-user', 'governagentsd', '--daemon-group', 'swayantra'], deps(server, { devGroups: [GID] }));
    expect(code).toBe(1);
    const s = summaryOf();
    expect(s.daemon).toMatchObject({ status: 'failed', accounts: [{ osUser: 'dev', inGroup: false }] });
    expect(s.daemon!.problems.join('\n')).toContain('usermod -aG swayantra dev');
    expect(execs.some((c) => c.join(' ').includes('usermod') || c.join(' ').includes('dseditgroup'))).toBe(false);
  });

  it('the socket group defaults to the daemon user\'s primary group', async () => {
    const server = stubServer();
    // dev is in the daemon user's primary group here.
    expect(await installMain([...BASE, '--daemon-user', 'governagentsd'], deps(server, { devGroups: [GID, DAEMON_GID] }))).toBe(0);
    expect(summaryOf().daemon).toMatchObject({ group: 'governagentsd', gid: DAEMON_GID, status: 'written' });
    expect(m.read('/etc/systemd/system/governagentsd.service')).toContain('\nGroup=governagentsd\n');
  });

  it('an answer that did not take the daemon key fails the account and leaves no key in place', async () => {
    const server = stubServer({ takeDaemonKey: false });
    expect(await installMain([...BASE, '--daemon-user', 'governagentsd', '--daemon-group', 'swayantra'], deps(server))).toBe(1);
    const s = summaryOf();
    expect(s.accounts[0]).toMatchObject({ osUser: 'dev', status: 'failed' });
    expect(s.accounts[0]!.detail).toContain('daemon-key-not-taken');
    expect(existsSync(m.sys(`/etc/governagents/daemon-keys/${UID}/claude-code.pem`))).toBe(false);
    expect(existsSync(m.sys(`/etc/governagents/keys/${UID}/claude-code.pem`))).toBe(false);
    expect(readdirSync(m.sys(`/etc/governagents/daemon-keys/${UID}`)).filter((f) => f.startsWith('.pending'))).toEqual([]);
    expect(existsSync(m.sys('/etc/systemd/system/governagentsd.service'))).toBe(false);
  });
});

describe('install --managed --daemon-user: macOS', () => {
  it('writes a LaunchDaemon with UserName and GroupName, the run directory under Application Support, and bootstraps it', async () => {
    const server = stubServer();
    const code = await installMain([...BASE, '--daemon-user', 'governagentsd', '--daemon-group', 'swayantra'], deps(server, { os: 'darwin' }));
    expect(err).toEqual([]);
    expect(code).toBe(0);
    const s = summaryOf();
    expect(s.daemon).toMatchObject({ user: 'governagentsd', group: 'swayantra', socket: '/Library/Application Support/GovernAgents/run/governagentsd.sock', unit: '/Library/LaunchDaemons/dev.governagents.governagentsd.plist', status: 'written' });
    const plist = m.read('/Library/LaunchDaemons/dev.governagents.governagentsd.plist');
    expect(plist).toContain('<key>UserName</key><string>governagentsd</string>');
    expect(plist).toContain('<key>GroupName</key><string>swayantra</string>');
    expect(plist).toContain(`<string>${MANAGED_BINARY}</string><string>daemon</string><string>--system</string>`);
    expect(ownerOf('/Library/Application Support/GovernAgents/run')).toEqual({ uid: DAEMON_UID, gid: SOCKET_GID });
    expect(ownerOf(`/etc/governagents/daemon-keys/${UID}/claude-code.pem`)).toEqual({ uid: DAEMON_UID, gid: DAEMON_GID });
    expect(execs).toEqual([['/bin/launchctl', 'print', 'system/dev.governagents.governagentsd'], ['/bin/launchctl', 'bootstrap', 'system', '/Library/LaunchDaemons/dev.governagents.governagentsd.plist']]);
    // A second run with a new group: the unit changed, so launchd reloads it.
    execs.length = 0;
    expect(await installMain([...BASE, '--daemon-user', 'governagentsd', '--daemon-group', 'governagentsd'], deps(server, { os: 'darwin', devGroups: [GID, DAEMON_GID] }))).toBe(0);
    expect(execs).toEqual([['/bin/launchctl', 'print', 'system/dev.governagents.governagentsd'], ['/bin/launchctl', 'bootout', 'system/dev.governagents.governagentsd'], ['/bin/launchctl', 'bootstrap', 'system', '/Library/LaunchDaemons/dev.governagents.governagentsd.plist']]);
  });
});

describe('install --managed --daemon-user: refusals (nothing written, nothing sent)', () => {
  const refused = async (args: string[], over: Parameters<typeof deps>[1] = {}) => {
    const server = stubServer();
    const code = await installMain([...BASE, ...args], deps(server, over));
    expect(code).toBe(1);
    expect(server.calls).toHaveLength(0);
    expect(existsSync(m.sys('/etc/governagents/config.json'))).toBe(false);
    expect(existsSync(m.sys('/etc/governagents/daemon.json'))).toBe(false);
    return err.at(-1)!;
  };
  it('a missing account (never created), root, a covered account, root\'s group, a lone --daemon-group', async () => {
    expect(await refused(['--daemon-user', 'nobody-here'])).toContain('the installer never creates an account');
    expect(await refused(['--daemon-user', 'root'])).toContain('separate, unprivileged account');
    expect(await refused(['--daemon-user', 'dev'])).toContain('an account the managed hooks cover');
    expect(await refused(['--daemon-user', 'governagentsd', '--daemon-group', 'wheel'])).toContain('root\'s group');
    expect(await refused(['--daemon-user', 'governagentsd', '--daemon-group', 'missing'])).toContain('not in the group database');
    expect(await refused(['--daemon-group', 'swayantra'])).toContain('--daemon-group goes with --daemon-user');
  });
  it('Windows: not supported (governagentsd runs per user there)', async () => {
    const text = await refused(['--daemon-user', 'governagentsd'], { platform: 'win32' } as never);
    expect(text).toContain('not supported on Windows');
    expect(text).toContain('macOS and Linux only');
    expect(text).toContain('is not supported on Windows');
    expect(text).not.toContain('waits on');
  });
  it('parses the flags; a flag without a value is a usage error', () => {
    expect(parseInstallArgs(['--managed', '--daemon-user', 'governagentsd', '--daemon-group', 'swayantra'])).toMatchObject({ daemonUser: 'governagentsd', daemonGroup: 'swayantra' });
    expect(parseInstallArgs(['--managed', '--daemon-user'])).toBeNull();
    expect(parseInstallArgs(['--managed', '--daemon-group', '--json'])).toBeNull();
  });
});
