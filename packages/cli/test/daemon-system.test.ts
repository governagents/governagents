/**
 * Enterprise part: the managed install's lease daemon run as a separate daemon user
 * (`governagents daemon --system`, `../src/daemon/system-config.ts`), on fakes and a real unix socket owned by this test.
 *
 *   - the daemon file is trusted only root-owned and not writable by group or others, and must never name root, the
 *     daemon user as a served account, or a relative socket;
 *   - the helpers and the hook use its socket when it exists, the user daemon's otherwise, and nothing when it is broken;
 *   - sessions and cached credentials are each account's own (the peer's kernel uid);
 *   - the control plane is called with the daemon key of the agent the managed config signs that runtime as, never the
 *     developer's hook key, and only for an account the file serves;
 *   - the server takes a run directory `user:group` 0750, makes the socket 0660 in the group, and serves only allowed uids;
 *   - doctor reports the separate daemon user (macOS and Linux only).
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateAgentKeypair, HEADER_KEY_ID, verifySignedRequest } from '@governagents/agent-identity';
import { daemonMain } from '../src/commands/daemon';
import { SessionRegistry } from '../src/daemon/ancestry';
import { daemonExchange } from '../src/daemon/client';
import { systemDaemonApi } from '../src/daemon/control-plane';
import { daemonSocketPath } from '../src/daemon/paths';
import { startDaemonServer } from '../src/daemon/server';
import { DaemonService } from '../src/daemon/service';
import { daemonConfigText, daemonKeyForAgent, daemonSocketFor, loadDaemonConfig, parseDaemonConfig, type ManagedDaemonConfig } from '../src/daemon/system-config';
import type { DoctorContext } from '../src/doctor/context';
import { daemon as daemonCheck } from '../src/doctor/checks/daemon';
import type { FileFacts, HookConfig } from '../src/hook/config';
import { daemonUnitText } from '../src/managed/daemon-user';

const AGENT = '50000000-0000-4000-8000-000000000000';
const CURSOR_AGENT = '50000000-0000-4000-8000-000000000001';
const config = (over: Partial<ManagedDaemonConfig> = {}): ManagedDaemonConfig => ({
  version: 1, tenant: 'acme', pinnedHost: 'app.example.test', user: 'governagentsd', uid: 991, group: 'swayantra', gid: 992, socket: '/var/lib/governagents/run/governagentsd.sock',
  accounts: { dev: { uid: 1001, keys: { 'claude-code': { agentId: AGENT, keyPath: '/etc/governagents/daemon-keys/1001/claude-code.pem', keyId: '70000000-0000-4000-8000-000000000000' } } } },
  ...over,
});
const facts = (over: Partial<FileFacts> = {}): FileFacts => ({ isFile: true, isDirectory: false, isSymlink: false, uid: 0, mode: 0o100644, size: 100, ...over });
const dirFacts = (over: Partial<FileFacts> = {}): FileFacts => ({ isFile: false, isDirectory: true, isSymlink: false, uid: 0, mode: 0o40755, size: 0, ...over });

describe('the daemon file (7.5.1)', () => {
  it('round-trips; refuses root, the daemon user as a served account, a duplicate uid and a relative socket', () => {
    expect(parseDaemonConfig(daemonConfigText(config()))).toEqual({ ok: true, config: config() });
    for (const bad of [
      config({ uid: 0 }),
      config({ gid: 0 }),
      config({ socket: 'run/governagentsd.sock' }),
      config({ user: 'not a name' }),
      config({ accounts: { dev: { uid: 991, keys: {} } } }),
      config({ accounts: { dev: { uid: 1001, keys: {} }, other: { uid: 1001, keys: {} } } }),
      config({ accounts: { dev: { uid: 1001, keys: { 'claude-code': { agentId: 'x', keyPath: '/k' } } } } }),
      config({ accounts: { dev: { uid: 1001, keys: { 'claude-code': { agentId: AGENT, keyPath: 'relative.pem' } } } } }),
    ]) expect(() => daemonConfigText(bad)).toThrow('refusing to write');
  });

  it('is trusted only root-owned, not writable by group or others, in a root-owned directory; absent is null', () => {
    const text = daemonConfigText(config());
    const fs = (file: FileFacts, dir: FileFacts = dirFacts()) => ({ lstat: () => file, stat: () => dir, readFile: () => text });
    const at = { path: '/etc/governagents/daemon.json', ownerUid: 0 };
    expect(loadDaemonConfig(at, fs(facts()))).toMatchObject({ ok: true, config: { user: 'governagentsd' } });
    expect(loadDaemonConfig(at, fs(facts({ uid: 1001 })))).toMatchObject({ ok: false, reason: expect.stringContaining('must be owned by root') });
    expect(loadDaemonConfig(at, fs(facts({ mode: 0o100664 })))).toMatchObject({ ok: false, reason: expect.stringContaining('writable by group or others') });
    expect(loadDaemonConfig(at, fs(facts({ isSymlink: true })))).toMatchObject({ ok: false });
    expect(loadDaemonConfig(at, fs(facts(), dirFacts({ mode: 0o40777 })))).toMatchObject({ ok: false });
    const absent = { lstat: () => { throw Object.assign(new Error('no'), { code: 'ENOENT' }); }, stat: () => dirFacts(), readFile: () => '' };
    expect(loadDaemonConfig(at, absent)).toBeNull();
  });

  it('the helpers and the hook use its socket when it exists, the user daemon\'s otherwise, and nothing when it is broken', () => {
    expect(daemonSocketFor({ home: '/home/dev' }, () => null)).toBe(daemonSocketPath('/home/dev'));
    expect(daemonSocketFor({ home: '/home/dev' }, () => ({ ok: true, config: config() }))).toBe('/var/lib/governagents/run/governagentsd.sock');
    expect(() => daemonSocketFor({ home: '/home/dev' }, () => ({ ok: false, reason: 'governagentsd: tampered' }))).toThrow('no credential is fetched');
    expect(daemonKeyForAgent(config().accounts.dev!, AGENT.toUpperCase())).toMatchObject({ keyPath: '/etc/governagents/daemon-keys/1001/claude-code.pem' });
    expect(daemonKeyForAgent(config().accounts.dev!, CURSOR_AGENT)).toBeNull();
  });

  it('the units run governagents daemon --system as the daemon user in its group; odd names are refused', () => {
    const linux = daemonUnitText('linux', { user: '_governagentsd', group: 'swayantra' }, '/usr/local/lib/governagents/governagents');
    expect(linux).toContain('\nUser=_governagentsd\nGroup=swayantra\nExecStart=/usr/bin/env -i /usr/local/lib/governagents/governagents daemon --system\n');
    const mac = daemonUnitText('darwin', { user: '_governagentsd', group: 'swayantra' }, '/usr/local/lib/governagents/governagents');
    expect(mac).toContain('<key>UserName</key><string>_governagentsd</string><key>GroupName</key><string>swayantra</string>');
    expect(() => daemonUnitText('linux', { user: 'evil\nUser=root', group: 'x' }, '/b')).toThrow();
    expect(() => daemonUnitText('linux', { user: 'ok', group: 'ok' }, '/opt/my app/swayantra')).toThrow();
  });
});

describe('the system daemon serves each account as itself (7.5.1)', () => {
  const credential = { leaseId: '00000000-0000-0000-0000-000000000001', provider: 'fixture', secret: 'fixture-only-short-lived', expiresAt: null, scope: {} };
  const lookup = (pid: number) => (pid === 11 || pid === 21 ? { pid, parent: 10, started: 'child' } : pid === 10 ? { pid, parent: 1, started: 'runtime' } : null);

  it('a session recorded by one account is not found by another; the user daemon (no uid) is unchanged', () => {
    const registry = new SessionRegistry(lookup);
    registry.record(11, 10, 'alice-session', 'claude-code', 1001);
    expect(registry.resolve(11, 1001).sessionId).toBe('alice-session');
    expect(() => registry.resolve(21, 1002)).toThrow('no Govern Agents lease');
    expect(() => registry.resolve(11)).toThrow('no Govern Agents lease');
    registry.record(11, 10, 'bob-session', 'claude-code', 1002);
    expect(registry.resolve(11, 1001).sessionId).toBe('alice-session');
    expect(registry.resolve(21, 1002).sessionId).toBe('bob-session');
  });

  it('two accounts with the same session id and runtime never share a cached credential; each call names its peer', async () => {
    const registry = new SessionRegistry(lookup);
    registry.record(11, 10, 'same', 'claude-code', 1001);
    registry.record(21, 10, 'same', 'claude-code', 1002);
    const peers: Array<number | undefined> = [];
    const service = new DaemonService({ async request(_runtime, method, _suffix, _body, peerUid) {
      peers.push(peerUid);
      if (method === 'GET') return { status: 'issued', killSwitch: false, agentStatus: 'active', sessionOpen: false };
      return { kind: 'issued', ...credential, ...(peerUid === 1001 ? {} : { leaseId: '00000000-0000-0000-0000-000000000002', secret: 'fixture-bob-only' }), leaseExpiresAt: new Date(Date.now() + 60_000).toISOString() };
    } }, 'fixture', registry);
    const fetch = { op: 'fetch' as const, source: 'github', argv: ['git', 'push'] };
    expect(await service.handle(fetch, 11, 1001)).toMatchObject({ credential: { leaseId: credential.leaseId } });
    expect(await service.handle(fetch, 21, 1002)).toMatchObject({ credential: { leaseId: '00000000-0000-0000-0000-000000000002' } });
    expect(peers).toEqual([1001, 1002]);
    // Bob's scan never finds Alice's credential.
    expect(await service.handle({ op: 'scan', output: credential.secret }, 21, 1002)).toMatchObject({ leakedLeaseIds: [] });
    expect(await service.handle({ op: 'scan', output: credential.secret }, 11, 1001)).toMatchObject({ leakedLeaseIds: [credential.leaseId] });
  });

  it('signs with the daemon key of the agent the managed config signs that runtime as; refuses an unserved account, the daemon user, a missing key, a user config and another workspace', async () => {
    const daemonKey = generateAgentKeypair(), hookKey = generateAgentKeypair();
    const managed = (over: Partial<HookConfig> = {}): HookConfig => ({ source: 'managed', path: '/etc/governagents/config.json', origin: 'https://app.example.test', tenant: 'acme', agentId: AGENT, keyPath: '/etc/governagents/keys/1001/claude-code.pem', pinnedHost: 'app.example.test', bundlePublicKeys: [], caFile: null, osUser: 'dev', runtimeAgents: { 'claude-code': { agentId: AGENT, keyPath: '/etc/governagents/keys/1001/claude-code.pem' }, cursor: { agentId: CURSOR_AGENT, keyPath: '/etc/governagents/keys/1001/cursor.pem' } }, ...over });
    const sent: Array<{ url: string; headers: Record<string, string>; body: string }> = [];
    const keysRead: string[] = [];
    let hookConfig = managed();
    const api = systemDaemonApi({
      daemon: config(),
      loadConfig: (account) => { expect(account).toMatchObject({ name: 'dev', uid: 1001 }); return { ok: true, config: hookConfig }; },
      readKey: (p) => { keysRead.push(p); return { ok: true, pem: p.includes('daemon-keys') ? daemonKey.privateKeyPem : hookKey.privateKeyPem }; },
      fetch: async (url, init) => { sent.push({ url, headers: init.headers as Record<string, string>, body: String(init.body ?? '') }); return { status: 200, headers: new Headers(), text: async () => '{"kind":"issued"}' }; },
    });
    expect(await api.request('claude-code', 'POST', '/leases/fetch', { sessionId: 's', source: 'github', argvHash: 'a'.repeat(64) }, 1001)).toEqual({ kind: 'issued' });
    expect(keysRead).toEqual(['/etc/governagents/daemon-keys/1001/claude-code.pem']);
    const call = sent[0]!;
    expect(call.url).toBe('https://app.example.test/t/acme/broker/leases/fetch');
    expect(call.headers[HEADER_KEY_ID]).toBe('70000000-0000-4000-8000-000000000000');
    const header = (n: string) => call.headers[n.toLowerCase()] ?? call.headers[n];
    expect(verifySignedRequest({ method: 'POST', path: '/t/acme/broker/leases/fetch', body: call.body, header, publicKey: daemonKey.publicKey }).ok).toBe(true);
    expect(verifySignedRequest({ method: 'POST', path: '/t/acme/broker/leases/fetch', body: call.body, header, publicKey: hookKey.publicKey }).ok).toBe(false);
    await expect(api.request('claude-code', 'GET', '/leases/x/status', undefined, 1002)).rejects.toThrow('not served');
    await expect(api.request('claude-code', 'GET', '/leases/x/status', undefined, 991)).rejects.toThrow('not served');
    await expect(api.request('claude-code', 'GET', '/leases/x/status')).rejects.toThrow('peer account is unknown');
    await expect(api.request('cursor', 'GET', '/leases/x/status', undefined, 1001)).rejects.toThrow('no daemon key for this agent');
    hookConfig = managed({ source: 'user' });
    await expect(api.request('claude-code', 'GET', '/leases/x/status', undefined, 1001)).rejects.toThrow('managed configuration only');
    hookConfig = managed({ tenant: 'other' });
    await expect(api.request('claude-code', 'GET', '/leases/x/status', undefined, 1001)).rejects.toThrow('another workspace');
    expect(keysRead).toHaveLength(1);
  });
});

describe('the system daemon\'s socket (7.5.1)', () => {
  const roots: string[] = [];
  const servers: Array<{ stop(): void }> = [];
  afterEach(() => { for (const s of servers.splice(0)) s.stop(); for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true }); });
  const runDir = () => {
    const r = mkdtempSync(join(tmpdir(), 'sysd-')); roots.push(r);
    const dir = r + '/run';
    mkdirSync(dir); chmodSync(dir, 0o750);
    return { dir, gid: statSync(dir).gid };
  };

  it('takes a run directory user:group 0750, makes the socket 0660 in the group and serves only allowed uids, each as itself', async () => {
    const { dir, gid } = runDir();
    const uid = process.getuid!();
    const peers: Array<[number, number]> = [];
    let allow = true;
    const server = startDaemonServer({ socket: dir + '/s.sock', uid, group: gid, version: 'fixture', allowPeer: (u) => allow && u === uid,
      handle: async (_request, pid, peerUid) => { peers.push([pid, peerUid]); return { ok: true, version: 'fixture' }; }, onError: (e) => { throw new Error(e); } });
    servers.push(server);
    const sock = statSync(dir + '/s.sock');
    expect(sock.mode & 0o777).toBe(0o660);
    expect(sock.gid).toBe(gid);
    expect(statSync(dir).mode & 0o777).toBe(0o750);
    expect(await daemonExchange(dir + '/s.sock', { op: 'record-session', runtimePid: process.pid, runtime: 'claude-code', sessionId: 'fixture' })).toEqual({ ok: true, version: 'fixture' });
    expect(peers).toEqual([[process.pid, uid]]);
    allow = false;
    await expect(daemonExchange(dir + '/s.sock', undefined, 1000)).rejects.toThrow();
  });

  it('refuses a run directory writable by the group, open to others, of another group, or missing (never created)', () => {
    const uid = process.getuid!();
    for (const mode of [0o770, 0o755]) {
      const { dir, gid } = runDir();
      chmodSync(dir, mode);
      expect(() => startDaemonServer({ socket: dir + '/s.sock', uid, group: gid, version: 'x', handle: async () => ({ ok: true, version: 'x' }), onError: () => {} })).toThrow('unsafe-socket-directory');
    }
    const { dir, gid } = runDir();
    expect(() => startDaemonServer({ socket: dir + '/s.sock', uid, group: gid + 1, version: 'x', handle: async () => ({ ok: true, version: 'x' }), onError: () => {} })).toThrow('unsafe-socket-directory');
    expect(() => startDaemonServer({ socket: dir + '/missing/s.sock', uid, group: gid, version: 'x', handle: async () => ({ ok: true, version: 'x' }), onError: () => {} })).toThrow('unsafe-socket-directory');
  });

  it('governagents daemon --system: a usage error for other words; refused without the daemon file', async () => {
    expect(await daemonMain(['--system', '--nope'])).toBe('usage');
    expect(await daemonMain(['--system', '--system'])).toBe('usage');
  });
});

describe('doctor and the separate daemon user (7.5.1)', () => {
  const ctx = (over: Partial<DoctorContext>): DoctorContext => ({ uid: 1001, paths: { home: '/home/dev', env: {} }, build: { version: '0.2.0' }, fs: {}, systemPath: (p: string) => p, ...over }) as unknown as DoctorContext;
  it('reports the daemon user (macOS and Linux only), an unserved account, an unsafe socket and a broken file', async () => {
    const ok = await daemonCheck.run(ctx({ daemonConfig: () => ({ ok: true, config: config() }), daemonProbe: async () => ({ version: '0.2.0', mode: 0o140660, uid: 991 }) }));
    expect(ok).toEqual([expect.objectContaining({ status: 'ok', path: '/var/lib/governagents/run/governagentsd.sock', message: expect.stringContaining('separate daemon user governagentsd (macOS and Linux only)') })]);
    const user = await daemonCheck.run(ctx({ uid: 1002, daemonConfig: () => ({ ok: true, config: config() }), daemonProbe: async () => ({ version: '0.2.0', mode: 0o140660, uid: 991 }) }));
    expect(user[0]).toMatchObject({ status: 'warn', message: expect.stringContaining('does not serve this account') });
    const unsafe = await daemonCheck.run(ctx({ daemonConfig: () => ({ ok: true, config: config() }), daemonProbe: async () => ({ version: '0.2.0', mode: 0o140666, uid: 991 }) }));
    expect(unsafe[0]).toMatchObject({ status: 'fail' });
    const broken = await daemonCheck.run(ctx({ daemonConfig: () => ({ ok: false, reason: 'governagentsd: tampered' }) }));
    expect(broken[0]).toMatchObject({ status: 'fail', message: expect.stringContaining('fetch nothing') });
    // No daemon file: the user daemon's check, as before.
    const plain = await daemonCheck.run(ctx({ daemonConfig: () => null, daemonProbe: async () => ({ version: '0.2.0', mode: 0o140600, uid: 1001 }) }));
    expect(plain[0]).toMatchObject({ status: 'ok', message: expect.stringContaining('same-uid hygiene only') });
  });
});
