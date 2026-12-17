import { afterEach, describe, expect, it } from 'bun:test';
import { mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createConnection, createServer } from 'node:net';
import { SessionRegistry, lookupProcess, type ProcessIdentity } from '../src/daemon/ancestry';
import { CredentialCache } from '../src/daemon/cache';
import { daemonExchange } from '../src/daemon/client';
import { DaemonError, parseDaemonRequest } from '../src/daemon/protocol';
import { HOOK_WRAPPER_COMMANDS, runtimeAncestor } from '../src/daemon/record';
import { startDaemonServer } from '../src/daemon/server';
import { DaemonService } from '../src/daemon/service';
import { daemonWriter } from '../src/writers/daemon';
import { PLATFORM_TABLES } from '../src/platform';
import { classifyCommand, leaseArgvOf } from '@governagents/policy/commands';
import { createHash } from 'node:crypto';
import { runHook } from '../src/hook/main';
import { generateAgentKeypair } from '@governagents/agent-identity';
import { decision, testLocalProfile, AGENT_ID, TENANT } from './helpers/control-plane';

const roots: string[] = [];
const servers: Array<{ stop(): void }> = [];
afterEach(() => { for (const s of servers.splice(0)) s.stop(); for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true }); });
function root() {
  const r = mkdtempSync(join(tmpdir(), 'daemon-')); roots.push(r); return r;
}
const credential = { leaseId: '00000000-0000-0000-0000-000000000001', provider: 'fixture', secret: 'fixture-only-short-lived', expiresAt: null, scope: {} };
const live = { status: 'issued', killSwitch: false, agentStatus: 'active', sessionOpen: false };
function sessions() {
  return new SessionRegistry((pid) => pid === 11 ? { pid, parent: 10, started: 'child' } : pid === 10 ? { pid, parent: 1, started: 'runtime' } : null);
}

describe('lease daemon (7.2.2)', () => {
  it('accepts only the three strict operations, never an arbitrary signer', () => {
    expect(parseDaemonRequest({ op: 'fetch', source: 'aws', argv: ['aws', 's3', 'ls'] }).op).toBe('fetch');
    expect(() => parseDaemonRequest({ op: 'sign', body: 'anything' })).toThrow('only record-session');
    expect(() => parseDaemonRequest({ op: 'fetch', source: 'aws', argv: ['aws'], url: 'https://evil.test' })).toThrow();
    expect(parseDaemonRequest({ op: 'scan', output: 'fixture output' })).toEqual({ op: 'scan', output: 'fixture output' });
    expect(() => parseDaemonRequest({ op: 'scan', output: '', sessionId: 'foreign' })).toThrow();
  });
  it('binds process ancestry including process incarnation, not a PID supplied by a helper', () => {
    const registry = sessions();
    expect(() => registry.resolve(11)).toThrow('no Govern Agents lease');
    expect(() => registry.record(11, 22, 's', 'claude-code')).toThrow('runtime-not-ancestor');
    registry.record(11, 10, 's', 'claude-code');
    expect(registry.resolve(11).sessionId).toBe('s');
    let started = 'first';
    const reused = new SessionRegistry((pid) => ({ pid, parent: 1, started }));
    reused.record(10, 10, 'old', 'claude-code');
    started = 'new';
    expect(() => reused.resolve(10)).toThrow('no Govern Agents lease');
    expect(lookupProcess(process.pid)?.parent).toBe(process.ppid);
  });
  it('checks status on every memory hit, evicts on release, kill, suspension or failed status; expires locally', async () => {
    let now = 1000, checks = 0;
    for (const status of [{ ...live, status: 'released' }, { ...live, killSwitch: true }, { ...live, agentStatus: 'suspended' }]) {
      const cache = new CredentialCache(() => now);
      cache.put('x', credential, 2000);
      expect(await cache.get('x', async () => { checks++; return live; })).toEqual(credential);
      await expect(cache.get('x', async () => status)).rejects.toThrow('lease-released');
      expect(await cache.get('x', async () => live)).toBeNull();
    }
    expect(checks).toBe(3);
    const cache = new CredentialCache(() => now);
    cache.put('x', credential, 2000);
    await expect(cache.get('x', async () => { throw new Error('offline'); })).rejects.toThrow('status could not be verified');
    expect(await cache.get('x', async () => live)).toBeNull();
    cache.put('x', credential, 2000);
    now = 2000;
    await expect(cache.get('x', async () => live)).rejects.toThrow('lease-released');
  });
  it('mints once across concurrent helpers, then verifies each cache hit; propagates ambiguity and no-lease', async () => {
    let fetches = 0, checks = 0;
    const registry = sessions();
    registry.record(11, 10, 'session', 'claude-code');
    const service = new DaemonService({ async request(runtime, method, suffix, body) {
      expect(runtime).toBe('claude-code');
      if (method === 'GET') { checks++; return live; }
      expect(suffix).toBe('/leases/fetch');
      expect(body?.sessionId).toBe('session');
      expect(Object.keys(body!).sort()).toEqual(['argvHash', 'sessionId', 'source']);
      fetches++;
      await Bun.sleep(5);
      return { kind: 'issued', ...credential, leaseExpiresAt: new Date(Date.now() + 60_000).toISOString() };
    } }, 'test', registry);
    const request = { op: 'fetch' as const, source: 'aws', argv: ['aws', 's3', 'ls'] };
    const replies = await Promise.all([service.handle(request, 11), service.handle(request, 11)]);
    expect(replies.every((r) => r.ok)).toBe(true);
    expect(fetches).toBe(1); expect(checks).toBe(1);
    await service.handle(request, 11);
    expect(checks).toBe(2);
    for (const code of ['lease-ambiguous', 'no-lease']) {
      const refused = new DaemonService({ request: async () => { throw new DaemonError(code); } }, 'test', registry);
      await expect(refused.handle(request, 11)).rejects.toThrow(code);
    }
  });
  it('asks with the argv hash the lease step binds: git by its name alone, whichever path the helper or the exec wrapper presents (review)', async () => {
    const hashes: string[] = [];
    const registry = sessions();
    registry.record(11, 10, 'session', 'claude-code');
    const service = new DaemonService({ async request(_runtime, method, _suffix, body) {
      if (method === 'GET') return live;
      hashes.push(String(body?.argvHash));
      return { kind: 'issued', ...credential, leaseExpiresAt: new Date(Date.now() + 60_000).toISOString() };
    } }, 'test', registry);
    // The lease step's hash for `/usr/bin/git push origin main` (packages/mcp-gateway/src/steps/lease.ts).
    const leaseHash = createHash('sha256').update(JSON.stringify(leaseArgvOf(['/usr/bin/git', 'push', 'origin', 'main']))).digest('hex');
    for (const [i, argv] of [['git', 'push', 'origin', 'main'], ['/usr/bin/git', 'push', 'origin', 'main']].entries()) {
      expect((await service.handle({ op: 'fetch', source: `github-${i}`, argv }, 11)).ok).toBe(true);
    }
    expect(hashes).toEqual([leaseHash, leaseHash]);
    // Another program is still bound as written.
    await service.handle({ op: 'fetch', source: 'kube', argv: ['/usr/local/bin/kubectl', 'get', 'pods'] }, 11);
    expect(hashes[2]).toBe(createHash('sha256').update(JSON.stringify(['/usr/local/bin/kubectl', 'get', 'pods'])).digest('hex'));
  });
  it('uses real kernel peer PID/UID, socket 0600 and directory 0700; refuses generic sign', async () => {
    const home = root(), socket = home + '/run/s.sock', errors: string[] = [], peers: number[] = [];
    const server = startDaemonServer({ socket, uid: process.getuid!(), version: 'fixture',
      handle: async (_request, pid) => { peers.push(pid); return { ok: true, version: 'fixture' }; }, onError: (e) => errors.push(e),
    });
    servers.push(server);
    expect(statSync(home + '/run').mode & 0o777).toBe(0o700);
    expect(statSync(socket).mode & 0o777).toBe(0o600);
    expect(await daemonExchange(socket)).toEqual({ version: 'fixture' });
    expect(await daemonExchange(socket, { op: 'record-session', runtimePid: process.pid, runtime: 'claude-code', sessionId: 'fixture' })).toEqual({ ok: true, version: 'fixture' });
    expect(peers).toEqual([process.pid]);
    const response = await new Promise<string>((resolve, reject) => {
      const client = createConnection(socket); let data = '', wrote = false;
      client.on('error', reject);
      client.on('data', (chunk) => {
        data += chunk.toString();
        if (!wrote && data.includes('\n')) { wrote = true; data = ''; client.write('{"op":"sign","body":"arbitrary"}\n'); }
        else if (wrote && data.includes('\n')) { client.destroy(); resolve(data); }
      });
    });
    expect(JSON.parse(response).code).toBe('invalid-request');
    expect(errors).toEqual([]);
  });
  it('has idempotent launchd/systemd plans, refuses edited services and removes owned units', async () => {
    for (const os of ['darwin', 'linux'] as const) {
      const home = root(), calls: string[][] = [];
      const writer = daemonWriter({ mode: 'user', platform: PLATFORM_TABLES[os], paths: { home, env: {} }, binary: '/opt/SwaYantra app/swayantra',
        exec: (_file, args) => { calls.push([...args]); return { status: 0, stdout: '', stderr: '' }; } });
      const plan = await writer.plan();
      expect(plan.files[0]!.after).toContain(os === 'darwin' ? 'ProgramArguments' : 'ExecStart=');
      await writer.apply(plan);
      expect((await writer.plan()).changed).toBe(false);
      expect((await writer.verify()).ok).toBe(true);
      expect((await writer.remove()).deleted).toHaveLength(1);
      expect(calls.length).toBeGreaterThan(1);
    }
  });
  it('preserves a credential when a UTF-8 sequence is split between socket frames', async () => {
    const socket = root() + '/utf8.sock';
    const text = JSON.stringify({ ok: true, version: 'fixture', credential: { ...credential, secret: 'fixture-\u20ac' } }) + '\n';
    const bytes = Buffer.from(text), split = bytes.indexOf(Buffer.from('\u20ac')) + 1;
    const server = createServer((peer) => {
      peer.write('{"version":"fixture"}\n');
      peer.once('data', () => { peer.write(bytes.subarray(0, split)); setTimeout(() => peer.end(bytes.subarray(split)), 10); });
    });
    await new Promise<void>((resolve) => server.listen(socket, resolve));
    try {
      expect(await daemonExchange(socket, { op: 'fetch', source: 'fixture', argv: ['git'] })).toMatchObject({ credential: { secret: 'fixture-\u20ac' } });
    } finally { await new Promise<void>((resolve) => server.close(() => resolve())); }
  });
  it('records a Claude Code hook session and lets a stub helper fetch through the actual socket', async () => {
    const socket = root() + '/s.sock';
    const service = new DaemonService({ request: async () => ({ kind: 'issued', ...credential, leaseExpiresAt: new Date(Date.now() + 60_000).toISOString() }) }, 'fixture');
    const server = startDaemonServer({ socket, uid: process.getuid!(), version: 'fixture',
      handle: (request, pid) => service.handle(request, pid), onError: (code) => { throw new Error(code); } });
    servers.push(server);
    const started = performance.now();
    const result = await runHook(['claude-code', '--timeout', '10'], {
      readStdin: async () => JSON.stringify({ hook_event_name: 'SessionStart', session_id: 'stub-session', cwd: '/workspace/fixture', source: 'startup' }),
      write: async () => {}, now: () => performance.now() - started, setTimer: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); },
    }, {
      loadConfig: () => ({ ok: true, config: { source: 'user', path: '/fixture/config.json', origin: 'https://fixture.invalid', tenant: 'fixture', agentId: 'fixture', keyPath: '/fixture/key.pem', pinnedHost: 'fixture.invalid', bundlePublicKeys: [], caFile: null, osUser: 'fixture' } }),
      readKey: () => ({ ok: false, reason: 'no network heartbeat in this fixture' }),
      recordSession: async (sessionId, runtime) => {
        expect(await daemonExchange(socket, { op: 'record-session', sessionId, runtime, runtimePid: process.pid })).toMatchObject({ ok: true });
      },
    });
    expect(result.exitCode).toBe(0);
    const reply = await daemonExchange(socket, { op: 'fetch', source: 'fixture', argv: ['git', 'push'] });
    expect(reply).toMatchObject({ ok: true, credential: { leaseId: credential.leaseId } });
  });
  it('classifies stopping the daemon as critical self-tamper', () => {
    const result = classifyCommand('killall swayantrad');
    expect(JSON.stringify(result)).toContain('agent.self-tamper');
    expect(JSON.stringify(result)).toContain('critical');
  });
  it('scans locally, returns lease ids only, isolates sessions, detects provider parts and evicts findings', async () => {
    const registry = sessions();
    registry.record(11, 10, 'scan-session', 'claude-code');
    const cache = new CredentialCache(), context = JSON.stringify(['claude-code', 'scan-session']);
    const foreign = { ...credential, leaseId: '00000000-0000-0000-0000-000000000002' };
    const aws = { ...credential, leaseId: '00000000-0000-0000-0000-000000000003', provider: 'aws-sts',
      secret: JSON.stringify({ accessKeyId: 'fixture-access-key-id', secretAccessKey: 'fixture-secret-part', sessionToken: 'fixture-session-part' }) };
    const pg = { ...credential, leaseId: '00000000-0000-0000-0000-000000000004', provider: 'postgres-role', secret: 'postgres://fixture:fixture-password@db.example.com/db' };
    for (const [binding, value, session] of [['one', credential, context], ['foreign', foreign, 'other-session'], ['aws', aws, context], ['pg', pg, context]] as const) cache.put(binding, value, Date.now() + 60_000, session);
    let network = 0;
    const service = new DaemonService({ request: async () => { network++; throw new Error('scan must not use the control plane'); } }, 'fixture', registry, cache);
    const reply = await service.handle({ op: 'scan', output: `${credential.secret}\nfixture-secret-part\nfixture-password` }, 11);
    expect(reply).toEqual({ ok: true, version: 'fixture', leakedLeaseIds: [credential.leaseId, aws.leaseId, pg.leaseId] });
    expect(JSON.stringify(reply)).not.toContain(credential.secret);
    expect(await service.handle({ op: 'scan', output: credential.secret }, 11)).toEqual({ ok: true, version: 'fixture', leakedLeaseIds: [] });
    expect(await cache.get('foreign', async () => live)).toEqual(foreign);
    expect(network).toBe(0);
  });
  it('sends only the local leak ids and summary, never output, and still reports completion if scanning fails', async () => {
    const key = generateAgentKeypair();
    for (const unavailable of [false, true]) {
      const posts: string[] = [], scans: string[] = [], started = performance.now();
      const output = 'fixture-output-containing-' + credential.secret;
      const result = await runHook(['claude-code', '--timeout', '10'], {
        readStdin: async () => JSON.stringify({ hook_event_name: 'PostToolUse', session_id: 'fixture-session', cwd: '/workspace/fixture', tool_name: 'Read', tool_use_id: 'fixture-tool', tool_input: { file_path: '/workspace/fixture/a.txt' }, tool_response: { content: output } }),
        write: async () => {}, now: () => performance.now() - started,
        setTimer: (fn, ms) => { const timer = setTimeout(fn, ms); return () => clearTimeout(timer); },
      }, {
        loadConfig: () => ({ ok: true, config: { source: 'user', path: '/fixture/config.json', origin: 'https://fixture.invalid', tenant: TENANT, agentId: AGENT_ID, keyPath: '/fixture/key.pem', pinnedHost: 'fixture.invalid', bundlePublicKeys: [], caFile: null, osUser: 'fixture' } }),
        readKey: () => ({ ok: true, pem: key.privateKeyPem }),
        localContext: () => ({}),
        scanOutput: async (text) => { scans.push(text); if (unavailable) throw new Error('fixture unavailable'); return [credential.leaseId]; },
        fetch: async (_url, init) => {
          if (init.method === 'GET') return { status: 200, headers: new Headers(), text: async () => JSON.stringify(testLocalProfile()) };
          posts.push(String(init.body));
          return { status: 200, headers: new Headers(), text: async () => JSON.stringify(decision({ outcome: 'allow' })) };
        },
      });
      expect(result.exitCode).toBe(0);
      expect(scans[0]).toContain(output);
      expect(posts).toHaveLength(1);
      expect(posts[0]).not.toContain(output);
      expect(posts[0]).not.toContain(credential.secret);
      const summary = JSON.parse(posts[0]!).swayantra_output;
      expect(summary.leakedLeaseIds).toEqual(unavailable ? undefined : [credential.leaseId]);
      expect(summary.sha256).toMatch(/^[a-f0-9]{64}$/);
      if (unavailable) expect(result.stderr).toContain('completion still requests lease release');
    }
  });
});

describe('the hook\'s runtime ancestor (start-up)', () => {
  // The hook's `sh -c` (50) under the runtime (40), under a terminal's shell (30), a login (20) and launchd (1).
  const CHAIN: Readonly<Record<number, { parent: number; comm: string }>> = { 50: { parent: 40, comm: '/bin/sh' }, 40: { parent: 30, comm: 'claude' }, 30: { parent: 20, comm: 'zsh' }, 20: { parent: 1, comm: 'login' } };
  /** A registry and a command reader over CHAIN that record what they were asked; `failAt` throws for that pid, as `ps` can. */
  function counted(failAt?: number) {
    const looked: number[] = [];
    const named: number[] = [];
    const registry = new SessionRegistry((pid): ProcessIdentity | null => {
      looked.push(pid);
      if (pid === failAt) throw new DaemonError('process-lookup-failed');
      const p = CHAIN[pid];
      return p ? { pid, parent: p.parent, started: `t${pid}` } : null;
    });
    const command = (pid: number): string => { named.push(pid); return CHAIN[pid]!.comm; };
    return { registry, command, looked, named };
  }

  it('reads the chain only up to the first process that is not a wrapper, not every ancestor up to pid 1', () => {
    // Before the start-up fix the hook read all four ancestors (one `ps` each on macOS), then their commands.
    const c = counted();
    expect(runtimeAncestor({ ppid: 50, registry: c.registry, command: c.command })).toBe(40);
    expect(c.looked).toEqual([50, 40]);
    expect(c.named).toEqual([50, 40]);
    // the runtime itself as the parent: one lookup and one command
    const direct = counted();
    expect(runtimeAncestor({ ppid: 40, registry: direct.registry, command: direct.command })).toBe(40);
    expect(direct.looked).toEqual([40]);
  });

  it('a failing lookup below the runtime still fails; one above it is never made', () => {
    const below = counted(50);
    expect(() => runtimeAncestor({ ppid: 50, registry: below.registry, command: below.command })).toThrow(DaemonError);
    const above = counted(30);
    expect(runtimeAncestor({ ppid: 50, registry: above.registry, command: above.command })).toBe(40);
    expect(above.looked).not.toContain(30);
  });

  it('only wrappers, or a parent that is gone, is no runtime', () => {
    const shells = new SessionRegistry((pid) => (pid === 9 ? { pid, parent: 8, started: 'a' } : pid === 8 ? { pid, parent: 1, started: 'b' } : null));
    expect(runtimeAncestor({ ppid: 9, registry: shells, command: () => 'bash' })).toBeNull();
    expect(runtimeAncestor({ ppid: 77, registry: shells, command: () => 'claude' })).toBeNull();
    expect(HOOK_WRAPPER_COMMANDS).toEqual(['sh', 'bash', 'zsh', 'dash', 'fish', 'env', 'timeout']);
  });

  it('walk() yields what ancestors() returns, one lookup per step asked for', () => {
    const c = counted();
    expect(c.registry.ancestors(50).map((p) => p.pid)).toEqual([50, 40, 30, 20]);
    const lazy = counted();
    const walk = lazy.registry.walk(50);
    expect(walk.next().value?.pid).toBe(50);
    expect(lazy.looked).toEqual([50]);
    expect([...walk].map((p) => p.pid)).toEqual([40, 30, 20]);
    // a reused pid (a parent created after its child) still ends the walk
    const reused = new SessionRegistry((pid) => (pid === 5 ? { pid, parent: 4, started: 'c', created: 10n } : pid === 4 ? { pid, parent: 1, started: 'p', created: 20n } : null));
    expect(reused.ancestors(5).map((p) => p.pid)).toEqual([5]);
    expect([...reused.walk(5)].map((p) => p.pid)).toEqual([5]);
  });
});
