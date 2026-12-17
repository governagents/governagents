/**
 * `governagents install --managed --sandbox --egress-host <host>`: the flags, their refusals (no
 * `--egress-host`, a wildcard or a path, `--sandbox` with `--no-sandbox`, a `--runtime` list without Claude Code), the
 * drop-in an install writes with and without them, the summary's note when the egress host is the shared API host, and
 * that `--exec-wrapper` is not a flag while the CLAUDE_CODE_SHELL_PREFIX spike has not passed.
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { SHELL_PREFIX_SPIKE, claudeCodeManagedSandbox, egressAllowedDomain, shellPrefixWrapperShips } from '@governagents/connectors';
import { mintSwyToken } from '@governagents/agent-identity/token-family';
import { installMain, parseInstallArgs, sandboxOption, sharedEgressHostNote, type InstallDeps, type InstallSummary } from '../src/commands/install';
import { PLATFORM_TABLES } from '../src/platform/index';
import { GID, UID, managedMachine, noExec, rootFs, type ManagedMachine } from './writers/managed/helpers';

const ORIGIN = 'https://app.example.test';
const TOKEN = mintSwyToken('fleet');
const DROPIN = '/etc/claude-code/managed-settings.d/50-governagents.json';
const BASE = ['--managed', '--url', ORIGIN, '--tenant', 'acme', '--user', 'dev', '--json', '--fleet-token', TOKEN];

function stubFetch(): typeof fetch {
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    const body = typeof init?.body === 'string' ? JSON.parse(init.body) : null;
    if (url.pathname === '/t/acme/api/v1/fleet/enroll') {
      return json(201, {
        machine: { id: '7a1e0000-0000-4000-8000-0000000000aa', hostname: 'mdm-linux-1', installMode: 'managed', created: true },
        osUser: body.osUser,
        agents: body.runtimes.map((r: { runtime: string }, i: number) => ({ runtime: r.runtime, id: `50000000-0000-4000-8000-00000000000${i}`, slug: `${r.runtime}-${body.osUser}-mdm`, keyId: `60000000-0000-4000-8000-00000000000${i}`, ownerUserId: null, created: true, keyAdded: true })),
        seat: { id: 'seat-1', kind: 'fleet', overCap: false, created: true },
        tenant: { slug: 'acme' },
        apiBase: ORIGIN,
        fleetToken: { id: 'ft-1', usesLeft: 9 },
      });
    }
    if (url.pathname === '/t/acme/agent/bundle') return json(503, { error: 'no-bundle-key' });
    return json(404, {});
  }) as typeof fetch;
}

let m: ManagedMachine;
let out: string[];
let err: string[];
beforeEach(() => { m = managedMachine(); m.write('/src/swayantra', 'BINARY-v1\n', 0o755); out = []; err = []; });
afterEach(() => m.cleanup());

function deps(): Partial<InstallDeps> {
  return {
    out: (l) => out.push(l),
    err: (l) => err.push(l),
    root: m.root,
    euid: 0,
    platform: 'linux',
    table: () => PLATFORM_TABLES.linux,
    fs: rootFs(),
    exec: noExec,
    fetch: stubFetch(),
    sourceBinary: m.sys('/src/swayantra'),
    accounts: { platform: 'linux', readFile: (f) => (f === '/etc/passwd' ? `root:x:0:0:root:/root:/bin/sh\ndev:x:${UID}:${GID}:Dev:/home/dev:/bin/sh\n` : ''), run: () => null, consoleUid: () => null },
    readOwned: () => null,
    hostname: 'mdm-linux-1',
    arch: 'x64',
    now: () => new Date('2026-10-19T10:00:00.000Z'),
  };
}
const summaryOf = (): InstallSummary => JSON.parse(out.at(-1)!);

describe('the sandbox flags', () => {
  it('parse; --exec-wrapper is not a flag while the spike has not passed', () => {
    expect(parseInstallArgs(['--managed', '--sandbox', '--egress-host', 'acme.egress.example.invalid'])).toMatchObject({ sandbox: true, noSandbox: false, egressHost: 'acme.egress.example.invalid' });
    expect(parseInstallArgs(['--managed', '--no-sandbox'])).toMatchObject({ sandbox: false, noSandbox: true });
    expect(parseInstallArgs(['--managed', '--egress-host'])).toBeNull();
    expect(shellPrefixWrapperShips(SHELL_PREFIX_SPIKE)).toBe(false);
    expect(parseInstallArgs(['--managed', SHELL_PREFIX_SPIKE.flag])).toBeNull();
  });

  it('need the egress host, one host, Claude Code among the runtimes, and not both directions', () => {
    const f = (over: Partial<Parameters<typeof sandboxOption>[0]>) => sandboxOption({ sandbox: false, noSandbox: false, egressHost: null, runtimes: null, ...over });
    expect(f({})).toEqual({ ok: true, option: undefined });
    expect(f({ sandbox: true })).toMatchObject({ ok: false, reason: expect.stringContaining('--egress-host') });
    expect(f({ egressHost: 'acme.egress.example.invalid' })).toMatchObject({ ok: false, reason: expect.stringContaining('goes with --sandbox') });
    expect(f({ sandbox: true, noSandbox: true })).toMatchObject({ ok: false });
    expect(f({ sandbox: true, egressHost: '*.egress.example.invalid' })).toMatchObject({ ok: false, reason: expect.stringContaining('wildcard') });
    expect(f({ sandbox: true, egressHost: 'https://acme.egress.example.invalid/t/acme/egress' })).toMatchObject({ ok: false, reason: expect.stringContaining('without a path') });
    expect(f({ sandbox: true, egressHost: 'http://acme.egress.example.invalid' })).toMatchObject({ ok: false, reason: expect.stringContaining('https') });
    expect(f({ sandbox: true, egressHost: 'acme.egress.example.invalid', runtimes: ['codex'] })).toMatchObject({ ok: false, reason: expect.stringContaining('claude-code') });
    expect(f({ noSandbox: true })).toEqual({ ok: true, option: { state: 'off' } });
    expect(f({ sandbox: true, egressHost: 'https://acme.egress.example.invalid:8443' })).toEqual({ ok: true, option: { state: 'on', allowedDomain: 'acme.egress.example.invalid:8443', egressOrigin: 'https://acme.egress.example.invalid:8443' } });
    expect(egressAllowedDomain('Acme.Egress.Example.Invalid')).toMatchObject({ ok: true, entry: 'acme.egress.example.invalid:443' });
    expect(egressAllowedDomain('[::1]:9443')).toMatchObject({ ok: true, entry: '[::1]:9443' });
    expect(egressAllowedDomain('user:pw@acme.egress.example.invalid')).toMatchObject({ ok: false });
    expect(egressAllowedDomain('intranet')).toMatchObject({ ok: false });
  });

  it('warn when the egress host is the shared API host, or not the tenant\'s own', () => {
    const on = (origin: string) => ({ state: 'on' as const, allowedDomain: `${new URL(origin).hostname}:443`, egressOrigin: origin });
    expect(sharedEgressHostNote(on('https://acme.egress.example.invalid'), [ORIGIN], 'acme')).toBeNull();
    expect(sharedEgressHostNote(on('https://app.example.test'), [ORIGIN], 'acme')).toContain('not a T1 boundary');
    expect(sharedEgressHostNote(on('https://proxy.example.test'), [ORIGIN], 'acme')).toContain('T1 only on your tenant egress host');
    expect(sharedEgressHostNote(undefined, [ORIGIN], 'acme')).toBeNull();
    expect(sharedEgressHostNote({ state: 'off' }, [ORIGIN], 'acme')).toBeNull();
  });
});

describe('governagents install --managed with the sandbox', () => {
  it('writes the sandbox block only with --sandbox, keeps it on a plain re-run, and takes it out with --no-sandbox', async () => {
    expect(await installMain(BASE, deps())).toBe(0);
    expect(JSON.parse(m.read(DROPIN)).sandbox).toBeUndefined();
    expect(await installMain([...BASE, '--sandbox', '--egress-host', 'acme.egress.example.invalid'], deps())).toBe(0);
    expect(JSON.parse(m.read(DROPIN)).sandbox).toEqual(claudeCodeManagedSandbox('acme.egress.example.invalid:443'));
    const claude = summaryOf().runtimes.find((r) => r.runtime === 'claude-code')!;
    expect(claude.status).toBe('written');
    expect(claude.notes.some((n) => n.includes('lose network in this mode'))).toBe(true);
    expect(summaryOf().notes.some((n) => n.includes('not a T1 boundary'))).toBe(false);
    expect(await installMain(BASE, deps())).toBe(0);
    expect(JSON.parse(m.read(DROPIN)).sandbox).toEqual(claudeCodeManagedSandbox('acme.egress.example.invalid:443'));
    expect(await installMain([...BASE, '--no-sandbox'], deps())).toBe(0);
    expect(JSON.parse(m.read(DROPIN)).sandbox).toBeUndefined();
    // The other runtimes' files never carry it.
    expect(m.read('/etc/cursor/hooks.json')).not.toContain('sandbox');
  });

  it('says so when the egress host is the workspace\'s shared API host, and refuses bad flags before writing anything', async () => {
    expect(await installMain([...BASE, '--sandbox', '--egress-host', 'app.example.test'], deps())).toBe(0);
    expect(summaryOf().notes[0]).toContain('not a T1 boundary');
    m.cleanup();
    m = managedMachine();
    m.write('/src/swayantra', 'BINARY-v1\n', 0o755);
    expect(await installMain([...BASE, '--sandbox'], deps())).toBe(1);
    expect(err.at(-1)).toContain('--egress-host');
    expect(m.exists('/etc/governagents')).toBe(false);
  });
});
