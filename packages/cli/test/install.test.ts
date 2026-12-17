/**
 * `governagents install --managed`, against a temporary machine root and a stub control plane:
 * refuses unless root; installs the binary root-owned at 0755; keeps the fleet token and the machine id
 * root-only; enrolls one OS account through `POST /fleet/enroll` with keys generated on the machine, which land
 * owned by the account at 0400; writes `/etc/governagents/config.json` in 1.4's managed format with `machineId`; writes
 * the four runtimes' managed files; spends no token use on a repeat run; exits 3 when Claude Code needs the admin
 * step, after writing the other runtimes; writes nothing on a plan refusal.
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, statSync } from 'node:fs';
import { MANAGED_BINARY } from '@governagents/connectors';
import { mintSwyToken } from '@governagents/agent-identity/token-family';
import { publicKeyFromPem } from '../src/agent/keys';
import { EXIT_CLAUDE_SERVER_MANAGED, installMain, parseInstallArgs, type InstallDeps, type InstallSummary } from '../src/commands/install';
import { parseHookConfig } from '../src/hook/config';
import { readManagedMachineConfig } from '../src/init/managed';
import { PLATFORM_TABLES } from '../src/platform/index';
import { GID, UID, managedMachine, noExec, rootFs, type ManagedMachine } from './writers/managed/helpers';

const ORIGIN = 'https://app.example.test';
const MACHINE_ID = '7a1e0000-0000-4000-8000-0000000000aa';
const TOKEN = mintSwyToken('fleet');
const RUNTIME_INDEX: Record<string, number> = { 'claude-code': 0, cursor: 1, codex: 2, 'copilot-cli': 3 };
const BASE = ['--managed', '--url', ORIGIN, '--tenant', 'acme', '--user', 'dev', '--json'];

interface Call { method: string; path: string; headers: Record<string, string>; body: any }

function stubServer(apiBase = ORIGIN) {
  const calls: Call[] = [];
  let refusal: { status: number; body: unknown } | null = null;
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    const body = typeof init?.body === 'string' ? JSON.parse(init.body) : null;
    calls.push({ method: init?.method ?? 'GET', path: url.pathname, headers: (init?.headers ?? {}) as Record<string, string>, body });
    if (url.pathname === '/t/acme/api/v1/fleet/enroll') {
      if (refusal) return json(refusal.status, refusal.body);
      return json(201, {
        machine: { id: MACHINE_ID, hostname: 'mdm-linux-1', installMode: 'managed', created: true },
        osUser: body.osUser,
        agents: body.runtimes.map((r: { runtime: string }) => { const i = RUNTIME_INDEX[r.runtime]; return { runtime: r.runtime, id: `50000000-0000-4000-8000-00000000000${i}`, slug: `${r.runtime}-${body.osUser}-mdm`, keyId: `60000000-0000-4000-8000-00000000000${i}`, ownerUserId: null, created: true, keyAdded: true }; }),
        seat: { id: 'seat-1', kind: 'fleet', overCap: false, created: true },
        tenant: { slug: 'acme' },
        apiBase,
        fleetToken: { id: 'ft-1', usesLeft: 9 },
      });
    }
    if (url.pathname === '/t/acme/agent/bundle') return json(503, { error: 'no-bundle-key' });
    return json(404, {});
  }) as typeof fetch;
  return { calls, fetch: fetchImpl, refuse: (status: number, body: unknown) => { refusal = { status, body }; } };
}

let m: ManagedMachine;
let server: ReturnType<typeof stubServer>;
let out: string[];
let err: string[];

beforeEach(() => {
  m = managedMachine();
  m.write('/src/swayantra', 'BINARY-v1\n', 0o755);
  server = stubServer();
  out = [];
  err = [];
  runAsCalls = [];
  runAsAnswer = JSON.stringify({ scope: 'user', agents: [] });
});
afterEach(() => m.cleanup());

function deps(over: Partial<InstallDeps> = {}): Partial<InstallDeps> {
  return {
    out: (l) => out.push(l),
    err: (l) => err.push(l),
    root: m.root,
    euid: 0,
    platform: 'linux',
    table: () => PLATFORM_TABLES.linux,
    fs: rootFs(),
    exec: noExec,
    fetch: server.fetch,
    sourceBinary: m.sys('/src/swayantra'),
    accounts: { platform: 'linux', readFile: (f) => (f === '/etc/passwd' ? `root:x:0:0:root:/root:/bin/sh\ndev:x:${UID}:${GID}:Dev:/home/dev:/bin/sh\n` : ''), run: () => null, consoleUid: () => null },
    readOwned: (p, uid) => (p === '/home/dev/.gitconfig' && uid === UID ? '[user]\n\tname = Dev\n\temail = dev@example.test\n' : null),
    hostname: 'mdm-linux-1',
    arch: 'x64',
    now: () => new Date('2026-10-19T10:00:00.000Z'),
    // The per-user agent rules step runs the installed binary as each account; never for real here.
    runAs: (file, args, opts) => { runAsCalls.push({ file, args: [...args], opts }); return { status: 0, stdout: runAsAnswer, stderr: '' }; },
    ...over,
  };
}

let runAsCalls: Array<{ file: string; args: string[]; opts: { uid: number; gid: number; cwd: string; env: Record<string, string>; timeoutMs: number } }> = [];
let runAsAnswer = JSON.stringify({ scope: 'user', agents: [] });

const summaryOf = (): InstallSummary => JSON.parse(out.at(-1)!);
const mode = (p: string) => statSync(m.sys(p)).mode & 0o777;

describe('governagents install --managed: refusals', () => {
  it('refuses unless root, on Windows, without --managed, and with a token that is not a fleet token; writes nothing', async () => {
    expect(await installMain([...BASE, '--fleet-token', TOKEN], deps({ euid: 501 }))).toBe(1);
    expect(err.at(-1)).toContain('must run as root');
    // Windows has its own managed install (test/managed/install-windows.test.ts): --user is not used there, and
    // without its platform layer it says so.
    expect(await installMain([...BASE, '--fleet-token', TOKEN], deps({ platform: 'win32', windowsHost: () => Promise.reject(new Error('no Windows here')) }))).toBe(1);
    expect(err.at(-1)).toContain('--user is not used on Windows');
    expect(await installMain(['--managed', '--url', ORIGIN, '--tenant', 'acme', '--fleet-token', TOKEN], deps({ platform: 'win32', windowsHost: () => Promise.reject(new Error('no Windows here')) }))).toBe(1);
    expect(err.at(-1)).toContain('the Windows platform layer did not load (no Windows here)');
    expect(await installMain(['--fleet-token', TOKEN, '--url', ORIGIN, '--tenant', 'acme'], deps())).toBe(1);
    expect(err.at(-1)).toContain('pass --managed');
    expect(await installMain([...BASE, '--fleet-token', 'swyf_notatoken'], deps())).toBe(1);
    expect(err.at(-1)).toContain('not a Govern Agents fleet token');
    expect(await installMain(['--managed', '--bogus'], deps())).toBe('usage');
    expect(server.calls).toHaveLength(0);
    expect(existsSync(m.sys('/etc/governagents'))).toBe(false);
  });

  it('refuses to install the binary where a user could replace it (a group-writable /usr/local/lib), and enrolls nothing', async () => {
    chmodSync(m.sys('/usr/local/lib'), 0o775);
    expect(await installMain([...BASE, '--fleet-token', TOKEN], deps())).toBe(1);
    expect(summaryOf().binary).toMatchObject({ status: 'failed' });
    expect(summaryOf().binary.detail).toContain('/usr/local/lib');
    expect(server.calls).toHaveLength(0);
  });

  it('parses the flags; an unknown runtime is a usage error', () => {
    expect(parseInstallArgs(['--managed', '--runtime', 'codex,cursor', '--user', 'a,b', '--user', 'c'])).toMatchObject({ runtimes: ['codex', 'cursor'], users: ['a', 'b', 'c'] });
    expect(parseInstallArgs(['--managed', '--runtime', 'vim'])).toBeNull();
  });
});

describe('governagents install --managed: a managed machine', () => {
  it('--fleet-token-file reads the token from a file (never on the command line); an empty or missing file refuses', async () => {
    m.write('/src/token', `${TOKEN}\n`, 0o600);
    const code = await installMain(['--managed', '--url', ORIGIN, '--tenant', 'acme', '--user', 'dev', '--json', '--fleet-token-file', m.sys('/src/token')], deps());
    expect(code).toBe(0);
    expect(server.calls.find((c) => c.path === '/t/acme/api/v1/fleet/enroll')!.headers.authorization).toBe(`Bearer ${TOKEN}`);
    expect(out.join('\n')).not.toContain(TOKEN);
    m.write('/src/empty', '\n', 0o600);
    expect(await installMain(['--managed', '--url', ORIGIN, '--tenant', 'acme', '--user', 'dev', '--fleet-token-file', m.sys('/src/empty')], deps())).toBe(1);
    expect(err.at(-1)).toContain('is empty');
    expect(await installMain(['--managed', '--url', ORIGIN, '--tenant', 'acme', '--user', 'dev', '--fleet-token-file', m.sys('/src/none')], deps())).toBe(1);
    expect(err.at(-1)).toContain('cannot read the fleet token file');
    // The print-only options refuse without --print-mdm.
    expect(await installMain(['--managed', '--out', '/tmp/x'], deps())).toBe(1);
    expect(err.at(-1)).toContain('go with --print-mdm');
  });

  it('installs the binary, enrolls the account, writes the managed config with machineId and the four runtimes\' files', async () => {
    const code = await installMain([...BASE, '--fleet-token', TOKEN], deps());
    expect(err).toEqual([]);
    const s = summaryOf();
    expect(code).toBe(0);
    expect(s).toMatchObject({ ok: true, exitCode: 0, machineId: MACHINE_ID, binary: { status: 'installed' }, config: { status: 'written' } });
    // The binary: copied, root-owned (the test's uid stands for root), 0755.
    expect(m.read(MANAGED_BINARY)).toBe('BINARY-v1\n');
    expect(mode(MANAGED_BINARY)).toBe(0o755);
    // The fleet token and the machine id: root-only.
    expect(m.read('/etc/governagents/fleet-token').trim()).toBe(TOKEN);
    expect(mode('/etc/governagents/fleet-token')).toBe(0o600);
    expect(mode('/etc/governagents/machine-id')).toBe(0o600);
    // One enrollment call, with the fleet token, the machine id's hash, the OS user and git email, and one key per runtime.
    const enroll = server.calls.filter((c) => c.path === '/t/acme/api/v1/fleet/enroll');
    expect(enroll).toHaveLength(1);
    expect(enroll[0]!.headers.authorization).toBe(`Bearer ${TOKEN}`);
    const machineId = m.read('/etc/governagents/machine-id').trim();
    expect(enroll[0]!.body).toMatchObject({ machine: { machineKeyHash: createHash('sha256').update(machineId).digest('hex'), hostname: 'mdm-linux-1', os: 'linux', arch: 'x64' }, osUser: 'dev', gitEmail: 'dev@example.test' });
    expect(enroll[0]!.body.runtimes.map((r: { runtime: string }) => r.runtime)).toEqual(['claude-code', 'cursor', 'codex', 'copilot-cli']);
    // The managed config: the hook accepts it for the account, and init finds the machine id.
    const text = m.read('/etc/governagents/config.json');
    expect(mode('/etc/governagents/config.json')).toBe(0o644);
    const parsed = parseHookConfig(text, { source: 'managed', account: { name: 'dev', uid: UID, home: '/home/dev' }, path: '/etc/governagents/config.json' });
    expect(parsed.ok).toBe(true);
    const doc = JSON.parse(text);
    expect(doc).toMatchObject({ version: 1, url: ORIGIN, tenant: 'acme', pinnedHost: 'app.example.test', machineId: MACHINE_ID });
    expect(Object.keys(doc.agents)).toEqual(['dev']);
    expect(Object.keys(doc.agents.dev.runtimeAgents)).toEqual(['claude-code', 'cursor', 'codex', 'copilot-cli']);
    expect(doc.agents.dev).toMatchObject({ agentId: '50000000-0000-4000-8000-000000000000', keyId: '60000000-0000-4000-8000-000000000000', keyPath: `/etc/governagents/keys/${UID}/claude-code.pem` });
    // Each key: the account's own, 0400, in a root-owned 0755 directory, matching the public key sent.
    enroll[0]!.body.runtimes.forEach((r: { runtime: string; publicKey: string }) => {
      const keyPath = `/etc/governagents/keys/${UID}/${r.runtime}.pem`;
      const st = statSync(m.sys(keyPath));
      expect({ runtime: r.runtime, mode: st.mode & 0o777, uid: st.uid }).toEqual({ runtime: r.runtime, mode: 0o400, uid: UID });
      expect(publicKeyFromPem(m.read(keyPath))).toBe(r.publicKey);
    });
    expect(mode(`/etc/governagents/keys/${UID}`)).toBe(0o755);
    // The runtimes' managed files.
    for (const f of ['/etc/claude-code/managed-settings.d/50-governagents.json', '/etc/cursor/hooks.json', '/etc/codex/requirements.toml', '/etc/github-copilot/policy.d/governagents.json']) expect(m.exists(f)).toBe(true);
    expect(s.runtimes.map((r) => [r.runtime, r.status])).toEqual([['claude-code', 'written'], ['cursor', 'written'], ['codex', 'written'], ['copilot-cli', 'written']]);
    // No Copilot managed-settings file without the opt-in.
    expect(m.exists('/etc/github-copilot/managed-settings.json')).toBe(false);
    expect(s.notes.some((n) => n.includes('governagents init'))).toBe(true);
  });

  it('init reads what the installer wrote: the machine id and the account\'s own agent and key (the 5.7.1 claim)', async () => {
    expect(await installMain([...BASE, '--fleet-token', TOKEN], deps())).toBe(0);
    const r = readManagedMachineConfig({ name: 'dev', uid: UID, home: '/home/dev' }, { managedPath: m.sys('/etc/governagents/config.json'), userPath: m.sys('/home/dev/.governagents/config.json'), managedOwnerUid: UID });
    expect(r).toEqual({ ok: true, config: { path: m.sys('/etc/governagents/config.json'), origin: ORIGIN, pinnedHost: 'app.example.test', tenant: 'acme', machineId: MACHINE_ID, agentId: '50000000-0000-4000-8000-000000000000', keyPath: `/etc/governagents/keys/${UID}/claude-code.pem` } });
  });

  it('a repeat run (the stored fleet token) spends no token use and changes nothing', async () => {
    expect(await installMain([...BASE, '--fleet-token', TOKEN], deps())).toBe(0);
    const before = m.read('/etc/governagents/config.json');
    server.calls.length = 0;
    expect(await installMain(BASE, deps())).toBe(0);
    const s = summaryOf();
    expect(server.calls.filter((c) => c.path.endsWith('/fleet/enroll'))).toHaveLength(0);
    expect(s.accounts[0]).toMatchObject({ osUser: 'dev', status: 'already-enrolled' });
    expect(s.binary.status).toBe('unchanged');
    expect(s.config.status).toBe('unchanged');
    expect(s.runtimes.every((r) => r.status === 'unchanged')).toBe(true);
    expect(m.read('/etc/governagents/config.json')).toBe(before);
  });

  it('Claude Code server-managed: prints the settings for the admin console and the approval dialog, still writes and enrolls the rest, exits 3', async () => {
    const code = await installMain(['--managed', '--url', ORIGIN, '--tenant', 'acme', '--user', 'dev', '--fleet-token', TOKEN, '--claude-server-managed'], deps());
    expect(code).toBe(EXIT_CLAUDE_SERVER_MANAGED);
    const text = out.join('\n');
    expect(text).toContain('Claude Code: admin-step');
    expect(text).toContain('claude.ai admin console');
    expect(text).toContain('a user who rejects it exits Claude Code');
    expect(text).toContain(`"command": "/usr/bin/env -i ${MANAGED_BINARY} hook claude-code --timeout 600"`);
    for (const f of ['/etc/cursor/hooks.json', '/etc/codex/requirements.toml', '/etc/github-copilot/policy.d/governagents.json', '/etc/governagents/config.json']) expect(m.exists(f)).toBe(true);
    expect(server.calls.filter((c) => c.path.endsWith('/fleet/enroll'))).toHaveLength(1);
  });

  it('a plan refusal (402) enrolls nothing, writes no config and no managed hook, and leaves no key behind', async () => {
    server.refuse(402, { type: 'about:blank', title: 'Plan limit reached', status: 402, detail: 'Your plan allows 3 agents.', reason: 'plan-limit-reached', upgradeUrl: `${ORIGIN}/t/acme/admin/billing` });
    expect(await installMain([...BASE, '--fleet-token', TOKEN], deps())).toBe(1);
    const s = summaryOf();
    expect(s.accounts[0]).toMatchObject({ status: 'failed', upgradeUrl: `${ORIGIN}/t/acme/admin/billing` });
    expect(s.accounts[0]!.detail).toContain('the plan refused it');
    expect(s.config.status).toBe('not-written');
    expect(s.runtimes).toEqual([]);
    for (const f of ['/etc/governagents/config.json', '/etc/claude-code/managed-settings.d/50-governagents.json', '/etc/cursor/hooks.json']) expect(m.exists(f)).toBe(false);
    expect(existsSync(m.sys(`/etc/governagents/keys/${UID}/claude-code.pem`))).toBe(false);
    expect(existsSync(m.sys(`/etc/governagents/keys/${UID}/.pending-claude-code.pem`))).toBe(false);
  });

  it('a regional API address: the hook is pinned to it, and a repeat run with the same --url is still the same workspace', async () => {
    server = stubServer('https://eu.example.test');
    expect(await installMain([...BASE, '--fleet-token', TOKEN], deps())).toBe(0);
    const doc = JSON.parse(m.read('/etc/governagents/config.json'));
    expect(doc).toMatchObject({ url: 'https://eu.example.test', pinnedHost: 'eu.example.test', enrollOrigin: ORIGIN });
    expect(summaryOf().notes.some((n) => n.includes('pinned to eu.example.test'))).toBe(true);
    server.calls.length = 0;
    expect(await installMain(BASE, deps())).toBe(0);
    expect(server.calls.filter((c) => c.path.endsWith('/fleet/enroll'))).toHaveLength(0);
    expect(summaryOf().accounts[0]!.status).toBe('already-enrolled');
  });

  it('--runtime narrows what is enrolled and written, and an account keeps the agents of runtimes a later run does not name', async () => {
    expect(await installMain([...BASE, '--fleet-token', TOKEN, '--runtime', 'codex'], deps())).toBe(0);
    expect(m.exists('/etc/codex/requirements.toml')).toBe(true);
    expect(m.exists('/etc/cursor/hooks.json')).toBe(false);
    const codexKey = server.calls.find((c) => c.path.endsWith('/fleet/enroll'))!.body.runtimes[0].publicKey;
    expect(await installMain([...BASE, '--runtime', 'cursor'], deps())).toBe(0);
    // The second call carries the account's enrolled codex agent too, with its own key, so both share one seat.
    const second = server.calls.filter((c) => c.path.endsWith('/fleet/enroll'))[1]!.body.runtimes;
    expect(second).toEqual([{ runtime: 'cursor', publicKey: expect.any(String) }, { runtime: 'codex', publicKey: codexKey }]);
    const doc = JSON.parse(m.read('/etc/governagents/config.json'));
    expect(Object.keys(doc.agents.dev.runtimeAgents).sort()).toEqual(['codex', 'cursor']);
  });
});

// The native rules in the managed files, and the tier summary.
describe('governagents install --managed: the native rules and the tier summary', () => {
  it('writes the Claude Code and Codex floors, no Copilot managed-settings file without the opt-in, and a tier line per runtime that names no tier the matrix has not measured', async () => {
    expect(await installMain([...BASE, '--fleet-token', TOKEN], deps())).toBe(0);
    const s = summaryOf();
    expect(JSON.parse(m.read('/etc/claude-code/managed-settings.d/50-governagents.json')).permissions.deny.length).toBeGreaterThan(0);
    expect(m.read('/etc/codex/requirements.toml')).toContain('[[rules.prefix_rules]]');
    expect(m.exists('/etc/github-copilot/managed-settings.json')).toBe(false);
    expect(s.tiers?.lines.map((l) => l.runtime)).toEqual(['claude-code', 'cursor', 'codex', 'copilot-cli']);
    for (const l of s.tiers!.lines) {
      // The published matrix has measured no row yet.
      expect(l.tier).toBeNull();
      expect(l.text).toContain('expected, unconfirmed');
      expect(l.text).not.toMatch(/\bT[1-6]\b/);
    }
    expect(s.tiers!.lines.find((l) => l.runtime === 'copilot-cli')!.text).toContain('no native floor: the workspace has not opted into Copilot coverage');
    expect(s.notes.join('\n')).not.toContain('This build states no tier');
  });

  it('a Claude Code admin step: its line says not covered; the text summary prints the tier lines', async () => {
    const code = await installMain(['--managed', '--url', ORIGIN, '--tenant', 'acme', '--user', 'dev', '--fleet-token', TOKEN, '--claude-server-managed'], deps());
    expect(code).toBe(EXIT_CLAUDE_SERVER_MANAGED);
    const text = out.join('\n');
    expect(text).toContain('Guarantee tier per coding agent (managed install on Linux), as the guarantee matrix in this release measured it:');
    expect(text).toContain('- Claude Code: not covered until the admin step above is done, so no tier');
    // The admin console settings carry the floor and allowManagedPermissionRulesOnly.
    expect(text).toContain('"allowManagedPermissionRulesOnly": true');
    expect(text).toContain('"deny": [');
  });
});

describe('governagents install --managed: each account\'s agent rules', () => {
  it('runs `rules sync --scope user` as each enrolled account, with its own uid, gid and home, and records what it got', async () => {
    runAsAnswer = JSON.stringify({ scope: 'user', root: '/home/dev', agents: [{ agentId: 'a1', runtimes: ['claude-code'], digest: 'd'.repeat(64), status: 'applied', files: [{ path: '.claude/CLAUDE.md', state: 'created' }, { path: '.claude/skills/deploy/SKILL.md', state: 'created' }] }] });
    const code = await installMain([...BASE, '--fleet-token', TOKEN], deps());
    expect(runAsCalls).toHaveLength(1);
    expect(runAsCalls[0]).toMatchObject({ file: m.sys(MANAGED_BINARY), args: ['rules', 'sync', '--scope', 'user', '--json'], opts: { uid: UID, gid: GID, cwd: '/home/dev', env: { HOME: '/home/dev', USER: 'dev', LOGNAME: 'dev' } } });
    expect(summaryOf().rules).toEqual([{ osUser: 'dev', status: 'applied', files: [{ path: '.claude/CLAUDE.md', state: 'created' }, { path: '.claude/skills/deploy/SKILL.md', state: 'created' }], digests: ['d'.repeat(64)] }]);
    expect([0, EXIT_CLAUDE_SERVER_MANAGED]).toContain(code as number);
  });

  it('a failing sync is a note, never a failed install; --no-rules skips the step', async () => {
    const ok = await installMain([...BASE, '--fleet-token', TOKEN], deps());
    runAsAnswer = 'not json';
    const failing = await installMain([...BASE, '--fleet-token', TOKEN], deps());
    expect(failing).toBe(ok);
    expect(summaryOf().rules?.[0]).toMatchObject({ osUser: 'dev', status: 'failed' });
    expect(summaryOf().notes.join('\n')).toContain('did not get all their agent rules');
    runAsCalls = [];
    await installMain([...BASE, '--fleet-token', TOKEN, '--no-rules'], deps());
    expect(runAsCalls).toHaveLength(0);
    expect(summaryOf().rules).toBeUndefined();
    expect(parseInstallArgs(['--managed', '--no-rules'])?.noRules).toBe(true);
  });
});
