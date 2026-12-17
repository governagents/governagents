/**
 * The managed VS Code writer and the installer's VS Code leg, against a temporary machine root:
 *
 *   - the writer lays the plugin down under `/usr/local/lib/governagents/vscode-marketplace/`, owned by root (the test's
 *     uid stands for root), directories 0755 and files 0644, exactly `vscodePluginFiles`; idempotent; `remove` leaves
 *     nothing of it and touches nothing else; `verify` reports a group-writable file and a stray entry; nothing is
 *     written when VS Code is not found;
 *   - detection follows the table under the root, and never runs a `code` a user could replace;
 *   - the installer, with a `POST /fleet/enroll` answer in the shape: enrolls `copilot-vscode` for the account
 *     when VS Code is found, writes the VS Code files after enrolling, lists the device policies for the answer's
 *     options (ChatAllowManagedHooksOnly only with managedHooksOnly), keeps the options for a repeat run; on a 402
 *     naming copilot-vscode it skips VS Code, enrolls the rest, and says so; not found, it enrolls no VS Code agent;
 *   - 
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync, symlinkSync } from 'node:fs';
import * as path from 'node:path';
import { mintSwyToken } from '@governagents/agent-identity/token-family';
import { MANAGED_BINARY, VSCODE_MARKETPLACE_DIR } from '@governagents/connectors';
import { installMain, type InstallDeps, type InstallSummary } from '../../../src/commands/install';
import { detectManagedVscode, VSCODE_COVERAGE_STATE_PATH } from '../../../src/managed/vscode';
import { PLATFORM_TABLES } from '../../../src/platform/index';
import { vscodePluginFiles } from '../../../src/vscode/plugin';
import { managedVscodeWriter, type ManagedWriterEnv, type VscodePresence } from '../../../src/writers/managed/index';
import type { ExecFn } from '../../../src/writers/types';
import { GID, UID, managedMachine, noExec, rootFs, type ManagedMachine } from './helpers';

const FOUND: VscodePresence = { installed: true, version: '1.142.0', found: ['/usr/bin/code'], notes: [] };
const NOT_FOUND: VscodePresence = { installed: false, version: null, found: [], notes: [] };
const PLUGIN = vscodePluginFiles({ version: '0.1.0' });
/** Everything the summary says about VS Code. */
const vscodeText = (s: InstallSummary) => JSON.stringify([s.vscode, s.runtimes.find((r) => r.runtime === 'copilot-vscode')]);
const DIR = VSCODE_MARKETPLACE_DIR;
const POLICY = '/etc/vscode/policy.json';
/** Our keys with the default options (both off). */
const OURS = { ChatHooks: true, ChatPluginsEnabled: true, ChatEnabledPlugins: { 'governagents@governagents-managed': true }, ChatExtraMarketplaces: { 'governagents-managed': 'file:///usr/local/lib/governagents/vscode-marketplace' } };

let m: ManagedMachine;
beforeEach(() => { m = managedMachine(); });
afterEach(() => m.cleanup());

const envWith = (presence: VscodePresence, over: Partial<ManagedWriterEnv> = {}): ManagedWriterEnv => m.env({ options: { vscode: { presence, pluginVersion: '0.1.0', coverage: null } }, ...over });
const tree = (dir: string): string[] => {
  const out: string[] = [];
  const walk = (d: string, rel: string) => { for (const e of readdirSync(d).sort()) { const r = rel ? `${rel}/${e}` : e; out.push(r); if (statSync(path.join(d, e)).isDirectory()) walk(path.join(d, e), r); } };
  walk(m.sys(dir), '');
  return out;
};

describe('the managed VS Code writer', () => {
  it('writes the plugin root-owned, directories 0755 and files 0644, exactly the plugin\'s files; verify passes', async () => {
    const w = managedVscodeWriter(envWith(FOUND));
    const plan = await w.plan();
    expect(plan.runtime).toBe('copilot-vscode');
    // On Linux the device policies follow the plugin they name, in /etc/vscode/policy.json.
    expect(plan.files.map((f) => f.path)).toEqual([...PLUGIN.files.map((f) => f.path), POLICY]);
    expect(plan.notes.join('\n')).toContain('governagents@governagents-managed');
    const applied = await w.apply(plan);
    expect(applied.written).toEqual([...PLUGIN.files.map((f) => f.path), POLICY]);
    expect(JSON.parse(m.read(POLICY))).toEqual(OURS);
    expect({ mode: m.mode(POLICY), uid: statSync(m.sys(POLICY)).uid }).toEqual({ mode: 0o644, uid: UID });
    expect(tree(DIR)).toEqual(['.claude-plugin', '.claude-plugin/marketplace.json', 'governagents', 'governagents/hooks.json', 'governagents/plugin.json', 'marketplace.json']);
    for (const f of PLUGIN.files) {
      expect(m.read(f.path)).toBe(f.text);
      expect({ f: f.relative, mode: m.mode(f.path), uid: statSync(m.sys(f.path)).uid }).toEqual({ f: f.relative, mode: 0o644, uid: UID });
    }
    for (const d of [DIR, `${DIR}/.claude-plugin`, `${DIR}/governagents`]) expect({ d, mode: m.mode(d) }).toEqual({ d, mode: 0o755 });
    const v = await w.verify();
    expect(v.checks.filter((c) => !c.ok)).toEqual([]);
    expect(v.ok).toBe(true);
  });

  it('is idempotent: a second run changes nothing; it repairs a file whose mode was changed', async () => {
    const w = managedVscodeWriter(envWith(FOUND));
    await w.apply(await w.plan());
    const again = await w.plan();
    expect(again.changed).toBe(false);
    expect((await w.apply(again)).written).toEqual([]);
    chmodSync(m.sys(`${DIR}/governagents/hooks.json`), 0o600);
    const repair = await w.plan();
    expect(repair.files.filter((f) => f.changed).map((f) => f.path)).toEqual([`${DIR}/governagents/hooks.json`]);
    await w.apply(repair);
    expect(m.mode(`${DIR}/governagents/hooks.json`)).toBe(0o644);
  });

  it('verify reports a group-writable file and a stray entry; apply takes the stray out', async () => {
    const w = managedVscodeWriter(envWith(FOUND));
    await w.apply(await w.plan());
    chmodSync(m.sys(`${DIR}/governagents/hooks.json`), 0o664);
    m.write(`${DIR}/governagents/hooks/hooks.json`, '{"hooks":{}}\n');
    const v = await w.verify();
    expect(v.ok).toBe(false);
    expect(v.checks.find((c) => c.id === 'file:governagents/hooks.json')).toMatchObject({ ok: false, detail: expect.stringContaining('writable by the group') });
    expect(v.checks.find((c) => c.id === 'stray')).toMatchObject({ ok: false, detail: expect.stringContaining(`${DIR}/governagents/hooks`) });
    const plan = await w.plan();
    expect(plan.notes.some((n) => n.includes('takes out 1 entry'))).toBe(true);
    await w.apply(plan);
    expect(m.exists(`${DIR}/governagents/hooks`)).toBe(false);
    expect((await w.verify()).ok).toBe(true);
  });

  it('remove leaves nothing of the marketplace and touches nothing else', async () => {
    const w = managedVscodeWriter(envWith(FOUND));
    await w.apply(await w.plan());
    const r = await w.remove();
    // The policy file we created goes too, once our keys are out of it.
    expect(r.deleted).toEqual([POLICY, DIR]);
    expect(m.exists(DIR)).toBe(false);
    expect(m.exists(POLICY)).toBe(false);
    expect(m.exists(MANAGED_BINARY)).toBe(true);
    expect((await w.remove()).untouched).toEqual([DIR]);
  });

  it('writes nothing when VS Code is not found (or no VS Code options were passed)', async () => {
    for (const env of [envWith(NOT_FOUND), m.env()]) {
      const w = managedVscodeWriter(env);
      const plan = await w.plan();
      expect(plan.files).toEqual([]);
      expect(plan.notes[0]).toContain('VS Code is not installed on this machine');
      expect((await w.apply(plan)).written).toEqual([]);
      expect((await w.verify()).ok).toBe(true);
    }
    expect(m.exists(DIR)).toBe(false);
  });

  it('refuses a marketplace path that is a link, and a group-writable directory above it', async () => {
    mkdirSync(m.sys('/tmp-elsewhere'), { recursive: true });
    symlinkSync(m.sys('/tmp-elsewhere'), m.sys(DIR));
    await expect(managedVscodeWriter(envWith(FOUND)).plan()).rejects.toThrow('not a directory');
    m.cleanup();
    m = managedMachine();
    chmodSync(m.sys('/usr/local/lib/governagents'), 0o775);
    const w = managedVscodeWriter(envWith(FOUND));
    await expect(w.apply(await w.plan())).rejects.toThrow('writable by the group');
    expect(m.exists(DIR)).toBe(false);
  });
});

describe('/etc/vscode/policy.json on Linux', () => {
  const coverage = (managedHooksOnly: boolean) => ({ managedHooksOnly, controlledMcp: false, copilotCoverage: false, mcpUrl: 'https://app.example.test/t/acme/mcp', receivedAt: '2026-10-19T10:00:00.000Z' });
  const envOpts = (managedHooksOnly: boolean, over: Partial<ManagedWriterEnv> = {}): ManagedWriterEnv => m.env({ options: { vscode: { presence: FOUND, pluginVersion: '0.1.0', coverage: coverage(managedHooksOnly) } }, ...over } as Partial<ManagedWriterEnv>);
  const CUSTOMER = '{\n    "AllowedExtensions": { "microsoft": true },\n    "ChatHooks": false,\n    "UpdateMode": "manual"\n}\n';

  it('merges our keys and keeps every other key; a value the organization set differently is put back on uninstall, with the original bytes', async () => {
    m.write(POLICY, CUSTOMER);
    const w = managedVscodeWriter(envWith(FOUND));
    const plan = await w.plan();
    const notes = plan.notes.join('\n');
    expect(notes).toContain(`${POLICY}: ChatHooks was false, set by your organization; it is set to true and put back if the managed install is removed`);
    const applied = await w.apply(plan);
    expect(applied.written).toContain(POLICY);
    expect(applied.backups).toHaveLength(1);
    expect(readFileSync(applied.backups[0]!, 'utf8')).toBe(CUSTOMER);
    const doc = JSON.parse(m.read(POLICY));
    expect(doc).toEqual({ AllowedExtensions: { microsoft: true }, ChatHooks: true, UpdateMode: 'manual', ChatPluginsEnabled: true, ChatEnabledPlugins: OURS.ChatEnabledPlugins, ChatExtraMarketplaces: OURS.ChatExtraMarketplaces });
    // The file's own indent is kept.
    expect(m.read(POLICY)).toContain('\n    "AllowedExtensions"');
    expect({ mode: m.mode(POLICY), uid: statSync(m.sys(POLICY)).uid }).toEqual({ mode: 0o644, uid: UID });
    expect((await w.verify()).checks.filter((c) => !c.ok)).toEqual([]);
    // Idempotent.
    expect((await w.plan()).files.find((f) => f.path === POLICY)!.changed).toBe(false);
    const r = await w.remove();
    expect(r.restored).toEqual([POLICY]);
    expect(m.read(POLICY)).toBe(CUSTOMER);
  });

  it('a key the organization already had at our value stays its own; a key it adds later survives uninstall', async () => {
    m.write(POLICY, '{\n  "ChatHooks": true\n}\n');
    const w = managedVscodeWriter(envWith(FOUND));
    await w.apply(await w.plan());
    const now = JSON.parse(m.read(POLICY));
    m.write(POLICY, `${JSON.stringify({ ...now, TelemetryLevel: 'off' }, null, 2)}\n`);
    const r = await w.remove();
    expect(r.edited).toEqual([POLICY]);
    expect(JSON.parse(m.read(POLICY))).toEqual({ ChatHooks: true, TelemetryLevel: 'off' });
  });

  it('managedHooksOnly on writes ChatAllowManagedHooksOnly; turned off, a later run takes it out and keeps the rest', async () => {
    m.write(POLICY, '{ "UpdateMode": "manual" }\n');
    await managedVscodeWriter(envOpts(true)).apply(await managedVscodeWriter(envOpts(true)).plan());
    expect(JSON.parse(m.read(POLICY))).toMatchObject({ ChatAllowManagedHooksOnly: true, UpdateMode: 'manual' });
    const off = managedVscodeWriter(envOpts(false));
    const plan = await off.plan();
    expect(plan.notes.join('\n')).toContain(`${POLICY}: ChatAllowManagedHooksOnly is taken out, because the workspace's options no longer set it`);
    await off.apply(plan);
    const doc = JSON.parse(m.read(POLICY));
    expect(doc).not.toHaveProperty('ChatAllowManagedHooksOnly');
    expect(doc).toMatchObject({ ...OURS, UpdateMode: 'manual' });
    // Without the opt-in, nothing of this run sets it.
    expect(JSON.stringify(plan.files.find((f) => f.path === POLICY)!.after)).not.toContain('ChatAllowManagedHooksOnly');
  });

  it('a policy file that is not JSON, or a link, is refused and nothing is written', async () => {
    m.write(POLICY, '{ "ChatHooks": tru');
    await expect(managedVscodeWriter(envWith(FOUND)).plan()).rejects.toThrow('not valid JSON');
    expect(m.exists(DIR)).toBe(false);
    m.cleanup();
    m = managedMachine();
    m.write('/etc/elsewhere.json', '{}\n');
    mkdirSync(m.sys('/etc/vscode'), { recursive: true });
    symlinkSync(m.sys('/etc/elsewhere.json'), m.sys(POLICY));
    await expect(managedVscodeWriter(envWith(FOUND)).plan()).rejects.toThrow('symbolic link');
    expect(m.read('/etc/elsewhere.json')).toBe('{}\n');
  });

  it('verify reports a key someone changed and a group-writable policy file; a run rewrites a file whose mode is wrong', async () => {
    const w = managedVscodeWriter(envWith(FOUND));
    await w.apply(await w.plan());
    m.write(POLICY, `${JSON.stringify({ ...OURS, ChatHooks: false }, null, 2)}\n`, 0o664);
    const v = await w.verify();
    expect(v.ok).toBe(false);
    expect(v.checks.find((c) => c.id === 'policy:ChatHooks')).toMatchObject({ ok: false, detail: `${POLICY} sets ChatHooks to false; the managed install needs true` });
    expect(v.checks.find((c) => c.id === 'policy-owner')).toMatchObject({ ok: false, detail: expect.stringContaining('writable by the group') });
    await w.apply(await w.plan());
    expect(m.mode(POLICY)).toBe(0o644);
    expect((await w.verify()).ok).toBe(true);
    chmodSync(m.sys(POLICY), 0o600);
    const plan = await w.plan();
    expect(plan.files.find((f) => f.path === POLICY)!.changed).toBe(true);
    expect(plan.notes.join('\n')).toContain('is rewritten with the same keys');
  });

  it('macOS: no policy file and no profile is written; the notes say where to get the profile', async () => {
    const w = managedVscodeWriter(m.env({ os: 'darwin', options: { vscode: { presence: FOUND, pluginVersion: '0.1.0', coverage: null } } }));
    const plan = await w.plan();
    expect(plan.files.map((f) => f.path)).toEqual(PLUGIN.files.map((f) => f.path));
    expect(plan.notes.join('\n')).toContain('--print-mdm vscode.macos-mobileconfig');
    await w.apply(plan);
    expect(m.exists(POLICY)).toBe(false);
    expect(m.exists('/etc/vscode')).toBe(false);
    expect((await w.verify()).checks.some((c) => c.id.startsWith('policy'))).toBe(false);
  });
});

describe('VS Code detection on a managed machine', () => {
  const versionExec = (seen: string[]): ExecFn => (file) => { seen.push(file); return { status: 0, stdout: '1.142.0\nabcdef\narm64\n', stderr: '' }; };

  it('finds a root-owned code launcher and reads its version; finds an account\'s settings directory without one', () => {
    m.write('/usr/share/code/bin/code', '#!/bin/sh\n', 0o755);
    mkdirSync(m.sys('/usr/bin'), { recursive: true });
    symlinkSync('../share/code/bin/code', m.sys('/usr/bin/code'));
    const seen: string[] = [];
    const p = detectManagedVscode({ root: m.root, fs: rootFs(), platform: PLATFORM_TABLES.linux, exec: versionExec(seen) }, [{ name: 'dev', home: '/home/dev' }], { pathVar: '/usr/local/bin:/usr/bin' });
    expect(p).toMatchObject({ installed: true, version: '1.142.0', found: ['/usr/bin/code'] });
    expect(seen).toEqual([m.sys('/usr/share/code/bin/code')]);
    m.cleanup();
    m = managedMachine();
    m.write('/home/dev/.config/Code/User/settings.json', '{}\n');
    const cfg = detectManagedVscode({ root: m.root, fs: rootFs(), platform: PLATFORM_TABLES.linux, exec: noExec }, [{ name: 'dev', home: '/home/dev' }], { pathVar: '/usr/bin' });
    expect(cfg).toMatchObject({ installed: true, version: null, found: ['/home/dev/.config/Code'] });
    expect(detectManagedVscode({ root: m.root, fs: rootFs(), platform: PLATFORM_TABLES.linux, exec: noExec }, [{ name: 'other', home: '/home/other' }], { pathVar: '/usr/bin' })).toMatchObject({ installed: false });
  });

  it('never runs a code a user could replace (a drag-installed app is owned by whoever copied it): its version is unknown, and it says why', () => {
    const app = '/Applications/Visual Studio Code.app';
    m.write(`${app}/Contents/Resources/app/bin/code`, '#!/bin/sh\n', 0o755);
    const userOwned = rootFs();
    const fs = { ...userOwned, lstat: (p: string) => { const f = userOwned.lstat(p); return p.startsWith(m.sys(app)) ? { ...f, uid: 501 } : f; }, stat: (p: string) => { const f = userOwned.stat(p); return p.startsWith(m.sys(app)) ? { ...f, uid: 501 } : f; } };
    const seen: string[] = [];
    const p = detectManagedVscode({ root: m.root, fs, platform: PLATFORM_TABLES.darwin, exec: versionExec(seen) }, [{ name: 'dev', home: '/Users/dev' }], { pathVar: '/usr/bin' });
    expect(p.installed).toBe(true);
    expect(p.version).toBeNull();
    expect(seen).toEqual([]);
    expect(p.notes[0]).toContain('not a root-owned file');
  });
});

/* ------------------------------------------------------------- installer */

const ORIGIN = 'https://app.example.test';
const MACHINE_ID = '7a1e0000-0000-4000-8000-0000000000aa';
const TOKEN = mintSwyToken('fleet');
const RUNTIME_INDEX: Record<string, number> = { 'claude-code': 0, cursor: 1, codex: 2, 'copilot-cli': 3, 'copilot-vscode': 4 };
const BASE = ['--managed', '--url', ORIGIN, '--tenant', 'acme', '--user', 'dev', '--json'];

interface Call { path: string; body: any; marketplaceAtCall: boolean }

/** A stub control plane whose `POST /fleet/enroll` answers in the shape (with the `vscode` block). */
function stubServer(opts: { vscode?: Record<string, unknown>; refuse?: (body: any) => { status: number; body: unknown } | null } = {}) {
  const calls: Call[] = [];
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    const body = typeof init?.body === 'string' ? JSON.parse(init.body) : null;
    calls.push({ path: url.pathname, body, marketplaceAtCall: m.exists(DIR) });
    if (url.pathname === '/t/acme/api/v1/fleet/enroll') {
      const refusal = opts.refuse?.(body);
      if (refusal) return json(refusal.status, refusal.body);
      return json(201, {
        machine: { id: MACHINE_ID, hostname: 'mdm-linux-1', installMode: 'managed', created: true },
        osUser: body.osUser,
        agents: body.runtimes.map((r: { runtime: string }) => { const i = RUNTIME_INDEX[r.runtime]; return { runtime: r.runtime, id: `50000000-0000-4000-8000-00000000000${i}`, slug: `${r.runtime}-${body.osUser}-mdm`, keyId: `60000000-0000-4000-8000-00000000000${i}`, ownerUserId: null, created: true, keyAdded: true }; }),
        seat: { id: 'seat-1', kind: 'fleet', overCap: false, created: true },
        tenant: { slug: 'acme' },
        apiBase: ORIGIN,
        fleetToken: { id: 'ft-1', usesLeft: 9 },
        vscode: opts.vscode ?? { managedHooksOnly: false, controlledMcp: false, mcpUrl: `${ORIGIN}/t/acme/mcp` },
      });
    }
    if (url.pathname === '/t/acme/agent/bundle') return json(503, { error: 'no-bundle-key' });
    return json(404, {});
  }) as typeof fetch;
  return { calls, fetch: fetchImpl, enrolls: () => calls.filter((c) => c.path === '/t/acme/api/v1/fleet/enroll') };
}

function deps(server: ReturnType<typeof stubServer>, out: string[], presence: VscodePresence, over: Partial<InstallDeps> = {}): Partial<InstallDeps> {
  return {
    out: (l) => out.push(l),
    err: (l) => out.push(`ERR ${l}`),
    root: m.root,
    euid: 0,
    platform: 'linux',
    table: () => PLATFORM_TABLES.linux,
    fs: rootFs(),
    exec: noExec,
    fetch: server.fetch,
    sourceBinary: m.sys('/src/swayantra'),
    accounts: { platform: 'linux', readFile: (f) => (f === '/etc/passwd' ? `root:x:0:0:root:/root:/bin/sh\ndev:x:${UID}:${GID}:Dev:/home/dev:/bin/sh\n` : ''), run: () => null, consoleUid: () => null },
    readOwned: () => null,
    hostname: 'mdm-linux-1',
    arch: 'x64',
    now: () => new Date('2026-10-19T10:00:00.000Z'),
    detectVscode: () => presence,
    buildVersion: () => '0.1.0',
    ...over,
  };
}

describe('governagents install --managed: VS Code', () => {
  beforeEach(() => { m.write('/src/swayantra', 'BINARY-v1\n', 0o755); });

  it('VS Code found: enrolls copilot-vscode for the account, then writes the plugin, and lists the device policies for the answer\'s options', async () => {
    const server = stubServer();
    const out: string[] = [];
    expect(await installMain([...BASE, '--fleet-token', TOKEN], deps(server, out, FOUND))).toBe(0);
    const s = JSON.parse(out.at(-1)!) as InstallSummary;
    // One call, with copilot-vscode last; the marketplace did not exist when it was made (written after enrolling).
    expect(server.enrolls()).toHaveLength(1);
    expect(server.enrolls()[0]!.body.runtimes.map((r: { runtime: string }) => r.runtime)).toEqual(['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode']);
    expect(server.enrolls()[0]!.marketplaceAtCall).toBe(false);
    // The managed config names the account's copilot-vscode agent and its key (1.4's format).
    const doc = JSON.parse(m.read('/etc/governagents/config.json'));
    expect(doc.agents.dev.runtimeAgents['copilot-vscode']).toEqual({ agentId: '50000000-0000-4000-8000-000000000004', keyPath: `/etc/governagents/keys/${UID}/copilot-vscode.pem` });
    expect(m.mode(`/etc/governagents/keys/${UID}/copilot-vscode.pem`)).toBe(0o400);
    // The plugin is in place, and the summary lists VS Code after the other runtimes.
    for (const f of PLUGIN.files) expect(m.read(f.path)).toBe(f.text);
    expect(s.runtimes.map((r) => [r.runtime, r.status])).toEqual([['claude-code', 'written'], ['cursor', 'written'], ['codex', 'written'], ['copilot-cli', 'written'], ['copilot-vscode', 'written']]);
    expect(s.vscode).toMatchObject({ found: true, version: '1.142.0', coverage: { managedHooksOnly: false, controlledMcp: false, mcpUrl: `${ORIGIN}/t/acme/mcp`, receivedAt: '2026-10-19T10:00:00.000Z' }, refused: [] });
    const notes = s.runtimes.find((r) => r.runtime === 'copilot-vscode')!.notes.join('\n');
    expect(notes).toContain('ChatHooks = true, ChatPluginsEnabled = true, ChatEnabledPlugins = {"governagents@governagents-managed":true}, ChatExtraMarketplaces = {"governagents-managed":"file:///usr/local/lib/governagents/vscode-marketplace"}');
    expect(notes).toContain('these device policies are written to /etc/vscode/policy.json on this machine');
    expect(JSON.parse(m.read(POLICY))).toEqual(OURS);
    // Not opted in: no output of this run sets ChatAllowManagedHooksOnly, and no output claims a stronger VS Code tier.
    expect(out.join('\n')).not.toContain('ChatAllowManagedHooksOnly =');
    expect(vscodeText(s)).not.toMatch(/\bT[1-4]\b/);
    expect(vscodeText(s)).toContain('Tier: T5 for VS Code');
    // The options are kept for a repeat run, root-owned 0644.
    expect(JSON.parse(m.read(VSCODE_COVERAGE_STATE_PATH))).toMatchObject({ version: 1, tenant: 'acme', pinnedHost: 'app.example.test', managedHooksOnly: false, controlledMcp: false });
    expect(m.mode(VSCODE_COVERAGE_STATE_PATH)).toBe(0o644);
  });

  it('a workspace that opted into managedHooksOnly gets ChatAllowManagedHooksOnly, with its effect printed; a repeat run keeps the options it received', async () => {
    const server = stubServer({ vscode: { managedHooksOnly: true, controlledMcp: true, mcpUrl: `${ORIGIN}/t/acme/mcp` } });
    const out: string[] = [];
    expect(await installMain(['--managed', '--url', ORIGIN, '--tenant', 'acme', '--user', 'dev', '--fleet-token', TOKEN], deps(server, out, FOUND))).toBe(0);
    const text = out.join('\n');
    expect(text).toContain('ChatAllowManagedHooksOnly = true');
    expect(text).toContain('so every other hook the customer uses stops running');
    expect(text).toContain('ChatAllowedMcpServers (controlledMcp) gets no value');
    // Every VS Code line of the summary: none states a tier above T5 (the tier lines name T4 only as "T4 expected, unconfirmed").
    const vscodeLines = text.split('\n').filter((l, i, all) => { const at = all.slice(0, i + 1).reverse().find((x) => x.startsWith('- ')); return at?.startsWith('- VS Code'); });
    expect(vscodeLines.length).toBeGreaterThan(5);
    expect(vscodeLines.join('\n').replace(/\bT[1-6] expected, unconfirmed\b/g, '')).not.toMatch(/\bT[1-4]\b/);
    // A repeat run sends nothing (every account enrolled) and still uses the options the last enrollment carried.
    const again: string[] = [];
    expect(await installMain([...BASE], deps(server, again, FOUND))).toBe(0);
    expect(server.enrolls()).toHaveLength(1);
    const s = JSON.parse(again.at(-1)!) as InstallSummary;
    expect(s.vscode!.coverage).toMatchObject({ managedHooksOnly: true, controlledMcp: true });
    expect(s.runtimes.find((r) => r.runtime === 'copilot-vscode')).toMatchObject({ status: 'unchanged' });
    expect(s.runtimes.find((r) => r.runtime === 'copilot-vscode')!.notes.join('\n')).toContain('ChatAllowManagedHooksOnly = true');
  });

  it('a plan without VS Code (402 naming copilot-vscode): skips VS Code and says so, enrolls the account\'s other runtimes, writes no plugin', async () => {
    const server = stubServer({ refuse: (body) => (body.runtimes.some((r: { runtime: string }) => r.runtime === 'copilot-vscode') ? { status: 402, body: { type: 'about:blank', title: 'Feature not in plan', status: 402, code: 'feature-not-in-plan', detail: 'Your plan (free) does not include the copilot-vscode runtime.', feature: 'coding_agents.copilot', limit: 'runtimes', runtime: 'copilot-vscode', upgradeUrl: `${ORIGIN}/t/acme/admin/billing` } } : null) });
    const out: string[] = [];
    expect(await installMain(['--managed', '--url', ORIGIN, '--tenant', 'acme', '--user', 'dev', '--fleet-token', TOKEN], deps(server, out, FOUND))).toBe(0);
    expect(server.enrolls().map((c) => c.body.runtimes.map((r: { runtime: string }) => r.runtime))).toEqual([['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode'], ['claude-code', 'cursor', 'codex', 'copilot-cli']]);
    const text = out.join('\n');
    expect(text).toContain('skipped for dev: the plan refused VS Code (feature-not-in-plan): Your plan (free) does not include the copilot-vscode runtime.');
    expect(text).toContain(`${ORIGIN}/t/acme/admin/billing`);
    expect(text).toContain('- account dev: enrolled');
    expect(text).toMatch(/- VS Code: skipped: no account has a VS Code agent/);
    expect(m.exists(DIR)).toBe(false);
    expect(existsSync(m.sys(`/etc/governagents/keys/${UID}/copilot-vscode.pem`))).toBe(false);
    expect(existsSync(m.sys(`/etc/governagents/keys/${UID}/.pending-copilot-vscode.pem`))).toBe(false);
    expect(Object.keys(JSON.parse(m.read('/etc/governagents/config.json')).agents.dev.runtimeAgents)).toEqual(['claude-code', 'cursor', 'codex', 'copilot-cli']);
  });

  it('a refusal for another runtime is not retried without VS Code: the account fails as before', async () => {
    const server = stubServer({ refuse: () => ({ status: 402, body: { code: 'feature-not-in-plan', detail: 'Your plan (free) does not include the codex runtime.', runtime: 'codex', limit: 'runtimes' } }) });
    const out: string[] = [];
    expect(await installMain([...BASE, '--fleet-token', TOKEN], deps(server, out, FOUND))).toBe(1);
    expect(server.enrolls()).toHaveLength(1);
    const s = JSON.parse(out.at(-1)!) as InstallSummary;
    expect(s.accounts[0]).toMatchObject({ status: 'failed' });
    expect(s.vscode!.refused).toEqual([]);
    expect(m.exists(DIR)).toBe(false);
  });

  it('VS Code not found: no VS Code agent, no plugin, and the summary says so', async () => {
    const server = stubServer();
    const out: string[] = [];
    expect(await installMain(['--managed', '--url', ORIGIN, '--tenant', 'acme', '--user', 'dev', '--fleet-token', TOKEN], deps(server, out, NOT_FOUND))).toBe(0);
    expect(server.enrolls()[0]!.body.runtimes.map((r: { runtime: string }) => r.runtime)).toEqual(['claude-code', 'cursor', 'codex', 'copilot-cli']);
    expect(out.join('\n')).toContain('- VS Code on this machine: not installed (the runtime table');
    expect(m.exists(DIR)).toBe(false);
  });

  it('--runtime copilot-vscode on a machine without VS Code refuses, and writes nothing', async () => {
    const server = stubServer();
    const out: string[] = [];
    expect(await installMain([...BASE, '--fleet-token', TOKEN, '--runtime', 'copilot-vscode'], deps(server, out, NOT_FOUND))).toBe(1);
    expect(out.at(-1)).toContain('VS Code is not installed on this machine');
    expect(server.calls).toHaveLength(0);
    expect(m.exists('/etc/governagents')).toBe(false);
  });

  it('the default detection runs under the installer\'s root: a bare test machine has no VS Code', async () => {
    const server = stubServer();
    const out: string[] = [];
    const d = deps(server, out, NOT_FOUND);
    delete d.detectVscode;
    expect(await installMain([...BASE, '--fleet-token', TOKEN], d)).toBe(0);
    expect((JSON.parse(out.at(-1)!) as InstallSummary).vscode).toMatchObject({ found: false });
  });
});
