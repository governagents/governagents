/**
 * `governagents doctor`'s `vscode-harness` check, with a fake `GET /cli/me`, a fixture
 * `GUARANTEE_MATRIX` and fixture policy files under a temporary machine root (`managedMachine`: this test's uid reads as
 * root's, so the root-ownership rules run without root). The plugin and `/etc/vscode/policy.json` are laid down by
 * the and the managed VS Code writer, the `policy.d` file and the Copilot managed-settings file by the managed
 * Copilot writer (5.7.2), so the check reads what the installer writes.
 *
 *   - no managed install: T5, and no managed route is checked;
 *   - no heartbeat: "expected, unconfirmed", `warn`, no tier;
 *   - a heartbeat with `payloadRuntime: 'copilot-cli'`: not evidence;
 *   - a plugin heartbeat and a `matches` row for this VS Code version and OS: that row's tier;
 *   - a plugin heartbeat with a `differs` row, a `measured-not-claimed` row, a missing row, or a row observed only on
 *     another OS: "expected, unconfirmed";
 *   - an Agent Host heartbeat on VS Code 1.141: routing does not apply;
 *   - the escape hatch set in `/etc/vscode/policy.json` or in the Copilot managed-settings file: reported, and no Agent
 *     Host tier;
 *   - `ChatAllowManagedHooksOnly` on with the plugin not force-enabled: `fail`;
 *   - no CLI login: "sign in to check the heartbeat";
 *   - the "local workspaces only" line is always printed;
 *   - macOS: the `com.microsoft.VSCode` managed preferences through `plutil`, an object policy as a JSON string;
 *   - `GET /cli/me`'s `lastHeartbeatMeta` as the CLI parses it: its fields only.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { connector, GUARANTEE_MATRIX, renderHookCommand, type GuaranteeMatrixRow, type HookInstallModeSpec } from '@governagents/connectors';
import { parseCliMe, type CliHeartbeatMeta, type CliMe } from '../src/api/cli-me';
import { vscodeHarnessCheck } from '../src/doctor/checks/vscode-harness';
import { createDoctorContext, type DoctorOptions } from '../src/doctor/context';
import type { CliMeProbe } from '../src/doctor/login';
import type { DoctorFinding } from '../src/doctor/types';
import { PLATFORM_TABLES, type PlatformOs } from '../src/platform/index';
import type { RuntimePresence } from '../src/scan/runtimes';
import { VSCODE_LOCAL_WORKSPACES_ONLY } from '../src/vscode/tier';
import { managedCopilotCliWriter } from '../src/writers/managed/copilot';
import { managedVscodeWriter } from '../src/writers/managed/vscode';
import type { ExecFn } from '../src/writers/types';
import { managedMachine, noExec, rootFs, type ManagedMachine } from './writers/managed/helpers';

const UID = process.getuid!();
const ORIGIN = 'https://app.example.test';
const AGENT_CLI = 'agt-copilot-cli-1';
const AGENT_VSC = 'agt-copilot-vscode-1';
const POLICY = '/etc/vscode/policy.json';
const MANAGED_SETTINGS = '/etc/github-copilot/managed-settings.json';
const PLIST = '/Library/Managed Preferences/com.microsoft.VSCode.plist';
const PLUGIN_ID = 'governagents@governagents-managed';
const MARKETPLACE = { 'governagents-managed': 'file:///usr/local/lib/governagents/vscode-marketplace' };
const TIER_CLAIM = /\bT[1-4]\b/;
const claims = (text: string) => text.replace(/\bT[1-6] expected, unconfirmed\b/g, '');

/** `GUARANTEE_MATRIX` with rows replaced (null removes one). */
const fixture = (over: Record<string, Partial<GuaranteeMatrixRow> | null>): GuaranteeMatrixRow[] =>
  GUARANTEE_MATRIX.flatMap((r) => (over[r.id] === null ? [] : [{ ...r, ...(over[r.id] ?? {}) }]));
const measuredOn = (os: Array<'linux' | 'darwin'>, version = '1.142.0') => ({ provenance: [{ runtime: 'copilot-vscode' as const, version, os, dates: ['2026-11-02'], measuredBy: ['3.4a-shipped-plugin'] }], osObserved: os });
/** The plugin row as the run on the shipped plugin would leave it. */
const PLUGIN_MATCHES = fixture({ 'vscode-local-plugin': { status: 'matches', tier: 'T4', ...measuredOn(['linux']) } });
/** Both managed rows measured (the Agent Host's tier is a fixture: §3 claims none for it yet). */
const BOTH_MATCH = fixture({ 'vscode-local-plugin': { status: 'matches', tier: 'T4', ...measuredOn(['linux']) }, 'vscode-agent-host': { status: 'matches', tier: 'T3 (fixture)', ...measuredOn(['linux']) } });

const presence = (version: string | null): RuntimePresence => ({ runtime: 'copilot-vscode', installed: true, binaries: [{ name: 'code', path: '/usr/bin/code', version }], apps: [], configDirs: [], version });
const heartbeat = (meta: Partial<CliHeartbeatMeta> | null, at: string | null = new Date(Date.now() + 3_600_000).toISOString()) => ({
  lastHeartbeatAt: at,
  lastHeartbeatMeta: meta === null ? null : { runtime: 'copilot-vscode', event: 'SessionStart', hookVersion: '0.2.0', installMode: 'managed', installedBy: 'vscode-plugin', payloadRuntime: 'copilot-vscode', ...meta },
});
const meWith = (agent: Partial<CliMe['agents'][number]>): CliMeProbe => ({
  state: 'ok',
  me: {
    user: { id: 'usr-1', email: 'dev@example.test' }, tenant: { slug: 'acme', name: 'Acme' }, apiBase: ORIGIN, mfaEnrolled: true,
    agents: [{ id: AGENT_VSC, slug: 'copilot-vscode-devbox', runtime: 'copilot-vscode', status: 'active', installSource: 'fleet', machine: { id: 'mch-1', hostname: 'devbox' }, lastHeartbeatAt: null, lastHeartbeatMeta: null, lastSeenAt: null, ...agent }],
  },
});

interface Fx {
  m: ManagedMachine;
  home: string;
  os: PlatformOs;
  me: CliMeProbe;
  exec: ExecFn;
  run(deps?: Parameters<typeof vscodeHarnessCheck>[0], over?: Partial<DoctorOptions>): Promise<DoctorFinding[]>;
  writeJson(p: string, doc: unknown): void;
  json(p: string): Record<string, unknown>;
}

let fx: Fx | undefined;
afterEach(() => { if (fx) { fx.m.cleanup(); rmSync(fx.home, { recursive: true, force: true }); } fx = undefined; });

/**
 * A machine with VS Code. `managed`: the managed config for the account `dev` (its copilot-vscode agent), the plugin
 * and (Linux) its device policies, and the options the installer kept; `copilotCoverage` adds the Copilot writer's
 * policy.d and managed-settings files.
 */
async function machine(opts: { os?: PlatformOs; managed?: boolean; copilotCoverage?: boolean; managedHooksOnly?: boolean; version?: string | null } = {}): Promise<Fx> {
  const m = managedMachine();
  const home = realpathSync(mkdtempSync(path.join(tmpdir(), 'sy-vscode-home-')));
  const os = opts.os ?? 'linux';
  const version = opts.version === undefined ? '1.142.0' : opts.version;
  if (opts.managed !== false) {
    m.write('/etc/governagents/config.json', `${JSON.stringify({ version: 1, url: ORIGIN, pinnedHost: 'app.example.test', tenant: 'acme', agents: { dev: { agentId: AGENT_CLI, keyPath: `/etc/governagents/keys/${UID}/copilot-cli.pem`, runtimeAgents: { 'copilot-vscode': { agentId: AGENT_VSC, keyPath: `/etc/governagents/keys/${UID}/copilot-vscode.pem` } } } } }, null, 2)}\n`);
    const coverage = { managedHooksOnly: opts.managedHooksOnly === true, controlledMcp: false, copilotCoverage: opts.copilotCoverage === true, mcpUrl: `${ORIGIN}/t/acme/mcp`, receivedAt: '2026-10-19T10:00:00.000Z' };
    m.write('/etc/governagents/vscode-coverage.json', `${JSON.stringify({ version: 1, tenant: 'acme', pinnedHost: 'app.example.test', ...coverage }, null, 2)}\n`);
    const env = m.env({ os, options: { vscode: { presence: { installed: true, version, found: ['/usr/bin/code'], notes: [] }, pluginVersion: '0.2.0', coverage }, copilotCoverage: opts.copilotCoverage === true } });
    const w = managedVscodeWriter(env);
    await w.apply(await w.plan());
    if (opts.copilotCoverage) {
      const c = managedCopilotCliWriter(env);
      await c.apply(await c.plan());
    }
  }
  const f: Fx = {
    m, home, os,
    me: meWith(heartbeat({})),
    exec: noExec,
    writeJson: (p, doc) => m.write(p, `${JSON.stringify(doc, null, 2)}\n`),
    json: (p) => JSON.parse(m.read(p)) as Record<string, unknown>,
    async run(deps = {}, over = {}) {
      const ctx = createDoctorContext({
        home, env: { PATH: '/usr/bin:/bin' }, projectDir: null, platform: PLATFORM_TABLES[os], uid: UID,
        account: { name: 'dev', uid: UID, home }, systemRoot: m.root, fs: rootFs(), exec: f.exec,
        build: { version: '0.2.0', target: `${os}-x64`, compiled: true }, cliMe: async () => f.me, ...over,
      });
      return vscodeHarnessCheck({ detect: () => presence(version), ...deps }).run(ctx) as Promise<DoctorFinding[]>;
    },
  };
  fx = f;
  return f;
}

const tierLine = (r: DoctorFinding[], route: 'plugin' | 'agent-host') => r.find((x) => x.message.includes(route === 'plugin' ? 'Local harness with the force-enabled Govern Agents plugin:' : 'Copilot Agent Host (the Copilot coverage opt-in):'));
const expectLocalLine = (r: DoctorFinding[]) => expect(r[0]!.message).toContain(VSCODE_LOCAL_WORKSPACES_ONLY);

describe('vscode-harness', () => {
  it('reports nothing when VS Code is not on the machine', async () => {
    const f = await machine();
    expect(await f.run({ detect: () => ({ runtime: 'copilot-vscode', installed: false, binaries: [], apps: [], configDirs: [], version: null }) })).toEqual([]);
  });

  it('no managed install: a user or repo install is T5, and no managed route is checked', async () => {
    const f = await machine({ managed: false });
    // The Copilot user hook file VS Code's Local harness reads, as the writer writes it.
    const s: HookInstallModeSpec = connector('copilot-cli')!.hookInstall!.user!;
    const hooks: Record<string, unknown[]> = {};
    for (const e of s.events) hooks[e.event] = [{ type: s.shape.entryType, [s.shape.commandKey]: renderHookCommand(s.command, e.timeoutSeconds, path.join(f.home, '.governagents/bin/governagents')), [s.shape.timeoutKey]: e.timeoutSeconds }];
    mkdirSync(path.join(f.home, '.copilot', 'hooks'), { recursive: true });
    writeFileSync(path.join(f.home, '.copilot', 'hooks', 'governagents.json'), JSON.stringify({ version: s.shape.version, hooks }));
    const r = await f.run({ matrix: BOTH_MATCH });
    expectLocalLine(r);
    expect(r.every((x) => x.status === 'ok')).toBe(true);
    expect(r[1]!.message).toContain('Local harness, user or repo install: T5');
    expect(r[1]!.message).toContain('the plugin and Agent Host routes are not checked');
    // nothing about the plugin, its policies or the Agent Host, and no tier above T5
    const text = r.map((x) => x.message).join('\n');
    expect(text).not.toContain('vscode-marketplace');
    expect(text).not.toContain('ChatEnabledPlugins');
    expect(text).not.toContain('managed-settings');
    expect(text).not.toMatch(TIER_CLAIM);
    // with no Govern Agents file VS Code reads, it says so (warn), still T5-free and managed-free
    rmSync(path.join(f.home, '.copilot'), { recursive: true, force: true });
    const none = await f.run();
    expect(none[1]).toMatchObject({ status: 'warn' });
    expect(none[1]!.message).toContain('VS Code\'s agent sessions are not checked here');
  });

  it('managed, plugin in force, no heartbeat: "expected, unconfirmed", warn, no tier, and T5 until measured', async () => {
    const f = await machine();
    f.me = meWith(heartbeat(null, null));
    const r = await f.run({ matrix: PLUGIN_MATCHES });
    expectLocalLine(r);
    expect(r.filter((x) => x.status === 'fail')).toEqual([]);
    expect(r.find((x) => x.message.includes('the device policies that force-enable the Govern Agents plugin with hooks on are in force'))).toMatchObject({ status: 'ok' });
    expect(r.find((x) => x.message.startsWith('the Govern Agents VS Code plugin is installed'))).toMatchObject({ status: 'ok' });
    const t = tierLine(r, 'plugin')!;
    expect(t.status).toBe('warn');
    expect(t.message).toContain('expected, unconfirmed (no runtime evidence: agent copilot-vscode-devbox has sent no heartbeat');
    expect(t.message).toContain('the plugin sends no heartbeat yet');
    expect(t.message).toContain('T5 until measured');
    expect(t.message).toContain(VSCODE_LOCAL_WORKSPACES_ONLY);
    expect(claims(t.message)).not.toMatch(TIER_CLAIM);
  });

  it('a heartbeat with payloadRuntime copilot-cli is not evidence', async () => {
    const f = await machine();
    f.me = meWith(heartbeat({ payloadRuntime: 'copilot-cli' }));
    const t = tierLine(await f.run({ matrix: PLUGIN_MATCHES }), 'plugin')!;
    expect(t.status).toBe('warn');
    expect(t.message).toContain('carries payloadRuntime copilot-cli, not copilot-vscode, so it is not VS Code evidence');
    expect(claims(t.message)).not.toMatch(TIER_CLAIM);
    // nor is a VS Code heartbeat from another hook (no label, or the policy.d label on the plugin route)
    f.me = meWith(heartbeat({ installedBy: undefined }));
    expect(tierLine(await f.run({ matrix: PLUGIN_MATCHES }), 'plugin')!.message).toContain('a hook with no --installed-by label');
    f.me = meWith(heartbeat({ installedBy: 'copilot-policy-d' }));
    expect(tierLine(await f.run({ matrix: PLUGIN_MATCHES }), 'plugin')!.status).toBe('warn');
    // nor one older than the policy files
    f.me = meWith(heartbeat({}, '2020-01-01T00:00:00.000Z'));
    expect(tierLine(await f.run({ matrix: PLUGIN_MATCHES }), 'plugin')!.message).toContain('is older than the last change to the policy files');
  });

  it('a plugin heartbeat and a matches row for this VS Code version and OS: that row\'s tier (ok)', async () => {
    const f = await machine();
    const t = tierLine(await f.run({ matrix: PLUGIN_MATCHES }), 'plugin')!;
    expect(t.status).toBe('ok');
    expect(t.message).toContain('VS Code 1.142.0, Local harness with the force-enabled Govern Agents plugin: T4 (measured by the guarantee matrix on Linux for VS Code 1.142.0; runtime evidence: agent copilot-vscode-devbox\'s VS Code heartbeat at');
    expect(t.message).toContain(VSCODE_LOCAL_WORKSPACES_ONLY);
  });

  it('a plugin heartbeat with a differs, measured-not-claimed, missing or other-OS row, or another VS Code release: "expected, unconfirmed"', async () => {
    const f = await machine();
    const rows: Array<[string, GuaranteeMatrixRow[]]> = [
      ['differs', fixture({ 'vscode-local-plugin': { status: 'differs', tier: null, ...measuredOn(['linux']) } })],
      ['measured-not-claimed', fixture({ 'vscode-local-plugin': { status: 'measured-not-claimed', tier: 'T5', ...measuredOn(['linux']), gate: { requires: ['0.8a', '3.4a', '3.4a-shipped-plugin'], met: ['0.8a', '3.4a'], missing: ['3.4a-shipped-plugin'], needsTableUpdate: false, tableUpdated: true } } })],
      ['missing', fixture({ 'vscode-local-plugin': null })],
      ['other OS', fixture({ 'vscode-local-plugin': { status: 'matches', tier: 'T4', ...measuredOn(['darwin']) } })],
      ['another release', fixture({ 'vscode-local-plugin': { status: 'matches', tier: 'T4', ...measuredOn(['linux'], '1.141.0') } })],
      ['the published matrix', GUARANTEE_MATRIX],
    ];
    for (const [why, matrix] of rows) {
      const t = tierLine(await f.run({ matrix }), 'plugin')!;
      expect({ why, status: t.status }).toEqual({ why, status: 'warn' });
      expect(t.message).toContain('expected, unconfirmed (');
      expect(t.message).toContain('T5 until measured');
      expect(claims(t.message)).not.toMatch(TIER_CLAIM);
    }
    expect(tierLine(await f.run({ matrix: rows[3]![1] }), 'plugin')!.message).toContain('was measured on macOS, not on Linux');
    expect(tierLine(await f.run({ matrix: rows[1]![1] }), 'plugin')!.message).toContain('no recorded run by 3.4a-shipped-plugin');
  });

  it('an Agent Host heartbeat on VS Code 1.141: routing does not apply, and no Agent Host tier', async () => {
    const f = await machine({ copilotCoverage: true, version: '1.141.0' });
    f.me = meWith(heartbeat({ installedBy: 'copilot-policy-d' }));
    const r = await f.run({ matrix: BOTH_MATCH });
    expectLocalLine(r);
    const host = r.find((x) => x.message.includes('routing does not apply on this version'))!;
    expect(host).toMatchObject({ status: 'ok', path: MANAGED_SETTINGS });
    expect(host.message).toContain('VS Code 1.141.0 is older than 1.142.0');
    expect(tierLine(r, 'agent-host')).toBeUndefined();
  });

  it('the Agent Host on 1.142 with policy.d hooks: its heartbeat and a matches row give the row\'s tier; without them "expected, unconfirmed"', async () => {
    const f = await machine({ copilotCoverage: true });
    f.me = meWith(heartbeat({ installedBy: 'copilot-policy-d' }));
    const r = await f.run({ matrix: BOTH_MATCH });
    expect(r.find((x) => x.message.includes('routes agent sessions to the Copilot Agent Host'))).toMatchObject({ status: 'ok' });
    expect(tierLine(r, 'agent-host')).toMatchObject({ status: 'ok' });
    expect(tierLine(r, 'agent-host')!.message).toContain('T3 (fixture) (measured by the guarantee matrix on Linux');
    // the plugin route's evidence is the plugin's label, so the same heartbeat is not evidence there
    expect(tierLine(r, 'plugin')).toMatchObject({ status: 'warn' });
    // the published matrix: expected, unconfirmed
    const pub = tierLine(await f.run({ matrix: GUARANTEE_MATRIX }), 'agent-host')!;
    expect(pub.status).toBe('warn');
    expect(pub.message).toContain('expected, unconfirmed');
    expect(pub.message).not.toContain('T5 until measured');
  });

  it('the escape hatch set in /etc/vscode/policy.json or in the Copilot managed-settings file: reported, and no Agent Host tier', async () => {
    const f = await machine({ copilotCoverage: true });
    f.me = meWith(heartbeat({ installedBy: 'copilot-policy-d' }));
    f.writeJson(POLICY, { ...f.json(POLICY), ChatTemporaryDefaultToLocalHarness: true });
    let r = await f.run({ matrix: BOTH_MATCH });
    let hatch = r.find((x) => x.message.includes('the escape hatch vscode.temporaryDefaultToLocalHarness is set'))!;
    expect(hatch).toMatchObject({ status: 'warn', path: POLICY });
    expect(hatch.message).toContain('the device policy ChatTemporaryDefaultToLocalHarness');
    expect(hatch.message).toContain('a value delivered by server-managed settings cannot be read here');
    expect(tierLine(r, 'agent-host')).toMatchObject({ status: 'warn' });
    expect(tierLine(r, 'agent-host')!.message).toContain('no tier, because the escape hatch keeps sessions on the Local harness');
    // the plugin route is untouched by it
    expect(tierLine(r, 'plugin')).toBeDefined();

    const doc = f.json(POLICY);
    delete doc.ChatTemporaryDefaultToLocalHarness;
    f.writeJson(POLICY, doc);
    f.writeJson(MANAGED_SETTINGS, { ...f.json(MANAGED_SETTINGS), 'vscode.temporaryDefaultToLocalHarness': true });
    r = await f.run({ matrix: BOTH_MATCH });
    hatch = r.find((x) => x.message.includes('the escape hatch vscode.temporaryDefaultToLocalHarness is set'))!;
    expect(hatch).toMatchObject({ status: 'warn', path: MANAGED_SETTINGS });
    expect(tierLine(r, 'agent-host')!.message).toContain('no tier');
    // not set anywhere: said, with what doctor cannot read
    f.writeJson(MANAGED_SETTINGS, Object.fromEntries(Object.entries(f.json(MANAGED_SETTINGS)).filter(([k]) => k !== 'vscode.temporaryDefaultToLocalHarness')));
    const clear = (await f.run({ matrix: BOTH_MATCH })).find((x) => x.message.includes('is not set where this machine can read it'))!;
    expect(clear.status).toBe('ok');
    expect(clear.message).toContain('a value delivered by server-managed settings cannot be read here');
  });

  it('ChatAllowManagedHooksOnly on with the plugin not force-enabled: fail; the plugin not in force: fail and no tier', async () => {
    const f = await machine();
    const doc = f.json(POLICY);
    delete doc.ChatEnabledPlugins;
    f.writeJson(POLICY, { ...doc, ChatAllowManagedHooksOnly: true });
    const r = await f.run({ matrix: PLUGIN_MATCHES });
    expect(r.find((x) => x.message.includes('ChatAllowManagedHooksOnly is on and the Govern Agents plugin is not force-enabled'))).toMatchObject({ status: 'fail' });
    expect(r.find((x) => x.message.startsWith('the Govern Agents plugin is not in force'))).toMatchObject({ status: 'fail' });
    expect(r.find((x) => x.message.startsWith('the Govern Agents plugin is not in force'))!.message).toContain(`ChatEnabledPlugins is not set in ${POLICY}`);
    expect(tierLine(r, 'plugin')!.message).toContain('no tier, because the plugin is not in force');
    // hooks switched off by policy: fail
    f.writeJson(POLICY, { ...f.json(POLICY), ChatEnabledPlugins: { [PLUGIN_ID]: true }, ChatAllowManagedHooksOnly: false, ChatHooks: false });
    expect((await f.run()).find((x) => x.message.startsWith('the Govern Agents plugin is not in force'))!.message).toContain(`ChatHooks is false in ${POLICY}, not true`);
    // on, with the workspace's opt-in and our plugin force-enabled: no finding about it
    const opted = await machine({ managedHooksOnly: true });
    expect((await opted.run()).filter((x) => x.message.includes('ChatAllowManagedHooksOnly'))).toEqual([]);
  });

  it('the plugin missing, or a marketplace file a user could change, on a managed machine: fail', async () => {
    const f = await machine();
    rmSync(f.m.sys('/usr/local/lib/governagents/vscode-marketplace'), { recursive: true, force: true });
    const r = await f.run();
    expect(r.find((x) => x.message.startsWith('the Govern Agents VS Code plugin is not installed'))).toMatchObject({ status: 'fail' });
    const g = await machine();
    const hooks = '/usr/local/lib/governagents/vscode-marketplace/governagents/hooks.json';
    g.m.write(hooks, g.m.read(hooks), 0o666);
    expect((await g.run()).filter((x) => x.status === 'fail').map((x) => x.path)).toContain(hooks);
  });

  it('double registration: Govern Agents\' Copilot user hook file next to the plugin is a warn', async () => {
    const f = await machine();
    const s: HookInstallModeSpec = connector('copilot-cli')!.hookInstall!.user!;
    const hooks: Record<string, unknown[]> = {};
    for (const e of s.events) hooks[e.event] = [{ type: s.shape.entryType, [s.shape.commandKey]: renderHookCommand(s.command, e.timeoutSeconds, '/usr/local/lib/governagents/governagents'), [s.shape.timeoutKey]: e.timeoutSeconds }];
    mkdirSync(path.join(f.home, '.copilot', 'hooks'), { recursive: true });
    writeFileSync(path.join(f.home, '.copilot', 'hooks', 'governagents.json'), JSON.stringify({ version: s.shape.version, hooks }));
    const d = (await f.run()).find((x) => x.message.startsWith('double registration'))!;
    expect(d.status).toBe('warn');
    expect(d.message).toContain('one VS Code call is checked twice');
  });

  it('no CLI login: "expected, unconfirmed (sign in to check the heartbeat)"', async () => {
    const f = await machine();
    f.me = { state: 'signed-out', reason: 'reading the hook\'s events needs the CLI login, and this machine has none (governagents init signs in)' };
    const t = tierLine(await f.run({ matrix: PLUGIN_MATCHES }), 'plugin')!;
    expect(t.status).toBe('warn');
    expect(t.message).toContain('expected, unconfirmed (sign in to check the heartbeat');
    expect(t.fix).toContain('governagents init');
  });

  it('macOS: the com.microsoft.VSCode managed preferences through plutil; an object policy must be a JSON string', async () => {
    const f = await machine({ os: 'darwin' });
    const prefs: Record<string, unknown> = { ChatHooks: true, ChatPluginsEnabled: true, ChatEnabledPlugins: JSON.stringify({ [PLUGIN_ID]: true }), ChatExtraMarketplaces: JSON.stringify(MARKETPLACE) };
    f.m.write(PLIST, 'bplist00 (a stand-in: plutil is faked)');
    const seen: string[][] = [];
    f.exec = (file, args) => {
      seen.push([file, ...args]);
      return file === '/usr/bin/plutil' && args.at(-1) === f.m.sys(PLIST) ? { status: 0, stdout: JSON.stringify(prefs), stderr: '' } : { status: 1, stdout: '', stderr: 'no such file' };
    };
    let r = await f.run({ matrix: fixture({ 'vscode-local-plugin': { status: 'matches', tier: 'T4', ...measuredOn(['darwin']) } }) });
    expect(seen[0]).toEqual(['/usr/bin/plutil', '-convert', 'json', '-o', '-', f.m.sys(PLIST)]);
    expect(r.find((x) => x.message.includes('force-enable the Govern Agents plugin with hooks on are in force'))).toMatchObject({ status: 'ok', path: PLIST });
    expect(tierLine(r, 'plugin')).toMatchObject({ status: 'ok' });
    expect(tierLine(r, 'plugin')!.message).toContain('T4 (measured by the guarantee matrix on macOS');
    // an object policy delivered as a dictionary: VS Code applies no value, so the plugin is not force-enabled
    prefs.ChatEnabledPlugins = { [PLUGIN_ID]: true };
    r = await f.run();
    expect(r.find((x) => x.message.startsWith('the Govern Agents plugin is not in force'))!.message).toContain('ChatEnabledPlugins is not a string there');
    // no profile installed: fail, and the fix names the MDM profile
    rmSync(f.m.sys(PLIST));
    const none = (await f.run()).find((x) => x.message.startsWith('the Govern Agents plugin is not in force'))!;
    expect(none.status).toBe('fail');
    expect(none.message).toContain(`no VS Code device policy is on this machine (${PLIST}, /Library/Managed Preferences/dev/com.microsoft.VSCode.plist)`);
    expect(none.fix).toContain('deploy the com.microsoft.VSCode profile');
  });

  it('the "local workspaces only" line is always printed', async () => {
    for (const managed of [false, true]) {
      const f = await machine({ managed });
      const r = await f.run();
      expect(r[0]!.message).toContain(`VS Code 1.142.0 found (/usr/bin/code); ${VSCODE_LOCAL_WORKSPACES_ONLY}`);
      fx!.m.cleanup(); rmSync(fx!.home, { recursive: true, force: true }); fx = undefined;
    }
  });

  it('with the published matrix nothing names a tier above T5, whatever the evidence', async () => {
    const f = await machine({ copilotCoverage: true });
    for (const label of ['vscode-plugin', 'copilot-policy-d']) {
      f.me = meWith(heartbeat({ installedBy: label }));
      for (const x of await f.run()) expect(claims(x.message)).not.toMatch(TIER_CLAIM);
    }
  });
});

describe('GET /cli/me lastHeartbeatMeta, as the CLI reads it', () => {
  const body = (meta: unknown) => ({ user: { id: 'u', email: 'e@example.test' }, tenant: { slug: 'acme', name: null }, apiBase: ORIGIN, mfaEnrolled: false, agents: [{ id: 'a', slug: 's', runtime: 'copilot-vscode', status: 'active', lastHeartbeatAt: null, lastSeenAt: null, ...(meta === undefined ? {} : { lastHeartbeatMeta: meta }) }] });
  it('keeps only the heartbeat\'s fields; absent is null; a field of the wrong type refuses the whole answer', () => {
    expect(parseCliMe(body(undefined))!.agents[0]!.lastHeartbeatMeta).toBeNull();
    expect(parseCliMe(body(null))!.agents[0]!.lastHeartbeatMeta).toBeNull();
    expect(parseCliMe(body({ runtime: 'copilot-vscode', event: 'SessionStart', hookVersion: '0.2.0', installMode: 'managed', installedBy: 'vscode-plugin', payloadRuntime: 'copilot-vscode', transcript_path: '/x' }))!.agents[0]!.lastHeartbeatMeta)
      .toEqual({ runtime: 'copilot-vscode', event: 'SessionStart', hookVersion: '0.2.0', installMode: 'managed', installedBy: 'vscode-plugin', payloadRuntime: 'copilot-vscode' });
    expect(parseCliMe(body({ runtime: 'copilot-vscode', event: 'SessionStart', hookVersion: '0.2.0', installMode: 'managed' }))!.agents[0]!.lastHeartbeatMeta).toEqual({ runtime: 'copilot-vscode', event: 'SessionStart', hookVersion: '0.2.0', installMode: 'managed' });
    expect(parseCliMe(body({ runtime: 'copilot-vscode', event: 'SessionStart', hookVersion: '0.2.0', installMode: 'managed', payloadRuntime: 7 }))).toBeNull();
    expect(parseCliMe(body('copilot-vscode'))).toBeNull();
  });
});
