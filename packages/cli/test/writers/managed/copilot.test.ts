/**
 * The managed Copilot CLI writer: `policy.d/governagents.json`, root-owned and not writable by group or
 * others; no Copilot managed-settings file (the Copilot coverage opt-in); `verify` reuses the `copilot-policy-d-owner` reading, so a group-writable file is reported by `verify` and by `doctor`.
 *
 * With the opt-in, the managed-settings file is a root-owned regular file nobody else can write, holds the floor
 * keys, any Agent Host routing key the record gives, and `allowedMcpServers` only with controlled MCP; a customer's keys
 * survive install and uninstall; a link or a directory at the path is refused; the effects are in the plan's notes; the
 * policy.d entries carry `--installed-by copilot-policy-d`.
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { chmodSync, mkdirSync, symlinkSync } from 'node:fs';
import { CAPABILITIES, MANAGED_BINARY, MCP_BRIDGE_INSTALL, VSCODE_COVERAGE_EFFECTS, renderMcpBridgeEntry, type CapabilitiesFile } from '@governagents/connectors';
import { compileNativeFloor } from '@governagents/policy/floors';
import { copilotPolicyDOwner } from '../../../src/doctor/checks/copilot-policy-d-owner';
import { managedDoctorContext, managedWriterFor, type ManagedInstallOptions, type VscodePresence } from '../../../src/writers/managed/index';
// The Copilot coverage extras, the policy.d SessionStart rule and the list merge.
import { allowedMcpServerEntries, copilotBridgeServerCommand, copilotManagedSettingsExtras, copilotPolicyDEvents, copilotPolicyDSessionStart } from '../../../src/writers/managed/copilot';
import { mergeListEntries, removeListEntries } from '../../../src/writers/managed/floor';
import { managedMachine, type ManagedMachine } from './helpers';

const FILE = '/etc/github-copilot/policy.d/governagents.json';
let m: ManagedMachine;
beforeEach(() => { m = managedMachine(); });
afterEach(() => m.cleanup());

describe('the managed Copilot CLI policy.d file', () => {
  it('writes PreToolUse and PostToolUse in Copilot\'s format, 0644 in a 0755 policy.d, and no managed-settings file', async () => {
    const w = managedWriterFor('copilot-cli', m.env());
    const plan = await w.plan();
    await w.apply(plan);
    const doc = JSON.parse(m.read(FILE));
    // Every policy.d entry carries --installed-by copilot-policy-d (a heartbeat label), and no SessionStart
    // while capabilities.json does not record that the Agent Host runs policy.d hooks.
    const entry = { type: 'command', bash: `/usr/bin/env -i ${MANAGED_BINARY} hook copilot-cli --timeout 600 --installed-by copilot-policy-d`, timeoutSec: 600 };
    expect(doc).toEqual({ version: 1, hooks: { PreToolUse: [entry], PostToolUse: [entry] } });
    expect(plan.notes.join('\n')).toContain('the policy.d entries carry --installed-by copilot-policy-d');
    expect(plan.notes.join('\n')).toContain('carry no SessionStart');
    expect(m.mode(FILE)).toBe(0o644);
    expect(m.mode('/etc/github-copilot/policy.d')).toBe(0o755);
    expect(m.exists('/etc/github-copilot/managed-settings.json')).toBe(false);
    expect(plan.notes.some((n) => n.includes('no Copilot managed-settings file is written') && n.includes('no native floor for Copilot CLI'))).toBe(true);
    const v = await w.verify();
    expect(v.ok).toBe(true);
    expect(v.checks.find((c) => c.id === 'policy-d-owner')).toMatchObject({ ok: true });
  });

  it('a policy.d file made group-writable is reported by verify and by doctor\'s copilot-policy-d-owner', async () => {
    const w = managedWriterFor('copilot-cli', m.env());
    await w.apply(await w.plan());
    chmodSync(m.sys(FILE), 0o664);
    const v = await w.verify();
    expect(v.ok).toBe(false);
    expect(v.checks.filter((c) => !c.ok).map((c) => c.detail).join('\n')).toContain('writable by the group');
    const doctor = await copilotPolicyDOwner.run(managedDoctorContext(m.env()));
    expect(doctor.some((f) => f.status === 'fail' && f.message.includes('writable by the group'))).toBe(true);
  });

  it('a binary a user could replace (its directory group-writable) fails verify', async () => {
    const w = managedWriterFor('copilot-cli', m.env());
    await w.apply(await w.plan());
    chmodSync(m.sys('/usr/local/lib/governagents'), 0o775);
    const v = await w.verify();
    expect(v.checks.find((c) => c.id === 'binary')).toMatchObject({ ok: false });
  });
});

// Copilot CLI's T2 floor in the Copilot managed-settings file, written only with the tenant's opt-in.
describe('the Copilot managed-settings floor (the Copilot coverage opt-in)', () => {
  const SETTINGS = '/etc/github-copilot/managed-settings.json';
  const RULES = compileNativeFloor('copilot').rules.map((r) => r.rule);

  it('with the opt-in on: permissions.deny for the critical tier and disableBypassPermissionsMode, root-owned 0644, with the VS Code effects in the notes', async () => {
    const w = managedWriterFor('copilot-cli', m.env({ options: { copilotCoverage: true } }));
    const plan = await w.plan();
    expect(plan.floor).toMatchObject({ file: SETTINGS, written: true, optIn: { option: 'copilotCoverage', on: true } });
    expect(plan.notes.join('\n')).toContain('turns off VS Code\'s built-in Claude and Codex agent sessions');
    await w.apply(plan);
    expect(JSON.parse(m.read(SETTINGS))).toEqual({ permissions: { disableBypassPermissionsMode: 'disable', deny: RULES } });
    expect(m.mode(SETTINGS)).toBe(0o644);
    const v = await w.verify();
    expect(v.ok).toBe(true);
    expect(v.checks.find((c) => c.id === 'floor')).toMatchObject({ ok: true });
    expect(v.checks.find((c) => c.id === 'floor-owner')).toMatchObject({ ok: true });
    expect((await w.plan()).changed).toBe(false);
    // The macOS file is the documented one.
    expect((await managedWriterFor('copilot-cli', m.env({ os: 'darwin', options: { copilotCoverage: true } })).plan()).floor?.file).toBe('/Library/Application Support/GitHubCopilot/managed-settings.json');
  });

  it('with the option off or absent: no managed-settings file, and the plan says there is no native floor', async () => {
    for (const options of [{}, { copilotCoverage: false }]) {
      const w = managedWriterFor('copilot-cli', m.env({ options }));
      const plan = await w.plan();
      expect(plan.floor).toMatchObject({ written: false, optIn: { option: 'copilotCoverage', on: false } });
      expect(plan.files.map((f) => f.path)).toEqual([FILE]);
      await w.apply(plan);
      expect(m.exists(SETTINGS)).toBe(false);
      expect(plan.notes.some((n) => n.includes('no native floor for Copilot CLI'))).toBe(true);
      expect((await w.verify()).checks.find((c) => c.id === 'floor')).toMatchObject({ ok: true });
    }
  });

  it('with the option off, an organization\'s managed-settings file is not read: a symbolic link there fails nothing', async () => {
    m.write('/etc/github-copilot/org-settings.json', '{}');
    symlinkSync(m.sys('/etc/github-copilot/org-settings.json'), m.sys(SETTINGS));
    const w = managedWriterFor('copilot-cli', m.env());
    const plan = await w.plan();
    expect(plan.files.map((f) => f.path)).toEqual([FILE]);
    await w.apply(plan);
    const v = await w.verify();
    expect(v.ok).toBe(true);
    // With the opt-in on, the link is refused: a managed install writes the file itself.
    await expect(managedWriterFor('copilot-cli', m.env({ options: { copilotCoverage: true } })).plan()).rejects.toThrow('symbolic link');
  });

  it('a tenant that opts out: the file we created goes; an organization\'s own managed settings get ours taken out and stay', async () => {
    await managedWriterFor('copilot-cli', m.env({ options: { copilotCoverage: true } })).apply(await managedWriterFor('copilot-cli', m.env({ options: { copilotCoverage: true } })).plan());
    expect(m.exists(SETTINGS)).toBe(true);
    const off = managedWriterFor('copilot-cli', m.env());
    const applied = await off.apply(await off.plan());
    expect(applied.deleted).toEqual([SETTINGS]);
    expect(m.exists(SETTINGS)).toBe(false);

    const org = { permissions: { deny: ['Shell(terraform destroy *)'] }, extraKnownMarketplaces: {} };
    m.write(SETTINGS, JSON.stringify(org, null, 2) + '\n');
    const on = managedWriterFor('copilot-cli', m.env({ options: { copilotCoverage: true } }));
    await on.apply(await on.plan());
    expect(JSON.parse(m.read(SETTINGS)).permissions.deny).toEqual(['Shell(terraform destroy *)', ...RULES]);
    const again = managedWriterFor('copilot-cli', m.env({ options: { copilotCoverage: false } }));
    await again.apply(await again.plan());
    expect(JSON.parse(m.read(SETTINGS))).toEqual(org);
    // remove (MDM uninstall) on an opted-in machine takes out only ours as well.
    await on.apply(await on.plan());
    await on.remove();
    expect(JSON.parse(m.read(SETTINGS))).toEqual(org);
  });
});


describe('Copilot coverage on the Agent Host', () => {
  const SETTINGS = '/etc/github-copilot/managed-settings.json';
  const RULES = compileNativeFloor('copilot').rules.map((r) => r.rule);
  const MCP_URL = 'https://app.example.test/t/acme/mcp';
  const presence = (version: string | null, installed = true): VscodePresence => ({ installed, version, found: installed ? ['/usr/bin/code'] : [], notes: [] });
  const opts = (o: { coverage?: boolean; mcp?: boolean; version?: string | null; installed?: boolean } = {}): ManagedInstallOptions => ({
    ...(o.coverage === undefined ? {} : { copilotCoverage: o.coverage }),
    ...(o.mcp === undefined ? {} : { copilotMcp: { controlledMcp: o.mcp, mcpUrl: MCP_URL } }),
    ...(o.version === undefined && o.installed === undefined ? {} : { vscode: { presence: presence(o.version ?? null, o.installed ?? true), pluginVersion: '0.1.0', coverage: null } }),
  });
  const run = async (options: ManagedInstallOptions) => {
    const w = managedWriterFor('copilot-cli', m.env({ options }));
    const plan = await w.plan();
    await w.apply(plan);
    return { w, plan, verify: await w.verify() };
  };
  const vscodeWords = () => copilotBridgeServerCommand('copilot-vscode', MANAGED_BINARY);
  const cliWords = () => copilotBridgeServerCommand('copilot-cli', MANAGED_BINARY);
  const ours = () => [{ serverUrl: MCP_URL }, { serverCommand: vscodeWords() }, { serverCommand: cliWords() }];

  it('with copilotCoverage off, no managed-settings file exists after install, whatever else the options say', async () => {
    for (const o of [{}, { coverage: false }, { coverage: false, mcp: true, version: '1.142.0' }, { mcp: true }]) {
      const { plan } = await run(opts(o));
      expect(m.exists(SETTINGS)).toBe(false);
      expect(plan.files.map((f) => f.path)).not.toContain(SETTINGS);
      // No effect lines either: the effects belong to a run that writes the file.
      expect(plan.notes.some((n) => n.startsWith('effect: '))).toBe(false);
    }
  });

  it('with it on (VS Code 1.142): a root-owned regular file, 0644, with the floor keys and no further routing key; the effects are printed', async () => {
    const { plan, verify } = await run(opts({ coverage: true, version: '1.142.0' }));
    // On 1.142 the record says a permissions key routes the sessions, and the floor keys are such keys: nothing more.
    expect(JSON.parse(m.read(SETTINGS))).toEqual({ permissions: { disableBypassPermissionsMode: 'disable', deny: RULES } });
    expect(m.mode(SETTINGS)).toBe(0o644);
    expect(verify.ok).toBe(true);
    expect(verify.checks.find((c) => c.id === 'managed-settings-owner')).toMatchObject({ ok: true });
    const notes = plan.notes.join('\n');
    for (const e of VSCODE_COVERAGE_EFFECTS.copilotCoverage.effects) expect(notes).toContain(`effect: ${e}`);
    expect(notes).toContain('VS Code 1.142.0 is on this machine');
    expect(notes).toContain('No tier is claimed for VS Code on the Agent Host until a later change measure it');
    expect(notes).toContain('take precedence over this file');
    expect(notes).not.toMatch(/Agent Host[^.]*\bT[1-5]\b/);
    // No MCP allowlist without controlled MCP.
    expect(JSON.parse(m.read(SETTINGS)).allowedMcpServers).toBeUndefined();
  });

  it('allowedMcpServers only with controlledMcp: the gateway and the exact bridge words; turning controlledMcp off takes ours out', async () => {
    const on = await run(opts({ coverage: true, mcp: true, version: '1.142.0' }));
    expect(JSON.parse(m.read(SETTINGS))).toEqual({ permissions: { disableBypassPermissionsMode: 'disable', deny: RULES }, allowedMcpServers: ours() });
    expect(on.verify.checks.find((c) => c.id === 'floor-list:allowedMcpServers')).toMatchObject({ ok: true });
    expect(on.plan.notes.join('\n')).toContain(`allowedMcpServers in this file allows the Govern Agents gateway (${MCP_URL})`);
    expect((await managedWriterFor('copilot-cli', m.env({ options: opts({ coverage: true, mcp: true, version: '1.142.0' }) })).plan()).changed).toBe(false);
    await run(opts({ coverage: true, mcp: false, version: '1.142.0' }));
    expect(JSON.parse(m.read(SETTINGS))).toEqual({ permissions: { disableBypassPermissionsMode: 'disable', deny: RULES } });
  });

  it('the bridge words are the bridge entry\'s own (GitHub matches the exact command and each argument)', () => {
    expect(cliWords()).toEqual(['/usr/bin/env', '-i', MANAGED_BINARY, 'mcp', '--runtime', 'copilot-cli', '--tool-timeout', '600']);
    expect(cliWords()).toEqual(renderMcpBridgeEntry(MCP_BRIDGE_INSTALL['copilot-cli'].user!, MANAGED_BINARY).words);
    expect(vscodeWords().slice(0, 6)).toEqual(['/usr/bin/env', '-i', MANAGED_BINARY, 'mcp', '--runtime', 'copilot-vscode']);
    // No gateway URL: the allowlist is withheld whole, since one without the gateway would block it.
    expect(() => allowedMcpServerEntries([{ serverUrl: '{{gatewayUrl}}' }], { gatewayUrl: null, binary: MANAGED_BINARY })).toThrow('{{gatewayUrl}}');
    const x = copilotManagedSettingsExtras({ options: { copilotCoverage: true, copilotMcp: { controlledMcp: true, mcpUrl: null } }, binary: MANAGED_BINARY });
    expect(x.lists).toEqual([{ key: 'allowedMcpServers', entries: [] }]);
    expect(x.notes.join('\n')).toContain('an allowlist without the gateway would block it');
  });

  it('a customer\'s keys survive install and uninstall, their allowlist entries included', async () => {
    const org = { permissions: { deny: ['Shell(terraform destroy *)'], ask: ['Shell(git push *)'] }, allowedMcpServers: [{ serverName: 'org-docs' }], extraKnownMarketplaces: { org: { source: 'github' } } };
    m.write(SETTINGS, JSON.stringify(org, null, 2) + '\n');
    const { w } = await run(opts({ coverage: true, mcp: true, version: '1.142.0' }));
    const doc = JSON.parse(m.read(SETTINGS));
    expect(doc.permissions).toEqual({ deny: ['Shell(terraform destroy *)', ...RULES], ask: ['Shell(git push *)'], disableBypassPermissionsMode: 'disable' });
    expect(doc.allowedMcpServers).toEqual([{ serverName: 'org-docs' }, ...ours()]);
    expect(doc.extraKnownMarketplaces).toEqual(org.extraKnownMarketplaces);
    const removed = await w.remove();
    expect(removed.deleted).not.toContain(SETTINGS);
    expect(JSON.parse(m.read(SETTINGS))).toEqual(org);
    // An opt-out leaves the organization's file as it was, too.
    await run(opts({ coverage: true, mcp: true, version: '1.142.0' }));
    await run(opts({ coverage: false }));
    expect(JSON.parse(m.read(SETTINGS))).toEqual(org);
  });

  it('a file we created goes on uninstall, MCP allowlist and all', async () => {
    const { w } = await run(opts({ coverage: true, mcp: true, version: '1.142.0' }));
    expect(m.exists(SETTINGS)).toBe(true);
    const r = await w.remove();
    expect(r.deleted).toContain(SETTINGS);
    expect(m.exists(SETTINGS)).toBe(false);
  });

  it('a symbolic link or a directory at the path is refused, and nothing is written', async () => {
    m.write('/etc/github-copilot/elsewhere.json', '{}');
    symlinkSync(m.sys('/etc/github-copilot/elsewhere.json'), m.sys(SETTINGS));
    await expect(managedWriterFor('copilot-cli', m.env({ options: opts({ coverage: true }) })).plan()).rejects.toThrow('symbolic link');
    expect(m.read('/etc/github-copilot/elsewhere.json')).toBe('{}');
    const m2 = managedMachine();
    try {
      mkdirSync(m2.sys(SETTINGS), { recursive: true });
      await expect(managedWriterFor('copilot-cli', m2.env({ options: opts({ coverage: true }) })).plan()).rejects.toThrow('not a regular file');
    } finally { m2.cleanup(); }
  });

  it('verify reports a group-writable managed-settings file with the copilot-policy-d-owner test', async () => {
    await run(opts({ coverage: true, version: '1.142.0' }));
    chmodSync(m.sys(SETTINGS), 0o664);
    const v = await managedWriterFor('copilot-cli', m.env({ options: opts({ coverage: true, version: '1.142.0' }) })).verify();
    expect(v.ok).toBe(false);
    expect(v.checks.find((c) => c.id === 'managed-settings-owner')).toMatchObject({ ok: false });
    expect(v.checks.find((c) => c.id === 'managed-settings-owner')!.detail).toContain('writable by the group');
  });

  it('on VS Code older than 1.142, the file is still written for Copilot CLI, and the plan says the routing does not apply', async () => {
    const { plan } = await run(opts({ coverage: true, version: '1.141.2' }));
    expect(JSON.parse(m.read(SETTINGS))).toEqual({ permissions: { disableBypassPermissionsMode: 'disable', deny: RULES } });
    expect(plan.notes.join('\n')).toContain('VS Code 1.141.2 is older than 1.142.0: the file is still written for Copilot CLI, and the VS Code Agent Host routing does not apply there');
    // Unknown version, VS Code absent, or not looked for: said so, file written.
    expect(copilotManagedSettingsExtras({ options: opts({ coverage: true, version: null }), binary: MANAGED_BINARY }).routing).toBe('unknown');
    expect(copilotManagedSettingsExtras({ options: opts({ coverage: true, installed: false }), binary: MANAGED_BINARY }).notes[0]).toContain('serves Copilot CLI alone');
    expect(copilotManagedSettingsExtras({ options: opts({ coverage: true }), binary: MANAGED_BINARY }).routing).toBe('not-looked-for');
  });

  it('a routing key the record gives a value is written only where VS Code is at its minimum version (a fixture record)', () => {
    const record = JSON.parse(JSON.stringify(CAPABILITIES)) as CapabilitiesFile;
    const ms = record.runtimes['copilot-vscode']!.versions['1.142.0']!.enterprisePolicies!.copilotManagedSettings;
    ms.keys.push({ key: 'sandbox.enabled', role: 'route-to-agent-host', valueType: 'boolean', valueTypeFrom: 'documented', value: true, use: 'opt-in', optIn: 'copilotCoverage', minimumVersion: '1.142.0', effect: 'fixture', source: 'fixture (read 2026-10-19)' });
    const at = (version: string | null) => copilotManagedSettingsExtras({ options: opts({ coverage: true, version }), binary: MANAGED_BINARY, record });
    expect(at('1.142.0').ownedKeys).toEqual([{ key: 'permissions', remove: true }, { key: 'sandbox.enabled', value: true }]);
    expect(at('1.141.0').ownedKeys).toEqual([{ key: 'permissions', remove: true }, { key: 'sandbox.enabled', remove: true }]);
    expect(at('1.141.0').notes.join('\n')).toContain('sandbox.enabled is not written');
    expect(at(null).ownedKeys.at(-1)).toEqual({ key: 'sandbox.enabled', remove: true });
    // The escape hatch is never among them.
    expect(at('1.142.0').ownedKeys.map((k) => k.key)).not.toContain('vscode.temporaryDefaultToLocalHarness');
  });

  it('SessionStart joins the policy.d entries only once the record says the Agent Host runs policy.d hooks and SessionStart', () => {
    const events = [{ event: 'PreToolUse', timeoutSeconds: 600 }, { event: 'PostToolUse', timeoutSeconds: 600 }];
    expect(copilotPolicyDSessionStart()).toMatchObject({ included: false });
    expect(copilotPolicyDEvents(events).map((e) => e.event)).toEqual(['PreToolUse', 'PostToolUse']);
    const record = JSON.parse(JSON.stringify(CAPABILITIES)) as CapabilitiesFile;
    const v = record.runtimes['copilot-vscode']!.versions['1.142.0']!;
    v.vscode!.harnesses['agent-host'].hookSources['policy-d']!.reads = { answer: 'yes', os: 'linux', date: '2026-10-19', measuredBy: '3.4a' };
    expect(copilotPolicyDSessionStart(record).included).toBe(false);
    v.payloads.SessionStart = ['test/fixtures/copilot-vscode/1.142.0-0.40.0/session-start.json'];
    expect(copilotPolicyDSessionStart(record).included).toBe(true);
    expect(copilotPolicyDEvents(events, record).map((e) => [e.event, e.timeoutSeconds])).toEqual([['PreToolUse', 600], ['PostToolUse', 600], ['SessionStart', 600]]);
  });

  it('the list merge keeps the organization\'s entries and takes out only ours', () => {
    const doc: Record<string, any> = { allowedMcpServers: [{ serverName: 'org' }] };
    const rec = mergeListEntries(doc, 'allowedMcpServers', [{ serverName: 'ours' }, { serverName: 'org' }], undefined)!;
    expect(doc.allowedMcpServers).toEqual([{ serverName: 'org' }, { serverName: 'ours' }]);
    // The organization's equal entry stays theirs.
    expect(rec).toEqual({ key: 'allowedMcpServers', entries: [{ serverName: 'ours' }], createdKey: false, createdParent: false });
    expect(removeListEntries(doc, rec)).toBe(1);
    expect(doc).toEqual({ allowedMcpServers: [{ serverName: 'org' }] });
    // A list we created goes once ours are out, so an empty allowlist (which blocks every server) is never left behind.
    const fresh: Record<string, any> = {};
    const mine = mergeListEntries(fresh, 'allowedMcpServers', [{ serverName: 'ours' }], undefined)!;
    expect(removeListEntries(fresh, mine)).toBe(1);
    expect(fresh).toEqual({});
    expect(mergeListEntries({ allowedMcpServers: [{ serverName: 'ours' }] }, 'allowedMcpServers', [], mine)).toBeNull();
  });
});
