/**
 * The Govern Agents VS Code agent plugin and its device-policy values (`../../src/vscode/plugin.ts`):
 *
 *   - the hook entries match `copilotVscode.hookInstall.managed`: each runs `hook copilot-vscode` with
 *     `--installed-by vscode-plugin` and a `--timeout` equal to its entry's timeout; SessionStart is in the plugin only
 *     when `capabilities.json` records both that the Local harness runs plugin hooks and a SessionStart payload;
 *   - the layout is the test plugin inside the harness's marketplace: both marketplace manifests, `plugin.json`
 *     and `hooks.json`, under `/usr/local/lib/governagents/vscode-marketplace`;
 *   - `vscodePolicyValues` never returns `ChatAllowManagedHooksOnly` without `managedHooksOnly`, never returns
 *     `ChatAllowedMcpServers` without `controlledMcp`, never an escape hatch, and returns no value for a policy below
 *     its recorded minimum version, of an unverified type, or with a placeholder it cannot fill.
 */
import { describe, expect, it } from 'bun:test';
import { CAPABILITIES, COPILOT_VSCODE_HOOK_INSTALL, MANAGED_BINARY, VSCODE_MARKETPLACE_DIR, renderHookCommand, type CapabilitiesFile } from '@governagents/connectors';
import { enterprisePoliciesFor, vscodePluginEvents, vscodePluginFiles, vscodePluginSessionStart, vscodePolicyValues } from '../../src/vscode/plugin';

const MANAGED = COPILOT_VSCODE_HOOK_INSTALL.managed!;
const RECORDED = MANAGED.plugin!.recordedFor;
const OFF = { managedHooksOnly: false, controlledMcp: false, mcpUrl: 'https://app.example.test/t/acme/mcp' };

/** A copy of the record whose `copilot-vscode` entry for `version` is changed by `edit`. */
function recordWith(edit: (v: any) => void, version = RECORDED): CapabilitiesFile {
  const r = structuredClone(CAPABILITIES) as CapabilitiesFile;
  edit((r.runtimes['copilot-vscode']!.versions as any)[version]);
  return r;
}
const sessionStartRecorded = (v: any) => {
  v.vscode.harnesses.local.hookSources.plugin.reads = { answer: 'yes', os: 'linux', date: '2026-11-01', measuredBy: '3.4a' };
  v.payloads.SessionStart = [`test/fixtures/copilot-vscode/${RECORDED}-0.40.0/SessionStart-local.json`];
};
const names = (v: { values: Array<{ name: string }>; withheld: Array<{ name: string }> }) => [...v.values.map((x) => x.name), ...v.withheld.map((x) => x.name)];

describe('the plugin\'s hook entries', () => {
  it('match copilotVscode.hookInstall.managed: hook copilot-vscode, --installed-by vscode-plugin, --timeout equal to the entry\'s timeout', () => {
    const b = vscodePluginFiles({ version: '0.1.0' });
    const hooks = JSON.parse(b.files.find((f) => f.role === 'hooks')!.text).hooks as Record<string, Array<{ matcher?: string; hooks: Array<Record<string, unknown>> }>>;
    expect(Object.keys(hooks)).toEqual(MANAGED.events.map((e) => e.event));
    for (const e of MANAGED.events) {
      const [group] = hooks[e.event]!;
      expect(group!.matcher).toBe(e.matcher!);
      expect(group!.hooks).toEqual([{ type: 'command', command: renderHookCommand(MANAGED.command, e.timeoutSeconds, MANAGED_BINARY), timeout: e.timeoutSeconds }]);
      const command = group!.hooks[0]!.command as string;
      expect(command).toBe(`/usr/bin/env -i ${MANAGED_BINARY} hook copilot-vscode --timeout ${e.timeoutSeconds} --installed-by vscode-plugin`);
      expect(Number(/--timeout (\d+)/.exec(command)![1])).toBe(group!.hooks[0]!.timeout as number);
    }
    expect(b.commands.every((c) => c.command.endsWith('--installed-by vscode-plugin'))).toBe(true);
  });

  it('has no SessionStart while capabilities.json does not record that the Local harness runs it for plugin hooks, and says why', () => {
    expect(vscodePluginEvents().map((e) => e.event)).not.toContain('SessionStart');
    const s = vscodePluginSessionStart();
    expect(s.included).toBe(false);
    expect(s.reason).toContain('no heartbeat evidence for the plugin route');
    expect(JSON.parse(vscodePluginFiles({ version: '0.1.0' }).files.find((f) => f.role === 'hooks')!.text).hooks).not.toHaveProperty('SessionStart');
  });

  it('adds SessionStart only when the record has both: plugin hooks read by the Local harness, and a SessionStart payload', () => {
    const both = recordWith(sessionStartRecorded);
    expect(vscodePluginSessionStart(both).included).toBe(true);
    const events = vscodePluginEvents(both);
    expect(events.map((e) => e.event)).toEqual([...MANAGED.events.map((e) => e.event), 'SessionStart']);
    const hooks = JSON.parse(vscodePluginFiles({ version: '0.1.0', record: both }).files.find((f) => f.role === 'hooks')!.text).hooks;
    expect(hooks.SessionStart).toEqual([{ hooks: [{ type: 'command', command: `/usr/bin/env -i ${MANAGED_BINARY} hook copilot-vscode --timeout 600 --installed-by vscode-plugin`, timeout: 600 }] }]);
    // One of the two is not enough.
    expect(vscodePluginSessionStart(recordWith((v) => { v.payloads.SessionStart = ['test/fixtures/copilot-vscode/x/SessionStart.json']; })).included).toBe(false);
    expect(vscodePluginSessionStart(recordWith((v) => { v.vscode.harnesses.local.hookSources.plugin.reads = { answer: 'yes', os: 'linux', date: '2026-11-01', measuredBy: '3.4a' }; })).included).toBe(false);
  });

  it('caps the timeout by an observed maximum when the record has one', () => {
    const capped = recordWith((v) => { v.hookTimeout.maximumSeconds = { value: 120, os: 'linux', date: '2026-11-01' }; });
    expect(vscodePluginEvents(capped).map((e) => e.timeoutSeconds)).toEqual(MANAGED.events.map(() => 120));
    expect(vscodePluginFiles({ version: '0.1.0', record: capped }).commands[0]!.command).toContain('--timeout 120 --installed-by vscode-plugin');
  });
});

describe('the layout', () => {
  it('is the test plugin inside the harness\'s marketplace, under the managed marketplace directory', () => {
    const b = vscodePluginFiles({ version: '1.2.3' });
    expect(b.marketplaceDir).toBe(VSCODE_MARKETPLACE_DIR);
    expect(b.files.map((f) => f.path)).toEqual([`${VSCODE_MARKETPLACE_DIR}/marketplace.json`, `${VSCODE_MARKETPLACE_DIR}/.claude-plugin/marketplace.json`, `${VSCODE_MARKETPLACE_DIR}/governagents/plugin.json`, `${VSCODE_MARKETPLACE_DIR}/governagents/hooks.json`]);
    expect(b.files.at(-1)!.path).toBe(MANAGED.file.path);
    expect(b.pluginId).toBe('governagents@governagents-managed');
    expect(b.marketplaceUri).toBe('file:///usr/local/lib/governagents/vscode-marketplace');
    const [a, c] = b.files.filter((f) => f.role === 'marketplace');
    expect(a!.text).toBe(c!.text);
    expect(JSON.parse(a!.text)).toMatchObject({ name: 'governagents-managed', owner: { name: 'Govern Agents' }, plugins: [{ name: 'governagents', source: './governagents' }] });
    expect(JSON.parse(b.files.find((f) => f.role === 'manifest')!.text)).toMatchObject({ name: 'governagents', version: '1.2.3', author: { name: 'Govern Agents' }, hooks: './hooks.json' });
    // Deterministic: the same inputs, the same bytes (the writer is idempotent on it).
    expect(vscodePluginFiles({ version: '1.2.3' })).toEqual(b);
    expect(() => vscodePluginFiles({ version: '1.2.3 && rm' })).toThrow('version string');
  });
});

describe('vscodePolicyValues', () => {
  it('by default: hooks on, plugins on, the plugin force-enabled, our marketplace added; never ChatAllowManagedHooksOnly, ChatAllowedMcpServers or an escape hatch', () => {
    const v = vscodePolicyValues(OFF, '1.142.0');
    expect(v.recordedFor).toBe('1.142.0');
    expect(v.values.map((x) => [x.name, x.value, x.from])).toEqual([
      ['ChatHooks', true, 'default'],
      ['ChatPluginsEnabled', true, 'default'],
      ['ChatEnabledPlugins', { 'governagents@governagents-managed': true }, 'default'],
      ['ChatExtraMarketplaces', { 'governagents-managed': 'file:///usr/local/lib/governagents/vscode-marketplace' }, 'default'],
    ]);
    expect(v.withheld).toEqual([]);
    for (const n of ['ChatAllowManagedHooksOnly', 'ChatAllowedMcpServers', 'ChatTemporaryDefaultToLocalHarness']) expect(names(v)).not.toContain(n);
    expect(v.locations.linux).toMatchObject({ kind: 'file', path: '/etc/vscode/policy.json' });
  });

  it('ChatAllowManagedHooksOnly only with managedHooksOnly, ChatAllowedMcpServers only with controlledMcp (withheld: its type is unverified)', () => {
    const hooksOnly = vscodePolicyValues({ ...OFF, managedHooksOnly: true }, '1.142.0');
    expect(hooksOnly.values.find((x) => x.name === 'ChatAllowManagedHooksOnly')).toMatchObject({ value: true, from: 'managedHooksOnly' });
    expect(names(hooksOnly)).not.toContain('ChatAllowedMcpServers');
    const mcp = vscodePolicyValues({ ...OFF, controlledMcp: true }, '1.142.0');
    expect(names(mcp)).not.toContain('ChatAllowManagedHooksOnly');
    expect(mcp.values.map((x) => x.name)).not.toContain('ChatAllowedMcpServers');
    expect(mcp.withheld).toEqual([expect.objectContaining({ name: 'ChatAllowedMcpServers', from: 'controlledMcp', reason: expect.stringContaining('vscode.admx') })]);
  });

  it('never returns ChatAllowManagedHooksOnly without the option, even from a record that lists it as a default', () => {
    const bad = recordWith((v) => { const p = v.enterprisePolicies.policies.find((x: any) => x.name === 'ChatAllowManagedHooksOnly'); p.use = 'default'; delete p.optIn; });
    expect(names(vscodePolicyValues(OFF, '1.142.0', bad))).not.toContain('ChatAllowManagedHooksOnly');
  });

  it('returns no value, with the reason, for a policy whose recorded minimum is above the installed VS Code (or when the version is unknown)', () => {
    const later = recordWith((v) => { v.enterprisePolicies.policies.find((x: any) => x.name === 'ChatHooks').minimumVersion = '1.150'; });
    const old = vscodePolicyValues(OFF, '1.142.0', later);
    expect(old.values.map((x) => x.name)).not.toContain('ChatHooks');
    expect(old.withheld).toEqual([expect.objectContaining({ name: 'ChatHooks', reason: 'VS Code 1.142.0 is older than 1.150, the first version with ChatHooks' })]);
    expect(vscodePolicyValues(OFF, null, later).withheld).toEqual([expect.objectContaining({ name: 'ChatHooks', reason: expect.stringContaining('could not be read') })]);
    expect(vscodePolicyValues(OFF, '1.150.1', later).values.map((x) => x.name)).toContain('ChatHooks');
  });

  it('fills the gateway and bridge placeholders, and withholds a value it has no gateway for', () => {
    const typed = recordWith((v) => { Object.assign(v.enterprisePolicies.policies.find((x: any) => x.name === 'ChatAllowedMcpServers'), { valueType: 'array', valueTypeFrom: 'documented', value: ['{{gatewayUrl}}', '{{bridgeCommand}}'] }); });
    const on = vscodePolicyValues({ ...OFF, controlledMcp: true }, '1.142.0', typed);
    expect(on.values.find((x) => x.name === 'ChatAllowedMcpServers')!.value).toEqual(['https://app.example.test/t/acme/mcp', `${MANAGED_BINARY} mcp --runtime copilot-vscode`]);
    const none = vscodePolicyValues({ ...OFF, controlledMcp: true, mcpUrl: null }, '1.142.0', typed);
    expect(none.withheld).toEqual([expect.objectContaining({ name: 'ChatAllowedMcpServers', reason: expect.stringContaining('{{gatewayUrl}}') })]);
  });

  it('reads the record of the installed version, else the newest at or before it, else the newest', () => {
    const two = structuredClone(CAPABILITIES) as CapabilitiesFile;
    const versions = two.runtimes['copilot-vscode']!.versions as any;
    versions['1.150.0'] = structuredClone(versions['1.142.0']);
    expect(enterprisePoliciesFor('1.150.0', two).version).toBe('1.150.0');
    expect(enterprisePoliciesFor('1.149.2', two).version).toBe('1.142.0');
    expect(enterprisePoliciesFor('1.100.0', two).version).toBe('1.150.0');
    expect(enterprisePoliciesFor(null, two).version).toBe('1.150.0');
    expect(vscodePolicyValues(OFF, '1.100.0').notes[0]).toContain('older than 1.142.0');
  });
});
