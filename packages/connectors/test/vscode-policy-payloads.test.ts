/**
 * The per-OS encodings of the VS Code device policies in `capabilities.json`
 * (`enterprisePolicies.locations.<os>.valueEncoding`) and the validator's rules for them, and the move of
 * `vscodePolicyValues` into this package (the answers, unchanged). The payloads themselves are tested in
 * `packages/cli/test/vscode/policy-payloads.test.ts`, which reads them through the CLI as the installer does.
 */
import { describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { CAPABILITIES, enterprisePoliciesFor, validateCapabilities, vscodeMdmPayloads, vscodePluginIdentity, vscodePolicyValues, VSCODE_POLICY_ENCODINGS, type CapabilitiesFile } from '../src/index';

const raw = JSON.parse(readFileSync(join(import.meta.dir, '..', 'src', 'capabilities.json'), 'utf8')) as CapabilitiesFile;
const clone = (): any => JSON.parse(JSON.stringify(raw));
const errorsOf = (v: unknown) => { const r = validateCapabilities(v); return r.ok ? [] : r.errors; };
const locs = (r: any) => r.runtimes['copilot-vscode'].versions['1.142.0'].enterprisePolicies.locations;

describe('the recorded per-OS encodings', () => {
  it('each location records how a boolean and an object are written there, from VS Code\'s own policy code, with dated sources', () => {
    const l = enterprisePoliciesFor(null).policies.locations;
    expect(l.linux!.valueEncoding).toMatchObject({ boolean: 'json', object: 'json', array: 'json' });
    expect(l.darwin!.valueEncoding).toMatchObject({ boolean: 'plist-boolean', object: 'plist-string-json', array: 'plist-string-json' });
    expect(l.windows!.valueEncoding).toMatchObject({ boolean: 'reg-dword', object: 'reg-multi-sz-json', array: 'reg-multi-sz-json' });
    for (const x of Object.values(l)) for (const s of x!.valueEncoding!.sources) expect(s).toMatch(/\(read \d{4}-\d{2}-\d{2}\)/);
    // The macOS domain is still the plan's: no vendor page names it.
    expect(l.darwin).toMatchObject({ path: 'com.microsoft.VSCode', documented: false });
    expect(errorsOf(raw)).toEqual([]);
  });

  it('the validator refuses an encoding of another kind of location, an unknown type and undated sources', () => {
    const refuse = (edit: (l: any) => void, want: string) => {
      const r = clone();
      edit(locs(r));
      expect(errorsOf(r).join('\n')).toContain(want);
    };
    refuse((l) => { l.windows.valueEncoding.boolean = 'plist-boolean'; }, 'valueEncoding.boolean must be reg-dword at a registry location');
    refuse((l) => { l.darwin.valueEncoding.object = 'json'; }, 'valueEncoding.object must be plist-string-json at a configuration-profile location');
    refuse((l) => { l.linux.valueEncoding.number = 'json'; }, 'no encoding is defined for a number value');
    refuse((l) => { l.linux.valueEncoding.sources = ['https://example.test']; }, 'valueEncoding.sources must list the sources read');
    refuse((l) => { l.linux.valueEncoding = 'json'; }, 'valueEncoding must be an object');
    // Without an encoding a location is still valid: its values are withheld there.
    const r = clone();
    delete locs(r).windows.valueEncoding;
    expect(errorsOf(r)).toEqual([]);
    expect(Object.keys(VSCODE_POLICY_ENCODINGS).sort()).toEqual(['configuration-profile', 'file', 'registry']);
  });
});

describe('vscodePolicyValues in @governagents/connectors (moved from the CLI)', () => {
  it('answers what answered, and adds each value\'s recorded type and minimum version', () => {
    const v = vscodePolicyValues({ managedHooksOnly: false, controlledMcp: false, mcpUrl: null }, '1.142.0');
    expect(v.values.map((x) => [x.name, x.valueType, x.value, x.minimumVersion])).toEqual([
      ['ChatHooks', 'boolean', true, null],
      ['ChatPluginsEnabled', 'boolean', true, null],
      ['ChatEnabledPlugins', 'object', { 'governagents@governagents-managed': true }, null],
      ['ChatExtraMarketplaces', 'object', { 'governagents-managed': 'file:///usr/local/lib/governagents/vscode-marketplace' }, null],
    ]);
    expect(vscodePluginIdentity()).toMatchObject({ pluginId: 'governagents@governagents-managed', marketplaceUri: 'file:///usr/local/lib/governagents/vscode-marketplace' });
    expect(CAPABILITIES.runtimes['copilot-vscode']).toBeDefined();
  });

  it('vscodeMdmPayloads defaults to the newest recorded VS Code version', () => {
    const r = vscodeMdmPayloads({ tenantSlug: 'acme', managedHooksOnly: false, controlledMcp: false, mcpUrl: null });
    expect(r.summary.vscodeVersion).toBe(enterprisePoliciesFor(null).version);
    expect(r.payloads).toHaveLength(4);
  });

  it('The Windows payloads name the Windows managed marketplace and binary; macOS and Linux keep theirs', () => {
    const r = vscodeMdmPayloads({ tenantSlug: 'acme', managedHooksOnly: false, controlledMcp: false, mcpUrl: null });
    const byId = (id: string) => r.payloads.find((p) => p.id === id)!.content as string;
    const list = JSON.parse(byId('vscode.windows-registry-values')) as { values: { name: string; data: unknown }[] } | { name: string; data: unknown }[];
    const values = Array.isArray(list) ? list : list.values;
    const market = values.find((v) => v.name === 'ChatExtraMarketplaces')!;
    const text = JSON.stringify(market.data);
    expect(text).toContain('file:///C:/Program%20Files/GovernAgents/vscode-marketplace');
    expect(text).not.toContain('/usr/local/lib/governagents');
    expect(byId('vscode.windows-reg')).not.toContain('/usr/local/lib');
    const linux = byId('vscode.linux-policy-json');
    expect(linux).toContain('file:///usr/local/lib/governagents/vscode-marketplace');
    expect(linux).not.toContain('Program%20Files');
  });
});
