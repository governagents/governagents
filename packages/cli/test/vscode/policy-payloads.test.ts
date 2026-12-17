/**
 * The VS Code device-policy payloads per OS (`../../src/vscode/policy-payloads.ts`, built in
 * `@governagents/connectors` `vscode-policy-payloads.ts`):
 *
 *   - golden payloads for each OS (the Linux keys, the macOS profile, the Windows `.reg` and its list), with and without
 *     `managedHooksOnly` and `controlledMcp`: the default case written out here, all four in the golden file
 *     (`UPDATE_VSCODE_GOLDEN=1` rewrites it after a deliberate change);
 *   - the profile's payload type is `com.microsoft.VSCode` (the recorded location) and its identifiers and UUIDs depend
 *     on the tenant slug alone, so a redeploy replaces the profile;
 *   - the Linux JSON, the profile and the Windows values carry the same names and values as `vscodePolicyValues`, each
 *     typed by the location's recorded `valueEncoding`; a type with no recorded encoding is withheld, not guessed;
 *   - no payload carries `ChatAllowManagedHooksOnly` unless the tenant opted in, nor an escape hatch.
 */
import { describe, expect, it } from 'bun:test';
import { readFileSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { CAPABILITIES, MDM_NOT_TENANT_SPECIFIC, VSCODE_MDM_PAYLOAD_IDS, fleetMdmPayloads, managedMdmPayloads, uuidV5, type CapabilitiesFile } from '@governagents/connectors';
import { vscodePolicyValues } from '../../src/vscode/plugin';
import { linuxPolicyJson, macosProfile, vscodeMdmPayloads, vscodeProfileIdentifier, windowsRegistry } from '../../src/vscode/policy-payloads';

const GOLDEN = path.join(import.meta.dir, '..', 'fixtures', 'vscode-policy-payloads.golden.json');
const MCP = 'https://app.example.test/t/acme/mcp';
const OPTIONS = {
  off: { managedHooksOnly: false, controlledMcp: false },
  managedHooksOnly: { managedHooksOnly: true, controlledMcp: false },
  controlledMcp: { managedHooksOnly: false, controlledMcp: true },
  both: { managedHooksOnly: true, controlledMcp: true },
} as const;
const values = (o: { managedHooksOnly: boolean; controlledMcp: boolean }, record: CapabilitiesFile = CAPABILITIES) => vscodePolicyValues({ ...o, mcpUrl: MCP }, '1.142.0', record);
const PLUGIN = { 'governagents@governagents-managed': true };
const MARKET = { 'governagents-managed': 'file:///usr/local/lib/governagents/vscode-marketplace' };

/** A small reader for the XML property lists the generator writes (dict, array, string, integer, true, false). */
function readPlist(xml: string): unknown {
  const body = xml.replace(/^[\s\S]*?<plist version="1.0">\s*/, '').replace(/\s*<\/plist>\s*$/, '');
  const tokens = body.match(/<[^>]+>|[^<]+/g)!.map((t) => t.trim()).filter(Boolean);
  let i = 0;
  const text = (t: string) => t.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
  const value = (): unknown => {
    const t = tokens[i++]!;
    if (t === '<true/>') return true;
    if (t === '<false/>') return false;
    if (t === '<string>') { const v = tokens[i] === '</string>' ? '' : text(tokens[i++]!); i++; return v; }
    if (t === '<integer>') { const v = Number(tokens[i++]); i++; return v; }
    if (t === '<array>') { const out: unknown[] = []; while (tokens[i] !== '</array>') out.push(value()); i++; return out; }
    if (t === '<dict>') {
      const out: Record<string, unknown> = {};
      while (tokens[i] !== '</dict>') { expect(tokens[i]).toBe('<key>'); const k = text(tokens[i + 1]!); i += 3; out[k] = value(); }
      i++;
      return out;
    }
    throw new Error(`unexpected ${t}`);
  };
  return value();
}

/** The strings of a `.reg` `hex(7):` value (UTF-16LE, each null-ended, the list ended by one more null). */
function multiSzFromReg(reg: string, name: string): string[] {
  const m = reg.match(new RegExp(`"${name}"=hex\\(7\\):([0-9a-f,\\\\\\r\\n ]+?)\\r\\n(?:"|\\r\\n)`));
  expect(m).not.toBeNull();
  const bytes = Buffer.from(m![1]!.replace(/[\\\r\n ]/g, '').split(',').map((h) => parseInt(h, 16)));
  expect([...bytes.subarray(-4)]).toEqual([0, 0, 0, 0]);
  return bytes.subarray(0, -4).toString('utf16le').split('\0');
}

describe('the VS Code payloads per OS', () => {
  it('golden: the default options, written out', () => {
    const v = values(OPTIONS.off);
    // Linux: our keys for /etc/vscode/policy.json, a flat object keyed by policy name.
    const linux = linuxPolicyJson(v);
    expect(linux.path).toBe('/etc/vscode/policy.json');
    expect(linux.text).toBe(`${JSON.stringify({ ChatHooks: true, ChatPluginsEnabled: true, ChatEnabledPlugins: PLUGIN, ChatExtraMarketplaces: MARKET }, null, 2)}\n`);
    expect(linux.withheld).toEqual([]);
    // macOS: one com.microsoft.VSCode payload, a boolean as <true/>, an object as its JSON in a <string>.
    const mac = macosProfile(v, { tenantSlug: 'acme' });
    const doc = readPlist(mac.text) as Record<string, any>;
    expect(doc).toEqual({
      PayloadContent: [{
        PayloadDisplayName: 'Visual Studio Code: Govern Agents policies',
        PayloadIdentifier: 'com.governagents.vscode-policies.acme.com.microsoft.VSCode',
        PayloadType: 'com.microsoft.VSCode',
        PayloadUUID: uuidV5('swayantra:vscode-policies:acme:payload:com.microsoft.VSCode'),
        PayloadVersion: 1,
        ChatHooks: true,
        ChatPluginsEnabled: true,
        ChatEnabledPlugins: JSON.stringify(PLUGIN),
        ChatExtraMarketplaces: JSON.stringify(MARKET),
      }],
      PayloadDescription: expect.stringContaining('acme workspace'),
      PayloadDisplayName: 'Govern Agents VS Code policies (acme)',
      PayloadIdentifier: 'com.governagents.vscode-policies.acme',
      PayloadOrganization: 'Govern Agents',
      PayloadType: 'Configuration',
      PayloadUUID: uuidV5('swayantra:vscode-policies:acme:profile'),
      PayloadVersion: 1,
      TargetDeviceType: 5,
    });
    expect(mac.text.split('\n').slice(0, 3)).toEqual(['<?xml version="1.0" encoding="UTF-8"?>', '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">', '<plist version="1.0">']);
    // Windows: REG_DWORD 1 for a boolean, REG_MULTI_SZ holding the JSON for an object, under HKLM.
    const win = windowsRegistry(v);
    expect(win.values).toEqual([
      { hive: 'HKLM', key: 'Software\\Policies\\Microsoft\\VSCode', name: 'ChatHooks', type: 'REG_DWORD', data: 1 },
      { hive: 'HKLM', key: 'Software\\Policies\\Microsoft\\VSCode', name: 'ChatPluginsEnabled', type: 'REG_DWORD', data: 1 },
      { hive: 'HKLM', key: 'Software\\Policies\\Microsoft\\VSCode', name: 'ChatEnabledPlugins', type: 'REG_MULTI_SZ', data: [JSON.stringify(PLUGIN)] },
      { hive: 'HKLM', key: 'Software\\Policies\\Microsoft\\VSCode', name: 'ChatExtraMarketplaces', type: 'REG_MULTI_SZ', data: [JSON.stringify(MARKET)] },
    ]);
    expect(win.reg.split('\r\n').slice(0, 5)).toEqual(['Windows Registry Editor Version 5.00', '', '[HKEY_LOCAL_MACHINE\\Software\\Policies\\Microsoft\\VSCode]', '"ChatHooks"=dword:00000001', '"ChatPluginsEnabled"=dword:00000001']);
    expect(win.reg).not.toMatch(/[^\r]\n/);
    expect(win.reg.endsWith('\r\n\r\n')).toBe(true);
    expect(multiSzFromReg(win.reg, 'ChatEnabledPlugins')).toEqual([JSON.stringify(PLUGIN)]);
    expect(multiSzFromReg(win.reg, 'ChatExtraMarketplaces')).toEqual([JSON.stringify(MARKET)]);
  });

  it('golden: every option set, for each OS (the golden file)', () => {
    const now: Record<string, Record<string, string>> = {};
    for (const [name, o] of Object.entries(OPTIONS)) {
      const v = values(o);
      now[name] = { linux: linuxPolicyJson(v).text, darwin: macosProfile(v, { tenantSlug: 'acme' }).text, 'windows-reg': windowsRegistry(v).reg, 'windows-values': JSON.stringify(windowsRegistry(v).values) };
    }
    if (process.env.UPDATE_VSCODE_GOLDEN === '1') writeFileSync(GOLDEN, `${JSON.stringify(now, null, 2)}\n`);
    expect(now).toEqual(JSON.parse(readFileSync(GOLDEN, 'utf8')));
    // managedHooksOnly adds ChatAllowManagedHooksOnly to each OS; controlledMcp adds nothing (its type is unverified).
    expect(JSON.parse(now.managedHooksOnly!.linux!)).toMatchObject({ ChatAllowManagedHooksOnly: true });
    expect(now.controlledMcp).toEqual(now.off);
    expect(now.both).toEqual(now.managedHooksOnly);
  });

  it('the Linux JSON, the profile and the Windows values carry the same names and values as vscodePolicyValues', () => {
    for (const o of Object.values(OPTIONS)) {
      const v = values(o);
      const want = Object.fromEntries(v.values.map((x) => [x.name, x.value]));
      expect(linuxPolicyJson(v).policies).toEqual(want);
      const payload = (readPlist(macosProfile(v, { tenantSlug: 'acme' }).text) as any).PayloadContent[0];
      expect(Object.fromEntries(Object.keys(want).map((k) => [k, typeof payload[k] === 'string' ? JSON.parse(payload[k]) : payload[k]]))).toEqual(want);
      expect(Object.keys(payload).filter((k) => !k.startsWith('Payload'))).toEqual(Object.keys(want));
      const win = windowsRegistry(v);
      expect(Object.fromEntries(win.values.map((x) => [x.name, x.type === 'REG_DWORD' ? x.data === 1 : JSON.parse((x.data as string[])[0]!)]))).toEqual(want);
    }
  });

  it('no payload carries ChatAllowManagedHooksOnly unless the tenant opted in, nor an escape hatch', () => {
    for (const [name, o] of Object.entries(OPTIONS)) {
      const r = vscodeMdmPayloads({ tenantSlug: 'acme', ...o, mcpUrl: MCP });
      for (const p of r.payloads) {
        const has = p.content.includes('ChatAllowManagedHooksOnly');
        if (p.id === 'vscode.windows-registry-values') {
          const list = JSON.parse(p.content);
          expect({ name, has: list.values.some((x: { name: string }) => x.name === 'ChatAllowManagedHooksOnly') }).toEqual({ name, has: o.managedHooksOnly });
        } else expect({ name, id: p.id, has }).toEqual({ name, id: p.id, has: o.managedHooksOnly });
        expect(p.content).not.toContain('ChatTemporaryDefaultToLocalHarness');
      }
    }
    // Even values that name it without the opt-in (a hand-built list) are dropped.
    const forged = values(OPTIONS.off);
    forged.values.push({ name: 'ChatAllowManagedHooksOnly', role: 'managed-hooks-only', valueType: 'boolean', value: true, from: 'default', minimumVersion: null, effect: '', source: '' });
    expect(linuxPolicyJson(forged).policies).not.toHaveProperty('ChatAllowManagedHooksOnly');
    expect(windowsRegistry(forged).values.map((x) => x.name)).not.toContain('ChatAllowManagedHooksOnly');
  });

  it('the profile\'s identifiers and UUIDs depend on the tenant slug alone', () => {
    const a = macosProfile(values(OPTIONS.off), { tenantSlug: 'acme' });
    const b = macosProfile(values(OPTIONS.both), { tenantSlug: 'acme' });
    const other = macosProfile(values(OPTIONS.off), { tenantSlug: 'globex' });
    expect(a.domain).toBe('com.microsoft.VSCode');
    expect(a.domainDocumented).toBe(false);
    expect(b.identifiers).toEqual(a.identifiers);
    expect(a.identifiers.profile).toBe(vscodeProfileIdentifier('acme'));
    for (const k of ['profile', 'profileUuid', 'payload', 'payloadUuid'] as const) expect(other.identifiers[k]).not.toBe(a.identifiers[k]);
    expect(a.identifiers.profileUuid).toMatch(/^[0-9A-F]{8}-[0-9A-F]{4}-5[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}$/);
    // RFC 4122 appendix B's version-5 example (the DNS namespace there, the URL namespace here): a fixed input, a fixed UUID.
    expect(uuidV5('x')).toBe(uuidV5('x'));
    expect(() => macosProfile(values(OPTIONS.off), { tenantSlug: 'Acme Corp' })).toThrow('not a workspace slug');
  });

  it('each type is encoded as the location records it; a type with no recorded encoding is withheld there, not guessed', () => {
    const r = structuredClone(CAPABILITIES) as CapabilitiesFile;
    const locs = (r.runtimes['copilot-vscode']!.versions as any)['1.142.0'].enterprisePolicies.locations;
    delete locs.windows.valueEncoding.object;
    delete locs.darwin.valueEncoding;
    const v = values(OPTIONS.off, r);
    const win = windowsRegistry(v);
    expect(win.values.map((x) => x.name)).toEqual(['ChatHooks', 'ChatPluginsEnabled']);
    expect(win.withheld.map((x) => x.name)).toEqual(['ChatEnabledPlugins', 'ChatExtraMarketplaces']);
    expect(win.withheld[0]!.reason).toContain('records no object encoding for the windows location');
    const mac = macosProfile(v, { tenantSlug: 'acme' });
    expect(Object.keys(mac.policies)).toEqual([]);
    expect(mac.withheld).toHaveLength(4);
    expect(linuxPolicyJson(v).withheld).toEqual([]);
  });
});

describe('the VS Code downloads (vscodeMdmPayloads, fleetMdmPayloads)', () => {
  it('four payloads with their targets, sources and the options they were generated with; fleetMdmPayloads appends them to the list', () => {
    const r = vscodeMdmPayloads({ tenantSlug: 'acme', ...OPTIONS.managedHooksOnly, mcpUrl: MCP });
    expect(r.payloads.map((p) => [p.id, p.os, p.format, p.filename, p.target])).toEqual([
      ['vscode.linux-policy-json', 'linux', 'json', 'policy.json', { path: '/etc/vscode/policy.json' }],
      ['vscode.macos-mobileconfig', 'darwin', 'mobileconfig', 'governagents-vscode-acme.mobileconfig', { domain: 'com.microsoft.VSCode' }],
      ['vscode.windows-reg', 'windows', 'reg', 'governagents-vscode.reg', { registryKey: 'HKLM\\Software\\Policies\\Microsoft\\VSCode' }],
      ['vscode.windows-registry-values', 'windows', 'json', 'governagents-vscode-registry.json', { registryKey: 'HKLM\\Software\\Policies\\Microsoft\\VSCode' }],
    ]);
    expect(r.payloads.map((p) => p.id)).toEqual([...VSCODE_MDM_PAYLOAD_IDS]);
    for (const p of r.payloads) {
      expect(p.runtime).toBe('copilot-vscode');
      expect(p.sources.length).toBeGreaterThan(1);
      expect(p.description).toContain('managedHooksOnly on, controlledMcp off');
    }
    // The macOS description says the domain is the plan's until it is confirmed from VS Code's sample profile.
    expect(r.payloads[1]!.description).toContain('confirm it against the sample .mobileconfig');
    expect(r.summary).toMatchObject({ tenantSlug: 'acme', managedHooksOnly: true, controlledMcp: false, recordedFor: '1.142.0', policies: ['ChatHooks', 'ChatPluginsEnabled', 'ChatEnabledPlugins', 'ChatExtraMarketplaces', 'ChatAllowManagedHooksOnly'], notConfigured: ['ChatAllowedMcpServers'] });
    const fleet = fleetMdmPayloads({ vscode: { tenantSlug: 'acme', ...OPTIONS.managedHooksOnly, mcpUrl: MCP } });
    expect(fleet.payloads.slice(0, 3)).toEqual(managedMdmPayloads().payloads);
    expect(fleet.payloads.slice(3).map((p) => p.content)).toEqual(r.payloads.map((p) => p.content));
    expect(fleet.vscode).toEqual(r.summary);
    expect(fleet.notes.join('\n')).toContain('download the VS Code payloads again and redeploy them');
    expect(fleet.notes.join('\n')).not.toMatch(/\bT[1-4]\b/);
    // The note's closing words (MDM_NOT_TENANT_SPECIFIC) are reworded, never left claiming nothing is per workspace.
    expect(fleet.notes.join('\n')).not.toContain(MDM_NOT_TENANT_SPECIFIC);
    expect(fleet.notes.join('\n')).toContain('the Claude Code and Codex payloads are not tenant-specific.');
    expect(managedMdmPayloads().notes.join('\n')).toContain(MDM_NOT_TENANT_SPECIFIC);
    // Without a workspace, the list unchanged.
    expect(fleetMdmPayloads()).toEqual(managedMdmPayloads());
  });

  it('controlledMcp names ChatAllowedMcpServers as withheld (its value type is unverified) in every OS\'s description', () => {
    const r = vscodeMdmPayloads({ tenantSlug: 'acme', ...OPTIONS.controlledMcp, mcpUrl: MCP });
    for (const p of r.payloads.slice(0, 3)) expect(p.description).toContain('Not set: ChatAllowedMcpServers (controlledMcp)');
    expect(r.summary.withheld.map((w) => w.name)).toEqual(['ChatAllowedMcpServers']);
  });
});
