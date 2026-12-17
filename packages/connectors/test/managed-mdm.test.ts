/**
 * The generated MDM payloads (`src/managed-mdm.ts`): built from the managed install data and the
 * native floor; the Claude Code plist holds only Claude Code managed settings (no `Chat*` VS Code policy key); the
 * Codex payload is base64 with no wrapping and decodes to TOML Bun parses; property-list text is escaped and refuses
 * what a plist cannot hold. The CLI's `test/managed/mdm.test.ts` compares the payloads with what the writers write.
 */
import { describe, expect, it } from 'bun:test';
import { compileNativeFloor, NATIVE_FLOOR_CATALOG_VERSION } from '@governagents/policy/floors';
import { base64Utf8, claudeCodeManagedSettings, codexManagedRequirementsToml, managedMdmPayloads, MANAGED_BINARY, MDM_PAYLOAD_IDS, plistXml } from '../src/index';

describe('managedMdmPayloads', () => {
  it('lists the Claude Code plist, Codex\'s base64 requirements and its plist, with the floor version and the binary', () => {
    const p = managedMdmPayloads();
    expect(p.payloads.map((x) => x.id)).toEqual([...MDM_PAYLOAD_IDS]);
    expect(p.catalogVersion).toBe(NATIVE_FLOOR_CATALOG_VERSION);
    expect(p.binary).toBe(MANAGED_BINARY);
    expect(p.payloads.find((x) => x.id === 'codex.requirements-toml-base64')!.target).toEqual({ domain: 'com.openai.codex', key: 'requirements_toml_base64' });
    for (const x of p.payloads) expect(x.sources.length).toBeGreaterThan(0);
  });

  it('the Claude Code document: hooks with onFailure "block", the locks, and the critical-tier floor; no VS Code key', () => {
    const doc = claudeCodeManagedSettings() as Record<string, any>;
    expect(doc.allowManagedHooksOnly).toBe(true);
    expect(doc.allowManagedPermissionRulesOnly).toBe(true);
    expect(doc.permissions).toEqual({ disableBypassPermissionsMode: 'disable', deny: compileNativeFloor('claude-code').rules.map((r) => r.rule) });
    for (const groups of Object.values(doc.hooks as Record<string, Array<{ hooks: Array<{ onFailure: string; command: string }> }>>)) {
      for (const h of groups[0]!.hooks) { expect(h.onFailure).toBe('block'); expect(h.command).toStartWith(`/usr/bin/env -i ${MANAGED_BINARY} hook claude-code`); }
    }
    expect(managedMdmPayloads().payloads[0]!.content).not.toContain('<key>Chat');
  });

  it('the Codex requirements parse, carry the hooks and the floor, and the payload is base64 on one line', () => {
    const toml = codexManagedRequirementsToml();
    const doc = Bun.TOML.parse(toml) as Record<string, any>;
    expect(doc.allow_managed_hooks_only).toBe(true);
    expect(doc.features).toEqual({ hooks: true });
    expect(doc.hooks.managed_dir).toBe('/usr/local/lib/governagents');
    expect(doc.rules.prefix_rules.length).toBeGreaterThan(0);
    expect(doc.permissions.filesystem.deny_read).toEqual(['~/.swayantra/keys/**', '~/.governagents/keys/**']);
    expect(Bun.TOML.parse(codexManagedRequirementsToml(MANAGED_BINARY, { denyRead: false })) as Record<string, unknown>).not.toHaveProperty('permissions');
    const b64 = managedMdmPayloads().payloads[1]!.content;
    expect(b64.trimEnd()).not.toContain('\n');
    expect(Buffer.from(b64.trim(), 'base64').toString('utf8')).toBe(toml);
    expect(base64Utf8('é')).toBe(Buffer.from('é').toString('base64'));
  });

  it('plistXml escapes text, writes the value kinds, and refuses null and control characters', () => {
    const x = plistXml({ a: '<&>', b: true, c: 3, d: 1.5, e: [], f: {}, g: ['x'] });
    expect(x).toContain('<string>&lt;&amp;&gt;</string>');
    expect(x).toContain('<true/>');
    expect(x).toContain('<integer>3</integer>');
    expect(x).toContain('<real>1.5</real>');
    expect(x).toContain('<array/>');
    expect(x).toContain('<dict/>');
    expect(() => plistXml({ a: null })).toThrow('no null');
    expect(() => plistXml({ a: 'bell\u0007' })).toThrow('control characters');
  });
});
