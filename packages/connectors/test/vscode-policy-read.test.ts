/**
 * Where `governagents doctor` reads VS Code's device policies in force
 * (`enterprisePolicies.locations.<os>.read` in `capabilities.json`), and the validator's rules for it. The check itself
 * is tested in `packages/cli/test/doctor-vscode-harness.test.ts`.
 */
import { describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { enterprisePoliciesFor, validateCapabilities, type CapabilitiesFile } from '../src/index';

const raw = JSON.parse(readFileSync(join(import.meta.dir, '..', 'src', 'capabilities.json'), 'utf8')) as CapabilitiesFile;
const clone = (): any => JSON.parse(JSON.stringify(raw));
const errorsOf = (v: unknown) => { const r = validateCapabilities(v); return r.ok ? [] : r.errors; };
const locs = (r: any) => r.runtimes['copilot-vscode'].versions['1.142.0'].enterprisePolicies.locations;

describe('where doctor reads the VS Code device policies', () => {
  it('Linux reads the policy file; macOS the computer- and account-level managed preferences of the domain; Windows the registry, HKLM then HKCU', () => {
    const l = enterprisePoliciesFor(null).policies.locations;
    expect(l.linux!.read!.files).toEqual(['/etc/vscode/policy.json']);
    expect(l.darwin!.read!.files).toEqual(['/Library/Managed Preferences/com.microsoft.VSCode.plist', '/Library/Managed Preferences/{{account}}/com.microsoft.VSCode.plist']);
    // The registry, in the order VS Code's policy watcher reads it; an HKCU value is reported, not assumed away
    expect(l.windows!.read!.files).toEqual([]);
    expect(l.windows!.read!.registry).toEqual([{ hive: 'HKLM', key: 'Software\\Policies\\Microsoft\\VSCode' }, { hive: 'HKCU', key: 'Software\\Policies\\Microsoft\\VSCode' }]);
    expect(l.windows!.read!.how).toContain('windows-policy-hive');
    expect(l.windows!.read!.sources.join(' ')).toContain('vscode-policy-watcher');
    for (const x of [l.linux!, l.darwin!, l.windows!]) for (const s of x.read!.sources) expect(s).toMatch(/\(read \d{4}-\d{2}-\d{2}\)/);
    // VS Code's own macOS reader is the source, and what it does not check is recorded.
    expect(l.darwin!.read!.sources.join(' ')).toContain('vscode-policy-watcher');
    expect(l.darwin!.read!.note).toContain('does not ask whether a value is forced');
    expect(errorsOf(raw)).toEqual([]);
  });

  it('the validator refuses a read that misses the file, another domain, a relative path, a malformed registry read and undated sources', () => {
    const refuse = (edit: (l: any) => void, want: string) => {
      const r = clone();
      edit(locs(r));
      expect(errorsOf(r).join('\n')).toContain(want);
    };
    refuse((l) => { l.linux.read.files = ['/etc/vscode/other.json']; }, 'read.files must include /etc/vscode/policy.json');
    refuse((l) => { l.darwin.read.files = ['/Library/Managed Preferences/com.example.other.plist']; }, 'read.files must be com.microsoft.VSCode.plist files');
    refuse((l) => { l.linux.read.files = ['etc/vscode/policy.json']; }, 'read must be { files: absolute paths, how, sources }');
    // A registry read names no file, reads the location's own key, HKLM first; a file location takes no registry read
    refuse((l) => { l.windows.read = { files: ['/x'], how: 'registry', sources: ['https://example.test (read 2026-10-20)'] }; }, 'read must be { files: [], registry: [{ hive, key }], how, sources } for a registry location');
    refuse((l) => { l.windows.read.registry = [{ hive: 'HKCU', key: 'Software\\Policies\\Microsoft\\VSCode' }, { hive: 'HKLM', key: 'Software\\Policies\\Microsoft\\VSCode' }]; }, 'read.registry must read HKLM first');
    refuse((l) => { l.windows.read.registry = [{ hive: 'HKLM', key: 'Software\\Policies\\Other' }]; }, 'read.registry must name HKLM or HKCU with the location\'s key');
    refuse((l) => { l.windows.read.registry = [{ hive: 'HKU', key: 'Software\\Policies\\Microsoft\\VSCode' }]; }, 'read.registry must name HKLM or HKCU');
    refuse((l) => { l.windows.read.sources = ['https://example.test']; }, 'read.sources must list the sources read');
    refuse((l) => { l.linux.read.registry = [{ hive: 'HKLM', key: 'x' }]; }, 'read.registry is for a registry location only');
    refuse((l) => { l.linux.read.sources = ['https://example.test']; }, 'read.sources must list the sources read');
    // Without a read a location is still valid: doctor then says it cannot read the policies there.
    const r = clone();
    delete locs(r).darwin.read;
    expect(errorsOf(r)).toEqual([]);
  });
});
