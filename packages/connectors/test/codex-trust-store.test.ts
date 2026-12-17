/**
 * Where Codex records hook trust ("Trust"): every Codex
 * version in `capabilities.json` carries `hookTrust.store`, which `governagents doctor`'s
 * `codex-hooks-trusted` check and the Codex writer read. The vendor documents only that trust is
 * "recorded against the hook's current hash" (learn.chatgpt.com/docs/hooks, read 2026-10-16), so
 * until the harness's trust-store diff runs on the harness VM the value is `unverified`, with its
 * reason; an observed value says where the record is and how a trusted hook is named in it.
 */
import { describe, expect, it } from 'bun:test';
import { CAPABILITIES, capabilitiesFor, HOOK_TRUST_MATCHES, validateCapabilities, type CapabilitiesFile } from '../src/capabilities';

const clone = (): CapabilitiesFile => JSON.parse(JSON.stringify(CAPABILITIES)) as CapabilitiesFile;
const versions = Object.keys(CAPABILITIES.runtimes.codex?.versions ?? {});
const errorsOf = (record: unknown): string[] => { const v = validateCapabilities(record); return v.ok ? [] : v.errors; };
const AT = (version: string) => `runtimes.codex.versions.${version}.hookTrust.store`;

describe('hookTrust.store: where Codex keeps hook trust', () => {
  it('is present for every Codex version in capabilities.json, and says where trust is kept or why it is not known yet', () => {
    expect(versions.length).toBeGreaterThan(0);
    for (const version of versions) {
      const store = capabilitiesFor('codex', version)!.hookTrust?.store;
      expect(store).toBeDefined();
      if (store!.value === 'file') {
        expect(store!.file!.path.startsWith('~/')).toBe(true);
        expect(HOOK_TRUST_MATCHES).toContain(store!.entries!.match);
        expect(store!.measuredBy).toBeTruthy();
      } else {
        expect(store!.reason!.length).toBeGreaterThan(20);
      }
    }
  });

  it('is not claimed before an observation: the committed value is unverified, with no location, and names the docs it read', () => {
    for (const version of versions) {
      const store = capabilitiesFor('codex', version)!.hookTrust!.store!;
      if (store.value !== 'unverified') continue;
      expect(store.os).toBeNull();
      expect(store.file).toBeUndefined();
      expect(store.entries).toBeUndefined();
      expect(store.source).toContain('learn.chatgpt.com/docs/hooks');
    }
  });

  it('accepts an observed file record and an observed none', () => {
    const s = clone();
    const v = versions[0]!;
    const entry = s.runtimes.codex!.versions[v]!;
    entry.hookTrust!.store = { value: 'file', os: 'linux', date: '2026-11-02', measuredBy: '3.2b', evidence: 'trust-diff 2026-11-02', file: { path: '~/.codex/trust.json', env: { name: 'CODEX_HOME', path: 'trust.json' }, format: 'json' }, entries: { key: ['hooks', 'trusted'], match: 'sha256-command' } };
    expect(errorsOf(s)).toEqual([]);
    entry.hookTrust!.store = { value: 'none', os: 'linux', date: '2026-11-02', measuredBy: '3.2b', reason: 'only state_5.sqlite changed after the trust step' };
    expect(errorsOf(s)).toEqual([]);
  });

  it('rejects a store that claims more than it shows', () => {
    const v = versions[0]!;
    const at = AT(v);
    const set = (store: unknown): string[] => { const s = clone(); (s.runtimes.codex!.versions[v]!.hookTrust as { store?: unknown }).store = store; return errorsOf(s); };
    expect(set('x')).toEqual([`${at} must be an object`]);
    expect(set({ value: 'somewhere', os: null, date: '2026-10-16' })).toEqual([`${at}.value must be one of file, none, unverified`]);
    // unverified needs its reason; an observed value its OS and the step that measured it
    expect(set({ value: 'unverified', os: null, date: '2026-10-16' })).toEqual([`${at}.reason is required when the value is unverified`]);
    expect(set({ value: 'none', os: null, date: '2026-10-16', reason: 'r' })).toEqual([`${at}.os must name the OS an observed value was recorded on`, `${at}.measuredBy is required for an observed value`]);
    // a location only with an observed file record
    expect(set({ value: 'unverified', os: null, date: '2026-10-16', reason: 'r', file: { path: '~/.codex/x.json', format: 'json' } })).toEqual([`${at}.file and ${at}.entries are only for value file`]);
    // a file record says where and how
    expect(set({ value: 'file', os: 'linux', date: '2026-10-16', measuredBy: '3.2b' })).toEqual([`${at}.file must say where the record is`, `${at}.entries must say how a trusted hook is named`]);
    expect(set({ value: 'file', os: 'linux', date: '2026-10-16', measuredBy: '3.2b', file: { path: '/etc/codex/trust.json', format: 'yaml', env: { name: 'codex_home', path: '../x' } }, entries: { key: ['a', 1], match: 'regex', field: '' } })).toEqual([
      `${at}.file.path must be ~/-relative, with no .. segment`,
      `${at}.file.format must be json or toml`,
      `${at}.file.env must be { name: <VARIABLE>, path: <relative path> }`,
      `${at}.entries.key must be a list of keys`,
      `${at}.entries.match must be one of command, sha256-command`,
      `${at}.entries.field must be a key`,
    ]);
    expect(set({ value: 'file', os: 'linux', date: '2026-10-16', measuredBy: '3.2b', file: { path: '~/../etc/passwd', format: 'json' }, entries: { key: [], match: 'command' } })).toEqual([`${at}.file.path must be ~/-relative, with no .. segment`]);
  });
});
