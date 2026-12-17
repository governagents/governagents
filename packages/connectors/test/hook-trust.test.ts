/**
 * The hook-trust record's reader and finder (`src/hook-trust.ts`). The doctor check
 * reads what the harness's trust-store diff found, so every candidate the finder returns must read
 * back through `trustedHookNames` with the same names, in every shape the reader supports. The
 * record shapes below are made up for the test (Codex documents none): they exercise the reader,
 * they say nothing about Codex.
 */
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'bun:test';
import { findTrustNameCandidates, hookTrustName, trustStoreFilePath, trustedHookNames } from '../src/hook-trust';

const PRE = '/usr/bin/env -i /home/dev/.governagents/bin/governagents hook codex --timeout 600';
const POST = '/usr/bin/env -i /home/dev/.governagents/bin/governagents hook codex --timeout 600 --post';
const sha = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex');

describe('hookTrustName', () => {
  it('is the command itself, or the hex SHA-256 of its UTF-8 bytes', () => {
    expect(hookTrustName(PRE, 'command')).toBe(PRE);
    expect(hookTrustName(PRE, 'sha256-command')).toBe(sha(PRE));
    expect(hookTrustName('é', 'sha256-command')).toBe(sha('é'));
  });
});

describe('trustStoreFilePath', () => {
  const file = { path: '~/.codex/trust.json', env: { name: 'CODEX_HOME', path: 'trust.json' }, format: 'json' as const };
  it('is under the override directory when it is set to an absolute path, else under the home directory', () => {
    expect(trustStoreFilePath(file, { home: '/home/dev', env: {} })).toBe('/home/dev/.codex/trust.json');
    expect(trustStoreFilePath(file, { home: '/home/dev', env: { CODEX_HOME: '/opt/codex' } })).toBe('/opt/codex/trust.json');
    expect(trustStoreFilePath(file, { home: '/home/dev', env: { CODEX_HOME: 'relative' } })).toBe('/home/dev/.codex/trust.json');
    expect(trustStoreFilePath({ path: '~/.codex/t.toml', format: 'toml' }, { home: '/home/dev', env: { CODEX_HOME: '/opt/codex' } })).toBe('/home/dev/.codex/t.toml');
    expect(() => trustStoreFilePath(file, { home: 'home', env: {} })).toThrow('absolute');
  });
});

describe('trustedHookNames', () => {
  it('reads a map\'s keys, a list\'s strings, or a field of object entries', () => {
    expect([...trustedHookNames({ hooks: { trusted: { [sha(PRE)]: true } } }, { key: ['hooks', 'trusted'], match: 'sha256-command' })!]).toEqual([sha(PRE)]);
    expect([...trustedHookNames({ trusted: [PRE, 7] }, { key: ['trusted'], match: 'command' })!]).toEqual([PRE]);
    expect([...trustedHookNames({ t: [{ command: PRE }, { command: 1 }, 'x'] }, { key: ['t'], match: 'command', field: 'command' })!]).toEqual([PRE]);
    expect([...trustedHookNames({ t: { a: { hash: sha(PRE) }, b: 'x' } }, { key: ['t'], match: 'sha256-command', field: 'hash' })!]).toEqual([sha(PRE)]);
    expect([...trustedHookNames([PRE], { key: [], match: 'command' })!]).toEqual([PRE]);
  });

  it('is null when the key path does not lead to a collection, and empty when it leads to an empty one', () => {
    expect(trustedHookNames({ hooks: {} }, { key: ['hooks', 'trusted'], match: 'command' })).toBeNull();
    expect(trustedHookNames({ hooks: { trusted: 'x' } }, { key: ['hooks', 'trusted'], match: 'command' })).toBeNull();
    expect(trustedHookNames(null, { key: ['a'], match: 'command' })).toBeNull();
    expect(trustedHookNames({ a: [] }, { key: ['a'], match: 'command' })!.size).toBe(0);
    // an inherited property is not a key of the record
    expect(trustedHookNames({}, { key: ['constructor'], match: 'command' })).toBeNull();
  });
});

describe('findTrustNameCandidates', () => {
  const shapes: Array<[string, unknown]> = [
    ['a map of hashes', { version: 1, hooks: { trusted: { [sha(PRE)]: { at: 'x' }, [sha(POST)]: { at: 'y' } } } }],
    ['a list of commands', { trusted_hooks: [PRE, POST] }],
    ['objects with a hash field in a list', { state: { hooks: [{ hash: sha(PRE), source: 'user' }, { hash: sha(POST), source: 'user' }] } }],
    ['objects with a command field in a map', { a: { one: { command: PRE }, two: { command: POST } } }],
  ];
  for (const [label, doc] of shapes) {
    it(`finds ${label}, and the candidate reads back the same names`, () => {
      const found = findTrustNameCandidates(doc, [PRE, POST]);
      expect(found.length).toBeGreaterThan(0);
      const best = found[0]!;
      expect(best.covers).toEqual([PRE, POST]);
      const names = trustedHookNames(doc, best.entries)!;
      for (const c of [PRE, POST]) expect(names.has(hookTrustName(c, best.entries.match))).toBe(true);
    });
  }

  it('reports a partial cover, and nothing for a record that does not name the commands', () => {
    const partial = findTrustNameCandidates({ trusted: [sha(PRE)] }, [PRE, POST]);
    expect(partial).toEqual([{ entries: { key: ['trusted'], match: 'sha256-command' }, covers: [PRE] }]);
    expect(findTrustNameCandidates({ trusted: ['something else'], n: 3 }, [PRE])).toEqual([]);
  });

  it('skips a collection reached through a list index, which a key path cannot name', () => {
    expect(findTrustNameCandidates({ layers: [{ trusted: [PRE] }] }, [PRE])).toEqual([]);
  });
});
