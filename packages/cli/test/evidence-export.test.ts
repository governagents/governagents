import { afterEach, describe, expect, it } from 'bun:test';
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { evidenceMain } from '../src/commands/evidence';

const dirs: string[] = [];
afterEach(() => { for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true }); });

describe('evidence export command', () => {
  it('exports with range parameters through the scoped API client into a private, new file', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'qa-evidence-'));
    dirs.push(dir);
    const out = join(dir, 'chain.json');
    const paths: string[] = [];
    const bundle = { version: 1, kind: 'audit-chain-bundle', entries: [], manifest: { kind: 'audit-chain-bundle' } };
    const result = await evidenceMain(['export', '--out', out, '--from-seq', '12', '--to-seq', '20', '--max-entries', '9'], {
      client: { get: async <T>(path: string): Promise<T> => { paths.push(path); return bundle as T; } },
      write: () => {},
    });
    expect(result).toBe(0);
    expect(paths).toEqual(['/evidence/chain-bundle?fromSeq=12&toSeq=20&maxEntries=9']);
    expect(JSON.parse(readFileSync(out, 'utf8'))).toEqual(bundle);
    if (process.platform !== 'win32') expect(statSync(out).mode & 0o777).toBe(0o600);
    writeFileSync(out, 'keep me');
    await expect(evidenceMain(['export', '--out', out], {
      client: { get: async <T>(): Promise<T> => bundle as T }, write: () => {},
    })).rejects.toThrow();
    expect(readFileSync(out, 'utf8')).toBe('keep me');
  });

  it('refuses missing output or invalid ranges without issuing a request', async () => {
    const deps = { client: { get: async <T>(): Promise<T> => { throw new Error('must not fetch'); } }, write: () => {} };
    for (const args of [
      ['export'], ['export', '--out'], ['export', '--out', 'x', '--from-seq', '-1'],
      ['export', '--out', 'x', '--max-entries', '0'], ['export', '--out', 'x', '--to-seq', 'NaN'],
      ['export', '--out', 'x', '--from-seq', '20', '--to-seq', '12'],
    ]) expect(await evidenceMain(args, deps)).toBe('usage');
  });

  it('surfaces API failures without creating a success-shaped file', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'qa-evidence-'));
    dirs.push(dir);
    await expect(evidenceMain(['export', '--out', join(dir, 'chain.json')], {
      client: { get: async <T>(): Promise<T> => { throw new Error('HTTP 403 evidence.read required'); } }, write: () => {},
    })).rejects.toThrow('HTTP 403');
  });
});
