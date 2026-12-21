import { describe, expect, test } from 'bun:test';
import { applyEnvNameAliases } from '../src/env-names';

describe('applyEnvNameAliases', () => {
  test('a new name fills the old one that the code reads', () => {
    const vars: Record<string, string | undefined> = { GOVERNAGENTS_CRYPTO_KEY: 'k1' };
    const lines: string[] = [];
    const result = applyEnvNameAliases(vars, (l) => lines.push(l));
    expect(vars.SWAYANTRA_CRYPTO_KEY).toBe('k1');
    expect(result).toEqual({ oldNamesUsed: [], conflicts: [] });
    expect(lines).toEqual([]);
  });

  test('an old name alone still works, fills the new name and is noted once', () => {
    const vars: Record<string, string | undefined> = { SWAYANTRA_LICENSE: 'l', SWAYANTRA_API_TOKEN: 't', PATH: '/bin' };
    const lines: string[] = [];
    const result = applyEnvNameAliases(vars, (l) => lines.push(l));
    expect(vars.SWAYANTRA_LICENSE).toBe('l');
    expect(vars.GOVERNAGENTS_LICENSE).toBe('l');
    expect(vars.GOVERNAGENTS_API_TOKEN).toBe('t');
    expect(result.oldNamesUsed).toEqual(['SWAYANTRA_API_TOKEN', 'SWAYANTRA_LICENSE']);
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain('SWAYANTRA_API_TOKEN, SWAYANTRA_LICENSE');
  });

  test('when both are set and differ, the new name wins and is noted', () => {
    const vars: Record<string, string | undefined> = { SWAYANTRA_LEASE: 'old', GOVERNAGENTS_LEASE: 'new' };
    const lines: string[] = [];
    const result = applyEnvNameAliases(vars, (l) => lines.push(l));
    expect(vars.SWAYANTRA_LEASE).toBe('new');
    expect(vars.GOVERNAGENTS_LEASE).toBe('new');
    expect(result).toEqual({ oldNamesUsed: [], conflicts: ['GOVERNAGENTS_LEASE'] });
    expect(lines).toHaveLength(1);
  });

  test('both set to the same value: nothing to say', () => {
    const vars: Record<string, string | undefined> = { SWAYANTRA_X: 'v', GOVERNAGENTS_X: 'v' };
    const lines: string[] = [];
    expect(applyEnvNameAliases(vars, (l) => lines.push(l))).toEqual({ oldNamesUsed: [], conflicts: [] });
    expect(lines).toEqual([]);
  });

  test('a logger that throws never stops start-up', () => {
    const vars: Record<string, string | undefined> = { SWAYANTRA_X: 'v' };
    expect(() => applyEnvNameAliases(vars, () => { throw new Error('no log'); })).not.toThrow();
    expect(vars.GOVERNAGENTS_X).toBe('v');
  });

  test('other variables are left alone', () => {
    const vars: Record<string, string | undefined> = { STAGING_SWAYANTRA_X: 'a', NODE_ENV: 'production' };
    applyEnvNameAliases(vars);
    expect(vars).toEqual({ STAGING_SWAYANTRA_X: 'a', NODE_ENV: 'production' });
  });
});
