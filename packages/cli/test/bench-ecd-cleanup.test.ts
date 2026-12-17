/** `bench-ecd`'s cleanup (CI run 45354244941): a busy folder is retried, and one that stays busy never fails the run. */
import { describe, expect, it } from 'bun:test';
import { existsSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { removeTemp } from '../scripts/remove-temp';

describe('removeTemp', () => {
  const busy = () => { throw Object.assign(new Error('EBUSY: resource busy or locked'), { code: 'EBUSY' }); };
  it('removes a folder', () => {
    const d = mkdtempSync(path.join(tmpdir(), 'sy-bench-clean-'));
    writeFileSync(path.join(d, 'x'), '1');
    expect(removeTemp(d)).toBe(true);
    expect(existsSync(d)).toBe(false);
  });
  it('retries a busy folder', () => {
    let n = 0;
    expect(removeTemp('x', { rm: () => { if (++n < 4) busy(); }, sleep: () => {} })).toBe(true);
    expect(n).toBe(4);
  });
  it('waits between tries', () => {
    let n = 0;
    const at = Date.now();
    expect(removeTemp('x', { rm: () => { if (++n < 2) busy(); } })).toBe(true);
    expect(Date.now() - at).toBeGreaterThanOrEqual(90);
  });
  it('gives up with a warning, never an error', () => {
    let n = 0;
    expect(removeTemp('x', { rm: () => { n++; busy(); }, sleep: () => {} })).toBe(false);
    expect(n).toBe(10);
  });
});
