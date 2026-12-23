/**
 * A failed Win32 call keeps its reason (`../src/platform/last-error.ts`):
 *
 *   - the helper makes a call again only while it failed and the reason is lost, and stops after `LOST_ERROR_TRIES`;
 *   - the real `loadWin32` and `loadCredManFfi` run over a stand-in for the DLLs that loses the reason the first time
 *     (`helpers/last-error-stand-in.ts`, in a process of its own): a missing file is still missing, a lock that is taken
 *     is still taken, and a failure still says why.
 *
 * The real DLLs are asked in `managed/install-windows-ffi.test.ts`, on Windows only.
 */
import { describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import * as path from 'node:path';
import { LOST_ERROR_TRIES, withLastError } from '../src/platform/last-error';
import { WIN32_ERROR } from '../src/platform/windows';

const ok = (v: number) => v !== 0;

describe('withLastError', () => {
  it('a call that succeeds is made once, and its error code is never read', () => {
    let calls = 0;
    let reads = 0;
    expect(withLastError(() => { calls += 1; return 7; }, ok, () => { reads += 1; return 5; })).toEqual({ result: 7, code: 0 });
    expect([calls, reads]).toEqual([1, 0]);
  });

  it('a call that fails with a reason is made once', () => {
    let calls = 0;
    expect(withLastError(() => { calls += 1; return 0; }, ok, () => WIN32_ERROR.ACCESS_DENIED)).toEqual({ result: 0, code: WIN32_ERROR.ACCESS_DENIED });
    expect(calls).toBe(1);
  });

  it('a call whose reason was lost is made again until it says why, or succeeds', () => {
    const codes = [0, 0, WIN32_ERROR.FILE_NOT_FOUND];
    expect(withLastError(() => 0, ok, () => codes.shift()!)).toEqual({ result: 0, code: WIN32_ERROR.FILE_NOT_FOUND });
    expect(codes).toEqual([]);
    const results = [0, 1];
    expect(withLastError(() => results.shift()!, ok, () => 0)).toEqual({ result: 1, code: 0 });
  });

  it('a call that never says why ends after LOST_ERROR_TRIES, and is still a failure', () => {
    let calls = 0;
    expect(withLastError(() => { calls += 1; return 0; }, ok, () => 0)).toEqual({ result: 0, code: 0 });
    expect(calls).toBe(LOST_ERROR_TRIES);
  });
});

it('the real Windows calls over a stand-in that loses the reason', () => {
  const r = spawnSync(process.execPath, ['test', './test/helpers/last-error-stand-in.ts'], { cwd: path.resolve(import.meta.dir, '..'), encoding: 'utf8', timeout: 60_000 });
  // The whole output when it failed, so the log says which call lost its reason.
  expect(r.status === 0 ? '' : `${r.stdout}${r.stderr}`).toBe('');
  expect(r.stderr).toMatch(/^ 5 pass$/m);
}, 60_000);
