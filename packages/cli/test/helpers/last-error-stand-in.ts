/**
 * The real `loadWin32` and `loadCredManFfi` over a stand-in for the DLLs that loses the reason a call failed the first
 * time it is asked. `../last-error.test.ts` runs this file with `bun test` in a process of its own: `bun:ffi` is
 * replaced here for the whole process.
 */
import { beforeAll, beforeEach, describe, expect, it, mock } from 'bun:test';
import * as ffi from 'bun:ffi';
import { LOST_ERROR_TRIES } from '../../src/platform/last-error';
import { WIN32_ERROR } from '../../src/platform/windows';

describe('the real Windows calls over a stand-in that loses the reason', () => {
  const INVALID_HANDLE_VALUE = 0xffffffffffffffffn;
  const ERROR_HANDLE_EOF = 38;
  const ERROR_NOT_FOUND = 1168;
  const original = { ...ffi };
  /** What every call fails with, how many reads of the reason give 0 first, and the calls made. */
  let code = 0;
  let lose = 0;
  let made: string[] = [];
  const failing = (name: string, result: number | bigint) => () => { made.push(name); return result; };
  const symbols: Record<string, (...args: never[]) => unknown> = {
    GetLastError: () => { if (lose > 0) { lose -= 1; return 0; } return code; },
    CreateFileW: failing('CreateFileW', INVALID_HANDLE_VALUE),
    ConvertStringSecurityDescriptorToSecurityDescriptorW: () => 1,
    LocalFree: () => 0n,
  };
  for (const name of ['ReadFile', 'LockFileEx', 'CreateDirectoryW', 'MoveFileExW', 'DeleteFileW', 'CredReadW', 'CredEnumerateW', 'CredDeleteW']) symbols[name] = failing(name, 0);
  beforeAll(() => { mock.module('bun:ffi', () => ({ ...original, dlopen: () => ({ symbols, close() {} }) })); });
  beforeEach(() => { code = 0; lose = 1; made = []; });

  const win32 = async () => (await import('../../src/platform/win32-ffi')).loadWin32();
  const credentials = async () => (await import('../../src/platform/credman-ffi')).loadCredManFfi();
  const FILE = 'C:\\Users\\Ada\\.governagents\\keys\\agent.pem';

  it('a missing file is missing, not a failure', async () => {
    const w = await win32();
    for (const reason of [WIN32_ERROR.FILE_NOT_FOUND, WIN32_ERROR.PATH_NOT_FOUND]) {
      for (const mode of ['query', 'write-dac', 'read-hold'] as const) {
        code = reason; lose = 1; made = [];
        expect(w.open(FILE, mode)).toBeNull();
        expect(made).toEqual(['CreateFileW', 'CreateFileW']);
      }
    }
  });

  it('a refusal still says why', async () => {
    const w = await win32();
    code = WIN32_ERROR.ACCESS_DENIED;
    expect(() => w.open(FILE, 'query')).toThrow('CreateFileW(query) failed (Win32 error 5)');
    lose = 1;
    expect(() => w.open(FILE, 'create-new', 'D:P(A;;FA;;;SY)')).toThrow('CreateFileW(create-new) failed (Win32 error 5)');
    lose = 1;
    expect(() => w.moveReplace(FILE, `${FILE}.new`)).toThrow('MoveFileExW failed (Win32 error 5)');
    lose = 1;
    expect(() => w.moveNoReplace(FILE, `${FILE}.new`)).toThrow('MoveFileExW failed (Win32 error 5)');
    lose = 1;
    expect(() => w.deleteFile(FILE)).toThrow('DeleteFileW failed (Win32 error 5)');
  });

  it('a lock that is taken, a folder that exists and the end of a file are answers', async () => {
    const w = await win32();
    code = WIN32_ERROR.LOCK_VIOLATION;
    expect(w.tryLock(1n)).toBe(false);
    code = WIN32_ERROR.ALREADY_EXISTS; lose = 1;
    expect(w.createDirectory('C:\\ProgramData\\GovernAgents', 'D:P(A;;FA;;;SY)')).toBe(false);
    code = ERROR_HANDLE_EOF; lose = 1;
    expect(w.readHandle(1n, 16)).toEqual(new Uint8Array());
  });

  it('a credential that is not there is not there', async () => {
    const c = await credentials();
    code = ERROR_NOT_FOUND;
    expect(c.read('governagents:x')).toBeNull();
    lose = 1;
    expect(c.list('governagents:')).toEqual([]);
    lose = 1;
    expect(c.delete('governagents:x')).toBe(false);
    code = WIN32_ERROR.ACCESS_DENIED; lose = 1;
    expect(() => c.read('governagents:x')).toThrow('CredReadW failed (Win32 error 5)');
  });

  it('a call that never says why is a failure, as before', async () => {
    const w = await win32();
    lose = Number.POSITIVE_INFINITY;
    expect(() => w.open(FILE, 'query')).toThrow('CreateFileW(query) failed (Win32 error 0)');
    expect(made).toHaveLength(LOST_ERROR_TRIES);
  });
});
