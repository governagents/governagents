/**
 * `spawn-windows.test.ts` kills it with `TerminateProcess` (Bun's
 * `proc.kill()` on Windows) while it holds the lock, then checks the next hook is not blocked by a stale lock.
 *
 *   bun test/helpers/hold-lock-windows.ts <file>
 */
import { writeSync } from 'node:fs';
import { loadWin32 } from '../../src/platform/win32-ffi';
import { windowsPlatform } from '../../src/platform/windows';

const file = process.argv[2];
if (!file) throw new Error('usage: hold-lock-windows.ts <file>');
const win = windowsPlatform({ win32: loadWin32() });
const cell = new Int32Array(new SharedArrayBuffer(4));
win.withFileLock(file, () => {
  writeSync(1, 'locked\n');
  for (;;) Atomics.wait(cell, 0, 0, 1_000);
}, { waitMs: 5_000 });
