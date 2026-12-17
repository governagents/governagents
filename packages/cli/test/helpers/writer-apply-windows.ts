/**
 * The binary the entries name is this Bun's own `.exe` (any
 * real `.exe` path; nothing runs it). A plan that a concurrent apply made stale is planned again.
 *
 *   bun test/helpers/writer-apply-windows.ts <home> <runtime>
 */
import * as path from 'node:path';
import { loadWin32 } from '../../src/platform/win32-ffi';
import { windowsPlatform } from '../../src/platform/windows';
import { WINDOWS_TABLE } from '../../src/platform/index';
import { windowsWriterFs } from '../../src/writers/fs';
import { WriterError, writerFor, type WriterRuntime } from '../../src/writers/index';

const [home, runtime] = process.argv.slice(2) as [string, WriterRuntime];
if (!home || !runtime) throw new Error('usage: writer-apply-windows.ts <home> <runtime>');
const platform = windowsPlatform({ win32: loadWin32() });
const fs = windowsWriterFs({ platform, stateRoot: path.win32.join(home, '.governagents') });
const w = writerFor(runtime, { mode: 'user', paths: { home, env: {} }, platform: WINDOWS_TABLE, fs, binary: process.execPath, exec: () => ({ status: 1, stdout: '', stderr: '' }), mcpBridge: false });
for (let i = 0; ; i += 1) {
  try {
    await w.apply(await w.plan());
    break;
  } catch (e) {
    if (!(e instanceof WriterError) || e.code !== 'conflict' || i > 20) throw e;
  }
}
