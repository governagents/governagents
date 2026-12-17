/**
 * What `init`, `doctor`, `uninstall` and `scan` need on Windows, in one place: the platform
 * layer, loaded by dynamic import on `win32` only (`loadHostPlatform`), and from it the Windows path table, the
 * account's paths (the profile and the known folders from the account, never the environment), the writers' file
 * calls (`windowsWriterFs`: `LockFileEx`, `atomicReplace`, the private DACL) and `--version` run without a shell.
 * A layer that does not load is a reason the command prints; it never falls back to the POSIX code on Windows.
 *
 * Tests build the same options over a fake `Win32` (`windowsDoctorOptions`, `windowsWriterEnv`), so every Windows
 * rule runs on macOS and Linux. Open source (`packages/cli`).
 */
import type { DoctorFs, DoctorOptions } from './doctor/context';
import { loadHostPlatform } from './platform/host';
import { stateDir, WINDOWS_TABLE } from './platform/index';
import type { WindowsPlatform } from './platform/windows';
import { windowsExec, windowsWriterFs, type WindowsReadIo } from './writers/fs';
import { windowsPathContext, windowsWriterEnv } from './writers/index';
import type { ExecFn, WindowsNpmBinaryInstaller, WriterEnv, WriterMode } from './writers/types';

export type WindowsHostLoad = { ok: true; platform: WindowsPlatform } | { ok: false; reason: string };

/** The Windows platform, or why it did not load. */
export async function loadWindowsPlatform(): Promise<WindowsHostLoad> {
  if (process.platform !== 'win32') return { ok: false, reason: `governagents: the Windows platform layer runs on Windows only, not ${process.platform}` };
  const host = await loadHostPlatform('win32');
  if (!host.ok) return { ok: false, reason: host.reason };
  if (!host.platform || host.platform.os !== 'win32') return { ok: false, reason: 'governagents: the Windows platform layer did not load' };
  return { ok: true, platform: host.platform as WindowsPlatform };
}

const folderOr = (read: () => string): string | null => { try { return read(); } catch { return null; } };

export interface WindowsHostOptions {
  env?: Readonly<Record<string, string | undefined>>;
  /** The writers' reads (default `node:fs`). */
  io?: WindowsReadIo;
  /** Doctor's reads (default `node:fs`, which reads Windows paths natively there). */
  fs?: DoctorFs;
  exec?: ExecFn;
  /** The npm binary's copy to the user install (`windowsHostNpmInstaller` on this host; tests pass one over the fake). */
  npmInstall?: WindowsNpmBinaryInstaller;
  /** Doctor's read of the Windows daemon (default on a Windows host: the pipe and the service control manager over `bun:ffi`). */
  windowsDaemon?: DoctorOptions['windowsDaemon'];
}

/** The Windows daemon's report on this host (`./daemon/windows-calls.ts` over `bun:ffi`), on Windows only. */
function hostWindowsDaemon(win: WindowsPlatform): DoctorOptions['windowsDaemon'] {
  return process.platform === 'win32' ? async () => (await import('./daemon/windows-calls')).doctorWindowsDaemon(win) : undefined;
}

/** `doctor`'s (and `scan`'s) options on Windows: the Windows table and platform, the account's known folders, the Windows writers. */
export function windowsDoctorOptions(win: WindowsPlatform, o: WindowsHostOptions = {}): DoctorOptions {
  const paths = windowsPathContext(win, o.env ?? process.env);
  const exec = o.exec ?? windowsExec(folderOr(() => win.systemDir()), paths.home);
  return {
    platform: WINDOWS_TABLE,
    windows: win,
    ...(o.env ? { env: o.env } : {}),
    ...(paths.knownFolders ? { knownFolders: paths.knownFolders } : {}),
    writerFs: windowsWriterFs({ platform: win, stateRoot: stateDir(WINDOWS_TABLE, paths), ...(o.io ? { io: o.io } : {}), exec }),
    exec,
    ...(o.fs ? { fs: o.fs } : {}),
    ...((): Pick<DoctorOptions, 'windowsDaemon'> => { const d = o.windowsDaemon ?? hostWindowsDaemon(win); return d ? { windowsDaemon: d } : {}; })(),
    uid: null,
  };
}

/** The writers' environment on Windows (`windowsWriterEnv`), with this host's options. */
export function windowsHostWriterEnv(win: WindowsPlatform, mode: WriterMode, projectDir: string | undefined, o: WindowsHostOptions = {}): WriterEnv {
  return windowsWriterEnv(mode, projectDir, { platform: win, ...(o.env ? { env: o.env } : {}), ...(o.io ? { io: o.io } : {}), ...(o.exec ? { exec: o.exec } : {}), ...(o.npmInstall ? { npmInstall: o.npmInstall } : {}) });
}
