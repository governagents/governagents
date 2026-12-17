/**
 * The config writers, one per
 * runtime: Claude Code, Cursor, Codex and Copilot CLI. `init`,
 * `doctor`, `uninstall` and `scan` get them here;
 * 5.7.2 adds the managed writers.
 */
import { loadHostPlatform } from '../platform/host';
import { defaultPathContext, platformFor, stateDir, WINDOWS_TABLE, type PathContext } from '../platform/index';
import type { WindowsPlatform } from '../platform/windows';
import { claudeCodeWriter } from './claude-code';
import { codexWriter } from './codex';
import { copilotCliWriter } from './copilot';
import { cursorWriter } from './cursor';
import { windowsExec, windowsWriterFs, type WindowsReadIo } from './fs';
import { WRITER_RUNTIMES, type ExecFn, type RuntimeWriter, type WindowsNpmBinaryInstaller, type WriterEnv, type WriterMode, type WriterRuntime } from './types';

export * from './types';
export { WriterError, installedBinary } from './common';
export { windowsWriterFs, type WindowsReadIo, type WriterFs } from './fs';

const FACTORIES: Readonly<Record<WriterRuntime, (env: WriterEnv) => RuntimeWriter>> = Object.freeze({ 'claude-code': claudeCodeWriter, cursor: cursorWriter, codex: codexWriter, 'copilot-cli': copilotCliWriter });

export function isWriterRuntime(v: unknown): v is WriterRuntime {
  return typeof v === 'string' && (WRITER_RUNTIMES as readonly string[]).includes(v);
}

/** The writer for one runtime and mode. */
export function writerFor(runtime: WriterRuntime, env: WriterEnv): RuntimeWriter {
  return FACTORIES[runtime](env);
}

/** The environment of this machine and account: its path table, home and environment (and the project root in repo mode). */
export function machineWriterEnv(mode: WriterMode, projectDir?: string): WriterEnv {
  // On Windows the writers need the platform layer (the account's profile, LockFileEx, atomicReplace).
  if (process.platform === 'win32') throw new Error('governagents: on Windows the writers need the Windows platform layer (loadMachineWriterEnv)');
  return { mode, paths: defaultPathContext(projectDir), platform: platformFor() };
}

/** What a Windows command needs to build its writers' environment (tests pass a platform over a fake `Win32`). */
export interface WindowsWriterEnvOptions {
  platform: WindowsPlatform;
  env?: Readonly<Record<string, string | undefined>>;
  /** The reads (default `node:fs`, which reads Windows paths natively on Windows). */
  io?: WindowsReadIo;
  exec?: ExecFn;
  /** The npm binary's copy to the user install (`../release/npm-install-windows.ts`); absent, it is refused. */
  npmInstall?: WindowsNpmBinaryInstaller;
}

/** A known folder, or undefined when the platform cannot read it (the path functions then use the default under the profile). */
const folderOr = (read: () => string): string | undefined => { try { return read(); } catch { return undefined; } };

/** The account's paths on Windows: the profile and the known folders from the account (`FOLDERID_*`), never the environment. */
export function windowsPathContext(platform: WindowsPlatform, env: Readonly<Record<string, string | undefined>>, projectDir?: string): PathContext {
  const localAppData = folderOr(() => platform.localAppDataDir());
  const roamingAppData = folderOr(() => platform.appDataDir());
  return { home: platform.homeDir(), env, ...(projectDir ? { projectDir } : {}), knownFolders: { ...(localAppData ? { localAppData } : {}), ...(roamingAppData ? { roamingAppData } : {}) } };
}

/**
 * The writers' environment on Windows: the Windows path table, the account's paths, the file-system calls
 * over the platform (`windowsWriterFs`: `LockFileEx`, `atomicReplace`, the private DACL on the backups), and
 * `--version` run without a shell (`windowsExec`). The `governagents mcp` bridge entry is not written there yet.
 */
export function windowsWriterEnv(mode: WriterMode, projectDir: string | undefined, o: WindowsWriterEnvOptions): WriterEnv {
  const io = o.io;
  // The state folder and the user install are picked by what exists (an install from before the rename keeps its
  // `.swayantra` and `Programs\SwaYantra`), read through the same calls as the writers' reads.
  const paths = { ...windowsPathContext(o.platform, o.env ?? process.env, projectDir), ...(io ? { exists: (p: string) => io.stat(p) !== null } : {}) };
  const systemDir = folderOr(() => o.platform.systemDir()) ?? null;
  const exec = o.exec ?? windowsExec(systemDir, paths.home);
  const fs = windowsWriterFs({ platform: o.platform, stateRoot: stateDir(WINDOWS_TABLE, paths), ...(o.io ? { io: o.io } : {}), exec });
  return { mode, paths, platform: WINDOWS_TABLE, fs, exec, mcpBridge: false, ...(o.npmInstall ? { windowsNpmInstall: o.npmInstall } : {}) };
}

/**
 * This machine's writers' environment, for a command: `machineWriterEnv` on macOS and Linux; on Windows the platform layer is loaded first (`loadHostPlatform`) and the result is `windowsWriterEnv`. A layer that does not
 * load is an error, never a POSIX environment on Windows.
 */
export async function loadMachineWriterEnv(mode: WriterMode, projectDir?: string): Promise<WriterEnv> {
  if (process.platform !== 'win32') return machineWriterEnv(mode, projectDir);
  const host = await loadHostPlatform();
  if (!host.ok || !host.platform || host.platform.os !== 'win32') throw new Error(host.ok ? 'the Windows platform layer did not load' : host.reason);
  // The npm binary's copy needs the file calls; they load on this Windows host only.
  const { windowsHostNpmInstaller } = await import('../release/update-windows-host');
  return windowsWriterEnv(mode, projectDir, { platform: host.platform as WindowsPlatform, npmInstall: windowsHostNpmInstaller() });
}
