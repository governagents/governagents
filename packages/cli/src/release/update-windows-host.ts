/**
 * The Windows host of `update` and of the `.old-*` sweep: the `bun:ffi` layer, the
 * account's known folders, `readdirSync`, Windows PowerShell for the Authenticode check, Bun's `fetch`, and the
 * publisher and release keys compiled into this build. Everything it wires is `./update-windows.ts`, which the
 * tests run on macOS and Linux over fakes.
 *
 * Loaded by dynamic import only on a Windows host (`../commands/update.ts`, and the dispatcher's sweep in
 * `../../bin/governagents.ts`), so nothing on macOS or Linux evaluates `bun:ffi` here, and the coverage measured
 * there is not diluted. Live: the `windows` CI job (`update-windows.test.ts`'s Windows-only suite) runs it.
 */
import { spawnSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import { loadWin32 } from '../platform/win32-ffi';
import { windowsPlatform, type Win32, type WindowsPlatform } from '../platform/windows';
import type { WindowsNpmBinaryInstaller } from '../writers/types';
import { RELEASE_MANIFEST_KEYS } from './keys';
import { windowsNpmBinaryInstaller } from './npm-install-windows';
import { defaultUpdateFetch } from './update';
import { powershellAuthenticode, sweepOldBinaries, win32InstallFs, windowsInstallPaths, type SpawnFn, type SweepResult, type WindowsUpdateDeps } from './update-windows';
import { WINDOWS_PUBLISHER_SUBJECT } from './windows-publisher';
import { buildInfo } from '../version';

let loaded: { win32: Win32; platform: WindowsPlatform } | null = null;

function host(): { win32: Win32; platform: WindowsPlatform } {
  if (process.platform !== 'win32') throw new Error(`the Windows update runs on Windows only, not ${process.platform}`);
  if (!loaded) {
    const win32 = loadWin32();
    loaded = { win32, platform: windowsPlatform({ win32 }) };
  }
  return loaded;
}

/** `spawnSync` with no shell, no console window, stdin closed. */
export const spawnNoShell: SpawnFn = (program, args, o) => {
  const r = spawnSync(program, [...args], { env: o.env, cwd: o.cwd, timeout: o.timeoutMs, encoding: 'utf8', windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
  if (r.error) throw r.error;
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
};

/** `runWindowsUpdate`'s dependencies on this Windows host. Throws when the platform layer does not load. */
export function windowsHostUpdateDeps(over: Partial<WindowsUpdateDeps> = {}): WindowsUpdateDeps {
  const { win32, platform } = host();
  const home = platform.homeDir();
  const localAppData = platform.localAppDataDir();
  let programFiles: string | null;
  try { programFiles = platform.programFilesDir(); } catch { programFiles = null; }
  return {
    home,
    localAppData,
    programFiles,
    build: buildInfo(),
    execPath: process.execPath,
    keys: RELEASE_MANIFEST_KEYS,
    now: () => Date.now(),
    fetch: defaultUpdateFetch,
    fs: win32InstallFs({ win32, platform, listDir: (d) => readdirSync(d) }),
    authenticode: powershellAuthenticode({ systemDir: platform.systemDir(), home, localAppData, spawn: spawnNoShell }),
    publisher: WINDOWS_PUBLISHER_SUBJECT,
    ...over,
  };
}

/**
 * The writers' copy of an npm package's `swayantra.exe` to the user install (`npx governagents init`), over the
 * same file calls `update` uses. The layer loads on first use, so a run that copies nothing never loads it.
 */
export function windowsHostNpmInstaller(): WindowsNpmBinaryInstaller {
  return (inst, ctx) => {
    const { win32, platform } = host();
    return windowsNpmBinaryInstaller(win32InstallFs({ win32, platform, listDir: (d) => readdirSync(d) }))(inst, ctx);
  };
}

/**
 * Retry deleting the `.old-*` binaries `update` left in the user install folder. Never throws, never waits:
 * a file still in use stays for a later run.
 */
export function sweepUserInstallFolder(): SweepResult | null {
  try {
    const { win32, platform } = host();
    const { dir } = windowsInstallPaths(platform.homeDir(), platform.localAppDataDir());
    return sweepOldBinaries(win32InstallFs({ win32, platform, listDir: (d) => readdirSync(d) }), dir);
  } catch {
    return null;
  }
}
