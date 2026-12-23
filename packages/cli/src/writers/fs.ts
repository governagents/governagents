/**
 * The file-system calls the config writers make ("File handling on
 * Windows"), so one writer (`./common.ts`, `createHookWriter`) runs on every OS:
 *
 *   - **POSIX** (`posixWriterFs` in `./common.ts`): exactly the code: an `open(…, 'wx')` lock file with a stale
 *     timeout, a temp file fsynced and renamed with the original mode kept, 0700 backup directories.
 *   - **Windows** (`windowsWriterFs`, here): the lock is the `withFileLock` (`LockFileEx` on `<file>.lock`, which
 *     the OS releases when the process dies; no exclusive-create lock file), every write is the `atomicReplace`
 *     (a temp file created with the protected DACL, then `MoveFileExW` with replace, retried on a sharing
 *     violation), the backups get the state-directory DACL (the current user and SYSTEM), and paths are
 *     compared case-insensitively with the drive letter and both separators normalised (`../platform/windows-paths.ts`),
 *     so `.CLAUDE\Settings.json` is the same file as `.claude\settings.json`.
 *
 * Reads go through `WindowsReadIo`: `node:fs` on a real Windows host (`nodeWindowsReadIo`), a fake in the tests
 * (`packages/cli/test/helpers/fake-windows-host.ts`), so every Windows rule here runs on macOS and Linux. Bytes are
 * read and written as they are: nothing here converts line endings or drops a byte-order mark (the JSON helpers in
 * `./common.ts` keep both), so a `plan` diff is exact and `remove` restores byte for byte.
 *
 * No network, no database (`pnpm lint:oss`).
 */
import { spawnSync } from 'node:child_process';
import { lstatSync, readdirSync, readFileSync, realpathSync, statSync, unlinkSync } from 'node:fs';
import * as path from 'node:path';
import { windowsLaunch } from '../exec/windows';
import { LockTimeoutError, type Platform } from '../platform/host';
import { isUnderWindowsPath, isWindowsPath, sameWindowsPath, windowsPathKey } from '../platform/windows-paths';
import { fromGitBashForm, windowsPathDirs, windowsPathExt } from '../platform/windows-resolve';
import { LOCK_WAIT_MS, WriterError, type LockOptions } from './common';
import type { ExecFn } from './types';

/** What a path is (the path itself for `lstat`, what it resolves to for `stat`). */
export interface WriterStat {
  kind: 'file' | 'dir' | 'link' | 'other';
  /** The POSIX mode bits; null on Windows, which has none. */
  mode: number | null;
  /** The POSIX owner; null on Windows. */
  uid: number | null;
}

/** The path rules the writers use: `path.posix` or `path.win32`. */
export type WriterPathApi = typeof path.posix;

export interface WriterFs {
  readonly os: 'posix' | 'win32';
  readonly path: WriterPathApi;
  /** The path itself; null when it does not exist. */
  lstat(p: string): WriterStat | null;
  /** What the path resolves to; null when it does not exist. */
  stat(p: string): WriterStat | null;
  /** The real path (links followed); throws when it does not exist. */
  realpath(p: string): string;
  /** The bytes, or null when the file does not exist; throws on any other failure. */
  readFile(p: string): Buffer | null;
  exists(p: string): boolean;
  isExecutable(p: string): boolean;
  /** The first executable called `name` on `PATH` (Windows: with `PATHEXT` for a name with no extension), then in `extraDirs`. */
  findExecutable(name: string, env: Readonly<Record<string, string | undefined>>, extraDirs: readonly string[]): string | null;
  /** Replace `file` whole, atomically (POSIX: `mode`, default the existing file's; Windows: the private DACL). */
  atomicWrite(file: string, data: string | Uint8Array, opts?: { mode?: number; beforeRename?: (file: string, tmp: string) => void }): void;
  /** A new file private to the account (a backup copy): false when one is already there. */
  writeNewPrivate(file: string, bytes: Uint8Array): boolean;
  /** A directory private to the account (backups): created when missing. Throws when it cannot be made so. */
  ensurePrivateDir(dir: string): void;
  unlink(p: string): void;
  /** Run `fn` holding `<dir>/<name>.lock`; `WriterError('locked')` when another run holds it past the wait. */
  lock<T>(dir: string, name: string, fn: () => T | Promise<T>, opts?: LockOptions): Promise<T>;
  /** The key a path is recorded under in the backup index (Windows: case-insensitive). */
  key(p: string): string;
  /** Whether two spellings name the same path. */
  same(a: string, b: string): boolean;
  /** Whether `child` is `parent` or under it. */
  isUnder(child: string, parent: string): boolean;
  /** How `detect` runs a runtime's `--version` by default. */
  readonly exec?: ExecFn;
}

// ---------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------

/** The reads the Windows writer makes: `node:fs` on Windows (`nodeWindowsReadIo`), a fake in the tests. */
export interface WindowsReadIo {
  /** The path itself (a junction or symlink is `link`); null when it does not exist. */
  lstat(p: string): { kind: WriterStat['kind']; size: number } | null;
  /** What it resolves to; null when it does not exist. */
  stat(p: string): { kind: WriterStat['kind']; size: number } | null;
  realpath(p: string): string;
  /** Null when missing; throws on any other failure. */
  readFile(p: string): Buffer | null;
  unlink(p: string): void;
  readdir(p: string): string[];
}

const errCode = (e: unknown) => (typeof e === 'object' && e !== null && 'code' in e ? String((e as { code: unknown }).code) : '');
const missing = (e: unknown) => errCode(e) === 'ENOENT' || errCode(e) === 'ENOTDIR';

/** `WindowsReadIo` over `node:fs`, which reads Windows paths natively on a Windows host (Node reports junctions as symbolic links). */
export const nodeWindowsReadIo: WindowsReadIo = {
  lstat(p) {
    try { const s = lstatSync(p); return { kind: s.isSymbolicLink() ? 'link' : s.isFile() ? 'file' : s.isDirectory() ? 'dir' : 'other', size: s.size }; } catch (e) { if (missing(e)) return null; throw e; }
  },
  stat(p) {
    try { const s = statSync(p); return { kind: s.isFile() ? 'file' : s.isDirectory() ? 'dir' : 'other', size: s.size }; } catch (e) { if (missing(e)) return null; throw e; }
  },
  realpath: (p) => realpathSync.native(p),
  readFile(p) {
    try { return readFileSync(p); } catch (e) { if (missing(e)) return null; throw e; }
  },
  unlink: (p) => unlinkSync(p),
  readdir: (p) => readdirSync(p),
};

/** What the Windows writer needs from the platform (`../platform/windows.ts`). */
export type WindowsWriterPlatform = Pick<Platform, 'atomicReplace' | 'withFileLock' | 'privateFiles'>;

export interface WindowsWriterFsOptions {
  platform: WindowsWriterPlatform;
  /** `<profile>\.swayantra`: the state root whose DACL the backups inherit ("State files keep the 0600 rule"). */
  stateRoot: string;
  io?: WindowsReadIo;
  exec?: ExecFn;
}

const W = path.win32;
const isThenable = (v: unknown): v is PromiseLike<unknown> => typeof v === 'object' && v !== null && typeof (v as { then?: unknown }).then === 'function';

const isDiskFile = (p: string): boolean => { try { return nodeWindowsReadIo.stat(p)?.kind === 'file'; } catch { return false; } };

/** The first file called `name` on `PATH` (with `PATHEXT` for a name with no extension), then in `extraDirs`. A relative entry, the current folder included, is never looked in. */
export function findWindowsProgram(name: string, env: Readonly<Record<string, string | undefined>>, extraDirs: readonly string[] = [], isFile: (p: string) => boolean = isDiskFile): string | null {
  if (!name || /[\\/]/.test(name)) return null;
  const exts = W.extname(name) ? [''] : windowsPathExt(env);
  const dirs = [...windowsPathDirs(env).map((d) => fromGitBashForm(d)).filter((d): d is string => d !== null), ...extraDirs.filter((d) => isWindowsPath(d))];
  for (const d of dirs) for (const ext of exts) {
    const p = W.join(d, `${name}${ext.toLowerCase()}`);
    if (isFile(p)) return p;
  }
  return null;
}

export function windowsWriterFs(opts: WindowsWriterFsOptions): WriterFs {
  const io = opts.io ?? nodeWindowsReadIo;
  const stat = (p: string, follow: boolean): WriterStat | null => {
    const s = follow ? io.stat(p) : io.lstat(p);
    return s ? { kind: s.kind, mode: null, uid: null } : null;
  };
  const isFile = (p: string) => { try { return io.stat(p)?.kind === 'file'; } catch { return false; } };
  return {
    os: 'win32',
    path: W,
    lstat: (p) => stat(p, false),
    stat: (p) => stat(p, true),
    realpath: (p) => io.realpath(p),
    readFile: (p) => io.readFile(p),
    exists: (p) => { try { return io.lstat(p) !== null; } catch { return false; } },
    // Windows has no execute bit: a regular file is runnable when its extension is (CreateProcess and PATHEXT decide).
    isExecutable: isFile,
    findExecutable: (name, env, extraDirs) => findWindowsProgram(name, env, extraDirs, isFile),
    atomicWrite(file, data) {
      // The atomicReplace: the temp file has the private DACL from its creation, MoveFileExW replaces, a
      // sharing violation is retried for a bounded time, and a killed run leaves the old file.
      opts.platform.atomicReplace(file, typeof data === 'string' ? Buffer.from(data, 'utf8') : data);
    },
    writeNewPrivate(file, bytes) {
      if (io.lstat(file) !== null) return false;
      return opts.platform.privateFiles(opts.stateRoot).atomicReplace(file, bytes);
    },
    ensurePrivateDir(dir) {
      const problem = opts.platform.privateFiles(opts.stateRoot).ensureDir(dir);
      if (problem) throw new WriterError('not-regular', problem);
    },
    unlink: (p) => io.unlink(p),
    async lock(dir, name, fn, lockOpts = {}) {
      const target = W.join(dir, name);
      try {
        return opts.platform.withFileLock(target, () => {
          const r = fn();
          // The OS lock is held only for a synchronous body (every writer's apply and remove are).
          if (isThenable(r)) throw new Error('a Windows writer lock needs a synchronous body');
          return r;
        }, { waitMs: lockOpts.waitMs ?? LOCK_WAIT_MS });
      } catch (e) {
        if (e instanceof LockTimeoutError) throw new WriterError('locked', `another governagents is changing the ${name} config (${target}.lock is locked); try again in a moment. The lock is released when that process ends`);
        throw e;
      }
    },
    key: (p) => windowsPathKey(p) ?? p,
    same: (a, b) => sameWindowsPath(a, b),
    isUnder: (child, parent) => isUnderWindowsPath(child, parent),
    ...(opts.exec ? { exec: opts.exec } : {}),
  };
}

/**
 * How `detect` runs a runtime's `--version` on Windows (no shell): an `.exe` directly, a `.cmd` or `.bat` shim (npm's
 * `claude.cmd`) through `<System>\cmd.exe /d /v:off /s /c` with the quoting (`windowsLaunch`, which refuses an
 * argument cmd cannot be given safely). A plain name (`git`) is found on `PATH` first. The child gets `PATH`,
 * `PATHEXT`, `SystemRoot` (from the System folder, which programs need to start) and `USERPROFILE`, nothing else. Live: the Windows job runs it.
 */
export function windowsExec(systemDir: string | null, home: string): ExecFn {
  return (file, args, o) => {
    const program = W.isAbsolute(file) ? file : findWindowsProgram(file, o.env);
    if (!program) return { status: null, stdout: '', stderr: `${file} is not on PATH` };
    const launch = windowsLaunch([program, ...args], systemDir);
    if (!launch.ok) return { status: null, stdout: '', stderr: launch.reason };
    const env: Record<string, string> = {};
    for (const k of ['PATH', 'PATHEXT']) {
      const v = Object.entries(o.env).find(([n]) => n.toUpperCase() === k)?.[1];
      if (typeof v === 'string') env[k] = v;
    }
    if (systemDir) env.SystemRoot = W.dirname(systemDir);
    env.USERPROFILE = home;
    const r = spawnSync(launch.file, launch.rest ? [launch.rest] : [], { encoding: 'utf8', timeout: o.timeoutMs, env, windowsVerbatimArguments: true, argv0: launch.argv0, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
  };
}
