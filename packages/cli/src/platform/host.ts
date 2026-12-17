/**
 * The `Platform` interface ("Changes"):
 * what the hook, the writers, `doctor`, `scan` and the daemon need from the OS,
 * with one implementation per family. `./posix.ts` holds macOS and Linux (the
 * rules first wrote), `./windows.ts` holds Windows as pure
 * TypeScript over an injected `Win32` interface, and `./win32-ffi.ts`
 * implements that interface with `bun:ffi`. `./index.ts` re-exports it beside
 * the path tables.
 *
 * This file is in the hook graph (`scripts/lint-hook-imports.mjs`), so it
 * imports nothing but types and its own loader: `./index.ts` is not, because
 * the path tables import `@governagents/connectors` types. The `bun:ffi` layer is
 * loaded by dynamic import only when `process.platform === 'win32'`
 * (`loadHostPlatform`), so nothing on macOS or Linux evaluates it, and the
 * coverage measured there is not diluted by it.
 */
/** The OS account a process runs as. */
export interface OsAccount {
  name: string;
  /** The POSIX uid; -1 on Windows, which has none. */
  uid: number;
  /** The home (profile) directory, from the account. */
  home: string;
  /** Windows: the account's SID, from the process token (the managed `agents` map is keyed by it there). Never sent. */
  sid?: string;
}

export type AccountResult = { ok: true; account: OsAccount } | { ok: false; reason: string };

/** The answer of a trust check: ok, or why not (`missing` when the path does not exist). */
export type TrustCheck = { ok: true } | { ok: false; missing: boolean; reason: string };

/** A file's identity: the volume (POSIX `dev`, Windows volume serial number) and the file (`ino`, Windows file index). */
export interface FileIdentity {
  dev: bigint;
  ino: bigint;
}

/** The shell a command runs through, for `resolveProgram` (`cmd.exe` searches the current directory first). */
export type ProgramShell = 'sh' | 'bash' | 'powershell' | 'cmd' | 'unknown';

export type PrivateFileCheck = { ok: true; size: number } | { ok: false; missing: boolean; reason: string };

/** The path functions the stores use, by the OS the files are on (`path.win32` for Windows files). */
export type PathApi = Pick<typeof import('node:path'), 'join' | 'dirname' | 'basename' | 'extname'>;

/**
 * The state-file primitives the hook's stores use (the attempt store, the offline bundle, the offline log, the
 * local profile, the fingerprint key). Every function is total: a failure is a `false`, a `null` or a reason.
 * The stores keep their own POSIX code; on Windows they are given this.
 */
export interface PrivateFiles {
  /** The path rules of these files (`path.win32` on Windows), for the stores' own joins. */
  readonly path: PathApi;
  /** A regular file of this account that no other principal can write (for a `secret`, read), and not a link. */
  checkFile(file: string, opts?: { secret?: boolean }): PrivateFileCheck;
  /** Its text when `checkFile` passes: at most `maxBytes` (the last ones with `fromEnd`). Null when missing or refused. */
  readText(file: string, opts?: { maxBytes?: number; fromEnd?: boolean; secret?: boolean }): string | null;
  /** The directory private to this account: created when missing, re-secured when it is ours but not private. The problem, or null. */
  ensureDir(dir: string): string | null;
  /** The read side for a directory: the problem, or null. */
  checkDir(dir: string, opts?: { secret?: boolean }): string | null;
  /** Replace `file` whole: a private temporary file in the same directory, written and flushed, then renamed over it. */
  atomicReplace(file: string, data: string | Uint8Array): boolean;
  /** Run `fn` holding the lock on `<file>.lock`; null when it cannot be taken within `waitMs`. Never nested on one file. */
  withLock<T>(file: string, fn: () => T, waitMs?: number): T | null;
  /** Append one line (the caller holds `withLock(file)`); the file is created private. */
  appendLine(file: string, line: string): boolean;
}

/** What the hook, the writers, `doctor`, `scan` and the daemon ask of the OS. */
export interface Platform {
  readonly os: 'darwin' | 'linux' | 'win32';
  /** The OS account the process runs as, from the account (never the environment). */
  currentAccount(): AccountResult;
  /** The account's profile or home directory, from the account (never `HOME`, `USERPROFILE`, `HOMEDRIVE`/`HOMEPATH`). */
  homeDir(): string;
  /** The managed install's file: `/etc/governagents/config.json`, or `<ProgramData>\GovernAgents\config.json` (the known folder, never `%ProgramData%`). */
  machineConfigPath(): string;
  /** `~/.governagents` (`<profile>\.governagents`), or an existing `~/.swayantra` (`./state-dir.ts`). */
  stateDir(): string;
  /** The 0600 rule: mode 0600 / 0700, or the protected user-and-SYSTEM DACL. Throws on failure. */
  restrictToCurrentUser(path: string): void;
  /** The managed file's rule for `path` and its directory (POSIX: root-owned, not group or other writable; Windows: the allowlist). */
  isAdminOnly(path: string): TrustCheck;
  /** The user file's rule: the account's own, writable (for a `secret`, readable) by nobody else. */
  isPrivateToCurrentUser(path: string, opts?: { secret?: boolean }): TrustCheck;
  /** The program a command names, as the shell would find it; null when it cannot be resolved (2.1 treats that as production). */
  resolveProgram(name: string, env: Readonly<Record<string, string | undefined>>, cwd: string, shell: ProgramShell): string | null;
  /** The file's identity; null when it cannot be read. */
  fileIdentity(path: string): FileIdentity | null;
  /** An environment variable, by this OS's rule (Windows names ignore case). */
  envGet(env: Readonly<Record<string, string | undefined>>, name: string): string | undefined;
  /** Replace `path` whole, private to the account, atomically. Throws on failure. */
  atomicReplace(path: string, bytes: string | Uint8Array): void;
  /** Run `fn` holding the lock on `<path>.lock`. Throws `LockTimeoutError` when it cannot be taken within `waitMs`. */
  withFileLock<T>(path: string, fn: () => T, opts?: { waitMs?: number }): T;
  /** Append one line under the lock, never replacing the file. Throws on failure. */
  appendLocked(path: string, line: string): void;
  /** The store primitives, private to this account, for a state directory. */
  privateFiles(stateRoot: string | null): PrivateFiles;
}

/** The lock could not be taken in time. */
export class LockTimeoutError extends Error {
  constructor(readonly file: string) {
    super(`${file} is locked by another process`);
    this.name = 'LockTimeoutError';
  }
}

/** How long a store waits for a lock by default. */
export const DEFAULT_LOCK_WAIT_MS = 500;

export type HostLoad = { ok: true; platform: Platform | null } | { ok: false; reason: string };

let windowsLoad: Promise<HostLoad> | null = null;

/**
 * The platform the hook needs beyond its POSIX code: null on macOS and Linux (the stores and the config keep the code there), the Windows platform on `win32`. It loads `./win32-ffi.ts` by dynamic import, once;
 * a failure is a reason, and the hook then denies (it never runs half-configured).
 */
export function loadHostPlatform(os: string = process.platform): Promise<HostLoad> {
  if (os !== 'win32') return Promise.resolve({ ok: true, platform: null });
  windowsLoad ??= Promise.all([import('./win32-ffi'), import('./windows')])
    .then(([ffi, win]): HostLoad => ({ ok: true, platform: win.windowsPlatform({ win32: ffi.loadWin32() }) }))
    .catch((err: unknown): HostLoad => ({ ok: false, reason: `governagents hook: the Windows platform layer did not load (${err instanceof Error ? err.message.slice(0, 200) : 'error'})` }));
  return windowsLoad;
}
