/**
 * The Windows platform ("Changes"):
 * the `Platform` interface (`./host.ts`) in pure TypeScript over an injected
 * `Win32` interface. `./win32-ffi.ts` implements `Win32` with `bun:ffi` calls
 * to `advapi32`, `kernel32`, `shell32` and `ole32`; the tests pass a fake that
 * records every call (`packages/cli/test/helpers/fake-win32.ts`), so every
 * rule here runs on Linux and macOS. This adds the Windows path table to this
 * file; fills `resolveProgram` (`./windows-resolve.ts`) and adds the shim
 * readers (`./windows-shims.ts`) and the `read-hold` open mode `governagents exec` holds files with.
 *
 *   - **The account.** The SID comes from the process token, the profile
 *     directory from the `FOLDERID_Profile` known folder and `ProgramData`
 *     from `FOLDERID_ProgramData`, never from `USERPROFILE`, `HOMEDRIVE`,
 *     `HOMEPATH`, `HOME` or `%ProgramData%`, which a cloned repository's
 *     settings `env` block can set.
 *   - **The machine config.** `<ProgramData>\GovernAgents\config.json` is
 *     trusted only when `isAdminOnly` holds for it and its folder
 *     (`./windows-acl.ts`, `adminOnlyProblem`): no reparse point (checked on
 *     handles opened with `FILE_FLAG_OPEN_REPARSE_POINT`), an admin owner,
 *     write rights for SYSTEM, Administrators and TrustedInstaller only, and a
 *     protected DACL on the folder.
 *   - **The 0600 rule.** A protected DACL granting full control to the
 *     current user's SID and SYSTEM only (`privateDaclSddl`). The state
 *     directory gets it, so every file created inside starts restricted; a
 *     file written whole is created with it (`CreateFileW` with
 *     `SECURITY_ATTRIBUTES`, before any byte is written), and so is an
 *     append-only log and a lock file. It gives no protection from the same
 *     user (a user install is T5).
 *   - **Writes.** Claude Code runs hooks for parallel tool calls at the same
 *     time. A lock is `LockFileEx` on `<file>.lock`, which the OS releases
 *     when the process dies, so a hook killed with `TerminateProcess` leaves
 *     no stale lock; the lock file is never deleted. Whole-file state is a
 *     temporary file in the same folder, then `MoveFileExW` with replace,
 *     retried for a short bounded time on a sharing violation, so a hook
 *     killed mid-write leaves the old file. A log is appended to (a handle
 *     opened with `FILE_APPEND_DATA` only), never replaced.
 */
import * as nodePath from 'node:path';
import { DEFAULT_LOCK_WAIT_MS, LockTimeoutError, type AccountResult, type FileIdentity, type Platform, type PrivateFileCheck, type PrivateFiles, type ProgramShell, type TrustCheck } from './host';
import { resolveStateDir } from './state-dir';
import { adminOnlyProblem, isPrivateDacl, parseSddl, privateDaclSddl, privateProblem, SID } from './windows-acl';
import { isUnderWindowsPath, isWindowsPath, sameWindowsPath } from './windows-paths';
import { fromGitBashForm, resolveWindowsProgram, toGitBashPath, type WindowsShell } from './windows-resolve';

const wpath = nodePath.win32;

// ---------------------------------------------------------------------------
// The Win32 surface
// ---------------------------------------------------------------------------

/** The known folders this reads (KNOWNFOLDERID, learn.microsoft.com/windows/win32/shell/knownfolderid). */
export type KnownFolder = 'Profile' | 'ProgramData' | 'RoamingAppData' | 'LocalAppData' | 'System' | 'ProgramFiles';

/** Their GUIDs, from `KnownFolders.h` as the KNOWNFOLDERID reference lists them (read 2026-10-20). */
export const KNOWN_FOLDER_GUIDS: Readonly<Record<KnownFolder, string>> = Object.freeze({
  Profile: '5E6C858F-0E22-4760-9AFE-EA3317B67173',
  ProgramData: '62AB5D82-FDC1-4DC3-A9DD-070D1D495D97',
  RoamingAppData: '3EB685DB-65F9-4CF6-A03A-E3EF65729F3D',
  LocalAppData: 'F1B32785-6FBA-4FCF-9D55-7B8E7F157091',
  // FOLDERID_System (%windir%\system32, a FIXED folder), where the toast's Windows PowerShell is started from.
  System: '1AC14E77-02E7-4E5D-B744-2EB1AE5198B7',
  // FOLDERID_ProgramFiles (%ProgramFiles%, `C:\Program Files` for an x64 process), where the managed install's
  // `GovernAgents\governagents.exe` sits: `update` refuses there and says the deployment updates it.
  ProgramFiles: '905E63B6-C1BF-494E-B29C-65B732D3D21A',
});

/** An open handle (`HANDLE`), as the FFI layer passes it around. */
export type Win32Handle = bigint;

/** What `GetFileInformationByHandle` and `GetSecurityInfo` say about an open handle. */
export interface Win32FileInfo {
  /** `dwFileAttributes`. */
  attributes: number;
  /** `nNumberOfLinks`. */
  links: number;
  size: number;
  /** `dwVolumeSerialNumber`. */
  volumeSerial: number;
  /** `nFileIndexHigh` and `nFileIndexLow`. */
  fileIndex: bigint;
  /** The owner and DACL as SDDL (`ConvertSecurityDescriptorToStringSecurityDescriptorW`, OWNER and DACL). */
  sddl: string;
}

/**
 * How a path is opened. Every mode opens with `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`, so a
 * junction, symlink or mount point is opened itself, never followed, and a folder can be opened.
 *   - `query`: `READ_CONTROL | FILE_READ_ATTRIBUTES`, `OPEN_EXISTING`, every sharing mode.
 *   - `write-dac`: `query` plus `WRITE_DAC`.
 *   - `create-new`: `GENERIC_WRITE | READ_CONTROL | FILE_READ_ATTRIBUTES`, `CREATE_NEW`, no sharing, with
 *     `SECURITY_ATTRIBUTES` carrying `sddl` (the DACL is the file's from its creation, before any byte is written).
 *   - `append`: `FILE_APPEND_DATA | READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE`, `OPEN_ALWAYS`, read, write
 *     and delete sharing, `sddl` applied when it creates the file.
 *   - `lock`: `GENERIC_READ | GENERIC_WRITE | READ_CONTROL`, `OPEN_ALWAYS`, read, write and delete sharing, `sddl`
 *     applied when it creates the file.
 *   - `read-hold` (`governagents exec`): `GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES`, `OPEN_EXISTING`,
 *     read sharing only (no write or delete sharing), so while the handle is open no other handle can write, rename
 *     or delete the file, and one already open for writing makes the open fail (`ERROR_SHARING_VIOLATION`).
 */
export type Win32OpenMode = 'query' | 'write-dac' | 'create-new' | 'append' | 'lock' | 'read-hold';

export interface Win32 {
  /** The process token's user SID (`OpenProcessToken`, `GetTokenInformation(TokenUser)`, `ConvertSidToStringSidW`). */
  currentUserSid(): string;
  /** The account name for that SID (`LookupAccountSidW`). */
  currentUserName(): string;
  /** A known folder for the process token's user (`SHGetKnownFolderPath`, then `CoTaskMemFree`). */
  knownFolder(id: KnownFolder): string;
  /** `CreateFileW` in `mode`. Null when `query`, `write-dac` or `read-hold` finds nothing (`ERROR_FILE_NOT_FOUND`, `ERROR_PATH_NOT_FOUND`); a `Win32Error` otherwise. */
  open(path: string, mode: Win32OpenMode, sddl?: string): Win32Handle | null;
  /** `ReadFile` from the start of a `read-hold` handle, up to `maxBytes` (a file over it gives its first `maxBytes`). */
  readHandle(handle: Win32Handle, maxBytes: number): Uint8Array;
  info(handle: Win32Handle): Win32FileInfo;
  /** `SetSecurityInfo` with `DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION` and the DACL of `sddl`. */
  setDacl(handle: Win32Handle, sddl: string): void;
  /** `WriteFile` until every byte is written. */
  write(handle: Win32Handle, bytes: Uint8Array): void;
  /** `FlushFileBuffers`. */
  flush(handle: Win32Handle): void;
  close(handle: Win32Handle): void;
  /** `LockFileEx(LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY)` on the first byte: false when another handle holds it. */
  tryLock(handle: Win32Handle): boolean;
  /** `UnlockFileEx` on the first byte. */
  unlock(handle: Win32Handle): void;
  /** `CreateDirectoryW` with `SECURITY_ATTRIBUTES` carrying `sddl`; false when the path already exists. */
  createDirectory(path: string, sddl: string): boolean;
  /** `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`. */
  moveReplace(from: string, to: string): void;
  /**
   * `MoveFileExW(MOVEFILE_WRITE_THROUGH)`, without `MOVEFILE_REPLACE_EXISTING`, so it
   * fails (`ERROR_ALREADY_EXISTS`, or `ERROR_FILE_EXISTS`) when `to` exists. A running `.exe` can be renamed this way.
   */
  moveNoReplace(from: string, to: string): void;
  /** `DeleteFileW`. */
  deleteFile(path: string): void;
  /** Read up to `maxBytes` (the last ones with `fromEnd`); null when the file does not exist. */
  readFile(path: string, maxBytes: number, fromEnd: boolean): Uint8Array | null;
  sleep(ms: number): void;
}

/** A failed Win32 call: the function and its `GetLastError` (or returned) code. */
export class Win32Error extends Error {
  constructor(readonly op: string, readonly code: number) {
    super(`${op} failed (Win32 error ${code})`);
    this.name = 'Win32Error';
  }
}

/** The system error codes this reads (learn.microsoft.com/windows/win32/debug/system-error-codes--0-499-). */
export const WIN32_ERROR = Object.freeze({
  FILE_NOT_FOUND: 2,
  PATH_NOT_FOUND: 3,
  ACCESS_DENIED: 5,
  SHARING_VIOLATION: 32,
  LOCK_VIOLATION: 33,
  FILE_EXISTS: 80,
  ALREADY_EXISTS: 183,
});

/** `dwFileAttributes` bits (learn.microsoft.com/windows/win32/fileio/file-attribute-constants). */
export const FILE_ATTRIBUTE = Object.freeze({ READONLY: 0x1, DIRECTORY: 0x10, REPARSE_POINT: 0x400 });

const isReparse = (i: Win32FileInfo) => (i.attributes & FILE_ATTRIBUTE.REPARSE_POINT) !== 0;
const isDir = (i: Win32FileInfo) => (i.attributes & FILE_ATTRIBUTE.DIRECTORY) !== 0;
const errText = (e: unknown) => (e instanceof Error ? e.message : 'error');
/** Sharing violations (and the access-denied a pending delete gives) are retried for this long before a replace gives up. */
export const REPLACE_RETRY_MS = 250;
const RETRYABLE: ReadonlySet<number> = new Set([WIN32_ERROR.SHARING_VIOLATION, WIN32_ERROR.ACCESS_DENIED, WIN32_ERROR.LOCK_VIOLATION]);
/** The largest state file `readText` reads by default. */
const DEFAULT_MAX_READ = 16 * 1024 * 1024;
const SID_RE = /^S-1-\d+(?:-\d+)+$/;

// ---------------------------------------------------------------------------
// Environment
// ---------------------------------------------------------------------------

/**
 * An environment variable by Windows's rule: names ignore case (`Path` is `PATH`). With two spellings in one
 * object (a Windows environment block cannot hold them), the one that sorts first wins, whatever case is asked.
 */
export function windowsEnvGet(env: Readonly<Record<string, string | undefined>>, name: string): string | undefined {
  const want = name.toUpperCase();
  const keys = Object.keys(env).filter((k) => k.toUpperCase() === want).sort();
  return keys.length ? env[keys[0]!] : undefined;
}

// ---------------------------------------------------------------------------
// The platform
// ---------------------------------------------------------------------------

export interface WindowsPlatformOptions {
  win32: Win32;
  /** For temporary-file names (`process.pid` by default). */
  pid?: number;
  /** A random suffix for temporary-file names. */
  random?: () => string;
  /** Milliseconds, for the bounded waits (`Date.now` by default). */
  now?: () => number;
}

export interface WindowsPlatform extends Platform {
  readonly os: 'win32';
  /** `FOLDERID_ProgramData`. */
  programDataDir(): string;
  /** `FOLDERID_System` (`%windir%\System32`), never `%SystemRoot%`: system programs are started by absolute path under it (the toast). */
  systemDir(): string;
  /** The account's SID (from the process token). */
  userSid(): string;
  /** `FOLDERID_RoamingAppData` (gcloud's default configuration folder, `<APPDATA>\gcloud`), never `%APPDATA%`. */
  appDataDir(): string;
  /** `FOLDERID_LocalAppData` (the user install, `<LOCALAPPDATA>\Programs\SwaYantra\swayantra.exe`), never `%LOCALAPPDATA%`. */
  localAppDataDir(): string;
  /** `FOLDERID_ProgramFiles` (the managed install's folder, `<ProgramFiles>\GovernAgents\`), never `%ProgramFiles%`. */
  programFilesDir(): string;
  /**
   * Open `path` with read sharing only (`read-hold`), so no other handle can write, rename or
   * delete it while it is held. Null when it does not exist; a `Win32Error` (`SHARING_VIOLATION` when another handle
   * has it open for writing) otherwise.
   */
  holdFile(path: string): HeldFile | null;
}

/** A file held open with read sharing only (`WindowsPlatform.holdFile`). */
export interface HeldFile {
  readonly path: string;
  /** The volume serial number and file index of the open handle. */
  readonly identity: FileIdentity;
  /** The handle is a reparse point (the path was swapped for a link after it was resolved). */
  readonly reparse: boolean;
  readonly directory: boolean;
  /** The file's bytes, read through the handle (the first `maxBytes`). */
  read(maxBytes: number): Uint8Array;
  close(): void;
}

export function windowsPlatform(opts: WindowsPlatformOptions): WindowsPlatform {
  const w = opts.win32;
  const pid = opts.pid ?? process.pid;
  const random = opts.random ?? (() => Math.random().toString(36).slice(2, 10));
  const now = opts.now ?? (() => Date.now());
  let sidCache: string | null = null;
  let homeCache: string | null = null;

  const userSid = (): string => {
    if (sidCache) return sidCache;
    const sid = w.currentUserSid();
    if (!SID_RE.test(sid)) throw new Error(`the process token's SID is not a SID (${JSON.stringify(sid.slice(0, 80))})`);
    sidCache = sid;
    return sid;
  };
  const folder = (id: KnownFolder): string => {
    const p = w.knownFolder(id);
    if (!isWindowsPath(p) || !wpath.isAbsolute(p)) throw new Error(`the ${id} known folder is not an absolute Windows path (${JSON.stringify(p.slice(0, 120))})`);
    return wpath.normalize(p).replace(/(.)\\+$/, '$1');
  };
  const homeDir = () => (homeCache ??= folder('Profile'));
  const fileSddl = () => privateDaclSddl(userSid(), { dir: false });
  const dirSddl = () => privateDaclSddl(userSid(), { dir: true });

  type Inspected = { missing: true } | { missing: false; info: Win32FileInfo };
  const inspect = (p: string): Inspected => {
    const h = w.open(p, 'query');
    if (h === null) return { missing: true };
    try { return { missing: false, info: w.info(h) }; } finally { w.close(h); }
  };

  const restrict = (p: string): void => {
    const h = w.open(p, 'write-dac');
    if (h === null) throw new Error(`${p} does not exist`);
    try {
      const info = w.info(h);
      if (isReparse(info)) throw new Error(`${p} is a link (a junction, symlink or mount point); it is not re-secured`);
      w.setDacl(h, privateDaclSddl(userSid(), { dir: isDir(info) }));
    } finally {
      w.close(h);
    }
  };

  const isAdminOnly = (file: string): TrustCheck => {
    const dir = wpath.dirname(file);
    const check = (p: string, wantDir: boolean, missingOk: boolean): TrustCheck => {
      let r: Inspected;
      try { r = inspect(p); } catch (e) { return { ok: false, missing: false, reason: `${p} cannot be read (${errText(e)})` }; }
      if (r.missing) return { ok: false, missing: missingOk, reason: `${p} does not exist` };
      if (isReparse(r.info)) return { ok: false, missing: false, reason: `${p} is a link (a junction, symlink or mount point)` };
      if (isDir(r.info) !== wantDir) return { ok: false, missing: false, reason: `${p} is not a ${wantDir ? 'folder' : 'regular file'}` };
      const problem = adminOnlyProblem(parseSddl(r.info.sddl), p, { requireProtected: wantDir });
      return problem ? { ok: false, missing: false, reason: problem } : { ok: true };
    };
    const f = check(file, false, true);
    if (!f.ok && f.missing) return f;
    const d = check(dir, true, false);
    if (!d.ok) return d;
    return f;
  };

  const isPrivate = (p: string, o: { secret?: boolean } = {}): TrustCheck => {
    let r: Inspected;
    try { r = inspect(p); } catch (e) { return { ok: false, missing: false, reason: `${p} cannot be read (${errText(e)})` }; }
    if (r.missing) return { ok: false, missing: true, reason: `${p} does not exist` };
    if (isReparse(r.info)) return { ok: false, missing: false, reason: `${p} is a link (a junction, symlink or mount point)` };
    let sid: string;
    try { sid = userSid(); } catch (e) { return { ok: false, missing: false, reason: errText(e) }; }
    const problem = privateProblem(parseSddl(r.info.sddl), sid, p, o);
    return problem ? { ok: false, missing: false, reason: problem } : { ok: true };
  };

  const moveWithRetry = (from: string, to: string): void => {
    const until = now() + REPLACE_RETRY_MS;
    for (;;) {
      try { w.moveReplace(from, to); return; } catch (e) {
        if (!(e instanceof Win32Error) || !RETRYABLE.has(e.code) || now() >= until) throw e;
        w.sleep(10);
      }
    }
  };

  const replace = (file: string, data: string | Uint8Array): void => {
    const bytes = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
    const tmp = wpath.join(wpath.dirname(file), `.${wpath.basename(file)}.${pid}.${random()}.tmp`);
    // The temporary file is created with the private DACL before a byte is written: a rename keeps the file's DACL.
    const h = w.open(tmp, 'create-new', fileSddl());
    if (h === null) throw new Error(`${tmp} could not be created`);
    let open = true;
    let placed = false;
    try {
      w.write(h, bytes);
      w.flush(h);
      w.close(h);
      open = false;
      moveWithRetry(tmp, file);
      placed = true;
    } finally {
      if (open) { try { w.close(h); } catch { /* closing a broken handle */ } }
      if (!placed) { try { w.deleteFile(tmp); } catch { /* nothing to remove */ } }
    }
  };

  const lock = <T>(file: string, fn: () => T, waitMs: number): T => {
    const lockPath = `${file}.lock`;
    const h = w.open(lockPath, 'lock', fileSddl());
    if (h === null) throw new Error(`${lockPath} could not be opened`);
    try {
      const info = w.info(h);
      if (isReparse(info) || isDir(info)) throw new Error(`${lockPath} is not a regular file`);
      const until = now() + waitMs;
      while (!w.tryLock(h)) {
        if (now() >= until) throw new LockTimeoutError(file);
        w.sleep(5 + Math.floor(Math.random() * 10));
      }
      try { return fn(); } finally { try { w.unlock(h); } catch { /* closing the handle releases it */ } }
    } finally {
      w.close(h);
    }
  };

  const append = (file: string, line: string): void => {
    const h = w.open(file, 'append', fileSddl());
    if (h === null) throw new Error(`${file} could not be opened`);
    try {
      const info = w.info(h);
      if (isReparse(info) || isDir(info)) throw new Error(`${file} is not a regular file`);
      const problem = privateProblem(parseSddl(info.sddl), userSid(), file);
      if (problem) throw new Error(problem);
      w.write(h, Buffer.from(line, 'utf8'));
      w.flush(h);
    } finally {
      w.close(h);
    }
  };

  /** Make one folder private: created with the private DACL when missing; re-secured when it is ours and not private yet. */
  const secureDir = (d: string): string | null => {
    let r: Inspected;
    try {
      r = inspect(d);
      if (r.missing) {
        w.createDirectory(d, dirSddl());
        r = inspect(d);
        if (r.missing) return `${d} could not be created`;
      }
    } catch (e) {
      return `${d} could not be created or read (${errText(e)})`;
    }
    const info = r.info;
    if (isReparse(info)) return `${d} is a link (a junction, symlink or mount point); the hook does not follow it`;
    if (!isDir(info)) return `${d} is not a folder`;
    let sid: string;
    try { sid = userSid(); } catch (e) { return errText(e); }
    const sd = parseSddl(info.sddl);
    if (!sd?.owner || (sd.owner !== sid && sd.owner !== SID.SYSTEM && sd.owner !== SID.ADMINISTRATORS)) return `${d} is owned by another account`;
    if (isPrivateDacl(sd, sid)) return null;
    try {
      restrict(d);
      const again = inspect(d);
      if (!again.missing && isPrivateDacl(parseSddl(again.info.sddl), sid)) return null;
    } catch (e) {
      return `${d} could not be made private to this account (${errText(e)})`;
    }
    return `${d} could not be made private to this account`;
  };

  /**
   * The folders missing above and at `dir`, top first, after checking that the nearest existing one is a real
   * folder (not a link); or the problem.
   */
  const missingFolders = (dir: string): string[] | string => {
    const missing: string[] = [];
    let p = wpath.normalize(dir);
    for (let i = 0; i < 64; i += 1) {
      let r: Inspected;
      try { r = inspect(p); } catch (e) { return `${p} cannot be read (${errText(e)})`; }
      if (!r.missing) {
        if (isReparse(r.info)) return `${p} is a link (a junction, symlink or mount point); the hook does not follow it`;
        if (!isDir(r.info)) return `${p} is not a folder`;
        return missing;
      }
      missing.unshift(p);
      const up = wpath.dirname(p);
      if (up === p) return `${p} does not exist`;
      p = up;
    }
    return `${dir} is nested too deeply`;
  };

  /** Create the missing folders up to `dir` with the private DACL; an existing folder is checked, never re-secured. */
  const createMissing = (dir: string): string | null => {
    const missing = missingFolders(dir);
    if (typeof missing === 'string') return missing;
    for (const d of missing) {
      const problem = secureDir(d);
      if (problem) return problem;
    }
    return null;
  };

  /**
   * The state directory rule: `dir`, and every folder from the state root down to it, private to this account
   * (created with the private DACL, or re-secured when ours). Outside the state root, `dir` alone.
   */
  const ensureDir = (dir: string, stateRoot: string | null): string | null => {
    const target = wpath.normalize(dir);
    const root = stateRoot && isUnderWindowsPath(target, stateRoot) ? wpath.normalize(stateRoot) : null;
    const chain: string[] = [];
    if (root) {
      let d = target;
      for (let i = 0; i < 64; i += 1) {
        chain.unshift(d);
        if (sameWindowsPath(d, root)) break;
        const up = wpath.dirname(d);
        if (up === d) break;
        d = up;
      }
    } else chain.push(target);
    const above = createMissing(wpath.dirname(chain[0]!));
    if (above) return above;
    for (const d of chain) {
      const problem = secureDir(d);
      if (problem) return problem;
    }
    return null;
  };

  const checkFile = (file: string, o: { secret?: boolean } = {}): PrivateFileCheck => {
    let r: Inspected;
    try { r = inspect(file); } catch (e) { return { ok: false, missing: false, reason: `${file} cannot be read (${errText(e)})` }; }
    if (r.missing) return { ok: false, missing: true, reason: `${file} does not exist` };
    if (isReparse(r.info)) return { ok: false, missing: false, reason: `${file} is a link, not a regular file` };
    if (isDir(r.info)) return { ok: false, missing: false, reason: `${file} is not a regular file` };
    let sid: string;
    try { sid = userSid(); } catch (e) { return { ok: false, missing: false, reason: errText(e) }; }
    const problem = privateProblem(parseSddl(r.info.sddl), sid, file, o);
    return problem ? { ok: false, missing: false, reason: problem } : { ok: true, size: r.info.size };
  };

  const privateFiles = (stateRoot: string | null): PrivateFiles => ({
    path: wpath,
    checkFile,
    readText(file, o = {}) {
      const c = checkFile(file, o.secret ? { secret: true } : {});
      if (!c.ok) return null;
      try {
        const bytes = w.readFile(file, o.maxBytes ?? DEFAULT_MAX_READ, o.fromEnd === true);
        return bytes === null ? null : Buffer.from(bytes).toString('utf8');
      } catch {
        return null;
      }
    },
    ensureDir: (dir) => ensureDir(dir, stateRoot),
    checkDir(dir, o = {}) {
      let r: Inspected;
      try { r = inspect(dir); } catch (e) { return `${dir} cannot be read (${errText(e)})`; }
      if (r.missing) return `${dir} does not exist`;
      if (isReparse(r.info)) return `${dir} is a link (a junction, symlink or mount point)`;
      if (!isDir(r.info)) return `${dir} is not a folder`;
      let sid: string;
      try { sid = userSid(); } catch (e) { return errText(e); }
      return privateProblem(parseSddl(r.info.sddl), sid, dir, o);
    },
    atomicReplace(file, data) {
      try {
        if (ensureDir(wpath.dirname(file), stateRoot) !== null) return false;
        replace(file, data);
        return true;
      } catch {
        return false;
      }
    },
    withLock(file, fn, waitMs = DEFAULT_LOCK_WAIT_MS) {
      // A lock that cannot be opened or taken is a null (the stores then fail safe); an error of `fn` itself propagates.
      const thrown: Array<{ error: unknown }> = [];
      try {
        if (ensureDir(wpath.dirname(file), stateRoot) !== null) return null;
        return lock(file, () => { try { return fn(); } catch (error) { thrown.push({ error }); throw error; } }, waitMs);
      } catch (e) {
        if (thrown.length) throw thrown[0]!.error;
        return null;
      }
    },
    appendLine(file, line) {
      try { append(file, line); return true; } catch { return false; }
    },
  });

  return {
    os: 'win32',
    userSid,
    programDataDir: () => folder('ProgramData'),
    systemDir: () => folder('System'),
    appDataDir: () => folder('RoamingAppData'),
    localAppDataDir: () => folder('LocalAppData'),
    programFilesDir: () => folder('ProgramFiles'),
    holdFile(p: string): HeldFile | null {
      const h = w.open(p, 'read-hold');
      if (h === null) return null;
      let info: Win32FileInfo;
      try { info = w.info(h); } catch (e) { w.close(h); throw e; }
      let open = true;
      return {
        path: p,
        identity: { dev: BigInt(info.volumeSerial >>> 0), ino: info.fileIndex },
        reparse: isReparse(info),
        directory: isDir(info),
        read: (maxBytes: number) => w.readHandle(h, maxBytes),
        close: () => { if (open) { open = false; w.close(h); } },
      };
    },
    currentAccount(): AccountResult {
      try {
        const sid = userSid();
        const home = homeDir();
        let name = '';
        try { name = w.currentUserName(); } catch { name = ''; }
        // The name only labels the account (never sent by the hook); the SID is what the managed map is keyed by.
        return { ok: true, account: { name: name || sid, uid: -1, home, sid } };
      } catch (e) {
        return { ok: false, reason: `governagents hook: cannot tell which Windows account it runs as (${errText(e)})` };
      }
    },
    homeDir,
    machineConfigPath: () => wpath.join(folder('ProgramData'), 'GovernAgents', 'config.json'),
    stateDir: () => resolveStateDir(homeDir()),
    restrictToCurrentUser: restrict,
    isAdminOnly,
    isPrivateToCurrentUser: isPrivate,
    resolveProgram(name: string, env: Readonly<Record<string, string | undefined>>, cwd: string, shell: ProgramShell): string | null {
      // `PATH` and `PATHEXT` by the shell's rule (`./windows-resolve.ts`: cmd searches the current directory
      // first, PowerShell does not, Git Bash adds `.exe`). An unknown shell, a program that is not found or a shell
      // builtin is null, which 2.1 treats as production. The digest binds every candidate (`../hook/ecd.ts`); this
      // returns the one the shell runs first.
      const sh: WindowsShell = shell === 'sh' ? 'bash' : shell;
      const kind = (p: string): 'file' | 'dir' | 'other' | null => {
        const w = fromGitBashForm(p);
        if (!w) return null;
        // A link to a program (WinGet's `Links` folder holds symlinks) is a file here; the digest follows it to its real path.
        try { const r = inspect(w); return r.missing ? null : isDir(r.info) ? 'dir' : 'file'; } catch { return null; }
      };
      let home: string | null = null;
      try { home = toGitBashPath(homeDir()); } catch { home = null; }
      const r = resolveWindowsProgram(name, { env, cwd: toGitBashPath(cwd), shell: sh, fs: { kind }, home });
      return r.kind === 'found' ? fromGitBashForm(r.path) : null;
    },
    fileIdentity(p: string): FileIdentity | null {
      try {
        const r = inspect(p);
        return r.missing ? null : { dev: BigInt(r.info.volumeSerial >>> 0), ino: r.info.fileIndex };
      } catch {
        return null;
      }
    },
    envGet: windowsEnvGet,
    // The generic forms (the writers' targets, for example) create a missing folder private but never
    // re-secure an existing one: only the state directory is made private as a whole (`privateFiles`).
    atomicReplace(file, bytes) {
      const problem = createMissing(wpath.dirname(file));
      if (problem) throw new Error(problem);
      replace(file, bytes);
    },
    withFileLock(file, fn, o = {}) {
      const problem = createMissing(wpath.dirname(file));
      if (problem) throw new Error(problem);
      return lock(file, fn, o.waitMs ?? DEFAULT_LOCK_WAIT_MS);
    },
    appendLocked(file, line) {
      const problem = createMissing(wpath.dirname(file));
      if (problem) throw new Error(problem);
      lock(file, () => append(file, line), DEFAULT_LOCK_WAIT_MS);
    },
    privateFiles,
  };
}
