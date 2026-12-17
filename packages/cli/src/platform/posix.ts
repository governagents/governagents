/**
 * The POSIX platform, macOS and Linux (step this moves here what
 * steps first wrote in `../hook/config.ts`): the OS
 * account from the account database, the managed and user file rules, and
 * the `Platform` interface (`./host.ts`) over them.
 *
 *   - The account: its uid from the kernel, its name and home from the
 *     account database (`/usr/bin/id -P` on macOS, `/etc/passwd` and then
 *     `getent` on Linux), never `$HOME`, `$USER` or `$LOGNAME`. Commands run
 *     by absolute path with an empty environment, so `PATH` cannot swap them.
 *   - The managed file (`/etc/governagents/config.json`) and its directory are
 *     regular, root-owned and not writable by group or others; the user file is
 *     the account's own and not writable by group or others.
 *   - The state files: mode 0600 in 0700 directories, written whole through a
 *     temporary file and a rename, locked with an exclusive-create lock file
 *     that a crashed writer's age makes stale, appended with `O_APPEND`.
 *
 * The hook's stores keep the copies of these rules they were built with
 * (`../hook/attempts.ts`, `offline.ts`, `offline-log.ts`, `local-profile.ts`,
 * `fingerprint-key.ts`); this module gives the same rules to the code that
 * reaches the OS through `Platform` (the writers, `doctor`, `scan`, the
 * daemon). Darwin and Linux differ only in the account lookup and the path
 * tables (`./darwin.ts`, `./linux.ts`).
 */
import { spawnSync } from 'node:child_process';
import { accessSync, chmodSync, closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, readSync, renameSync, statSync, unlinkSync, writeSync, type Stats } from 'node:fs';
import * as path from 'node:path';
import { DEFAULT_LOCK_WAIT_MS, LockTimeoutError, type AccountResult, type FileIdentity, type OsAccount, type Platform, type PrivateFileCheck, type PrivateFiles, type ProgramShell, type TrustCheck } from './host';
import { resolveStateDir } from './state-dir';

/** The managed install's file on macOS and Linux (1.4). */
export const POSIX_MACHINE_CONFIG_PATH = '/etc/governagents/config.json';

// ---------------------------------------------------------------------------
// The account
// ---------------------------------------------------------------------------

/** What the account lookup needs from the system; tests pass fakes. */
export interface AccountDeps {
  platform: string;
  getuid: (() => number) | undefined;
  readFile: (file: string) => string;
  /** Runs an absolute-path command with an empty environment; stdout, or null when it failed. */
  run: (command: string, args: string[]) => string | null;
  /** Windows: the loaded Windows platform, which reads the account from the process token. */
  windows?: { currentAccount(): AccountResult };
}

export const realAccountDeps = (): AccountDeps => ({
  platform: process.platform,
  getuid: typeof process.getuid === 'function' ? () => process.getuid!() : undefined,
  readFile: (file) => readFileSync(file, 'utf8'),
  run: (command, args) => {
    const r = spawnSync(command, args, { env: {}, encoding: 'utf8', timeout: 2_000, stdio: ['ignore', 'pipe', 'ignore'] });
    return r.status === 0 && typeof r.stdout === 'string' ? r.stdout : null;
  },
});

/**
 * One account-database line: Linux `/etc/passwd` (7 fields: name, password,
 * uid, gid, gecos, home, shell) or macOS `id -P` (the 10-field master.passwd
 * form: name, password, uid, gid, class, change, expire, gecos, home, shell).
 */
export function parseAccountLine(line: string): OsAccount | null {
  const f = line.replace(/\r?\n$/, '').split(':');
  const home = f.length === 10 ? f[8] : f.length === 7 ? f[5] : undefined;
  const uid = Number(f[2]);
  if (!f[0] || !Number.isInteger(uid) || uid < 0 || !home || !path.posix.isAbsolute(home)) return null;
  return { name: f[0], uid, home };
}

/** The POSIX account the process runs as (macOS and Linux); a reason on any other OS. */
export function posixAccount(deps: AccountDeps): AccountResult {
  if (!deps.getuid) return { ok: false, reason: `governagents hook: cannot tell which OS account it runs as on ${deps.platform}` };
  const uid = deps.getuid();
  const fail = { ok: false as const, reason: `governagents hook: OS account ${uid} is not in the account database` };
  const matching = (out: string | null): OsAccount | null => {
    for (const line of (out ?? '').split('\n')) {
      const a = parseAccountLine(line);
      if (a && a.uid === uid) return a;
    }
    return null;
  };
  if (deps.platform === 'darwin') {
    const a = matching(deps.run('/usr/bin/id', ['-P']));
    return a ? { ok: true, account: a } : fail;
  }
  if (deps.platform === 'linux') {
    let local: string | null = null;
    try { local = deps.readFile('/etc/passwd'); } catch { local = null; }
    const a = matching(local) ?? matching(deps.run('/usr/bin/getent', ['passwd', String(uid)])) ?? matching(deps.run('/bin/getent', ['passwd', String(uid)]));
    return a ? { ok: true, account: a } : fail;
  }
  return { ok: false, reason: `governagents hook: ${deps.platform} is not supported` };
}

// ---------------------------------------------------------------------------
// The managed and user file rules
// ---------------------------------------------------------------------------

/** The facts the file checks read; `lstat` for the file, `stat` for its directory. */
export interface FileFacts {
  isFile: boolean;
  isDirectory: boolean;
  isSymlink: boolean;
  uid: number;
  mode: number;
  size: number;
  /** The owning group (7.5.1's daemon run directory); absent in a fact built elsewhere. */
  gid?: number;
}

export function factsOf(s: Stats): FileFacts {
  return { isFile: s.isFile(), isDirectory: s.isDirectory(), isSymlink: s.isSymbolicLink(), uid: s.uid, mode: s.mode, size: s.size, gid: s.gid };
}

const writableByOthers = (mode: number) => (mode & 0o022) !== 0;
const readableByOthers = (mode: number) => (mode & 0o077) !== 0;
const octal = (mode: number) => `0${(mode & 0o777).toString(8)}`;

/** Why the managed file (or its directory) cannot be trusted, or null. `ownerUid` is 0 outside a test build. */
export function managedFileProblem(file: FileFacts, dir: FileFacts, ownerUid: number, where: string): string | null {
  if (file.isSymlink) return `governagents hook: ${where} is a symlink; the managed configuration must be a regular file`;
  if (!file.isFile) return `governagents hook: ${where} is not a regular file`;
  if (file.uid !== ownerUid) return `governagents hook: ${where} must be owned by root (it is owned by uid ${file.uid})`;
  if (writableByOthers(file.mode)) return `governagents hook: ${where} must not be writable by group or others (mode ${octal(file.mode)})`;
  if (!dir.isDirectory || dir.uid !== ownerUid || writableByOthers(dir.mode)) return `governagents hook: the directory of ${where} must be owned by root and not writable by group or others`;
  return null;
}

/** Why the user's file cannot be trusted, or null: it must be the account's own and writable by nobody else. */
export function userFileProblem(file: FileFacts, accountUid: number, where: string): string | null {
  if (!file.isFile) return `governagents hook: ${where} is not a regular file`;
  if (file.uid !== accountUid) return `governagents hook: ${where} must be owned by the account the hook runs as (it is owned by uid ${file.uid})`;
  if (writableByOthers(file.mode)) return `governagents hook: ${where} must not be writable by group or others (mode ${octal(file.mode)}); run chmod 600 on it`;
  return null;
}

// ---------------------------------------------------------------------------
// The platform
// ---------------------------------------------------------------------------

const errCode = (err: unknown): string => (err && typeof err === 'object' && 'code' in err ? String((err as { code: unknown }).code) : '');
/** A lock file older than this was left by a crashed writer (the POSIX lock is a file, not a kernel lock). */
export const POSIX_LOCK_STALE_MS = 10_000;
const SLEEP_CELL = typeof SharedArrayBuffer === 'function' ? new Int32Array(new SharedArrayBuffer(4)) : null;
function pause(ms: number): void {
  if (SLEEP_CELL) { try { Atomics.wait(SLEEP_CELL, 0, 0, ms); return; } catch { /* fall through */ } }
  const until = Date.now() + ms;
  while (Date.now() < until) { /* spin */ }
}

export interface PosixPlatformOptions {
  os: 'darwin' | 'linux';
  deps?: AccountDeps;
  /** The managed file's required owner (root, 0, outside a test build). */
  managedOwnerUid?: number;
}

export function posixPlatform(opts: PosixPlatformOptions): Platform {
  const deps = opts.deps ?? realAccountDeps();
  const ownerUid = opts.managedOwnerUid ?? 0;
  let account: OsAccount | null = null;
  const currentAccount = (): AccountResult => {
    if (account) return { ok: true, account };
    const r = posixAccount({ ...deps, platform: opts.os });
    if (r.ok) account = r.account;
    return r;
  };
  const homeDir = (): string => {
    const r = currentAccount();
    if (!r.ok) throw new Error(r.reason);
    return r.account.home;
  };
  const uid = (): number | undefined => (deps.getuid ? deps.getuid() : undefined);

  const isPrivate = (p: string, o: { secret?: boolean } = {}): TrustCheck => {
    let s: Stats;
    try { s = lstatSync(p); } catch (err) { return { ok: false, missing: errCode(err) === 'ENOENT', reason: `${p} cannot be read` }; }
    if (s.isSymbolicLink()) return { ok: false, missing: false, reason: `${p} is a symlink` };
    const me = uid();
    if (me !== undefined && s.uid !== me) return { ok: false, missing: false, reason: `${p} is owned by another account (uid ${s.uid})` };
    if (o.secret ? readableByOthers(s.mode) : writableByOthers(s.mode)) return { ok: false, missing: false, reason: `${p} is ${o.secret ? 'readable' : 'writable'} by group or others (mode ${octal(s.mode)})` };
    return { ok: true };
  };

  const isAdminOnly = (p: string): TrustCheck => {
    let file: FileFacts;
    try { file = factsOf(lstatSync(p)); } catch (err) { return { ok: false, missing: errCode(err) === 'ENOENT' || errCode(err) === 'ENOTDIR', reason: `${p} cannot be read` }; }
    let dir: FileFacts;
    try { dir = factsOf(statSync(path.dirname(p))); } catch { return { ok: false, missing: false, reason: `the directory of ${p} cannot be read` }; }
    const problem = managedFileProblem(file, dir, ownerUid, p);
    return problem ? { ok: false, missing: false, reason: problem } : { ok: true };
  };

  const replace = (file: string, data: string | Uint8Array): void => {
    const dir = path.dirname(file);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmp = path.join(dir, `.${path.basename(file)}.${process.pid}.${Math.random().toString(36).slice(2)}.tmp`);
    let fd: number | null = null;
    try {
      fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
      const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : Buffer.from(data);
      let written = 0;
      while (written < buf.length) written += writeSync(fd, buf, written, buf.length - written);
      fsyncSync(fd);
      closeSync(fd);
      fd = null;
      renameSync(tmp, file);
    } catch (err) {
      if (fd !== null) { try { closeSync(fd); } catch { /* closed */ } }
      try { unlinkSync(tmp); } catch { /* nothing to remove */ }
      throw err;
    }
  };

  const lock = <T>(file: string, fn: () => T, waitMs: number): T => {
    const lockFile = `${file}.lock`;
    const started = Date.now();
    mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    for (;;) {
      let fd: number;
      try {
        fd = openSync(lockFile, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
      } catch (err) {
        if (errCode(err) !== 'EEXIST') throw err;
        try { if (Date.now() - lstatSync(lockFile).mtimeMs > POSIX_LOCK_STALE_MS) { unlinkSync(lockFile); continue; } } catch { continue; }
        if (Date.now() - started >= waitMs) throw new LockTimeoutError(file);
        pause(5);
        continue;
      }
      try {
        try { writeSync(fd, `${process.pid}\n`); } catch { /* informational */ }
        return fn();
      } finally {
        try { closeSync(fd); } catch { /* closed */ }
        try { unlinkSync(lockFile); } catch { /* removed as stale */ }
      }
    }
  };

  const append = (file: string, line: string): void => {
    const fd = openSync(file, constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | constants.O_NOFOLLOW, 0o600);
    try {
      const s = fstatSync(fd);
      const me = uid();
      if (!s.isFile() || (me !== undefined && s.uid !== me) || writableByOthers(s.mode)) throw new Error(`${file} is not this account's private file`);
      const buf = Buffer.from(line, 'utf8');
      let written = 0;
      while (written < buf.length) written += writeSync(fd, buf, written, buf.length - written);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  };

  const checkFile = (file: string, o: { secret?: boolean } = {}): PrivateFileCheck => {
    let s: Stats;
    try { s = lstatSync(file); } catch (err) { return { ok: false, missing: errCode(err) === 'ENOENT', reason: `${file} cannot be read` }; }
    if (s.isSymbolicLink() || !s.isFile()) return { ok: false, missing: false, reason: `${file} is not a regular file` };
    const r = isPrivate(file, o);
    return r.ok ? { ok: true, size: s.size } : { ok: false, missing: false, reason: r.reason };
  };

  const ensureDir = (dir: string): string | null => {
    try {
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      const s = lstatSync(dir);
      const me = uid();
      if (s.isSymbolicLink() || !s.isDirectory()) return `${dir} is not a directory`;
      if (me !== undefined && s.uid !== me) return `${dir} is owned by another account`;
      if (readableByOthers(s.mode)) chmodSync(dir, 0o700);
      return null;
    } catch {
      return `${dir} cannot be created`;
    }
  };

  const privateFiles = (): PrivateFiles => ({
    path: path.posix,
    checkFile,
    readText(file, o = {}) {
      if (!checkFile(file, o.secret ? { secret: true } : {}).ok) return null;
      let fd: number | null = null;
      try {
        fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW);
        const s = fstatSync(fd);
        const length = Math.min(s.size, o.maxBytes ?? 16 * 1024 * 1024);
        const start = o.fromEnd ? s.size - length : 0;
        const buf = Buffer.alloc(length);
        let read = 0;
        while (read < length) {
          const n = readSync(fd, buf, read, length - read, start + read);
          if (n <= 0) break;
          read += n;
        }
        return buf.subarray(0, read).toString('utf8');
      } catch {
        return null;
      } finally {
        if (fd !== null) { try { closeSync(fd); } catch { /* closed */ } }
      }
    },
    ensureDir,
    checkDir(dir, o = {}) {
      let s: Stats;
      try { s = lstatSync(dir); } catch { return `${dir} cannot be read`; }
      if (s.isSymbolicLink() || !s.isDirectory()) return `${dir} is not a directory`;
      const r = isPrivate(dir, o);
      return r.ok ? null : r.reason;
    },
    atomicReplace(file, data) {
      try { replace(file, data); return true; } catch { return false; }
    },
    withLock(file, fn, waitMs = DEFAULT_LOCK_WAIT_MS) {
      try { return lock(file, fn, waitMs); } catch (e) { if (e instanceof LockTimeoutError) return null; throw e; }
    },
    appendLine(file, line) {
      try { append(file, line); return true; } catch { return false; }
    },
  });

  return {
    os: opts.os,
    currentAccount,
    homeDir,
    machineConfigPath: () => POSIX_MACHINE_CONFIG_PATH,
    stateDir: () => resolveStateDir(homeDir()),
    restrictToCurrentUser(p) {
      const s = lstatSync(p);
      if (s.isSymbolicLink()) throw new Error(`${p} is a symlink; it is not changed`);
      chmodSync(p, s.isDirectory() ? 0o700 : 0o600);
    },
    isAdminOnly,
    isPrivateToCurrentUser: isPrivate,
    resolveProgram(name: string, env: Readonly<Record<string, string | undefined>>, cwd: string, _shell: ProgramShell): string | null {
      // POSIX shells search PATH for a bare name; a name with a slash is a path (relative to the working directory).
      if (name === '') return null;
      const executable = (p: string) => { try { accessSync(p, constants.X_OK); return statSync(p).isFile(); } catch { return false; } };
      if (name.includes('/')) { const p = path.resolve(cwd, name); return executable(p) ? p : null; }
      for (const dir of (env.PATH ?? '').split(':')) {
        if (!dir || !path.isAbsolute(dir)) continue;
        const p = path.join(dir, name);
        if (executable(p)) return p;
      }
      return null;
    },
    fileIdentity(p: string): FileIdentity | null {
      try { const s = statSync(p, { bigint: true }); return { dev: s.dev, ino: s.ino }; } catch { return null; }
    },
    envGet: (env, name) => env[name],
    atomicReplace: replace,
    withFileLock: (file, fn, o = {}) => lock(file, fn, o.waitMs ?? DEFAULT_LOCK_WAIT_MS),
    appendLocked(file, line) {
      lock(file, () => append(file, line), DEFAULT_LOCK_WAIT_MS);
    },
    privateFiles,
  };
}
