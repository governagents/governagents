/**
 * What every config writer does:
 *
 *   - a file lock in `~/.swayantra/locks/<runtime>.lock` (`open(…, 'wx')`),
 *     taken over only when it is older than the stale timeout;
 *   - a backup of every file before its first change, to
 *     `~/.swayantra/backups/<runtime>/<timestamp>-<file>`, with an index
 *     (`index.json` there) recording the original bytes' sha256 (or "absent"),
 *     the post-apply sha256 and what we own in the file;
 *   - an atomic write: a temp file in the same directory, fsync, rename, the
 *     original mode kept;
 *   - Nothing else in the file changes;
 *   - idempotency: a second apply has an empty diff and writes nothing;
 *   - the binary is `realpath(process.execPath)` of the compiled build, made
 *     stable (review fix): a Homebrew keg path becomes Homebrew's
 *     `<prefix>/opt/swayantra/bin/swayantra` link, which `brew upgrade` keeps,
 *     and a binary that runs from an npm package (`npx governagents init`'s cache,
 *     which npm clears) is copied, once checked against the signed manifest the
 *     npm wrapper carries, to the user install path, with that manifest saved
 *     for `doctor` (`stableHookBinary`, `installNpmBinary`);
 *   - run as root (`sudo governagents init`) against a home that is not root's,
 *     every write is refused: a rename would leave the user's settings owned by
 *     root, and the runtime could no longer save them (review fix);
 *   - every hook command carries `--timeout <s>` equal to its entry's timeout
 *     (`renderHookCommand` in `@governagents/connectors`).
 *
 * `createHookWriter` builds a `RuntimeWriter` for any runtime whose
 * `hookInstall` mode is a JSON hook file (Claude Code, Cursor, Copilot CLI)
 * from that data alone; `./claude-code.ts`, `./cursor.ts` and `./copilot.ts`
 * add only their `detect`. Files beside the hook file that are
 * not JSON (Codex's TOML `config.toml` and its rules file) are a writer's
 * `extras` (`WriterExtras`, `./extra-files.ts`), handled inside the same lock,
 * backups and index.
 *
 * The same writer also puts the `governagents mcp` bridge's
 * server entry in the runtime's MCP config file (`mcpBridgeInstall`:
 * `~/.claude.json` and `.mcp.json`, `~/.cursor/mcp.json` and
 * `.cursor/mcp.json`), with the runtime's tool-timeout key where it has one.
 * It owns an entry whose words start with `/usr/bin/env -i <our binary> mcp`
 * or `<our binary> mcp`, or that the index records it writing, and nothing
 * else (`isOwnedMcpBridgeEntry`): a user's own server, whatever its name, is
 * never touched. Lock, backup, atomic write and idempotency are as above,
 * except that a file the data marks `hash-only` (`~/.claude.json`, which
 * holds Claude Code's sign-in session) gets no byte copy: `remove` then takes
 * out our entry and reports a byte-for-byte restore when the result hashes to
 * the original. `WriterEnv.mcpBridge: false` leaves the MCP file alone.
 *
 * Every file-system call of
 * `createHookWriter` goes through `WriterEnv.fs` (`./fs.ts`): the POSIX code by default (`posixWriterFs`,
 * below), and on Windows the `withFileLock` (`LockFileEx`) and `atomicReplace`, with paths compared
 * case-insensitively and the backup index keyed that way. On Windows a hook entry names the resolved real path of
 * `swayantra.exe` in the form each runtime's Windows hook launcher accepts (`WINDOWS_HOOK_LAUNCHERS` in
 * `../platform/windows-table.ts`: Claude Code's exec form, `command` and `args`, and Cursor's quoted command line),
 * with no `/usr/bin/env -i` (Windows has none; docs/dev/windows.md says what that leaves open), and every other key
 * exactly as this writes it. On every OS the JSON helpers keep a file's UTF-8 byte-order mark and CRLF line endings
 * (`parseJsonObject`, `serializeJson`), so a plan's diff is exact and `remove` gives the original bytes back.
 *
 * No network, no database (`pnpm lint:oss`): the writers touch local files.
 */
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { accessSync, chmodSync, closeSync, constants, existsSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, renameSync, statSync, unlinkSync, writeSync } from 'node:fs';
import * as path from 'node:path';
import { CLAIMS_HOOKS, CLAIMS_TIMEOUT_SECONDS, claimsCommand, claimsCommandPrefixes, looksLikeClaimsCommand, belowMinimumVersion, HOOK_TIMEOUT_RANGE, isLegacyHookCommand, isOwnedHookCommand, isOwnedMcpBridgeEntry, mcpCommandLine, mcpEntryWords, ownedCommandPrefixes, renderHookCommand, renderMcpBridgeEntry, type HookFileShape, type HookInstallFile, type HookInstallModeSpec, type HookInstallSpec, type McpBridgeInstallModeSpec, type McpBridgeInstallSpec } from '@governagents/connectors';
import { compileNativeFloor, isNativeFloorRuntime, type NativeFloor } from '@governagents/policy/floors';
import { backupsDir, expandHome, locksDir, resolveInstallFile, runtimeConfigDir, userInstallPath as platformUserInstallPath } from '../platform/index';
import { isCompiledModulePath } from '../platform/compiled';
import { WINDOWS_HOOK_LAUNCHERS, type WindowsHookLauncher } from '../platform/windows-table';
import { isWindowsHookLauncherName, windowsHookLauncherPath } from '../platform/state-dir';
import { isWindowsPath, sameWindowsPath, windowsPathKey } from '../platform/windows-paths';
import { RELEASE_MANIFEST_KEYS } from '../release/keys';
import { checkArtifact, compareVersions, verifyManifest } from '../release/manifest';
import { hashFileSync } from '../release/self-hash';
import { MANIFEST_FILE, SIGNATURE_FILE, installedManifestFiles } from '../release/site';
import type { WriterFs } from './fs';
import { hasRunEnvWords, runEnvWords } from '../hook/run-report';
import type { ApplyResult, DetectedBinary, Detection, ExecFn, PlanContext, PlannedFile, RemoveResult, RuntimeWriter, VerifyCheck, VerifyResult, WriterEnv, WriterMode, WriterPlan, WriterRuntime } from './types';

export type WriterErrorCode = 'locked' | 'conflict' | 'unparsable' | 'unsupported' | 'not-regular' | 'outside-project' | 'no-binary' | 'root';

export class WriterError extends Error {
  constructor(readonly code: WriterErrorCode, message: string) {
    super(message);
    this.name = 'WriterError';
  }
}

const isErrno = (e: unknown, code: string) => typeof e === 'object' && e !== null && (e as { code?: unknown }).code === code;

/* ------------------------------------------------------------------ binary */

/**
 * The binary the hook commands name: `realpath(process.execPath)` when this
 * is the compiled build (`isCompiledModulePath`), null in a source run, where `process.execPath` is Bun itself.
 */
export function installedBinary(): string | null {
  return isCompiledModulePath(import.meta.path) ? realpathSync(process.execPath) : null;
}

/** Where a binary runs from, as the hook entries should name it (`stableHookBinary`). */
export type StableHookBinary =
  /** The path itself (the user install, a managed path, a build copied anywhere else). */
  | { kind: 'as-is'; binary: string }
  /** A Homebrew keg (`<prefix>/Cellar/governagents/<version>/bin/governagents`), named by its `opt` link. */
  | { kind: 'homebrew'; binary: string; keg: string }
  /** A binary inside an npm platform package (`…/node_modules/@<scope>/cli-<target>/bin/governagents`), copied to the user install path at apply. */
  | { kind: 'npm'; binary: string; from: string; target: string; nodeModules: string };

/** The formula and binary are `governagents`; `swayantra` (the product's earlier name) is recognised too. */
const HOMEBREW_KEG = /^(.+)\/Cellar\/(governagents|swayantra)\/[^/]+\/bin\/(governagents|swayantra)$/;
const NPM_PLATFORM_BINARY = /^(.+\/node_modules)\/@[^/]+\/cli-([a-z0-9]+-[a-z0-9]+)\/bin\/(?:governagents|swayantra)$/;

/**
 * The path the hook entries name for a binary that runs from `real` (its realpath).
 * `brew upgrade` removes the versioned keg in its default cleanup, and npm evicts or replaces its
 * `_npx` cache, so naming either would leave every entry pointing at nothing (every call blocked
 * where the entries fail closed, unchecked where they do not). A keg is named by Homebrew's stable
 * `<prefix>/opt/governagents/bin/governagents` link (refused when the keg is not linked); an npm binary by
 * the user install path (absolute: `userInstallPath` in `../platform/index.ts`), which `apply` fills (`installNpmBinary`).
 */
export function stableHookBinary(real: string, opts: { userInstallPath: string; isExecutable?: (p: string) => boolean }): StableHookBinary {
  const keg = HOMEBREW_KEG.exec(real);
  if (keg) {
    const opt = path.join(keg[1]!, 'opt', keg[2]!, 'bin', keg[3]!);
    if (!(opts.isExecutable ?? isExecutable)(opt)) throw new WriterError('no-binary', `${real} is a versioned Homebrew keg, which brew upgrade removes, and Homebrew's stable link ${opt} is missing: run brew link ${keg[2]}, then run governagents init again`);
    return { kind: 'homebrew', binary: opt, keg: real };
  }
  const npm = NPM_PLATFORM_BINARY.exec(real);
  if (npm) return { kind: 'npm', binary: opts.userInstallPath, from: real, target: npm[2]!, nodeModules: npm[1]! };
  return { kind: 'as-is', binary: real };
}

/** Characters cmd.exe or Git Bash would read differently inside a double-quoted path (the Cursor form), and the control characters. */
const WINDOWS_COMMAND_UNSAFE = /["%$`!\r\n\0]/;

/**
 * Why a Windows binary path cannot be named by a hook entry, or null. It must be the absolute real path
 * of `governagents.exe` (or `swayantra.exe`, its earlier name) on a drive (never an npm `.cmd` shim, the npm wrapper or a UNC path, which Git Bash reads with
 * its doubled backslash collapsed). A quoted command line (Cursor's form; any launcher not known to be exec form)
 * also refuses the characters cmd.exe or Git Bash would read inside the quotes; Claude Code's exec form passes the
 * path to no shell, so only a quote or a control character is refused there.
 */
export function windowsHookBinaryProblem(binary: string, launcher?: WindowsHookLauncher): string | null {
  if (!/^[A-Za-z]:\\/.test(binary) || !isWindowsPath(binary)) return `the hook binary must be an absolute path on a drive (C:\\…), not ${JSON.stringify(binary)}`;
  if (!/\.exe$/i.test(binary)) return `the hook binary must be governagents.exe itself, not ${JSON.stringify(binary)} (an npm .cmd or .ps1 shim, or the npm wrapper, is never written)`;
  // In PowerShell's single-quoted string (Copilot CLI's form) everything is literal but the quote, which is
  // doubled; PowerShell also reads the typographic single quotes as quotes (about_Quoting_Rules), so they are refused.
  const unsafe = launcher?.kind === 'exec' ? /["\r\n\0]/ : launcher?.kind === 'powershell' ? /["\u2018-\u201B\r\n\0]/ : WINDOWS_COMMAND_UNSAFE;
  if (unsafe.test(binary)) return `the hook binary path ${JSON.stringify(binary)} holds a character a hook command cannot carry safely on Windows (${launcher?.kind === 'powershell' ? '", a typographic quote' : '", %, $, `, !'} or a line end); install it under a plain path`;
  return null;
}

/** `governagents.exe` inside an npm platform package (`…\node_modules\@<scope>\cli-<target>\bin\governagents.exe`; `swayantra.exe`, the earlier name, too). */
const NPM_PLATFORM_BINARY_WINDOWS = /^(.+[\\/]node_modules)[\\/]@[^\\/]+[\\/]cli-([a-z0-9]+-[a-z0-9]+)[\\/]bin[\\/](?:governagents|swayantra)\.exe$/i;

/**
 * The Windows form of `stableHookBinary`. Homebrew does not exist there. Published the Windows
 * npm package, so a binary inside it (`…\node_modules\@<scope>\cli-windows-x64\bin\governagents.exe`) is named by the
 * user install path (`<LOCALAPPDATA>\Programs\GovernAgents\governagents.exe`, or an existing `Programs\SwaYantra\swayantra.exe`,
 * where the PowerShell installer puts it too),
 * which `apply` fills from the npm package once it matches the wrapper's signed manifest (`WriterEnv.windowsNpmInstall`,
 * `../release/npm-install-windows.ts`). Any other path under a `node_modules` folder (another package, the wrapper, a
 * shim) is refused: npm can clear it.
 */
export function stableHookBinaryWindows(real: string, opts: { userInstallPath: string }): StableHookBinary {
  const npm = NPM_PLATFORM_BINARY_WINDOWS.exec(real);
  if (npm) return { kind: 'npm', binary: opts.userInstallPath, from: real, target: npm[2]!.toLowerCase(), nodeModules: npm[1]! };
  if (/[\\/]node_modules[\\/]/i.test(real)) throw new WriterError('no-binary', `${real} runs from inside an npm package folder, which npm can clear, and is not the governagents.exe of a @<scope>/cli-windows-x64 package; install governagents with the PowerShell installer, then run governagents init`);
  return { kind: 'as-is', binary: real };
}

/** The npm wrapper's package names: `governagents`, and `swayantra`, the product's earlier name. */
export const NPM_WRAPPER_NAMES: readonly string[] = Object.freeze(['governagents', 'swayantra']);

/** The npm wrapper beside a platform package: flat (`npx`, a local install) or the package's own `node_modules` (a global install). */
function npmWrapperDirs(nodeModules: string): string[] {
  const out = NPM_WRAPPER_NAMES.map((name) => path.join(nodeModules, name));
  if (NPM_WRAPPER_NAMES.includes(path.basename(path.dirname(nodeModules)))) out.push(path.dirname(nodeModules));
  return out;
}

export interface NpmBinaryInstall {
  /** The binary in the npm package (what the launcher ran). */
  from: string;
  /** The user install path the entries name. */
  to: string;
  target: string;
  nodeModules: string;
}

/**
 * Copies an npm-installed binary to the user install path, once it matches the signed manifest the npm
 * wrapper carries (`manifest.json` and `.sig`, verified with the compiled-in release keys), and saves
 * that manifest where `install.sh` saves one (`~/.swayantra/release/`), so `doctor` checks the copy.
 * An identical binary already there is kept; a newer verified release there is kept too (no downgrade).
 */
export function installNpmBinary(inst: NpmBinaryInstall, env: Pick<WriterEnv, 'paths' | 'releaseKeys'>): { copied: boolean; version: string } {
  const keys = env.releaseKeys ?? RELEASE_MANIFEST_KEYS;
  let wrapper: { manifest: string; signature: string; dir: string } | null = null;
  for (const dir of npmWrapperDirs(inst.nodeModules)) {
    try { wrapper = { manifest: readFileSync(path.join(dir, MANIFEST_FILE), 'utf8'), signature: readFileSync(path.join(dir, SIGNATURE_FILE), 'utf8'), dir }; break; } catch { /* the next layout */ }
  }
  if (!wrapper) throw new WriterError('no-binary', `${inst.from} runs from an npm package, but no governagents wrapper with a signed manifest was found beside it (${npmWrapperDirs(inst.nodeModules).join(', ')}); install with the install line (docs/oss/quickstart.md), then run governagents init`);
  const v = verifyManifest(wrapper.manifest, wrapper.signature, keys);
  if (!v.ok) throw new WriterError('no-binary', `the npm package's release manifest (${wrapper.dir}) is refused (${v.reason}: ${v.detail}); nothing was copied`);
  const from = hashFileSync(inst.from);
  const a = checkArtifact(v.manifest, inst.target, from);
  if (!a.ok) throw new WriterError('no-binary', `${inst.from} does not match the npm package's signed manifest (${a.reason}: ${a.detail}); nothing was copied`);
  const saved = installedManifestFiles(env.paths.home);
  let current: { sha256: string } | null = null;
  try { current = hashFileSync(inst.to); } catch { current = null; }
  if (current && current.sha256 === from.sha256) {
    if (!existsSync(saved.manifest)) saveManifest(saved, wrapper);
    return { copied: false, version: v.manifest.version };
  }
  if (current) {
    // A newer release already installed there (install.sh, update) stays: init from an older npm package never downgrades it.
    try {
      const have = verifyManifest(readFileSync(saved.manifest, 'utf8'), readFileSync(saved.signature, 'utf8'), keys);
      if (have.ok && compareVersions(have.manifest.version, v.manifest.version) > 0 && checkArtifact(have.manifest, inst.target, current).ok) return { copied: false, version: have.manifest.version };
    } catch { /* no saved manifest: replace it */ }
  }
  mkdirSync(path.dirname(inst.to), { recursive: true, mode: 0o700 });
  atomicWriteFile(inst.to, readFileSync(from.path), { mode: 0o755 });
  const copy = hashFileSync(inst.to);
  if (copy.sha256 !== from.sha256) throw new WriterError('no-binary', `the copy at ${inst.to} does not hash to the npm binary it was copied from`);
  saveManifest(saved, wrapper);
  return { copied: true, version: v.manifest.version };
}

function saveManifest(saved: { manifest: string; signature: string }, wrapper: { manifest: string; signature: string }): void {
  mkdirSync(path.dirname(saved.manifest), { recursive: true, mode: 0o700 });
  atomicWriteFile(saved.manifest, wrapper.manifest, { mode: 0o644 });
  atomicWriteFile(saved.signature, wrapper.signature, { mode: 0o644 });
}

/**
 * Refuse to write as root into a home that is not root's (`sudo governagents init` keeps
 * the user's HOME): the atomic rename would leave the settings file, its backups and the index owned
 * by root, and the runtime, and later runs as the user, could no longer write them.
 */
export function refuseRootIntoUserHome(env: Pick<WriterEnv, 'paths' | 'euid'>): void {
  const euid = env.euid !== undefined ? env.euid : typeof process.geteuid === 'function' ? process.geteuid() : null;
  if (euid !== 0) return;
  let owner: number;
  try { owner = statSync(env.paths.home).uid; } catch { return; }
  if (owner !== 0) throw new WriterError('root', `governagents is running as root, but ${env.paths.home} belongs to uid ${owner}: run it without sudo, or the files it writes there would be owned by root and the runtime could no longer save its settings`);
}

/* ------------------------------------------------------------------ hashing */

/** sha256 hex of the bytes, or `absent` for a file that does not exist. */
export function sha256Of(bytes: Uint8Array | null): string {
  return bytes === null ? 'absent' : createHash('sha256').update(bytes).digest('hex');
}

/* --------------------------------------------------------------------- lock */

export const LOCK_STALE_MS = 60_000;
export const LOCK_WAIT_MS = 5_000;
const LOCK_POLL_MS = 50;

export interface LockOptions {
  staleMs?: number;
  waitMs?: number;
  pollMs?: number;
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/**
 * Runs `fn` holding `<dir>/<name>.lock`. The lock is created with
 * `open(…, 'wx')`; another holder makes this wait up to `waitMs`, then fail
 * with `locked`. A lock older than `staleMs` (a crashed run) is taken over.
 * The lock is removed afterwards only if it is still this run's.
 */
export async function withFileLock<T>(dir: string, name: string, fn: () => T | Promise<T>, opts: LockOptions = {}): Promise<T> {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = path.join(dir, `${name}.lock`);
  const token = `${process.pid} ${randomBytes(8).toString('hex')} ${new Date().toISOString()}\n`;
  const staleMs = opts.staleMs ?? LOCK_STALE_MS;
  const deadline = Date.now() + (opts.waitMs ?? LOCK_WAIT_MS);
  for (;;) {
    try {
      const fd = openSync(file, 'wx', 0o600);
      try { writeSync(fd, token); } finally { closeSync(fd); }
      break;
    } catch (e) {
      if (!isErrno(e, 'EEXIST')) throw e;
    }
    let age = 0;
    let holder = '';
    try {
      age = Date.now() - statSync(file).mtimeMs;
      holder = readFileSync(file, 'utf8').split(' ')[0] ?? '';
    } catch (e) {
      if (isErrno(e, 'ENOENT')) continue; // released between the open and the stat
      throw e;
    }
    if (age > staleMs) {
      try { unlinkSync(file); } catch (e) { if (!isErrno(e, 'ENOENT')) throw e; }
      continue;
    }
    if (Date.now() >= deadline) {
      throw new WriterError('locked', `another governagents (pid ${holder || 'unknown'}) is changing the ${name} config (${file}); try again in a moment, or delete the lock if no swayantra is running`);
    }
    await sleep(opts.pollMs ?? LOCK_POLL_MS);
  }
  try {
    return await fn();
  } finally {
    try { if (readFileSync(file, 'utf8') === token) unlinkSync(file); } catch { /* already gone */ }
  }
}

/* ------------------------------------------------------------ atomic write */

export interface AtomicWriteOptions {
  /** The file mode; default: the existing file's, else 0o644. */
  mode?: number;
  /** Test seam: runs after the temp file is written and fsynced, before the rename. */
  beforeRename?: (file: string, tmp: string) => void;
}

/**
 * Writes `data` to `file` atomically: a temp file in the same directory,
 * written, fsynced and given the mode, then renamed over the target, then the
 * directory fsynced. A failure before the rename leaves the target as it was
 * and removes the temp file.
 */
export function atomicWriteFile(file: string, data: string | Uint8Array, opts: AtomicWriteOptions = {}): void {
  const dir = path.dirname(file);
  mkdirSync(dir, { recursive: true, mode: 0o755 });
  let mode = opts.mode;
  if (mode === undefined) {
    try { mode = statSync(file).mode & 0o7777; } catch (e) { if (!isErrno(e, 'ENOENT')) throw e; mode = 0o644; }
  }
  const tmp = path.join(dir, `.${path.basename(file)}.swayantra-${process.pid}-${randomBytes(6).toString('hex')}.tmp`);
  let renamed = false;
  try {
    const fd = openSync(tmp, 'wx', 0o600);
    try {
      const bytes = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
      let off = 0;
      while (off < bytes.length) off += writeSync(fd, bytes, off, bytes.length - off);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    chmodSync(tmp, mode);
    opts.beforeRename?.(file, tmp);
    renameSync(tmp, file);
    renamed = true;
    try {
      const dfd = openSync(dir, 'r');
      try { fsyncSync(dfd); } finally { closeSync(dfd); }
    } catch { /* not every file system fsyncs a directory */ }
  } finally {
    if (!renamed) try { unlinkSync(tmp); } catch { /* never created */ }
  }
}

/* ------------------------------------------------------------------ backups */

export interface BackupIndexEntry {
  /** The path as the path tables resolve it (a symlink's own path in a user install). */
  path: string;
  runtime: string;
  mode: WriterMode;
  original: {
    /** sha256 of the bytes before our first change, or `absent`. */
    sha256: string;
    /** The backup copy's file name in this directory; null when the file did not exist. */
    backup: string | null;
    fileMode: number | null;
    /** False when the original already held entries of ours (the hand-written form): restoring it would put them back. */
    clean: boolean;
    at: string;
  };
  applied: { sha256: string; at: string };
  owned: {
    commands: string[];
    denyRules: string[];
    floorVersion: string | null;
    /** An MCP file: the bridge entries' command lines we wrote. */
    mcpServers?: string[];
    /** The servers map did not exist before our first write, so `remove` takes it out once it is empty. */
    mcpCreatedMap?: boolean;
    /** A file the writer's extras handle (`toml`: settings keys and the bridge's table; `text`: a whole-file floor), so `remove` hands it to them. */
    format?: 'toml' | 'text';
    /** The settings keys we set, with what was there before (`./extra-files.ts`). */
    settings?: Array<{ key: string; value: string | number | boolean; line: string; original: string | null; originalValue: unknown; createdTable: boolean }>;
  };
}

export interface BackupIndex {
  version: 1;
  entries: Record<string, BackupIndexEntry>;
}

const stamp = (d: Date) => d.toISOString().replace(/[-:]/g, '').replace('.', '');

/**
 * The backup index's entries on Windows, keyed case-insensitively (`windowsPathKey`): every lookup,
 * write and delete by any spelling of a path (`.CLAUDE\\Settings.json`, `c:/users/…`) reaches the one entry NTFS
 * means, and the file keeps the normalised keys. Each entry keeps the spelling it was written with in `path`.
 */
export function caseInsensitiveEntries(raw: Record<string, BackupIndexEntry>): Record<string, BackupIndexEntry> {
  const k = (p: string) => windowsPathKey(p) ?? p;
  const target: Record<string, BackupIndexEntry> = {};
  for (const [key, e] of Object.entries(raw)) target[k(key)] = e;
  return new Proxy(target, {
    get: (t, p) => (typeof p === 'string' ? t[k(p)] : Reflect.get(t, p)),
    set: (t, p, v: BackupIndexEntry) => { if (typeof p === 'string') t[k(p)] = v; else Reflect.set(t, p, v); return true; },
    has: (t, p) => (typeof p === 'string' ? k(p) in t : Reflect.has(t, p)),
    deleteProperty: (t, p) => (typeof p === 'string' ? delete t[k(p)] : Reflect.deleteProperty(t, p)),
    getOwnPropertyDescriptor: (t, p) => Reflect.getOwnPropertyDescriptor(t, typeof p === 'string' ? k(p) : p),
  });
}

/** `~/.swayantra/backups/<runtime>/`: the copies and their index, 0700 / 0600 (Windows: the private DACL). */
export class BackupStore {
  constructor(readonly dir: string, readonly fs: WriterFs = posixWriterFs) {}

  get indexPath(): string {
    return this.fs.path.join(this.dir, 'index.json');
  }

  load(): BackupIndex {
    const bytes = this.fs.readFile(this.indexPath);
    if (bytes === null) return { version: 1, entries: this.fs.os === 'win32' ? caseInsensitiveEntries({}) : {} };
    const v = JSON.parse(bytes.toString('utf8').replace(/^\uFEFF/, '')) as BackupIndex;
    if (v?.version !== 1 || typeof v.entries !== 'object' || v.entries === null) throw new WriterError('unparsable', `${this.indexPath} is not a backup index this version reads`);
    return this.fs.os === 'win32' ? { version: 1, entries: caseInsensitiveEntries(v.entries) } : v;
  }

  save(index: BackupIndex): void {
    this.fs.ensurePrivateDir(this.dir);
    this.fs.atomicWrite(this.indexPath, `${JSON.stringify(index, null, 2)}\n`, { mode: 0o600 });
  }

  /** Copies `bytes` to `<timestamp>-<basename>` (a numeric suffix if that exists); returns the copy's name. */
  saveCopy(file: string, bytes: Uint8Array, at: Date): string {
    this.fs.ensurePrivateDir(this.dir);
    const base = `${stamp(at)}-${this.fs.path.basename(file)}`;
    for (let n = 0; ; n++) {
      const name = n === 0 ? base : `${base}.${n}`;
      if (this.fs.writeNewPrivate(this.fs.path.join(this.dir, name), bytes)) return name;
    }
  }

  readCopy(name: string): Buffer {
    if (name.includes('/') || name.includes('\\') || name.startsWith('.')) throw new WriterError('unparsable', `bad backup name ${name}`);
    const file = this.fs.path.join(this.dir, name);
    const bytes = this.fs.readFile(file);
    if (bytes === null) throw Object.assign(new Error(`ENOENT: no such file, ${file}`), { code: 'ENOENT' });
    return bytes;
  }
}

/* --------------------------------------------------------------------- JSON */

type Json = null | boolean | number | string | Json[] | { [k: string]: Json };
export type JsonObject = { [k: string]: Json };

const isObject = (v: unknown): v is JsonObject => typeof v === 'object' && v !== null && !Array.isArray(v);

/** A file's text as a JSON object, or a `WriterError` naming the file: a writer never overwrites what it cannot read. A UTF-8 byte-order mark is read past. */
export function parseJsonObject(text: string, file: string): JsonObject {
  let v: unknown;
  try { v = JSON.parse(text.replace(/^\uFEFF/, '')); } catch (e) {
    throw new WriterError('unparsable', `${file} is not valid JSON (${(e as Error).message}); fix it or move it aside, then run again`);
  }
  if (!isObject(v)) throw new WriterError('unparsable', `${file} is not a JSON object`);
  return v;
}

/** The indentation a file uses (its first indented line), so a rewrite keeps the look of the file. */
export function jsonIndent(text: string | null): string | number {
  const m = text ? /\n([ \t]+)\S/.exec(text) : null;
  if (!m) return 2;
  return m[1]!.startsWith('\t') ? '\t' : m[1]!.length;
}

/** Whether a text's line breaks are CRLF (its first line break decides). */
export function usesCrlf(text: string | null): boolean {
  if (!text) return false;
  const i = text.indexOf('\n');
  return i > 0 && text[i - 1] === '\r';
}

/**
 * JSON text in the original's indentation, with a final newline unless the original had none. The
 * original's UTF-8 byte-order mark and CRLF line endings are kept (JSON text has no raw line break inside a string,
 * so every `\n` is a line break), and nothing else converts text, so an unchanged file is never rewritten.
 */
export function serializeJson(value: unknown, like: string | null): string {
  let text = JSON.stringify(value, null, jsonIndent(like));
  if (like === null || like.endsWith('\n')) text = `${text}\n`;
  if (usesCrlf(like)) text = text.replace(/\n/g, '\r\n');
  return like !== null && like.startsWith('\uFEFF') ? `\uFEFF${text}` : text;
}

/** Structural equality of JSON values; key order does not matter. */
export function jsonEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a)) return Array.isArray(b) && a.length === b.length && a.every((x, i) => jsonEqual(x, b[i]));
  if (isObject(a) && isObject(b)) {
    const ka = Object.keys(a);
    return ka.length === Object.keys(b).length && ka.every((k) => Object.prototype.hasOwnProperty.call(b, k) && jsonEqual(a[k], b[k]));
  }
  return false;
}

/* ------------------------------------------------------------ hook entries */

/** One entry a writer wants in the file: built from a `HookInstallEvent` (`desiredEntries`). */
export interface DesiredEntry {
  event: string;
  matcher?: string;
  entry: JsonObject;
  command: string;
}

/**
 * A Windows hook command line, `"<binary>" hook <runtime> --timeout <s> …`: the binary double-quoted (a
 * profile path with a space, `C:\\Users\\Jane Doe\\…`, stays one word for cmd.exe and Git Bash), each word after it
 * plain (quoted only if it holds a space or a quote). It is Cursor's `command`, and the line every Windows entry is
 * recorded, owned and compared by (Claude Code's exec form spells it as `command` and `args`, `hookEntryCommand`).
 */
export function windowsHookCommandLine(binary: string, words: readonly string[]): string {
  return [`"${binary}"`, ...words.map((w) => (/[\s"]/.test(w) ? `"${w.replace(/"/g, '\\"')}"` : w))].join(' ');
}

/** A PowerShell single-quoted string: literal, with each `'` doubled (about_Quoting_Rules). */
const psQuote = (s: string) => `'${s.replace(/'/g, "''")}'`;

/**
 * How the bridge below reads its input: as UTF-8, whatever code page the console has. Before 0.5.5 it read with the
 * console's own code page, which garbled every name outside plain English; `windows-hook-migration.ts` replaces it.
 */
export const PS_BRIDGE_INPUT = '$i=[IO.StreamReader]::new([Console]::OpenStandardInput()).ReadToEnd();';
export const PS_BRIDGE_INPUT_BEFORE_0_5_5 = '$i=[Console]::In.ReadToEnd();';

/**
 * Copilot CLI's Windows hook command (`WINDOWS_HOOK_LAUNCHERS['copilot-cli']`, its `powershell` key):
 * a fail-closed .NET Process bridge. Windows PowerShell 5 can consume or drop redirected stdin before a native child
 * under `-Command`, and its object pipeline is not a byte-preserving substitute. The bridge reads the process stdin,
 * writes it to the native launcher's redirected OS pipe, relays stdout/stderr without adding a newline, and exits with
 * the child's code under both `-Command` and `-File`. A missing binary or bridge error is caught and exits 2.
 */
export function windowsPowerShellHookLine(binary: string, words: readonly string[]): string {
  const args = words.map((w) => (/^[A-Za-z0-9._:=+-]+$/.test(w) ? w : `"${w.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/g, '$1$1')}"`)).join(' ');
  return `try { ${PS_BRIDGE_INPUT} $p=[Diagnostics.Process]::new(); $p.StartInfo.FileName=${psQuote(binary)}; $p.StartInfo.Arguments=${psQuote(args)}; $p.StartInfo.UseShellExecute=$false; $p.StartInfo.RedirectStandardInput=$true; $p.StartInfo.RedirectStandardOutput=$true; $p.StartInfo.RedirectStandardError=$true; $null=$p.Start(); $o=$p.StandardOutput.ReadToEndAsync(); $e=$p.StandardError.ReadToEndAsync(); $b=[Text.Encoding]::UTF8.GetBytes($i); $p.StandardInput.BaseStream.Write($b,0,$b.Length); $p.StandardInput.Close(); $p.WaitForExit(); [Console]::Out.Write($o.GetAwaiter().GetResult()); [Console]::Error.Write($e.GetAwaiter().GetResult()); exit $p.ExitCode } catch { exit 2 }`;
}

/**
 * The binary a Windows hook line names, or null when the line is neither form: the `"<binary>" hook …` (Cursor and Codex, and the line Claude Code's exec form is recorded by) and the PowerShell
 * the fail-closed PowerShell Process bridge (Copilot CLI), its doubled quotes read back. The parser
 * also owns the older `$input |` and input-less forms, so an update can replace or remove them.
 */
export function windowsHookLineBinary(command: unknown): string | null {
  if (typeof command !== 'string') return null;
  const q = /^"([^"]+)" hook /.exec(command);
  if (q) return q[1]!;
  const n = /^try \{ \$i=(?:\[Console\]::In|\[IO\.StreamReader\]::new\(\[Console\]::OpenStandardInput\(\)\))\.ReadToEnd\(\); \$p=\[Diagnostics\.Process\]::new\(\); \$p\.StartInfo\.FileName='((?:[^']|'')+)'; \$p\.StartInfo\.Arguments='hook /.exec(command);
  if (n) return n[1]!.replace(/''/g, "'");
  const p = /^try \{ (?:(?:\$input|\[Console\]::In\.ReadToEnd\(\)) \| )?& '((?:[^']|'')+)' hook /.exec(command);
  return p ? p[1]!.replace(/''/g, "'") : null;
}

/** Whether a command line is a Windows hook line (`"<binary>" hook …`, the PowerShell form too) for this binary, as Windows compares paths (any case, either separator). */
export function isWindowsHookLineFor(command: unknown, binary: string): boolean {
  const named = windowsHookLineBinary(command);
  // The binary itself (an entry from before the native launcher), or either launcher name beside it (the binary's own, or the other name's).
  return named !== null && (sameWindowsPath(named, binary) || (isWindowsHookLauncherName(named) && sameWindowsPath(path.win32.dirname(named), path.win32.dirname(binary))));
}

/**
 * A mode's data as this OS's writers spell it. On Windows, a runtime whose hook launcher names its own
 * command key (Copilot CLI's `powershell`, `WINDOWS_HOOK_LAUNCHERS`) writes, reads and owns its entries by that key in
 * place of the POSIX one (`bash`); the runtime is the one the commands name (`spec.command.runtime`), so the VS Code
 * Local harness's reading of the same Copilot user file gets it too. Every other mode, and every other OS, is unchanged.
 */
export function hookSpecForOs<T extends HookInstallModeSpec | undefined>(spec: T, os: string): T {
  if (!spec || os !== 'win32' || spec.command.binary.kind !== 'absolute') return spec;
  const launcher = WINDOWS_HOOK_LAUNCHERS[spec.command.runtime];
  if (launcher?.kind !== 'powershell' || spec.shape.commandKey === launcher.commandKey) return spec;
  return { ...spec, shape: { ...spec.shape, commandKey: launcher.commandKey } } as T;
}

/**
 * The entries for a mode on Windows. 
 */
function desiredEntriesWindows(spec: HookInstallModeSpec, binary: string, launcher: WindowsHookLauncher): DesiredEntry[] {
  const problem = windowsHookBinaryProblem(binary, launcher);
  if (problem) throw new WriterError('no-binary', problem);
  // Never enter the Bun runtime before the native, sterile-environment boundary.
  binary = windowsHookLauncherPath(binary);
  return spec.events.map((e) => {
    if (!Number.isInteger(e.timeoutSeconds) || e.timeoutSeconds < HOOK_TIMEOUT_RANGE.min || e.timeoutSeconds > HOOK_TIMEOUT_RANGE.max) {
      throw new Error(`a hook timeout must be a whole number of seconds from ${HOOK_TIMEOUT_RANGE.min} to ${HOOK_TIMEOUT_RANGE.max}, not ${e.timeoutSeconds}`);
    }
    const words = ['hook', spec.command.runtime, '--timeout', String(e.timeoutSeconds), ...(spec.command.suffix ?? [])];
    const command = launcher.kind === 'powershell' ? windowsPowerShellHookLine(binary, words) : windowsHookCommandLine(binary, words);
    const entry: JsonObject = {};
    if (spec.shape.entryType) entry.type = spec.shape.entryType;
    if (launcher.kind === 'exec') {
      entry[spec.shape.commandKey] = binary;
      entry[launcher.argsKey] = [...words];
    } else entry[launcher.kind === 'powershell' ? launcher.commandKey : spec.shape.commandKey] = command;
    entry[spec.shape.timeoutKey] = e.timeoutSeconds;
    if (spec.shape.grouping === 'flat' && e.matcher !== undefined) entry.matcher = e.matcher;
    for (const [k, v] of Object.entries(e.fields ?? {})) entry[k] = v;
    return { event: e.event, ...(e.matcher !== undefined ? { matcher: e.matcher } : {}), entry, command };
  });
}

/**
 * The entries for a mode, in key order `type`, command, timeout, (flat) matcher, then the event's fields. With
 * `windows`, an absolute-path mode is spelled for that Windows launcher; a per-machine (repo) or fixed form is
 * the same text on every OS.
 */
export function desiredEntries(spec: HookInstallModeSpec, binary: string | undefined, windows?: { launcher: WindowsHookLauncher }, opts: { runInfo?: boolean; checkClaims?: boolean } = {}): DesiredEntry[] {
  if (windows && spec.command.binary.kind === 'absolute') {
    if (!binary) throw new WriterError('no-binary', 'an absolute-path hook command needs the binary path (the real path of governagents.exe)');
    return desiredEntriesWindows(spec, binary, windows.launcher);
  }
  // `--run-info` adds the `--run-env` word to a user install's command only. A
  // repository's committed command runs with every developer's own binary, and an older one denies an option it does
  // not know; on Windows the hook already sees the environment (no `env -i`).
  const runEnv = opts.runInfo && spec.command.binary.kind === 'absolute' ? ` ${runEnvWords().join(' ')}` : '';
  const entries: DesiredEntry[] = spec.events.map((e) => {
    const command = renderHookCommand(spec.command, e.timeoutSeconds, binary) + runEnv;
    const entry: JsonObject = {};
    if (spec.shape.entryType) entry.type = spec.shape.entryType;
    entry[spec.shape.commandKey] = command;
    entry[spec.shape.timeoutKey] = e.timeoutSeconds;
    if (spec.shape.grouping === 'flat' && e.matcher !== undefined) entry.matcher = e.matcher;
    for (const [k, v] of Object.entries(e.fields ?? {})) entry[k] = v;
    return { event: e.event, ...(e.matcher !== undefined ? { matcher: e.matcher } : {}), entry, command };
  });
  const claims = opts.checkClaims ? claimsCommand(spec, binary) : null;
  if (claims) {
    // It decides nothing, so it gets none of the fields that make a failed hook stop the agent.
    const { event } = CLAIMS_HOOKS[spec.command.runtime]!;
    entries.push({ event, entry: { ...(spec.shape.entryType ? { type: spec.shape.entryType } : {}), [spec.shape.commandKey]: claims, [spec.shape.timeoutKey]: CLAIMS_TIMEOUT_SECONDS }, command: claims });
  }
  return entries;
}

export type OwnedTest = (command: unknown) => boolean;

/**
 * The command an entry runs, as one line: its command string, or (an exec-form entry: a `command` and an `args`
 * list) the program and its words as `windowsHookCommandLine` spells them, so an exec-form entry is owned, recorded
 * and found by the same line as any other.
 */
export function hookEntryCommand(entry: unknown, shape: HookFileShape): unknown {
  if (!isObject(entry)) return undefined;
  const c = entry[shape.commandKey];
  const args = entry.args;
  if (typeof c === 'string' && Array.isArray(args) && args.every((a) => typeof a === 'string')) return windowsHookCommandLine(c, args as string[]);
  return c;
}

const commandOf = hookEntryCommand;

/** Removes our entries from one event's list. Returns the new list and the commands taken out. */
function stripOwned(list: Json[], shape: HookFileShape, owned: OwnedTest): { list: Json[]; removed: string[] } {
  const removed: string[] = [];
  const out: Json[] = [];
  for (const item of list) {
    if (shape.grouping === 'flat') {
      if (owned(commandOf(item, shape))) removed.push(String(commandOf(item, shape)));
      else out.push(item);
      continue;
    }
    if (!isObject(item) || !Array.isArray(item.hooks)) { out.push(item); continue; }
    const keep = item.hooks.filter((h) => !owned(commandOf(h, shape)));
    for (const h of item.hooks) if (owned(commandOf(h, shape))) removed.push(String(commandOf(h, shape)));
    if (keep.length === item.hooks.length) out.push(item);
    else if (keep.length > 0) out.push({ ...item, hooks: keep });
    // a group that held only ours goes with them
  }
  return { list: out, removed };
}

/** One event's list with exactly one entry of ours, `d`, kept in place when it already sits right. */
function placeOne(list: Json[], d: DesiredEntry, shape: HookFileShape, owned: OwnedTest): { list: Json[]; replaced: string[] } {
  const replaced: string[] = [];
  const out: Json[] = [];
  let placed = false;
  if (shape.grouping === 'flat') {
    for (const item of list) {
      const cmd = commandOf(item, shape);
      if (!owned(cmd)) { out.push(item); continue; }
      if (cmd !== d.command) replaced.push(String(cmd));
      if (!placed) { out.push(jsonEqual(item, d.entry) ? item : d.entry); placed = true; }
    }
    if (!placed) out.push(d.entry);
    return { list: out, replaced };
  }
  const want: JsonObject = d.matcher !== undefined ? { matcher: d.matcher, hooks: [d.entry] } : { hooks: [d.entry] };
  for (const item of list) {
    if (!isObject(item) || !Array.isArray(item.hooks)) { out.push(item); continue; }
    const mine = item.hooks.filter((h) => owned(commandOf(h, shape)));
    if (mine.length === 0) { out.push(item); continue; }
    for (const h of mine) if (commandOf(h, shape) !== d.command) replaced.push(String(commandOf(h, shape)));
    const onlyOurs = mine.length === item.hooks.length && Object.keys(item).every((k) => k === 'matcher' || k === 'hooks');
    const sameMatcher = d.matcher === undefined ? !('matcher' in item) : item.matcher === d.matcher;
    if (!placed && onlyOurs && sameMatcher) { out.push(jsonEqual(item, want) ? item : want); placed = true; continue; }
    const rest = item.hooks.filter((h) => !owned(commandOf(h, shape)));
    if (rest.length > 0) out.push({ ...item, hooks: rest });
  }
  if (!placed) out.push(want);
  return { list: out, replaced };
}

/**
 * The document with exactly our desired entries: each event's entry of ours
 * replaced in place (or appended), extra copies and entries of ours on events
 * we no longer write taken out. A user's own entries, other keys and other
 * events are kept as they were.
 */
export function mergeHookEntries(doc: JsonObject, shape: HookFileShape, desired: readonly DesiredEntry[], owned: OwnedTest): { doc: JsonObject; replaced: string[] } {
  let next = structuredClone(doc);
  if (shape.version !== undefined) {
    if (next.version === undefined) next = { version: shape.version, ...next };
    else if (next.version !== shape.version) throw new WriterError('unsupported', `the file has version ${JSON.stringify(next.version)}; this writer knows version ${shape.version} only`);
  }
  const hooks = next.hooks === undefined ? {} : next.hooks;
  if (!isObject(hooks)) throw new WriterError('unparsable', '"hooks" is not an object');
  const replaced: string[] = [];
  const wanted = new Set(desired.map((d) => d.event));
  for (const d of desired) {
    const list = hooks[d.event] ?? [];
    if (!Array.isArray(list)) throw new WriterError('unparsable', `"hooks.${d.event}" is not a list`);
    const r = placeOne(list, d, shape, owned);
    hooks[d.event] = r.list;
    replaced.push(...r.replaced);
  }
  for (const [event, list] of Object.entries(hooks)) {
    if (wanted.has(event) || !Array.isArray(list)) continue;
    const r = stripOwned(list, shape, owned);
    if (r.removed.length === 0) continue;
    replaced.push(...r.removed);
    if (r.list.length > 0) hooks[event] = r.list;
    else delete hooks[event];
  }
  next.hooks = hooks;
  return { doc: next, replaced: [...new Set(replaced)] };
}

/** The document without our entries. Lists and the `hooks` object we empty are taken out; nothing else changes. */
export function removeHookEntries(doc: JsonObject, shape: HookFileShape, owned: OwnedTest): { doc: JsonObject; removed: string[] } {
  const next = structuredClone(doc);
  if (!isObject(next.hooks)) return { doc: next, removed: [] };
  const removed: string[] = [];
  for (const [event, list] of Object.entries(next.hooks)) {
    if (!Array.isArray(list)) continue;
    const r = stripOwned(list, shape, owned);
    if (r.removed.length === 0) continue;
    removed.push(...r.removed);
    if (r.list.length > 0) next.hooks[event] = r.list;
    else delete next.hooks[event];
  }
  if (removed.length > 0 && Object.keys(next.hooks).length === 0) delete next.hooks;
  return { doc: next, removed };
}

/** Every command of ours in the document, per event. */
export function ownedCommandsByEvent(doc: JsonObject, shape: HookFileShape, owned: OwnedTest): Map<string, string[]> {
  const out = new Map<string, string[]>();
  if (!isObject(doc.hooks)) return out;
  for (const [event, list] of Object.entries(doc.hooks)) {
    if (!Array.isArray(list)) continue;
    const found: string[] = [];
    for (const item of list) {
      if (shape.grouping === 'flat') { if (owned(commandOf(item, shape))) found.push(String(commandOf(item, shape))); continue; }
      if (isObject(item) && Array.isArray(item.hooks)) for (const h of item.hooks) if (owned(commandOf(h, shape))) found.push(String(commandOf(h, shape)));
    }
    if (found.length) out.set(event, found);
  }
  return out;
}

/* -------------------------------------------------------------- deny rules */

function listAt(doc: JsonObject, key: string, create: boolean): Json[] | null {
  const parts = key.split('.');
  let at: JsonObject = doc;
  for (const p of parts.slice(0, -1)) {
    const v = at[p];
    if (v === undefined) { if (!create) return null; at[p] = {}; }
    else if (!isObject(v)) throw new WriterError('unparsable', `"${key}": "${p}" is not an object`);
    at = at[p] as JsonObject;
  }
  const last = parts.at(-1)!;
  const list = at[last];
  if (list === undefined) { if (!create) return null; at[last] = []; return at[last] as Json[]; }
  if (!Array.isArray(list) || list.some((r) => typeof r !== 'string')) throw new WriterError('unparsable', `"${key}" is not a list of strings`);
  return list;
}

/**
 * The document with the floor rules in `key`: ours from before that the floor
 * no longer has are dropped, missing ones appended. A rule the user already
 * had stays theirs (never recorded as ours, so `remove` keeps it).
 */
export function mergeDenyRules(doc: JsonObject, key: string, rules: readonly string[], previouslyOwned: readonly string[]): { doc: JsonObject; owned: string[]; added: string[]; dropped: string[] } {
  const next = structuredClone(doc);
  const list = listAt(next, key, true)!;
  const prev = new Set(previouslyOwned);
  const want = new Set(rules);
  const dropped = list.filter((r) => prev.has(r as string) && !want.has(r as string)) as string[];
  const kept = list.filter((r) => !(prev.has(r as string) && !want.has(r as string)));
  list.splice(0, list.length, ...kept);
  const owned: string[] = [];
  const added: string[] = [];
  for (const r of rules) {
    if (list.includes(r)) { if (prev.has(r)) owned.push(r); continue; }
    list.push(r);
    owned.push(r);
    added.push(r);
  }
  return { doc: next, owned, added, dropped };
}

/** The document without the rules we recorded adding. */
export function removeDenyRules(doc: JsonObject, key: string, owned: readonly string[]): { doc: JsonObject; removed: string[] } {
  const next = structuredClone(doc);
  const list = listAt(next, key, false);
  if (!list) return { doc: next, removed: [] };
  const mine = new Set(owned);
  const removed = list.filter((r) => mine.has(r as string)) as string[];
  if (removed.length) list.splice(0, list.length, ...list.filter((r) => !mine.has(r as string)));
  return { doc: next, removed };
}

/** The rules of `key` in the document (empty when absent). */
export function denyRulesIn(doc: JsonObject, key: string): string[] {
  return (listAt(structuredClone(doc), key, false) ?? []) as string[];
}

/* -------------------------------------------------------------- MCP entries */

/** The servers map of an MCP config document, undefined when absent; a `WriterError` when it is not an object. */
function serversMap(doc: JsonObject, key: string): JsonObject | undefined {
  const v = doc[key];
  if (v === undefined) return undefined;
  if (!isObject(v)) throw new WriterError('unparsable', `"${key}" is not an object`);
  return v;
}

export type OwnedMcpTest = (entry: unknown) => boolean;

const hasKey = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);

/** An entry's command line, for messages and the record (its name when it has no command). */
const entryLine = (entry: unknown, name: string) => { const w = mcpEntryWords(entry); return w ? mcpCommandLine(w) : name; };

/** The names of our entries in the servers map, in key order. */
export function ownedMcpServerNames(doc: JsonObject, key: string, owned: OwnedMcpTest): string[] {
  const map = serversMap(doc, key);
  return map ? Object.keys(map).filter((k) => owned(map[k])) : [];
}

/**
 * The document with exactly one entry of ours, `desired`: an entry of ours
 * is replaced in place (its position kept), extra entries of ours are taken
 * out, and otherwise it goes under the first of `names` that is free. A
 * user's own entry, whatever its name, is never touched; `conflict` when
 * every name is taken by one.
 */
export function mergeMcpServer(doc: JsonObject, key: string, names: readonly string[], desired: JsonObject, owned: OwnedMcpTest): { doc: JsonObject; name: string; replaced: string[]; createdMap: boolean } {
  const next = structuredClone(doc);
  const existing = serversMap(next, key);
  const createdMap = existing === undefined;
  const map: JsonObject = existing ?? {};
  const mine = Object.keys(map).filter((k) => owned(map[k]));
  const name = mine.find((k) => names.includes(k)) ?? mine[0] ?? names.find((n) => !hasKey(map, n));
  if (name === undefined) throw new WriterError('conflict', `"${key}" already has servers named ${names.map((n) => JSON.stringify(n)).join(' and ')} that are not Govern Agents'; rename one of them and run again`);
  const replaced: string[] = [];
  for (const k of mine) {
    if (k !== name) { replaced.push(entryLine(map[k], k)); delete map[k]; continue; }
    if (!jsonEqual(map[k], desired)) { replaced.push(entryLine(map[k], k)); map[k] = desired; }
  }
  if (!hasKey(map, name)) map[name] = desired;
  if (createdMap) next[key] = map;
  return { doc: next, name, replaced: [...new Set(replaced)], createdMap };
}

/** The document without our entries; the servers map goes too when we created it and it is now empty. */
export function removeMcpServers(doc: JsonObject, key: string, owned: OwnedMcpTest, createdMap: boolean): { doc: JsonObject; removed: string[] } {
  const next = structuredClone(doc);
  const map = serversMap(next, key);
  if (!map) return { doc: next, removed: [] };
  const removed: string[] = [];
  for (const k of Object.keys(map)) if (owned(map[k])) { removed.push(entryLine(map[k], k)); delete map[k]; }
  if (removed.length > 0 && createdMap && Object.keys(map).length === 0) delete next[key];
  return { doc: next, removed };
}

/* --------------------------------------------------------------------- diff */

const splitLines = (t: string): string[] => {
  // A CRLF file's lines are shown without the carriage return (both sides keep the file's own line endings).
  const lines = t.split('\n').map((l) => (l.endsWith('\r') ? l.slice(0, -1) : l));
  if (lines.at(-1) === '') lines.pop();
  return lines;
};

/** A unified diff (3 lines of context) of two texts; empty when they are equal. `before` null is a new file. */
export function unifiedDiff(before: string | null, after: string, label: string, context = 3): string {
  if (before === after) return '';
  const a = before === null ? [] : splitLines(before);
  const b = splitLines(after);
  const ops: Array<[' ' | '-' | '+', string]> = [];
  if (a.length * b.length > 4_000_000) {
    for (const l of a) ops.push(['-', l]);
    for (const l of b) ops.push(['+', l]);
  } else {
    const w = b.length + 1;
    const lcs = new Uint32Array((a.length + 1) * w);
    for (let i = a.length - 1; i >= 0; i--) for (let j = b.length - 1; j >= 0; j--) lcs[i * w + j] = a[i] === b[j] ? lcs[(i + 1) * w + j + 1]! + 1 : Math.max(lcs[(i + 1) * w + j]!, lcs[i * w + j + 1]!);
    let i = 0;
    let j = 0;
    while (i < a.length || j < b.length) {
      if (i < a.length && j < b.length && a[i] === b[j]) { ops.push([' ', a[i]!]); i++; j++; }
      else if (i < a.length && (j >= b.length || lcs[(i + 1) * w + j]! >= lcs[i * w + j + 1]!)) { ops.push(['-', a[i]!]); i++; }
      else { ops.push(['+', b[j]!]); j++; }
    }
  }
  const out = [`--- ${before === null ? '/dev/null' : label}`, `+++ ${label}`];
  let k = 0;
  while (k < ops.length) {
    while (k < ops.length && ops[k]![0] === ' ') k++;
    if (k >= ops.length) break;
    const start = Math.max(0, k - context);
    let end = k;
    // One hunk while the changes are at most 2×context unchanged lines apart.
    for (;;) {
      while (end < ops.length && ops[end]![0] !== ' ') end++;
      let next = end;
      while (next < ops.length && ops[next]![0] === ' ') next++;
      if (next < ops.length && next - end <= 2 * context) { end = next; continue; }
      end = Math.min(ops.length, end + context);
      break;
    }
    let aStart = 1;
    let bStart = 1;
    for (let x = 0; x < start; x++) { if (ops[x]![0] !== '+') aStart++; if (ops[x]![0] !== '-') bStart++; }
    const hunk = ops.slice(start, end);
    const aLen = hunk.filter((o) => o[0] !== '+').length;
    const bLen = hunk.filter((o) => o[0] !== '-').length;
    out.push(`@@ -${aLen === 0 ? aStart - 1 : aStart},${aLen} +${bLen === 0 ? bStart - 1 : bStart},${bLen} @@`);
    for (const [op, line] of hunk) out.push(`${op}${line}`);
    k = end;
  }
  return `${out.join('\n')}\n`;
}

/* --------------------------------------------------------------- detection */

/** Runs a program without a shell, with a deadline, and returns what it printed. */
export const defaultExec: ExecFn = (file, args, opts) => {
  const r = spawnSync(file, [...args], { encoding: 'utf8', timeout: opts.timeoutMs, env: opts.env as NodeJS.ProcessEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
};

const isExecutable = (p: string) => {
  try {
    if (!statSync(p).isFile()) return false;
    accessSync(p, constants.X_OK);
    return true;
  } catch {
    return false;
  }
};

/** The first executable called `name` on PATH, then in `extraDirs`. */
export function findExecutable(name: string, pathVar: string | undefined, extraDirs: readonly string[]): string | null {
  const dirs = [...(pathVar ?? '').split(path.delimiter).filter((d) => d && path.isAbsolute(d)), ...extraDirs];
  for (const d of dirs) {
    const p = path.join(d, name);
    if (isExecutable(p)) return p;
  }
  return null;
}

/** The file-system calls, as `WriterFs` (`./fs.ts`): the default on macOS and Linux. */
export const posixWriterFs: WriterFs = {
  os: 'posix',
  path: path.posix,
  lstat(p) {
    try { const st = lstatSync(p); return { kind: st.isSymbolicLink() ? 'link' : st.isFile() ? 'file' : st.isDirectory() ? 'dir' : 'other', mode: st.mode & 0o7777, uid: st.uid }; } catch (e) { if (isErrno(e, 'ENOENT')) return null; throw e; }
  },
  stat(p) {
    try { const st = statSync(p); return { kind: st.isFile() ? 'file' : st.isDirectory() ? 'dir' : 'other', mode: st.mode & 0o7777, uid: st.uid }; } catch (e) { if (isErrno(e, 'ENOENT')) return null; throw e; }
  },
  realpath: (p) => realpathSync(p),
  readFile(p) {
    try { return readFileSync(p); } catch (e) { if (isErrno(e, 'ENOENT')) return null; throw e; }
  },
  exists: (p) => existsSync(p),
  isExecutable: (p) => isExecutable(p),
  findExecutable: (name, env, extraDirs) => findExecutable(name, env.PATH, extraDirs),
  atomicWrite: (file, data, opts = {}) => atomicWriteFile(file, data, opts),
  writeNewPrivate(file, bytes) {
    let fd: number;
    try { fd = openSync(file, 'wx', 0o600); } catch (e) { if (isErrno(e, 'EEXIST')) return false; throw e; }
    try {
      let off = 0;
      while (off < bytes.length) off += writeSync(fd, bytes, off, bytes.length - off);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    return true;
  },
  ensurePrivateDir: (dir) => { mkdirSync(dir, { recursive: true, mode: 0o700 }); },
  unlink: (p) => unlinkSync(p),
  lock: (dir, name, fn, opts) => withFileLock(dir, name, fn, opts),
  key: (p) => p,
  same: (a, b) => a === b,
  isUnder: (child, parent) => child === parent || child.startsWith(`${parent}${path.sep}`),
};

/** The first dotted version number in `--version`'s output (`2.1.299 (Claude Code)`, `2026.10.14-0f9edde`). */
export function parseVersion(text: string): string | null {
  return /\d+(?:\.\d+)+(?:-[0-9A-Za-z]+)?/.exec(text)?.[0] ?? null;
}

/** Runs `<file> <args>` with only PATH and HOME, five seconds at most; null when it fails or prints nothing. */
export function readVersion(exec: ExecFn, file: string, args: readonly string[], env: { PATH?: string; HOME: string }): { raw: string | null; version: string | null } {
  try {
    const r = exec(file, args, { timeoutMs: 5_000, env: { PATH: env.PATH, HOME: env.HOME } });
    const raw = (r.stdout || r.stderr).split('\n').map((l) => l.trim()).find((l) => l.length > 0) ?? null;
    return r.status === 0 && raw ? { raw, version: parseVersion(raw) } : { raw, version: null };
  } catch {
    return { raw: null, version: null };
  }
}

/**
 * Whether a runtime is installed, from the path table's `runtimes` entry: its
 * binaries on PATH or in the table's search directories (with the version
 * each prints), its app bundles and its config directories. Versions below
 * the mode's `minimumVersion` are flagged.
 */
export function detectRuntime(runtime: WriterRuntime, label: string, env: WriterEnv, spec: HookInstallModeSpec): Detection {
  const loc = env.platform.runtimes[runtime];
  if (!loc) throw new WriterError('unsupported', `no ${env.platform.os} detection table for ${runtime}`);
  // The file-system calls through `env.fs` (Windows: `PATHEXT`, `;`-separated `PATH`, any case).
  const fs = env.fs ?? posixWriterFs;
  const exec = env.exec ?? fs.exec ?? defaultExec;
  const pathVar = fs.os === 'win32' ? Object.entries(env.paths.env).find(([k]) => k.toUpperCase() === 'PATH')?.[1] : env.paths.env.PATH;
  const extra = loc.searchDirs.map((d) => expandHome(d, env.paths));
  const binaries: DetectedBinary[] = [];
  for (const name of loc.binaries) {
    const p = fs.findExecutable(name, env.paths.env, extra);
    if (p) binaries.push({ name, path: p, ...readVersion(exec, p, loc.versionArgs, { PATH: pathVar, HOME: env.paths.home }) });
  }
  const apps = loc.apps.map((a) => expandHome(a, env.paths)).filter((a) => fs.exists(a));
  const configDirs = loc.configDirs.map((d) => { const p = runtimeConfigDir(d, env.paths); return { path: p, exists: fs.exists(p) }; });
  const installed = binaries.length > 0 || apps.length > 0 || configDirs.some((d) => d.exists);
  const version = binaries.find((b) => b.version)?.version ?? null;
  const below = belowMinimumVersion(spec, version);
  const warnings: string[] = [];
  // Entries with no fail-closed key (Codex, Copilot CLI) make no claim either way.
  const carriesFailClosed = spec.events.some((e) => e.fields !== undefined && ('onFailure' in e.fields || 'failClosed' in e.fields));
  let failClosedSupported: boolean | null = below === null || !carriesFailClosed ? null : !below;
  if (!installed) failClosedSupported = null;
  else if (spec.minimumVersion && below === null) warnings.push(`could not read the ${label} version${binaries[0] ? ` from ${binaries[0].path}` : ''}, so whether it honours the fail-closed setting (${spec.minimumVersion.version}+) is unknown`);
  else if (below) warnings.push(`${label} ${version} is older than ${spec.minimumVersion!.version}: ${spec.minimumVersion!.why}. Update ${label}.`);
  return { runtime, installed, binaries, apps, configDirs, version, failClosedSupported, warnings };
}

/* ---------------------------------------------------------- generic writer */

export interface HookWriterDefinition {
  runtime: WriterRuntime;
  /** The connector's `hookInstall` (`connector(<runtime>).hookInstall`). */
  install: HookInstallSpec | undefined;
  /** The connector's `mcpBridgeInstall` (`connector(<runtime>).mcpBridgeInstall`); absent writes no MCP entry. */
  mcpBridge?: McpBridgeInstallSpec | undefined;
  /** The files beside the hook file this writer handles itself (Codex: `config.toml` and the rules file). */
  extras?: WriterExtras;
  /**
   * A hook source outside the hook file that already registers this mode's entries (the Govern Agents
   * Claude Code plugin, `../claude-code-plugin/detect.ts`). When it answers, `plan` writes no hook entries of its own and
   * takes out any of ours already there, so a call is not decided twice; the native floor and the MCP bridge are
   * written as always. `verify` is unchanged: it checks the hook file (doctor checks the plugin itself).
   */
  externalHooks?: (env: WriterEnv) => ExternalHookSource | null;
  detect(env: WriterEnv, spec: HookInstallModeSpec): Promise<Detection>;
}

/** What registers the hooks instead of the hook file, for `plan`'s notes. */
export interface ExternalHookSource {
  /** `the Govern Agents Claude Code plugin (governagents@governagents)`. */
  label: string;
  /** Where its hooks are (the plugin's `hooks/hooks.json`). */
  path: string;
  /** What the user should know, shown with the diff. */
  notes: string[];
}

/** What the generic writer gives a writer's extras: the mode's data, the binary, the index and its own file reader. */
export interface ExtraContext {
  runtime: WriterRuntime;
  mode: WriterMode;
  env: WriterEnv;
  spec: HookInstallModeSpec;
  /** The absolute binary for an `absolute` form; undefined for the per-machine form, or in `remove` when none is known. */
  binary: string | undefined;
  index: BackupIndex;
  /** The file as the writer reads it (a user install follows a symlink; a repo install refuses one and anything outside the project). */
  read(file: string): { target: string; text: string | null };
  resolve(file: HookInstallFile): string;
}

/** What `remove` does with an extras file that was edited since apply, or whose original already held something of ours. */
export type ExtraStrip = { kind: 'write'; text: string } | { kind: 'delete' } | { kind: 'restore' } | { kind: 'untouched' } | { kind: 'skip'; reason: string };

/**
 * Files a writer handles beside its JSON hook file, inside the generic writer's lock, backups
 * and index: `plan` returns them as planned files (with `extra` set), `apply` writes them like any
 * other, `remove` restores an unedited one byte for byte and otherwise asks `strip`, and `verify`
 * adds their checks.
 */
export interface WriterExtras {
  /** The mode's `settings` keys are written here (the generic writer refuses them otherwise). */
  writesSettings: boolean;
  /** The files the extras may hold something of ours in, for this mode. */
  files(x: ExtraContext): string[];
  plan(x: ExtraContext): Promise<{ files: PlannedFile[]; notes: string[]; userSteps: string[]; floor: WriterPlan['floor'] }>;
  strip(x: ExtraContext, file: string, text: string, entry: BackupIndexEntry | undefined): ExtraStrip;
  verify(x: ExtraContext): Promise<VerifyCheck[]>;
}

interface Current {
  /** The path written to: the file itself, or a user install's symlink target. */
  target: string;
  bytes: Buffer | null;
  text: string | null;
  fileMode: number | null;
}

const HOME_PATH_UNSAFE = /[*?[\]{}()\s]/;

/**
 * A command that runs some Govern Agents hook (`…/governagents hook …`, or the `governagents-hook` alias; `swayantra`,
 * the earlier name, under both forms too), ours or not: `verify` reports the ones that are not.
 */
export function looksLikeOurHook(command: string): boolean {
  const windows = windowsHookLineBinary(command);
  if (windows !== null && /(?:^|[\\/])(?:governagents|swayantra)(?:-hook)?\.exe$/i.test(windows)) return true;
  // `governagents.exe`, in any case, after a `\\` as well as a `/` (`"C:\\…\\governagents.exe" hook cursor`).
  return /(^|[\s/\\'"])(?:governagents|swayantra)(?:\.exe)?['"]? hook /i.test(command) || /(^|[\s/'"])(?:governagents|swayantra)-hook['"]?(\s|$)/.test(command) || /(^|[\s/\\'"])(?:governagents|swayantra)-hook\.exe['"]?(\s|$)/i.test(command);
}

/** A Claude Code or Cursor style writer, driven by its `hookInstall` mode alone. */
export function createHookWriter(def: HookWriterDefinition, env: WriterEnv): RuntimeWriter {
  const mode = env.mode;
  const now = () => env.now?.() ?? new Date();
  // Every file-system call goes through `fs` (Windows: the lock and atomic replace, case-insensitive paths).
  const fs = env.fs ?? posixWriterFs;
  const P = fs.path;
  const windows = fs.os === 'win32';
  const launcher = windows ? WINDOWS_HOOK_LAUNCHERS[def.runtime] : undefined;
  const spec = (): HookInstallModeSpec => {
    const s = def.install?.[mode];
    if (!s) throw new WriterError('unsupported', `${def.runtime} has no ${mode} install`);
    if (s.file.format !== 'json' || (s.nativeFloor && s.nativeFloor.file.format !== 'json')) throw new WriterError('unsupported', `${def.runtime} ${mode}: only JSON files are written here`);
    // Settings keys (Codex `features.hooks = true` in config.toml) are the extras' (`./extra-files.ts`).
    if (s.settings.length > 0 && !def.extras?.writesSettings) throw new WriterError('unsupported', `${def.runtime} ${mode}: this writer has no extras for its settings keys`);
    // On Windows, an absolute-path entry is spelled for the runtime's Windows hook launcher; none recorded, none written.
    if (windows && s.command.binary.kind === 'absolute' && !launcher) throw new WriterError('unsupported', `${def.runtime} ${mode}: no Windows hook launcher is recorded for it yet (WINDOWS_HOOK_LAUNCHERS, packages/cli/src/platform/windows-table.ts)`);
    if (mode === 'repo') {
      if (!env.paths.projectDir || !P.isAbsolute(env.paths.projectDir)) throw new WriterError('unsupported', 'a repo install needs the project root (an absolute path)');
      // In the home directory the project files are the user's own settings; the per-machine form does not belong there.
      if (fs.same(fs.realpath(env.paths.projectDir), fs.realpath(env.paths.home))) throw new WriterError('unsupported', 'the project root is the home directory: run the repo install inside the repository');
    }
    // On Windows, Copilot CLI's entries carry `powershell` in place of `bash` (`hookSpecForOs`).
    return hookSpecForOs(s, windows ? 'win32' : 'posix');
  };
  const store = () => new BackupStore(P.join(backupsDir(env.platform, env.paths), def.runtime), fs);
  const lock = <T>(fn: () => T | Promise<T>) => fs.lock(locksDir(env.platform, env.paths), def.runtime, fn, env.lock);
  /** The lock every write takes, after the root check (before the lock, whose directory root would otherwise create). */
  const writeLock = <T>(fn: () => T | Promise<T>): Promise<T> => {
    try { refuseRootIntoUserHome(env); } catch (e) { return Promise.reject(e); }
    return lock(fn);
  };
  const resolve = (f: HookInstallModeSpec['file']) => resolveInstallFile(env.platform, f, env.paths);

  /** The mode's MCP bridge entry data, or null when the runtime has none for this mode. */
  const mcpSpec = (): McpBridgeInstallModeSpec | null => {
    const m = def.mcpBridge?.[mode];
    if (!m) return null;
    if (m.file.format !== 'json') throw new WriterError('unsupported', `${def.runtime} ${mode}: the MCP config is ${m.file.format}; another writer handles that format`);
    return m;
  };
  // The `governagents mcp` bridge entry is not written on Windows yet: the bridge command does not load the Windows
  // platform layer, so it would answer every request with a refusal. `remove` still takes one out.
  const mcpEnabled = windows ? false : env.mcpBridge !== false;
  /** Ours in an MCP file: this binary's bridge entries (the per-machine spelling in repo mode), and the ones the index records us writing. */
  const ownedMcp = (m: McpBridgeInstallModeSpec, binary: string | undefined, known: readonly string[]): OwnedMcpTest => {
    const set = new Set(known);
    return (e) => isOwnedMcpBridgeEntry(e, m, m.binary.kind === 'absolute' ? binary : undefined, set);
  };

  /**
   * The binary this run is, made stable (`stableHookBinary`): an explicit `binary` is taken as given; the running
   * one (`env.execPath`, else `realpath(process.execPath)` of a compiled build) is mapped off a Homebrew keg or an
   * npm package. Null in a source run with no binary given.
   */
  const running = (ctx: PlanContext = {}): StableHookBinary | null => {
    const given = ctx.binary ?? env.binary;
    if (given) return { kind: 'as-is', binary: given };
    const real = env.execPath ?? installedBinary();
    if (!real) return null;
    return windows ? stableHookBinaryWindows(real, { userInstallPath: platformUserInstallPath(env.platform, env.paths) }) : stableHookBinary(real, { userInstallPath: platformUserInstallPath(env.platform, env.paths) });
  };

  /** The absolute binary for an `absolute` form; undefined for the per-machine form. */
  const binaryFor = (s: HookInstallModeSpec, ctx: PlanContext = {}): string | undefined => {
    if (s.command.binary.kind !== 'absolute') return undefined;
    const b = running(ctx)?.binary;
    if (!b) throw new WriterError('no-binary', 'run this from the installed governagents binary (a source run cannot name one; pass the binary path)');
    if (!P.isAbsolute(b)) throw new WriterError('no-binary', `the binary must be an absolute path, not ${b}`);
    // The real path of swayantra.exe itself, in a form the launcher can carry.
    if (windows) { const problem = windowsHookBinaryProblem(b, launcher); if (problem) throw new WriterError('no-binary', problem); }
    return b;
  };

  const insideProject = (target: string) => {
    const root = fs.realpath(env.paths.projectDir!);
    let p = P.dirname(target);
    while (!fs.exists(p) && P.dirname(p) !== p) p = P.dirname(p);
    const real = fs.realpath(p);
    if (!fs.isUnder(real, root)) throw new WriterError('outside-project', `${target} resolves outside the project (${real}); a repo install writes only inside ${root}`);
  };

  const read = (file: string): Current => {
    let target = file;
    const st = fs.lstat(file);
    if (st) {
      if (st.kind === 'link') {
        if (mode === 'repo') throw new WriterError('not-regular', `${file} is a symbolic link; a repo install never writes through one`);
        // A user install follows a dotfiles link and writes its target, so the link stays.
        try { target = fs.realpath(file); } catch { throw new WriterError('not-regular', `${file} is a symbolic link to nothing`); }
        if (fs.stat(target)?.kind !== 'file') throw new WriterError('not-regular', `${file} links to something that is not a regular file`);
      } else if (st.kind !== 'file') throw new WriterError('not-regular', `${file} is not a regular file`);
    }
    if (mode === 'repo') insideProject(target);
    // The bytes as they are: a byte-order mark and CRLF line endings stay.
    const bytes = fs.readFile(target);
    if (bytes === null) return { target, bytes: null, text: null, fileMode: null };
    return { target, bytes, text: bytes.toString('utf8'), fileMode: fs.stat(target)?.mode ?? null };
  };

  const compileFloor = (s: HookInstallModeSpec): { floor: NativeFloor; notes: string[] } | null => {
    const nf = s.nativeFloor;
    if (!nf) return null;
    if (!isNativeFloorRuntime(nf.compiler)) throw new WriterError('unsupported', `no native floor compiler for ${nf.compiler}`);
    const notes: string[] = [];
    let homeDir: string | undefined;
    if (nf.homeRules === 'absolute') {
      const home = env.paths.home.replace(/\/+$/, '');
      // The floor compilers write POSIX paths only, and the runtimes document no Windows path form for their rules.
      if (windows) notes.push(`the ${nf.compiler} rule syntax has no documented Windows path form, so the home-directory floor rules are not written on Windows (the other floor rules are)`);
      else if (!path.isAbsolute(home) || HOME_PATH_UNSAFE.test(home)) notes.push(`the home directory (${home}) has characters the ${nf.compiler} rule syntax cannot carry, so its home-directory floor rules are not written`);
      else homeDir = home;
    }
    const floor = compileNativeFloor(nf.compiler, homeDir ? { homeDir } : {});
    if (floor.skipped.length > 0) {
      notes.push(nf.homeRules === 'skip'
        ? `${floor.skipped.length} home-directory floor rules are not written to a committed project file (they would carry one machine's home); the user install writes them`
        : `${floor.skipped.length} floor rules could not be written: ${floor.skipped.map((x) => x.spec).join(', ')}`);
    }
    return { floor, notes };
  };

  /** Ours: this binary's commands, the ones the index records us writing, and the `swayantra-hook` entries (which deny every call). */
  const ownedTest = (s: HookInstallModeSpec, binary: string | undefined, known: readonly string[]): OwnedTest => {
    const set = new Set(known);
    // A Windows absolute-path entry is ours when its line is `"<this binary>" hook …`, the path compared as Windows compares it.
    if (windows && s.command.binary.kind === 'absolute') return (c) => set.has(c as string) || (binary !== undefined && isWindowsHookLineFor(c, binary)) || isLegacyHookCommand(c);
    const prefixes = s.command.binary.kind === 'absolute' && !binary ? [] : [...ownedCommandPrefixes(s.command, binary), ...claimsCommandPrefixes(s, binary)];
    return (c) => isOwnedHookCommand(c, prefixes, set) || isLegacyHookCommand(c);
  };
  /** The mode's entries for this OS (the Windows launcher's form for an absolute-path mode). */
  const entriesFor = (s: HookInstallModeSpec, binary: string | undefined, runInfo = false, checkClaims = false) => desiredEntries(s, binary, launcher ? { launcher } : undefined, { runInfo, checkClaims });
  /** `--run-info` as asked (`env.runInfo`), else as this hook file already has it from an earlier `init`. */
  const runInfoFor = (doc: JsonObject | null, s: HookInstallModeSpec, owned: OwnedTest): boolean => {
    if (typeof env.runInfo === 'boolean') return env.runInfo;
    if (!doc) return false;
    try { return [...ownedCommandsByEvent(doc, s.shape, owned).values()].flat().some(hasRunEnvWords); } catch { return false; }
  };

  /** `--check-claims` as asked (`env.checkClaims`), else as this hook file already has it from an earlier `init`. */
  const checkClaimsFor = (doc: JsonObject | null, s: HookInstallModeSpec, owned: OwnedTest): boolean => {
    if (typeof env.checkClaims === 'boolean') return env.checkClaims;
    if (!doc) return false;
    try { return [...ownedCommandsByEvent(doc, s.shape, owned).values()].flat().some(looksLikeClaimsCommand); } catch { return false; }
  };

  /** What the extras get. */
  const extraContext = (s: HookInstallModeSpec, binary: string | undefined, index: BackupIndex): ExtraContext => ({
    runtime: def.runtime, mode, env, spec: s, binary, index, resolve, read: (file) => { const c = read(file); return { target: c.target, text: c.text }; },
  });

  const plan = async (ctx: PlanContext = {}): Promise<WriterPlan> => {
    const s = spec();
    // The Govern Agents Claude Code plugin registers the hooks; this writer then writes the floor and the bridge only.
    const external = def.externalHooks?.(env) ?? null;
    const binary = binaryFor(s, ctx);
    const index = store().load();
    let desired: DesiredEntry[] = [];
    const compiled = compileFloor(s);
    const rules = compiled?.floor.rules.map((r) => r.rule) ?? [];
    const hooksPath = resolve(s.file);
    const floorPath = s.nativeFloor ? resolve(s.nativeFloor.file) : null;
    const files: PlannedFile[] = [];

    const finish = (id: string, p: string, roles: PlannedFile['roles'], cur: Current, doc: JsonObject, commands: string[], replaced: string[], denyRules: PlannedFile['denyRules']) => {
      const changed = cur.text === null || !jsonEqual(parseJsonObject(cur.text, p), doc);
      const after = changed ? serializeJson(doc, cur.text) : cur.text!;
      files.push({ id, path: p, roles, before: cur.text, after, changed, diff: changed ? unifiedDiff(cur.text, after, p) : '', commands, replaced, denyRules });
    };

    {
      const cur = read(hooksPath);
      const entry = index.entries[hooksPath];
      const owned = ownedTest(s, binary, entry?.owned.commands ?? []);
      let doc: JsonObject = cur.text === null ? (s.shape.version !== undefined && !external ? { version: s.shape.version, hooks: {} } : {}) : parseJsonObject(cur.text, hooksPath);
      desired = external ? [] : entriesFor(s, binary, runInfoFor(cur.text === null ? null : doc, s, owned), checkClaimsFor(cur.text === null ? null : doc, s, owned));
      // With an external source, only our earlier entries come out; nothing is added, not even an empty "hooks".
      const merged = external ? (() => { const r = removeHookEntries(doc, s.shape, owned); return { doc: r.doc, replaced: r.removed }; })() : mergeHookEntries(doc, s.shape, desired, owned);
      doc = merged.doc;
      let deny: PlannedFile['denyRules'] = { owned: [], added: [], dropped: [] };
      const roles: PlannedFile['roles'] = external ? [] : ['hooks'];
      if (compiled && floorPath !== null && fs.same(floorPath, hooksPath)) {
        const d = mergeDenyRules(doc, s.nativeFloor!.key, rules, entry?.owned.denyRules ?? []);
        doc = d.doc;
        deny = { owned: d.owned, added: d.added, dropped: d.dropped };
        roles.push('floor');
      }
      finish(s.file.id, hooksPath, roles, cur, doc, desired.map((d) => d.command), merged.replaced, deny);
    }
    if (compiled && floorPath && !fs.same(floorPath, hooksPath)) {
      const cur = read(floorPath);
      const entry = index.entries[floorPath];
      const base: JsonObject = cur.text === null ? (structuredClone(s.nativeFloor!.skeleton ?? {}) as JsonObject) : parseJsonObject(cur.text, floorPath);
      const d = mergeDenyRules(base, s.nativeFloor!.key, rules, entry?.owned.denyRules ?? []);
      finish(s.nativeFloor!.file.id, floorPath, ['floor'], cur, d.doc, [], [], { owned: d.owned, added: d.added, dropped: d.dropped });
    }
    // The `governagents mcp` bridge entry and the runtime's MCP tool timeout, in the runtime's MCP config file.
    const ms = mcpEnabled ? mcpSpec() : null;
    let mcpNote: string | null = null;
    if (ms) {
      const mcpPath = resolve(ms.file);
      if (fs.same(mcpPath, hooksPath) || (floorPath !== null && fs.same(mcpPath, floorPath))) throw new WriterError('unsupported', `${def.runtime} ${mode}: the MCP entry and the hooks share ${mcpPath}; this writer keeps them in separate files`);
      const cur = read(mcpPath);
      const entry = index.entries[mcpPath];
      const rendered = renderMcpBridgeEntry(ms, ms.binary.kind === 'absolute' ? binary : undefined);
      const base: JsonObject = cur.text === null ? {} : parseJsonObject(cur.text, mcpPath);
      const merged = mergeMcpServer(base, ms.serversKey, ms.serverNames, rendered.entry as JsonObject, ownedMcp(ms, binary, entry?.owned.mcpServers ?? []));
      finish(ms.file.id, mcpPath, ['mcp'], cur, merged.doc, [rendered.commandLine], merged.replaced, { owned: [], added: [], dropped: [] });
      files.at(-1)!.mcp = { name: merged.name, createdMap: merged.createdMap };
      mcpNote = `the governagents mcp bridge is the MCP server "${merged.name}" in ${mcpPath}, with a ${ms.toolTimeoutSeconds}s tool timeout${ms.toolTimeout ? ` (${ms.toolTimeout.key} and --tool-timeout)` : ' (--tool-timeout only: the runtime documents no timeout key)'}`;
    }

    // The files the extras handle (Codex's config.toml and rules file).
    const extra = def.extras ? await def.extras.plan(extraContext(s, binary, index)) : null;
    if (extra) files.push(...extra.files);
    const notes = [...(external ? [`${external.label} registers the hooks (${external.path}), so ${hooksPath} gets no hook entries of ours${files[0]?.replaced.length ? ' and the ones written before come out' : ''}; the native floor${ms ? ' and the MCP bridge' : ''} are written as usual`, ...external.notes] : []), ...(compiled?.notes ?? []), ...(s.notes ?? []), ...(mcpNote ? [mcpNote] : []), ...(ms?.notes ?? []), ...(extra?.notes ?? [])];
    // Where the running binary came from, when the entries name another, stable path.
    const run = s.command.binary.kind === 'absolute' ? running(ctx) : null;
    if (run?.kind === 'homebrew') notes.push(`the entries name Homebrew's stable link ${run.binary}, not the versioned keg ${run.keg} this binary runs from (brew upgrade removes the keg)`);
    if (run?.kind === 'npm') notes.push(`this binary runs from an npm package (${run.from}), which npm can clear; apply copies it to ${run.binary}, once it matches the npm package's signed release manifest, and the entries name that copy`);
    if (s.command.binary.kind === 'per-machine') {
      notes.push(`the committed files name ${s.command.binary.path}, the standard user install path, so they work on every teammate's machine that ran the installer; ${s.command.binary.note}`);
      notes.push('a machine that also has the user install runs both registrations, so each call there is checked twice');
    }
    for (const f of files) if (f.replaced.length) notes.push(`${f.path}: replaces ${f.replaced.length} earlier Govern Agents entr${f.replaced.length === 1 ? 'y' : 'ies'}`);
    if (mode === 'user') notes.push('a user install is T5: the account the agent runs as can edit these files; doctor reports a change');
    if (windows && mode === 'user' && def.mcpBridge?.[mode]) notes.push('the governagents mcp bridge entry is not written on Windows yet (the bridge does not run on Windows yet); the runtime\'s own MCP servers are unchanged');
    // How the runtime starts the entry on Windows, said once (WINDOWS_HOOK_LAUNCHERS; the Windows capture confirms it).
    if (windows && s.command.binary.kind === 'absolute' && launcher?.kind === 'powershell') notes.push(`on Windows ${def.runtime} runs the entry's ${launcher.commandKey} command (its "Shell command for Windows") in PowerShell; a binary that cannot be started there is a deny (exit 2), and how ${def.runtime} starts PowerShell is confirmed by the Windows capture`);
    if (windows && s.command.binary.kind === 'per-machine') notes.push(`on a Windows teammate's machine ${s.command.binary.path} does not exist (the Windows user install is <LOCALAPPDATA>\\Programs\\GovernAgents\\governagents.exe), so where the entries fail closed every call there is blocked: the committed form is the same on every OS`);
    return {
      runtime: def.runtime,
      mode,
      binary: binary ?? (s.command.binary.kind === 'per-machine' ? s.command.binary.path : ''),
      files,
      floor: compiled ? { compiler: s.nativeFloor!.compiler, catalogVersion: compiled.floor.catalogVersion, rules: compiled.floor.rules.length, skipped: compiled.floor.skipped } : extra?.floor ?? null,
      changed: files.some((f) => f.changed),
      notes,
      ...(run?.kind === 'npm' ? { binaryInstall: { from: run.from, to: run.binary, target: run.target, nodeModules: run.nodeModules } } : {}),
      ...(extra?.userSteps.length ? { userSteps: extra.userSteps } : {}),
    };
  };

  const apply = (p: WriterPlan): Promise<ApplyResult> => {
    // Windows upgrades may migrate other runtimes: update lock before runtime locks, never the reverse.
    if (windows && p.binaryInstall) {
      if (p.runtime !== def.runtime || p.mode !== mode || p.binaryInstall.to !== p.binary) throw new WriterError('conflict', 'the npm binary install does not match this writer plan');
      if (!env.windowsNpmInstall) throw new WriterError('no-binary', `${p.binaryInstall.from} runs from an npm package, and this run cannot copy it to ${p.binaryInstall.to} (the Windows install calls are not loaded); install with the PowerShell installer, then run governagents init`);
      env.windowsNpmInstall(p.binaryInstall, { home: env.paths.home, keys: env.releaseKeys ?? RELEASE_MANIFEST_KEYS, ensureDir: (d) => fs.ensurePrivateDir(d), runtime: def.runtime });
    }
    return applyLocked(p);
  };
  const applyLocked = (p: WriterPlan): Promise<ApplyResult> => writeLock(() => {
    if (p.runtime !== def.runtime || p.mode !== mode) throw new WriterError('conflict', `this plan is for ${p.runtime} ${p.mode}, not ${def.runtime} ${mode}`);
    const s = spec();
    // An npm binary is copied to the path the entries name before any entry names it.
    if (p.binaryInstall) {
      if (p.binaryInstall.to !== p.binary) throw new WriterError('conflict', `the plan names ${p.binary} but copies the binary to ${p.binaryInstall.to}`);
      if (!windows) installNpmBinary(p.binaryInstall, env);
    }
    const st = store();
    const index = st.load();
    const result: ApplyResult = { runtime: def.runtime, mode, written: [], unchanged: [], backups: [] };
    const currents = p.files.map((f) => {
      const cur = read(f.path);
      if (cur.text !== f.before) throw new WriterError('conflict', `${f.path} changed since the plan was made; run the command again to see the new diff`);
      return cur;
    });
    const binary = s.command.binary.kind === 'absolute' ? p.binary : undefined;
    const ms = p.files.some((f) => f.roles.includes('mcp')) ? mcpSpec() : null;
    p.files.forEach((f, i) => {
      const cur = currents[i]!;
      if (!f.changed) { result.unchanged.push(f.path); return; }
      const at = now();
      const curSha = sha256Of(cur.bytes);
      let entry = index.entries[f.path];
      if (!entry || entry.mode !== mode || entry.applied.sha256 !== curSha) {
        // First change, or the file was edited since our last write: what is there now is the original.
        const prev: BackupIndexEntry['owned'] = entry?.owned ?? { commands: [], denyRules: [], floorVersion: null };
        const isMcp = f.roles.includes('mcp') && ms !== null;
        let clean = true;
        if (f.extra) clean = !f.extra.holdsOurs;
        else if (cur.text !== null) {
          const doc = parseJsonObject(cur.text, f.path);
          if (isMcp) {
            clean = ownedMcpServerNames(doc, ms!.serversKey, ownedMcp(ms!, p.binary || undefined, prev.mcpServers ?? [])).length === 0;
          } else {
            const owned = ownedTest(s, binary, prev.commands);
            const hasHooks = ownedCommandsByEvent(doc, s.shape, owned).size > 0;
            const hasRules = s.nativeFloor ? denyRulesIn(doc, s.nativeFloor.key).some((r) => prev.denyRules.includes(r)) : false;
            clean = !hasHooks && !hasRules;
          }
        }
        // A hash-only file (~/.claude.json holds the sign-in session) gets no byte copy.
        const backup = cur.bytes && !(isMcp && ms!.backup === 'hash-only') ? st.saveCopy(f.path, cur.bytes, at) : null;
        if (backup) result.backups.push(P.join(st.dir, backup));
        entry = { path: f.path, runtime: def.runtime, mode, original: { sha256: curSha, backup, fileMode: cur.fileMode, clean, at: at.toISOString() }, applied: { sha256: curSha, at: at.toISOString() }, owned: { commands: prev.commands, denyRules: prev.denyRules, floorVersion: null, ...(prev.mcpServers?.length ? { mcpServers: prev.mcpServers } : {}), ...(prev.mcpCreatedMap ? { mcpCreatedMap: true } : {}) } };
      }
      // Record what we are about to own before the write, so a crash after it still knows (remove then edits by the record).
      entry.owned = f.extra ? f.extra.owned : f.roles.includes('mcp')
        ? { commands: [], denyRules: [], floorVersion: null, mcpServers: f.commands, mcpCreatedMap: Boolean(entry.owned.mcpCreatedMap) || Boolean(f.mcp?.createdMap) }
        : { commands: f.commands, denyRules: f.denyRules.owned, floorVersion: f.roles.includes('floor') ? p.floor?.catalogVersion ?? null : null };
      index.entries[f.path] = entry;
      st.save(index);
      fs.atomicWrite(cur.target, f.after, { mode: cur.fileMode ?? 0o644, ...(env.beforeRename ? { beforeRename: env.beforeRename } : {}) });
      entry.applied = { sha256: sha256Of(Buffer.from(f.after, 'utf8')), at: at.toISOString() };
      st.save(index);
      result.written.push(f.path);
    });
    return result;
  });
  /** The files this writer may hold entries in: the mode's files, and any the index has for this mode (a moved config dir). */
  const filesToClean = (s: HookInstallModeSpec, index: BackupIndex, extraFiles: readonly string[]): string[] => {
    // One entry per file as the OS compares paths (on Windows, two spellings of one file are one file).
    const out = new Map<string, string>();
    const add = (p: string) => { if (!out.has(fs.key(p))) out.set(fs.key(p), p); };
    for (const p of [resolve(s.file), ...(s.nativeFloor ? [resolve(s.nativeFloor.file)] : []), ...extraFiles]) add(p);
    const root = mode === 'repo' ? env.paths.projectDir! : null;
    for (const e of Object.values(index.entries)) {
      if (e.runtime !== def.runtime || e.mode !== mode) continue;
      if (root && !fs.isUnder(e.path, root)) continue;
      add(e.path);
    }
    return [...out.values()];
  };

  const remove = (): Promise<RemoveResult> => writeLock(() => {
    const s = spec();
    const st = store();
    const index = st.load();
    let binary: string | undefined;
    try { binary = binaryFor(s); } catch { binary = undefined; }
    const result: RemoveResult = { runtime: def.runtime, mode, restored: [], deleted: [], edited: [], untouched: [], skipped: [] };
    // The MCP file too, whether or not this install wrote the bridge entry (an entry of ours is always taken out).
    const ms = mcpSpec();
    const mcpPath = ms ? resolve(ms.file) : null;
    // The extras' files, and any the index marks as theirs (a moved config dir).
    const xctx = extraContext(s, binary, index);
    const extraFiles = def.extras ? def.extras.files(xctx) : [];
    const cleanList = filesToClean(s, index, extraFiles);
    if (mcpPath && !cleanList.some((f) => fs.same(f, mcpPath))) cleanList.push(mcpPath);
    for (const file of cleanList) {
      const entry = index.entries[file];
      let cur: Current;
      try { cur = read(file); } catch (e) { result.skipped.push({ path: file, reason: (e as Error).message }); continue; }
      const done = () => { delete index.entries[file]; st.save(index); };
      if (cur.bytes === null) { result.untouched.push(file); if (entry) done(); continue; }
      // Already the original (an apply that stopped before its write): nothing to put back.
      if (entry && entry.original.clean && sha256Of(cur.bytes) === entry.original.sha256) { result.untouched.push(file); done(); continue; }
      if (entry && entry.original.clean && sha256Of(cur.bytes) === entry.applied.sha256) {
        if (entry.original.sha256 === 'absent') {
          fs.unlink(cur.target);
          result.deleted.push(file);
          done();
          continue;
        }
        const bytes = entry.original.backup ? st.readCopy(entry.original.backup) : null;
        if (bytes && sha256Of(bytes) === entry.original.sha256) {
          fs.atomicWrite(cur.target, bytes, { mode: entry.original.fileMode ?? cur.fileMode ?? 0o644 });
          result.restored.push(file);
          done();
          continue;
        }
      }
      if (def.extras && (extraFiles.some((x) => fs.same(x, file)) || entry?.owned.format !== undefined)) {
        let r: ExtraStrip;
        try { r = def.extras.strip(xctx, file, cur.text!, entry); } catch (e) { r = { kind: 'skip', reason: (e as Error).message }; }
        if (r.kind === 'skip') { result.skipped.push({ path: file, reason: r.reason }); continue; }
        if (r.kind === 'untouched') { result.untouched.push(file); if (entry) done(); continue; }
        if (r.kind === 'delete') { fs.unlink(cur.target); result.deleted.push(file); done(); continue; }
        if (r.kind === 'restore') {
          const bytes = entry?.original.backup ? st.readCopy(entry.original.backup) : null;
          if (!bytes || sha256Of(bytes) !== entry!.original.sha256) { result.skipped.push({ path: file, reason: 'its backup copy is missing or does not match the recorded hash' }); continue; }
          fs.atomicWrite(cur.target, bytes, { mode: entry!.original.fileMode ?? cur.fileMode ?? 0o644 });
          result.restored.push(file);
          done();
          continue;
        }
        fs.atomicWrite(cur.target, r.text, { mode: cur.fileMode ?? 0o644 });
        if (entry && sha256Of(Buffer.from(r.text, 'utf8')) === entry.original.sha256) result.restored.push(file);
        else result.edited.push(file);
        done();
        continue;
      }
      let doc: JsonObject;
      try { doc = parseJsonObject(cur.text!, file); } catch (e) { result.skipped.push({ path: file, reason: (e as Error).message }); continue; }
      if (ms && ((mcpPath !== null && fs.same(file, mcpPath)) || (entry?.owned.mcpServers?.length ?? 0) > 0)) {
        let r: { doc: JsonObject; removed: string[] };
        try { r = removeMcpServers(doc, ms.serversKey, ownedMcp(ms, binary, entry?.owned.mcpServers ?? []), entry?.owned.mcpCreatedMap ?? false); } catch (e) { result.skipped.push({ path: file, reason: (e as Error).message }); continue; }
        if (r.removed.length === 0) { result.untouched.push(file); if (entry) done(); continue; }
        const text = serializeJson(r.doc, cur.text);
        fs.atomicWrite(cur.target, text, { mode: cur.fileMode ?? 0o644 });
        // With no byte copy (hash-only), or after an edit: it is a byte-for-byte restore exactly when it hashes to the original.
        if (entry && sha256Of(Buffer.from(text, 'utf8')) === entry.original.sha256) result.restored.push(file);
        else result.edited.push(file);
        done();
        continue;
      }
      const owned = ownedTest(s, binary, entry?.owned.commands ?? []);
      const hooks = removeHookEntries(doc, s.shape, owned);
      const deny = s.nativeFloor ? removeDenyRules(hooks.doc, s.nativeFloor.key, entry?.owned.denyRules ?? []) : { doc: hooks.doc, removed: [] };
      if (hooks.removed.length === 0 && deny.removed.length === 0) { result.untouched.push(file); if (entry) done(); continue; }
      fs.atomicWrite(cur.target, serializeJson(deny.doc, cur.text), { mode: cur.fileMode ?? 0o644 });
      result.edited.push(file);
      done();
    }
    return result;
  });

  const verify = async (ctx: PlanContext = {}): Promise<VerifyResult> => {
    const s = spec();
    const binary = binaryFor(s, ctx);
    const index = store().load();
    const checks: VerifyCheck[] = [];
    const runAs = binary ?? platformUserInstallPath(env.platform, env.paths);
    const runnable = fs.isExecutable(runAs);
    checks.push({ id: 'binary', ok: runnable, detail: runnable ? `${runAs} is installed` : `${runAs} is missing or not executable: every call is blocked where the entries fail closed`, path: runAs });
    const hooksPath = resolve(s.file);
    const docOf = (p: string): JsonObject | null => {
      try {
        const cur = read(p);
        if (cur.text === null) { checks.push({ id: `file:${p}`, ok: false, detail: `${p} does not exist`, path: p }); return null; }
        return parseJsonObject(cur.text, p);
      } catch (e) {
        checks.push({ id: `file:${p}`, ok: false, detail: (e as Error).message, path: p });
        return null;
      }
    };
    const doc = docOf(hooksPath);
    if (doc) {
      const owned = ownedTest(s, binary, index.entries[hooksPath]?.owned.commands ?? []);
      const byEvent = ownedCommandsByEvent(doc, s.shape, owned);
      const hooks = isObject(doc.hooks) ? doc.hooks : {};
      // An entry with the `--run-info` word is as good as the plain one.
      const withRunInfo = entriesFor(s, binary, true);
      for (const [i, d] of entriesFor(s, binary).entries()) {
        const list = Array.isArray(hooks[d.event]) ? (hooks[d.event] as Json[]) : [];
        const forms = [d.entry, withRunInfo[i]!.entry];
        const exact = s.shape.grouping === 'flat'
          ? list.some((e) => forms.some((f) => jsonEqual(e, f)))
          : list.some((g) => isObject(g) && Array.isArray(g.hooks) && (d.matcher === undefined ? !('matcher' in g) : g.matcher === d.matcher) && g.hooks.some((h) => forms.some((f) => jsonEqual(h, f))));
        const mine = byEvent.get(d.event) ?? [];
        checks.push({ id: `hook:${d.event}`, ok: exact, detail: exact ? `${d.event} runs ${d.command}` : mine.length ? `${d.event} has an entry of ours that differs from what the installer writes` : `${d.event} has no Govern Agents entry`, path: hooksPath });
        if (mine.length > 1) checks.push({ id: `duplicate:${d.event}`, ok: false, detail: `${d.event} runs the Govern Agents hook ${mine.length} times, so each call is decided ${mine.length} times`, path: hooksPath });
      }
      // The opt-in claims command, only when the file has it: its absence is a choice, not a fault.
      const claims = [...byEvent].flatMap(([event, commands]) => commands.filter(looksLikeClaimsCommand).map((command) => ({ event, command })));
      if (claims.length) {
        const want = claimsCommand(s, binary);
        const ok = claims.length === 1 && claims[0]!.command === want && claims[0]!.event === CLAIMS_HOOKS[s.command.runtime]?.event;
        checks.push({ id: 'claims', ok, detail: ok ? `${claims[0]!.event} runs ${want}` : 'the claims command differs from what the installer writes; run governagents init again', path: hooksPath });
      }
      // Another Govern Agents hook (a different binary path) beside ours: every call would be checked twice.
      const foreign = [...ownedCommandsByEvent(doc, s.shape, (c) => typeof c === 'string' && looksLikeOurHook(c) && !owned(c)).values()].flat();
      if (foreign.length) checks.push({ id: 'other-swayantra-entries', ok: false, detail: `other Govern Agents hook entries are registered too (${foreign[0]}); remove them, or each call is checked twice`, path: hooksPath });
    }
    const compiled = compileFloor(s);
    if (compiled) {
      const floorPath = resolve(s.nativeFloor!.file);
      const fdoc = fs.same(floorPath, hooksPath) ? doc : docOf(floorPath);
      if (fdoc) {
        let have: Set<string>;
        try { have = new Set(denyRulesIn(fdoc, s.nativeFloor!.key)); } catch (e) { have = new Set(); checks.push({ id: 'floor', ok: false, detail: (e as Error).message, path: floorPath }); }
        const missing = compiled.floor.rules.filter((r) => !have.has(r.rule));
        checks.push({ id: 'floor', ok: missing.length === 0, detail: missing.length === 0 ? `all ${compiled.floor.rules.length} floor rules are in ${s.nativeFloor!.key}` : `${missing.length} of ${compiled.floor.rules.length} floor rules are missing from ${s.nativeFloor!.key} (first: ${missing[0]!.rule})`, path: floorPath });
      }
    }
    // The bridge entry, exactly as the installer writes it, once.
    const ms = mcpEnabled ? mcpSpec() : null;
    if (ms) {
      const mp = resolve(ms.file);
      const mdoc = docOf(mp);
      if (mdoc) {
        const rendered = renderMcpBridgeEntry(ms, ms.binary.kind === 'absolute' ? binary : undefined);
        let names: string[] | null = null;
        try { names = ownedMcpServerNames(mdoc, ms.serversKey, ownedMcp(ms, binary, index.entries[mp]?.owned.mcpServers ?? [])); } catch (e) { checks.push({ id: 'mcp', ok: false, detail: (e as Error).message, path: mp }); }
        if (names) {
          const map = mdoc[ms.serversKey] as JsonObject | undefined;
          const exact = names.find((n) => jsonEqual(map![n], rendered.entry));
          checks.push({ id: 'mcp', ok: exact !== undefined, detail: exact !== undefined ? `${ms.serversKey}.${exact} runs ${rendered.commandLine}` : names.length ? `the Govern Agents MCP entry ${names[0]} differs from what the installer writes` : `${ms.serversKey} has no governagents mcp entry`, path: mp });
          if (names.length > 1) checks.push({ id: 'duplicate:mcp', ok: false, detail: `${ms.serversKey} has ${names.length} governagents mcp entries (${names.join(', ')}); the runtime would start the bridge ${names.length} times`, path: mp });
        }
      }
    }
    // The extras' files (Codex's settings key, bridge table, rules file and hook trust).
    if (def.extras) checks.push(...(await def.extras.verify(extraContext(s, binary, index))));
    return { runtime: def.runtime, mode, ok: checks.every((c) => c.ok), checks };
  };

  return {
    runtime: def.runtime,
    mode,
    detect: () => def.detect(env, spec()),
    plan,
    apply,
    remove,
    verify,
  };
}
