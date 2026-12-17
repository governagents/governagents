/**
 * What every managed writer does.
 *
 * `governagents install --managed` runs as root, from MDM, and writes machine-wide files that the developer
 * cannot change: the Claude Code drop-in, Cursor's enterprise `hooks.json`, Codex's `requirements.toml` and
 * Copilot CLI's `policy.d` file. Each managed writer reuses `../common.ts` (the lock, the backup index, the
 * atomic write, the JSON merge that adds or removes only our entries, idempotency) with three differences:
 *
 *   - **an injectable root.** Every machine-wide path is read and written under `env.root` (`''` on a real
 *     machine; a temporary directory in tests), while every path written *into* a file (the binary the hook
 *     commands run) stays the real absolute path. `sysPath(env, p)` is the one place that joins them;
 *   - **root-owned state.** The lock and the backups live in `/etc/governagents/locks` and
 *     `/etc/governagents/backups/<runtime>` (0700), not in a home directory;
 *   - **ownership rules.** A managed file, the directories above it and the binary its entries run are
 *     regular files and directories owned by root and not writable by group or others (`rootOwnedChain`),
 *     or a user without admin rights could replace them. The writer refuses to write into a directory that
 *     breaks the rule (it never repairs a directory it did not create), and `verify` reports one. The facts
 *     come from `env.fs` (the `DoctorFs` shape), so a test maps its own uid to root and runs the rules
 *     without root.
 *
 * `createManagedJsonWriter` builds the writer for a runtime whose managed mode is a JSON file (Claude Code,
 * Cursor, Copilot CLI) from its `hookInstall.managed` data alone, settings keys included (Claude Code's
 * `allowManagedHooksOnly`). Codex's TOML `requirements.toml` has its own writer (`./codex.ts`) on the same
 * helpers. The `governagents mcp` bridge entry is written in managed mode only where the connector data names
 * a managed MCP location (`mcpBridgeInstall.managed`); none does today (capabilities.json records user and
 * project MCP files only), so every plan says the bridge is a user-level step for that runtime.
 *
 * No network, no database (`pnpm lint:oss`).
 */
import { constants, accessSync, chmodSync, lstatSync, mkdirSync, readFileSync, unlinkSync } from 'node:fs';
import * as path from 'node:path';
import { isOwnedHookCommand, isLegacyHookCommand, isOwnedMcpBridgeEntry, ownedCommandPrefixes, renderMcpBridgeEntry, type HookInstallModeSpec, type HookInstallSpec, type McpBridgeInstallModeSpec, type McpBridgeInstallSpec } from '@governagents/connectors';
import type { DoctorFs } from '../../doctor/context';
import type { FileFacts } from '../../hook/config';
import { resolveInstallFile, type PathContext, type PlatformTable } from '../../platform/index';
import { WINDOWS_HOOK_LAUNCHERS } from '../../platform/windows-table';
import type { RegistryApi } from '../../platform/registry-windows';
import type { WindowsKnownRoots } from '../../platform/windows-managed-table';
import {
  BackupStore,
  WriterError,
  atomicWriteFile,
  desiredEntries,
  hookSpecForOs,
  isWindowsHookLineFor,
  jsonEqual,
  looksLikeOurHook,
  mergeHookEntries,
  mergeMcpServer,
  ownedCommandsByEvent,
  ownedMcpServerNames,
  parseJsonObject,
  removeHookEntries,
  removeMcpServers,
  serializeJson,
  sha256Of,
  unifiedDiff,
  withFileLock,
  type BackupIndexEntry,
  type JsonObject,
  type LockOptions,
  type OwnedTest,
} from '../common';
import type { ExecFn, PlannedFile, VerifyCheck, WriterRuntime as UserWriterRuntime } from '../types';
// The native floor for the critical tier (Claude Code's drop-in, Copilot's managed-settings file).
import { deletePlannedFloorFile, floorChecks, floorSummary, managedFloorTarget, mergeFloorIntoHookDoc, planFloorFile, removeFloorRules, removeListEntries, type FloorPlannedFile, type ManagedFloorExtras, type ManagedFloorSummary, type ManagedFloorTarget } from './floor';

/** The runtimes a managed writer writes for: the user-mode writers' (`../types.ts`), and VS Code's plugin. */
export type ManagedWriterRuntime = UserWriterRuntime | 'copilot-vscode';
type WriterRuntime = ManagedWriterRuntime;

/** Where the managed install keeps its own files (the hook reads `config.json` here, 1.4). */
export const MANAGED_STATE_DIR = '/etc/governagents';
export const MANAGED_BACKUPS_DIR = '/etc/governagents/backups';
export const MANAGED_LOCKS_DIR = '/etc/governagents/locks';
/** A managed config file: owned by root, readable by every account (the runtime runs as the developer), writable by root only. */
export const MANAGED_FILE_MODE = 0o644;
/** A directory the managed install creates: owned by root, not writable by group or others. */
export const MANAGED_DIR_MODE = 0o755;
/** The owner every managed file must have. */
export const ROOT = 0;

/** An OS account the install enrolled: its name and home (Claude Code's server-managed cache and per-user MDM preferences live there). */
export interface ManagedAccountRef {
  name: string;
  home: string;
}

/** VS Code on this machine, as the runtime table finds it (`../../managed/vscode.ts`). */
export interface VscodePresence {
  installed: boolean;
  version: string | null;
  /** What was found (a binary, an app bundle or a config directory), real paths. */
  found: string[];
  notes: string[];
}

/** The tenant's VS Code coverage options as `POST /fleet/enroll` answered them, and when. */
export interface VscodeCoverageOptions {
  managedHooksOnly: boolean;
  controlledMcp: boolean;
  /** The Copilot managed-settings file (the Agent Host routing and Copilot CLI's floor); only an answered `true` is on. */
  copilotCoverage: boolean;
  mcpUrl: string | null;
  /** When the installer received them (ISO); they reach a machine on a run that enrolls. */
  receivedAt: string | null;
}

/** What the VS Code plugin writer (`./vscode.ts`) needs. */
export interface ManagedVscodeOptions {
  presence: VscodePresence;
  /** `plugin.json`'s version: this build's. */
  pluginVersion: string;
  /** Null when no answer, this run or before, carried them (the defaults, both off, then apply). */
  coverage: VscodeCoverageOptions | null;
}

/** The options an install passes its writers. */
export interface ManagedInstallOptions {
  /** VS Code (`./vscode.ts`); absent, the VS Code writer writes nothing. */
  vscode?: ManagedVscodeOptions;
  /** The admin says Claude Code on this machine gets server-managed settings (a fresh machine has no cache yet to find). */
  claudeServerManaged?: boolean;
  /**
   * The tenant's Copilot coverage opt-in. This writes Copilot CLI's floor keys into the Copilot managed-settings file
   * only when it is true (`./floor.ts`), and takes ours out when it is not. The installer sets it from the
   * `POST /fleet/enroll` answer's `vscode.copilotCoverage` (or the options an earlier run kept); absent is off.
   */
  copilotCoverage?: boolean;
  /**
   * What the Copilot managed-settings file carries beside the floor when `copilotCoverage` is on: the MCP allowlist
   * (`allowedMcpServers`, only with the tenant's `controlledMcp`) and the gateway URL it names. Absent: no allowlist.
   */
  copilotMcp?: { controlledMcp: boolean; mcpUrl: string | null };
  /** Codex `deny_read` in `requirements.toml` (default true; Codex then rejects full-access permissions). */
  codexDenyRead?: boolean;
  /** Write the `governagents mcp` bridge entry where a managed MCP location exists (default true). */
  mcpBridge?: boolean;
  /**
   * Claude Code's managed sandbox (`--sandbox --egress-host <host>`): `on` writes the `sandbox` block with that one
   * allowlist entry, `off` (`--no-sandbox`) takes ours out, absent keeps what an earlier run wrote.
   */
  claudeSandbox?: { state: 'on'; allowedDomain: string; egressOrigin: string } | { state: 'off' };
}

export interface ManagedWriterEnv {
  /** `''` on a real machine; a temporary directory in tests. Every machine-wide path is read and written under it. */
  root: string;
  platform: PlatformTable;
  /** The binary the hook commands run, as written into the files (`MANAGED_BINARY`). */
  binary: string;
  /** The facts the ownership rules read (`realDoctorFs`; a test maps its uid to root). */
  fs: DoctorFs;
  /** Runs a program without a shell (`plutil` for the macOS managed preferences). */
  exec: ExecFn;
  /** The OS accounts this install enrolled. */
  accounts: readonly ManagedAccountRef[];
  options?: ManagedInstallOptions;
  now?: () => Date;
  lock?: LockOptions;
  /** Test seam: called between the temp file's fsync and its rename. */
  beforeRename?: (file: string, tmp: string) => void;
  /**
   * The Windows managed install's file calls (`./windows-io.ts`): elevated, by the reparse-point rule, with
   * protected DACLs, the quarantine folder and the backups under `<ProgramData>\GovernAgents\`. Absent: 5.7.2's POSIX
   * calls (root-owned files under `root`). Every read, write, lock, backup and ownership check below goes through it.
   */
  io?: ManagedIo;
  /** What the Windows writers read besides files (the registry, the known folders, folder listings). */
  windows?: ManagedWindowsContext;
}

/** The Windows managed writers' other calls (`../../managed/windows-install.ts` builds it; tests pass a fake). */
export interface ManagedWindowsContext {
  registry: RegistryApi;
  roots: WindowsKnownRoots;
  /** The names in a folder, read without following a link; empty when it cannot be listed. */
  list(dir: string): string[];
  /** What a path is, without following a link. */
  kind(p: string): 'missing' | 'link' | 'dir' | 'file';
  /** Removes a folder of ours and everything in it, never following a link (a link is removed itself). */
  removeTree(dir: string): void;
}

/** A managed install's machine-wide file calls on Windows (the POSIX ones are this file's own). */
export interface ManagedIo {
  readonly os: 'win32';
  /** A managed file as it is now; a file the next `prepare` moves to the quarantine reads as absent. */
  read(p: string): SystemFile;
  /** Writes it whole (its folders secured first), readable by every account, writable by administrators only. */
  write(p: string, data: string | Uint8Array): void;
  /** Before the first write of `p`: the folders above it secured, or a refusal (the POSIX writers refuse an unsafe folder). */
  prepare(p: string): void;
  unlink(p: string): void;
  lock<T>(name: string, fn: () => T | Promise<T>): Promise<T>;
  store(runtime: string): ManagedStoreHandle;
  /** `p` and the folders above it (to the known folder): only administrators can change them. */
  ownerChain(p: string): { missing: boolean; problems: OwnershipProblem[] };
  binaryChecks(binary: string): VerifyCheck[];
  /** The folders a writer's files are in, what was found there and done about it this run (for the summary). */
  readonly found: { removedLinks: string[]; resecured: string[]; created: string[]; quarantined: Array<{ from: string; to: string; why: string }> };
}

/** The backup store of one runtime's managed files (`managedStore`). */
export interface ManagedStoreHandle {
  store: BackupStore;
  load(): ManagedIndex;
  save(i: ManagedIndex): void;
}

/** A machine-wide path as this run reads and writes it (under the test root, when there is one). */
export const sysPath = (env: Pick<ManagedWriterEnv, 'root'>, p: string): string => (env.root ? path.join(env.root, p) : p);

/** Whether the binary the entries run is a Windows path (the Windows managed install's `governagents.exe`). */
export const isWindowsBinary = (binary: string): boolean => /^[A-Za-z]:\\/.test(binary);

/** The mode's data as this binary's OS spells it (Copilot CLI's `powershell` key on Windows). */
export const managedSpecFor = (spec: HookInstallModeSpec, binary: string): HookInstallModeSpec => (isWindowsBinary(binary) ? hookSpecForOs(spec, 'win32') : spec);

/**
 * The entries a managed file holds for this binary: 5.7.2's (`/usr/bin/env -i <binary> hook …`), or (a Windows
 * binary) the same entries in the runtime's Windows hook-launcher form (the `WINDOWS_HOOK_LAUNCHERS`: Claude Code's
 * exec form, Cursor's and Codex's quoted command line, Copilot CLI's PowerShell line), with no `env -i` (Windows has none).
 */
export function managedDesiredEntries(spec: HookInstallModeSpec, binary: string): ReturnType<typeof desiredEntries> {
  if (!isWindowsBinary(binary)) return desiredEntries(spec, binary);
  const launcher = WINDOWS_HOOK_LAUNCHERS[spec.command.runtime];
  if (!launcher) throw new WriterError('unsupported', `${spec.command.runtime} managed: no Windows hook launcher is recorded for it (WINDOWS_HOOK_LAUNCHERS)`);
  return desiredEntries(managedSpecFor(spec, binary), binary, { launcher });
}

/** System-scope files resolve to their absolute path whatever the home; this context only satisfies the resolver. */
const SYSTEM_CTX: PathContext = Object.freeze({ home: '/', env: Object.freeze({}) });

/** The real absolute path of a managed file the connector data names. */
export function managedFilePath(env: Pick<ManagedWriterEnv, 'platform'>, file: HookInstallModeSpec['file']): string {
  if (file.scope !== 'system') throw new WriterError('unsupported', `${file.id} is a ${file.scope} file; a managed install writes machine-wide files only`);
  return resolveInstallFile(env.platform, file, SYSTEM_CTX);
}

const errCode = (e: unknown) => (typeof e === 'object' && e !== null && 'code' in e ? String((e as { code: unknown }).code) : '');
const missing = (e: unknown) => errCode(e) === 'ENOENT' || errCode(e) === 'ENOTDIR';
const octal = (mode: number) => `0${(mode & 0o777).toString(8)}`;

/* ------------------------------------------------------------- ownership */

/** One thing about a path that lets someone other than root change what it holds. */
export interface OwnershipProblem {
  /** The real path (never the test root). */
  path: string;
  problem: string;
  fix: string;
}

function factProblem(f: FileFacts, kind: 'file' | 'directory'): string | null {
  if (kind === 'file' ? !f.isFile : !f.isDirectory) return kind === 'file' ? 'not a regular file' : 'not a directory';
  if (f.uid !== ROOT) return `owned by uid ${f.uid}, not root`;
  if ((f.mode & 0o022) !== 0) return `mode ${octal(f.mode)}, writable by ${(f.mode & 0o020) !== 0 && (f.mode & 0o002) !== 0 ? 'the group and others' : (f.mode & 0o020) !== 0 ? 'the group' : 'others'}`;
  return null;
}

/**
 * The directories above `p` (real path) up to `/`, each owned by root and not writable by group or others. A
 * directory that does not exist yet is fine (the writer creates it, 0755); a symbolic link is judged by what it
 * points at (`/etc` on macOS is `private/etc`), since only its own parent decides who can replace the link.
 */
export function directoryChain(env: Pick<ManagedWriterEnv, 'root' | 'fs' | 'io'>, p: string): OwnershipProblem[] {
  // On Windows, the folders above `p` (the file's own problems left out).
  if (env.io) return env.io.ownerChain(p).problems.filter((x) => x.path.toLowerCase() !== p.toLowerCase());
  const out: OwnershipProblem[] = [];
  for (let dir = path.dirname(p); ; dir = path.dirname(dir)) {
    let f: FileFacts | null = null;
    try {
      f = env.fs.lstat(sysPath(env, dir));
      if (f.isSymlink) f = env.fs.stat(sysPath(env, dir));
    } catch (e) {
      if (!missing(e)) out.push({ path: dir, problem: `cannot be read (${errCode(e) || 'error'})`, fix: `check ${dir} as root` });
      f = null;
    }
    if (f) {
      const problem = factProblem(f, 'directory');
      if (problem) out.push({ path: dir, problem, fix: !f.isDirectory ? `move ${dir} aside, then run governagents install --managed again` : problem.startsWith('owned') ? `sudo chown root ${dir}` : `sudo chmod go-w ${dir}` });
    }
    if (path.dirname(dir) === dir) break;
  }
  return out;
}

/** A file (real path), and the directories above it: regular, owned by root, not writable by group or others; `missing` when absent. */
export function rootOwnedChain(env: Pick<ManagedWriterEnv, 'root' | 'fs' | 'io'>, p: string): { missing: boolean; problems: OwnershipProblem[] } {
  // On Windows, the file and its folders pass the administrator-only rule (`./windows-io.ts`).
  if (env.io) return env.io.ownerChain(p);
  const problems: OwnershipProblem[] = [];
  let absent = false;
  try {
    const f = env.fs.lstat(sysPath(env, p));
    const problem = f.isSymlink ? 'a symbolic link' : factProblem(f, 'file');
    if (problem) problems.push({ path: p, problem, fix: f.isSymlink || !f.isFile ? 'run governagents install --managed again, as root (it writes the file itself)' : problem.startsWith('owned') ? `sudo chown root ${p}` : `sudo chmod go-w ${p}` });
  } catch (e) {
    if (missing(e)) absent = true;
    else problems.push({ path: p, problem: `cannot be read (${errCode(e) || 'error'})`, fix: `check ${p} as root` });
  }
  return { missing: absent, problems: [...problems, ...directoryChain(env, p)] };
}

/** Refuses to write `p` when a directory above it lets a user replace it. Never repairs one: the admin decides. */
export function refuseUnsafeDirectories(env: Pick<ManagedWriterEnv, 'root' | 'fs' | 'io'>, p: string): void {
  // On Windows the folders are secured instead (a link removed, a folder a user made re-secured, stray files quarantined).
  if (env.io) { env.io.prepare(p); return; }
  const problems = directoryChain(env, p);
  if (problems.length === 0) return;
  const x = problems[0]!;
  throw new WriterError('unsupported', `${x.path} is ${x.problem}, so a user could replace ${p}; nothing was written (${x.fix})${problems.length > 1 ? `, and ${problems.length - 1} more directory above it` : ''}`);
}

/** Creates the missing directories above `p` (real path) as root, 0755. */
export function ensureDirectories(env: Pick<ManagedWriterEnv, 'root'>, p: string): void {
  const dirs: string[] = [];
  for (let dir = path.dirname(p); ; dir = path.dirname(dir)) {
    try { lstatSync(sysPath(env, dir)); break; } catch (e) { if (!missing(e)) throw e; dirs.push(dir); }
    if (path.dirname(dir) === dir) break;
  }
  for (const dir of dirs.reverse()) {
    mkdirSync(sysPath(env, dir), { mode: MANAGED_DIR_MODE });
    // The umask must not decide who can write a managed directory.
    chmodSync(sysPath(env, dir), MANAGED_DIR_MODE);
  }
}

/** The binary the entries run: present, executable, and with every directory above it owned by root and not writable by group or others. */
export function binaryChecks(env: Pick<ManagedWriterEnv, 'root' | 'fs' | 'binary' | 'io'>): VerifyCheck[] {
  if (env.io) return env.io.binaryChecks(env.binary);
  const b = rootOwnedChain(env, env.binary);
  let executable = false;
  try { accessSync(sysPath(env, env.binary), constants.X_OK); executable = true; } catch { executable = false; }
  if (b.missing) return [{ id: 'binary', ok: false, detail: `${env.binary} is missing: every call is blocked where the entries fail closed, and not checked where they do not`, path: env.binary }];
  const checks: VerifyCheck[] = [{ id: 'binary', ok: executable && b.problems.length === 0, detail: !executable ? `${env.binary} is not executable` : b.problems.length ? `${b.problems[0]!.path} is ${b.problems[0]!.problem}, so a user could replace the binary the entries run (${b.problems[0]!.fix})` : `${env.binary} is installed, owned by root and not writable by group or others, nor is any directory above it`, path: env.binary }];
  return checks;
}

/* --------------------------------------------------------------- reading */

export interface SystemFile {
  /** The real path. */
  path: string;
  bytes: Buffer | null;
  text: string | null;
}

/** A managed file as it is now. A symbolic link or anything but a regular file is refused: a managed install writes the file itself. */
export function readSystemFile(env: Pick<ManagedWriterEnv, 'root' | 'io'>, p: string): SystemFile {
  if (env.io) return env.io.read(p);
  const at = sysPath(env, p);
  try {
    const st = lstatSync(at);
    if (st.isSymbolicLink()) throw new WriterError('not-regular', `${p} is a symbolic link; a managed install writes the file itself, never through a link`);
    if (!st.isFile()) throw new WriterError('not-regular', `${p} is not a regular file`);
  } catch (e) {
    if (e instanceof WriterError) throw e;
    if (missing(e)) return { path: p, bytes: null, text: null };
    throw e;
  }
  const bytes = readFileSync(at);
  return { path: p, bytes, text: bytes.toString('utf8') };
}

/** Writes a managed file atomically: the directories above it checked (and created, 0755), the file 0644. */
export function writeSystemFile(env: Pick<ManagedWriterEnv, 'root' | 'fs' | 'beforeRename' | 'io'>, p: string, data: string | Uint8Array): void {
  if (env.io) { env.io.write(p, data); return; }
  refuseUnsafeDirectories(env, p);
  ensureDirectories(env, p);
  atomicWriteFile(sysPath(env, p), data, { mode: MANAGED_FILE_MODE, ...(env.beforeRename ? { beforeRename: env.beforeRename } : {}) });
}

/** Deletes a managed file (through the Windows calls, a link itself, a file in use at the next restart). */
export function removeSystemFile(env: Pick<ManagedWriterEnv, 'root' | 'io'>, p: string): void {
  if (env.io) { env.io.unlink(p); return; }
  unlinkSync(sysPath(env, p));
}

/* --------------------------------------------------------- backups, lock */

/**
 * A whole JSON value a managed writer owns at a dotted key of its hook file, with what was there before our first write
 * (Claude Code's `sandbox` block). Kept beside `owned.settings`, whose values are scalars.
 */
export interface OwnedKeyRecord {
  key: string;
  value: JsonObject[string];
  /** Whether the key held a value before our first write, and which. */
  existed: boolean;
  original: JsonObject[string];
  /** Our first write created the key's parent object. */
  createdParent: boolean;
}

/**
 * The entries a managed writer added to a list key of a file it shares with the organization (the Copilot
 * managed-settings file's `allowedMcpServers`): the organization's entries stay, ours are recorded so `remove` and an
 * opt-out take out only ours.
 */
export interface OwnedListRecord {
  key: string;
  entries: Array<JsonObject[string]>;
  /** The list did not exist before our first entry, so it goes once ours are out and it is empty. */
  createdKey: boolean;
  /** Creating the list created its parent object too. */
  createdParent: boolean;
}

/** One managed file in the backup index (`BackupIndexEntry`, with the managed mode and the whole keys and list entries it owns). */
export type ManagedIndexEntry = Omit<BackupIndexEntry, 'mode' | 'owned'> & { mode: 'managed'; owned: BackupIndexEntry['owned'] & { ownedKeys?: OwnedKeyRecord[]; listEntries?: OwnedListRecord[] } };
export interface ManagedIndex {
  version: 1;
  entries: Record<string, ManagedIndexEntry>;
}
/** A settings key we set, with what was there (`BackupIndexEntry.owned.settings`). */
export type SettingRecord = NonNullable<BackupIndexEntry['owned']['settings']>[number];

/** `/etc/governagents/backups/<runtime>`, root-only (0700 directory, 0600 files). */
export function managedStore(env: Pick<ManagedWriterEnv, 'root' | 'io'>, runtime: string): ManagedStoreHandle {
  // `<ProgramData>\GovernAgents\backups\<runtime>`, administrators only.
  if (env.io) return env.io.store(runtime);
  const store = new BackupStore(sysPath(env, path.join(MANAGED_BACKUPS_DIR, runtime)));
  return {
    store,
    load: () => store.load() as unknown as ManagedIndex,
    save: (i) => store.save(i as unknown as Parameters<BackupStore['save']>[0]),
  };
}

/** Runs `fn` holding `/etc/governagents/locks/<name>.lock`. */
export function withManagedLock<T>(env: Pick<ManagedWriterEnv, 'root' | 'lock' | 'io'>, name: string, fn: () => T | Promise<T>): Promise<T> {
  if (env.io) return env.io.lock(name, fn);
  return withFileLock(sysPath(env, MANAGED_LOCKS_DIR), name, fn, env.lock);
}

/**
 * Records the first change to a file (its original bytes, copied to the backups, and their hash), or keeps the record
 * when the file is as our last write left it. Returns the entry to fill.
 */
export function recordOriginal(st: ManagedStoreHandle, index: ManagedIndex, cur: SystemFile, runtime: string, at: Date, holdsOurs: boolean, backups: string[]): ManagedIndexEntry {
  const curSha = sha256Of(cur.bytes);
  const prev = index.entries[cur.path];
  if (prev && prev.applied.sha256 === curSha) return prev;
  const backup = cur.bytes ? st.store.saveCopy(cur.path, cur.bytes, at) : null;
  if (backup) backups.push(path.join(st.store.dir, backup));
  return {
    path: cur.path,
    runtime,
    mode: 'managed',
    original: { sha256: curSha, backup, fileMode: null, clean: !holdsOurs, at: at.toISOString() },
    applied: { sha256: curSha, at: at.toISOString() },
    owned: prev?.owned ?? { commands: [], denyRules: [], floorVersion: null },
  };
}

/* ------------------------------------------------------------- the plan */

/** Whether a managed install covers the runtime on this machine, and what the admin must do where it cannot. */
export type ManagedCoverage =
  | { state: 'covered'; detail: string }
  | {
    state: 'admin-step';
    /** Why the files this installer writes do not apply on their own. */
    reason: 'server-managed' | 'mdm-profile' | 'policy-helper' | 'managed-disable-all-hooks';
    detail: string;
    /** The settings document the admin adds where the installer cannot write (the admin console, the MDM profile). */
    settings?: JsonObject;
    steps: string[];
  };

/** A planned managed file: `PlannedFile`, with the settings keys it sets and the whole keys it owns. */
export interface ManagedPlannedFile extends PlannedFile {
  settings: SettingRecord[];
  ownedKeys?: OwnedKeyRecord[];
  /** List entries of ours (the Copilot managed-settings file's `allowedMcpServers`). */
  listEntries?: OwnedListRecord[];
}

/**
 * A whole key a writer wants in its hook file this run: `value` sets it (ours from then on); `remove: true` takes
 * out a value of ours (restoring what was there). A key a run does not name keeps the value an earlier run set, while the
 * file still holds it, as the installer keeps its other options from run to run.
 */
export type ManagedOwnedKey = { key: string; value: JsonObject[string] } | { key: string; remove: true };

export interface ManagedPlan {
  runtime: WriterRuntime;
  mode: 'managed';
  /** The binary the entries run (`MANAGED_BINARY`). */
  binary: string;
  files: ManagedPlannedFile[];
  changed: boolean;
  notes: string[];
  coverage: ManagedCoverage;
  /** The native floor this plan writes (or, with its opt-in off, does not); absent where the mode has none. */
  floor?: ManagedFloorSummary | null;
}

export interface ManagedApplyResult {
  runtime: WriterRuntime;
  mode: 'managed';
  written: string[];
  unchanged: string[];
  backups: string[];
  /** Floor files apply deleted (a Copilot managed-settings file we created, once the opt-in is off). */
  deleted?: string[];
}

export interface ManagedRemoveResult {
  runtime: WriterRuntime;
  mode: 'managed';
  restored: string[];
  deleted: string[];
  edited: string[];
  untouched: string[];
  skipped: Array<{ path: string; reason: string }>;
}

export interface ManagedVerifyResult {
  runtime: WriterRuntime;
  mode: 'managed';
  ok: boolean;
  checks: VerifyCheck[];
  coverage: ManagedCoverage;
}

/** The interface every managed writer implements (`../types.ts` `RuntimeWriter`, for the managed mode). */
export interface ManagedWriter {
  readonly runtime: WriterRuntime;
  readonly mode: 'managed';
  plan(): Promise<ManagedPlan>;
  apply(plan: ManagedPlan): Promise<ManagedApplyResult>;
  remove(): Promise<ManagedRemoveResult>;
  verify(): Promise<ManagedVerifyResult>;
}

/** A connector note about POSIX ownership (root-owned, group or others), which a Windows plan leaves out. */
export const POSIX_ONLY_NOTE = /root-owned|owned by root|group or others|group- or world-writable/i;

/** The summary line every plan carries when the runtime has no managed MCP location. */
export const bridgeIsUserStep = (label: string) => `the governagents mcp bridge is a user-level step for ${label}: capabilities.json records no machine-wide MCP location for it, so no bridge entry is written here (governagents init writes the user entry)`;

/* ---------------------------------------------------------- JSON settings */

const isObject = (v: unknown): v is JsonObject => typeof v === 'object' && v !== null && !Array.isArray(v);

/** The value at a dotted key path, or undefined. */
export function jsonGet(doc: JsonObject, key: string): unknown {
  let at: unknown = doc;
  for (const k of key.split('.')) {
    if (!isObject(at) || !Object.prototype.hasOwnProperty.call(at, k)) return undefined;
    at = at[k];
  }
  return at;
}

/** Sets a dotted key path, creating objects on the way; true when it created the parent object. */
export function jsonSet(doc: JsonObject, key: string, value: JsonObject[string]): boolean {
  const parts = key.split('.');
  let at: JsonObject = doc;
  let created = false;
  for (const k of parts.slice(0, -1)) {
    const v = at[k];
    if (v === undefined) { at[k] = {}; created = true; }
    else if (!isObject(v)) throw new WriterError('unparsable', `"${key}": "${k}" is not an object`);
    at = at[k] as JsonObject;
  }
  at[parts.at(-1)!] = value;
  return created;
}

/** Deletes a dotted key path; with `pruneParent`, an object it leaves empty goes too. */
export function jsonDelete(doc: JsonObject, key: string, pruneParent: boolean): void {
  const parts = key.split('.');
  const chain: JsonObject[] = [doc];
  for (const k of parts.slice(0, -1)) {
    const v = chain.at(-1)![k];
    if (!isObject(v)) return;
    chain.push(v);
  }
  delete chain.at(-1)![parts.at(-1)!];
  if (pruneParent && parts.length > 1 && Object.keys(chain.at(-1)!).length === 0) delete chain.at(-2)![parts.at(-2)!];
}

/* ------------------------------------------------------ the JSON writer */

export interface ManagedJsonWriterDefinition {
  runtime: WriterRuntime;
  label: string;
  /** The connector's `hookInstall` (its `managed` mode is written). */
  install: HookInstallSpec | undefined;
  /** The connector's `mcpBridgeInstall` (its `managed` mode, where one exists). */
  mcpBridge?: McpBridgeInstallSpec | undefined;
  /** Whether the files this writer writes apply on this machine (Claude Code's managed sources). Default: covered. */
  coverage?(env: ManagedWriterEnv, spec: HookInstallModeSpec, ours: JsonObject | null): Promise<ManagedCoverage>;
  /** More notes for the plan. */
  notes?(env: ManagedWriterEnv, spec: HookInstallModeSpec): string[];
  /** More checks for `verify` (Copilot's `policy.d` owner check, Claude Code's applied sources). */
  verify?(env: ManagedWriterEnv, spec: HookInstallModeSpec): Promise<VerifyCheck[]>;
  /** Whole keys this run sets or takes out of the hook file (Claude Code's `--sandbox` block). */
  ownedKeys?(env: ManagedWriterEnv): ManagedOwnedKey[];
  /**
   * What a floor file of its own carries beside the floor (the Copilot managed-settings file's Agent Host routing
   * keys and `allowedMcpServers`), added to the floor target for `plan` and `verify`.
   */
  floorExtras?(env: ManagedWriterEnv, floor: ManagedFloorTarget): ManagedFloorExtras;
}

/** The managed mode's data, or a refusal naming what is missing. */
export function managedSpec(runtime: string, install: HookInstallSpec | undefined): HookInstallModeSpec {
  const s = install?.managed;
  if (!s) throw new WriterError('unsupported', `${runtime} has no managed install`);
  if (s.command.binary.kind !== 'absolute') throw new WriterError('unsupported', `${runtime} managed: the entries must name the managed binary by its absolute path`);
  return s;
}

/** Ours in a managed hook file: the managed binary's commands, the ones the index records us writing, and the `swayantra-hook`. */
export function managedOwnedTest(spec: HookInstallModeSpec, binary: string, known: readonly string[]): OwnedTest {
  const set = new Set(known);
  // A Windows entry is ours when its line is `"<this binary>" hook …` (or the PowerShell line), the path compared as Windows does.
  if (isWindowsBinary(binary)) return (c) => set.has(c as string) || isWindowsHookLineFor(c, binary) || isLegacyHookCommand(c);
  const prefixes = ownedCommandPrefixes(spec.command, binary);
  return (c) => isOwnedHookCommand(c, prefixes, set) || isLegacyHookCommand(c);
}

/** The document a managed hook file holds when it holds only ours: what an admin pastes where the installer cannot write (Claude Code's server-managed settings). */
export function managedHookDocument(spec: HookInstallModeSpec, binary: string, wanted: readonly ManagedOwnedKey[] = []): JsonObject {
  const doc = plannedHookDoc(spec, binary, { path: spec.file.path, bytes: null, text: null }, [], [], wanted, []).doc;
  // The native floor, where the mode keeps it in the hook file (Claude Code's drop-in).
  const floor = managedFloorTarget({}, spec);
  return floor?.inHookFile ? mergeFloorIntoHookDoc(doc, floor, []).doc : doc;
}

/** Puts back what an owned key held before our first write (or takes the key out). */
export function restoreOwnedKey(doc: JsonObject, rec: OwnedKeyRecord): void {
  if (rec.existed) jsonSet(doc, rec.key, structuredClone(rec.original));
  else jsonDelete(doc, rec.key, rec.createdParent);
}

/** Applies this run's whole keys to `doc`; returns the records the index keeps. */
export function applyOwnedKeys(doc: JsonObject, wanted: readonly ManagedOwnedKey[], prev: readonly OwnedKeyRecord[]): OwnedKeyRecord[] {
  const out: OwnedKeyRecord[] = [];
  const named = new Set(wanted.map((w) => w.key));
  // A key this run does not name keeps an earlier run's value, while the file still holds it.
  for (const rec of prev) if (!named.has(rec.key) && jsonEqual(jsonGet(doc, rec.key), rec.value)) out.push(rec);
  for (const w of wanted) {
    const have = jsonGet(doc, w.key);
    const rec = prev.find((r) => r.key === w.key);
    const ours = rec !== undefined && have !== undefined && jsonEqual(have, rec.value);
    if ('remove' in w) { if (ours) restoreOwnedKey(doc, rec!); continue; }
    if (have !== undefined && jsonEqual(have, w.value)) {
      // Already so: ours only when the index records us setting it.
      if (ours) out.push(rec!);
      continue;
    }
    const created = jsonSet(doc, w.key, structuredClone(w.value));
    out.push(ours
      ? { ...rec!, value: structuredClone(w.value) }
      : { key: w.key, value: structuredClone(w.value), existed: have !== undefined, original: have === undefined ? null : structuredClone(have as JsonObject[string]), createdParent: created });
  }
  return out;
}

/** The hook file's document as `apply` will leave it: our entries, settings keys and whole keys merged in, nothing else changed. */
function plannedHookDoc(spec: HookInstallModeSpec, binary: string, cur: SystemFile, known: readonly string[], prevSettings: readonly SettingRecord[], wanted: readonly ManagedOwnedKey[] = [], prevOwned: readonly OwnedKeyRecord[] = []): { doc: JsonObject; replaced: string[]; commands: string[]; settings: SettingRecord[]; ownedKeys: OwnedKeyRecord[] } {
  const base: JsonObject = cur.text === null ? (spec.shape.version !== undefined ? { version: spec.shape.version, hooks: {} } : {}) : parseJsonObject(cur.text, cur.path);
  const desired = managedDesiredEntries(spec, binary);
  const merged = mergeHookEntries(base, spec.shape, desired, managedOwnedTest(spec, binary, known));
  const doc = merged.doc;
  const settings: SettingRecord[] = [];
  for (const s of spec.settings) {
    if (s.file.id !== spec.file.id) throw new WriterError('unsupported', `${spec.file.id}: a settings key in another file (${s.file.id}) is not written here`);
    const have = jsonGet(doc, s.key);
    if (have === s.value) {
      // Already so: ours only when the index records us setting it.
      const rec = prevSettings.find((r) => r.key === s.key && r.value === s.value);
      if (rec) settings.push(rec);
      continue;
    }
    const createdTable = jsonSet(doc, s.key, s.value);
    settings.push({ key: s.key, value: s.value, line: '', original: have === undefined ? null : JSON.stringify(have), originalValue: have === undefined ? null : have, createdTable });
  }
  const ownedKeys = applyOwnedKeys(doc, wanted, prevOwned);
  return { doc, replaced: merged.replaced, commands: desired.map((d) => d.command), settings, ownedKeys };
}

const planned = (id: string, p: string, roles: PlannedFile['roles'], cur: SystemFile, doc: JsonObject, commands: string[], replaced: string[], settings: SettingRecord[], ownedKeys?: OwnedKeyRecord[]): ManagedPlannedFile => {
  const changed = cur.text === null || !jsonEqual(parseJsonObject(cur.text, p), doc);
  const after = changed ? serializeJson(doc, cur.text) : cur.text!;
  return { id, path: p, roles, before: cur.text, after, changed, diff: changed ? unifiedDiff(cur.text, after, p) : '', commands, replaced, denyRules: { owned: [], added: [], dropped: [] }, settings, ...(ownedKeys?.length ? { ownedKeys } : {}) };
};

/** A Claude Code, Cursor or Copilot CLI style managed writer, driven by its `hookInstall.managed` data. */
export function createManagedJsonWriter(def: ManagedJsonWriterDefinition, env: ManagedWriterEnv): ManagedWriter {
  const runtime = def.runtime;
  const now = () => env.now?.() ?? new Date();
  const spec = () => {
    const s = managedSpec(runtime, def.install);
    if (s.file.format !== 'json') throw new WriterError('unsupported', `${runtime} managed: ${s.file.format} is not written here`);
    // On Windows, Copilot CLI's entries carry `powershell` in place of `bash`.
    return managedSpecFor(s, env.binary);
  };
  const mcp = (): McpBridgeInstallModeSpec | null => {
    if (env.options?.mcpBridge === false) return null;
    // The governagents mcp bridge does not run on Windows yet: no managed MCP entry is written there.
    if (env.io) return null;
    const m = def.mcpBridge?.managed;
    return m && m.file.format === 'json' && m.file.scope === 'system' ? m : null;
  };
  const ownedMcp = (m: McpBridgeInstallModeSpec, known: readonly string[]) => {
    const set = new Set(known);
    return (e: unknown) => isOwnedMcpBridgeEntry(e, m, env.binary, set);
  };
  const st = () => managedStore(env, runtime);
  // A floor file of its own carries what the writer adds beside the floor (Copilot's routing keys and MCP allowlist).
  const floorTarget = (s: HookInstallModeSpec): ManagedFloorTarget | null => {
    // No Copilot managed-settings file on Windows, so no floor of its own is planned there.
    if (env.io && s.managedSettings && !s.nativeFloor) return null;
    const t = managedFloorTarget(env, s);
    return t && !t.inHookFile && def.floorExtras ? { ...t, ...def.floorExtras(env, t) } : t;
  };

  const plan = async (): Promise<ManagedPlan> => {
    const s = spec();
    const index = st().load();
    const hooksPath = managedFilePath(env, s.file);
    const cur = readSystemFile(env, hooksPath);
    const prev = index.entries[hooksPath]?.owned;
    const h = plannedHookDoc(s, env.binary, cur, prev?.commands ?? [], prev?.settings ?? [], def.ownedKeys?.(env) ?? [], prev?.ownedKeys ?? []);
    // The native floor, merged into the hook file (Claude Code) or planned as a file of its own (Copilot, opt-in).
    const floor = floorTarget(s);
    const inHook = floor?.inHookFile ? mergeFloorIntoHookDoc(h.doc, floor, prev?.denyRules ?? []) : null;
    if (inHook) h.doc = inHook.doc;
    const files: ManagedPlannedFile[] = [planned(s.file.id, hooksPath, ['hooks', ...(s.settings.length || h.ownedKeys.length ? (['settings'] as const) : [])], cur, h.doc, h.commands, h.replaced, h.settings, h.ownedKeys)];
    if (inHook) { files[0]!.roles.push('floor'); files[0]!.denyRules = inHook.denyRules; }
    const floorFile = floor && !floor.inHookFile ? planFloorFile(env, floor, index) : null;
    if (floorFile) files.push(floorFile);
    // The connector data's notes are written for macOS and Linux; on Windows the ones about root ownership do not apply.
    const notes: string[] = [...(s.notes ?? [])].filter((n) => !env.io || !POSIX_ONLY_NOTE.test(n));
    if (floor?.skipped.length) notes.push(`${floor.skipped.length} floor rule${floor.skipped.length === 1 ? '' : 's'} could not be written: ${floor.skipped.join(', ')}`);
    const m = mcp();
    if (m) {
      const mp = managedFilePath(env, m.file);
      if (mp === hooksPath) throw new WriterError('unsupported', `${runtime} managed: the MCP entry and the hooks share ${mp}; this writer keeps them in separate files`);
      const mcur = readSystemFile(env, mp);
      const rendered = renderMcpBridgeEntry(m, env.binary);
      const base: JsonObject = mcur.text === null ? {} : parseJsonObject(mcur.text, mp);
      const merged = mergeMcpServer(base, m.serversKey, m.serverNames, rendered.entry as JsonObject, ownedMcp(m, index.entries[mp]?.owned.mcpServers ?? []));
      const f = planned(m.file.id, mp, ['mcp'], mcur, merged.doc, [rendered.commandLine], merged.replaced, []);
      f.mcp = { name: merged.name, createdMap: merged.createdMap };
      files.push(f);
      notes.push(`the governagents mcp bridge is the MCP server "${merged.name}" in ${mp}, with a ${m.toolTimeoutSeconds}s tool timeout`);
    } else {
      notes.push(bridgeIsUserStep(def.label));
    }
    notes.push(...(def.notes?.(env, s) ?? []));
    for (const f of files) if (f.replaced.length) notes.push(`${f.path}: replaces ${f.replaced.length} earlier Govern Agents entr${f.replaced.length === 1 ? 'y' : 'ies'}`);
    const coverage = def.coverage ? await def.coverage(env, s, h.doc) : { state: 'covered' as const, detail: `${hooksPath} applies to every account on this machine` };
    return { runtime, mode: 'managed', binary: env.binary, files, changed: files.some((f) => f.changed), notes, coverage, floor: floor ? floorSummary(env, floor) : null };
  };

  const apply = (p: ManagedPlan): Promise<ManagedApplyResult> => withManagedLock(env, runtime, () => {
    if (p.runtime !== runtime || p.mode !== 'managed') throw new WriterError('conflict', `this plan is for ${p.runtime} ${p.mode}, not ${runtime} managed`);
    if (p.binary !== env.binary) throw new WriterError('conflict', `the plan names ${p.binary}, not ${env.binary}`);
    const s = spec();
    const store = st();
    const index = store.load();
    const result: ManagedApplyResult = { runtime, mode: 'managed', written: [], unchanged: [], backups: [] };
    const currents = p.files.map((f) => {
      const cur = readSystemFile(env, f.path);
      if (cur.text !== f.before) throw new WriterError('conflict', `${f.path} changed since the plan was made; run the command again`);
      return cur;
    });
    // Every directory is checked before the first write, so a refused one leaves every file as it was.
    for (const f of p.files) if (f.changed) refuseUnsafeDirectories(env, f.path);
    p.files.forEach((f, i) => {
      if (!f.changed) { result.unchanged.push(f.path); return; }
      // A floor file we created, emptied of ours because its opt-in is off, goes.
      if ((f as FloorPlannedFile).deleteFile) { deletePlannedFloorFile(env, index, f as FloorPlannedFile); store.save(index); (result.deleted ??= []).push(f.path); return; }
      const cur = currents[i]!;
      const at = now();
      let holdsOurs = false;
      if (cur.text !== null) {
        const doc = parseJsonObject(cur.text, f.path);
        const prev = index.entries[f.path]?.owned;
        holdsOurs = f.roles.includes('mcp')
          ? ownedMcpServerNames(doc, mcp()!.serversKey, ownedMcp(mcp()!, prev?.mcpServers ?? [])).length > 0
          : ownedCommandsByEvent(doc, s.shape, managedOwnedTest(s, env.binary, prev?.commands ?? [])).size > 0 || (f.roles.includes('floor') && (prev?.denyRules.length ?? 0) > 0);
      }
      const entry = recordOriginal(store, index, cur, runtime, at, holdsOurs, result.backups);
      // Recorded before the write, so a crash after it still knows what is ours.
      entry.owned = f.roles.includes('mcp')
        ? { commands: [], denyRules: [], floorVersion: null, mcpServers: f.commands, mcpCreatedMap: Boolean(entry.owned.mcpCreatedMap) || Boolean(f.mcp?.createdMap) }
        : { commands: f.commands, denyRules: f.denyRules.owned, floorVersion: f.roles.includes('floor') && f.denyRules.owned.length ? p.floor?.catalogVersion ?? null : null, settings: f.settings, ...(f.ownedKeys?.length ? { ownedKeys: f.ownedKeys } : {}), ...(f.listEntries?.length ? { listEntries: f.listEntries } : {}) };
      index.entries[f.path] = entry;
      store.save(index);
      writeSystemFile(env, f.path, f.after);
      entry.applied = { sha256: sha256Of(Buffer.from(f.after, 'utf8')), at: at.toISOString() };
      store.save(index);
      result.written.push(f.path);
    });
    return result;
  });

  const remove = (): Promise<ManagedRemoveResult> => withManagedLock(env, runtime, () => {
    const s = spec();
    const store = st();
    const index = store.load();
    const result: ManagedRemoveResult = { runtime, mode: 'managed', restored: [], deleted: [], edited: [], untouched: [], skipped: [] };
    const hooksPath = managedFilePath(env, s.file);
    const m = !env.io && def.mcpBridge?.managed && def.mcpBridge.managed.file.format === 'json' ? def.mcpBridge.managed : null;
    const mcpPath = m ? managedFilePath(env, m.file) : null;
    const files = new Set<string>([hooksPath, ...(mcpPath ? [mcpPath] : []), ...Object.values(index.entries).filter((e) => e.runtime === runtime).map((e) => e.path)]);
    for (const file of files) {
      const entry = index.entries[file];
      const done = () => { delete index.entries[file]; store.save(index); };
      let cur: SystemFile;
      try { cur = readSystemFile(env, file); } catch (e) { result.skipped.push({ path: file, reason: (e as Error).message }); continue; }
      if (cur.bytes === null) { result.untouched.push(file); if (entry) done(); continue; }
      const sha = sha256Of(cur.bytes);
      if (entry && entry.original.clean && sha === entry.original.sha256) { result.untouched.push(file); done(); continue; }
      if (entry && entry.original.clean && sha === entry.applied.sha256) {
        if (entry.original.sha256 === 'absent') { removeSystemFile(env, file); result.deleted.push(file); done(); continue; }
        const bytes = entry.original.backup ? store.store.readCopy(entry.original.backup) : null;
        if (bytes && sha256Of(bytes) === entry.original.sha256) { writeSystemFile(env, file, bytes); result.restored.push(file); done(); continue; }
      }
      let doc: JsonObject;
      try { doc = parseJsonObject(cur.text!, file); } catch (e) { result.skipped.push({ path: file, reason: (e as Error).message }); continue; }
      let next: JsonObject;
      let removed = 0;
      if (m && file === mcpPath) {
        const r = removeMcpServers(doc, m.serversKey, ownedMcp(m, entry?.owned.mcpServers ?? []), entry?.owned.mcpCreatedMap ?? false);
        next = r.doc;
        removed = r.removed.length;
      } else {
        const r = removeHookEntries(doc, s.shape, managedOwnedTest(s, env.binary, entry?.owned.commands ?? []));
        next = r.doc;
        removed = r.removed.length;
        // Our floor rules (the drop-in's, or Copilot's managed-settings file's), before the keys whose parent they share.
        const floorKey = managedFloorTarget({}, s)?.key;
        if (floorKey) { const fl = removeFloorRules(next, floorKey, entry?.owned.denyRules ?? []); next = fl.doc; removed += fl.removed; }
        for (const rec of entry?.owned.settings ?? []) {
          if (!jsonEqual(jsonGet(next, rec.key), rec.value)) continue;
          if (rec.original === null) jsonDelete(next, rec.key, rec.createdTable);
          else jsonSet(next, rec.key, rec.originalValue as JsonObject[string]);
          removed += 1;
        }
        for (const rec of entry?.owned.ownedKeys ?? []) {
          if (!jsonEqual(jsonGet(next, rec.key), rec.value)) continue;
          restoreOwnedKey(next, rec);
          removed += 1;
        }
        // Our entries in a list the organization may share (allowedMcpServers); theirs stay.
        for (const rec of entry?.owned.listEntries ?? []) removed += removeListEntries(next, rec);
      }
      if (removed === 0) { result.untouched.push(file); if (entry) done(); continue; }
      // A file we created that now holds nothing (or only the empty shape) goes.
      const empty = Object.keys(next).every((k) => (k === 'version' && s.shape.version !== undefined) || (k === 'hooks' && isObject(next.hooks) && Object.keys(next.hooks).length === 0));
      if (entry?.original.sha256 === 'absent' && empty) { removeSystemFile(env, file); result.deleted.push(file); done(); continue; }
      const text = serializeJson(next, cur.text);
      writeSystemFile(env, file, text);
      if (entry && sha256Of(Buffer.from(text, 'utf8')) === entry.original.sha256) result.restored.push(file);
      else result.edited.push(file);
      done();
    }
    return result;
  });

  const verify = async (): Promise<ManagedVerifyResult> => {
    const s = spec();
    const index = st().load();
    const checks: VerifyCheck[] = [...binaryChecks(env)];
    const hooksPath = managedFilePath(env, s.file);
    const owner = rootOwnedChain(env, hooksPath);
    let ours: JsonObject | null = null;
    if (owner.missing) checks.push({ id: `file:${hooksPath}`, ok: false, detail: `${hooksPath} does not exist`, path: hooksPath });
    else {
      checks.push({ id: 'owner', ok: owner.problems.length === 0, detail: owner.problems.length === 0 ? (env.io ? `${hooksPath} and every folder above it pass the administrator-only check (only SYSTEM, Administrators and TrustedInstaller can change them)` : `${hooksPath} and every directory above it are owned by root and not writable by group or others`) : `${owner.problems[0]!.path} is ${owner.problems[0]!.problem}, so a user could change the managed hooks (${owner.problems[0]!.fix})`, path: owner.problems[0]?.path ?? hooksPath });
      try { const cur = readSystemFile(env, hooksPath); ours = parseJsonObject(cur.text!, hooksPath); } catch (e) { checks.push({ id: `file:${hooksPath}`, ok: false, detail: (e as Error).message, path: hooksPath }); }
      if (ours) checks.push(...hookChecks(s, env.binary, ours, index.entries[hooksPath]?.owned.commands ?? [], hooksPath));
    }
    const m = mcp();
    if (m) {
      const mp = managedFilePath(env, m.file);
      let mdoc: JsonObject | null = null;
      try { const c = readSystemFile(env, mp); mdoc = c.text === null ? null : parseJsonObject(c.text, mp); } catch (e) { checks.push({ id: 'mcp', ok: false, detail: (e as Error).message, path: mp }); }
      if (mdoc) {
        const rendered = renderMcpBridgeEntry(m, env.binary);
        const names = ownedMcpServerNames(mdoc, m.serversKey, ownedMcp(m, index.entries[mp]?.owned.mcpServers ?? []));
        const map = mdoc[m.serversKey] as JsonObject | undefined;
        const exact = names.find((n) => jsonEqual(map![n], rendered.entry));
        checks.push({ id: 'mcp', ok: exact !== undefined, detail: exact !== undefined ? `${m.serversKey}.${exact} runs ${rendered.commandLine}` : `${mp} has no governagents mcp entry as the installer writes it`, path: mp });
      }
    }
    // The native floor in force where it is written, and none of ours left where its opt-in is off.
    const floor = floorTarget(s);
    if (floor && (!floor.inHookFile || ours)) checks.push(...floorChecks(env, floor, ours));
    if (def.verify) checks.push(...(await def.verify(env, s)));
    const coverage = def.coverage ? await def.coverage(env, s, ours) : { state: 'covered' as const, detail: `${hooksPath} applies to every account on this machine` };
    return { runtime, mode: 'managed', ok: checks.every((c) => c.ok), checks, coverage };
  };

  return { runtime, mode: 'managed', plan, apply, remove, verify };
}

/** Each desired entry exactly once, the settings keys, and no other Govern Agents hook beside ours. */
export function hookChecks(s: HookInstallModeSpec, binary: string, doc: JsonObject, known: readonly string[], file: string): VerifyCheck[] {
  const checks: VerifyCheck[] = [];
  const owned = managedOwnedTest(s, binary, known);
  const byEvent = ownedCommandsByEvent(doc, s.shape, owned);
  const hooks = isObject(doc.hooks) ? doc.hooks : {};
  for (const d of managedDesiredEntries(s, binary)) {
    const list = Array.isArray(hooks[d.event]) ? (hooks[d.event] as unknown[]) : [];
    const exact = s.shape.grouping === 'flat'
      ? list.some((e) => jsonEqual(e, d.entry))
      : list.some((g) => isObject(g) && Array.isArray(g.hooks) && (d.matcher === undefined ? !('matcher' in g) : g.matcher === d.matcher) && g.hooks.some((h) => jsonEqual(h, d.entry)));
    const mine = byEvent.get(d.event) ?? [];
    checks.push({ id: `hook:${d.event}`, ok: exact, detail: exact ? `${d.event} runs ${d.command}` : mine.length ? `${d.event} has an entry of ours that differs from what the installer writes` : `${d.event} has no Govern Agents entry`, path: file });
    if (mine.length > 1) checks.push({ id: `duplicate:${d.event}`, ok: false, detail: `${d.event} runs the Govern Agents hook ${mine.length} times, so each call is decided ${mine.length} times`, path: file });
  }
  for (const st of s.settings) {
    const have = jsonGet(doc, st.key);
    checks.push({ id: `setting:${st.key}`, ok: jsonEqual(have, st.value), detail: jsonEqual(have, st.value) ? `${st.key} is ${JSON.stringify(st.value)}` : `${file} sets ${st.key} to ${have === undefined ? 'nothing' : JSON.stringify(have)}; the managed install needs ${JSON.stringify(st.value)}`, path: file, ...(have !== undefined ? { fault: 'disabled' as const } : {}) });
  }
  const foreign = [...ownedCommandsByEvent(doc, s.shape, (c) => typeof c === 'string' && looksLikeOurHook(c) && !owned(c)).values()].flat();
  if (foreign.length) checks.push({ id: 'other-swayantra-entries', ok: false, detail: `other Govern Agents hook entries are registered too (${foreign[0]}); remove them, or each call is checked twice`, path: file });
  return checks;
}
