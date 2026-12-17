/**
 * Per-OS path tables: where each runtime's
 * config files live, where the binary is installed, and where Govern Agents
 * keeps its backups and locks. Every writer (`../writers/`), `doctor`
 * and `scan` read paths from here, never from a literal of their own.
 *
 *   - `configFiles` is keyed by the `HookInstallFile.id` the connector data
 *     names (`claude-code.settings.user`). A `home` file sits under the home
 *     directory unless one of its `overrides` applies (an environment variable
 *     the runtime documents, set to an absolute directory: the first one set
 *     wins); a `project` file under the project root; a `system` file at its
 *     absolute path on this OS.
 *   - `runtimes` says where to look for a runtime's binaries and config
 *     directories, for `detect` and `scan`.
 *
 * `darwin.ts` and `linux.ts` are the tables; this adds the Windows table
 * (`windows-table.ts`, not `windows.ts`: that file is in the hook graph, and
 * this one's types import `@governagents/connectors`) with the same interface,
 * and this adds the Codex and Copilot entries.
 *
 * The path functions below pick the path rules from the home
 * directory itself: a Windows home (`C:\Users\ada`, from `FOLDERID_Profile`)
 * is joined with `path.win32`, its environment overrides are looked up with
 * Windows's case rule, and an override must be a drive or UNC path; a POSIX
 * home never looks like one, so macOS and Linux are unchanged.
 *
 * Track this adds the `Platform` interface (`./host.ts`, re-exported below):
 * the account, the machine config path, the state directory, the 0600 rule,
 * the admin-only rule, program resolution, file identity, environment lookup
 * and the locked, atomic state writes, with the POSIX implementation in
 * `./posix.ts` and the Windows one in `./windows.ts` over `./win32-ffi.ts`.
 * The hook imports `./host.ts` directly (this file is not in the hook graph).
 *
 * Pure apart from `os.homedir()` in `defaultPathContext`, and the state folder rule and the user install, which look
 * at what exists (`PathContext.exists`; the file system by default).
 */
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import * as path from 'node:path';
import type { HookInstallFile, HookInstallScope } from '@governagents/connectors';
import { DARWIN } from './darwin';
import { LINUX } from './linux';
import { resolveStateDir, userInstallBinaryIn, type StateDirExists } from './state-dir';
import { windowsEnvGet } from './windows';
import { isWindowsPath } from './windows-paths';
import { WINDOWS } from './windows-table';

export { DEFAULT_LOCK_WAIT_MS, LockTimeoutError, loadHostPlatform, type AccountResult, type FileIdentity, type HostLoad, type OsAccount, type Platform, type PrivateFileCheck, type PrivateFiles, type ProgramShell, type TrustCheck } from './host';
export { posixPlatform } from './posix';
export { windowsEnvGet, windowsPlatform, type Win32, type WindowsPlatform } from './windows';
export { isUnderWindowsPath, isWindowsPath, sameWindowsPath, windowsPathKey } from './windows-paths';

export type PlatformOs = 'darwin' | 'linux' | 'win32';

/** An environment variable that moves a home-rooted file: `<$env>/<path>` when it is set to an absolute directory. */
export interface ConfigOverride {
  env: string;
  path: string;
}

export interface ConfigFileLocation {
  scope: HookInstallScope;
  /** Relative to the home directory (`home`) or the project root (`project`); absolute (`system`). */
  path: string;
  overrides?: readonly ConfigOverride[];
  /** The documentation the location comes from, with the date read. */
  source: string;
}

/** A runtime's config directory; `env` moves it, as for a config file. */
export interface RuntimeConfigDir {
  path: string;
  env?: string;
}

export interface RuntimeLocations {
  /** Executable names looked up on PATH and in `searchDirs`, in order. */
  binaries: readonly string[];
  /** Directories searched after PATH (`~/` is the home directory). */
  searchDirs: readonly string[];
  /** App bundles that mean the runtime is installed (`~/` is the home directory). */
  apps: readonly string[];
  configDirs: readonly RuntimeConfigDir[];
  /** The arguments that print the version. */
  versionArgs: readonly string[];
}

export interface PlatformTable {
  os: PlatformOs;
  /**
   * Relative to the home directory: `.governagents`. The path functions below resolve it, and `backupsDir`, `locksDir`
   * and the POSIX `userInstallPath` under it, through the state folder rule (`./state-dir.ts`): an install from before
   * the rename whose only folder is `.swayantra` gets the same files there.
   */
  stateDir: string;
  /** Relative to the home directory, or to `FOLDERID_LocalAppData` when `userInstallRoot` says so. */
  userInstallPath: string;
  /** Windows: the user install from before the rename (same root), used while it exists. */
  legacyUserInstallPath?: string;
  /** Where `userInstallPath` is rooted (default `home`): Windows installs under `<LOCALAPPDATA>\Programs`. */
  userInstallRoot?: 'home' | 'local-app-data';
  backupsDir: string;
  locksDir: string;
  configFiles: Readonly<Record<string, ConfigFileLocation>>;
  runtimes: Readonly<Record<string, RuntimeLocations>>;
}

/** The home directory, the environment the runtime documents overrides in, and (repo mode) the project root. */
export interface PathContext {
  home: string;
  env: Readonly<Record<string, string | undefined>>;
  projectDir?: string;
  /**
   * Absent: their defaults under
   * the profile (`AppData\Local`, `AppData\Roaming`).
   */
  knownFolders?: { localAppData?: string; roamingAppData?: string };
  /** Test seam: whether a path exists, for the state folder rule and the user install (default: the file system). */
  exists?: StateDirExists;
}

/** The POSIX tables. The Windows table is `WINDOWS_TABLE`, whose Codex and Copilot CLI files this adds. */
export const PLATFORM_TABLES: Readonly<Record<'darwin' | 'linux', PlatformTable>> = Object.freeze({ darwin: DARWIN, linux: LINUX });

/** The Windows path table (`./windows-table.ts`). */
export const WINDOWS_TABLE: PlatformTable = WINDOWS;

/** The table for an OS (`process.platform` by default); `win32` is the Windows table. */
export function platformFor(os: string = process.platform): PlatformTable {
  if (os === 'darwin' || os === 'linux') return PLATFORM_TABLES[os];
  if (os === 'win32' || os === 'windows') return WINDOWS_TABLE;
  throw new Error(`governagents: no path table for ${os}`);
}

/** The path rules of a home: `path.win32` for a Windows home, `path.posix` otherwise. */
export function pathApiFor(home: string): typeof path.posix {
  return isWindowsPath(home) ? path.win32 : path.posix;
}

/** The path rules of a table's files: `path.win32` for the Windows table. */
export function tablePathApi(t: Pick<PlatformTable, 'os'>): typeof path.posix {
  return t.os === 'win32' ? path.win32 : path.posix;
}

/** An environment variable by the home's OS rule: Windows names ignore case. */
function envOf(ctx: PathContext, name: string): string | undefined {
  return isWindowsPath(ctx.home) ? windowsEnvGet(ctx.env, name) : ctx.env[name];
}

/** An absolute path by the home's OS rule: on Windows a drive or UNC path (a `\x` rooted path is relative to a drive). */
function isAbsoluteFor(ctx: PathContext, p: string): boolean {
  return isWindowsPath(ctx.home) ? isWindowsPath(p) : path.posix.isAbsolute(p);
}

/** This account's home and environment. */
export function defaultPathContext(projectDir?: string): PathContext {
  return { home: homedir(), env: process.env, ...(projectDir ? { projectDir } : {}) };
}

function checkHome(ctx: PathContext): string {
  if (!(isWindowsPath(ctx.home) || path.posix.isAbsolute(ctx.home))) throw new Error(`the home directory must be an absolute path, not ${JSON.stringify(ctx.home)}`);
  return ctx.home;
}

/** A `~/`-relative entry of a table (`~\` too for a Windows home), resolved. */
export function expandHome(p: string, ctx: PathContext): string {
  if (p === '~') return checkHome(ctx);
  const tilde = p.startsWith('~/') || (isWindowsPath(ctx.home) && p.startsWith('~\\'));
  return tilde ? pathApiFor(ctx.home).join(checkHome(ctx), p.slice(2)) : p;
}

const underHome = (rel: string, ctx: PathContext) => pathApiFor(ctx.home).join(checkHome(ctx), rel);

/** The state folder (`~/.governagents`, or an existing `~/.swayantra`: `./state-dir.ts`). */
export const stateDir = (_t: PlatformTable, ctx: PathContext) => resolveStateDir(checkHome(ctx), ctx.exists);
/** A table path under `t.stateDir`, rebased onto the state folder the rule picks. */
const underState = (t: PlatformTable, rel: string, ctx: PathContext) => {
  const sub = rel.startsWith(t.stateDir) ? rel.slice(t.stateDir.length).replace(/^[\\/]+/, '') : rel;
  return sub ? pathApiFor(ctx.home).join(stateDir(t, ctx), sub) : stateDir(t, ctx);
};
/**
 * The user install: POSIX, `bin/governagents` under the state folder (`bin/swayantra` where only that exists); Windows, under `FOLDERID_LocalAppData`: the install from before the rename while it exists, else the new one.
 */
export const userInstallPath = (t: PlatformTable, ctx: PathContext) => {
  if (t.userInstallRoot !== 'local-app-data') return userInstallBinaryIn(stateDir(t, ctx), ctx.exists);
  const api = pathApiFor(ctx.home);
  const root = ctx.knownFolders?.localAppData ?? api.join(checkHome(ctx), 'AppData', 'Local');
  if (t.legacyUserInstallPath) {
    const legacy = api.join(root, t.legacyUserInstallPath);
    try { if ((ctx.exists ?? existsSync)(legacy)) return legacy; } catch { /* the new path */ }
  }
  return api.join(root, t.userInstallPath);
};
export const backupsDir = (t: PlatformTable, ctx: PathContext) => underState(t, t.backupsDir, ctx);
export const locksDir = (t: PlatformTable, ctx: PathContext) => underState(t, t.locksDir, ctx);
/** `FOLDERID_RoamingAppData` on Windows (`<profile>\AppData\Roaming` when the context has none). */
export const roamingAppDataDir = (ctx: PathContext) => ctx.knownFolders?.roamingAppData ?? pathApiFor(ctx.home).join(checkHome(ctx), 'AppData', 'Roaming');

/** The override directory that applies, or null. Only an absolute value counts: a relative one would depend on the working directory. */
function overrideDir(o: ConfigOverride, ctx: PathContext): string | null {
  const v = envOf(ctx, o.env);
  return v && isAbsoluteFor(ctx, v) ? pathApiFor(ctx.home).join(v, o.path) : null;
}

/** Every path a location may resolve to on this machine, the one that applies first. `doctor` shows the rest. */
export function configFileCandidates(loc: ConfigFileLocation, ctx: PathContext): string[] {
  switch (loc.scope) {
    case 'system':
      return [loc.path];
    case 'project':
      if (!ctx.projectDir || !isAbsoluteFor(ctx, ctx.projectDir)) throw new Error('a project file needs the project root (an absolute path)');
      return [pathApiFor(ctx.home).join(ctx.projectDir, loc.path)];
    case 'home': {
      const over = (loc.overrides ?? []).map((o) => overrideDir(o, ctx)).filter((p): p is string => p !== null);
      return [...over, underHome(loc.path, ctx)];
    }
  }
}

/** The path of a config file by its id. Throws for an id this OS's table does not have. */
export function resolveConfigFile(t: PlatformTable, id: string, ctx: PathContext): string {
  const loc = t.configFiles[id];
  if (!loc) throw new Error(`no ${t.os} path for ${id} (packages/cli/src/platform/${t.os}.ts)`);
  return configFileCandidates(loc, ctx)[0]!;
}

/**
 * The path of a file a connector's `hookInstall` names. The table must have
 * its id, and its scope must agree with the data's: a mismatch is a bug in
 * one of them, never something to guess around.
 */
export function resolveInstallFile(t: PlatformTable, file: HookInstallFile, ctx: PathContext): string {
  const loc = t.configFiles[file.id];
  if (!loc) throw new Error(`no ${t.os} path for ${file.id} (packages/cli/src/platform/${t.os}.ts)`);
  if (loc.scope !== file.scope) throw new Error(`${file.id}: the ${t.os} table says ${loc.scope}, the connector data says ${file.scope}`);
  return resolveConfigFile(t, file.id, ctx);
}

/** A runtime's config directory on this machine (the first override set, else the default). */
export function runtimeConfigDir(dir: RuntimeConfigDir, ctx: PathContext): string {
  const v = dir.env ? envOf(ctx, dir.env) : undefined;
  return v && isAbsoluteFor(ctx, v) ? v : expandHome(dir.path, ctx);
}
