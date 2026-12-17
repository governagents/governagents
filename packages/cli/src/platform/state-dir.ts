/**
 * The per-user state folder and the product's command names (the Govern Agents rename, Stage B part 2).
 *
 * The product was called SwaYantra, and its per-user state lived in `~/.swayantra` (Windows: `<profile>\.swayantra`).
 * It is now `~/.governagents`, by one rule that every path under it goes through (`resolveStateDir`):
 *
 *   1. `~/.governagents` when it exists;
 *   2. else `~/.swayantra` when it exists (an existing install keeps working untouched);
 *   3. else `~/.governagents` (a new install).
 *
 * `migrateStateDir` moves an existing install over. Only the explicit commands run it (`init`, `update`; the
 * installers `install.sh` and `install.ps1` do the same in shell), never the hook, whose hot path only reads the rule
 * above (at most two `stat` calls). When `~/.swayantra` is a real folder and `~/.governagents` does not exist, it
 * renames the folder and leaves `~/.swayantra` as a link to the new one (POSIX: a relative symbolic link; Windows: a
 * directory junction, which needs no elevation), so the absolute paths written earlier still resolve: the hook
 * commands in the agents' settings (`~/.swayantra/bin/swayantra hook …`), `keyPath` in the config, and the backup
 * indexes. Then `ensureBinAliases` makes sure the user install's `bin/` has both command names. A step that fails is
 * a warning in the outcome and never stops the command (a failed safety step is logged, and the
 * work carries on); a failed link puts the folder back, so nothing written earlier stops resolving.
 *
 * In the hook graph (`../hook/config.ts` reads it): Node built-ins only.
 */
import { existsSync, linkSync, lstatSync, renameSync, symlinkSync } from 'node:fs';
import * as path from 'node:path';

/** The command a user runs, and its binary's file name. */
export const CLI_NAME = 'governagents';
/** The product's earlier command name, still installed beside it (hard link, symlink or copy) and still dispatched. */
export const LEGACY_CLI_NAME = 'swayantra';
/** The hook alias (`bin/governagents.ts` `ALIASES`) and its earlier name. */
export const HOOK_ALIAS_NAME = `${CLI_NAME}-hook`;
export const LEGACY_HOOK_ALIAS_NAME = `${LEGACY_CLI_NAME}-hook`;
/** Every name the user install's `bin/` keeps beside the binary, the binary's own name first. */
export const USER_BIN_NAMES: readonly string[] = Object.freeze([CLI_NAME, HOOK_ALIAS_NAME, LEGACY_CLI_NAME, LEGACY_HOOK_ALIAS_NAME]);

/** Windows: the binary in a new user install, and its name before the rename (an install updated in place, the managed install). */
export const WINDOWS_EXE_NAME = `${CLI_NAME}.exe`;
export const LEGACY_WINDOWS_EXE_NAME = `${LEGACY_CLI_NAME}.exe`;
/** Windows: the native hook launcher beside each (`native/windows-hook-launcher.c` runs the runtime its own name picks). */
export const WINDOWS_HOOK_LAUNCHER_NAME = `${HOOK_ALIAS_NAME}.exe`;
export const LEGACY_WINDOWS_HOOK_LAUNCHER_NAME = `${LEGACY_HOOK_ALIAS_NAME}.exe`;
/**
 * The launcher that runs the Windows `binary`: `swayantra-hook.exe` beside a `swayantra.exe`, else `governagents-hook.exe`.
 * A launcher's own path (what doctor reads back from the hook entries) names itself.
 */
export const windowsHookLauncherName = (binary: string): string => {
  const base = path.win32.basename(binary).toLowerCase();
  return base === LEGACY_WINDOWS_EXE_NAME || base === LEGACY_WINDOWS_HOOK_LAUNCHER_NAME ? LEGACY_WINDOWS_HOOK_LAUNCHER_NAME : WINDOWS_HOOK_LAUNCHER_NAME;
};
/** The launcher's path beside the Windows `binary`. */
export const windowsHookLauncherPath = (binary: string): string => path.win32.join(path.win32.dirname(binary), windowsHookLauncherName(binary));
/** Whether a Windows path's file name is a native hook launcher's (either name, any case). */
export const isWindowsHookLauncherName = (file: string): boolean => /^(?:governagents|swayantra)-hook\.exe$/i.test(path.win32.basename(file));

/** The state folder under the home directory. */
export const STATE_DIR_NAME = '.governagents';
/** The earlier state folder: used while it is the only one (rule 2), and left as a link by the migration. */
export const LEGACY_STATE_DIR_NAME = '.swayantra';

/** Whether a path exists (links followed). Test seam. */
export type StateDirExists = (p: string) => boolean;

const realExists: StateDirExists = (p) => existsSync(p);

/** A Windows home (`C:\Users\ada`, `\\server\share\ada`) joins with `path.win32`; every other with `path.posix`. */
function apiFor(home: string): typeof path.posix {
  return /^[A-Za-z]:[\\/]/.test(home) || /^\\\\[^\\]/.test(home) ? path.win32 : path.posix;
}

/** The state folder's name under `home`, by the rule above. An unreadable home is the new name. */
export function stateDirName(home: string, exists: StateDirExists = realExists): string {
  const api = apiFor(home);
  try {
    if (exists(api.join(home, STATE_DIR_NAME))) return STATE_DIR_NAME;
    if (exists(api.join(home, LEGACY_STATE_DIR_NAME))) return LEGACY_STATE_DIR_NAME;
  } catch { /* unreadable: the new name */ }
  return STATE_DIR_NAME;
}

/** The state folder under `home`, by the rule above: `~/.governagents`, or an existing `~/.swayantra`. */
export function resolveStateDir(home: string, exists: StateDirExists = realExists): string {
  return apiFor(home).join(home, stateDirName(home, exists));
}

/**
 * A path under the state folder, by the rule above: `stateFile(home, 'keys', 'agent.pem')` is
 * `~/.governagents/keys/agent.pem`, or `~/.swayantra/keys/agent.pem` while that is the only folder.
 */
export function stateFile(home: string, ...parts: string[]): string {
  return apiFor(home).join(resolveStateDir(home), ...parts);
}

/**
 * POSIX: the user install's binary under the state folder: `bin/governagents`, or `bin/swayantra` where only that
 * exists (an install from before the rename whose `bin/` has not been given the new name yet).
 */
export function userInstallBinaryIn(stateDir: string, exists: StateDirExists = realExists): string {
  const api = apiFor(stateDir);
  const current = api.join(stateDir, 'bin', CLI_NAME);
  const legacy = api.join(stateDir, 'bin', LEGACY_CLI_NAME);
  try { if (!exists(current) && exists(legacy)) return legacy; } catch { /* the new name */ }
  return current;
}

// ---------------------------------------------------------------------------
// The migration (init, update; never the hook)
// ---------------------------------------------------------------------------

export type StateEntryKind = 'dir' | 'file' | 'link' | null;

/** The file calls the migration makes. Every failure throws. Test seam: a fake filesystem. */
export interface StateMigrationFs {
  /** What `p` is, without following a link; null when missing. */
  kind(p: string): StateEntryKind;
  rename(from: string, to: string): void;
  /** A link at `link` to the folder `target` (POSIX: relative to the link's folder; Windows: a junction to the absolute path). */
  linkDir(target: string, link: string, windows: boolean): void;
  /** A hard link `link` to `file`. */
  hardLink(file: string, link: string): void;
}

export const realStateMigrationFs: StateMigrationFs = {
  kind(p) {
    try {
      const st = lstatSync(p);
      return st.isSymbolicLink() ? 'link' : st.isDirectory() ? 'dir' : 'file';
    } catch (e) {
      // Windows: lstat reports a junction as a symbolic link; anything unreadable other than missing is reported as a file,
      // which the migration leaves alone.
      return (e as NodeJS.ErrnoException)?.code === 'ENOENT' || (e as NodeJS.ErrnoException)?.code === 'ENOTDIR' ? null : 'file';
    }
  },
  rename: (from, to) => renameSync(from, to),
  linkDir: (target, link, windows) => symlinkSync(windows ? target : path.basename(target), link, windows ? 'junction' : 'dir'),
  hardLink: (file, link) => linkSync(file, link),
};

export type StateMigrationOutcome =
  /** `~/.swayantra` was renamed to `~/.governagents` and left as a link to it. */
  | { kind: 'migrated'; from: string; to: string; warnings: string[] }
  /** Nothing to move: `~/.governagents` is in use already, or neither folder exists yet (a new install). */
  | { kind: 'current'; dir: string; warnings: string[] }
  /** It could not move, and carries on with `~/.swayantra` (each step's failure is in `warnings`). */
  | { kind: 'kept-legacy'; dir: string; warnings: string[] };

const errText = (e: unknown): string => {
  if (e instanceof Error) {
    const code = (e as NodeJS.ErrnoException).code;
    return code && !e.message.includes(code) ? `${e.message} (${code})` : e.message;
  }
  return String(e);
};

/**
 * Moves `<home>/.swayantra` to `<home>/.governagents` and leaves the old path as a link to it, then gives the user
 * install's `bin/` both command names (`ensureBinAliases`). Never throws: every failure is a warning, and the state
 * folder to use afterwards is the outcome's (`to` or `dir`).
 */
export function migrateStateDir(home: string, opts: { fs?: StateMigrationFs; windows?: boolean } = {}): StateMigrationOutcome {
  const fs = opts.fs ?? realStateMigrationFs;
  const api = apiFor(home);
  const windows = opts.windows ?? api === path.win32;
  const next = api.join(home, STATE_DIR_NAME);
  const legacy = api.join(home, LEGACY_STATE_DIR_NAME);
  const warnings: string[] = [];
  const kind = (p: string): StateEntryKind => { try { return fs.kind(p); } catch { return 'file'; } };
  const withAliases = <T extends StateMigrationOutcome>(o: T, dir: string): T => {
    o.warnings.push(...ensureBinAliases(api.join(dir, 'bin'), { fs }));
    return o;
  };

  const nextKind = kind(next);
  const legacyKind = kind(legacy);
  if (nextKind !== null) {
    if (nextKind === 'dir' && legacyKind === 'dir') warnings.push(`both ${next} and ${legacy} exist as folders; ${next} is used, and ${legacy} was left as it is (move what you still need from it, then remove it)`);
    return withAliases({ kind: 'current', dir: next, warnings }, next);
  }
  if (legacyKind === null) return { kind: 'current', dir: next, warnings };
  if (legacyKind !== 'dir') {
    // A link with nothing behind it at the new name, or a file: nothing to move.
    warnings.push(`${legacy} is ${legacyKind === 'link' ? 'a link' : 'not a folder'}, so it was not moved to ${next}`);
    return { kind: 'kept-legacy', dir: legacy, warnings };
  }
  try {
    fs.rename(legacy, next);
  } catch (e) {
    warnings.push(`could not rename ${legacy} to ${next} (${errText(e)}); ${legacy} is still used`);
    return withAliases({ kind: 'kept-legacy', dir: legacy, warnings }, legacy);
  }
  try {
    fs.linkDir(next, legacy, windows);
  } catch (e) {
    // Without the link, the paths written earlier (hook commands, key paths) would not resolve: put the folder back.
    try {
      fs.rename(next, legacy);
      warnings.push(`could not leave ${legacy} as a ${windows ? 'junction' : 'link'} to ${next} (${errText(e)}), so it was moved back; ${legacy} is still used`);
      return withAliases({ kind: 'kept-legacy', dir: legacy, warnings }, legacy);
    } catch (e2) {
      warnings.push(`could not leave ${legacy} as a ${windows ? 'junction' : 'link'} to ${next} (${errText(e)}), nor move it back (${errText(e2)}): paths written under ${legacy} do not resolve until ${next} is moved back or linked there`);
      return withAliases({ kind: 'migrated', from: legacy, to: next, warnings }, next);
    }
  }
  return withAliases({ kind: 'migrated', from: legacy, to: next, warnings }, next);
}

/**
 * POSIX: in the user install's `bin/` (`install.sh` puts the binary there), make every one of `USER_BIN_NAMES` that is
 * missing a hard link to the binary that is there (`governagents`, else `swayantra`). A missing `bin/` or binary is
 * nothing to do (Homebrew, npm or a managed install). Windows keeps its binary elsewhere: nothing to do. Returns the
 * warnings; never throws.
 */
export function ensureBinAliases(binDir: string, opts: { fs?: StateMigrationFs } = {}): string[] {
  if (apiFor(binDir) === path.win32) return [];
  const fs = opts.fs ?? realStateMigrationFs;
  const kind = (p: string): StateEntryKind => { try { return fs.kind(p); } catch { return 'file'; } };
  const binary = [CLI_NAME, LEGACY_CLI_NAME].map((n) => path.posix.join(binDir, n)).find((p) => kind(p) === 'file');
  if (!binary) return [];
  const warnings: string[] = [];
  for (const name of USER_BIN_NAMES) {
    const p = path.posix.join(binDir, name);
    if (kind(p) !== null) continue;
    try { fs.hardLink(binary, p); } catch (e) { warnings.push(`could not link ${p} to ${binary} (${errText(e)})`); }
  }
  return warnings;
}
