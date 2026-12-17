/**
 * Program resolution on Windows (,
 * "`ecd1` on Windows"): which file a shell runs for a command word, from
 * `PATH`, `PATHEXT` and the shell's own rule, as the hook's digest binds it
 * and `governagents exec` re-checks it.
 *
 * The rules, per shell (the shell is taken from the runtime and the Windows
 * capture on the laptop only, `../hook/ecd-windows.ts`; nothing new is sent):
 *
 *   - **cmd.** "The current directory is always searched before the
 *     directories specified in the command path", then the `PATH` entries in
 *     order (learn.microsoft.com/windows-server/administration/windows-commands/path,
 *     read 2026-10-20). A word without one of the `PATHEXT` extensions is
 *     tried with each of them; with `PATHEXT` unset, the page's default
 *     precedence: `.exe`, `.com`, `.bat`, `.cmd`.
 *   - **PowerShell.** "PowerShell doesn't run executable commands, including
 *     PowerShell scripts and native commands, unless the command is located
 *     in a path listed in the `$Env:PATH` environment variable", so the
 *     current directory is not searched (`.\x` names it); the extensions are
 *     `PATHEXT`'s, and `.ps1` scripts on `PATH` run too (about_Command_Precedence,
 *     PowerShell 7.6, read 2026-10-20). A loaded alias, function or cmdlet
 *     runs before a file, but an external file runs before a cmdlet of a
 *     module that is not loaded, so a file found is always bound.
 *   - **bash** (Git Bash, which Claude Code's Bash tool uses on Windows):
 *     the `PATH` entries in order, the word as written, then with `.exe`
 *     (the Cygwin and MSYS2 runtimes run `x.exe` for `x`).
 *   - **unknown.** Every candidate of the three, current directory first;
 *     the caller records the program as unresolved, which 2.1 treats as
 *     production.
 *
 * In the directory where the search stops, every candidate that exists is
 * returned (`candidates`), not only the one the shell would pick first: the
 * order inside one directory then does not matter to what the digest binds
 * (more, never less). The search stops at the first directory with any.
 *
 * Paths are in the Git Bash form `/c/Users/ada/x` (the drive letter lower
 * case, `/` separators), the form `@governagents/policy/commands` reads Windows
 * paths in (`windowsPathForm`, 2b.1), so the digest's own path code runs
 * unchanged on every host. `../hook/ecd-windows.ts` maps the form to
 * `C:\Users\ada\x` at the file system.
 *
 * Pure and total: string work and the injected `kind` probe only, so the hook
 * graph may import it and the tests run it on any host.
 */
import * as nodePath from 'node:path';

const P = nodePath.posix;

/** The shell a call's command runs in on Windows (`unknown` when neither the runtime nor the capture says). */
export type WindowsShell = 'bash' | 'powershell' | 'cmd' | 'unknown';

/** The default extension precedence when `PATHEXT` is unset (the `path` command reference above). */
export const WINDOWS_DEFAULT_PATHEXT: readonly string[] = Object.freeze(['.EXE', '.COM', '.BAT', '.CMD']);
/** PowerShell also runs `.ps1` scripts it finds on `PATH` (about_Command_Precedence). */
export const POWERSHELL_SCRIPT_EXT = '.PS1';
/** At most this many `PATH` entries are searched. */
export const MAX_WINDOWS_PATH_DIRS = 128;

/**
 * cmd.exe's internal commands. A word that is one runs inside cmd (no file),
 * unless it carries a path or an extension; a file of that name is still
 * bound when one is found, so this list only spares the digest an
 * "unresolved" line, it never drops a file.
 */
export const CMD_INTERNAL_COMMANDS: ReadonlySet<string> = new Set(
  ('assoc break call cd chdir cls color copy date del dir echo endlocal erase exit for ftype goto if md mkdir mklink move path pause popd ' +
    'prompt pushd rd rem ren rename rmdir set setlocal shift start time title type ver verify vol').split(' '),
);

/** An environment variable by Windows's rule: names ignore case; of two spellings, the one that sorts first wins. */
export function envGetInsensitive(env: Readonly<Record<string, string | undefined>>, name: string): string | undefined {
  const want = name.toUpperCase();
  const keys = Object.keys(env).filter((k) => k.toUpperCase() === want && typeof env[k] === 'string').sort();
  return keys.length ? env[keys[0]!] : undefined;
}

/**
 * `p` in the Git Bash form: `C:\Users\ada` and `c:/users/ada` as `/c/Users/ada` (case kept, drive letter lower
 * case), `\\server\share\x` as `//server/share/x`, `/c/x` as it is (drive letter lower case); `.` and `..`
 * applied and trailing separators dropped. Null for anything that is not an absolute Windows path in one of those
 * forms (a relative path, `C:x`, a POSIX path such as `/usr/bin`).
 */
export function toGitBashPath(p: string): string | null {
  if (typeof p !== 'string' || !p || p.includes('\0')) return null;
  const s = p.replace(/\\/g, '/');
  let m = /^([A-Za-z]):(\/.*)?$/.exec(s);
  if (m && (m[2] !== undefined || s.length === 2)) {
    if (m[2] === undefined) return null; // `C:` alone is relative to that drive's current directory
    return tidy(`/${m[1]!.toLowerCase()}`, m[2]);
  }
  m = /^\/\/([^/?.][^/]*)\/([^/]+)(\/.*)?$/.exec(s);
  if (m) return tidy(`//${m[1]}/${m[2]}`, m[3] ?? '');
  m = /^\/([A-Za-z])(\/.*)?$/.exec(s);
  if (m) return tidy(`/${m[1]!.toLowerCase()}`, m[2] ?? '');
  return null;
}

function tidy(root: string, rest: string): string {
  const out: string[] = [];
  for (const seg of rest.split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') out.pop();
    else out.push(seg);
  }
  if (out.length) return `${root}/${out.join('/')}`;
  return root.startsWith('//') ? root : `${root}/`;
}

/** `/c/Users/ada/x` as `C:\Users\ada\x`, `//server/share/x` as `\\server\share\x`; null for any other form. */
export function fromGitBashForm(p: string): string | null {
  const drive = /^\/([A-Za-z])(?:\/(.*))?$/.exec(p);
  if (drive) return `${drive[1]!.toUpperCase()}:\\${(drive[2] ?? '').replace(/\/+/g, '\\').replace(/\\+$/, '')}`;
  const unc = /^\/\/([^/]+)\/([^/]+)(?:\/(.*))?$/.exec(p);
  if (unc) return `\\\\${unc[1]}\\${unc[2]}${unc[3] ? `\\${unc[3].replace(/\/+/g, '\\').replace(/\\+$/, '')}` : ''}`;
  return null;
}

/** The `PATHEXT` extensions, upper case, in order (well-formed ones only), or the default precedence when unset or empty. */
export function windowsPathExt(env: Readonly<Record<string, string | undefined>>): string[] {
  const raw = envGetInsensitive(env, 'PATHEXT');
  const exts = [...new Set((raw ?? '').split(';').map((e) => e.trim().toUpperCase()).filter((e) => /^\.[A-Z0-9_$#@~!-]{1,16}$/.test(e)))];
  return exts.length ? exts : [...WINDOWS_DEFAULT_PATHEXT];
}

/** The `PATH` entries in the Git Bash form, in order: quotes removed, relative and malformed entries left out. */
export function windowsPathDirs(env: Readonly<Record<string, string | undefined>>): string[] {
  const raw = envGetInsensitive(env, 'PATH');
  if (raw === undefined) return [];
  const out: string[] = [];
  for (const entry of raw.split(';')) {
    const e = entry.trim().replace(/^"(.*)"$/, '$1').trim();
    const c = e ? toGitBashPath(e) : null;
    if (c) out.push(c);
    if (out.length >= MAX_WINDOWS_PATH_DIRS) break;
  }
  return out;
}

/** The file system the resolver asks: what is at a Git Bash form path (`null` when nothing, or unreadable). */
export interface ResolveProbe {
  kind(p: string): 'file' | 'dir' | 'other' | null;
}

export type WindowsResolution =
  /** `path`: the file the shell runs first; `candidates`: every file that exists where the search stopped, `path` first. */
  | { kind: 'found'; path: string; candidates: string[]; via: 'explicit' | 'cwd' | 'path' }
  /** A cmd internal command and no file of that name was found. */
  | { kind: 'builtin' }
  /** Nothing was found; `reason` says what was searched. */
  | { kind: 'missing'; reason: string }
  /** The word cannot be resolved (its directory is not known, or the shell is unknown); `candidates` are bound anyway. */
  | { kind: 'unresolved'; reason: string; candidates: string[] };

export interface ResolveOptions {
  env: Readonly<Record<string, string | undefined>>;
  /** The working directory, Git Bash form; null when not known. */
  cwd: string | null;
  shell: WindowsShell;
  fs: ResolveProbe;
  /** The profile directory, Git Bash form (PowerShell expands `~`). */
  home?: string | null;
  /** Directories searched before `PATH` (`node_modules\.bin` for a package runner), Git Bash form. */
  extraDirs?: readonly string[];
}

const hasSeparator = (w: string) => /[\\/]/.test(w) || /^[A-Za-z]:/.test(w);
const extOf = (name: string): string => {
  const base = name.replace(/^.*[\\/]/, '');
  const i = base.lastIndexOf('.');
  return i > 0 ? base.slice(i).toUpperCase() : '';
};

/** The names tried for `base` in one directory, by the shell's rule (`exts` already include `.PS1` for PowerShell). */
function namesFor(base: string, shell: WindowsShell, exts: readonly string[]): string[] {
  if (shell === 'bash') return [base, `${base}.exe`];
  const ext = extOf(base);
  if (ext && exts.includes(ext)) return [base];
  // Without a known extension: each extension in order, then the word itself (a file Windows opens by its association).
  return [...exts.map((e) => `${base}${e.toLowerCase()}`), base];
}

/** The program `word` names, as the shell would find it. Total: never throws. */
export function resolveWindowsProgram(word: string, opts: ResolveOptions): WindowsResolution {
  try {
    return resolve(word, opts);
  } catch {
    return { kind: 'unresolved', reason: `${word} could not be resolved`, candidates: [] };
  }
}

function resolve(word: string, opts: ResolveOptions): WindowsResolution {
  const { shell, fs } = opts;
  const pathext = windowsPathExt(opts.env);
  const exts = shell === 'powershell' || shell === 'unknown' ? [...new Set([...pathext, POWERSHELL_SCRIPT_EXT])] : pathext;
  const existing = (names: readonly string[]): string[] => [...new Set(names)].filter((n) => fs.kind(n) === 'file');

  if (hasSeparator(word) || word.startsWith('~')) {
    const target = explicitPath(word, opts);
    if (!target) return { kind: 'unresolved', reason: `${word}: its directory is not known`, candidates: [] };
    const dir = P.dirname(target);
    const base = P.basename(target);
    const found = existing(namesFor(base, shell === 'unknown' ? 'cmd' : shell, exts).map((n) => P.join(dir, n)));
    if (shell === 'unknown') return { kind: 'unresolved', reason: `${word}: the shell that runs it on Windows is not known`, candidates: found };
    return found.length ? { kind: 'found', path: found[0]!, candidates: found, via: 'explicit' } : { kind: 'missing', reason: `${word} does not exist` };
  }

  const pathDirs = windowsPathDirs(opts.env);
  const extra = (opts.extraDirs ?? []).filter((d) => d.startsWith('/'));
  const dirs: Array<{ dir: string; via: 'cwd' | 'path' }> = [];
  if ((shell === 'cmd' || shell === 'unknown') && opts.cwd) dirs.push({ dir: opts.cwd, via: 'cwd' });
  for (const d of [...extra, ...pathDirs]) dirs.push({ dir: d, via: 'path' });
  if (shell === 'unknown') {
    // Every rule's candidates in the first directory that has any (the cwd first, as cmd searches it).
    for (const { dir } of dirs) {
      const found = existing([...namesFor(word, 'cmd', exts), ...namesFor(word, 'bash', exts)].map((n) => P.join(dir, n)));
      if (found.length) return { kind: 'unresolved', reason: `${word}: the shell that runs it on Windows is not known`, candidates: found };
    }
    return { kind: 'unresolved', reason: `${word}: the shell that runs it on Windows is not known`, candidates: [] };
  }
  for (const { dir, via } of dirs) {
    const found = existing(namesFor(word, shell, exts).map((n) => P.join(dir, n)));
    if (found.length) return { kind: 'found', path: found[0]!, candidates: found, via };
  }
  if (shell === 'cmd' && CMD_INTERNAL_COMMANDS.has(word.toLowerCase())) return { kind: 'builtin' };
  if (!pathDirs.length && !extra.length) return { kind: 'missing', reason: `${word}: PATH is not set` };
  return { kind: 'missing', reason: `${word} is not on PATH` };
}

/** An explicit program path in the Git Bash form: absolute as written, `~` from the profile, otherwise against the cwd. */
function explicitPath(word: string, opts: ResolveOptions): string | null {
  const abs = toGitBashPath(word);
  if (abs) return abs;
  const w = word.replace(/\\/g, '/');
  if (w === '~' || w.startsWith('~/')) return opts.home ? toGitBashPath(`${opts.home}${w.slice(1)}`) : null;
  if (w.startsWith('~')) return null; // `~user`: another account's profile
  if (!opts.cwd) return null;
  // `\x` is relative to the root of the current drive.
  if (w.startsWith('/') && !w.startsWith('//')) {
    const drive = /^(\/[a-z])(?:\/|$)/.exec(opts.cwd)?.[1];
    // Git Bash reads `/x` as a POSIX path of its own (`/usr/bin`, `/tmp`): not a drive path the hook can read.
    if (!drive || opts.shell === 'bash') return null;
    return toGitBashPath(`${drive}${w}`);
  }
  return toGitBashPath(P.join(opts.cwd, w));
}
