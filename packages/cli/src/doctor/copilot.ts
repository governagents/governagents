/**
 * What `doctor` reads about GitHub Copilot CLI: the user install
 * (`~/.copilot/hooks/governagents.json`), the `policy.d` install
 * (`/etc/github-copilot/policy.d/governagents.json`), the repository hook files, and the settings
 * files in which `disableAllHooks` switches hooks off. Shared by the `copilot-repo-disable-all-hooks`
 * and `copilot-policy-d-owner` checks.
 *
 * Every location comes from data, never a literal here: the install files from
 * `copilotCli.hookInstall` (`@governagents/connectors`) resolved through the path
 * tables (`../platform/`), and the switch files from `capabilities.json`'s copilot-cli
 * `hookSwitches` (GitHub's documentation, read 2026-10-16), whose ids the path tables resolve. A
 * machine-wide path is read through `ctx.systemPath`, and `ctx.fs.lstat` is injectable, so a test
 * runs the root-ownership rules without root.
 *
 * Read only; local files only. Open source (`packages/cli`): no tenant or database code.
 */
import * as path from 'node:path';
import { hookSwitchesFor, type HookInstallModeSpec, type HookSwitchesRecord, type HookSwitchFileRecord } from '@governagents/connectors';
import type { FileFacts } from '../hook/config';
import { configFileCandidates, resolveInstallFile } from '../platform/index';
import type { DoctorContext } from './context';
import type { JsonObject } from '../writers/common';
import { appliedEntries, hookCommandBinary, readJsonFile, swayantraCommands, type JsonFile } from './hook-files';

export const COPILOT_CLI = 'copilot-cli';
/** The repo install's runtime: `.github/hooks/governagents.json` names `copilot-cloud-agent`. */
export const COPILOT_REPO_RUNTIME = 'copilot-cloud-agent';
/** The owner a `policy.d` file and its directory must have: GitHub, "policy files must be owned by root". */
export const ROOT_UID = 0;

const errCode = (e: unknown) => (typeof e === 'object' && e !== null && 'code' in e ? String((e as { code: unknown }).code) : '');
const missing = (e: unknown) => errCode(e) === 'ENOENT' || errCode(e) === 'ENOTDIR';
export const octal = (mode: number) => `0${(mode & 0o777).toString(8)}`;
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** How many Govern Agents hook commands a parsed hook file holds (any binary, the one included). */
function commandCount(doc: JsonObject, spec: HookInstallModeSpec): number {
  try { return [...swayantraCommands(doc, spec.shape).values()].flat().length; } catch { return 0; }
}

// --------------------------------------------------------------- policy.d

/** One thing wrong with the `policy.d` file or its directory. */
export interface PolicyDProblem {
  /** The path as Copilot CLI reads it (never the test root). */
  path: string;
  problem: string;
  fix: string;
}

/** The `policy.d` install as found: where it is, what is wrong with its owner or mode, and what it holds. */
export interface PolicyDState {
  /** `/etc/github-copilot/policy.d/governagents.json` (the path table's, as Copilot CLI reads it). */
  file: string;
  /** Its directory, `policy.d`. */
  dir: string;
  problems: PolicyDProblem[];
  /** Govern Agents hook commands in the file; 0 when it holds none or cannot be read. */
  commands: number;
  /** Why the file could not be read as a hook file, when it could not. */
  readError?: string;
}

/** What makes a `policy.d` path one Copilot CLI may refuse, or a user could change: null when it is root-owned and not writable by group or others. */
export function rootOwnedProblem(f: FileFacts, kind: 'file' | 'directory'): string | null {
  if (f.isSymlink) return 'a symbolic link';
  if (kind === 'file' ? !f.isFile : !f.isDirectory) return kind === 'file' ? 'not a regular file' : 'not a directory';
  if (f.uid !== ROOT_UID) return `owned by uid ${f.uid}, not root`;
  if ((f.mode & 0o022) !== 0) return `mode ${octal(f.mode)}, writable by ${(f.mode & 0o020) !== 0 && (f.mode & 0o002) !== 0 ? 'the group and others' : (f.mode & 0o020) !== 0 ? 'the group' : 'others'}`;
  return null;
}

/**
 * The `policy.d` install of `copilotCli.hookInstall.managed`, or null when this machine has none
 * (no such file, or no managed mode or path-table entry). Its directory is checked with it.
 */
export function copilotPolicyD(ctx: DoctorContext): PolicyDState | null {
  const spec = ctx.hookInstall(COPILOT_CLI, 'managed');
  if (!spec) return null;
  let file: string;
  try { file = resolveInstallFile(ctx.platform, spec.file, ctx.paths); } catch { return null; }
  const dir = path.dirname(file);
  let facts: FileFacts;
  try { facts = ctx.fs.lstat(ctx.systemPath(file)); } catch (e) {
    if (missing(e)) return null;
    return { file, dir, problems: [{ path: file, problem: `cannot be read (${errCode(e) || 'error'})`, fix: `check ${file} as root` }], commands: 0 };
  }
  const problems: PolicyDProblem[] = [];
  const fileProblem = rootOwnedProblem(facts, 'file');
  if (fileProblem) {
    problems.push({
      path: file,
      problem: fileProblem,
      fix: facts.isSymlink || !facts.isFile ? `replace ${file} with the file itself: run governagents install --managed again, as root` : fileProblem.startsWith('owned') ? `sudo chown root ${file}` : `sudo chmod go-w ${file}`,
    });
  }
  try {
    const d = ctx.fs.lstat(ctx.systemPath(dir));
    const dirProblem = rootOwnedProblem(d, 'directory');
    if (dirProblem) problems.push({ path: dir, problem: dirProblem, fix: d.isSymlink || !d.isDirectory ? `make ${dir} a directory owned by root (governagents install --managed recreates it)` : dirProblem.startsWith('owned') ? `sudo chown root ${dir}` : `sudo chmod go-w ${dir}` });
  } catch (e) {
    problems.push({ path: dir, problem: `cannot be read (${errCode(e) || 'error'})`, fix: `check ${dir} as root` });
  }
  const json = readJsonFile(ctx, ctx.systemPath(file));
  if (json.state === 'ok') {
    // The binary the entries run is part of the install; a user who can replace it changes every decision.
    let commands: string[] = [];
    try { commands = [...swayantraCommands(json.doc, spec.shape).values()].flat(); } catch { commands = []; }
    const binaries = [...new Set(commands.map((c) => hookCommandBinary(c, ctx.paths.home)).filter((b): b is string => b !== null && path.isAbsolute(b)))];
    for (const b of binaries) problems.push(...policyDBinaryProblems(ctx, b));
    return { file, dir, problems, commands: commands.length };
  }
  return { file, dir, problems, commands: 0, readError: json.state === 'error' ? json.reason.replace(ctx.systemPath(file), file) : `${file} is gone` };
}

/**
 * The binary a `policy.d` entry runs, and every directory above it up to `/`, owned by root and not
 * writable by group or others (`rootOwnedProblem`), or a user without admin rights could swap the binary for one that
 * exits 0 with no output, which Copilot CLI reads as allow on every call (an Intel Mac's Homebrew, for example, makes
 * `/usr/local/lib` the user's own). The binary must be a regular file, as the managed writer (5.7.2) installs it; a
 * directory above it that is a symbolic link is judged by what it points at, since only its own parent decides who
 * can replace the link.
 */
export function policyDBinaryProblems(ctx: DoctorContext, binary: string): PolicyDProblem[] {
  const out: PolicyDProblem[] = [];
  const reinstall = 'run governagents install --managed again, as root';
  try {
    const b = ctx.fs.lstat(ctx.systemPath(binary));
    const p = rootOwnedProblem(b, 'file');
    if (p) out.push({ path: binary, problem: `${p} (the binary the policy.d entries run)`, fix: b.isSymlink || !b.isFile ? reinstall : p.startsWith('owned') ? `sudo chown root ${binary}` : `sudo chmod go-w ${binary}` });
  } catch (e) {
    out.push({ path: binary, problem: missing(e) ? 'missing (the binary the policy.d entries run)' : `cannot be read (${errCode(e) || 'error'}; the binary the policy.d entries run)`, fix: reinstall });
    return out;
  }
  for (let dir = path.dirname(binary); ; dir = path.dirname(dir)) {
    try {
      let d = ctx.fs.lstat(ctx.systemPath(dir));
      if (d.isSymlink) d = ctx.fs.stat(ctx.systemPath(dir));
      const p = rootOwnedProblem(d, 'directory');
      if (p) out.push({ path: dir, problem: `${p} (a directory above ${binary}, which the policy.d entries run)`, fix: !d.isDirectory ? reinstall : p.startsWith('owned') ? `sudo chown root ${dir}` : `sudo chmod go-w ${dir}` });
    } catch (e) {
      out.push({ path: dir, problem: `cannot be read (${errCode(e) || 'error'}; a directory above ${binary})`, fix: `check ${dir} as root` });
    }
    if (path.dirname(dir) === dir) break;
  }
  return out;
}

/** A `policy.d` install Copilot CLI loads and a user cannot change: root-owned, not writable by group or others, with Govern Agents entries. */
export const policyDProtects = (p: PolicyDState | null): p is PolicyDState => Boolean(p && p.problems.length === 0 && p.commands > 0);

// ------------------------------------------------- Copilot managed settings

/** The Copilot managed-settings file as found: where it is, and what is wrong with its owner or mode. */
export interface CopilotManagedSettingsState {
  /** The path table's real path (`/etc/github-copilot/managed-settings.json` on Linux, under `/Library/Application Support/GitHubCopilot/` on macOS). */
  file: string;
  dir: string;
  problems: PolicyDProblem[];
}

/**
 * The Copilot managed-settings file (`copilotCli.hookInstall.managed.managedSettings`), read with the
 * same owner and mode test as the `copilot-policy-d-owner` (`rootOwnedProblem` on the file and its directory): GitHub
 * documents that Copilot CLI on macOS and Linux rejects one that is not a regular file owned by root, not group- or
 * world-writable and not a symbolic link. Null when the machine has none (no such file, or no managed-settings data or
 * path-table entry). The managed Copilot writer's `verify` reads it, and doctor's `vscode-harness` check
 * can.
 */
export function copilotManagedSettings(ctx: DoctorContext): CopilotManagedSettingsState | null {
  const ms = ctx.hookInstall(COPILOT_CLI, 'managed')?.managedSettings;
  if (!ms) return null;
  let file: string;
  try { file = resolveInstallFile(ctx.platform, ms.file, ctx.paths); } catch { return null; }
  const dir = path.dirname(file);
  let facts: FileFacts;
  try { facts = ctx.fs.lstat(ctx.systemPath(file)); } catch (e) {
    if (missing(e)) return null;
    return { file, dir, problems: [{ path: file, problem: `cannot be read (${errCode(e) || 'error'})`, fix: `check ${file} as root` }] };
  }
  const problems: PolicyDProblem[] = [];
  const fileProblem = rootOwnedProblem(facts, 'file');
  if (fileProblem) problems.push({ path: file, problem: fileProblem, fix: facts.isSymlink || !facts.isFile ? `replace ${file} with the file itself: run governagents install --managed again, as root` : fileProblem.startsWith('owned') ? `sudo chown root ${file}` : `sudo chmod go-w ${file}` });
  try {
    const d = ctx.fs.lstat(ctx.systemPath(dir));
    const dirProblem = rootOwnedProblem(d, 'directory');
    if (dirProblem) problems.push({ path: dir, problem: dirProblem, fix: d.isSymlink || !d.isDirectory ? `make ${dir} a directory owned by root (governagents install --managed recreates it)` : dirProblem.startsWith('owned') ? `sudo chown root ${dir}` : `sudo chmod go-w ${dir}` });
  } catch (e) {
    problems.push({ path: dir, problem: `cannot be read (${errCode(e) || 'error'})`, fix: `check ${dir} as root` });
  }
  return { file, dir, problems };
}

// ------------------------------------------------------------ user install

export interface CopilotUserInstall {
  /** `~/.copilot/hooks/governagents.json`, or under `$COPILOT_HOME/hooks/`. */
  path: string;
  file: JsonFile;
  commands: number;
  /** The writer recorded applying this file on this machine. */
  recorded: boolean;
}

/** The Copilot CLI user install of `copilotCli.hookInstall.user`, or null when it is neither in the file nor recorded by a writer. */
export function copilotUserInstall(ctx: DoctorContext): CopilotUserInstall | null {
  const spec = ctx.hookInstall(COPILOT_CLI, 'user');
  if (!spec) return null;
  let file: string;
  try { file = resolveInstallFile(ctx.platform, spec.file, ctx.paths); } catch { return null; }
  const json = readJsonFile(ctx, file);
  const commands = json.state === 'ok' ? commandCount(json.doc, spec) : 0;
  const entry = appliedEntries(ctx, COPILOT_CLI)[file];
  const recorded = Boolean(entry && entry.mode === 'user');
  if (commands === 0 && !recorded) return null;
  return { path: file, file: json, commands, recorded };
}

/** The repository hook files (`hookSwitches.hookFiles`) that hold Govern Agents entries, with their runtime and whether they set the switch. */
export function repoHookFiles(ctx: DoctorContext, rec: HookSwitchesRecord): Array<{ path: string; commands: number; switched: boolean }> {
  return repoHookCommands(ctx, rec).map((f) => ({ path: f.path, commands: f.commands.length, switched: f.switched }));
}

/** The same files with their Govern Agents hook commands (`copilot-repo-hook-file` reads the binaries they run). */
export function repoHookCommands(ctx: DoctorContext, rec: HookSwitchesRecord): Array<{ path: string; commands: string[]; switched: boolean }> {
  if (!rec.hookFiles || !ctx.paths.projectDir) return [];
  const dir = path.join(ctx.paths.projectDir, rec.hookFiles.dir);
  const ext = rec.hookFiles.pattern.slice(1);
  let names: string[];
  try { names = ctx.fs.readdir(dir).filter((n) => n.endsWith(ext)).sort(); } catch { return []; }
  const spec = ctx.hookInstall(COPILOT_REPO_RUNTIME, 'repo') ?? ctx.hookInstall(COPILOT_CLI, 'user');
  if (!spec) return [];
  const out: Array<{ path: string; commands: string[]; switched: boolean }> = [];
  for (const n of names) {
    const p = path.join(dir, n);
    const j = readJsonFile(ctx, p);
    if (j.state !== 'ok') continue;
    let commands: string[];
    try { commands = [...swayantraCommands(j.doc, spec.shape).values()].flat(); } catch { commands = []; }
    if (commands.length > 0) out.push({ path: p, commands, switched: j.doc[rec.key] === true });
  }
  return out;
}

// --------------------------------------------------------------- switches

/** One settings file's value of the switch. */
export interface SwitchValue {
  record: HookSwitchFileRecord;
  path: string;
  /** true, false, or undefined when the file or the key is absent (or not a boolean). */
  value: boolean | undefined;
  /** Set when the file exists but is not a JSON object. */
  error?: string;
}

/** Where `disableAllHooks` stands for Copilot CLI here: each settings file's value, and what wins. */
export interface CopilotSwitches {
  record: HookSwitchesRecord;
  values: SwitchValue[];
  /** The ranked file whose value applies (the highest precedence that sets a boolean), or null when none does. */
  ranked: SwitchValue | null;
  /** Files GitHub does not rank (the cross-tool `.claude` files) that set it to true. */
  unrankedTrue: SwitchValue[];
}

/** The path of a switch file on this machine (through the path table), or null when it is a project file and there is no repository. */
function switchPath(ctx: DoctorContext, r: HookSwitchFileRecord): string | null {
  if (r.scope === 'project' && !ctx.paths.projectDir) return null;
  const loc = ctx.platform.configFiles[r.id];
  if (!loc) throw new Error(`capabilities.json copilot-cli hookSwitches names ${r.id}, which the ${ctx.platform.os} path table does not have (packages/cli/src/platform/)`);
  return configFileCandidates(loc, ctx.paths)[0]!;
}

/** Each switch file's value, and which applies. Null when `capabilities.json` records no switches for Copilot CLI. */
export function copilotSwitches(ctx: DoctorContext, rec: HookSwitchesRecord | undefined = hookSwitchesFor(COPILOT_CLI)): CopilotSwitches | null {
  if (!rec) return null;
  const values: SwitchValue[] = [];
  for (const r of rec.files) {
    const p = switchPath(ctx, r);
    if (!p) continue;
    const f = readJsonFile(ctx, p);
    if (f.state === 'error') { values.push({ record: r, path: p, value: undefined, error: f.reason }); continue; }
    const v = f.state === 'ok' ? f.doc[rec.key] : undefined;
    values.push({ record: r, path: p, value: typeof v === 'boolean' ? v : undefined });
  }
  const ranked = values
    .filter((v) => v.record.precedence !== null && v.value !== undefined)
    .sort((a, b) => b.record.precedence! - a.record.precedence!)[0] ?? null;
  const unrankedTrue = values.filter((v) => v.record.precedence === null && v.value === true);
  return { record: rec, values, ranked, unrankedTrue };
}

/** Whether a parsed hook file sets the switch at its top level. */
export function setsSwitch(file: JsonFile, key: string): boolean {
  return file.state === 'ok' && isObject(file.doc) && file.doc[key] === true;
}
