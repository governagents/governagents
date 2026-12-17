/**
 * Reading hook config files for `doctor`: the runtime's files as the
 * path table (`../platform/`) and the connector's `hookInstall` data name them, every Govern Agents hook
 * command in them (ours or another binary's), the binary a command runs, what the writers recorded
 * applying (`~/.swayantra/backups/<runtime>/index.json`), and Claude Code's `disableAllHooks` in each
 * settings scope.
 *
 * Review fix: Claude Code's managed tier is read as Claude Code reads it
 * (code.claude.com/docs/en/managed-settings, read 2026-10-17): `managed-settings.json` merged with
 * `managed-settings.d/*.json` in alphabetical order, the macOS `com.anthropic.claudecode` managed
 * preferences (through `plutil`), ranked MDM above the files, first source wins unless the
 * highest-ranked one sets `managedSourcesBehavior: "merge"`; `allowManagedPermissionRulesOnly` is read
 * besides `allowManagedHooksOnly` and `disableAllHooks`. Server-managed settings rank above both and
 * reach doctor only as the presence of their cache (`~/.claude/remote-settings.json`), whose format is
 * not documented, so doctor reports it rather than reading it.
 *
 * Paths are joined with the table's rules (`ctx.path`), a UTF-8 byte-order mark is read past,
 * the backup index is looked up case-insensitively (as the Windows writer keys it), and an exec-form entry (Claude
 * Code's `command` and `args`) is read as one command line (`hookEntryCommand`).
 *
 * Read only. Nothing here writes a file; the writers (`../writers/`) are the only writers.
 */
import * as path from 'node:path';
import type { HookFileShape, HookInstallModeSpec } from '@governagents/connectors';
import { backupsDir, configFileCandidates, resolveInstallFile } from '../platform/index';
import { caseInsensitiveEntries, looksLikeOurHook, ownedCommandsByEvent, windowsHookLineBinary, type BackupIndex, type BackupIndexEntry, type JsonObject } from '../writers/common';
import type { WriterMode, WriterRuntime } from '../writers/index';
import type { DoctorContext } from './context';

const isObject = (v: unknown): v is JsonObject => typeof v === 'object' && v !== null && !Array.isArray(v);
const errCode = (e: unknown) => (typeof e === 'object' && e !== null && 'code' in e ? String((e as { code: unknown }).code) : '');

export type JsonFile = { state: 'absent'; path: string } | { state: 'ok'; path: string; doc: JsonObject } | { state: 'error'; path: string; reason: string };

/** A JSON object file, or why it could not be read. A missing file is `absent`, not an error. */
export function readJsonFile(ctx: Pick<DoctorContext, 'fs'>, file: string): JsonFile {
  let text: string;
  try { text = ctx.fs.readFile(file); } catch (e) {
    const code = errCode(e);
    if (code === 'ENOENT' || code === 'ENOTDIR') return { state: 'absent', path: file };
    return { state: 'error', path: file, reason: `cannot read ${file} (${code || 'error'})` };
  }
  let doc: unknown;
  // Past a UTF-8 byte-order mark (Notepad writes one; the runtimes and the writers read past it).
  try { doc = JSON.parse(text.replace(/^\uFEFF/, '')); } catch (e) { return { state: 'error', path: file, reason: `${file} is not valid JSON (${(e as Error).message})` }; }
  if (!isObject(doc)) return { state: 'error', path: file, reason: `${file} is not a JSON object` };
  return { state: 'ok', path: file, doc };
}

/** Every Govern Agents hook command in a hook file, per event (ours, an older binary's, the `swayantra-hook`, or a stranger's). */
export function swayantraCommands(doc: JsonObject, shape: HookFileShape): Map<string, string[]> {
  return ownedCommandsByEvent(doc, shape, (c) => typeof c === 'string' && looksLikeOurHook(c));
}

/** POSIX shell words of a command line: single and double quotes and backslashes, as `sh -c` reads them; no expansion. Null on an unclosed quote. */
export function shellWords(command: string): string[] | null {
  const out: string[] = [];
  let word = '';
  let inWord = false;
  for (let i = 0; i < command.length; i++) {
    const ch = command[i]!;
    if (ch === "'") {
      const end = command.indexOf("'", i + 1);
      if (end < 0) return null;
      word += command.slice(i + 1, end);
      inWord = true;
      i = end;
    } else if (ch === '"') {
      let j = i + 1;
      for (; j < command.length && command[j] !== '"'; j++) {
        if (command[j] === '\\' && j + 1 < command.length && '"\\$`'.includes(command[j + 1]!)) { word += command[j + 1]; j++; }
        else word += command[j];
      }
      if (j >= command.length) return null;
      inWord = true;
      i = j;
    } else if (ch === '\\' && i + 1 < command.length) {
      word += command[i + 1];
      inWord = true;
      i++;
    } else if (/\s/.test(ch)) {
      if (inWord) { out.push(word); word = ''; inWord = false; }
    } else {
      word += ch;
      inWord = true;
    }
  }
  if (inWord) out.push(word);
  return out;
}

/**
 * The binary a Govern Agents hook command runs: the word after `/usr/bin/env -i` (the writers' form),
 * else the first word; `$HOME/` (a repo install's per-machine form) is this machine's home. Null
 * when the command is not `<binary> hook …` or the `swayantra-hook`. A Windows
 * hook line (`"C:\…\swayantra.exe" hook …`, or Copilot CLI's PowerShell Process bridge) is
 * read by its own rules first (`windowsHookLineBinary`).
 */
export function hookCommandBinary(command: string, home: string): string | null {
  const windows = windowsHookLineBinary(command);
  if (windows !== null && /^[A-Za-z]:[\\/]/.test(windows)) return windows;
  const words = shellWords(command);
  if (!words || words.length === 0) return null;
  let i = 0;
  if (words[0] === '/usr/bin/env' || words[0] === 'env') {
    i = 1;
    while (i < words.length && words[i]!.startsWith('-')) i++;
  }
  const bin = words[i];
  if (!bin) return null;
  const isLegacy = path.basename(bin) === 'swayantra-hook' || path.basename(bin) === 'governagents-hook';
  if (!isLegacy && words[i + 1] !== 'hook') return null;
  return bin.startsWith('$HOME/') ? path.join(home, bin.slice('$HOME/'.length)) : bin === '$HOME' ? home : bin;
}

/** One runtime's hook file in one mode, read: where it is, what it holds of ours, and what the writer recorded applying there. */
export interface HookFileState {
  runtime: WriterRuntime;
  mode: WriterMode;
  spec: HookInstallModeSpec;
  file: JsonFile;
  /** Govern Agents commands per event (empty when the file is absent or unreadable). */
  commands: Map<string, string[]>;
  /** The writer's record for this file in this mode, when this machine applied it. */
  applied: BackupIndexEntry | null;
}

/** The writer's backup index for a runtime (empty when absent or unreadable: doctor never fails on it). */
export function appliedEntries(ctx: Pick<DoctorContext, 'platform' | 'paths' | 'fs' | 'path'>, runtime: string): Record<string, BackupIndexEntry> {
  try {
    const v = JSON.parse(ctx.fs.readFile(ctx.path.join(backupsDir(ctx.platform, ctx.paths), runtime, 'index.json')).replace(/^\uFEFF/, '')) as BackupIndex;
    if (v?.version !== 1 || !isObject(v.entries)) return {};
    return ctx.platform.os === 'win32' ? caseInsensitiveEntries(v.entries) : v.entries;
  } catch {
    return {};
  }
}

/** A runtime's hook file for a mode (user: the home file; repo: the current repository's), or null when the mode has none or there is no repository. */
export function hookFileState(ctx: DoctorContext, runtime: WriterRuntime, mode: 'user' | 'repo'): HookFileState | null {
  const spec = ctx.hookInstall(runtime, mode);
  if (!spec) return null;
  if (mode === 'repo' && !ctx.paths.projectDir) return null;
  let file: string;
  try { file = resolveInstallFile(ctx.platform, spec.file, ctx.paths); } catch { return null; }
  const json = readJsonFile(ctx, file);
  let commands = new Map<string, string[]>();
  if (json.state === 'ok') {
    try { commands = swayantraCommands(json.doc, spec.shape); } catch { commands = new Map(); }
  }
  const entry = appliedEntries(ctx, runtime)[file];
  return { runtime, mode, spec, file: json, commands, applied: entry && entry.mode === mode ? entry : null };
}

/** All the Govern Agents commands of a file state, in file order. */
export const allCommands = (s: HookFileState): string[] => [...s.commands.values()].flat();

/** One settings scope's `disableAllHooks` and `env.HOME` (a repo install's `$HOME` binary path is expanded from the hook's environment, which a settings `env` reaches). */
export interface ClaudeSettingsScope { path: string; value: boolean | undefined; envHome?: string; error?: string }

/** A managed settings source doctor can read on this machine (code.claude.com/docs/en/managed-settings, read 2026-10-17). */
export interface ClaudeManagedSource {
  /**
   * `mdm`: the macOS `com.anthropic.claudecode` managed preferences, or (Windows) the policy registry value
   * `HKLM\SOFTWARE\Policies\ClaudeCode` `Settings`; `file`: `managed-settings.json` and `managed-settings.d/*.json`, merged;
   * `user-policy` (Windows): `HKCU\SOFTWARE\Policies\ClaudeCode` `Settings`, which the account can write and which
   * applies only when no administrator source delivers a policy (ranked last).
   */
  kind: 'mdm' | 'file' | 'user-policy';
  /** What was read, as one label (the file source names every file it merged). */
  path: string;
  /** Whether it delivers a policy key (any key but `wslInheritsWindowsSettings` and `managedSourcesBehavior`). */
  policy: boolean;
  doc: JsonObject | null;
  error?: string;
}

/** What Claude Code applies from the managed sources doctor can see. */
export interface ClaudeManagedPolicy {
  /** The applied sources, as one label (the first ranked source when none delivers a policy key). */
  path: string;
  disableAllHooks: boolean | undefined;
  allowManagedHooksOnly: boolean | undefined;
  allowManagedPermissionRulesOnly: boolean | undefined;
  /** The applied managed settings hold a Govern Agents hook (a managed install, 5.7.2). */
  ourHooks: boolean;
  /** The applied sources' `permissions.deny` rules. */
  denyRules: string[];
  /** The selected source names a `policyHelper`, whose output replaces it (doctor never runs it). */
  policyHelper: boolean;
  behavior: 'first-wins' | 'merge';
  sources: ClaudeManagedSource[];
  /** The first source that is present but cannot be read. */
  error?: string;
  errors: string[];
}

/** Claude Code's settings scopes that hold `disableAllHooks` for user hooks, lowest precedence first (code.claude.com/docs/en/settings, read 2026-10-16), and its managed tier. */
export interface ClaudeHookSwitches {
  user: ClaudeSettingsScope;
  project: ClaudeSettingsScope | null;
  local: ClaudeSettingsScope | null;
  /** Null when no managed source doctor can read is present. */
  managed: ClaudeManagedPolicy | null;
  /**
   * The cache of server-managed settings (`~/.claude/remote-settings.json`, code.claude.com/docs/en/server-managed-settings,
   * read 2026-10-17) when present: the highest-ranked managed source, which doctor does not interpret (its format is not documented).
   */
  remoteCache: string | null;
}

function scopeOf(f: JsonFile): Omit<ClaudeSettingsScope, 'path'> {
  if (f.state === 'error') return { value: undefined, error: f.reason };
  if (f.state === 'absent') return { value: undefined };
  const v = f.doc.disableAllHooks;
  const env = f.doc.env;
  const home = isObject(env) && typeof env.HOME === 'string' ? env.HOME : undefined;
  return { value: typeof v === 'boolean' ? v : undefined, ...(home !== undefined ? { envHome: home } : {}) };
}

/** The keys that do not make a managed source "deliver a policy" (code.claude.com/docs/en/managed-settings, "Policy key"). */
const CONTROL_KEYS = new Set(['wslInheritsWindowsSettings', 'managedSourcesBehavior']);
const hasPolicyKey = (doc: JsonObject | null) => doc !== null && Object.keys(doc).some((k) => !CONTROL_KEYS.has(k));

/** The macOS managed preferences domain Claude Code reads (code.claude.com/docs/en/managed-settings); the plists are where macOS installs a configuration profile's forced preferences. */
export const CLAUDE_MDM_DOMAIN = 'com.anthropic.claudecode';
const MANAGED_PREFERENCES_DIR = '/Library/Managed Preferences';

/** Two managed documents merged as Claude Code merges `managed-settings.d/` files: single values replaced, lists combined without duplicates, nested blocks merged key by key. */
export function mergeManagedDocs(a: JsonObject, b: JsonObject): JsonObject {
  const out: JsonObject = structuredClone(a);
  for (const [k, v] of Object.entries(b)) {
    const cur = out[k];
    if (Array.isArray(cur) && Array.isArray(v)) {
      const seen = new Set(cur.map((x) => JSON.stringify(x)));
      out[k] = [...cur, ...v.filter((x) => !seen.has(JSON.stringify(x)))];
    } else if (isObject(cur) && isObject(v)) out[k] = mergeManagedDocs(cur, v);
    else out[k] = structuredClone(v);
  }
  return out;
}

/** The file-based managed source: `managed-settings.json`, then every `*.json` in `managed-settings.d/` in alphabetical order (hidden files skipped). */
function fileSource(ctx: DoctorContext, managedPath: string): ClaudeManagedSource | null {
  const main = readJsonFile(ctx, ctx.systemPath(managedPath));
  const dropDir = ctx.path.join(ctx.path.dirname(managedPath), 'managed-settings.d');
  let names: string[] = [];
  let dirError: string | undefined;
  try { names = ctx.fs.readdir(ctx.systemPath(dropDir)).filter((n) => !n.startsWith('.') && n.endsWith('.json')).sort(); } catch (e) {
    const code = errCode(e);
    if (code !== 'ENOENT' && code !== 'ENOTDIR') dirError = `cannot read ${dropDir} (${code || 'error'})`;
  }
  if (main.state === 'absent' && names.length === 0 && !dirError) return null;
  const read: string[] = [];
  const errors: string[] = dirError ? [dirError] : [];
  let doc: JsonObject = {};
  if (main.state === 'ok') { doc = main.doc; read.push(managedPath); }
  else if (main.state === 'error') errors.push(main.reason);
  for (const n of names) {
    const p = ctx.path.join(dropDir, n);
    const f = readJsonFile(ctx, ctx.systemPath(p));
    if (f.state === 'ok') { doc = mergeManagedDocs(doc, f.doc); read.push(p); }
    else if (f.state === 'error') errors.push(f.reason);
  }
  const label = read.length ? read.join(' + ') : managedPath;
  return { kind: 'file', path: label, policy: hasPolicyKey(doc), doc: read.length ? doc : null, ...(errors.length ? { error: errors.join('; ') } : {}) };
}

/** Claude Code's policy registry key on Windows (code.claude.com/docs/en/managed-settings, read 2026-10-20). */
export const CLAUDE_POLICY_KEY = 'SOFTWARE\\Policies\\ClaudeCode';
export const CLAUDE_POLICY_VALUE = 'Settings';

/** A Claude Code policy registry value (a string holding the settings JSON) as a managed source, or null when it is not set. */
function registrySource(ctx: DoctorContext, hive: 'HKLM' | 'HKCU', kind: 'mdm' | 'user-policy'): ClaudeManagedSource | null {
  if (ctx.platform.os !== 'win32' || !ctx.registry) return null;
  const where = `${hive}\\${CLAUDE_POLICY_KEY} (value ${CLAUDE_POLICY_VALUE})`;
  let v: ReturnType<NonNullable<DoctorContext['registry']>['get']>;
  try { v = ctx.registry.get(hive, CLAUDE_POLICY_KEY, CLAUDE_POLICY_VALUE); } catch (e) { return { kind, path: where, policy: false, doc: null, error: `cannot read ${where} (${(e as Error).message})` }; }
  if (v === null) return null;
  const text = v.type === 'REG_SZ' || v.type === 'REG_EXPAND_SZ' ? v.data : null;
  if (text === null) return { kind, path: where, policy: false, doc: null, error: `${where} is a ${v.type}, not a string holding the settings JSON` };
  let doc: unknown;
  try { doc = JSON.parse(text.replace(/^\uFEFF/, '')); } catch { return { kind, path: where, policy: false, doc: null, error: `${where} is not valid JSON` }; }
  if (!isObject(doc)) return { kind, path: where, policy: false, doc: null, error: `${where} is not a JSON object` };
  return { kind, path: where, policy: hasPolicyKey(doc), doc };
}

/** The MDM source on macOS: the computer-level and the user-level forced preferences of `com.anthropic.claudecode`, through `plutil` (the user's over the computer's). On Windows, the HKLM policy registry value. */
function mdmSource(ctx: DoctorContext, account: string | null): ClaudeManagedSource | null {
  if (ctx.platform.os === 'win32') return registrySource(ctx, 'HKLM', 'mdm');
  if (ctx.platform.os !== 'darwin') return null;
  const plists = [path.join(MANAGED_PREFERENCES_DIR, `${CLAUDE_MDM_DOMAIN}.plist`), ...(account ? [path.join(MANAGED_PREFERENCES_DIR, account, `${CLAUDE_MDM_DOMAIN}.plist`)] : [])];
  let doc: JsonObject | null = null;
  const read: string[] = [];
  const errors: string[] = [];
  for (const p of plists) {
    try { ctx.fs.lstat(ctx.systemPath(p)); } catch { continue; }
    let r: { status: number | null; stdout: string; stderr: string };
    try { r = ctx.exec('/usr/bin/plutil', ['-convert', 'json', '-o', '-', ctx.systemPath(p)], { timeoutMs: 5_000, env: { PATH: '/usr/bin:/bin' } }); } catch (e) { errors.push(`cannot run plutil on ${p} (${(e as Error).message})`); continue; }
    let parsed: unknown = null;
    try { parsed = r.status === 0 ? JSON.parse(r.stdout) : null; } catch { parsed = null; }
    if (!isObject(parsed)) { errors.push(`${p} could not be read as a JSON object (plutil: ${(r.stderr || r.stdout).trim().slice(0, 200) || `exit ${r.status}`})`); continue; }
    doc = doc ? mergeManagedDocs(doc, parsed) : parsed;
    read.push(p);
  }
  if (read.length === 0 && errors.length === 0) return null;
  return { kind: 'mdm', path: read.length ? read.join(' + ') : plists[0]!, policy: hasPolicyKey(doc), doc, ...(errors.length ? { error: errors.join('; ') } : {}) };
}

/**
 * The managed policy Claude Code applies from the sources doctor can read, ranked as Claude Code ranks them (remote first, which
 * doctor cannot read, then MDM, then the files): by default (`"first-wins"`) only the highest-ranked source that delivers a policy
 * key; with `managedSourcesBehavior: "merge"` in the highest-ranked source carrying it or a policy key, every source that delivers
 * one, a `true` in any of them winning for the three switches doctor reads (locks take the strictest value).
 */
export function claudeManagedPolicy(ctx: DoctorContext, managedPath: string | null, account: string | null): ClaudeManagedPolicy | null {
  // On Windows the user-writable HKCU policy ranks last (it applies only when no administrator source delivers a policy).
  const sources = [mdmSource(ctx, account), managedPath ? fileSource(ctx, managedPath) : null, registrySource(ctx, 'HKCU', 'user-policy')].filter((x): x is ClaudeManagedSource => x !== null);
  if (sources.length === 0) return null;
  const controlling = sources.find((x) => x.doc !== null && (x.policy || 'managedSourcesBehavior' in x.doc));
  const behavior: ClaudeManagedPolicy['behavior'] = controlling?.doc?.managedSourcesBehavior === 'merge' ? 'merge' : 'first-wins';
  const withPolicy = sources.filter((x) => x.policy);
  const applied = behavior === 'merge' ? withPolicy : withPolicy.slice(0, 1);
  const spec = ctx.hookInstall('claude-code', 'user');
  const bool = (key: string): boolean | undefined => {
    const values = applied.map((x) => x.doc![key]).filter((v): v is boolean => typeof v === 'boolean');
    if (values.length === 0) return undefined;
    return behavior === 'merge' ? values.includes(true) : values[0];
  };
  let ourHooks = false;
  const denyRules = new Set<string>();
  for (const x of applied) {
    if (spec) { try { if (swayantraCommands(x.doc!, spec.shape).size > 0) ourHooks = true; } catch { /* not a hooks object */ } }
    const perms = x.doc!.permissions;
    if (isObject(perms) && Array.isArray(perms.deny)) for (const r of perms.deny) if (typeof r === 'string') denyRules.add(r);
  }
  const errors = sources.flatMap((x) => (x.error ? [x.error] : []));
  return {
    path: (applied.length ? applied : sources.slice(0, 1)).map((x) => x.path).join(', '),
    disableAllHooks: bool('disableAllHooks'),
    allowManagedHooksOnly: bool('allowManagedHooksOnly'),
    allowManagedPermissionRulesOnly: bool('allowManagedPermissionRulesOnly'),
    ourHooks,
    denyRules: [...denyRules],
    policyHelper: applied.length > 0 && applied[0]!.doc!.policyHelper !== undefined,
    behavior,
    sources,
    ...(errors.length ? { error: errors[0] } : {}),
    errors,
  };
}

/** Where Claude Code's `disableAllHooks`, `allowManagedHooksOnly` and `allowManagedPermissionRulesOnly` stand on this machine and in the current repository. */
export function claudeHookSwitches(ctx: DoctorContext): ClaudeHookSwitches {
  const t = ctx.platform.configFiles;
  const userLoc = t['claude-code.settings.user'];
  const userPath = userLoc ? configFileCandidates(userLoc, ctx.paths)[0]! : ctx.path.join(ctx.paths.home, '.claude', 'settings.json');
  const at = (id: string): ClaudeSettingsScope | null => {
    const loc = t[id];
    if (!loc || !ctx.paths.projectDir) return null;
    const p = configFileCandidates(loc, ctx.paths)[0]!;
    return { path: p, ...scopeOf(readJsonFile(ctx, p)) };
  };
  const managedLoc = t['claude-code.settings.managed'];
  let account: string | null = null;
  if (ctx.platform.os === 'darwin') { try { account = ctx.hookConfig().account.name || null; } catch { account = null; } }
  const remote = ctx.path.join(ctx.path.dirname(userPath), 'remote-settings.json');
  let remoteCache: string | null = null;
  try { ctx.fs.lstat(remote); remoteCache = remote; } catch { remoteCache = null; }
  return {
    user: { path: userPath, ...scopeOf(readJsonFile(ctx, userPath)) },
    project: at('claude-code.settings.project'),
    local: at('claude-code.settings.local'),
    managed: claudeManagedPolicy(ctx, managedLoc ? managedLoc.path : null, account),
    remoteCache,
  };
}

/** `disableAllHooks` as Claude Code reads it in the current repository, below managed settings and `--settings`: the local file, else the project's, else the user's. */
export function effectiveDisableAllHooks(s: ClaudeHookSwitches): { value: boolean; from: string | null } {
  for (const scope of [s.local, s.project, s.user]) if (scope && scope.value !== undefined) return { value: scope.value, from: scope.path };
  return { value: false, from: null };
}
