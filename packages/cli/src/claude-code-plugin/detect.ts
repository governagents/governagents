/**
 * Finding the Govern Agents Claude Code plugin on this machine, for `governagents init` (the
 * Claude Code writer then writes no hook entries of its own, only the `permissions.deny` floor and the MCP bridge),
 * `doctor` (`double-registration`, `hooks-present`) and `uninstall` (a note: it does not remove the plugin).
 *
 * Where Claude Code records plugins (code.claude.com/docs/en/plugins/loading, read 2026-10-20):
 *
 *   - the plugins root is `~/.claude/plugins` unless `CLAUDE_CODE_PLUGIN_CACHE_DIR` moves it; here `~/.claude` is the
 *     path table's Claude Code config directory (`CLAUDE_CONFIG_DIR` moves it);
 *   - `installed_plugins.json` records each install with its `scope`, `installPath` and `version`, keyed by the plugin
 *     id `<name>@<marketplace>` (one record or a list of records per id; both shapes are read);
 *   - `enabledPlugins` in the settings files says whether an installed plugin is on: user, then project, then local,
 *     the later winning; an id no file names follows the manifest's `defaultEnabled`, which ours leaves `true`.
 *     Managed settings rank above them all; this reader does not read them (doctor's managed checks report what it
 *     cannot see).
 *
 * A plugin counts as Govern Agents' when its name is `governagents` or `swayantra` (from any marketplace: the self-hosted one, or a
 * directory listing) and the `hooks/hooks.json` in its install path runs the Govern Agents hook only in the per-machine form
 * the plugin ships (`"$HOME/.swayantra/bin/swayantra" hook …`). A plugin named `swayantra` whose hooks run anything else
 * is reported as `foreign`, never as ours, so `init` keeps writing its own entries beside it.
 *
 * Read only: nothing here writes a file. Open source (`packages/cli`): no tenant or database code.
 */
import * as path from 'node:path';
import { HOOK_ENV_PREFIX, PER_MACHINE_BINARY, ownedCommandPrefixes } from '@governagents/connectors';
import { resolveConfigFile, runtimeConfigDir, type PathContext, type PlatformTable } from '../platform/index';
import { jsonEqual, looksLikeOurHook, ownedCommandsByEvent, type JsonObject } from '../writers/common';
import { CLAUDE_CODE_PLUGIN_NAME, claudeCodePluginEntries, claudeCodePluginSpec, LEGACY_CLAUDE_CODE_PLUGIN_NAME, unguardedPluginCommand } from './files';

/** The file reads detection needs; `readFile` throws as `node:fs` does (`ENOENT` for a missing file). */
export interface PluginIo {
  readFile(p: string): string;
}

const isObject = (v: unknown): v is JsonObject => typeof v === 'object' && v !== null && !Array.isArray(v);

/** The plugins root: `$CLAUDE_CODE_PLUGIN_CACHE_DIR` (absolute), else `<Claude Code config dir>/plugins`. */
export function claudePluginsRoot(paths: PathContext, platform: PlatformTable): string {
  const over = paths.env.CLAUDE_CODE_PLUGIN_CACHE_DIR;
  if (over && path.isAbsolute(over)) return over;
  const dir = platform.runtimes['claude-code']?.configDirs[0];
  return path.join(dir ? runtimeConfigDir(dir, paths) : path.join(paths.home, '.claude'), 'plugins');
}

export type PluginReadState = 'ok' | 'absent' | 'error';

export interface ClaudeCodePluginInstall {
  /** `governagents@<marketplace>` (or `swayantra@<marketplace>`). */
  id: string;
  marketplace: string;
  /** `user`, `project`, `local`, `managed` … as recorded; null when the record has none. */
  scope: string | null;
  /** The project a project or local install belongs to, when the record names one. */
  projectPath: string | null;
  installPath: string | null;
  version: string | null;
  /** Whether Claude Code loads it, from `enabledPlugins` (user, project, local) and the default. */
  enabled: boolean;
  /** The settings file that decided `enabled`, or null for the default. */
  enabledFrom: string | null;
  hooksFile: string | null;
  hooksState: PluginReadState;
  /** Govern Agents hook commands per event in the plugin's hooks file, without the plugin's "set up" test around them. */
  commands: Map<string, string[]>;
  /** Every Govern Agents command in it is the shipped per-machine form (and there is at least one). */
  ours: boolean;
  /** It carries exactly the shipped entries, every event (same command, timeout and `onFailure`). */
  complete: boolean;
  /** The events the shipped plugin has that this install lacks or carries differently. */
  missing: string[];
  problems: string[];
}

export interface ClaudeCodePluginScan {
  root: string;
  installedFile: string;
  state: PluginReadState;
  installs: ClaudeCodePluginInstall[];
  problems: string[];
}

function readJson(io: PluginIo, file: string): { state: PluginReadState; doc?: JsonObject; reason?: string } {
  let text: string;
  try { text = io.readFile(file); } catch (e) {
    const code = typeof e === 'object' && e !== null && 'code' in e ? String((e as { code: unknown }).code) : '';
    if (code === 'ENOENT' || code === 'ENOTDIR') return { state: 'absent' };
    return { state: 'error', reason: `cannot read ${file} (${code || 'error'})` };
  }
  try {
    const doc = JSON.parse(text) as unknown;
    if (!isObject(doc)) return { state: 'error', reason: `${file} is not a JSON object` };
    return { state: 'ok', doc };
  } catch (e) { return { state: 'error', reason: `${file} is not valid JSON (${(e as Error).message})` }; }
}

/** `enabledPlugins[id]` across the settings scopes Claude Code merges for this machine and project, the later winning. */
function enabledState(io: PluginIo, paths: PathContext, platform: PlatformTable, id: string): { enabled: boolean; from: string | null } {
  const files: string[] = [];
  try { files.push(resolveConfigFile(platform, 'claude-code.settings.user', paths)); } catch { /* no table entry */ }
  if (paths.projectDir) for (const fid of ['claude-code.settings.project', 'claude-code.settings.local']) {
    try { files.push(resolveConfigFile(platform, fid, paths)); } catch { /* no table entry */ }
  }
  let enabled = true;
  let from: string | null = null;
  for (const f of files) {
    const r = readJson(io, f);
    const ep = r.doc?.enabledPlugins;
    if (isObject(ep) && typeof ep[id] === 'boolean') { enabled = ep[id] as boolean; from = f; }
  }
  return { enabled, from };
}

const OWNED_PREFIXES = () => {
  const spec = claudeCodePluginSpec();
  return ownedCommandPrefixes(spec.command).filter((p) => p.startsWith(HOOK_ENV_PREFIX.join(' ')));
};

/** What the plugin's hooks file holds of ours, against the shipped entries. Pure apart from the read. */
export function readPluginHooks(io: PluginIo, hooksFile: string): Pick<ClaudeCodePluginInstall, 'hooksState' | 'commands' | 'ours' | 'complete' | 'missing' | 'problems'> {
  const r = readJson(io, hooksFile);
  if (r.state !== 'ok') return { hooksState: r.state, commands: new Map(), ours: false, complete: false, missing: [], problems: r.reason ? [r.reason] : [] };
  const doc = r.doc!;
  const shape = claudeCodePluginSpec().shape;
  let commands = new Map<string, string[]>();
  try { commands = ownedCommandsByEvent(doc, shape, (c) => typeof c === 'string' && looksLikeOurHook(c)); } catch { commands = new Map(); }
  // The shipped form wraps the hook command in the "was this machine set up" test; compare and report the command itself.
  commands = new Map([...commands].map(([event, list]) => [event, list.map((c) => unguardedPluginCommand(event, c))]));
  const prefixes = OWNED_PREFIXES();
  const all = [...commands.values()].flat();
  const ours = all.length > 0 && all.every((c) => prefixes.some((p) => c.startsWith(p)));
  const hooks = isObject(doc.hooks) ? doc.hooks : {};
  const missing: string[] = [];
  for (const e of claudeCodePluginEntries()) {
    const list = Array.isArray(hooks[e.event]) ? (hooks[e.event] as unknown[]) : [];
    const exact = list.some((g) => isObject(g) && Array.isArray(g.hooks) && (e.matcher === undefined ? !('matcher' in g) : g.matcher === e.matcher) && g.hooks.some((h) => jsonEqual(h, e.entry)));
    if (!exact) missing.push(e.event);
  }
  return { hooksState: 'ok', commands, ours, complete: ours && missing.length === 0, missing, problems: [] };
}

/** Every recorded install of a plugin named `governagents` (or `swayantra`, its name before the rename), with whether it is enabled and whether its hooks are ours. */
export function scanClaudeCodePlugins(io: PluginIo, paths: PathContext, platform: PlatformTable): ClaudeCodePluginScan {
  const root = claudePluginsRoot(paths, platform);
  const installedFile = path.join(root, 'installed_plugins.json');
  const r = readJson(io, installedFile);
  const scan: ClaudeCodePluginScan = { root, installedFile, state: r.state, installs: [], problems: r.reason ? [r.reason] : [] };
  if (r.state !== 'ok') return scan;
  const plugins = isObject(r.doc!.plugins) ? r.doc!.plugins : r.doc!;
  for (const [id, value] of Object.entries(plugins)) {
    const at = id.lastIndexOf('@');
    if (at <= 0 || (id.slice(0, at) !== CLAUDE_CODE_PLUGIN_NAME && id.slice(0, at) !== LEGACY_CLAUDE_CODE_PLUGIN_NAME)) continue;
    const records = (Array.isArray(value) ? value : [value]).filter(isObject);
    const { enabled, from } = enabledState(io, paths, platform, id);
    for (const rec of records) {
      const installPath = typeof rec.installPath === 'string' && path.isAbsolute(rec.installPath) ? rec.installPath : null;
      const hooksFile = installPath ? path.join(installPath, 'hooks', 'hooks.json') : null;
      const hooks = hooksFile ? readPluginHooks(io, hooksFile) : { hooksState: 'absent' as const, commands: new Map<string, string[]>(), ours: false, complete: false, missing: [], problems: ['the install record names no absolute installPath'] };
      scan.installs.push({
        id,
        marketplace: id.slice(at + 1),
        scope: typeof rec.scope === 'string' ? rec.scope : null,
        projectPath: typeof rec.projectPath === 'string' ? rec.projectPath : null,
        installPath,
        version: typeof rec.version === 'string' ? rec.version : null,
        enabled,
        enabledFrom: from,
        hooksFile,
        ...hooks,
      });
    }
  }
  return scan;
}

/**
 * The Govern Agents plugin install that registers our hooks for this account (and, with `projectDir`, this project): a
 * user-scope install (or a record with no scope), or a project or local one for this project, that is enabled and
 * whose hooks file runs only our per-machine command. Null when there is none.
 */
export function activeClaudeCodePlugin(io: PluginIo, paths: PathContext, platform: PlatformTable): ClaudeCodePluginInstall | null {
  const scan = scanClaudeCodePlugins(io, paths, platform);
  const here = (i: ClaudeCodePluginInstall) => i.scope === null || i.scope === 'user' || ((i.scope === 'project' || i.scope === 'local') && !!paths.projectDir && !!i.projectPath && path.resolve(i.projectPath) === path.resolve(paths.projectDir));
  return scan.installs.find((i) => here(i) && i.enabled && i.ours) ?? null;
}

/** The binary the shipped plugin runs on this machine: the per-machine path with this home. */
export function pluginBinary(home: string): string {
  return path.join(home, PER_MACHINE_BINARY.slice('$HOME/'.length));
}
