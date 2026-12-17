/**
 * `governagents scan`'s runtime table: the five
 * coding-agent runtimes the scan looks for, how it finds each one (the binary, the app bundle, the
 * config directory), how it reads the version, which hook files it reads, and where each keeps its MCP
 * servers.
 *
 *   - Where to look comes from the path tables (`../platform/`, `runtimes`) when they have an
 *     entry (Claude Code, Cursor and Codex today; this adds Copilot CLI); a runtime with a config
 *     writer is detected with the
 *     writer's own `detect`, and its files are verified by doctor's checks (`./report.ts`).
 *   - Copilot CLI (until the path tables have it) and VS Code: this module's own entries
 *     (`OWN_LOCATIONS`), from the vendors' documentation (the sources below), which 5.10's VS Code
 *     check reuses.
 *   - Hook files: the modes each runtime's `hookInstall` data names (`@governagents/connectors`), resolved through the path tables; nothing here names a hook path of its own.
 *   - MCP config files: each entry's `mcp` list below, the files `capabilities.json` records under
 *     each runtime's `mcp.configFiles`. `test/scan.test.ts` checks the table against the record, so
 *     a file added there fails the test until it is added here.
 *
 * Detection runs the runtime's own `--version` (no shell, five seconds, only PATH and HOME), as the
 * writers' `detect` does; nothing else is executed. Open source (`packages/cli`): no tenant or
 * database code.
 */
import type { HookInstallMode } from '@governagents/connectors';
import { expandHome, runtimeConfigDir, type PathContext, type PlatformOs, type PlatformTable, type RuntimeLocations } from '../platform/index';
import { defaultExec, posixWriterFs, readVersion } from '../writers/common';
import type { WriterFs } from '../writers/fs';
import type { ExecFn } from '../writers/types';

/** The five runtimes lists, by their `capabilities.json` and connector ids. */
export const SCAN_RUNTIMES = ['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode'] as const;
export type ScanRuntime = (typeof SCAN_RUNTIMES)[number];

/** The scope a file sits in, as `capabilities.json` names install modes. */
export type McpScope = 'user' | 'project';

/** One file a runtime reads its MCP servers from. */
export interface McpConfigFile {
  scope: McpScope;
  /** The path-table id that resolves it (its overrides apply), when the table has one. */
  platformId?: string;
  /** The documented path (`~/`-relative for user, project-relative for project): `capabilities.json`'s. */
  path: string;
  format: 'json' | 'toml';
  /** The servers map. */
  key: string;
}

export interface ScanRuntimeEntry {
  runtime: ScanRuntime;
  label: string;
  /** The `hookInstall` modes whose files the scan reads (the connector data's own list for the runtime). */
  hookModes: readonly HookInstallMode[];
  mcp: readonly McpConfigFile[];
  sources: readonly string[];
}

const COPILOT_CLI_DOCS = 'https://docs.github.com/en/copilot/reference/cli-command-reference (read 2026-10-18): the command is `copilot`; COPILOT_HOME replaces ~/.copilot. The version is read with `copilot --version`, as the live-agent harness reads it (packages/agent-harness/src/drivers/copilot-cli.ts); the page documents `copilot version`, which also checks for updates over the network, so the scan never runs it';
const VSCODE_DOCS = 'https://code.visualstudio.com/docs/configure/command-line, https://code.visualstudio.com/docs/setup/mac and https://code.visualstudio.com/docs/configure/settings (read 2026-10-18): the launcher is `code`, `code --version` prints the version first; on macOS the app is /Applications/Visual Studio Code.app with the launcher in Contents/Resources/app/bin; user settings live under ~/Library/Application Support/Code/User (macOS) and ~/.config/Code/User (Linux)';

/** Detection entries for runtimes the path tables have none for (read only when they have none: This adds `copilot-cli` there). */
const OWN_LOCATIONS: Readonly<Record<PlatformOs, Readonly<Partial<Record<ScanRuntime, RuntimeLocations>>>>> = Object.freeze({
  darwin: Object.freeze({
    'copilot-cli': Object.freeze({ binaries: Object.freeze(['copilot']), searchDirs: Object.freeze([]), apps: Object.freeze([]), configDirs: Object.freeze([Object.freeze({ path: '~/.copilot', env: 'COPILOT_HOME' })]), versionArgs: Object.freeze(['--version']) }),
    'copilot-vscode': Object.freeze({
      binaries: Object.freeze(['code']),
      searchDirs: Object.freeze(['/Applications/Visual Studio Code.app/Contents/Resources/app/bin', '~/Applications/Visual Studio Code.app/Contents/Resources/app/bin']),
      apps: Object.freeze(['/Applications/Visual Studio Code.app', '~/Applications/Visual Studio Code.app']),
      configDirs: Object.freeze([Object.freeze({ path: '~/Library/Application Support/Code' })]),
      versionArgs: Object.freeze(['--version']),
    }),
  }),
  linux: Object.freeze({
    'copilot-cli': Object.freeze({ binaries: Object.freeze(['copilot']), searchDirs: Object.freeze([]), apps: Object.freeze([]), configDirs: Object.freeze([Object.freeze({ path: '~/.copilot', env: 'COPILOT_HOME' })]), versionArgs: Object.freeze(['--version']) }),
    'copilot-vscode': Object.freeze({ binaries: Object.freeze(['code']), searchDirs: Object.freeze([]), apps: Object.freeze([]), configDirs: Object.freeze([Object.freeze({ path: '~/.config/Code' })]), versionArgs: Object.freeze(['--version']) }),
  }),
  // Copilot CLI is in the Windows path table (`../platform/windows-table.ts`); VS Code's launcher is `code`
  // (`code.cmd` through PATHEXT), its user data under %APPDATA%\Code (code.visualstudio.com/docs/configure/settings,
  // read 2026-10-20: "Windows %APPDATA%\Code\User\settings.json"), here at the RoamingAppData default under the profile.
  win32: Object.freeze({
    'copilot-vscode': Object.freeze({ binaries: Object.freeze(['code']), searchDirs: Object.freeze([]), apps: Object.freeze([]), configDirs: Object.freeze([Object.freeze({ path: '~\\AppData\\Roaming\\Code' })]), versionArgs: Object.freeze(['--version']) }),
  }),
});

const CAP = 'packages/connectors/src/capabilities.json mcp.configFiles';

/** The runtimes, in the order the report lists them. */
export const SCAN_RUNTIME_TABLE: readonly ScanRuntimeEntry[] = Object.freeze([
  Object.freeze({
    runtime: 'claude-code' as const,
    label: 'Claude Code',
    // 'managed' since 5.7.2: the connector data's managed drop-in (managed-settings.d/50-governagents.json).
    hookModes: Object.freeze(['user', 'repo', 'managed'] as const),
    // ~/.claude.json also holds the sign-in session: only its top-level mcpServers is read.
    mcp: Object.freeze([
      Object.freeze({ scope: 'user' as const, platformId: 'claude-code.mcp.user', path: '~/.claude.json', format: 'json' as const, key: 'mcpServers' }),
      Object.freeze({ scope: 'project' as const, platformId: 'claude-code.mcp.project', path: '.mcp.json', format: 'json' as const, key: 'mcpServers' }),
    ]),
    sources: Object.freeze(['packages/cli/src/platform/shared.ts', CAP]),
  }),
  Object.freeze({
    runtime: 'cursor' as const,
    label: 'Grok Build (Cursor)',
    // 'managed' since 5.7.2: the connector data's enterprise hooks.json.
    hookModes: Object.freeze(['user', 'repo', 'managed'] as const),
    mcp: Object.freeze([
      Object.freeze({ scope: 'user' as const, platformId: 'cursor.mcp.user', path: '~/.cursor/mcp.json', format: 'json' as const, key: 'mcpServers' }),
      Object.freeze({ scope: 'project' as const, platformId: 'cursor.mcp.project', path: '.cursor/mcp.json', format: 'json' as const, key: 'mcpServers' }),
    ]),
    sources: Object.freeze(['packages/cli/src/platform/shared.ts and darwin.ts', CAP]),
  }),
  Object.freeze({
    runtime: 'codex' as const,
    label: 'ChatGPT (Codex)',
    hookModes: Object.freeze(['user', 'managed'] as const),
    mcp: Object.freeze([
      Object.freeze({ scope: 'user' as const, platformId: 'codex.config.user', path: '~/.codex/config.toml', format: 'toml' as const, key: 'mcp_servers' }),
      // Not in the path tables (no writer writes it): the record's project file, read in the repository only.
      Object.freeze({ scope: 'project' as const, path: '.codex/config.toml', format: 'toml' as const, key: 'mcp_servers' }),
    ]),
    sources: Object.freeze(['packages/cli/src/platform/shared.ts', CAP]),
  }),
  Object.freeze({
    runtime: 'copilot-cli' as const,
    label: 'GitHub Copilot CLI',
    hookModes: Object.freeze(['user', 'managed'] as const),
    mcp: Object.freeze([
      Object.freeze({ scope: 'user' as const, platformId: 'copilot-cli.mcp.user', path: '~/.copilot/mcp-config.json', format: 'json' as const, key: 'mcpServers' }),
      Object.freeze({ scope: 'project' as const, platformId: 'copilot-cli.mcp.project', path: '.github/mcp.json', format: 'json' as const, key: 'mcpServers' }),
    ]),
    sources: Object.freeze([COPILOT_CLI_DOCS, CAP]),
  }),
  Object.freeze({
    runtime: 'copilot-vscode' as const,
    label: 'VS Code (Copilot agent mode)',
    hookModes: Object.freeze(['user', 'repo', 'managed'] as const),
    // The user profile's mcp.json has no documented literal path (capabilities.json copilot-vscode mcp.notes), so it is not read.
    mcp: Object.freeze([Object.freeze({ scope: 'project' as const, platformId: 'copilot-vscode.mcp.project', path: '.vscode/mcp.json', format: 'json' as const, key: 'servers' })]),
    sources: Object.freeze([VSCODE_DOCS, CAP]),
  }),
]);

export function scanRuntimeEntry(runtime: ScanRuntime): ScanRuntimeEntry {
  return SCAN_RUNTIME_TABLE.find((e) => e.runtime === runtime)!;
}

/** Where to look for a runtime on this OS: the path table's entry, else this module's own. */
export function runtimeLocations(platform: PlatformTable, runtime: ScanRuntime): RuntimeLocations | null {
  return platform.runtimes[runtime] ?? OWN_LOCATIONS[platform.os][runtime] ?? null;
}

export interface FoundBinary {
  name: string;
  path: string;
  version: string | null;
}

/** What the scan found of one runtime on this machine. */
export interface RuntimePresence {
  runtime: ScanRuntime;
  installed: boolean;
  binaries: FoundBinary[];
  apps: string[];
  configDirs: Array<{ path: string; exists: boolean }>;
  version: string | null;
}

export interface DetectOptions {
  paths: PathContext;
  platform: PlatformTable;
  exec?: ExecFn;
  /** The writers' file calls (Windows: `PATHEXT` and case-insensitive `PATH`); default POSIX. */
  fs?: WriterFs;
}

/**
 * Whether a runtime is installed, the way the writers' `detect` decides it (`detectRuntime` in
 * `../writers/common.ts`): one of its binaries on PATH or in the table's search directories (with the
 * version it prints), an app bundle, or a config directory. Never throws; a runtime this OS has no
 * entry for is not installed.
 */
export function detectScanRuntime(runtime: ScanRuntime, opts: DetectOptions): RuntimePresence {
  const none: RuntimePresence = { runtime, installed: false, binaries: [], apps: [], configDirs: [], version: null };
  const loc = runtimeLocations(opts.platform, runtime);
  if (!loc) return none;
  const fs = opts.fs ?? posixWriterFs;
  const exec = opts.exec ?? fs.exec ?? defaultExec;
  const pathVar = fs.os === 'win32' ? Object.entries(opts.paths.env).find(([k]) => k.toUpperCase() === 'PATH')?.[1] : opts.paths.env.PATH;
  let extra: string[];
  try { extra = loc.searchDirs.map((d) => expandHome(d, opts.paths)); } catch { return none; }
  const binaries: FoundBinary[] = [];
  for (const name of loc.binaries) {
    const p = fs.findExecutable(name, opts.paths.env, extra);
    if (p) binaries.push({ name, path: p, version: readVersion(exec, p, loc.versionArgs, { PATH: pathVar, HOME: opts.paths.home }).version });
  }
  const apps = loc.apps.map((a) => expandHome(a, opts.paths)).filter((a) => fs.exists(a));
  const configDirs = loc.configDirs.map((d) => { const p = runtimeConfigDir(d, opts.paths); return { path: p, exists: fs.exists(p) }; });
  const installed = binaries.length > 0 || apps.length > 0 || configDirs.some((d) => d.exists);
  return { runtime, installed, binaries, apps, configDirs, version: binaries.find((b) => b.version)?.version ?? null };
}
