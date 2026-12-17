/**
 * The Windows path table ("Windows path table"): where each runtime's
 * config files live on Windows, where Govern Agents' user install, state, backups and locks are, where the runtimes'
 * binaries are looked for, and the Windows forms of the 1.11 skill directories and the 2.12 decoy files. The
 * writers, `doctor` (5.6) and `scan` (5.9) read it through `./index.ts` (`platformFor('win32')`), exactly as
 * they read `darwin.ts` and `linux.ts`.
 *
 * The spec puts this table in `./windows.ts`; it lives here because `./windows.ts` is in the hook graph (loaded by
 * `./host.ts` on `win32`) and this table's types come from `./index.ts`, which imports `@governagents/connectors`
 * types, which `scripts/lint-hook-imports.mjs` refuses there (the same reason put `Platform` in `./host.ts`).
 *
 * Every path is relative to the profile directory (`FOLDERID_Profile`, never `USERPROFILE`) unless it says
 * otherwise, with Windows separators; the path functions in `./index.ts` join it with `path.win32` and compare it
 * case-insensitively. Every entry names its documentation; the Windows capture on the clean Windows VM
 * confirms each one, and **the capture wins** on any difference (live: no Windows machine has run it yet).
 *
 * The managed locations a managed install writes (Codex `requirements.toml`,
 * Copilot `policy.d`, Claude Code's drop-in, Cursor's enterprise hooks) are built from the known folders and
 * `capabilities.json` `windowsManaged` (`./windows-managed-table.ts`, `windowsManagedTable`), never from the literals
 * here; the literal managed entries that stay in this table are read only (doctor, scan, a user install).
 *
 * Pure data. Open source (`packages/cli`): no tenant or database code.
 */
import type { ConfigFileLocation, PlatformTable, RuntimeLocations } from './index';

const CLAUDE_SETTINGS = 'https://code.claude.com/docs/en/settings (read 2026-10-20): "On Windows, `~/.claude` means `%USERPROFILE%\\.claude`"; CLAUDE_CONFIG_DIR moves it';
const CLAUDE_MANAGED = 'https://code.claude.com/docs/en/managed-settings (read 2026-10-20): managed-settings.json and managed-settings.d/ in C:\\Program Files\\ClaudeCode\\ on Windows (the legacy C:\\ProgramData\\ClaudeCode path is not read)';
const CLAUDE_SETUP = 'https://code.claude.com/docs/en/setup (read 2026-10-20): the native installer puts %USERPROFILE%\\.local\\bin\\claude.exe on Windows; `claude --version` prints the version; ~/.claude.json is %USERPROFILE%\\.claude.json';
const CURSOR_HOOKS = 'https://cursor.com/docs/agent/hooks (read 2026-10-20): user ~/.cursor/hooks.json, project <project-root>/.cursor/hooks.json, enterprise C:\\ProgramData\\Cursor\\hooks.json on Windows';
const CURSOR_CLI = 'https://cursor.com/docs/cli/reference/configuration (read 2026-10-20): Windows global config $env:USERPROFILE\\.cursor\\cli-config.json, CURSOR_CONFIG_DIR moves it; project <project>/.cursor/cli.json';
const CURSOR_MCP = 'https://cursor.com/docs/context/mcp (read 2026-10-16)';
const CAPTURE = 'confirmed by the Windows capture on the clean Windows VM (live)';
// Codex and Copilot CLI.
const CODEX_HOOKS = 'https://learn.chatgpt.com/docs/hooks (read 2026-10-20): user hooks in ~/.codex/hooks.json, with no Windows form given; on Windows ~ is the profile';
const CODEX_CONFIG = 'https://learn.chatgpt.com/docs/config-file/config-advanced (read 2026-10-16): CODEX_HOME defaults to ~/.codex, config.toml included';
const CODEX_RULES = 'https://learn.chatgpt.com/docs/agent-configuration/rules (read 2026-10-17): .rules files under rules/ next to an active config layer (the user layer is ~/.codex/rules/); CODEX_HOME moves that layer';
const COPILOT_HOOKS = 'https://docs.github.com/en/copilot/reference/hooks-reference (read 2026-10-20): user hooks in ~/.copilot/hooks/, "or %USERPROFILE%\\.copilot\\hooks\\ on Windows"; $COPILOT_HOME/hooks/ when COPILOT_HOME is set';
const COPILOT_CLI_CONFIG = 'https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference (read 2026-10-16): ~/.copilot/settings.json ($COPILOT_HOME replaces ~/.copilot), .github/copilot/settings.json and .github/copilot/settings.local.json';
const CAPTURE_W3B = 'confirmed by the Windows capture on the clean Windows VM (live)';

/** The user install (the `install.ps1`): `<LOCALAPPDATA>\Programs\GovernAgents\governagents.exe`, relative to `FOLDERID_LocalAppData`. */
export const WINDOWS_USER_INSTALL = 'Programs\\GovernAgents\\governagents.exe';
/**
 * The user install from before the rename, `<LOCALAPPDATA>\Programs\SwaYantra\swayantra.exe`: where it exists, it is the
 * user install (`userInstallPath`), updated in place, because the hook entries written for it name that folder.
 */
export const LEGACY_WINDOWS_USER_INSTALL = 'Programs\\SwaYantra\\swayantra.exe';

/** The runtimes whose writers run on Windows: the Claude Code and Cursor, and the Codex and Copilot CLI. */
export const WINDOWS_WRITER_RUNTIMES = Object.freeze(['claude-code', 'cursor', 'codex', 'copilot-cli'] as const);

/**
 * How each runtime's Windows hook launcher starts a hook command, and so how the writers spell it ("Hook entries"; recorded as the `windows-hook-launcher` finding of each runtime in `capabilities.json`, unverified
 * until the Windows capture). The command is always the resolved real path of `swayantra.exe` followed by
 * `hook <runtime> --timeout <s>`, never an npm `.cmd` shim or the npm wrapper.
 *
 *   - `exec` (Claude Code): the hooks reference's exec form. `command` is the `.exe` alone and `args` the words, so
 *     Claude Code "spawns it directly with `args` as the argument vector. There is no shell", and an absolute path
 *     with spaces "is a single valid executable". The reference gives this form, with `"onFailure": "block"`, for a
 *     hook that "runs one `.exe`" on Windows, whether or not Git Bash is installed: the shell form runs through Git
 *     Bash, or PowerShell without it, which would read a quoted path differently.
 *   - `quoted` (Cursor): the hooks reference documents no Windows launcher, only that `command` "can be a shell
 *     string, an absolute path, or a relative path". The command is `"<exe>" hook cursor --timeout <s>`: cmd.exe and
 *     Git Bash both run that as the program and its words, and PowerShell refuses it as a parse error, which a
 *     `failClosed: true` entry blocks on. Paths that cmd or Git Bash would read differently (`"`, `%`, `$`, a
 *     backtick, `!`, a UNC path) are refused by the writer.
 *   - `quoted` (Codex): the hooks page names no Windows shell; it says only that `commandWindows` is "an
 *     optional Windows-only command override" of `command`. Codex's own source (openai/codex,
 *     `codex-rs/hooks/src/engine/command_runner.rs`, read 2026-10-20) runs a hook command on Windows as
 *     `%COMSPEC%` (default `cmd.exe`) `/C "<command>"`, so the entry is the quoted line in `command`, which cmd
 *     runs as the program and its words; no `commandWindows` is written (the file is this machine's own). Codex
 *     lets a call proceed when a hook cannot start (T5), so a launcher that reads it otherwise fails open:
 *     `doctor` reports a Codex hook that never reaches Govern Agents (`codex-hooks-trusted`).
 *   - `powershell` (Copilot CLI): the hooks reference gives each entry a `bash` key, "Shell command for Unix",
 *     and a `powershell` key, "Shell command for Windows" (`command` is the cross-platform fallback, and an explicit
 *     key "takes precedence on its platform"), so on Windows the entry carries `powershell` in place of `bash`
 *     (`commandKey`). The value is a .NET Process bridge: it reads PowerShell's redirected stdin, writes it to the
 *     native launcher's redirected pipe, relays stdout/stderr exactly and exits with the child code. The executable
 *     path and argument string are single-quoted literals (`'` doubled); a start or bridge error is caught and exits
 *     2. Copilot does not document whether it uses `-Command` or `-File`, so the form holds under either. Copilot's
 *     preToolUse fails closed on a crash or a non-zero exit.
 */
export type WindowsHookLauncher =
  | { kind: 'exec'; argsKey: string; source: string }
  | { kind: 'quoted'; source: string }
  | { kind: 'powershell'; commandKey: string; source: string };

export const WINDOWS_HOOK_LAUNCHERS: Readonly<Record<string, WindowsHookLauncher>> = Object.freeze({
  'claude-code': Object.freeze({ kind: 'exec' as const, argsKey: 'args', source: 'https://code.claude.com/docs/en/hooks (read 2026-10-20): "Exec form and shell form", and "Failed hooks on Windows without Git Bash": put the program in `command` and its arguments in `args` and add "onFailure": "block"' }),
  cursor: Object.freeze({ kind: 'quoted' as const, source: 'https://cursor.com/docs/agent/hooks (read 2026-10-20): no Windows launcher documented; the quoted form runs under cmd.exe and Git Bash and fails closed under PowerShell' }),
  codex: Object.freeze({ kind: 'quoted' as const, source: 'https://learn.chatgpt.com/docs/hooks (read 2026-10-20): no Windows shell documented, commandWindows overrides command on Windows; openai/codex codex-rs/hooks/src/engine/command_runner.rs (read 2026-10-20): %COMSPEC% (default cmd.exe) /C "<command>" on Windows' }),
  'copilot-cli': Object.freeze({ kind: 'powershell' as const, commandKey: 'powershell', source: 'https://docs.github.com/en/copilot/reference/hooks-reference (read 2026-10-20): powershell is the "Shell command for Windows", bash the one for Unix; learn.microsoft.com about_Operators (call operator &), about_Quoting_Rules, about_Try_Catch_Finally and about_Pwsh (exit codes under -Command and -File; exit $LASTEXITCODE), read 2026-10-20' }),
});

/** The 1.11 skill directories on Windows, relative to the profile (`SKILL_DIRECTORIES` in `../docs/agents.ts`, with `\`). */
export const WINDOWS_SKILL_DIRECTORIES: Readonly<Record<string, readonly string[]>> = Object.freeze({
  'claude-code': Object.freeze(['.claude\\skills']),
  cursor: Object.freeze(['.cursor\\skills', '.agents\\skills', '.claude\\skills', '.codex\\skills']),
  codex: Object.freeze(['.agents\\skills']),
  copilot: Object.freeze(['.copilot\\skills', '.agents\\skills']),
});

/**
 * The 2.12 decoy files on Windows, relative to the profile, for the file to use (`AWS_CREDENTIALS_FILE` and
 * `ENV_FILE` in `../decoys.ts`, with `\`). `init` plants no decoy on Windows yet: `../decoys.ts` writes with the POSIX
 * primitives, and its Windows form (the `atomicReplace` under `withFileLock`) is the file's
 * (`TODO(2.12 Windows)`).
 */
export const WINDOWS_DECOY_FILES = Object.freeze({
  awsCredentials: '.aws\\credentials',
  env: '.env',
  source: 'https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html (read 2026-10-18): %USERPROFILE%\\.aws\\credentials on Windows',
});

const loc = (scope: ConfigFileLocation['scope'], p: string, source: string, overrides?: ConfigFileLocation['overrides'], capture: string = CAPTURE): ConfigFileLocation =>
  Object.freeze({ scope, path: p, source: `${source}; ${capture}`, ...(overrides ? { overrides: Object.freeze(overrides.map((o) => Object.freeze({ ...o }))) } : {}) });
/** A Codex or Copilot CLI location, confirmed by the capture (live). */
const locW3b = (scope: ConfigFileLocation['scope'], p: string, source: string, overrides?: ConfigFileLocation['overrides']): ConfigFileLocation => loc(scope, p, source, overrides, CAPTURE_W3B);

export const WINDOWS_CONFIG_FILES: Readonly<Record<string, ConfigFileLocation>> = Object.freeze({
  'claude-code.settings.user': loc('home', '.claude\\settings.json', CLAUDE_SETTINGS, [{ env: 'CLAUDE_CONFIG_DIR', path: 'settings.json' }]),
  'claude-code.settings.project': loc('project', '.claude\\settings.json', CLAUDE_SETTINGS),
  // Read only, by `doctor`: the personal project file. No writer writes it.
  'claude-code.settings.local': loc('project', '.claude\\settings.local.json', CLAUDE_SETTINGS),
  // Read only on a user install (doctor's `disableAllHooks` / `allowManagedHooksOnly`); written.
  'claude-code.settings.managed': loc('system', 'C:\\Program Files\\ClaudeCode\\managed-settings.json', CLAUDE_MANAGED),
  'claude-code.managed-dropin.managed': loc('system', 'C:\\Program Files\\ClaudeCode\\managed-settings.d\\50-governagents.json', CLAUDE_MANAGED),
  'claude-code.mcp.user': loc('home', '.claude.json', CLAUDE_SETUP),
  'claude-code.mcp.project': loc('project', '.mcp.json', 'https://code.claude.com/docs/en/mcp (read 2026-10-16): project scope, .mcp.json at the project root'),
  'cursor.hooks.user': loc('home', '.cursor\\hooks.json', CURSOR_HOOKS),
  'cursor.hooks.project': loc('project', '.cursor\\hooks.json', CURSOR_HOOKS),
  // Read only on a user install; a managed install writes it under FOLDERID_ProgramData (windowsManagedTable).
  'cursor.hooks.managed': loc('system', 'C:\\ProgramData\\Cursor\\hooks.json', CURSOR_HOOKS),
  'cursor-cli.config.user': loc('home', '.cursor\\cli-config.json', CURSOR_CLI, [{ env: 'CURSOR_CONFIG_DIR', path: 'cli-config.json' }]),
  'cursor-cli.config.project': loc('project', '.cursor\\cli.json', CURSOR_CLI),
  'cursor.mcp.user': loc('home', '.cursor\\mcp.json', CURSOR_MCP),
  'cursor.mcp.project': loc('project', '.cursor\\mcp.json', CURSOR_MCP),
  // The files the Codex and Copilot CLI writers write (`hookInstall.user`), with the overrides the
  // POSIX table carries (`./shared.ts`): the hooks page names only ~/.codex/hooks.json, so it has no CODEX_HOME override.
  'codex.hooks.user': locW3b('home', '.codex\\hooks.json', CODEX_HOOKS),
  'codex.config.user': locW3b('home', '.codex\\config.toml', `${CODEX_CONFIG};  list <profile>\\.codex\\config.toml`, [{ env: 'CODEX_HOME', path: 'config.toml' }]),
  'codex.rules.user': locW3b('home', '.codex\\rules\\governagents.rules', CODEX_RULES, [{ env: 'CODEX_HOME', path: 'rules\\governagents.rules' }]),
  'copilot-cli.hooks.user': locW3b('home', '.copilot\\hooks\\governagents.json', COPILOT_HOOKS, [{ env: 'COPILOT_HOME', path: 'hooks\\governagents.json' }]),
  // Read only, by doctor's copilot-repo-disable-all-hooks (capabilities.json copilot-cli `hookSwitches`). No writer writes them.
  'copilot-cli.settings.user': locW3b('home', '.copilot\\settings.json', COPILOT_CLI_CONFIG, [{ env: 'COPILOT_HOME', path: 'settings.json' }]),
  'copilot-cli.settings.project': locW3b('project', '.github\\copilot\\settings.json', COPILOT_CLI_CONFIG),
  'copilot-cli.settings.local': locW3b('project', '.github\\copilot\\settings.local.json', COPILOT_CLI_CONFIG),
  'copilot-cli.mcp.user': loc('home', '.copilot\\mcp-config.json', 'https://docs.github.com/en/copilot/reference/cli-command-reference (read 2026-10-16): ~/.copilot/mcp-config.json;  lists <profile>\\.copilot\\', [{ env: 'COPILOT_HOME', path: 'mcp-config.json' }]),
  'copilot-cli.mcp.project': loc('project', '.github\\mcp.json', 'https://docs.github.com/en/copilot/reference/cli-command-reference (read 2026-10-16)'),
  'copilot-vscode.mcp.project': loc('project', '.vscode\\mcp.json', 'https://code.visualstudio.com/docs/copilot/reference/mcp-configuration (read 2026-10-16)'),
});

const runtime = (r: RuntimeLocations): RuntimeLocations => Object.freeze({ ...r, binaries: Object.freeze([...r.binaries]), searchDirs: Object.freeze([...r.searchDirs]), apps: Object.freeze([...r.apps]), configDirs: Object.freeze(r.configDirs.map((d) => Object.freeze({ ...d }))), versionArgs: Object.freeze([...r.versionArgs]) });

/**
 * Where each runtime is looked for on Windows. A name without an extension is looked up with `PATHEXT` (cmd's
 * rule), so `claude` finds `claude.exe` (the native installer, WinGet) or `claude.cmd` (npm). `~\` is the profile.
 */
export const WINDOWS_RUNTIMES: Readonly<Record<string, RuntimeLocations>> = Object.freeze({
  'claude-code': runtime({ binaries: ['claude'], searchDirs: ['~\\.local\\bin'], apps: [], configDirs: [{ path: '~\\.claude', env: 'CLAUDE_CONFIG_DIR' }], versionArgs: ['--version'] }),
  // Cursor documents `agent` for its CLI on Windows without the file it installs; `cursor-agent` and the IDE's
  // `cursor` launcher are the POSIX table's names, and ~\.cursor is the documented config directory (live: the
  // capture records the Windows file names).
  cursor: runtime({ binaries: ['cursor-agent', 'cursor'], searchDirs: [], apps: [], configDirs: [{ path: '~\\.cursor' }], versionArgs: ['--version'] }),
  // `codex` and `copilot` on PATH only, as on POSIX (with PATHEXT, so npm's `codex.cmd` / `copilot.cmd`
  // shims are found too); `--version` runs a `.cmd` through cmd.exe without a shell of ours (`windowsExec`).
  codex: runtime({ binaries: ['codex'], searchDirs: [], apps: [], configDirs: [{ path: '~\\.codex', env: 'CODEX_HOME' }], versionArgs: ['--version'] }),
  'copilot-cli': runtime({ binaries: ['copilot'], searchDirs: [], apps: [], configDirs: [{ path: '~\\.copilot', env: 'COPILOT_HOME' }], versionArgs: ['--version'] }),
});

export const WINDOWS: PlatformTable = Object.freeze({
  os: 'win32' as const,
  stateDir: '.governagents',
  userInstallPath: WINDOWS_USER_INSTALL,
  legacyUserInstallPath: LEGACY_WINDOWS_USER_INSTALL,
  userInstallRoot: 'local-app-data' as const,
  backupsDir: '.governagents\\backups',
  locksDir: '.governagents\\locks',
  configFiles: WINDOWS_CONFIG_FILES,
  runtimes: WINDOWS_RUNTIMES,
});
