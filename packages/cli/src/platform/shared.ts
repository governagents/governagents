/**
 * The parts of the per-OS path tables that macOS and Linux
 * share: the Govern Agents state directory under the home directory, and the
 * home- and project-rooted config files every runtime documents for both.
 * `darwin.ts` and `linux.ts` add what differs (machine-wide files, Linux's
 * `XDG_CONFIG_HOME`, app bundles). The `windows.ts` builds its own.
 */
import type { ConfigFileLocation, RuntimeLocations } from './index';

/**
 * Relative to the home directory. The `install.sh` installs the binary at `~/.governagents/bin/governagents`. The
 * path functions in `./index.ts` resolve these through the state folder rule (`./state-dir.ts`), so an install from
 * before the rename, whose only folder is `~/.swayantra`, gets the same files under it.
 */
export const POSIX_STATE = Object.freeze({
  stateDir: '.governagents',
  userInstallPath: '.governagents/bin/governagents',
  backupsDir: '.governagents/backups',
  locksDir: '.governagents/locks',
});

const CLAUDE_SETTINGS = 'https://code.claude.com/docs/en/settings (read 2026-10-16)';
const CURSOR_HOOKS = 'https://cursor.com/docs/agent/hooks (read 2026-10-16)';
const CURSOR_CLI = 'https://cursor.com/docs/cli/reference/configuration (read 2026-10-16)';
const CODEX_HOOKS = 'https://learn.chatgpt.com/docs/hooks (developers.openai.com/codex/hooks redirects there; read 2026-10-16)';
const CODEX_CONFIG = 'https://learn.chatgpt.com/docs/config-file/config-advanced (read 2026-10-16)';
const CODEX_RULES = 'https://learn.chatgpt.com/docs/agent-configuration/rules (read 2026-10-17)';
const COPILOT_HOOKS = 'https://docs.github.com/en/copilot/reference/hooks-reference (read 2026-10-16)';
const COPILOT_CLI_CONFIG = 'https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference (read 2026-10-16)';
/** Machine-wide files that are the same path on macOS and Linux (darwin.ts and linux.ts spread them). */
export const CODEX_REQUIREMENTS = Object.freeze({ scope: 'system' as const, path: '/etc/codex/requirements.toml', source: 'https://learn.chatgpt.com/docs/enterprise/managed-configuration (read 2026-10-16): /etc/codex/requirements.toml on Linux and macOS' });
export const COPILOT_POLICY_D = Object.freeze({ scope: 'system' as const, path: '/etc/github-copilot/policy.d/governagents.json', source: `${COPILOT_HOOKS}: /etc/github-copilot/policy.d/*.json on Linux and macOS` });
/**
 * The Govern Agents VS Code agent plugin's hooks file, inside the `file:///` marketplace the managed install
 * lays down beside the binary (`/usr/local/lib/governagents/vscode-marketplace/`), the same on macOS and Linux.
 */
export const VSCODE_PLUGIN_HOOKS = Object.freeze({ scope: 'system' as const, path: '/usr/local/lib/governagents/vscode-marketplace/governagents/hooks.json', source: 'https://code.visualstudio.com/docs/copilot/customization/agent-plugins (read 2026-10-17): a Copilot-format plugin has plugin.json and hooks.json at its root; marketplaces may be a file:/// repository on disk' });
/** The Copilot managed-settings file (Copilot CLI's offline floor keys; VS Code reads it too), per OS. */
export const COPILOT_MANAGED_SETTINGS_SOURCE = 'https://docs.github.com/en/copilot/how-tos/administer-copilot/manage-for-enterprise/use-managed-settings/deploy-managed-settings (read 2026-10-16)';

/** Config files rooted at the home directory or the project, the same on macOS and Linux. */
export const POSIX_CONFIG_FILES: Readonly<Record<string, ConfigFileLocation>> = Object.freeze({
  'claude-code.settings.user': Object.freeze({
    scope: 'home',
    path: '.claude/settings.json',
    // "To keep the home-directory files somewhere else, set CLAUDE_CONFIG_DIR; Claude Code then stores your settings … there instead."
    overrides: Object.freeze([Object.freeze({ env: 'CLAUDE_CONFIG_DIR', path: 'settings.json' })]),
    source: CLAUDE_SETTINGS,
  }),
  'claude-code.settings.project': Object.freeze({ scope: 'project', path: '.claude/settings.json', source: CLAUDE_SETTINGS }),
  // Read only, by `doctor`: the personal project file, above the shared one in precedence. No writer writes it.
  'claude-code.settings.local': Object.freeze({ scope: 'project', path: '.claude/settings.local.json', source: CLAUDE_SETTINGS }),
  'cursor.hooks.user': Object.freeze({ scope: 'home', path: '.cursor/hooks.json', source: CURSOR_HOOKS }),
  'cursor.hooks.project': Object.freeze({ scope: 'project', path: '.cursor/hooks.json', source: CURSOR_HOOKS }),
  'cursor-cli.config.user': Object.freeze({
    scope: 'home',
    path: '.cursor/cli-config.json',
    // CURSOR_CONFIG_DIR "sets a custom config directory"; Linux adds XDG_CONFIG_HOME (linux.ts). The reference does not rank them.
    overrides: Object.freeze([Object.freeze({ env: 'CURSOR_CONFIG_DIR', path: 'cli-config.json' })]),
    source: CURSOR_CLI,
  }),
  'cursor-cli.config.project': Object.freeze({ scope: 'project', path: '.cursor/cli.json', source: CURSOR_CLI }),
  // The MCP config files the `governagents mcp` bridge entry goes in (`mcpBridgeInstall`, capabilities.json `mcp`).
  // CLAUDE_CONFIG_DIR's row (code.claude.com/docs/en/env-vars, read 2026-10-16) moves ~/.claude, and does not say it moves
  // ~/.claude.json, so no override is recorded; `verify` reports a missing entry and the live run settles it.
  'claude-code.mcp.user': Object.freeze({ scope: 'home', path: '.claude.json', source: 'https://code.claude.com/docs/en/mcp (read 2026-10-16): user-scoped servers in ~/.claude.json' }),
  'claude-code.mcp.project': Object.freeze({ scope: 'project', path: '.mcp.json', source: 'https://code.claude.com/docs/en/mcp (read 2026-10-16): project scope, .mcp.json at the project root' }),
  'cursor.mcp.user': Object.freeze({ scope: 'home', path: '.cursor/mcp.json', source: 'https://cursor.com/docs/context/mcp (read 2026-10-16)' }),
  'cursor.mcp.project': Object.freeze({ scope: 'project', path: '.cursor/mcp.json', source: 'https://cursor.com/docs/context/mcp (read 2026-10-16)' }),
  // For the writers (Codex's MCP table is in 'codex.config.user', above): Copilot CLI's and VS Code's MCP files.
  'copilot-cli.mcp.user': Object.freeze({
    scope: 'home',
    path: '.copilot/mcp-config.json',
    // "$COPILOT_HOME/mcp-config.json for your user" (code.visualstudio.com/docs/copilot/reference/mcp-configuration, read 2026-10-16).
    overrides: Object.freeze([Object.freeze({ env: 'COPILOT_HOME', path: 'mcp-config.json' })]),
    source: 'https://docs.github.com/en/copilot/reference/cli-command-reference (read 2026-10-16): persistent servers in ~/.copilot/mcp-config.json',
  }),
  'copilot-cli.mcp.project': Object.freeze({ scope: 'project', path: '.github/mcp.json', source: 'https://docs.github.com/en/copilot/reference/cli-command-reference (read 2026-10-16): workspace .mcp.json and .github/mcp.json, in a trusted folder' }),
  'copilot-vscode.mcp.project': Object.freeze({ scope: 'project', path: '.vscode/mcp.json', source: 'https://code.visualstudio.com/docs/copilot/reference/mcp-configuration (read 2026-10-16)' }),
  // Codex and Copilot, the files their `hookInstall` data names (`@governagents/connectors`, kinds/codex.ts and kinds/copilot.ts).
  // The hooks page names only ~/.codex/hooks.json, without tying it to CODEX_HOME, so it has no override until a capture shows one.
  'codex.hooks.user': Object.freeze({ scope: 'home', path: '.codex/hooks.json', source: CODEX_HOOKS }),
  'codex.config.user': Object.freeze({
    scope: 'home',
    path: '.codex/config.toml',
    // "Codex stores its local state under CODEX_HOME (defaults to ~/.codex)", config.toml included.
    overrides: Object.freeze([Object.freeze({ env: 'CODEX_HOME', path: 'config.toml' })]),
    source: CODEX_CONFIG,
  }),
  // The Codex floor's rules file (`nativeFloorFile`). The rules page puts `.rules` files in `rules/` next
  // to an active config layer, and CODEX_HOME moves the user layer's config.toml (CODEX_CONFIG), so the rules move with it
  // (an inference from the two pages, confirmed by the live run).
  'codex.rules.user': Object.freeze({
    scope: 'home',
    path: '.codex/rules/governagents.rules',
    overrides: Object.freeze([Object.freeze({ env: 'CODEX_HOME', path: 'rules/governagents.rules' })]),
    source: `${CODEX_RULES}: .rules files under rules/ next to an active config layer (the user layer is ~/.codex/rules/)`,
  }),
  'copilot-cli.hooks.user': Object.freeze({
    scope: 'home',
    path: '.copilot/hooks/governagents.json',
    // "If COPILOT_HOME is set, the path is $COPILOT_HOME/hooks/."
    overrides: Object.freeze([Object.freeze({ env: 'COPILOT_HOME', path: 'hooks/governagents.json' })]),
    source: COPILOT_HOOKS,
  }),
  // One committed file for the VS Code Local harness and the Copilot cloud agent.
  'copilot-cloud-agent.hooks.project': Object.freeze({ scope: 'project', path: '.github/hooks/governagents.json', source: COPILOT_HOOKS }),
  // Read only, by `doctor`'s copilot-repo-disable-all-hooks: Copilot CLI's settings files, where
  // `disableAllHooks` switches hooks off (capabilities.json copilot-cli `hookSwitches`). No writer writes them.
  'copilot-cli.settings.user': Object.freeze({
    scope: 'home',
    path: '.copilot/settings.json',
    // COPILOT_HOME "replaces the entire ~/.copilot path".
    overrides: Object.freeze([Object.freeze({ env: 'COPILOT_HOME', path: 'settings.json' })]),
    source: COPILOT_CLI_CONFIG,
  }),
  'copilot-cli.settings.project': Object.freeze({ scope: 'project', path: '.github/copilot/settings.json', source: COPILOT_CLI_CONFIG }),
  'copilot-cli.settings.local': Object.freeze({ scope: 'project', path: '.github/copilot/settings.local.json', source: COPILOT_CLI_CONFIG }),
});

/** Where each runtime's binaries and config live, for `detect` and `scan`. `~/` is the home directory. */
export const POSIX_RUNTIMES: Readonly<Record<string, RuntimeLocations>> = Object.freeze({
  'claude-code': Object.freeze({
    binaries: Object.freeze(['claude']),
    // Beyond PATH: where Claude Code's own installers put the binary.
    searchDirs: Object.freeze(['~/.local/bin', '~/.claude/local']),
    apps: Object.freeze([]),
    configDirs: Object.freeze([Object.freeze({ path: '~/.claude', env: 'CLAUDE_CONFIG_DIR' })]),
    versionArgs: Object.freeze(['--version']),
  }),
  cursor: Object.freeze({
    // The CLI (`cursor-agent`) first: it is the one that reports a version on the command line.
    binaries: Object.freeze(['cursor-agent', 'cursor']),
    searchDirs: Object.freeze(['~/.local/bin']),
    apps: Object.freeze([]),
    // `~/.cursor/hooks.json` does not move with CURSOR_CONFIG_DIR (the hooks reference names only that path).
    configDirs: Object.freeze([Object.freeze({ path: '~/.cursor' })]),
    versionArgs: Object.freeze(['--version']),
  }),
  // For `doctor`'s codex-hooks-trusted (which reads the version) and the Codex writer `detect`:
  // `codex` looked up on PATH only (no installer directory is recorded yet), `codex --version` (`codex-cli <version>`,
  // as the harness reads it), and CODEX_HOME, which "defaults to ~/.codex" (CODEX_CONFIG).
  codex: Object.freeze({
    binaries: Object.freeze(['codex']),
    searchDirs: Object.freeze([]),
    apps: Object.freeze([]),
    configDirs: Object.freeze([Object.freeze({ path: '~/.codex', env: 'CODEX_HOME' })]),
    versionArgs: Object.freeze(['--version']),
  }),
  // For the Copilot CLI writer's `detect`: `copilot` on PATH only (`npm install -g @github/copilot`, as the
  // harness installs it), `copilot --version`, and COPILOT_HOME, which "replaces the entire ~/.copilot path" (COPILOT_CLI_CONFIG).
  'copilot-cli': Object.freeze({
    binaries: Object.freeze(['copilot']),
    searchDirs: Object.freeze([]),
    apps: Object.freeze([]),
    configDirs: Object.freeze([Object.freeze({ path: '~/.copilot', env: 'COPILOT_HOME' })]),
    versionArgs: Object.freeze(['--version']),
  }),
});
