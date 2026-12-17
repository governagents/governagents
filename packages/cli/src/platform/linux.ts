/**
 * Linux path table. Machine-wide files are the managed
 * installs' (5.7.2), from the locations the live-agent harness records.
 * The Cursor CLI also reads `$XDG_CONFIG_HOME/cursor/cli-config.json` here
 * (cursor.com/docs/cli/reference/configuration, read 2026-10-16); the
 * reference does not say how it ranks against `CURSOR_CONFIG_DIR`, so the
 * explicit directory is taken first. `doctor` lists every candidate.
 */
import type { PlatformTable } from './index';
import { CODEX_REQUIREMENTS, COPILOT_MANAGED_SETTINGS_SOURCE, COPILOT_POLICY_D, POSIX_CONFIG_FILES, POSIX_RUNTIMES, POSIX_STATE, VSCODE_PLUGIN_HOOKS } from './shared';

export const LINUX: PlatformTable = Object.freeze({
  os: 'linux' as const,
  ...POSIX_STATE,
  configFiles: Object.freeze({
    ...POSIX_CONFIG_FILES,
    'cursor-cli.config.user': Object.freeze({
      ...POSIX_CONFIG_FILES['cursor-cli.config.user']!,
      overrides: Object.freeze([Object.freeze({ env: 'CURSOR_CONFIG_DIR', path: 'cli-config.json' }), Object.freeze({ env: 'XDG_CONFIG_HOME', path: 'cursor/cli-config.json' })]),
    }),
    'claude-code.settings.managed': Object.freeze({ scope: 'system' as const, path: '/etc/claude-code/managed-settings.json', source: 'https://code.claude.com/docs/en/managed-settings (read 2026-10-15)' }),
    // The managed install's own drop-in, beside managed-settings.json (merged after it, in name order).
    'claude-code.managed-dropin.managed': Object.freeze({ scope: 'system' as const, path: '/etc/claude-code/managed-settings.d/50-governagents.json', source: 'https://code.claude.com/docs/en/managed-settings (read 2026-10-19): managed-settings.d/*.json next to managed-settings.json' }),
    'cursor.hooks.managed': Object.freeze({ scope: 'system' as const, path: '/etc/cursor/hooks.json', source: 'https://cursor.com/docs/agent/hooks (read 2026-10-16)' }),
    // The Codex and Copilot CLI managed files (the same path on macOS and Linux).
    'codex.requirements.managed': CODEX_REQUIREMENTS,
    'copilot-cli.policy.managed': COPILOT_POLICY_D,
    // The Govern Agents VS Code agent plugin's hooks file.
    'copilot-vscode.plugin-hooks.managed': VSCODE_PLUGIN_HOOKS,
    // Copilot CLI's offline floor keys (opt-in: VS Code reads this file too).
    'copilot.managed-settings.managed': Object.freeze({ scope: 'system' as const, path: '/etc/github-copilot/managed-settings.json', source: COPILOT_MANAGED_SETTINGS_SOURCE }),
  }),
  runtimes: POSIX_RUNTIMES,
});
