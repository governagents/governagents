/**
 * Hook install data: `hookInstall` on the
 * Claude Code and Cursor definitions, and the helpers that render and check it.
 *
 *   - Claude Code, user and repo: PreToolUse (matcher "", 600 s), PostToolUse,
 *     UserPromptSubmit and SessionStart, every entry `onFailure: "block"`, the
 *     `permissions.deny` floor in the same file, v2.1.295 as the minimum.
 *   - Cursor, user and repo: `version: 1`, the six events of with
 *     `failClosed: true` and an explicit timeout from the capabilities record,
 *     plus `sessionStart` (the heartbeat), and the Cursor CLI floor.
 *   - The command form is `/usr/bin/env -i <binary> hook <runtime> --timeout <s>`.
 *   - `hookInstallProblems` refuses data that would be unsafe to write.
 */
import { describe, expect, it } from 'bun:test';
import { CLAUDE_CODE_FLOOR_SYNTAX, CODEX_FLOOR_SYNTAX, COPILOT_FLOOR_SYNTAX, CURSOR_CLI_FLOOR_SYNTAX, compileNativeFloor, copilotManagedSettingsFragment, isNativeFloorRuntime } from '@governagents/policy/floors';
import { COPILOT_CLI_MANAGED_SETTINGS } from '../src/kinds/copilot';
import {
  CAPABILITIES,
  equivalentInstallBinaries,
  CLAUDE_CODE_HOOK_INSTALL,
  CODEX_RULES_FILE,
  CONNECTORS,
  CURSOR_FAIL_CLOSED_EVENTS,
  CURSOR_HOOK_INSTALL,
  CLAUDE_CODE_MANAGED_DROPIN,
  HOOK_ENV_PREFIX,
  belowMinimumVersion,
  connector,
  cursorHookInstall,
  cursorHookTimeoutSeconds,
  hookInstallProblems,
  isLegacyHookCommand,
  isOwnedHookCommand,
  ownedCommandPrefixes,
  renderHookCommand,
  type CapabilitiesFile,
  type HookInstallModeSpec,
  type HookInstallSpec,
} from '../src/index';

const user = (spec: HookInstallSpec | undefined) => spec!.user!;
const repo = (spec: HookInstallSpec | undefined) => spec!.repo!;

describe('hookInstall on the definitions', () => {
  it('Claude Code and Cursor carry user, repo and (5.7.2) managed modes, and every definition with data passes hookInstallProblems', () => {
    expect(connector('claude-code')!.hookInstall).toBe(CLAUDE_CODE_HOOK_INSTALL);
    expect(connector('cursor')!.hookInstall).toBe(CURSOR_HOOK_INSTALL);
    for (const kind of ['claude-code', 'cursor']) expect(Object.keys(connector(kind)!.hookInstall!).sort()).toEqual(['managed', 'repo', 'user']);
    for (const def of CONNECTORS) if (def.hookInstall) expect({ kind: def.kind, problems: hookInstallProblems(def.hookInstall) }).toEqual({ kind: def.kind, problems: [] });
    // The data is frozen, so no caller can change what another one writes.
    expect(Object.isFrozen(user(CLAUDE_CODE_HOOK_INSTALL).events[0])).toBe(true);
  });

  it('Claude Code: the four events, every entry onFailure "block", PreToolUse with the empty matcher and 600 s', () => {
    for (const m of [user(CLAUDE_CODE_HOOK_INSTALL), repo(CLAUDE_CODE_HOOK_INSTALL)]) {
      expect(m.events.map((e) => e.event)).toEqual(['PreToolUse', 'PostToolUse', 'UserPromptSubmit', 'SessionStart']);
      for (const e of m.events) expect({ event: e.event, onFailure: e.fields?.onFailure }).toEqual({ event: e.event, onFailure: 'block' });
      expect(m.events[0]).toMatchObject({ matcher: '', timeoutSeconds: 600 });
      expect(m.events[1]).toMatchObject({ matcher: '', timeoutSeconds: 600 });
      // UserPromptSubmit takes no matcher (Claude Code ignores one); SessionStart with none fires on every start.
      expect('matcher' in m.events[2]!).toBe(false);
      expect('matcher' in m.events[3]!).toBe(false);
      expect(m.events[2]!.timeoutSeconds).toBe(30);
      expect(m.shape).toEqual({ grouping: 'matcher-groups', commandKey: 'command', timeoutKey: 'timeout', entryType: 'command' });
      expect(m.command.prefix).toEqual(HOOK_ENV_PREFIX);
      expect(m.command.runtime).toBe('claude-code');
      expect(m.minimumVersion?.version).toBe('2.1.295');
      expect(m.nativeFloor).toMatchObject({ compiler: 'claude-code', key: 'permissions.deny', homeRules: 'portable' });
      expect(m.nativeFloor!.file).toBe(m.file);
    }
    expect(user(CLAUDE_CODE_HOOK_INSTALL).file).toEqual({ id: 'claude-code.settings.user', scope: 'home', path: '.claude/settings.json', format: 'json' });
    expect(repo(CLAUDE_CODE_HOOK_INSTALL).file).toEqual({ id: 'claude-code.settings.project', scope: 'project', path: '.claude/settings.json', format: 'json' });
    expect(user(CLAUDE_CODE_HOOK_INSTALL).command.binary).toEqual({ kind: 'absolute' });
    expect(repo(CLAUDE_CODE_HOOK_INSTALL).command.binary).toMatchObject({ kind: 'per-machine', path: '$HOME/.governagents/bin/governagents', confirmed: true });
  });

  it('Cursor: version 1, the six events fail-closed with an explicit timeout, sessionStart, and the CLI floor', () => {
    const timeout = cursorHookTimeoutSeconds();
    for (const m of [user(CURSOR_HOOK_INSTALL), repo(CURSOR_HOOK_INSTALL)]) {
      expect(m.shape).toEqual({ version: 1, grouping: 'flat', commandKey: 'command', timeoutKey: 'timeout' });
      expect(m.events.map((e) => e.event)).toEqual([...CURSOR_FAIL_CLOSED_EVENTS, 'sessionStart']);
      expect(CURSOR_FAIL_CLOSED_EVENTS).toEqual(['preToolUse', 'beforeShellExecution', 'beforeMCPExecution', 'beforeReadFile', 'beforeSubmitPrompt', 'afterFileEdit']);
      for (const e of m.events) {
        expect(e.timeoutSeconds).toBe(timeout);
        expect('matcher' in e).toBe(false);
        expect(e.fields?.failClosed).toBe(e.event === 'sessionStart' ? undefined : true);
      }
      expect(m.command.runtime).toBe('cursor');
      expect(m.nativeFloor?.compiler).toBe('cursor-cli');
      expect(m.minimumVersion).toBeUndefined();
    }
    expect(user(CURSOR_HOOK_INSTALL).nativeFloor).toMatchObject({ homeRules: 'absolute', file: { id: 'cursor-cli.config.user', scope: 'home', path: '.cursor/cli-config.json' }, skeleton: { version: 1, editor: { vimMode: false }, permissions: { allow: [], deny: [] } } });
    expect(repo(CURSOR_HOOK_INSTALL).nativeFloor).toMatchObject({ homeRules: 'skip', file: { id: 'cursor-cli.config.project', scope: 'project', path: '.cursor/cli.json' }, skeleton: { permissions: { deny: [] } } });
    expect(repo(CURSOR_HOOK_INSTALL).command.binary).toMatchObject({ kind: 'per-machine', confirmed: false });
    expect(user(cursorHookInstall(45)).events.every((e) => e.timeoutSeconds === 45)).toBe(true);
  });

  it('5.7.2 managed modes: the Claude Code drop-in with allowManagedHooksOnly and disableBypassPermissionsMode, Cursor\'s enterprise file with no floor, the user events', () => {
    const cc = CLAUDE_CODE_HOOK_INSTALL.managed!;
    expect(cc.file).toEqual(CLAUDE_CODE_MANAGED_DROPIN);
    expect(cc.file).toEqual({ id: 'claude-code.managed-dropin.managed', scope: 'system', path: '/etc/claude-code/managed-settings.d/50-governagents.json', format: 'json' });
    expect(cc.events).toEqual(user(CLAUDE_CODE_HOOK_INSTALL).events);
    for (const e of cc.events) expect(e.fields?.onFailure).toBe('block');
    // This adds allowManagedPermissionRulesOnly beside the managed native floor.
    expect(cc.settings.map((x) => [x.key, x.value])).toEqual([['allowManagedHooksOnly', true], ['permissions.disableBypassPermissionsMode', 'disable'], ['allowManagedPermissionRulesOnly', true]]);
    expect(cc.command).toEqual({ prefix: HOOK_ENV_PREFIX, binary: { kind: 'absolute' }, runtime: 'claude-code' });
    // The managed native floor, in the drop-in itself (compileNativeFloor('claude-code'), home rules as ~/).
    expect(cc.nativeFloor).toEqual({ compiler: 'claude-code', file: CLAUDE_CODE_MANAGED_DROPIN, key: 'permissions.deny', homeRules: 'portable' });
    expect(cc.minimumVersion?.version).toBe('2.1.295');
    const cu = CURSOR_HOOK_INSTALL.managed!;
    expect(cu.file).toEqual({ id: 'cursor.hooks.managed', scope: 'system', path: '/etc/cursor/hooks.json', format: 'json' });
    expect(cu.events).toEqual(user(CURSOR_HOOK_INSTALL).events);
    for (const e of cu.events) expect(e.fields?.failClosed).toBe(e.event === 'sessionStart' ? undefined : true);
    expect(cu.nativeFloor).toBeUndefined();
    expect(cu.sources.some((x) => x.includes('/etc/cursor/hooks.json'))).toBe(true);
  });

  it('the floor files are the ones the compilers document, and every compiler named exists', () => {
    for (const spec of [CLAUDE_CODE_HOOK_INSTALL, CURSOR_HOOK_INSTALL]) for (const m of [user(spec), repo(spec)]) expect(isNativeFloorRuntime(m.nativeFloor!.compiler)).toBe(true);
    expect(`~/${user(CLAUDE_CODE_HOOK_INSTALL).nativeFloor!.file.path}`).toBe(CLAUDE_CODE_FLOOR_SYNTAX.settingsFiles.user);
    expect(repo(CLAUDE_CODE_HOOK_INSTALL).nativeFloor!.file.path).toBe(CLAUDE_CODE_FLOOR_SYNTAX.settingsFiles.project);
    expect(`~/${user(CURSOR_HOOK_INSTALL).nativeFloor!.file.path}`).toBe(CURSOR_CLI_FLOOR_SYNTAX.settingsFiles.user);
    expect(repo(CURSOR_HOOK_INSTALL).nativeFloor!.file.path).toBe(CURSOR_CLI_FLOOR_SYNTAX.settingsFiles.project);
    expect(user(CURSOR_HOOK_INSTALL).nativeFloor!.skeleton).toMatchObject({ version: CURSOR_CLI_FLOOR_SYNTAX.configVersion });
  });

  it('2b.3: the Codex rules file and the Copilot managed-settings keys are the ones the Codex and Copilot compilers document', () => {
    expect(`~/${CODEX_RULES_FILE.path}`).toBe(CODEX_FLOOR_SYNTAX.rulesFile);
    expect(CODEX_RULES_FILE.format).toBe('text');
    const ms = COPILOT_CLI_MANAGED_SETTINGS;
    expect(isNativeFloorRuntime(ms.compiler)).toBe(true);
    expect(ms.denyKey).toBe(COPILOT_FLOOR_SYNTAX.settingsKey);
    expect(ms.file.path).toBe(COPILOT_FLOOR_SYNTAX.settingsFiles.linux);
    expect(ms.settings).toEqual([{ key: COPILOT_FLOOR_SYNTAX.disableBypassKey, value: COPILOT_FLOOR_SYNTAX.disableBypassValue }]);
    // What this writes there, with the opt-in: the compiled deny rules and the bypass switch, at the keys the install data names.
    const fragment = copilotManagedSettingsFragment(compileNativeFloor('copilot'));
    expect(fragment.permissions.deny.length).toBeGreaterThan(100);
    expect(fragment.permissions.disableBypassPermissionsMode).toBe(ms.settings[0]!.value as 'disable');
  });
});

describe('cursorHookTimeoutSeconds: from the capabilities record', () => {
  const withMax = (value: unknown): CapabilitiesFile => {
    const record = structuredClone(CAPABILITIES) as CapabilitiesFile;
    const versions = record.runtimes.cursor!.versions;
    const newest = Object.keys(versions).at(-1)!;
    (versions[newest]!.hookTimeout as { maximumSeconds: unknown }).maximumSeconds = { value, os: 'linux', date: '2026-10-16', bound: 'exact' };
    return record;
  };
  it('600 while the maximum is unverified; a lower observed maximum wins; never above 600', () => {
    expect(CAPABILITIES.runtimes.cursor && cursorHookTimeoutSeconds()).toBe(600);
    expect(cursorHookTimeoutSeconds(withMax('unverified'))).toBe(600);
    expect(cursorHookTimeoutSeconds(withMax(45))).toBe(45);
    expect(cursorHookTimeoutSeconds(withMax(59.5))).toBe(59);
    expect(cursorHookTimeoutSeconds(withMax(3600))).toBe(600);
    expect(cursorHookTimeoutSeconds(withMax(0))).toBe(600);
    expect(cursorHookTimeoutSeconds({ format: 1, description: '', runtimes: {} })).toBe(600);
  });
});

describe('renderHookCommand and ownership', () => {
  const userForm = user(CLAUDE_CODE_HOOK_INSTALL).command;
  const repoForm = repo(CURSOR_HOOK_INSTALL).command;
  it('the documented form, with the entry\'s own timeout', () => {
    expect(renderHookCommand(userForm, 600, '/Users/dev/.governagents/bin/governagents')).toBe('/usr/bin/env -i /Users/dev/.governagents/bin/governagents hook claude-code --timeout 600');
    expect(renderHookCommand(repoForm, 120)).toBe('/usr/bin/env -i "$HOME/.governagents/bin/governagents" hook cursor --timeout 120');
    // a home with a space stays one word under sh -c
    expect(renderHookCommand(userForm, 30, '/Users/Jane Doe/.governagents/bin/governagents')).toBe("/usr/bin/env -i '/Users/Jane Doe/.governagents/bin/governagents' hook claude-code --timeout 30");
    expect(renderHookCommand({ ...userForm, suffix: ['--installed-by', 'vscode-plugin'] }, 600, '/opt/sy')).toBe('/usr/bin/env -i /opt/sy hook claude-code --timeout 600 --installed-by vscode-plugin');
  });
  it('refuses a relative binary, a missing one, a control character and a timeout governagents hook would reject', () => {
    expect(() => renderHookCommand(userForm, 600, 'swayantra')).toThrow('absolute');
    expect(() => renderHookCommand(userForm, 600)).toThrow('binary path');
    expect(() => renderHookCommand(userForm, 600, '/opt/sy\nrm -rf ~')).toThrow('control character');
    for (const t of [0, 1.5, 86_401, Number.NaN]) expect(() => renderHookCommand(userForm, t, '/opt/sy')).toThrow('timeout');
    expect(() => renderHookCommand({ ...repoForm, binary: { kind: 'per-machine', path: '$HOME/$(id)', confirmed: false, note: '' } }, 600)).toThrow('per-machine');
  });
  it('ours: the prefixed form and the hand-written form for this binary, or a command recorded as written; nothing else', () => {
    const prefixes = ownedCommandPrefixes(userForm, '/opt/sy/swayantra');
    expect(prefixes).toEqual(['/usr/bin/env -i /opt/sy/swayantra hook ', '/opt/sy/swayantra hook ']);
    expect(isOwnedHookCommand('/usr/bin/env -i /opt/sy/swayantra hook claude-code --timeout 5', prefixes)).toBe(true);
    expect(isOwnedHookCommand('/opt/sy/swayantra hook claude-code --timeout 600', prefixes)).toBe(true);
    expect(isOwnedHookCommand('/usr/bin/env -i /elsewhere/swayantra hook claude-code --timeout 600', prefixes)).toBe(false);
    expect(isOwnedHookCommand('/opt/sy/swayantra-other hook claude-code', prefixes)).toBe(false);
    expect(isOwnedHookCommand('./my-lint.sh', prefixes)).toBe(false);
    expect(isOwnedHookCommand(42, prefixes)).toBe(false);
    expect(isOwnedHookCommand('/old/path hook claude-code --timeout 600', prefixes, new Set(['/old/path hook claude-code --timeout 600']))).toBe(true);
    // The per-machine path under every spelling from before or after the rename (state folder and command name).
    expect(ownedCommandPrefixes(repoForm)).toEqual(['/usr/bin/env -i "$HOME/.governagents/bin/governagents" hook ', '"$HOME/.governagents/bin/governagents" hook ',
      '/usr/bin/env -i "$HOME/.governagents/bin/swayantra" hook ', '"$HOME/.governagents/bin/swayantra" hook ',
      '/usr/bin/env -i "$HOME/.swayantra/bin/governagents" hook ', '"$HOME/.swayantra/bin/governagents" hook ',
      '/usr/bin/env -i "$HOME/.swayantra/bin/swayantra" hook ', '"$HOME/.swayantra/bin/swayantra" hook ']);
    expect(isOwnedHookCommand('/usr/bin/env -i "$HOME/.swayantra/bin/swayantra" hook claude-code --timeout 600', ownedCommandPrefixes(repoForm))).toBe(true);
    expect(isOwnedHookCommand('/usr/bin/env -i /Users/ada/.swayantra/bin/swayantra hook claude-code --timeout 600', ownedCommandPrefixes(userForm, '/Users/ada/.governagents/bin/governagents'))).toBe(true);
    expect(isOwnedHookCommand('/usr/bin/env -i /Users/bob/.swayantra/bin/swayantra hook claude-code --timeout 600', ownedCommandPrefixes(userForm, '/Users/ada/.governagents/bin/governagents'))).toBe(false);
    expect(equivalentInstallBinaries('/opt/homebrew/bin/governagents')).toEqual(['/opt/homebrew/bin/governagents']);
    expect(isLegacyHookCommand('governagents-hook claude-code')).toBe(true);
    expect(isLegacyHookCommand('/x/swayantra-hook')).toBe(true);
  });
  it('the swayantra-hook, bare or by path, with or without arguments, is the legacy form', () => {
    for (const c of ['swayantra-hook', 'swayantra-hook claude-code --timeout 5', '/usr/local/bin/swayantra-hook']) expect(isLegacyHookCommand(c)).toBe(true);
    for (const c of ['swayantra-hooks', 'bun packages/connectors/bin/swayantra-hook.ts', 'my-swayantra-hook', '/x/swayantra-hook.sh', 7]) expect(isLegacyHookCommand(c)).toBe(false);
  });

  it('belowMinimumVersion: Claude Code before v2.1.295 is flagged; unknown is null; Cursor has no minimum', () => {
    const cc = user(CLAUDE_CODE_HOOK_INSTALL);
    expect(belowMinimumVersion(cc, '2.1.294')).toBe(true);
    expect(belowMinimumVersion(cc, '2.1.295')).toBe(false);
    expect(belowMinimumVersion(cc, '2.2.0')).toBe(false);
    expect(belowMinimumVersion(cc, null)).toBe(null);
    expect(belowMinimumVersion(user(CURSOR_HOOK_INSTALL), null)).toBe(false);
  });
});

describe('hookInstallProblems', () => {
  const base = user(CLAUDE_CODE_HOOK_INSTALL);
  const bad = (mode: 'user' | 'repo' | 'managed', patch: Partial<HookInstallModeSpec>) => hookInstallProblems({ [mode]: { ...(mode === 'repo' ? repo(CLAUDE_CODE_HOOK_INSTALL) : base), ...patch } });
  it('names each unsafe shape', () => {
    expect(bad('repo', { command: { ...base.command } }).join('\n')).toContain('per-machine form');
    expect(bad('user', { command: repo(CLAUDE_CODE_HOOK_INSTALL).command }).join('\n')).toContain('absolute path');
    expect(bad('user', { command: { ...base.command, prefix: [] } }).join('\n')).toContain('/usr/bin/env -i');
    expect(bad('user', { events: [] }).join('\n')).toContain('events is empty');
    expect(bad('user', { events: [base.events[0]!, base.events[0]!] }).join('\n')).toContain('appears twice');
    expect(bad('user', { events: [{ event: 'PreToolUse', timeoutSeconds: 0 }] }).join('\n')).toContain('outside');
    expect(bad('user', { events: [{ event: 'PreToolUse', timeoutSeconds: 5, fields: { command: 'x' } }] }).join('\n')).toContain('shadow');
    expect(bad('user', { command: { ...base.command, suffix: ['--no-wait'] } }).join('\n')).toContain('--installed-by');
    expect(bad('user', { sources: [] }).join('\n')).toContain('sources');
    expect(bad('user', { file: repo(CLAUDE_CODE_HOOK_INSTALL).file }).join('\n')).toContain('home files');
    expect(bad('user', { file: { ...base.file, path: '../x.json' } }).join('\n')).toContain('relative');
    expect(bad('managed', {}).join('\n')).toContain('system files');
    expect(hookInstallProblems({ repo: { ...repo(CURSOR_HOOK_INSTALL), nativeFloor: { ...user(CURSOR_HOOK_INSTALL).nativeFloor!, file: repo(CURSOR_HOOK_INSTALL).nativeFloor!.file } } }).join('\n')).toContain("one machine's home");
    expect(hookInstallProblems({ user: { ...base, command: { ...base.command, suffix: ['--installed-by', 'vscode-plugin'] } } })).toEqual([]);
  });
});
