/**
 * `double-registration`: how many times one tool
 * call reaches Govern Agents, from what the config files say.
 *
 *   - **our entry twice in one file**: one event of one file runs a Govern Agents hook more than once
 *     (the same entry twice, or entries of two binaries): `fail`, since each call is decided twice
 *     and the second decision can disagree with the first;
 *   - a user install and a repo install that register different commands for the same runtime:
 *     `warn` (each call there is checked twice). Claude Code runs a handler defined in more than one
 *     settings file once (code.claude.com/docs/en/hooks, read 2026-10-16), so identical commands are
 *     not reported; the repo form (`$HOME/.swayantra/bin/swayantra`) is not identical to the user
 *     form (the absolute path);
 *   - Cursor's hooks and Claude Code's both installed: `ok`, with the note that Cursor also runs the
 *     Claude Code hooks ("third-party hooks", cursor.com/docs/reference/third-party-hooks), so a
 *     Cursor call also arrives in Claude Code's format, and the server merges that arrival with
 *     Cursor's own;
 *   - review fix: one Cursor file that registers `preToolUse` beside `beforeShellExecution`,
 *     `beforeReadFile` or `beforeMCPExecution` (what `governagents init` writes today): `warn`. Cursor
 *     fires both events for one shell, read or MCP call, both from Cursor's own hook. The server pairs
 *     a shell or MCP pair by the `tool_use_id` the Cursor IDE 3.24 release notes say both carry, when
 *     both read the same (packages/mcp-gateway/src/hook-same-call.ts); a file read (`beforeReadFile`
 *     has no id), an MCP call whose `preToolUse` arrives first and every call on a Cursor without the
 *     id are decided twice, and a gated one raises two approvals. Doctor cannot see which Cursor sends the id, so it says so rather than "one decision".
 *
 *   The plugin's commands name the
 *     per-machine path and the user install's the absolute one, so both run and each call is decided twice; `swayantra
 *     init` takes the user install's entries out once it finds the plugin. A repo install writes the same command as
 *     the plugin, and Claude Code documents that an identical handler from several settings files runs once, but not
 *     whether that covers a plugin's hooks, so that pair is reported as "may be decided twice".
 *
 * Two agents registered for one runtime on this machine is the `agents-per-runtime` (it needs
 * `GET /cli/me`).
 */
import { activeClaudeCodePlugin } from '../../claude-code-plugin/detect';
import { hookCommandBinary, hookFileState, type HookFileState } from '../hook-files';
import type { DoctorCheck, DoctorFinding } from '../types';

/** Cursor's events that fire beside `preToolUse` for the same call (cursor.com/docs/agent/hooks, read 2026-10-16; `CURSOR_FAIL_CLOSED_EVENTS`). */
const CURSOR_SPECIFIC_PRE_EVENTS = ['beforeShellExecution', 'beforeReadFile', 'beforeMCPExecution'] as const;
const CURSOR_SPECIFIC_PRE_EVENTS_CALL: Readonly<Record<string, string>> = { beforeShellExecution: 'shell', beforeReadFile: 'file read', beforeMCPExecution: 'MCP' };
const orList = (xs: readonly string[]) => (xs.length <= 1 ? xs.join('') : `${xs.slice(0, -1).join(', ')} or ${xs.at(-1)}`);

export const doubleRegistration: DoctorCheck = {
  id: 'double-registration',
  title: 'one tool call reaches the hook once per config file',
  network: 'none',
  step: '5.6a',
  async run(ctx) {
    const out: DoctorFinding[] = [];
    const states: HookFileState[] = [];
    for (const runtime of ctx.writerRuntimes) for (const mode of ['user', 'repo'] as const) {
      const s = hookFileState(ctx, runtime, mode);
      if (s && s.file.state === 'ok') states.push(s);
    }
    for (const s of states) {
      for (const [event, commands] of s.commands) {
        if (commands.length < 2) continue;
        const binaries = [...new Set(commands.map((c) => hookCommandBinary(c, ctx.paths.home) ?? c))];
        out.push({
          status: 'fail',
          runtime: s.runtime,
          path: s.file.path,
          message: binaries.length > 1
            ? `${s.file.path}: ${event} runs the Govern Agents hook of ${binaries.length} binaries (${binaries.join(', ')}), so each call is decided ${commands.length} times`
            : `${s.file.path}: ${event} runs the Govern Agents hook ${commands.length} times, so each call is decided ${commands.length} times`,
          fix: `remove the extra entries (keep the one governagents init writes), or run governagents init${s.mode === 'repo' ? ' --repo' : ''} to rewrite them`,
        });
      }
    }
    for (const runtime of ctx.writerRuntimes) {
      const user = states.find((s) => s.runtime === runtime && s.mode === 'user');
      const repo = states.find((s) => s.runtime === runtime && s.mode === 'repo');
      if (!user || !repo) continue;
      const twice = [...repo.commands.entries()].filter(([event, cmds]) => {
        const mine = user.commands.get(event) ?? [];
        return mine.length > 0 && cmds.some((c) => !mine.includes(c));
      }).map(([event]) => event);
      if (twice.length) out.push({ status: 'warn', runtime, path: repo.file.path, message: `${runtime}: both the user install (${user.file.path}) and this repository (${repo.file.path}) register the Govern Agents hook for ${twice.join(', ')}, so each call here is checked twice`, fix: 'keep one: the repo install for a shared setup, or remove the repository\'s entries on this machine' });
    }
    // Cursor fires preToolUse and the specific before* event for one call; both come from Cursor's own hook.
    for (const s of states) {
      if (s.runtime !== 'cursor' || !s.commands.has('preToolUse')) continue;
      const specific: string[] = CURSOR_SPECIFIC_PRE_EVENTS.filter((e) => s.commands.has(e));
      if (specific.length === 0) continue;
      // A shell or MCP pair is decided once when Cursor sends preToolUse's tool_use_id on the execution event.
      const paired = specific.filter((e) => e !== 'beforeReadFile');
      const parts: string[] = [];
      if (specific.includes('beforeReadFile')) parts.push('each file read is decided twice (beforeReadFile carries no tool_use_id)');
      if (paired.length) parts.push(`each ${orList(paired.map((e) => CURSOR_SPECIFIC_PRE_EVENTS_CALL[e]!))} call is decided once only when Grok Build (Cursor) sends preToolUse's tool_use_id on ${orList(paired)} (documented from its version 3.24) and both events carry the same command or arguments and directory, else twice`);
      // The pairing covers an MCP pair only when beforeMCPExecution (which names the server) is decided first.
      if (paired.includes('beforeMCPExecution')) parts.push('an MCP call whose preToolUse arrives first (it names no server) is decided twice');
      out.push({ status: 'warn', runtime: 'cursor', path: s.file.path, message: `${s.file.path}: Grok Build (Cursor) runs both preToolUse and ${orList(specific)} for one ${orList(specific.map((e) => CURSOR_SPECIFIC_PRE_EVENTS_CALL[e]!))} call, both from its own hook: ${parts.join('; ')}; a gated call decided twice raises two approvals`, fix: 'nothing to change on this machine: this is the layout governagents init writes (preToolUse with no matcher, so a tool Grok Build (Cursor) adds later is still checked before it runs); the live run records whether this version sends the id (https://governagents.io/docs/coding-agents/cursor)' });
    }
    // The Govern Agents Claude Code plugin beside a settings install.
    const plugin = activeClaudeCodePlugin({ readFile: (f) => ctx.fs.readFile(f) }, ctx.paths, ctx.platform);
    if (plugin) {
      const pluginCommands = new Set([...plugin.commands.values()].flat());
      for (const s of states.filter((x) => x.runtime === 'claude-code' && x.commands.size > 0)) {
        const events = [...s.commands.keys()].filter((e) => plugin.commands.has(e));
        if (events.length === 0) continue;
        const identical = events.every((e) => (s.commands.get(e) ?? []).every((c) => pluginCommands.has(c)));
        const where = `the Govern Agents plugin (${plugin.id}, ${plugin.hooksFile}) and ${s.file.path}`;
        out.push({
          status: 'warn',
          runtime: 'claude-code',
          path: s.file.path,
          message: identical
            ? `Claude Code: ${where} register the same Govern Agents hook command for ${events.join(', ')}; Claude Code runs an identical handler from several settings files once, and does not document whether that covers a plugin's hooks, so each call here may be decided twice (double registration)`
            : `Claude Code: ${where} both register the Govern Agents hook for ${events.join(', ')}, so each call is decided twice (double registration)`,
          fix: s.mode === 'user'
            ? `run governagents init: it finds the plugin and takes its own entries out of ${s.file.path} (or uninstall the plugin: claude plugin uninstall ${plugin.id})`
            : `keep one in this repository: set "enabledPlugins": { "${plugin.id}": false } in its .claude/settings.local.json (the plugin stays on elsewhere), or take the repository's entries out`,
        });
      }
    }
    const cursor = states.some((s) => s.runtime === 'cursor' && s.commands.size > 0);
    const claude = states.filter((s) => s.runtime === 'claude-code' && s.commands.size > 0);
    if (out.length === 0) out.push({ status: 'ok', message: 'no config file registers the Govern Agents hook twice' });
    // Information, not a fault: the server merges a Claude-format arrival with Cursor's own (docs/connectors/cursor.md).
    if (cursor && claude.length > 0) out.push({ status: 'ok', runtime: 'cursor', message: `The hooks of Grok Build (Cursor) and of Claude Code are both installed; Grok Build (Cursor) also runs the Claude Code hooks (${claude.map((s) => s.file.path).join(', ')}), so each of its calls also arrives in Claude Code's format, and the server merges that arrival with its own` });
    return out;
  },
};
