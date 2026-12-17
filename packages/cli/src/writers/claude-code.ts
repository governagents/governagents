/**
 * The Claude Code writer.
 *
 * User mode: `~/.claude/settings.json` (`CLAUDE_CONFIG_DIR` moves it). Repo
 * mode (`--repo`): the project's `.claude/settings.json`. What it writes is
 * `connector('claude-code').hookInstall` and nothing else:
 *
 *   PreToolUse  { matcher: "", hooks: [{ type: "command", command: "/usr/bin/env -i <abs> hook claude-code --timeout 600", timeout: 600, onFailure: "block" }] }
 *   PostToolUse, UserPromptSubmit and SessionStart (the heartbeat) the same way, each with onFailure "block";
 *   permissions.deny  the critical-tier floor from `compileNativeFloor('claude-code')`.
 *
 * The `governagents mcp` bridge as the MCP server `governagents`
 * (`connector('claude-code').mcpBridgeInstall`): user mode in `~/.claude.json`
 * (top-level `mcpServers`, no byte copy kept: the file holds the sign-in
 * session), repo mode in the project's `.mcp.json` with
 * `${HOME}/.swayantra/bin/swayantra`:
 *
 *   { type: "stdio", command: "/usr/bin/env", args: ["-i", <abs>, "mcp", "--runtime", "claude-code", "--tool-timeout", "600"], timeout: 600000 }
 *
 * `detect` finds `claude` and reads `claude --version`; a version before
 * v2.1.295 is flagged, because it ignores `onFailure` and a hook that cannot
 * start then lets the call through.
 *
 * In user mode, when the Govern Agents Claude Code plugin is installed and enabled for this account and its
 * hooks are ours (`activeClaudeCodePlugin`), the plugin registers the hooks: the writer writes no hook entries to
 * `~/.claude/settings.json` (and takes out the ones it wrote before), and still writes the `permissions.deny` floor and
 * the bridge. A repo install keeps writing its entries (a teammate may not have the plugin); doctor reports the pair.
 */
import { readFileSync } from 'node:fs';
import { connector } from '@governagents/connectors';
import { activeClaudeCodePlugin } from '../claude-code-plugin/detect';
import { createHookWriter, detectRuntime, type ExternalHookSource } from './common';
import type { RuntimeWriter, WriterEnv } from './types';

/** The plugin as the writer's hook source, or null (repo mode, no plugin, a disabled plugin, or one whose hooks are not ours). */
export function claudeCodePluginSource(env: WriterEnv): ExternalHookSource | null {
  // The plugin's commands are POSIX (`/usr/bin/env -i "$HOME/…"`; its README says macOS and Linux only), so on
  // Windows it never stands in for the hook file's entries.
  if (env.mode !== 'user' || env.platform.os === 'win32') return null;
  const p = activeClaudeCodePlugin({ readFile: (f) => readFileSync(f, 'utf8') }, env.paths, env.platform);
  if (!p) return null;
  const notes = p.complete ? [] : [`the plugin's hooks file lacks or changes ${p.missing.join(', ')}: update the plugin (claude plugin update ${p.id}); doctor reports it until then`];
  notes.push(`the plugin runs ~/.governagents/bin/governagents (the standard user install path; init moves an install from before the rename there); a binary installed elsewhere does not run from the plugin`);
  return { label: `the Govern Agents Claude Code plugin (${p.id})`, path: p.hooksFile ?? p.installPath ?? '', notes };
}

export function claudeCodeWriter(env: WriterEnv): RuntimeWriter {
  return createHookWriter({
    runtime: 'claude-code',
    install: connector('claude-code')?.hookInstall,
    // The `governagents mcp` bridge entry and the MCP tool timeout.
    mcpBridge: connector('claude-code')?.mcpBridgeInstall,
    // The Govern Agents plugin, when it registers the hooks instead.
    externalHooks: claudeCodePluginSource,
    detect: async (e, spec) => detectRuntime('claude-code', 'Claude Code', e, spec),
  }, env);
}
