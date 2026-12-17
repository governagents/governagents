/**
 * The Cursor writer.
 *
 * User mode: `~/.cursor/hooks.json` and the Cursor CLI's
 * `~/.cursor/cli-config.json` (`CURSOR_CONFIG_DIR`, and `XDG_CONFIG_HOME` on
 * Linux, move it). Repo mode (`--repo`): the project's `.cursor/hooks.json`
 * and `.cursor/cli.json`. What it writes is `connector('cursor').hookInstall`:
 *
 *   { version: 1, hooks: { preToolUse, beforeShellExecution, beforeMCPExecution, beforeReadFile,
 *     beforeSubmitPrompt, afterFileEdit: [{ command: "/usr/bin/env -i <abs> hook cursor --timeout <n>", timeout: <n>, failClosed: true }],
 *     sessionStart: [{ command, timeout: <n> }] } }
 *   permissions.deny  the Cursor CLI floor from `compileNativeFloor('cursor-cli')`, with this
 *                     machine's home in the user file and no home rules in a committed one.
 *
 * The `governagents mcp` bridge as the MCP server `governagents`
 * in `~/.cursor/mcp.json` (repo mode: `.cursor/mcp.json` with
 * `${userHome}/.swayantra/bin/swayantra`):
 *
 *   { type: "stdio", command: "/usr/bin/env", args: ["-i", <abs>, "mcp", "--runtime", "cursor", "--tool-timeout", "30"] }
 *
 * Cursor documents no MCP tool timeout, so the entry carries no timeout key
 * and `--tool-timeout` is the assumed default (`mcpToolTimeoutDefault`).
 *
 * `<n>` is `cursorHookTimeoutSeconds()` from the capabilities record. Cursor
 * also runs the Claude Code hooks in `~/.claude/settings.json`; the writers
 * do not suppress that: the server merges the pair and `doctor`
 * reports it.
 */
import { connector } from '@governagents/connectors';
import { createHookWriter, detectRuntime } from './common';
import { WRITER_LABELS, type RuntimeWriter, type WriterEnv } from './types';

export function cursorWriter(env: WriterEnv): RuntimeWriter {
  return createHookWriter({
    runtime: 'cursor',
    install: connector('cursor')?.hookInstall,
    // The `governagents mcp` bridge entry and the MCP tool timeout.
    mcpBridge: connector('cursor')?.mcpBridgeInstall,
    detect: async (e, spec) => detectRuntime('cursor', WRITER_LABELS.cursor, e, spec),
  }, env);
}
