/**
 * The Copilot CLI writer. User mode only. What it writes is
 * `connector('copilot-cli').hookInstall.user` and `mcpBridgeInstall.user`, through the generic JSON
 * writer (`createHookWriter`):
 *
 *   ~/.copilot/hooks/governagents.json  (Govern Agents' own file; COPILOT_HOME moves it)
 *     { version: 1, hooks: { PreToolUse: [{ type: "command", bash: "/usr/bin/env -i <abs> hook copilot-cli --timeout 600", timeoutSec: 600 }],
 *                            PostToolUse: [the same] } }
 *   ~/.copilot/mcp-config.json  the bridge as the server `swayantra`, the user's own servers kept:
 *     { type: "local", command: "/usr/bin/env", args: ["-i", <abs>, "mcp", "--runtime", "copilot-cli", "--tool-timeout", "600"], tools: ["*"], timeout: 600000 }
 *
 * UserPromptSubmit and SessionStart are not written: the data leaves them out until a capture
 * records them. The VS Code Local harness reads the same hook file. A repository `disableAllHooks` switches these hooks off; `doctor`'s
 * `copilot-repo-disable-all-hooks` reports it. The entries carry no fail-closed key (Copilot
 * fails closed on a crash or a deny in preToolUse and lets a timeout through), so `detect`
 * makes no fail-closed claim.
 *
 * `<profile>\.copilot\hooks\governagents.json` (`../platform/windows-table.ts`), written
 * with the file handling. The hooks reference makes `bash` the "Shell command for Unix" and `powershell`
 * the "Shell command for Windows", so on Windows each entry carries `powershell` in place of `bash`
 * (`hookSpecForOs`, `WINDOWS_HOOK_LAUNCHERS['copilot-cli']`):
 *
 *   { type: "command", powershell: "<fail-closed .NET Process stdin bridge to swayantra-hook.exe>", timeoutSec: 600 }
 *
 * The bridge entry is not written on Windows (the bridge does not run there yet).
 */
import { connector } from '@governagents/connectors';
import { createHookWriter, detectRuntime } from './common';
import type { RuntimeWriter, WriterEnv } from './types';

export function copilotCliWriter(env: WriterEnv): RuntimeWriter {
  return createHookWriter({
    runtime: 'copilot-cli',
    install: connector('copilot-cli')?.hookInstall,
    // The `governagents mcp` bridge entry and the MCP tool timeout (milliseconds in Copilot's `timeout`).
    mcpBridge: connector('copilot-cli')?.mcpBridgeInstall,
    detect: async (e, spec) => detectRuntime('copilot-cli', 'Copilot CLI', e, spec),
  }, env);
}
