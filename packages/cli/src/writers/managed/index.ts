/**
 * The managed writers, one per runtime:
 * Claude Code (the `managed-settings.d` drop-in), Cursor (the enterprise `hooks.json`), Codex (`requirements.toml`)
 * and Copilot CLI (`policy.d`). `governagents install --managed` (`../../commands/install.ts`) runs them as root.
 * This adds the native rules to the Claude Code, Codex and (with the Copilot coverage opt-in) Copilot writers,
 * the optional Claude Code sandbox, the VS Code plugin, the Windows forms (`env.io`: the
 * elevated calls of `./windows-io.ts`; VS Code's plugin and registry policies in `./vscode-windows.ts`).
 */
import { managedClaudeCodeWriter } from './claude-code';
import { managedCodexWriter } from './codex';
import { managedCopilotCliWriter } from './copilot';
import { managedCursorWriter } from './cursor';
import { managedVscodeWriter, VSCODE_MANAGED_LABEL } from './vscode';
import { managedVscodeWindowsWriter } from './vscode-windows';
import type { ManagedWriter, ManagedWriterEnv, ManagedWriterRuntime } from './common';
import { WRITER_LABELS } from '../types';

export * from './common';
export { claudeCodeCoverage, managedDoctorContext, serverManagedCaches } from './claude-code';
export { CODEX_BLOCK_BEGIN, CODEX_BLOCK_END, stripCodexBlock } from './codex';
export { policyDChecks } from './copilot';
export { managedVscodeWriter, vscodeBuildFor, vscodePoliciesFor, VSCODE_MANAGED_LABEL } from './vscode';

/**
 * The runtimes a managed install writes, in this order. Added `copilot-vscode` (the VS Code plugin), which the
 * installer enrolls and writes only when the runtime table finds VS Code on the machine.
 */
export const MANAGED_RUNTIMES = ['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode'] as const satisfies readonly ManagedWriterRuntime[];
export type ManagedRuntime = (typeof MANAGED_RUNTIMES)[number];

/** Each managed runtime's name in the installer's summary. */
export const MANAGED_LABELS: Readonly<Record<ManagedRuntime, string>> = Object.freeze({ ...WRITER_LABELS, 'copilot-vscode': VSCODE_MANAGED_LABEL });

const FACTORIES: Readonly<Record<ManagedRuntime, (env: ManagedWriterEnv) => ManagedWriter>> = Object.freeze({
  'claude-code': managedClaudeCodeWriter,
  cursor: managedCursorWriter,
  codex: managedCodexWriter,
  'copilot-cli': managedCopilotCliWriter,
  'copilot-vscode': managedVscodeWriter,
});

export function isManagedRuntime(v: unknown): v is ManagedRuntime {
  return typeof v === 'string' && (MANAGED_RUNTIMES as readonly string[]).includes(v);
}

/** The managed writer for one runtime (on Windows, VS Code's is the plugin plus the registry policies). */
export function managedWriterFor(runtime: ManagedRuntime, env: ManagedWriterEnv): ManagedWriter {
  if (runtime === 'copilot-vscode' && env.io) return managedVscodeWindowsWriter(env);
  return FACTORIES[runtime](env);
}
