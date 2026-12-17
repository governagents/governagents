import { claudeCodeHooksV2, codexHooks, copilotCliHooks, cursorHooksV2, type HookAdapterV2 } from '@governagents/connectors/hooks';
import type { IncidentEventMapper } from './replay-offline';
import type { IncidentRuntime } from './types';

// Server/CLI only: runtime adapters must not enter the browser's replay bundle.

/**
 * The runtimes the runner replays: the plan's four (`REQUIRED_RUNTIMES`), each through its hook adapter: Claude
 * Code's and Cursor's, Codex's and Copilot CLI's, since 2b.4 added their incident payloads.
 * VS Code agent mode and the cloud agent send Copilot CLI's payloads and carry none of their own, so a
 * payload for one of them is `not-evaluable`, never skipped.
 */
export const RUNNER_RUNTIMES = ['claude-code', 'cursor', 'codex', 'copilot-cli'] as const satisfies readonly IncidentRuntime[];
export type RunnerRuntime = (typeof RUNNER_RUNTIMES)[number];
const ADAPTERS: Readonly<Record<RunnerRuntime, HookAdapterV2>> = {
  'claude-code': claudeCodeHooksV2, cursor: cursorHooksV2, codex: codexHooks, 'copilot-cli': copilotCliHooks,
};

export function isRunnerRuntime(value: unknown): value is RunnerRuntime {
  return typeof value === 'string' && (RUNNER_RUNTIMES as readonly string[]).includes(value);
}

export function incidentEventMapper(runtime: IncidentRuntime): IncidentEventMapper | null {
  if (!isRunnerRuntime(runtime)) return null;
  return (payload) => ADAPTERS[runtime].toEvent(payload);
}
