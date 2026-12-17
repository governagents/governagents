/**
 * VS Code agent mode hook payloads as the vendors document them, for
 * `copilot-adapter.test.ts`, `hook-conformance.test.ts`, `hook-wire.test.ts` and the equivalence templates
 * (`fixtures/copilot-vscode/<VS Code version>/templates.json`). These are not captures: every field name comes from a
 * vendor page read on 2026-10-17, and every value is fake. The captures the VS Code leg writes under
 * `fixtures/copilot-vscode/<VS Code version>-<Copilot Chat version>/` are the ones that count; the adapter tests run on
 * those too, and they win where the two disagree.
 *
 * Two harnesses (`createCopilotVscodeHooks` in `../src/hooks/copilot.ts`):
 *
 *   - `local.*`: VS Code's Local harness (code.visualstudio.com/docs/agents/reference/hooks-reference, read 2026-10-17).
 *     Every event sends `timestamp` (ISO 8601), `cwd`, `session_id`, `hook_event_name` and `transcript_path`;
 *     PreToolUse adds `tool_name`, `tool_input` and `tool_use_id`, PostToolUse also `tool_response`; UserPromptSubmit
 *     `prompt`; SessionStart `source` ("Currently always "new""); Stop `stop_hook_active`; SubagentStart `agent_id` and
 *     `agent_type`; PreCompact `trigger`. The reference shows `"tool_name": "<local-tool-name>"` and names no tool, so
 *     the tool names here are obviously fake (`doc_local_*`): they are unknown to the adapter and fail closed, as every
 *     Local tool does until the capture records VS Code's names.
 *   - `agent-host.*`: VS Code's Copilot harness, the Agent Host, which "uses the same SDK hook implementation as Copilot
 *     CLI" (code.visualstudio.com/docs/copilot/customization/hooks, read 2026-10-17): GitHub's documented Copilot
 *     payloads (`copilot-cli-documented-payloads.ts`), with Copilot's tool names and no `tool_use_id`.
 */
import { COPILOT_CLI_DOCUMENTED } from './copilot-cli-documented-payloads';

const SESSION = 'vscode-doc-1';
const CWD = '/home/dev/app';
const ISO = '2026-10-17T09:00:00.000Z';
const TRANSCRIPT = '/home/dev/.vscode/transcripts/vscode-doc-1.json';

const local = (hook_event_name: string, extra: Record<string, unknown>) => ({ timestamp: ISO, cwd: CWD, session_id: SESSION, hook_event_name, transcript_path: TRANSCRIPT, ...extra });
const localPre = (tool_name: string, tool_input: Record<string, unknown>, tool_use_id = 'vscode_tool_doc_1') => local('PreToolUse', { tool_name, tool_input, tool_use_id });

/** The Local harness's documented payloads, by label: every tool name fake, since VS Code documents none. */
export const COPILOT_VSCODE_LOCAL_DOCUMENTED: Record<string, Record<string, unknown>> = {
  'local.PreToolUse:doc_local_terminal': localPre('doc_local_terminal', { command: 'npm test' }),
  'local.PreToolUse:doc_local_edit': localPre('doc_local_edit', { filePath: '/home/dev/app/src/a.ts' }, 'vscode_tool_doc_2'),
  'local.PostToolUse:doc_local_terminal': local('PostToolUse', { tool_name: 'doc_local_terminal', tool_input: { command: 'npm test' }, tool_use_id: 'vscode_tool_doc_1', tool_response: '12 tests passed' }),
  'local.UserPromptSubmit': local('UserPromptSubmit', { prompt: 'Add input validation to the sign-up form.' }),
  'local.SessionStart': local('SessionStart', { source: 'new' }),
  'local.Stop': local('Stop', { stop_hook_active: false }),
  'local.SubagentStart': local('SubagentStart', { agent_id: 'subagent-456', agent_type: 'Plan' }),
  'local.PreCompact': local('PreCompact', { trigger: 'auto' }),
};

/** The Agent Host's payloads: GitHub's documented Copilot payloads, relabelled. */
export const COPILOT_VSCODE_AGENT_HOST_DOCUMENTED: Record<string, Record<string, unknown>> = Object.fromEntries(
  Object.entries(COPILOT_CLI_DOCUMENTED).map(([label, payload]) => [`agent-host.${label}`, { ...payload, ...('session_id' in payload ? { session_id: 'vscode-host-doc-1' } : { sessionId: 'vscode-host-doc-1' }) }]),
);

/** Every documented payload, by label. */
export const COPILOT_VSCODE_DOCUMENTED: Record<string, Record<string, unknown>> = { ...COPILOT_VSCODE_LOCAL_DOCUMENTED, ...COPILOT_VSCODE_AGENT_HOST_DOCUMENTED };

/** The capabilities record's VS Code version these payloads stand for (`capabilities.json`). */
export const COPILOT_VSCODE_DOC_VERSION = '1.142.0';
