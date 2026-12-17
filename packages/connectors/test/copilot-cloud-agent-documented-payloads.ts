/**
 * GitHub Copilot cloud agent hook payloads as GitHub documents them, for
 * `copilot-adapter.test.ts`, `hook-conformance.test.ts` and the equivalence templates
 * (`fixtures/copilot-cloud-agent/<service date>/templates.json`). These are not captures: every field
 * name comes from GitHub's hooks reference, read on 2026-10-16, and every value is fake. The captures
 * the live-agent harness's cloud leg writes under `fixtures/copilot-cloud-agent/service-<date>/`
 * (`packages/agent-harness/src/cloud/leg.ts`) are the ones that count; the adapter tests run on
 * those too, and they win where the two disagree.
 *
 * Sources (all read 2026-10-16):
 *   - docs.github.com/en/copilot/reference/hooks-reference: "The format is selected by event-name
 *     casing, not by surface", so the cloud agent sends Copilot CLI's two formats
 *     (`copilot-cli-documented-payloads.ts` lists their fields). The cloud agent's environment: it
 *     loads `.github/hooks/*.json` from the cloned repository only, honours only the `bash` command
 *     (and `command` as a fallback), runs on Linux with `HOME=/root` and the working directory
 *     `/workspace` when a repository is cloned; `notification` does not fire and `permissionRequest`
 *     does not apply; `powershell` "does not appear under cloud agent"; "A decision of "ask" is
 *     treated as "deny" because no user is available to answer".
 *   - The events that fire under the cloud agent include `preToolUse`, `postToolUse`,
 *     `postToolUseFailure`, `userPromptSubmitted`, `sessionStart` and `sessionEnd` (camelCase), and
 *     the PascalCase registrations `.github/hooks/governagents.json` uses (`PreToolUse`, `PostToolUse`).
 *   - No field names the surface, and no tool-call id is documented: none of these payloads carries a
 *     `tool_use_id` (the field VS Code's Local harness sends, `copilotRepoFileSurface`).
 */

const SESSION = 'cloud-doc-1';
const CWD = '/workspace';
const ISO = '2026-10-16T09:00:00.000Z';
const MS = 1792141200000;

const pascal = (hook_event_name: string, extra: Record<string, unknown>) => ({ hook_event_name, session_id: SESSION, timestamp: ISO, cwd: CWD, ...extra });
const camel = (extra: Record<string, unknown>) => ({ sessionId: SESSION, timestamp: MS, cwd: CWD, ...extra });

const pre = (tool_name: string, tool_input: Record<string, unknown>) => pascal('PreToolUse', { tool_name, tool_input });
const preCamel = (toolName: string, toolArgs: Record<string, unknown>) => camel({ toolName, toolArgs: JSON.stringify(toolArgs) });

/** The PascalCase (Claude-compatible) payloads `.github/hooks/governagents.json` registers for: PreToolUse names the Claude tool. */
export const COPILOT_CLOUD_AGENT_PASCAL_DOCUMENTED: Record<string, Record<string, unknown>> = {
  'PreToolUse:Bash': pre('Bash', { command: 'npm test' }),
  'PreToolUse:Read': pre('Read', {}),
  'PreToolUse:Write': pre('Write', {}),
  'PreToolUse:Edit': pre('Edit', {}),
  'PreToolUse:Grep': pre('Grep', {}),
  'PreToolUse:Glob': pre('Glob', {}),
  'PreToolUse:WebFetch': pre('WebFetch', {}),
  'PreToolUse:WebSearch': pre('WebSearch', {}),
  'PreToolUse:Agent': pre('Agent', {}),
  'PreToolUse:AskUserQuestion': pre('AskUserQuestion', {}),
  'PreToolUse:TodoWrite': pre('TodoWrite', {}),
  'PostToolUse:Bash': pascal('PostToolUse', { tool_name: 'Bash', tool_input: { command: 'npm test' }, tool_result: { result_type: 'success', text_result_for_llm: '12 tests passed' } }),
  'PostToolUseFailure:Bash': pascal('PostToolUseFailure', { tool_name: 'Bash', tool_input: { command: 'npm test' }, error: 'exit status 1' }),
  UserPromptSubmit: pascal('UserPromptSubmit', { prompt: 'Fix the failing test' }),
  SessionStart: pascal('SessionStart', { source: 'startup', initial_prompt: 'Fix the failing test' }),
};

/** The camelCase payloads (no event name: the event is read from the fields). No `powershell`: it does not appear under the cloud agent. */
export const COPILOT_CLOUD_AGENT_CAMEL_DOCUMENTED: Record<string, Record<string, unknown>> = {
  'preToolUse:bash': preCamel('bash', { command: 'git status' }),
  'preToolUse:view': preCamel('view', {}),
  'preToolUse:create': preCamel('create', {}),
  'preToolUse:edit': preCamel('edit', {}),
  'preToolUse:grep': preCamel('grep', {}),
  'preToolUse:glob': preCamel('glob', {}),
  'preToolUse:web_fetch': preCamel('web_fetch', {}),
  'preToolUse:task': preCamel('task', {}),
  'preToolUse:ask_user': preCamel('ask_user', {}),
  'preToolUse:update_todo': preCamel('update_todo', {}),
  'postToolUse:bash': camel({ toolName: 'bash', toolArgs: JSON.stringify({ command: 'git status' }), toolResult: { resultType: 'success', textResultForLlm: 'nothing to commit' } }),
  'postToolUseFailure:bash': camel({ toolName: 'bash', toolArgs: JSON.stringify({ command: 'git status' }), error: 'not a git repository' }),
  userPromptSubmitted: camel({ prompt: 'Fix the failing test' }),
  sessionStart: camel({ source: 'new', initialPrompt: 'Fix the failing test' }),
  sessionEnd: camel({ reason: 'complete' }),
};

/** Every documented payload, by label. */
export const COPILOT_CLOUD_AGENT_DOCUMENTED: Record<string, Record<string, unknown>> = { ...COPILOT_CLOUD_AGENT_PASCAL_DOCUMENTED, ...COPILOT_CLOUD_AGENT_CAMEL_DOCUMENTED };

/** The capabilities record's cloud-agent entry these payloads stand for. */
export const COPILOT_CLOUD_AGENT_DOC_VERSION = 'service-2026-10-15';

/**
 * A VS Code Local harness payload arriving through the same repository file:
 * the snake_case fields code.visualstudio.com/docs/agents/reference/hooks-reference documents (read
 * 2026-10-16), with `tool_use_id`, which it lists as required on PreToolUse and PostToolUse, and the
 * optional `transcript_path`. Fake values.
 */
export const VSCODE_LOCAL_REPO_FILE_PRE: Record<string, unknown> = {
  timestamp: ISO,
  cwd: '/home/dev/app',
  session_id: 'vscode-doc-1',
  hook_event_name: 'PreToolUse',
  transcript_path: '/home/dev/.vscode/transcripts/vscode-doc-1.json',
  // VS Code documents no tool-name list for its payloads ("tool names and input schemas differ by harness"): a fake name, as in `copilotVscode`'s fixture.
  tool_name: 'doc_terminal_tool',
  tool_input: { command: 'npm test' },
  tool_use_id: 'vscode_tool_doc_1',
};
