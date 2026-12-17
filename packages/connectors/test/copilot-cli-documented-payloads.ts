/**
 * GitHub Copilot CLI hook payloads as GitHub documents them, for
 * `copilot-adapter.test.ts`, `hook-conformance.test.ts`, `hook-wire.test.ts` and the equivalence templates (`fixtures/copilot-cli/<version>/templates.json`). These are not captures:
 * every field name comes from GitHub's hooks reference, read on 2026-10-16, and every value is
 * fake. The captures the live-agent harness writes under `fixtures/copilot-cli/<version>/`
 * are the ones that count; the adapter tests run on those too, and they win where the two disagree.
 *
 * Sources (all read 2026-10-16):
 *   - docs.github.com/en/copilot/reference/hooks-reference and
 *     docs.github.com/en/copilot/reference/copilot-cli-reference/cli-hooks-reference: the two input
 *     formats. camelCase events send `sessionId`, a numeric millisecond `timestamp`, `cwd`, and per
 *     event `toolName` and `toolArgs` (preToolUse), plus `toolResult` with `resultType` and
 *     `textResultForLlm` (postToolUse), `error` (postToolUseFailure), `prompt`
 *     (userPromptSubmitted), `source` and an optional `initialPrompt` (sessionStart), `reason`
 *     (sessionEnd). The VS Code compatible (PascalCase) events send `hook_event_name`,
 *     `session_id`, an ISO 8601 `timestamp`, `cwd`, `tool_name` (the Claude tool name on
 *     PreToolUse: "for example, Bash, not bash") and `tool_input` ("parsed from JSON string when
 *     possible"), plus `tool_result` with `result_type` and `text_result_for_llm` (PostToolUse),
 *     `error` (PostToolUseFailure), `prompt` (UserPromptSubmit), `source` and an optional
 *     `initial_prompt` (SessionStart); Stop carries `transcript_path` and `stop_hook_active`. No
 *     input schema is documented for permissionRequest, and no field names a tool call (no
 *     `tool_use_id`).
 *   - docs.github.com/en/copilot/tutorials/copilot-cli-hooks and
 *     docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/use-hooks: `toolArgs` is a
 *     JSON string (`{"toolName":"bash","toolArgs":"{\"command\":\"git status\"}"}`), and `command`
 *     is the one tool argument any page shows. Every other tool's arguments are undocumented, so
 *     those payloads carry `{}` (or `"{}"`).
 */

const SESSION = 'copilot-doc-1';
const CWD = '/workspace/doc';
const ISO = '2026-10-16T09:00:00.000Z';
const MS = 1792141200000;

const pascal = (hook_event_name: string, extra: Record<string, unknown>) => ({ hook_event_name, session_id: SESSION, timestamp: ISO, cwd: CWD, ...extra });
const camel = (extra: Record<string, unknown>) => ({ sessionId: SESSION, timestamp: MS, cwd: CWD, ...extra });

const pre = (tool_name: string, tool_input: Record<string, unknown>) => pascal('PreToolUse', { tool_name, tool_input });
const preCamel = (toolName: string, toolArgs: Record<string, unknown>) => camel({ toolName, toolArgs: JSON.stringify(toolArgs) });

/** The PascalCase (Claude-compatible) payloads the writers register for: PreToolUse names the Claude tool. */
export const COPILOT_CLI_PASCAL_DOCUMENTED: Record<string, Record<string, unknown>> = {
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
  // No input schema is documented for PermissionRequest: the common fields only.
  PermissionRequest: pascal('PermissionRequest', {}),
  Stop: pascal('Stop', { transcript_path: '~/.copilot/session-state/copilot-doc-1.jsonl', stop_hook_active: false }),
};

/** The camelCase payloads (no event name: the event is read from the fields). */
export const COPILOT_CLI_CAMEL_DOCUMENTED: Record<string, Record<string, unknown>> = {
  'preToolUse:bash': preCamel('bash', { command: 'git status' }),
  'preToolUse:powershell': preCamel('powershell', {}),
  'preToolUse:view': preCamel('view', {}),
  'preToolUse:create': preCamel('create', {}),
  'preToolUse:edit': preCamel('edit', {}),
  'preToolUse:str_replace_editor': preCamel('str_replace_editor', {}),
  'preToolUse:apply_patch': preCamel('apply_patch', {}),
  'preToolUse:grep': preCamel('grep', {}),
  'preToolUse:rg': preCamel('rg', {}),
  'preToolUse:glob': preCamel('glob', {}),
  'preToolUse:web_fetch': preCamel('web_fetch', {}),
  'preToolUse:web_search': preCamel('web_search', {}),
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
export const COPILOT_CLI_DOCUMENTED: Record<string, Record<string, unknown>> = { ...COPILOT_CLI_PASCAL_DOCUMENTED, ...COPILOT_CLI_CAMEL_DOCUMENTED };

/** The capabilities record's Copilot CLI version these payloads stand for (`capabilities.json`). */
export const COPILOT_CLI_DOC_VERSION = '1.0.97';
