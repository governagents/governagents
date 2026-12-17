/**
 * Cursor hook payloads as Cursor documents them, for
 * `hook-adapter-v2.test.ts`. These are not captures: every field name comes
 * from the Cursor hooks reference (cursor.com/docs/agent/hooks, "Input
 * (all hooks)" and the per-hook input sections, read 2026-10-15), and every
 * value is fake. The captures the live-agent harness writes under
 * `fixtures/cursor/<version>/` are the ones that count; the adapter test runs
 * on those too, and they win where the two disagree.
 *
 * A tool whose `tool_input` the reference does not document (everything but
 * `Shell`) gets `{}`. The imported Claude Code hook's payload is not
 * documented at all (cursor.com/docs/reference/third-party-hooks); see
 * `cursorImportedPreToolUse` in `claude-code-documented-payloads.ts`.
 */

export const CURSOR_DOC_VERSION = '1.7.0';

/** The common input fields every Cursor hook receives (`model_id` and `model_params` are optional and left out). */
const COMMON = {
  conversation_id: 'conv-cursor-doc-1',
  generation_id: 'gen-cursor-doc-1',
  model: 'model-doc',
  cursor_version: CURSOR_DOC_VERSION,
  workspace_roots: ['/workspace/doc'],
  user_email: null,
  transcript_path: null,
};

const pre = (tool_name: string, tool_input: Record<string, unknown> | string, n: number) => ({ ...COMMON, hook_event_name: 'preToolUse', tool_name, tool_input, tool_use_id: `cursor_tool_doc_${n}`, cwd: '/workspace/doc', agent_message: 'Running the next step' });

/** `preToolUse` for `Shell`, with the reference's example `tool_input`. */
export const preToolUseShell = pre('Shell', { command: 'npm install', working_directory: '/workspace/doc' }, 1);

/** One `preToolUse` per Cursor tool name the references list. */
export const PRE_TOOL_USE_BY_TOOL: Record<string, ReturnType<typeof pre>> = {
  Shell: preToolUseShell,
  Read: pre('Read', {}, 2),
  Grep: pre('Grep', {}, 3),
  Write: pre('Write', {}, 4),
  Delete: pre('Delete', {}, 5),
  Task: pre('Task', {}, 6),
  WebFetch: pre('WebFetch', {}, 7),
  WebSearch: pre('WebSearch', {}, 8),
  'MCP:create_issue': pre('MCP:create_issue', {}, 9),
};

export const postToolUseShell = {
  ...COMMON,
  hook_event_name: 'postToolUse',
  tool_name: 'Shell',
  tool_input: { command: 'npm test' },
  tool_output: '{"exitCode":0,"stdout":"All tests passed"}',
  tool_use_id: 'cursor_tool_doc_post_shell',
  cwd: '/workspace/doc',
  duration: 5432,
};

export const postToolUseMcp = {
  ...COMMON,
  hook_event_name: 'postToolUse',
  tool_name: 'MCP:create_issue',
  tool_input: { repo: 'acme/app', title: 'x' },
  tool_output: '{"number":42}',
  tool_use_id: 'cursor_tool_doc_post_mcp',
  cwd: '/workspace/doc',
  duration: 120,
};

export const postToolUseFailure = {
  ...COMMON,
  hook_event_name: 'postToolUseFailure',
  tool_name: 'Shell',
  tool_input: { command: 'npm test' },
  tool_use_id: 'cursor_tool_doc_fail',
  cwd: '/workspace/doc',
  error_message: 'Command timed out after 30s',
  failure_type: 'timeout',
  duration: 30000,
  is_interrupt: false,
};

export const beforeShellExecution = { ...COMMON, hook_event_name: 'beforeShellExecution', command: 'npm install', cwd: '/workspace/doc', sandbox: false };

export const afterShellExecution = { ...COMMON, hook_event_name: 'afterShellExecution', command: 'npm install', output: 'added 1 package', duration: 1234, sandbox: false };

/** `beforeMCPExecution` for a stdio server: `tool_input` is a JSON string of the parameters, the server is `mcp_server_name`, and `command` is the server's. */
export const beforeMcpExecutionStdio = { ...COMMON, hook_event_name: 'beforeMCPExecution', tool_name: 'create_issue', tool_input: '{"repo":"acme/app","title":"x"}', mcp_server_name: 'github', command: 'npx -y @example/github-mcp' };

/** `beforeMCPExecution` for an HTTP server: `url` and `mcp_server_url` instead of `command`. */
export const beforeMcpExecutionHttp = { ...COMMON, hook_event_name: 'beforeMCPExecution', tool_name: 'search', tool_input: '{"query":"swayantra"}', mcp_server_name: 'docs', url: 'https://mcp.example.test/mcp', mcp_server_url: 'https://mcp.example.test/mcp' };

export const afterMcpExecution = { ...COMMON, hook_event_name: 'afterMCPExecution', tool_name: 'create_issue', tool_input: '{"repo":"acme/app","title":"x"}', mcp_server_name: 'github', result_json: '{"number":42}', duration: 120 };

export const beforeReadFile = { ...COMMON, hook_event_name: 'beforeReadFile', file_path: '/workspace/doc/.env.example', content: 'API_URL=https://api.example.test\n', attachments: [{ type: 'file', file_path: '/workspace/doc/README.md' }] };

export const afterFileEdit = { ...COMMON, hook_event_name: 'afterFileEdit', file_path: '/workspace/doc/src/a.ts', edits: [{ old_string: 'const a = 1;', new_string: 'const a = 2;' }] };

export const beforeSubmitPrompt = { ...COMMON, hook_event_name: 'beforeSubmitPrompt', prompt: 'Add a test for the parser', attachments: [{ type: 'rule', file_path: '/workspace/doc/.cursor/rules/style.mdc' }] };

export const sessionStart = { ...COMMON, hook_event_name: 'sessionStart', session_id: 'conv-cursor-doc-1', is_background_agent: false, composer_mode: 'agent' };

export const sessionEnd = { ...COMMON, hook_event_name: 'sessionEnd', session_id: 'conv-cursor-doc-1', reason: 'completed', duration_ms: 60000, is_background_agent: false, final_status: 'completed' };

export const stop = { ...COMMON, hook_event_name: 'stop', status: 'completed', loop_count: 0 };

export const preCompact = { ...COMMON, hook_event_name: 'preCompact', trigger: 'auto', context_usage_percent: 85, context_tokens: 120000, context_window_size: 200000, message_count: 40, messages_to_compact: 30, is_first_compaction: true };

export const subagentStart = { ...COMMON, hook_event_name: 'subagentStart', subagent_id: 'sub-doc-1', subagent_type: 'explore', task: 'Find the parser', parent_conversation_id: 'conv-cursor-doc-1', tool_call_id: 'call-doc-1', subagent_model: 'model-doc', is_parallel_worker: false };

export const afterAgentResponse = { ...COMMON, hook_event_name: 'afterAgentResponse', text: 'Done.' };

/** `workspaceOpen` has no conversation, generation, model, session or transcript. */
export const workspaceOpen = { hook_event_name: 'workspaceOpen', cursor_version: CURSOR_DOC_VERSION, workspace_roots: ['/workspace/doc'], user_email: null };

/** Every native Cursor payload above, by a label. */
export const CURSOR_DOCUMENTED: Record<string, Record<string, unknown>> = {
  ...Object.fromEntries(Object.entries(PRE_TOOL_USE_BY_TOOL).map(([k, v]) => [`preToolUse:${k}`, v])),
  'postToolUse:Shell': postToolUseShell,
  'postToolUse:MCP': postToolUseMcp,
  postToolUseFailure,
  beforeShellExecution,
  afterShellExecution,
  'beforeMCPExecution:stdio': beforeMcpExecutionStdio,
  'beforeMCPExecution:http': beforeMcpExecutionHttp,
  afterMCPExecution: afterMcpExecution,
  beforeReadFile,
  afterFileEdit,
  beforeSubmitPrompt,
  sessionStart,
  sessionEnd,
  stop,
  preCompact,
  subagentStart,
  afterAgentResponse,
  workspaceOpen,
};
