/**
 * Hook payloads as the vendors document them, for
 * `hook-adapter-v2.test.ts`. These are not captures: every field name comes
 * from a vendor reference read on 2026-10-15, and every value is fake. The
 * captures the live-agent harness writes under `fixtures/<runtime>/<version>/`
 * are the ones that count; the adapter test runs on those too, and they win
 * where the two disagree.
 *
 *   Claude Code: code.claude.com/docs/en/hooks ("Common input fields", the
 *     per-event input sections and the PreToolUse `tool_input` tables) and
 *     code.claude.com/docs/en/tools-reference (tool names). A tool whose
 *     `tool_input` the hooks reference does not document gets `{}`.
 *   Cursor: cursor.com/docs/agent/hooks (the common input schema).
 *   Copilot CLI: docs.github.com/en/copilot/reference/copilot-cli-reference/cli-hooks-reference.
 */

const COMMON = {
  session_id: 'sess-doc-1',
  transcript_path: '~/.claude/projects/doc/sess-doc-1.jsonl',
  cwd: '/workspace/doc',
  permission_mode: 'default',
};

const pre = (tool_name: string, tool_input: Record<string, unknown>, n: number) => ({ ...COMMON, hook_event_name: 'PreToolUse', tool_name, tool_input, tool_use_id: `toolu_doc_${n}` });

/** PreToolUse for Bash, with every common field the reference lists (`effort` left out: its values are not documented). */
export const preToolUseBash = {
  ...COMMON,
  prompt_id: '00000000-0000-4000-8000-00000000d0c1',
  scratchpad_dir: '/tmp/claude-doc/scratchpad',
  hook_event_name: 'PreToolUse',
  tool_name: 'Bash',
  tool_input: { command: 'npm test', description: 'Run test suite', timeout: 120000, run_in_background: false },
  tool_use_id: 'toolu_doc_bash',
};

/** One PreToolUse per tool, with the `tool_input` fields the hooks reference documents for it. */
export const PRE_TOOL_USE_BY_TOOL: Record<string, ReturnType<typeof pre>> = {
  Bash: preToolUseBash as ReturnType<typeof pre>,
  PowerShell: pre('PowerShell', { command: 'Get-ChildItem -Recurse', description: 'List files recursively', timeout: 120000, run_in_background: false }, 2),
  Write: pre('Write', { file_path: '/workspace/doc/file.txt', content: 'file content' }, 3),
  Edit: pre('Edit', { file_path: '/workspace/doc/file.txt', old_string: 'original text', new_string: 'replacement text', replace_all: false }, 4),
  Read: pre('Read', { file_path: '/workspace/doc/file.txt', offset: 10, limit: 50 }, 5),
  Glob: pre('Glob', { pattern: '**/*.ts', path: '/workspace/doc' }, 6),
  Grep: pre('Grep', { pattern: 'TODO.*fix', path: '/workspace/doc', glob: '*.ts', output_mode: 'content', '-i': true, multiline: false }, 7),
  WebFetch: pre('WebFetch', { url: 'https://example.com/api', prompt: 'Extract the API endpoints' }, 8),
  WebSearch: pre('WebSearch', { query: 'react hooks best practices', allowed_domains: ['docs.example.com'] }, 9),
  Agent: pre('Agent', { prompt: 'Find all API endpoints', description: 'Find API endpoints', subagent_type: 'Explore' }, 10),
  AskUserQuestion: pre('AskUserQuestion', { questions: [{ question: 'Which framework?', header: 'Framework', options: [{ label: 'React', description: 'Component library' }], multiSelect: false }] }, 11),
  ExitPlanMode: pre('ExitPlanMode', { plan: '## Plan\n1. Step' }, 12),
  NotebookEdit: pre('NotebookEdit', {}, 13),
  Monitor: pre('Monitor', {}, 14),
  LSP: pre('LSP', {}, 15),
  Skill: pre('Skill', {}, 16),
  TodoWrite: pre('TodoWrite', {}, 17),
  mcp__github__search_repositories: pre('mcp__github__search_repositories', { query: 'swayantra' }, 18),
  'mcp__plugin_my-plugin_db__query': pre('mcp__plugin_my-plugin_db__query', { sql: 'select 1' }, 19),
  'mcp__brave-search__web_search': pre('mcp__brave-search__web_search', { query: 'x' }, 20),
};

/** PermissionRequest: `tool_name` and `tool_input` like PreToolUse, no `tool_use_id`, and `permission_suggestions`. */
export const permissionRequest = {
  ...COMMON,
  hook_event_name: 'PermissionRequest',
  tool_name: 'Bash',
  tool_input: { command: 'rm -rf node_modules', description: 'Remove node_modules directory' },
  permission_suggestions: [{ type: 'addRules', rules: [{ toolName: 'Bash', ruleContent: 'rm -rf node_modules' }], behavior: 'allow', destination: 'localSettings' }],
};

export const postToolUseWrite = {
  ...COMMON,
  hook_event_name: 'PostToolUse',
  tool_name: 'Write',
  tool_input: { file_path: '/workspace/doc/file.txt', content: 'file content' },
  tool_response: { filePath: '/workspace/doc/file.txt', type: 'create' },
  tool_use_id: 'toolu_doc_post',
  duration_ms: 12,
};

export const postToolUseBash = {
  ...COMMON,
  hook_event_name: 'PostToolUse',
  tool_name: 'Bash',
  tool_input: { command: 'npm test', description: 'Run test suite' },
  tool_response: { stdout: 'ok', stderr: '', interrupted: false, isImage: false },
  tool_use_id: 'toolu_doc_post_bash',
};

export const postToolUseMcp = {
  ...COMMON,
  hook_event_name: 'PostToolUse',
  tool_name: 'mcp__github__search_repositories',
  tool_input: { query: 'swayantra' },
  tool_response: { content: [{ type: 'text', text: 'none' }] },
  tool_use_id: 'toolu_doc_post_mcp',
};

export const postToolUseFailure = {
  ...COMMON,
  hook_event_name: 'PostToolUseFailure',
  tool_name: 'Bash',
  tool_input: { command: 'npm test', description: 'Run test suite' },
  tool_use_id: 'toolu_doc_fail',
  error: "Exit code 1\nError: Cannot find module 'express'",
  is_interrupt: false,
  duration_ms: 4187,
};

export const userPromptSubmit = { ...COMMON, hook_event_name: 'UserPromptSubmit', prompt: 'Write a function to calculate the factorial of a number' };

export const sessionStart = { ...COMMON, hook_event_name: 'SessionStart', source: 'startup', model: 'model-doc' };

export const stop = { ...COMMON, hook_event_name: 'Stop', stop_hook_active: false, last_assistant_message: 'Done.' };

export const notification = { ...COMMON, hook_event_name: 'Notification', message: 'Claude needs your permission', title: 'Permission needed', notification_type: 'permission_prompt' };

export const preCompact = { ...COMMON, hook_event_name: 'PreCompact', trigger: 'manual', custom_instructions: null };

export const sessionEnd = { ...COMMON, hook_event_name: 'SessionEnd', reason: 'other' };

/** Every Claude Code payload above, by a label. */
export const CLAUDE_CODE_DOCUMENTED: Record<string, Record<string, unknown>> = {
  ...Object.fromEntries(Object.entries(PRE_TOOL_USE_BY_TOOL).map(([k, v]) => [`PreToolUse:${k}`, v])),
  PermissionRequest: permissionRequest,
  'PostToolUse:Write': postToolUseWrite,
  'PostToolUse:Bash': postToolUseBash,
  'PostToolUse:mcp': postToolUseMcp,
  PostToolUseFailure: postToolUseFailure,
  UserPromptSubmit: userPromptSubmit,
  SessionStart: sessionStart,
  Stop: stop,
  Notification: notification,
  PreCompact: preCompact,
  SessionEnd: sessionEnd,
};

/**
 * Cursor running a Claude Code hook it imported (cursor.com/docs/reference/third-party-hooks).
 * Cursor does not document this payload; this one is a Claude Code PreToolUse
 * plus Cursor's common input fields, which is the shape `detectDialect` reads
 * as `claude-import`. The captures replace it.
 */
export const cursorImportedPreToolUse = {
  ...preToolUseBash,
  conversation_id: 'conv-doc-1',
  generation_id: 'gen-doc-1',
  model: 'model-doc',
  cursor_version: '1.7.0',
  workspace_roots: ['/workspace/doc'],
  user_email: null,
};

/** Cursor's native beforeShellExecution, with its common input fields. */
export const cursorBeforeShell = {
  conversation_id: 'conv-doc-1',
  generation_id: 'gen-doc-1',
  model: 'model-doc',
  hook_event_name: 'beforeShellExecution',
  cursor_version: '1.7.0',
  workspace_roots: ['/workspace/doc'],
  user_email: null,
  transcript_path: null,
  command: 'npm install',
  cwd: '/workspace/doc',
};

/** Copilot CLI's camelCase preToolUse: no event name, `toolName` and `toolArgs`. */
export const copilotCamelPreToolUse = { sessionId: 'copilot-doc-1', timestamp: 1760486400000, cwd: '/workspace/doc', toolName: 'bash', toolArgs: '{"command":"ls"}' };

/** Copilot CLI's camelCase sessionStart: no event name and no tool. */
export const copilotCamelSessionStart = { sessionId: 'copilot-doc-1', timestamp: 1760486400000, cwd: '/workspace/doc' };

/** Copilot CLI's PascalCase PreToolUse registration (the Claude-compatible dialect): `timestamp` as ISO 8601, no `permission_mode`. */
export const copilotPascalPreToolUse = { hook_event_name: 'PreToolUse', session_id: 'copilot-doc-1', timestamp: '2026-10-15T00:00:00.000Z', cwd: '/workspace/doc', tool_name: 'Bash', tool_input: { command: 'ls' } };
