/**
 * Codex hook payloads as OpenAI documents them, for the Codex
 * adapter's tests, its hook conformance and the equivalence templates. These are not
 * captures: every field name comes from learn.chatgpt.com/docs/hooks (which
 * developers.openai.com/codex/hooks redirects to), read on 2026-10-16, and every value is fake.
 * The captures the live-agent harness writes under `fixtures/codex/<version>/` are the ones that
 * count; the adapter tests run on those too, and they win where the two disagree.
 *
 *   Common fields: `session_id`, `transcript_path`, `cwd`, `hook_event_name`, `model`; `turn_id`
 *     on turn-scoped events; `permission_mode` (`default`, `acceptEdits`, `plan`, `dontAsk`,
 *     `bypassPermissions`) on PreToolUse, PermissionRequest, PostToolUse and UserPromptSubmit.
 *   PreToolUse: `tool_name`, `tool_use_id`, `tool_input` (`Bash` and `apply_patch` use
 *     `tool_input.command`; MCP tools send all their arguments).
 *   PermissionRequest: `tool_name`, `tool_input`, `tool_input.description` (the approval reason,
 *     when Codex has one). No `tool_use_id`.
 *   PostToolUse: as PreToolUse, plus `tool_response`.
 *   UserPromptSubmit: `prompt`.
 * A tool whose `tool_input` the page does not document (`update_plan`, `spawn_agent`) gets `{}`.
 */

export const CODEX_DOC_VERSION = '0.162.1';

const COMMON = {
  session_id: 'codex-sess-doc-1',
  transcript_path: '/home/dev/.codex/sessions/codex-sess-doc-1.jsonl',
  cwd: '/workspace/doc',
  model: 'model-doc',
  turn_id: 'turn-doc-1',
  permission_mode: 'default',
};

const pre = (tool_name: string, tool_input: Record<string, unknown>, n: number) => ({ ...COMMON, hook_event_name: 'PreToolUse', tool_name, tool_input, tool_use_id: `call_doc_${n}` });

/** A multi-file patch: one file added, one updated and moved, one deleted. */
export const CODEX_PATCH = '*** Begin Patch\n*** Add File: notes/new.md\n+hello\n*** Update File: src/app.ts\n*** Move to: src/main.ts\n@@\n-old\n+new\n*** Delete File: tmp/old.txt\n*** End Patch';
/** A patch that only deletes. */
export const CODEX_DELETE_PATCH = '*** Begin Patch\n*** Delete File: tmp/old.txt\n*** Delete File: tmp/older.txt\n*** End Patch';

/** One PreToolUse per tool the page names, with the `tool_input` fields it documents. */
export const CODEX_PRE_TOOL_USE_BY_TOOL: Record<string, ReturnType<typeof pre>> = {
  Bash: pre('Bash', { command: 'npm test' }, 1),
  apply_patch: pre('apply_patch', { command: CODEX_PATCH }, 2),
  'apply_patch:delete': pre('apply_patch', { command: CODEX_DELETE_PATCH }, 3),
  mcp__github__create_issue: pre('mcp__github__create_issue', { owner: 'acme', repo: 'app', title: 'x' }, 4),
  mcp__filesystem__read_file: pre('mcp__filesystem__read_file', { path: '/workspace/doc/README.md' }, 5),
  update_plan: pre('update_plan', {}, 6),
  spawn_agent: pre('spawn_agent', {}, 7),
};

export const codexPermissionRequestBash = {
  ...COMMON,
  hook_event_name: 'PermissionRequest',
  tool_name: 'Bash',
  tool_input: { command: 'npm test', description: 'Run the test suite outside the sandbox' },
};

export const codexPostToolUseBash = { ...pre('Bash', { command: 'npm test' }, 1), hook_event_name: 'PostToolUse', tool_response: 'ok: 12 passed' };
export const codexPostToolUseMcp = { ...pre('mcp__github__create_issue', { owner: 'acme', repo: 'app', title: 'x' }, 4), hook_event_name: 'PostToolUse', tool_response: { content: [{ type: 'text', text: 'created #42' }] } };
export const codexUserPromptSubmit = { ...COMMON, hook_event_name: 'UserPromptSubmit', prompt: 'Add a test for the parser' };

const { permission_mode: _pm, ...NO_MODE } = COMMON;
export const codexSessionStart = { ...NO_MODE, hook_event_name: 'SessionStart' };
export const codexStop = { ...NO_MODE, hook_event_name: 'Stop' };

/** Every documented payload by label (the conformance fixtures and the templates' `documented:<label>` sources). */
export const CODEX_DOCUMENTED: Record<string, Record<string, unknown>> = {
  ...Object.fromEntries(Object.entries(CODEX_PRE_TOOL_USE_BY_TOOL).map(([k, v]) => [`PreToolUse:${k}`, v])),
  'PermissionRequest:Bash': codexPermissionRequestBash,
  'PostToolUse:Bash': codexPostToolUseBash,
  'PostToolUse:mcp': codexPostToolUseMcp,
  UserPromptSubmit: codexUserPromptSubmit,
  SessionStart: codexSessionStart,
  Stop: codexStop,
};
