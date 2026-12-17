/**
 * Typed HookEventV2 and HookDecisionV2 values for the four dialects. `hook-event.test.ts` compiles this file with the TypeScript
 * compiler and fails on any diagnostic, so it proves each shape type-checks
 * against the published contract.
 *
 * These are normalised events, not recorded payloads: the event and field
 * names follow each vendor's hook reference (Claude Code, Cursor, GitHub
 * Copilot CLI), and the values are illustrative. The adapter tests run on
 * the payloads the harness captures under `fixtures/<runtime>/<version>/`.
 */
import type { HookDecisionV2, HookEventV2 } from '../src/hooks';

/** Claude Code (`claude`): `PreToolUse` for Bash, with `tool_use_id` and `permission_mode`. */
export const claudePreToolUse = {
  runtime: 'claude-code',
  dialect: 'claude',
  hookSource: 'native',
  eventName: 'PreToolUse',
  phase: 'pre',
  toolUseId: 'toolu_01EXAMPLEEXAMPLE',
  generationId: null,
  sessionId: 'claude-session-1',
  cwd: '/work/app',
  permissionMode: 'default',
  transcriptPath: '~/.claude/projects/app/claude-session-1.jsonl',
  runtimeVersion: null,
  family: 'shell',
  toolName: 'Bash',
  known: true,
  rawInput: 'rm -rf build',
  args: { command: 'rm -rf build' },
  workspaceRoot: '/work/app',
  branch: 'main',
} satisfies HookEventV2;

/** Claude Code (`claude`): `PostToolUse` carries the tool's response. */
export const claudePostToolUse = {
  ...claudePreToolUse,
  eventName: 'PostToolUse',
  phase: 'post',
  response: { stdout: '', stderr: '', interrupted: false },
} satisfies HookEventV2;

/** Claude Code (`claude`): `PermissionRequest`. */
export const claudePermissionRequest = {
  ...claudePreToolUse,
  eventName: 'PermissionRequest',
  phase: 'permission-request',
} satisfies HookEventV2;

/** Claude Code (`claude`): `UserPromptSubmit`, the `prompt` family, governed as `prompt.submit`. */
export const claudeUserPromptSubmit = {
  ...claudePreToolUse,
  eventName: 'UserPromptSubmit',
  phase: 'prompt',
  toolUseId: null,
  family: 'prompt',
  toolName: '',
  rawInput: 'clean the build directory',
  args: { prompt: 'clean the build directory' },
} satisfies HookEventV2;

/** Claude Code (`claude`): `SessionStart` has no tool. */
export const claudeSessionStart = {
  ...claudeUserPromptSubmit,
  eventName: 'SessionStart',
  phase: 'session-start',
  family: 'other',
  rawInput: null,
  args: {},
} satisfies HookEventV2;

/** Cursor (`cursor`): `preToolUse` for `Shell`, with `generation_id` and `cursor_version`; the shell family's raw input is the command's text (as `cursorHooksV2` reads it). */
export const cursorPreToolUse = {
  runtime: 'cursor',
  dialect: 'cursor',
  hookSource: 'native',
  eventName: 'preToolUse',
  phase: 'pre',
  toolUseId: 'cursor-tool-use-1',
  generationId: 'cursor-generation-1',
  sessionId: 'cursor-conversation-1',
  cwd: '/work/app',
  permissionMode: null,
  transcriptPath: null,
  runtimeVersion: '1.7.0',
  family: 'shell',
  toolName: 'Shell',
  known: true,
  rawInput: 'git push --force origin main',
  args: { command: 'git push --force origin main', working_directory: '/work/app' },
} satisfies HookEventV2;

/** Cursor (`cursor`): `beforeMCPExecution`, whose `tool_input` is a JSON string, kept unparsed in `rawInput`. */
export const cursorBeforeMcpExecution = {
  ...cursorPreToolUse,
  eventName: 'beforeMCPExecution',
  toolUseId: null,
  family: 'mcp',
  toolName: 'create_issue',
  rawInput: '{"repo":"acme/app","title":"x"}',
  args: { repo: 'acme/app', title: 'x' },
  // `mcp_server_name`
  mcpServer: 'github',
  mcpTool: 'create_issue',
} satisfies HookEventV2;

/** Cursor running a Claude Code hook it imported from the Claude settings (`claude-import`). Cursor does not document that payload; `claude` is the shape `detectDialect` reads as an import, until a capture shows the real one. */
export const cursorClaudeImport = {
  ...cursorPreToolUse,
  dialect: 'claude',
  hookSource: 'claude-import',
  eventName: 'PreToolUse',
  toolName: 'Bash',
  rawInput: 'git push --force origin main',
} satisfies HookEventV2;

/** Cursor (`cursor`): an agent-loop event with no tool, phase `other`. */
export const cursorStop = {
  ...cursorPreToolUse,
  eventName: 'stop',
  phase: 'other',
  toolUseId: null,
  family: 'other',
  toolName: '',
  rawInput: null,
  args: {},
} satisfies HookEventV2;

/** Copilot CLI camelCase (`copilot-camel`): `preToolUse` with `sessionId`, `toolName` and `toolArgs`. */
export const copilotCamelPreToolUse = {
  runtime: 'copilot-cli',
  dialect: 'copilot-camel',
  hookSource: 'native',
  eventName: 'preToolUse',
  phase: 'pre',
  toolUseId: null,
  generationId: null,
  sessionId: 'copilot-session-1',
  cwd: '/work/app',
  permissionMode: null,
  transcriptPath: null,
  runtimeVersion: null,
  family: 'shell',
  toolName: 'bash',
  known: true,
  rawInput: '{"command":"terraform destroy"}',
  args: { command: 'terraform destroy' },
} satisfies HookEventV2;

/** Copilot CLI's PascalCase registrations (`claude-compatible`): `PreToolUse` with `tool_name` and `tool_input`. */
export const claudeCompatiblePreToolUse = {
  ...copilotCamelPreToolUse,
  dialect: 'claude-compatible',
  eventName: 'PreToolUse',
  toolName: 'Bash',
  rawInput: { command: 'terraform destroy' },
} satisfies HookEventV2;

/** A tool the adapter does not know: family `other`, `known: false`, which fails closed. */
export const unknownTool = {
  ...claudePreToolUse,
  family: 'other',
  toolName: 'SomeNewTool',
  known: false,
  rawInput: { anything: true },
  args: { anything: true },
} satisfies HookEventV2;

/**
 * `rawInput` also takes an argv array, the form Codex sends, kept as
 * received. The rest of this event is Claude Code's shape: Codex's own dialect
 * is fixed by its captures, not here. It also carries every
 * optional field.
 */
export const argvShell = {
  ...claudePreToolUse,
  rawInput: ['bash', '-lc', 'rm -rf build'],
  args: { command: 'rm -rf build' },
  ecd: 'ecd1.example',
  localVerdicts: { riskIds: ['exec.session-authored'] },
  repoIdHash: 'sha256:0000',
} satisfies HookEventV2;

export const HOOK_EVENT_FIXTURES: readonly HookEventV2[] = [
  claudePreToolUse,
  claudePostToolUse,
  claudePermissionRequest,
  claudeUserPromptSubmit,
  claudeSessionStart,
  cursorPreToolUse,
  cursorBeforeMcpExecution,
  cursorClaudeImport,
  cursorStop,
  copilotCamelPreToolUse,
  claudeCompatiblePreToolUse,
  unknownTool,
  argvShell,
];

export const allowDecision = {
  outcome: 'allow',
  reason: 'allowed by policy',
  decisionId: '00000000-0000-4000-8000-000000000001',
  approvalId: null,
  statusUrl: null,
  channels: [],
  expiresAt: null,
  hookWaitSeconds: null,
} satisfies HookDecisionV2;

export const autoApprovedAllow = { ...allowDecision, autoApprove: true } satisfies HookDecisionV2;

export const denyDecision = { ...allowDecision, outcome: 'deny', reason: 'force push to main is not allowed' } satisfies HookDecisionV2;

export const waitDecision = {
  outcome: 'wait',
  reason: 'waiting for approval',
  decisionId: '00000000-0000-4000-8000-000000000002',
  approvalId: '00000000-0000-4000-8000-000000000003',
  statusUrl: 'https://app.example.test/t/acme/agent/approvals/00000000-0000-4000-8000-000000000003',
  channels: ['slack', 'phone', 'email'],
  expiresAt: '2026-10-15T12:10:00.000Z',
  hookWaitSeconds: 240,
} satisfies HookDecisionV2;

export const askDecision = { ...waitDecision, outcome: 'ask', hookWaitSeconds: null } satisfies HookDecisionV2;

export const rewriteDecision = {
  ...allowDecision,
  updatedInput: { command: 'governagents exec --lease lease-1 -- rm -rf build' },
  updatedOutput: { stdout: '[redacted]' },
  bundle: 'syb1.example',
} satisfies HookDecisionV2;

export const HOOK_DECISION_FIXTURES: readonly HookDecisionV2[] = [allowDecision, autoApprovedAllow, denyDecision, waitDecision, askDecision, rewriteDecision];
