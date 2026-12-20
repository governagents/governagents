/**
 * `@governagents/connectors/hooks`: the cedar-free hook surface the compiled
 * `governagents hook` and the server share. Published the
 * event and decision types; this adds HookAdapter v2: dialect
 * detection, tool families, the shared §3 output recipe, the capabilities
 * record the adapters read, and the Claude Code adapter; this adds
 * the Cursor adapter (`./cursor.ts`); this adds the pending-approval
 * status line (`./pending.ts`). Nothing under this directory may
 * import the `@governagents/policy` or `@governagents/connectors` main entries:
 * only `@governagents/policy/contract` (and, from 2.1, the
 * `@governagents/policy/commands` and `@governagents/policy/classify` subpaths),
 * and, from the rest of this package,
 * only `../capabilities.ts`, which imports nothing else, and
 * `../auto-approve.ts`, which imports only those two policy subpaths (2.2's
 * low-risk rule, `isLowRisk`). `test/hook-event.test.ts` and
 * `scripts/lint-hook-imports.mjs` walk the graph.
 */
export * from './event';
export * from './lease';
export * from './adapter';
export * from './output';
export * from './dialect';
export * from './families';
export * from './capabilities';
export * from './claude';
export * from './cursor';
// The Codex adapter (PreToolUse, PermissionRequest, PostToolUse; never `ask`).
export * from './codex';
// The Copilot CLI adapter (PascalCase Claude-compatible and camelCase payloads).
export * from './copilot';
export * from './pending';
export * from './remediation';
// The execution-context digest the hook sends and the server stores on an approval.
export * from './ecd';
// The per-runtime, per-event field allowlist and the wire shapes the hook and the server share.
export * from './wire';
export * from './undo';
// The `governagents mcp` bridge's runtimes and its default tool timeout.
export * from './mcp-bridge';
export {
  AUTO_APPROVE_HEADER,
  AUTO_APPROVE_APPLIED,
  CLAUDE_CODE_USER_INTERACTION_TOOLS,
  claudeCodeAllowJson,
  type ClaudeCodeAllowJson,
} from '../auto-approve';
export { McpHeaderError, mcpHeaderParameters, mcpParameterHeaders } from '../mcp-headers';
