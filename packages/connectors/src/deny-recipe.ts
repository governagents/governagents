/**
 * The deny recipe every runtime honours.
 *
 * This
 * module re-exports it unchanged, so the `swayantra-hook` binary, the
 * live-agent harness's narrow bundle (`packages/agent-harness/src/cloud/narrow-connectors.ts`)
 * and the main entry keep working until a later change retires `swayantra-hook`. Add
 * nothing here; change `./hooks/output.ts`.
 */
export {
  DENY_RUNTIMES,
  isDenyRuntime,
  denyJson,
  denyRecipe,
  safeDenyJson,
  safeDenyRecipe,
  reasonOrFallback,
  DEFAULT_FALLBACK_DENY_REASON,
  type DenyRuntime,
  type DenyJson,
  type DenyRecipe,
  type ClaudeCodeDenyJson,
  type CursorDenyJson,
  type HookOutput,
} from './hooks/output';
