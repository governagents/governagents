/**
 * The deny recipe for `governagents hook` ("Hook
 * output that every runtime honours"):
 *
 *   - write the reason to stderr;
 *   - write the runtime's exact deny JSON to stdout, with no extra keys and a
 *     non-empty reason;
 *   - exit 2.
 *
 * This is the shared recipe in `@governagents/connectors/hooks`
 * (`packages/connectors/src/hooks/output.ts`), the one the adapters and the
 * server use, so the hook's own refusals and the control plane's denies
 * cannot drift (`test/hook-skeleton.test.ts` still compares them for every
 * runtime). This file only keeps the hook's own fallback reason and its
 * total signatures: a blank reason gets `FALLBACK_DENY_REASON`, and a runtime
 * this binary does not know yet (or none) gets Claude Code's form, as the hook does for an unsupported SWAYANTRA_RUNTIME, because exit 2 is the part
 * every runtime honours. The event-aware forms (a PermissionRequest or
 * PostToolUse deny) are the adapters' `refusal`, which 1.4 wires in.
 *
 * Pure: no I/O.
 */
import { DENY_RUNTIMES, isDenyRuntime, safeDenyJson, safeDenyRecipe, type DenyJson, type DenyRecipe } from '@governagents/connectors/hooks';

export { DENY_RUNTIMES, isDenyRuntime };
export type { ClaudeCodeDenyJson, CursorDenyJson, DenyJson, DenyRecipe, DenyRuntime } from '@governagents/connectors/hooks';

/** Used when a caller passes a blank reason: the recipe never prints an empty one and never throws. */
export const FALLBACK_DENY_REASON = 'governagents hook: denied';

/** The runtime's exact deny object. Total: a blank reason gets the fallback one, and an unknown runtime gets Claude Code's form. */
export function denyJson(runtime: string | null, reason: string): DenyJson {
  return safeDenyJson(runtime, reason, FALLBACK_DENY_REASON);
}

/** The whole §3 recipe: the deny JSON on stdout, the reason on stderr, exit 2. */
export function denyRecipe(runtime: string | null, reason: string): DenyRecipe {
  return safeDenyRecipe(runtime, reason, FALLBACK_DENY_REASON);
}
