/**
 * HookAdapter v2: what each coding-agent
 * runtime's hook adapter provides. `../types.ts` re-exports it, and
 * `ConnectorDefinition.hooksV2` holds one beside today's v1 `hooks` until a later change switches `governHookEvent` over and removes v1.
 *
 * An adapter is pure and cedar-free, so the compiled `governagents hook` and the
 * server run the same code on the same payload:
 *
 *   - `toEvent(payload)`: the runtime's stdin payload as a `HookEventV2`, the
 *     dialect read from the payload alone; null when the payload is not in a
 *     dialect this adapter reads, or is malformed. A caller refuses a null.
 *   - `toOutput(decision, event)`: exactly what the hook prints for that
 *     event: only the keys the runtime documents for it, no `swayantra`
 *     metadata, a deny never dropped.
 *   - `refusal(reason, event?)`: the deny for a call Govern Agents could not
 *     decide (no configuration, a transport error, a payload it cannot
 *     read), in the event's form when there is one, in the runtime's
 *     PreToolUse-level form when there is not. `hookRefusalOutput` in
 *     `@governagents/mcp-gateway` delegates to it.
 */
import type { HookDecisionV2, HookEventV2 } from './event';
import type { HookOutput } from './output';

export interface HookAdapterV2 {
  toEvent(input: unknown): HookEventV2 | null;
  toOutput(decision: HookDecisionV2, event: HookEventV2): HookOutput;
  refusal(reason: string, event?: HookEventV2): HookOutput;
}

export type { HookOutput };
