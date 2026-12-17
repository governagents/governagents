/**
 * Which dialect a hook payload is in ("The
 * dialect comes from the payload, never from environment variables").
 *
 * `detectDialect` reads the payload and nothing else: no `process.env`, no
 * file, no argument. `SWAYANTRA_RUNTIME` and the other variables the hook read cannot change it (`test/hook-adapter-v2.test.ts` sets them to
 * hostile values, and scans this file for `process` and `env`).
 *
 * The four dialects and the fields that tell them apart, from each vendor's
 * hook reference (read 2026-10-15) until the 0.4 captures confirm or correct
 * them:
 *
 *   - `claude`: Claude Code. A PascalCase `hook_event_name` (`PreToolUse`,
 *     `SessionStart`, …) with snake_case fields. Every Claude Code hook gets
 *     `permission_mode` (code.claude.com/docs/en/hooks, "Common input fields").
 *   - `cursor`: Cursor's native hooks. A lower-camel `hook_event_name`
 *     (`beforeShellExecution`, `preToolUse`, `stop`, …) plus `cursor_version`,
 *     which Cursor sends with every hook (cursor.com/docs/agent/hooks, the
 *     common input schema).
 *   - `copilot-camel`: GitHub Copilot CLI's camelCase registrations. No event
 *     name at all; `toolName` and `toolArgs` on tool events, and camelCase
 *     `sessionId` with a numeric `timestamp` on every event (Copilot CLI hooks
 *     reference).
 *   - `claude-compatible`: the PascalCase registrations Copilot CLI (and VS
 *     Code's Local harness) run with Claude Code's field names. Copilot CLI
 *     documents `hook_event_name`, `session_id`, `timestamp` (an ISO 8601
 *     string), `cwd`, `tool_name` and `tool_input`. Told apart from Claude
 *     Code by `timestamp`, which Claude Code does not send, together with the
 *     absence of `permission_mode`, which Claude Code always sends; so a
 *     Claude Code payload is never taken for this dialect, whatever field a
 *     later Claude Code version adds.
 *
 * Imported Claude hooks. Cursor runs the hooks in the Claude Code settings
 * files by default ("Include Third-Party Plugins, Skills, and Other Configs",
 * cursor.com/docs/reference/third-party-hooks), so one call can reach us from
 * both registrations. A Claude-style payload that also carries Cursor's
 * `cursor_version` is that case: dialect `claude`, `hookSource: 'claude-import'`. Only `cursor_version` decides it, because Claude Code
 * never sends it; `conversation_id` or `generation_id` alone does not, since a
 * later Claude Code could send a field of that name, and an imported payload
 * gets Cursor's always-printed allow (`./claude.ts`). Which fields Cursor puts
 * on an imported payload is not documented; the captures settle it.
 *
 * Pure: no I/O.
 */
import type { HookDialect, HookSource } from './event';

export interface DetectedDialect {
  dialect: HookDialect;
  hookSource: HookSource;
}

const isObject = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v !== '';

/** `PreToolUse`, `SessionStart`: an upper-case ASCII letter, then letters and digits. */
const PASCAL = /^[A-Z][A-Za-z0-9]*$/;
/** `beforeShellExecution`, `preToolUse`, `stop`: a lower-case ASCII letter, then letters and digits. */
const LOWER_CAMEL = /^[a-z][A-Za-z0-9]*$/;

/**
 * The payload's dialect and hook source, or null when it matches none of the
 * four (an adapter then refuses the call). Total: never throws.
 */
export function detectDialect(payload: unknown): DetectedDialect | null {
  if (!isObject(payload)) return null;
  const event = payload.hook_event_name;
  if (typeof event === 'string') {
    if (PASCAL.test(event)) {
      if (nonEmpty(payload.cursor_version)) return { dialect: 'claude', hookSource: 'claude-import' };
      if (payload.timestamp !== undefined && payload.permission_mode === undefined) return { dialect: 'claude-compatible', hookSource: 'native' };
      return { dialect: 'claude', hookSource: 'native' };
    }
    if (LOWER_CAMEL.test(event) && nonEmpty(payload.cursor_version)) return { dialect: 'cursor', hookSource: 'native' };
    return null;
  }
  if (event !== undefined) return null;
  // Copilot CLI's camelCase payloads carry no event name.
  if (typeof payload.toolName === 'string' && 'toolArgs' in payload) return { dialect: 'copilot-camel', hookSource: 'native' };
  if (nonEmpty(payload.sessionId) && typeof payload.timestamp === 'number') return { dialect: 'copilot-camel', hookSource: 'native' };
  return null;
}
