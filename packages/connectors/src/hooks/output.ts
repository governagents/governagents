/**
 * Hook output every runtime honours:
 *
 *   - write the reason to stderr;
 *   - write the runtime's exact deny JSON to stdout, with no extra keys and a
 *     non-empty reason;
 *   - exit 2.
 *
 * Exit 2 is what blocks a PreToolUse call on Claude Code (it feeds stderr back
 * to the model); the JSON is what blocks on runtimes that read stdout. Doing
 * both is what makes one deny hold everywhere. The event-aware forms (a
 * Claude Code PermissionRequest, PostToolUse or UserPromptSubmit deny) are
 * built by the runtime's adapter (`./claude.ts`) from the same pieces; this
 * file holds the PreToolUse-level recipe the hook prints when it has no event
 * to go on, and the Copilot `modifiedArgs` builder.
 *
 * The §3 rule "for an allow on Codex, print nothing" is the Codex adapter's
 * (`./codex.ts`).
 *
 * Pure: no I/O, no database, no network, and nothing outside this directory
 * (`pnpm lint:oss`, `scripts/lint-hook-imports.mjs`).
 */

/** What a hook prints: stdout (the runtime's JSON, or nothing), stderr (one reason line without its newline, or nothing) and the exit code. */
export interface HookOutput {
  stdout: string;
  stderr: string;
  exitCode: 0 | 2;
}

/**
 * The runtimes that have a HookAdapter v2 whose output
 * contract `runHookConformance` (`../conformance.ts`) has proven. This is the
 * one list both ends accept: the server's route (`HOOK_RUNTIMES` in
 * `@governagents/mcp-gateway` is this list) and the binary (`governagents hook
 * <runtime>` accepts `DENY_RUNTIMES`, this same list; any other runtime is
 * denied). A runtime whose output
 * contract is unproven is never accepted: a stub output would fail open on
 * Codex, which rejects unknown keys. `test/hook-conformance.test.ts` fails
 * when a runtime here has no adapter that passes.
 */
export const HOOK_ADAPTER_RUNTIMES = ['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode', 'copilot-cloud-agent'] as const;
export type HookAdapterRuntime = (typeof HOOK_ADAPTER_RUNTIMES)[number];

/** The runtimes whose deny JSON exists: the adapted runtimes, the same list (`HOOK_ADAPTER_RUNTIMES`). */
export const DENY_RUNTIMES = HOOK_ADAPTER_RUNTIMES;
export type DenyRuntime = HookAdapterRuntime;

export function isDenyRuntime(value: unknown): value is DenyRuntime {
  return typeof value === 'string' && (DENY_RUNTIMES as readonly string[]).includes(value);
}

export type ClaudeCodeDenyJson = {
  hookSpecificOutput: { hookEventName: 'PreToolUse'; permissionDecision: 'deny'; permissionDecisionReason: string };
};

/** Cursor's documented permission-hook output, snake_case (cursor.com/docs/agent/hooks): only these three keys. */
export type CursorDenyJson = { permission: 'deny'; user_message: string; agent_message: string };

/**
 * Codex's preferred PreToolUse deny (learn.chatgpt.com/docs/hooks, read 2026-10-16): `hookSpecificOutput` with
 * `hookEventName: "PreToolUse"`, `permissionDecision: "deny"` and `permissionDecisionReason`, the same keys and
 * bytes as Claude Code's. Codex rejects unknown keys, so nothing else is ever added.
 */
export type CodexDenyJson = ClaudeCodeDenyJson;

/**
 * Copilot CLI's preToolUse deny (docs.github.com/en/copilot/reference/hooks-reference, read 2026-10-16): the flat
 * `permissionDecision: "deny"` with `permissionDecisionReason` (required for a deny), the same object for the camelCase
 * and the PascalCase events; GitHub documents no `hookSpecificOutput`. Only these two keys.
 */
export type CopilotCliDenyJson = { permissionDecision: 'deny'; permissionDecisionReason: string };

/**
 * The Copilot cloud agent's preToolUse deny: the same flat object as Copilot CLI's. The hooks reference documents
 * one output format for both surfaces ("The format is selected by event-name casing, not by surface"; read 2026-10-16).
 */
export type CopilotCloudAgentDenyJson = CopilotCliDenyJson;

/**
 * VS Code agent mode's PreToolUse deny, in the Local harness's format (code.visualstudio.com/docs/agents/reference/
 * hooks-reference, read 2026-10-17): `hookSpecificOutput` with `hookEventName: "PreToolUse"`, `permissionDecision:
 * "deny"` and `permissionDecisionReason`, the same keys and bytes as Claude Code's. VS Code's Agent Host runs Copilot's
 * hooks and gets Copilot CLI's flat deny instead (`../hooks/copilot.ts` picks it per event); this is the deny without
 * an event.
 */
export type CopilotVscodeDenyJson = ClaudeCodeDenyJson;

export type DenyJson = ClaudeCodeDenyJson | CursorDenyJson | CodexDenyJson | CopilotCliDenyJson | CopilotVscodeDenyJson | CopilotCloudAgentDenyJson;

export interface DenyRecipe extends HookOutput {
  /** `JSON.stringify` of the runtime's deny JSON, nothing else: no newline, no second object. */
  stdout: string;
  /** The reason, without the newline the writer adds. */
  stderr: string;
  exitCode: 2;
}

/** The reason a total builder uses when it is given a blank one: a deny never goes out without a reason, and never crashes the hook. */
export const DEFAULT_FALLBACK_DENY_REASON = 'Govern Agents: denied';

function requireReason(reason: string): string {
  if (typeof reason !== 'string' || reason.trim() === '') throw new Error('deny recipe: the reason must be a non-empty string');
  return reason;
}

/** `reason` when it is a non-empty string, else the fallback (which falls back to the default when it is blank too). */
export function reasonOrFallback(reason: unknown, fallback: string = DEFAULT_FALLBACK_DENY_REASON): string {
  if (typeof reason === 'string' && reason.trim() !== '') return reason;
  return typeof fallback === 'string' && fallback.trim() !== '' ? fallback : DEFAULT_FALLBACK_DENY_REASON;
}

/**
 * The runtime's exact deny object: only the runtime's own keys, and a
 * non-empty reason. Strict: throws on an empty reason or an unknown runtime,
 * so a server-side caller cannot send a deny without one.
 */
export function denyJson(runtime: 'claude-code', reason: string): ClaudeCodeDenyJson;
export function denyJson(runtime: 'cursor', reason: string): CursorDenyJson;
export function denyJson(runtime: 'codex', reason: string): CodexDenyJson;
export function denyJson(runtime: 'copilot-cli', reason: string): CopilotCliDenyJson;
export function denyJson(runtime: 'copilot-cloud-agent', reason: string): CopilotCloudAgentDenyJson;
export function denyJson(runtime: 'copilot-vscode', reason: string): CopilotVscodeDenyJson;
export function denyJson(runtime: DenyRuntime, reason: string): DenyJson;
export function denyJson(runtime: DenyRuntime, reason: string): DenyJson {
  const why = requireReason(reason);
  switch (runtime) {
    case 'claude-code':
    case 'codex':
    case 'copilot-vscode':
      return { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: why } };
    case 'cursor':
      return { permission: 'deny', user_message: why, agent_message: why };
    case 'copilot-cli':
    case 'copilot-cloud-agent':
      return { permissionDecision: 'deny', permissionDecisionReason: why };
    default:
      throw new Error(`deny recipe: unknown runtime ${String(runtime)}`);
  }
}

/** The whole §3 recipe: the deny JSON on stdout, the reason on stderr, exit 2. Strict, like `denyJson`. */
export function denyRecipe(runtime: DenyRuntime, reason: string): DenyRecipe {
  return { stdout: JSON.stringify(denyJson(runtime, reason)), stderr: reason, exitCode: 2 };
}

/**
 * The deny object for the hook's own refusals. Total: a blank reason gets the
 * fallback, and a runtime this build has no deny shape for (or none at all)
 * gets Claude Code's form, because exit 2 is the part every runtime honours.
 */
export function safeDenyJson(runtime: string | null, reason: unknown, fallback?: string): DenyJson {
  const why = reasonOrFallback(reason, fallback);
  return denyJson(isDenyRuntime(runtime) ? runtime : 'claude-code', why);
}

/** The §3 recipe for the hook's own refusals. Total, like `safeDenyJson`: it never throws and never prints an empty reason. */
export function safeDenyRecipe(runtime: string | null, reason: unknown, fallback?: string): DenyRecipe {
  const why = reasonOrFallback(reason, fallback);
  return { stdout: JSON.stringify(safeDenyJson(runtime, why)), stderr: why, exitCode: 2 };
}

// ---------------------------------------------------------------------------
// GitHub Copilot: `modifiedArgs`
// ---------------------------------------------------------------------------

/**
 * Copilot CLI's camelCase `preToolUse` output (GitHub's Copilot CLI hooks
 * reference, docs.github.com/en/copilot/reference/copilot-cli-reference/cli-hooks-reference,
 * read 2026-10-15): `permissionDecision` (`allow`, `deny` or `ask`),
 * `permissionDecisionReason` (required for a deny) and `modifiedArgs` (an
 * object that replaces the tool's arguments). Only these keys. 
 */
export type CopilotPermissionDecision = 'allow' | 'deny' | 'ask';
export interface CopilotPreToolUseJson {
  permissionDecision?: CopilotPermissionDecision;
  permissionDecisionReason?: string;
  modifiedArgs?: Record<string, unknown>;
}

const isPlainObject = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;

/**
 * Builds Copilot's `preToolUse` output. A deny always carries a non-empty
 * reason (the fallback when blank); `modifiedArgs` is included only when it
 * is a plain object, and is copied so a later change to the caller's object
 * cannot alter what is printed. With neither a decision nor arguments it
 * returns `{}` (Copilot's default behaviour).
 */
export function copilotPreToolUseJson(input: { permissionDecision?: CopilotPermissionDecision; reason?: string; modifiedArgs?: unknown }): CopilotPreToolUseJson {
  const out: CopilotPreToolUseJson = {};
  const decision = input.permissionDecision;
  if (decision === 'allow' || decision === 'deny' || decision === 'ask') {
    out.permissionDecision = decision;
    if (decision === 'deny') out.permissionDecisionReason = reasonOrFallback(input.reason);
    else if (typeof input.reason === 'string' && input.reason.trim() !== '') out.permissionDecisionReason = input.reason;
  }
  if (isPlainObject(input.modifiedArgs)) out.modifiedArgs = JSON.parse(JSON.stringify(input.modifiedArgs)) as Record<string, unknown>;
  return out;
}
