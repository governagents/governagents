/**
 * HookAdapter v2 for Claude Code.
 *
 * Pure and cedar-free: the compiled `governagents hook` (1.4) and the server run this same code. Vendor behaviour is from the Claude Code hooks
 * reference (code.claude.com/docs/en/hooks) and tools reference
 * (code.claude.com/docs/en/tools-reference), both read 2026-10-15; the 0.4
 * captures under `test/fixtures/claude-code/<version>/` confirm or correct it.
 *
 * `toEvent(payload)` reads a `claude`-dialect payload (`./dialect.ts`) into a
 * `HookEventV2`: the event name, `tool_use_id`, `session_id`, `cwd`,
 * `permission_mode`, `transcript_path`, the tool family (`./families.ts`),
 * the exact raw input and the normalised args. A tool event (PreToolUse,
 * PermissionRequest, PostToolUse, PostToolUseFailure) without a `tool_name`,
 * or with a `tool_input` that is not an object (or a JSON string of one), is
 * malformed and gives null, which the caller refuses. A Claude-format payload
 * Cursor sent to a hook it imported (`hookSource: 'claude-import'`) is read
 * the same way, with `runtime: 'cursor'`, Cursor's `generation_id` and
 * `cursor_version`, and its tool name read as a Claude Code name or, failing
 * that, a Cursor one. For the
 * `mcp` family the event carries `mcpServer` and `mcpTool`.
 *
 * `toOutput(decision, event)` prints only the keys Claude Code documents for
 * that event (`CLAUDE_CODE_OUTPUT_KEYS`), never Govern Agents metadata, so the
 * output is never schema-invalid (which Claude Code treats as a non-blocking
 * error, dropping a deny). Per event:
 *
 *   PreToolUse    deny, and `wait` (the hook's deadline passed): the §3
 *                 recipe, byte for byte `denyRecipe('claude-code', …)`;
 *                 with `additionalContext` added (1.11, the pending-approval
 *                 line) only where the record observed a deny carrying it
 *                 still blocking (`denyContext.additionalContext`).
 *                 allow: nothing (Claude Code's own permission flow decides),
 *                 except Claude Code's exact allow when the tenant's
 *                 auto-approve applied (`decision.autoApprove`,
 *                 the `claudeCodeAutoApprove` verdict). A Cursor-imported
 *                 payload always gets that allow, because Cursor blocks a
 *                 hook with no valid answer and Cursor's allow skips no
 *                 Claude Code prompt (§3: "Cursor keeps printing its
 *                 schema-valid allow").
 *                 ask: `permissionDecision: "ask"` with the reason; for a
 *                 Cursor-imported payload a deny, because Cursor accepts but
 *                 does not enforce `ask` on preToolUse.
 *                 A deny for a frozen agent (`decision.stopAgent`) also
 *                 carries `continue: false` and the reason as `stopReason`,
 *                 which end Claude's turn. The deny stays beside them: Claude
 *                 Code documents that `continue: false` alone does not refuse
 *                 the call. Printed only when Claude Code itself ran the hook.
 *                 `updatedInput` from `decision.updatedInput` on an allow or
 *                 ask, only where the record observed the input rewrite
 *                 working (`inputRewrite.<surface>.updatedInput` is `blocks`).
 *                 `additionalContext` from `decision.additionalContext` on an
 *                 allow, with or without a `permissionDecision`, only when
 *                 Claude Code itself ran the hook (read 2026-12-22): a note
 *                 for the model that decides nothing.
 *   PermissionRequest  deny and `wait`: `decision.behavior: "deny"` with the
 *                 reason as `message`, exit 0, because Claude Code does not
 *                 honour exit 2 on this event ("use the decision object to
 *                 deny"). allow and ask print nothing, so Claude Code shows
 *                 its own dialog: This applies to PreToolUse only, and
 *                 a hook allow here would approve the dialog for the user.
 *   PostToolUse   deny and `wait`: `decision: "block"` with the reason, exit 2
 *                 (the tool already ran; Claude sees the reason). allow and
 *                 ask: nothing, or `updatedToolOutput` from
 *                 `decision.updatedOutput` where the record observed it
 *                 working for the tool's surface, and `additionalContext`
 *                 as on PreToolUse.
 *   PostToolUseFailure  deny and `wait`: `decision: "block"`, exit 2;
 *                 otherwise nothing, or `additionalContext` as on PreToolUse.
 *   UserPromptSubmit  allow: nothing, or `additionalContext` from
 *                 `decision.additionalContext`. deny, ask and `wait`:
 *                 `decision: "block"`, exit 2 (a prompt cannot wait for an
 *                 approval, and there is no prompt to ask in).
 *   SessionStart  allow and ask: nothing, or `additionalContext`. deny and
 *                 `wait`: nothing on stdout, the reason on stderr, exit 2,
 *                 which shows the reason to the user and blocks nothing.
 *   any other event  nothing on stdout, exit 0 (the reason on stderr for a
 *                 deny). Govern Agents governs none of them, and exit 2 there
 *                 changes the agent loop (on Stop it prevents stopping, on
 *                 PreCompact it blocks compaction).
 *
 * A rewrite the record does not confirm is left out, and a line on stderr
 * says so. A blank reason gets a fallback, so nothing here throws and no deny
 * goes out without a reason.
 */
import { claudeCodeAllowJson } from '../auto-approve';
import type { HookAdapterV2 } from './adapter';
import { CAPABILITIES, capabilitiesFor, denyContextWorks, rewriteSurfaceFor, rewriteWorks, type CapabilitiesFile, type CapabilityRuntime, type ResolvedCapabilities } from './capabilities';
import { withLeaseRewrite } from './lease';
import { detectDialect } from './dialect';
import type { HookDecisionV2, HookEventV2, HookPhase, HookRawInput, ToolFamily } from './event';
import { classifyImportedTool, classifyTool } from './families';
import { denyRecipe, reasonOrFallback, type HookOutput } from './output';

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

/** The Claude Code events Govern Agents governs, and their phase. Every other event is phase `other`. */
export const CLAUDE_CODE_EVENT_PHASES: Readonly<Record<string, Exclude<HookPhase, 'other'>>> = Object.freeze({
  SessionStart: 'session-start',
  UserPromptSubmit: 'prompt',
  PreToolUse: 'pre',
  PermissionRequest: 'permission-request',
  PostToolUse: 'post',
  PostToolUseFailure: 'post',
});

/** The events that carry `tool_name` and `tool_input` and must, to be read. PermissionRequest has no `tool_use_id`. */
export const CLAUDE_CODE_TOOL_EVENTS: readonly string[] = Object.freeze(['PreToolUse', 'PermissionRequest', 'PostToolUse', 'PostToolUseFailure']);

const own = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);
const isPlainObject = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v !== '';
const strOrNull = (v: unknown): string | null => (typeof v === 'string' ? v : null);

/** `tool_input` as the raw value received and a normalised copy for classification; null when it is neither an object nor a JSON string of one. */
function readToolInput(v: unknown): { raw: Record<string, unknown> | string; args: Record<string, unknown> } | null {
  if (isPlainObject(v)) return { raw: v, args: structuredClone(v) };
  if (typeof v === 'string') {
    let parsed: unknown;
    try { parsed = JSON.parse(v); } catch { return null; }
    return isPlainObject(parsed) ? { raw: v, args: parsed } : null;
  }
  return null;
}

function toEvent(input: unknown): HookEventV2 | null {
  const detected = detectDialect(input);
  if (!detected || detected.dialect !== 'claude') return null;
  const r = input as Record<string, unknown>;
  const eventName = r.hook_event_name as string;
  if (!own(CLAUDE_CODE_EVENT_PHASES, eventName) && !['Stop', 'Notification', 'PreCompact', 'PostCompact', 'SessionEnd', 'SubagentStart', 'SubagentStop', 'TeammateIdle', 'TaskCompleted', 'ConfigChange', 'WorktreeCreate', 'WorktreeRemove', 'InstructionsLoaded', 'Elicitation', 'ElicitationResult'].includes(eventName)) return null;
  const phase: HookPhase = own(CLAUDE_CODE_EVENT_PHASES, eventName) ? CLAUDE_CODE_EVENT_PHASES[eventName]! : 'other';
  const imported = detected.hookSource === 'claude-import';
  const toolEvent = CLAUDE_CODE_TOOL_EVENTS.includes(eventName);

  let toolName = '';
  let family: ToolFamily = phase === 'prompt' ? 'prompt' : 'other';
  let known = true;
  let rawInput: HookRawInput = null;
  let args: Record<string, unknown> = {};
  let mcp: { mcpServer: string; mcpTool: string } | null = null;
  if (toolEvent && !nonEmpty(r.tool_name)) return null;
  if (nonEmpty(r.tool_name)) {
    const ti = readToolInput(r.tool_input);
    if (!ti && toolEvent) return null;
    // Cursor does not document which tool names it puts on an imported hook's payload, so either runtime's are read.
    const c = imported ? classifyImportedTool(r.tool_name) : classifyTool('claude-code', r.tool_name);
    toolName = r.tool_name;
    family = c.family;
    known = c.known;
    if (c.family === 'mcp') mcp = { mcpServer: c.mcpServer, mcpTool: c.mcpTool };
    if (ti) {
      args = ti.args;
      // The shell family's raw input is the command's exact text (approval matching hashes it, 1.2.1).
      rawInput = family === 'shell' && typeof ti.args.command === 'string' ? ti.args.command : ti.raw;
    }
  } else if (eventName === 'UserPromptSubmit') {
    if (typeof r.prompt !== 'string') return null;
    rawInput = r.prompt;
    args = { prompt: r.prompt };
  } else if (eventName === 'SessionStart' && typeof r.source === 'string') {
    args = { source: r.source };
  }

  const roots = Array.isArray(r.workspace_roots) ? r.workspace_roots : [];
  const event: HookEventV2 = {
    runtime: imported ? 'cursor' : 'claude-code',
    dialect: 'claude',
    hookSource: detected.hookSource,
    eventName,
    phase,
    toolUseId: strOrNull(r.tool_use_id),
    generationId: imported ? strOrNull(r.generation_id) : null,
    sessionId: nonEmpty(r.session_id) ? r.session_id : imported && nonEmpty(r.conversation_id) ? r.conversation_id : 'unknown-session',
    cwd: typeof r.cwd === 'string' ? r.cwd : imported && typeof roots[0] === 'string' ? roots[0] : '',
    permissionMode: strOrNull(r.permission_mode),
    transcriptPath: strOrNull(r.transcript_path),
    runtimeVersion: imported ? strOrNull(r.cursor_version) : null,
    family,
    toolName,
    known,
    rawInput,
    args,
    ...(mcp ?? {}),
  };
  if (eventName === 'PostToolUse' && own(r, 'tool_response')) event.response = r.tool_response;
  if (eventName === 'PostToolUseFailure') {
    const failure: Record<string, unknown> = {};
    if (own(r, 'error')) failure.error = r.error;
    if (typeof r.is_interrupt === 'boolean') failure.is_interrupt = r.is_interrupt;
    event.response = failure;
  }
  return event;
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

/** One documented output field: its type, and for an object the keys it may hold. */
export type OutputRule =
  | { type: 'string'; nonEmpty?: boolean }
  | { type: 'boolean' }
  | { type: 'enum'; values: readonly string[] }
  | { type: 'object'; keys?: Readonly<Record<string, OutputRule>>; required?: readonly string[] }
  | { type: 'any' };

export interface EventOutputKeys {
  /** Top-level keys besides `hookSpecificOutput`. */
  top: Readonly<Record<string, OutputRule>>;
  /** `hookSpecificOutput`'s keys (always with `hookEventName`), or null when the adapter prints none for this event. */
  specific: Readonly<Record<string, OutputRule>> | null;
}

const reasonRule: OutputRule = { type: 'string', nonEmpty: true };
const contextRule: OutputRule = { type: 'string', nonEmpty: true };
const eventNameRule = (name: string): OutputRule => ({ type: 'enum', values: [name] });

/**
 * The keys this adapter may print, per event: a subset of what the Claude
 * Code hooks reference documents for each event (read 2026-10-15; `continue`
 * and `stopReason` read again 2026-12-20). Of the common fields only
 * `continue: false` with its `stopReason` is printed, on PreToolUse and
 * UserPromptSubmit, for a frozen agent (`decision.stopAgent`); `continue: true`,
 * `suppressOutput`, `systemMessage` and the documented keys Govern Agents has no use for (`defer`, `sessionTitle`,
 * `watchPaths`, `updatedPermissions`, …) are left out on purpose, so a test
 * that validates against this set also proves nothing else is printed. An
 * event that is not listed gets no stdout at all. `capabilities.json` records
 * no per-event output schema, so this lives here; the record gates only the
 * rewrite fields (`./capabilities.ts`).
 */
export const CLAUDE_CODE_OUTPUT_KEYS: Readonly<Record<string, EventOutputKeys>> = Object.freeze({
  PreToolUse: {
    top: { continue: { type: 'boolean' }, stopReason: reasonRule },
    specific: { hookEventName: eventNameRule('PreToolUse'), permissionDecision: { type: 'enum', values: ['allow', 'deny', 'ask'] }, permissionDecisionReason: reasonRule, updatedInput: { type: 'object' }, additionalContext: contextRule },
  },
  PermissionRequest: {
    top: {},
    specific: { hookEventName: eventNameRule('PermissionRequest'), decision: { type: 'object', keys: { behavior: { type: 'enum', values: ['deny'] }, message: reasonRule }, required: ['behavior', 'message'] } },
  },
  PostToolUse: {
    top: { decision: { type: 'enum', values: ['block'] }, reason: reasonRule },
    specific: { hookEventName: eventNameRule('PostToolUse'), updatedToolOutput: { type: 'any' }, additionalContext: contextRule },
  },
  PostToolUseFailure: {
    top: { decision: { type: 'enum', values: ['block'] }, reason: reasonRule },
    specific: { hookEventName: eventNameRule('PostToolUseFailure'), additionalContext: contextRule },
  },
  UserPromptSubmit: {
    top: { continue: { type: 'boolean' }, stopReason: reasonRule, decision: { type: 'enum', values: ['block'] }, reason: reasonRule },
    specific: { hookEventName: eventNameRule('UserPromptSubmit'), additionalContext: contextRule },
  },
  SessionStart: {
    top: {},
    specific: { hookEventName: eventNameRule('SessionStart'), additionalContext: contextRule },
  },
});

/** What is wrong with one output value against its rule; empty when it is valid. Shared with the Cursor adapter's check (`./cursor.ts`). */
export function outputRuleProblems(value: unknown, rule: OutputRule, at: string): string[] {
  return ruleProblems(value, rule, at);
}

function ruleProblems(value: unknown, rule: OutputRule, at: string): string[] {
  switch (rule.type) {
    case 'any':
      return value === undefined ? [`${at} is undefined`] : [];
    case 'boolean':
      return typeof value === 'boolean' ? [] : [`${at} must be a boolean`];
    case 'string':
      if (typeof value !== 'string') return [`${at} must be a string`];
      return rule.nonEmpty && value.trim() === '' ? [`${at} must not be empty`] : [];
    case 'enum':
      return typeof value === 'string' && rule.values.includes(value) ? [] : [`${at} must be one of ${rule.values.join(', ')}`];
    case 'object': {
      if (!isPlainObject(value)) return [`${at} must be an object`];
      if (!rule.keys) return [];
      const out: string[] = [];
      for (const k of Object.keys(value)) {
        if (!own(rule.keys, k)) out.push(`${at}.${k} is not a key this adapter prints`);
        else out.push(...ruleProblems(value[k], rule.keys[k]!, `${at}.${k}`));
      }
      for (const k of rule.required ?? []) if (!own(value, k)) out.push(`${at}.${k} is required`);
      return out;
    }
  }
}

/**
 * What is wrong with an output for an event, against `CLAUDE_CODE_OUTPUT_KEYS`:
 * stdout is empty or exactly one JSON object; every key is one this adapter
 * prints for the event, with the documented type; `hookEventName` names the
 * event; a block or a `permissionDecision` carries a reason. Empty when the
 * output is valid.
 */
export function claudeCodeOutputProblems(eventName: string, stdout: string): string[] {
  if (stdout === '') return [];
  let parsed: unknown;
  try { parsed = JSON.parse(stdout); } catch { return ['stdout is not JSON']; }
  if (JSON.stringify(parsed) !== stdout) return ['stdout is not exactly one compact JSON object'];
  if (!isPlainObject(parsed)) return ['stdout must be a JSON object'];
  const schema = own(CLAUDE_CODE_OUTPUT_KEYS, eventName) ? CLAUDE_CODE_OUTPUT_KEYS[eventName]! : null;
  if (!schema) return [`this adapter prints nothing for ${eventName}`];
  const out: string[] = [];
  for (const [k, v] of Object.entries(parsed)) {
    if (k === 'hookSpecificOutput' && schema.specific) out.push(...ruleProblems(v, { type: 'object', keys: schema.specific, required: ['hookEventName'] }, 'hookSpecificOutput'));
    else if (own(schema.top, k)) out.push(...ruleProblems(v, schema.top[k]!, k));
    else out.push(`${k} is not a key this adapter prints for ${eventName}`);
  }
  if (own(parsed, 'decision') && !own(parsed, 'reason')) out.push('a block needs a reason');
  if (own(parsed, 'continue') && (parsed.continue !== false || !own(parsed, 'stopReason'))) out.push('continue is only printed as false, with a stopReason');
  if (own(parsed, 'stopReason') && !own(parsed, 'continue')) out.push('a stopReason needs continue: false');
  const hso = parsed.hookSpecificOutput;
  if (isPlainObject(hso) && own(hso, 'permissionDecision') && !own(hso, 'permissionDecisionReason')) out.push('a permissionDecision needs a reason');
  return out;
}

const DENY_FALLBACK = 'Govern Agents: denied';
const ASK_FALLBACK = 'Govern Agents: approval required';
const INPUT_REWRITE_DROPPED = 'Govern Agents: the tool-input rewrite is not verified for this Claude Code version, so it was not applied';
const OUTPUT_REWRITE_DROPPED = 'Govern Agents: the tool-output rewrite is not verified for this Claude Code version, so it was not applied';

const print = (json: unknown, stderr: string, exitCode: 0 | 2): HookOutput => ({ stdout: json === undefined ? '' : JSON.stringify(json), stderr, exitCode });
const nothing = (stderr = ''): HookOutput => ({ stdout: '', stderr, exitCode: 0 });

/** A frozen agent's deny ends the turn where Claude Code itself ran the hook; a hook another tool imported gets the plain deny. */
const endsTurn = (d: HookDecisionV2, event: HookEventV2): boolean => d.stopAgent === true && event.dialect === 'claude' && event.runtime === 'claude-code' && event.hookSource !== 'claude-import';

/** The note for the model on an allow, printed only when Claude Code itself ran the hook: Cursor documents no such key for a hook it imported. */
const noteFor = (d: HookDecisionV2, event: HookEventV2): { additionalContext?: string } =>
  event.runtime === 'claude-code' && event.hookSource !== 'claude-import' && d.outcome === 'allow' && typeof d.additionalContext === 'string' && d.additionalContext.trim() !== '' ? { additionalContext: d.additionalContext } : {};

/** The deny for an event (see the table above). Without an event, or for an event in another dialect, it is the PreToolUse recipe. */
function denyFor(event: HookEventV2 | undefined, why: string): HookOutput {
  if (!event || event.dialect !== 'claude' || event.eventName === 'PreToolUse') return denyRecipe('claude-code', why);
  switch (event.eventName) {
    case 'PermissionRequest':
      return print({ hookSpecificOutput: { hookEventName: 'PermissionRequest', decision: { behavior: 'deny', message: why } } }, why, 0);
    case 'PostToolUse':
    case 'PostToolUseFailure':
    case 'UserPromptSubmit':
      return print({ decision: 'block', reason: why }, why, 2);
    case 'SessionStart':
      return print(undefined, why, 2);
    default:
      return nothing(why);
  }
}

export interface ClaudeCodeAdapterOptions {
  /** The capabilities record to read rewrites from; the committed `capabilities.json` by default. Tests pass their own. */
  capabilities?: CapabilitiesFile;
}

/** The Claude Code v2 adapter, reading rewrites from `opts.capabilities`. `claudeCodeHooksV2` is the one with the committed record. */
export function createClaudeCodeHooksV2(opts: ClaudeCodeAdapterOptions = {}): HookAdapterV2 {
  const record = opts.capabilities ?? CAPABILITIES;
  /** The record for the runtime that ran the hook: Claude Code (its payload carries no version, so the newest recorded one), or Cursor at its `cursor_version` for an imported hook. */
  const capsFor = (event: HookEventV2): ResolvedCapabilities | undefined => capabilitiesFor(event.runtime as CapabilityRuntime, event.runtimeVersion ?? undefined, record);

  /** `decision.updatedInput` when the record confirms Claude Code's `updatedInput` on the tool's surface; `dropped` when it was asked for and is not confirmed. */
  const inputRewrite = (d: HookDecisionV2, event: HookEventV2): { value?: Record<string, unknown>; dropped: boolean } => {
    if (!isPlainObject(d.updatedInput)) return { dropped: false };
    return rewriteWorks(capsFor(event), 'input', rewriteSurfaceFor(event.family), 'updatedInput') ? { value: d.updatedInput, dropped: false } : { dropped: true };
  };

  /**
   * 1.11: a PreToolUse deny also carries `decision.additionalContext` (the
   * pending-approval line) only where the record observed such a deny still
   * blocking (`denyContext.additionalContext` is `blocks`). Otherwise the
   * plain §3 recipe, byte for byte: the reason carries the same text.
   */
  const preToolUseDeny = (d: HookDecisionV2, event: HookEventV2): HookOutput => {
    const why = reasonOrFallback(d.reason, DENY_FALLBACK);
    const plain = denyFor(event, why);
    const context = typeof d.additionalContext === 'string' && d.additionalContext.trim() !== '' ? d.additionalContext : null;
    const stop = endsTurn(d, event) ? { continue: false, stopReason: why } : null;
    const withContext = context !== null && event.dialect === 'claude' && event.eventName === 'PreToolUse' && denyContextWorks(capsFor(event), 'additionalContext');
    if (!withContext && !stop) return plain;
    return print({ ...stop, hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: why, ...(withContext ? { additionalContext: context } : {}) } }, why, 2);
  };

  const preToolUse = (d: HookDecisionV2, event: HookEventV2): HookOutput => {
    if (d.outcome === 'deny' || d.outcome === 'wait') return preToolUseDeny(d, event);
    // Cursor maps an imported PreToolUse to its preToolUse, where "ask" is "accepted by the schema but not enforced"
    // (cursor.com/docs/agent/hooks): an ask there would let a gated call run, so it is a deny.
    if (d.outcome === 'ask' && event.hookSource === 'claude-import') return denyFor(event, reasonOrFallback(d.reason, ASK_FALLBACK));
    const rewrite = inputRewrite(d, event);
    const note = rewrite.dropped ? INPUT_REWRITE_DROPPED : '';
    const extra = { ...(rewrite.value ? { updatedInput: rewrite.value } : {}), ...noteFor(d, event) };
    if (d.outcome === 'ask') {
      return print({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: reasonOrFallback(d.reason, ASK_FALLBACK), ...extra } }, note, 0);
    }
    const printAllow = event.hookSource === 'claude-import' || (event.runtime === 'claude-code' && d.autoApprove === true);
    if (printAllow) return print({ hookSpecificOutput: { ...claudeCodeAllowJson(d.reason).hookSpecificOutput, ...extra } }, note, 0);
    // No permissionDecision: Claude Code's own permission flow still decides, and the model reads the note.
    if (Object.keys(extra).length) return print({ hookSpecificOutput: { hookEventName: 'PreToolUse', ...extra } }, note, 0);
    return nothing(note);
  };

  const postToolUse = (d: HookDecisionV2, event: HookEventV2): HookOutput => {
    if (d.outcome === 'deny' || d.outcome === 'wait') return denyFor(event, reasonOrFallback(d.reason, DENY_FALLBACK));
    const rewrite = d.updatedOutput !== undefined && rewriteWorks(capsFor(event), 'output', rewriteSurfaceFor(event.family), 'updatedToolOutput');
    const stderr = d.updatedOutput !== undefined && !rewrite ? OUTPUT_REWRITE_DROPPED : '';
    const extra = { ...(rewrite ? { updatedToolOutput: d.updatedOutput } : {}), ...noteFor(d, event) };
    return Object.keys(extra).length ? print({ hookSpecificOutput: { hookEventName: 'PostToolUse', ...extra } }, stderr, 0) : nothing(stderr);
  };

  const withContext = (eventName: 'SessionStart' | 'UserPromptSubmit', d: HookDecisionV2): HookOutput =>
    typeof d.additionalContext === 'string' && d.additionalContext.trim() !== '' ? print({ hookSpecificOutput: { hookEventName: eventName, additionalContext: d.additionalContext } }, '', 0) : nothing();

  return {
    toEvent,
    toOutput(d, event) {
      if (event) d = withLeaseRewrite(d, event);
      if (!event || event.dialect !== 'claude') return d.outcome === 'allow' || d.outcome === 'ask' ? nothing() : denyFor(undefined, reasonOrFallback(d.reason, DENY_FALLBACK));
      const deny = () => denyFor(event, reasonOrFallback(d.reason, DENY_FALLBACK));
      switch (event.eventName) {
        case 'PreToolUse':
          return preToolUse(d, event);
        case 'PermissionRequest':
          return d.outcome === 'deny' || d.outcome === 'wait' ? deny() : nothing();
        case 'PostToolUse':
          return postToolUse(d, event);
        case 'PostToolUseFailure': {
          if (d.outcome === 'deny' || d.outcome === 'wait') return deny();
          const note = noteFor(d, event);
          return note.additionalContext ? print({ hookSpecificOutput: { hookEventName: 'PostToolUseFailure', ...note } }, '', 0) : nothing();
        }
        case 'UserPromptSubmit':
          if (d.outcome === 'allow') return withContext('UserPromptSubmit', d);
          if (endsTurn(d, event)) {
            const why = reasonOrFallback(d.reason, DENY_FALLBACK);
            return print({ continue: false, stopReason: why, decision: 'block', reason: why }, why, 2);
          }
          return deny();
        case 'SessionStart':
          return d.outcome === 'allow' || d.outcome === 'ask' ? withContext('SessionStart', d) : deny();
        default:
          return d.outcome === 'deny' || d.outcome === 'wait' ? deny() : nothing();
      }
    },
    refusal(reason, event) {
      return denyFor(event, reasonOrFallback(reason, DENY_FALLBACK));
    },
  };
}

/** The Claude Code v2 adapter on the committed capabilities record. */
export const claudeCodeHooksV2: HookAdapterV2 = createClaudeCodeHooksV2();
