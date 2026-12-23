/**
 * HookAdapter v2 for OpenAI Codex (Hooks, Output Codex accepts, Never `ask`, Tool coverage).
 *
 * Pure and cedar-free: the compiled `governagents hook codex` and the server
 * (`POST /t/{slug}/hooks/codex`) run this same code. Vendor behaviour comes
 * only from the Codex hooks page (learn.chatgpt.com/docs/hooks, which
 * developers.openai.com/codex/hooks redirects to, read 2026-10-16). No Codex
 * payload has been captured yet (`capabilities.json` `payloads` is empty for
 * 0.162.1), so the conformance fixtures are the documented payloads with fake
 * values (`test/codex-documented-payloads.ts`); the first capture under
 * `test/fixtures/codex/<version>/` confirms or corrects every field read here.
 *
 * `toEvent(payload)`: Codex sends Claude Code's field names (a PascalCase
 * `hook_event_name`, snake_case fields, `permission_mode`), so the payload is
 * read in the `claude` dialect, with `runtime: 'codex'`. The common fields are
 * `session_id`, `transcript_path`, `cwd`, `hook_event_name`, `model`, `turn_id`
 * and `permission_mode`; `model` and `turn_id` are not read (and not sent,
 * `./wire.ts`). Per event:
 *
 *   PreToolUse    `tool_name`, `tool_use_id` and `tool_input` (for `Bash` and
 *                 `apply_patch` the `command` field; for MCP and other local
 *                 function tools the arguments). A tool event without
 *                 `tool_name`, or whose `tool_input` is not an object (or a
 *                 JSON string of one), is malformed: null, which the caller
 *                 refuses.
 *   PermissionRequest  `tool_name` and `tool_input`, with no `tool_use_id`.
 *                 `tool_input.description` is Codex's approval reason, not an
 *                 argument, on the shell and file families: it is dropped there,
 *                 so the request hash is the PreToolUse's (the server pairs the
 *                 two by it, `governHookEvent`). On MCP and other tools a
 *                 `description` may be a real argument and is kept.
 *   PostToolUse   as PreToolUse, plus `tool_response` as the event's response.
 *   UserPromptSubmit  `prompt` (the prompt family). The installer does not
 *                 register it; when it is
 *                 registered, a prompt is governed like Claude Code's.
 *   any other event  no tool, phase `other` (SessionStart included: the
 *                 binary's SessionStart text is a Claude Code output and is not
 *                 printed on Codex).
 * Tool families (`./families.ts`): `Bash` and `exec_command` are `shell`;
 * `apply_patch` (and the `Edit`/`Write` matcher aliases) `file.write`, or
 * `file.delete` when every file the patch names is deleted; `mcp__*` `mcp`
 * with server and tool; `Agent` and `spawn_agent` `agent`; `update_plan`
 * `other` with `known: true`; anything else `other` with `known: false`, which
 * the server denies (`unknown-tool`).
 *
 * Shell input. The raw input is the command exactly as received: the string,
 * or the argv array if Codex sends one (the hooks page names `command` without
 * its type), which the 1.2 request hash reads; the classifier reads an argv
 * through the argv handling. A call that opens a terminal or stdin session
 * (an `exec_command` whose later `write_stdin` runs no hook) gets
 * `interactiveSession: true` in its args, and the classifier raises
 * `shell.interactive`. Which `tool_input` fields mark such a session is read
 * from `capabilities.json` (`interactiveSession`, per Codex version); the hooks
 * page documents none, so none is listed yet and only the command itself can
 * raise it (a bare `bash` is `shell.interactive` already).
 *
 * `toOutput(decision, event)`, the §3 recipe exactly ("Codex rejects
 * any unknown key in hook output, ignores stdout on a non-zero exit, and blocks
 * on exit 2 only when stderr is not empty"):
 *
 *   PreToolUse    deny, `wait` (the hook's deadline passed) and ask: the
 *                 recipe, byte for byte `denyRecipe('codex', …)`: the reason on
 *                 stderr, Codex's preferred deny on stdout
 *                 (`hookSpecificOutput.permissionDecision: "deny"` with
 *                 `permissionDecisionReason`), exit 2. Never `ask`: Codex parses
 *                 it but does not support it, and the call would run. A gated
 *                 call is held and waited on by the binary (1.4), then denied
 *                 with the approval id and the pending-approval line in the
 *                 reason (1.11), because Codex has no other field for it.
 *                 allow: nothing, exit 0 (a bare allow is invalid output), except
 *                 an input rewrite where `capabilities.json`
 *                 records `inputRewrite.<surface>.updatedInput` as `blocks`:
 *                 then only `permissionDecision: "allow"` with `updatedInput`;
 *                 or `decision.additionalContext` alone, a note for the model
 *                 that decides nothing.
 *   PermissionRequest  deny, `wait` and ask: `decision.behavior: "deny"` with
 *                 the reason as `message`, exit 0 (the hooks page documents the
 *                 decision object for this event, not exit 2), the reason on
 *                 stderr. allow: nothing, so Codex's own permission flow goes on;
 *                 Govern Agents never grants an escalation for Codex.
 *   PostToolUse   deny, `wait` and ask: `decision: "block"` with the reason,
 *                 exit 2 (the tool already ran; Codex replaces its result with
 *                 the reason). allow: nothing, or `updatedMCPToolOutput` (MCP
 *                 tools only) where the record observes it working; the hooks page
 *                 says it is parsed but not supported yet, so today nothing.
 *   UserPromptSubmit  allow: nothing (plain stdout would become model
 *                 context). deny, `wait` and ask: `decision: "block"` with the
 *                 reason, exit 2.
 *   any other event  nothing on stdout, exit 0 (the reason on stderr for a
 *                 deny): Govern Agents governs none of them, and exit 2 there
 *                 changes the agent loop (Stop, SubagentStop).
 * A blank reason gets a fallback, so nothing here throws and no deny goes out
 * without a reason. Imports only this directory and the cedar-free
 * `@governagents/policy/commands` subpath (`scripts/lint-hook-imports.mjs`).
 */
import { patchTargetsFromText } from '@governagents/policy/commands';
import type { HookAdapterV2 } from './adapter';
import { withLeaseRewrite } from './lease';
import { CAPABILITIES, capabilitiesFor, rewriteSurfaceFor, rewriteWorks, type CapabilitiesFile, type ResolvedCapabilities } from './capabilities';
import { outputRuleProblems, type EventOutputKeys, type OutputRule } from './claude';
import { detectDialect } from './dialect';
import type { HookDecisionV2, HookEventV2, HookPhase, HookRawInput, ToolFamily } from './event';
import { classifyTool } from './families';
import { denyRecipe, reasonOrFallback, type HookOutput } from './output';

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

/** The Codex events Govern Agents governs, and their phase. Every other event is phase `other`. */
export const CODEX_EVENT_PHASES: Readonly<Record<string, Exclude<HookPhase, 'other' | 'session-start'>>> = Object.freeze({
  UserPromptSubmit: 'prompt',
  PreToolUse: 'pre',
  PermissionRequest: 'permission-request',
  PostToolUse: 'post',
});

/** The events that carry `tool_name` and `tool_input` and must, to be read. PermissionRequest has no `tool_use_id`. */
export const CODEX_TOOL_EVENTS: readonly string[] = Object.freeze(['PreToolUse', 'PermissionRequest', 'PostToolUse']);

/**
 * True for a Codex PermissionRequest: the server evaluates it as a dry run paired with the
 * PreToolUse decision of the same call (same principal, session and request hash), and the binary
 * sends it with the same execution context and local verdicts as that PreToolUse, so the request
 * hash is the same.
 */
export function isPairedPermissionRequest(event: Pick<HookEventV2, 'runtime' | 'phase'>): boolean {
  return event.runtime === 'codex' && event.phase === 'permission-request';
}

const own = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);
const isPlainObject = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v !== '';
const strOrNull = (v: unknown): string | null => (typeof v === 'string' ? v : null);
const isArgv = (v: unknown): v is string[] => Array.isArray(v) && v.length > 0 && v.every((s) => typeof s === 'string');

/** `tool_input` as the raw value received and a normalised copy; null when it is neither an object nor a JSON string of one. */
function readToolInput(v: unknown): { raw: Record<string, unknown> | string; args: Record<string, unknown> } | null {
  if (isPlainObject(v)) return { raw: v, args: structuredClone(v) };
  if (typeof v === 'string') {
    let parsed: unknown;
    try { parsed = JSON.parse(v); } catch { return null; }
    return isPlainObject(parsed) ? { raw: v, args: parsed } : null;
  }
  return null;
}

/**
 * The `tool_input` fields `capabilities.json` lists as marking a terminal or stdin session, for every recorded
 * Codex version. Empty until the vendor documents one or a capture shows one. The wire allowlist keeps
 * these fields of a shell input (`./wire.ts`), so the server reads the same session the hook read.
 */
export function codexSessionFields(record: CapabilitiesFile = CAPABILITIES): Array<{ field: string; equals: boolean | string | number }> {
  const out: Array<{ field: string; equals: boolean | string | number }> = [];
  for (const v of Object.values(record.runtimes.codex?.versions ?? {})) for (const f of v.interactiveSession?.fields ?? []) out.push(f);
  return out;
}

/** True when the shell input opens a session by the fields recorded for the newest recorded Codex version (the payload carries no version). */
function opensSession(input: Record<string, unknown>, caps: ResolvedCapabilities | undefined): boolean {
  for (const f of caps?.interactiveSession?.fields ?? []) if (own(input, f.field) && input[f.field] === f.equals) return true;
  return false;
}

/** Every file the patch names is deleted: a delete, else a write (an unreadable patch stays a write, and the classifier makes it opaque). */
function patchFamily(input: Record<string, unknown>): 'file.write' | 'file.delete' {
  const text = typeof input.command === 'string' ? input.command : null;
  if (!text) return 'file.write';
  const t = patchTargetsFromText(text);
  return t.ok && t.targets.length > 0 && t.targets.every((x) => x.access === 'delete') ? 'file.delete' : 'file.write';
}

function createToEvent(record: CapabilitiesFile): (input: unknown) => HookEventV2 | null {
  return (input) => {
    const detected = detectDialect(input);
    // Codex sends Claude Code's field names; a payload with Cursor's `cursor_version` is not one of its.
    if (!detected || detected.hookSource !== 'native' || (detected.dialect !== 'claude' && detected.dialect !== 'claude-compatible')) return null;
    const r = input as Record<string, unknown>;
    const eventName = r.hook_event_name as string;
    if (!own(CODEX_EVENT_PHASES, eventName) && !['SessionStart', 'Stop'].includes(eventName)) return null;
    const phase: HookPhase = own(CODEX_EVENT_PHASES, eventName) ? CODEX_EVENT_PHASES[eventName]! : 'other';
    const toolEvent = CODEX_TOOL_EVENTS.includes(eventName);

    let toolName = '';
    let family: ToolFamily = phase === 'prompt' ? 'prompt' : 'other';
    let known = true;
    let rawInput: HookRawInput = null;
    let args: Record<string, unknown> = {};
    let mcp: { mcpServer: string; mcpTool: string } | null = null;
    if (toolEvent) {
      if (!nonEmpty(r.tool_name)) return null;
      const ti = readToolInput(r.tool_input);
      if (!ti) return null;
      const c = classifyTool('codex', r.tool_name);
      toolName = r.tool_name;
      family = c.family;
      known = c.known;
      if (c.family === 'mcp') mcp = { mcpServer: c.mcpServer, mcpTool: c.mcpTool };
      let raw = ti.raw;
      args = ti.args;
      // The approval reason Codex adds to a PermissionRequest is not an argument of a shell command or a patch.
      if (phase === 'permission-request' && (family === 'shell' || family === 'file.write') && own(args, 'description')) {
        const { description: _d, ...rest } = args;
        args = rest;
        raw = isPlainObject(raw) ? (({ description: _x, ...keep }) => keep)(raw) : JSON.stringify(rest);
      }
      if (family === 'file.write') family = patchFamily(args);
      if (family === 'shell') {
        const command = args.command;
        // The command's exact text, or the exact argv (approval matching hashes it, 1.2.1).
        rawInput = typeof command === 'string' || isArgv(command) ? command : raw;
        if (opensSession(args, capabilitiesFor('codex', undefined, record))) args = { ...args, interactiveSession: true };
      } else rawInput = raw;
    } else if (eventName === 'UserPromptSubmit') {
      if (typeof r.prompt !== 'string') return null;
      rawInput = r.prompt;
      args = { prompt: r.prompt };
    }

    const event: HookEventV2 = {
      runtime: 'codex',
      dialect: 'claude',
      hookSource: 'native',
      eventName,
      phase,
      toolUseId: strOrNull(r.tool_use_id),
      generationId: null,
      sessionId: nonEmpty(r.session_id) ? r.session_id : 'unknown-session',
      cwd: typeof r.cwd === 'string' ? r.cwd : '',
      permissionMode: strOrNull(r.permission_mode),
      transcriptPath: strOrNull(r.transcript_path),
      runtimeVersion: null,
      family,
      toolName,
      known,
      rawInput,
      args,
      ...(mcp ?? {}),
    };
    if (eventName === 'PostToolUse' && own(r, 'tool_response')) event.response = r.tool_response;
    return event;
  };
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

const reasonRule: OutputRule = { type: 'string', nonEmpty: true };
const eventNameRule = (name: string): OutputRule => ({ type: 'enum', values: [name] });

/**
 * The keys this adapter may print, per event: a subset of what the Codex hooks page documents for each
 * (read 2026-10-16; `additionalContext` 2026-12-22, printed on PreToolUse and PostToolUse for a note to the
 * model on an allow). `systemMessage`, the legacy `decision: "block"` PreToolUse form and the parsed-but-unsupported keys (`ask`, `approve`, `continue`, `stopReason`, `suppressOutput`) are
 * left out on purpose, so a test that validates against this set also proves nothing else is printed. An
 * event that is not listed gets no stdout at all.
 */
export const CODEX_OUTPUT_KEYS: Readonly<Record<string, EventOutputKeys>> = Object.freeze({
  PreToolUse: {
    top: {},
    specific: { hookEventName: eventNameRule('PreToolUse'), permissionDecision: { type: 'enum', values: ['allow', 'deny'] }, permissionDecisionReason: reasonRule, updatedInput: { type: 'object' }, additionalContext: reasonRule },
  },
  PermissionRequest: {
    top: {},
    specific: { hookEventName: eventNameRule('PermissionRequest'), decision: { type: 'object', keys: { behavior: { type: 'enum', values: ['deny'] }, message: reasonRule }, required: ['behavior', 'message'] } },
  },
  PostToolUse: {
    top: { decision: { type: 'enum', values: ['block'] }, reason: reasonRule },
    specific: { hookEventName: eventNameRule('PostToolUse'), updatedMCPToolOutput: { type: 'any' }, additionalContext: reasonRule },
  },
  UserPromptSubmit: {
    top: { decision: { type: 'enum', values: ['block'] }, reason: reasonRule },
    specific: null,
  },
});

/**
 * What is wrong with an output for a Codex event, against `CODEX_OUTPUT_KEYS`: stdout is empty or exactly
 * one compact JSON object; every key is one this adapter prints for the event, with the documented type;
 * a deny or a block carries a reason; an allow carries `updatedInput` (a bare allow is invalid output on
 * Codex). Empty when the output is valid.
 */
export function codexOutputProblems(eventName: string, stdout: string): string[] {
  if (stdout === '') return [];
  let parsed: unknown;
  try { parsed = JSON.parse(stdout); } catch { return ['stdout is not JSON']; }
  if (JSON.stringify(parsed) !== stdout) return ['stdout is not exactly one compact JSON object'];
  if (!isPlainObject(parsed)) return ['stdout must be a JSON object'];
  const schema = own(CODEX_OUTPUT_KEYS, eventName) ? CODEX_OUTPUT_KEYS[eventName]! : null;
  if (!schema) return [`this adapter prints nothing for ${eventName}`];
  const out: string[] = [];
  for (const [k, v] of Object.entries(parsed)) {
    if (k === 'hookSpecificOutput' && schema.specific) out.push(...outputRuleProblems(v, { type: 'object', keys: schema.specific, required: ['hookEventName'] }, 'hookSpecificOutput'));
    else if (own(schema.top, k)) out.push(...outputRuleProblems(v, schema.top[k]!, k));
    else out.push(`${k} is not a key this adapter prints for ${eventName}`);
  }
  if (own(parsed, 'decision') && !own(parsed, 'reason')) out.push('a block needs a reason');
  const hso = parsed.hookSpecificOutput;
  if (isPlainObject(hso)) {
    if (hso.permissionDecision === 'deny' && !own(hso, 'permissionDecisionReason')) out.push('a deny needs a reason');
    if (hso.permissionDecision === 'allow' && !own(hso, 'updatedInput')) out.push('a bare allow is invalid output on Codex: an allow is printed only with updatedInput');
    if (own(hso, 'updatedInput') && hso.permissionDecision !== 'allow') out.push('updatedInput is valid only with permissionDecision allow');
  }
  return out;
}

const DENY_FALLBACK = 'Govern Agents: denied';
const ASK_FALLBACK = 'Govern Agents: approval required';
const INPUT_REWRITE_DROPPED = 'Govern Agents: the tool-input rewrite is not verified for this Codex version, so it was not applied';
const OUTPUT_REWRITE_DROPPED = 'Govern Agents: the tool-output rewrite is not verified for this Codex version, so it was not applied';

const print = (json: unknown, stderr: string, exitCode: 0 | 2): HookOutput => ({ stdout: json === undefined ? '' : JSON.stringify(json), stderr, exitCode });
const nothing = (stderr = ''): HookOutput => ({ stdout: '', stderr, exitCode: 0 });

/** The note for the model on an allow: `additionalContext`, which Codex documents as "without blocking", so it is printed without a verdict. */
const noteFor = (d: HookDecisionV2): { additionalContext?: string } => (d.outcome === 'allow' && typeof d.additionalContext === 'string' && d.additionalContext.trim() !== '' ? { additionalContext: d.additionalContext } : {});

/** The deny for an event (see the table above). Without an event, or for another runtime's event, it is the PreToolUse recipe. */
function denyFor(event: HookEventV2 | undefined, why: string): HookOutput {
  if (!event || event.runtime !== 'codex' || event.eventName === 'PreToolUse') return denyRecipe('codex', why);
  switch (event.eventName) {
    case 'PermissionRequest':
      return print({ hookSpecificOutput: { hookEventName: 'PermissionRequest', decision: { behavior: 'deny', message: why } } }, why, 0);
    case 'PostToolUse':
    case 'UserPromptSubmit':
      return print({ decision: 'block', reason: why }, why, 2);
    default:
      return nothing(why);
  }
}

export interface CodexAdapterOptions {
  /** The capabilities record to read rewrites and session fields from; the committed `capabilities.json` by default. Tests pass their own. */
  capabilities?: CapabilitiesFile;
}

/** The Codex v2 adapter, reading rewrites and session fields from `opts.capabilities`. `codexHooks` is the one with the committed record. */
export function createCodexHooks(opts: CodexAdapterOptions = {}): HookAdapterV2 {
  const record = opts.capabilities ?? CAPABILITIES;
  // Codex payloads carry no version: the newest recorded one.
  const caps = (): ResolvedCapabilities | undefined => capabilitiesFor('codex', undefined, record);
  const isDeny = (d: HookDecisionV2) => d.outcome === 'deny' || d.outcome === 'wait' || d.outcome === 'ask';
  const why = (d: HookDecisionV2) => reasonOrFallback(d.reason, d.outcome === 'ask' ? ASK_FALLBACK : DENY_FALLBACK);

  const preToolUse = (d: HookDecisionV2, event: HookEventV2): HookOutput => {
    if (isDeny(d)) return denyFor(event, why(d));
    const rewrite = isPlainObject(d.updatedInput) && rewriteWorks(caps(), 'input', rewriteSurfaceFor(event.family), 'updatedInput');
    // The note never travels with a rewrite: a Codex that refused the extra key would run the call without the rewrite.
    const extra = rewrite ? { permissionDecision: 'allow', updatedInput: d.updatedInput } : noteFor(d);
    const stderr = isPlainObject(d.updatedInput) && !rewrite ? INPUT_REWRITE_DROPPED : '';
    return Object.keys(extra).length ? print({ hookSpecificOutput: { hookEventName: 'PreToolUse', ...extra } }, stderr, 0) : nothing(stderr);
  };

  const postToolUse = (d: HookDecisionV2, event: HookEventV2): HookOutput => {
    if (isDeny(d)) return denyFor(event, why(d));
    const rewrite = d.updatedOutput !== undefined && event.family === 'mcp' && rewriteWorks(caps(), 'output', 'mcp', 'updatedMCPToolOutput');
    const extra = { ...(rewrite ? { updatedMCPToolOutput: d.updatedOutput } : {}), ...noteFor(d) };
    const stderr = d.updatedOutput !== undefined && !rewrite ? OUTPUT_REWRITE_DROPPED : '';
    return Object.keys(extra).length ? print({ hookSpecificOutput: { hookEventName: 'PostToolUse', ...extra } }, stderr, 0) : nothing(stderr);
  };

  return {
    toEvent: createToEvent(record),
    toOutput(d, event) {
      if (event) d = withLeaseRewrite(d, event);
      if (!event || event.runtime !== 'codex') return d.outcome === 'allow' ? nothing() : denyFor(undefined, why(d));
      switch (event.eventName) {
        case 'PreToolUse':
          return preToolUse(d, event);
        case 'PermissionRequest':
          return isDeny(d) ? denyFor(event, why(d)) : nothing();
        case 'PostToolUse':
          return postToolUse(d, event);
        case 'UserPromptSubmit':
          return isDeny(d) ? denyFor(event, why(d)) : nothing();
        default:
          return isDeny(d) ? nothing(why(d)) : nothing();
      }
    },
    refusal(reason, event) {
      return denyFor(event, reasonOrFallback(reason, DENY_FALLBACK));
    },
  };
}

/** The Codex v2 adapter on the committed capabilities record. */
export const codexHooks: HookAdapterV2 = createCodexHooks();
