/**
 * HookAdapter v2 for Cursor ("Fix the Cursor
 * drift" and Cursor's snake_case `user_message` and `agent_message`).
 *
 * Pure and cedar-free: the compiled `governagents hook` (1.4) and the server run this same code. Vendor behaviour is from the Cursor hooks
 * reference (cursor.com/docs/agent/hooks) and its third-party hooks page
 * (cursor.com/docs/reference/third-party-hooks), both read 2026-10-15; the
 * 0.4 captures under `test/fixtures/cursor/<version>/` confirm or correct it.
 *
 * What the v1 adapter (`cursorHooks`, removed) got wrong
 * and this one fixes:
 *   - it read `server_name`; Cursor sends the MCP server as `mcp_server_name`;
 *   - it took `tool_input` as an object; `beforeMCPExecution` sends a JSON
 *     string of the parameters, which is kept unparsed as the raw input and
 *     parsed for `args`;
 *   - it ignored `preToolUse`, whose shell tool is `Shell`;
 *   - it dropped `generation_id`, which the double-registration dedupe keys
 *     on, and printed the same three keys for every event.
 *
 * `toEvent(payload)` reads a `cursor`-dialect payload (`./dialect.ts`) into a
 * `HookEventV2`: `conversation_id` as the session, `generation_id`,
 * `tool_use_id`, `cwd` (else the first of `workspace_roots`),
 * `transcript_path`, `cursor_version`, the family (`./families.ts`), the raw
 * input and the args. Per event:
 *
 *   preToolUse, postToolUse, postToolUseFailure  the tool in `tool_name`
 *                 (`Shell`, `Read`, …, `MCP:<tool>`) and `tool_input` (an
 *                 object, or a JSON string of one); without either, null.
 *   beforeShellExecution, afterShellExecution  tool `Shell`; `command`
 *                 required.
 *   beforeMCPExecution, afterMCPExecution  the tool in `tool_name`, the
 *                 server in `mcp_server_name`, the parameters in `tool_input`;
 *                 all three required.
 *   beforeReadFile  tool `Read`, `{ file_path }` (never the file's
 *                 `content`); `file_path` required.
 *   afterFileEdit tool `Write`, `{ file_path }`, the edits as the response.
 *   beforeSubmitPrompt  the prompt family; `prompt` required.
 *   any other event  no tool, phase `other` (`sessionStart` is
 *                 `session-start`).
 * For the shell family the raw input is the command's exact text, as for
 * Claude Code, so the same command hashes the same from every event that
 * carries it (approval matching, 1.2.1; the dedupe). A Claude-format
 * payload Cursor sent to a hook it imported (`hookSource: 'claude-import'`)
 * is read, and answered, by the Claude Code adapter (`./claude.ts`), which
 * gives it `runtime: 'cursor'` and Cursor's `generation_id`.
 *
 * `toOutput(decision, event)` prints only the snake_case keys Cursor
 * documents for that event (`CURSOR_OUTPUT_KEYS`), never Govern Agents metadata,
 * because Cursor blocks a permission hook whose output is invalid JSON or
 * does not match its schema. Per event:
 *
 *   preToolUse    deny, `wait` (the hook's deadline passed) and ask: the §3
 *                 recipe, byte for byte `denyRecipe('cursor', …)`. Cursor
 *                 accepts `ask` there "but [it is] not enforced", so a gated
 *                 call would run; it is a deny instead. allow:
 *                 `{"permission":"allow"}`, plus `updated_input` from
 *                 `decision.updatedInput` where the record observed it
 *                 working (`inputRewrite.<surface>.updated_input`).
 *   beforeShellExecution, beforeMCPExecution  deny and `wait`: the recipe.
 *                 ask: `permission: "ask"` with the reason as `user_message`
 *                 and `agent_message`, unless a recorded run of this version
 *                 saw the call run after an ask (`askProceeds`): then the
 *                 recipe. allow: `{"permission":"allow"}`.
 *   beforeReadFile, subagentStart  allow, or `permission: "deny"` with
 *                 `user_message` and exit 2 (neither documents `ask` or
 *                 `agent_message`, so ask and `wait` deny).
 *   beforeTabFileRead  `permission` alone, the same way.
 *   beforeSubmitPrompt  allow: `{"continue":true}`. deny, ask and `wait`:
 *                 `continue: false` with `user_message`, exit 2.
 *   postToolUse   deny and `wait`: the reason as `additional_context`, exit 0
 *                 (the tool already ran; it is what the model sees next).
 *                 allow and ask: nothing, or `updated_mcp_tool_output` from
 *                 `decision.updatedOutput` for an MCP tool where the record
 *                 observed it working (`outputRewrite.mcp.updated_mcp_tool_output`),
 *                 and `additional_context` from an allow's `decision.additionalContext`.
 *   postToolUseFailure  deny and `wait`: `additional_context`; else nothing,
 *                 or that same note.
 *   sessionStart  allow and ask: nothing, or `additional_context` from
 *                 `decision.additionalContext`. deny and `wait`: nothing on
 *                 stdout, the reason on stderr, exit 0 (Cursor does not
 *                 enforce a sessionStart answer).
 *   any other event (afterShellExecution, afterMCPExecution, afterFileEdit,
 *                 stop, …)  nothing on stdout, exit 0, a deny's reason on
 *                 stderr. Cursor documents no output for them, or one
 *                 Govern Agents never sends (`stop`'s `followup_message` would
 *                 restart the agent).
 *
 * A rewrite the record does not confirm is left out, and a line on stderr
 * says so. A blank reason gets a fallback, so nothing here throws and no deny
 * goes out without a reason.
 */
import type { HookAdapterV2 } from './adapter';
import { withLeaseRewrite } from './lease';
import { askProceeds, CAPABILITIES, capabilitiesFor, ideCapabilitiesFor, rewriteSurfaceFor, rewriteWorks, type CapabilitiesFile, type ResolvedCapabilities } from './capabilities';
import { createClaudeCodeHooksV2, outputRuleProblems, type EventOutputKeys, type OutputRule } from './claude';
import { detectDialect } from './dialect';
import type { HookDecisionV2, HookEventV2, HookPhase, HookRawInput, ToolFamily } from './event';
import { classifyTool, CURSOR_EVENT_TOOLS } from './families';
import { denyRecipe, reasonOrFallback, type HookOutput } from './output';

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

/** The Cursor events Govern Agents governs, and their phase. Every other event is phase `other`. */
export const CURSOR_EVENT_PHASES: Readonly<Record<string, Exclude<HookPhase, 'other' | 'permission-request'>>> = Object.freeze({
  sessionStart: 'session-start',
  beforeSubmitPrompt: 'prompt',
  preToolUse: 'pre',
  beforeShellExecution: 'pre',
  beforeMCPExecution: 'pre',
  beforeReadFile: 'pre',
  postToolUse: 'post',
  postToolUseFailure: 'post',
  afterShellExecution: 'post',
  afterMCPExecution: 'post',
  afterFileEdit: 'post',
});

/** The events that name their tool in `tool_name` and carry `tool_input`, and must, to be read. */
export const CURSOR_TOOL_EVENTS: readonly string[] = Object.freeze(['preToolUse', 'postToolUse', 'postToolUseFailure']);

/**
 * Cursor's permission hooks (the hooks reference, "Exit codes"): Cursor
 * blocks the action when their output is invalid JSON or does not match the
 * schema, so the adapter always prints a valid `permission` for them.
 */
export const CURSOR_PERMISSION_EVENTS: readonly string[] = Object.freeze(['preToolUse', 'beforeShellExecution', 'beforeMCPExecution', 'beforeReadFile', 'beforeTabFileRead', 'subagentStart']);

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

interface ToolPart {
  toolName: string;
  family: ToolFamily;
  known: boolean;
  rawInput: HookRawInput;
  args: Record<string, unknown>;
  mcp?: { mcpServer: string; mcpTool: string };
  response?: unknown;
}

/** The tool half of a native Cursor event, or null when the payload is malformed for its event. */
function readTool(eventName: string, r: Record<string, unknown>): ToolPart | null {
  const none: ToolPart = { toolName: '', family: 'other', known: true, rawInput: null, args: {} };
  if (CURSOR_TOOL_EVENTS.includes(eventName)) {
    if (!nonEmpty(r.tool_name)) return null;
    const ti = readToolInput(r.tool_input);
    if (!ti) return null;
    const c = classifyTool('cursor', r.tool_name);
    const part: ToolPart = {
      toolName: r.tool_name,
      family: c.family,
      known: c.known,
      // The shell family's raw input is the command's exact text (approval matching hashes it, 1.2.1).
      rawInput: c.family === 'shell' && typeof ti.args.command === 'string' ? ti.args.command : ti.raw,
      args: ti.args,
    };
    if (c.family === 'mcp') part.mcp = { mcpServer: c.mcpServer, mcpTool: c.mcpTool };
    if (eventName === 'postToolUse' && own(r, 'tool_output')) part.response = r.tool_output;
    if (eventName === 'postToolUseFailure') {
      const failure: Record<string, unknown> = {};
      for (const k of ['error_message', 'failure_type', 'is_interrupt'] as const) if (own(r, k)) failure[k] = r[k];
      part.response = failure;
    }
    return part;
  }
  const spec = own(CURSOR_EVENT_TOOLS, eventName) ? CURSOR_EVENT_TOOLS[eventName]! : null;
  if (!spec) return none;
  switch (spec.family) {
    case 'shell': {
      if (typeof r.command !== 'string') return null;
      const args: Record<string, unknown> = { command: r.command };
      if (typeof r.cwd === 'string') args.cwd = r.cwd;
      const part: ToolPart = { toolName: spec.toolName!, family: 'shell', known: true, rawInput: r.command, args };
      if (spec.post && own(r, 'output')) part.response = { output: r.output };
      return part;
    }
    case 'mcp': {
      if (!nonEmpty(r.tool_name) || !nonEmpty(r.mcp_server_name)) return null;
      const ti = readToolInput(r.tool_input);
      if (!ti) return null;
      const part: ToolPart = { toolName: r.tool_name, family: 'mcp', known: true, rawInput: ti.raw, args: ti.args, mcp: { mcpServer: r.mcp_server_name, mcpTool: r.tool_name } };
      if (spec.post && own(r, 'result_json')) part.response = r.result_json;
      return part;
    }
    case 'file.read':
    case 'file.write': {
      if (!nonEmpty(r.file_path)) return null;
      // Only the path: `beforeReadFile`'s `content` is the file itself and is never the raw input.
      const part: ToolPart = { toolName: spec.toolName!, family: spec.family, known: true, rawInput: { file_path: r.file_path }, args: { file_path: r.file_path } };
      if (spec.post && Array.isArray(r.edits)) part.response = { edits: r.edits };
      return part;
    }
    case 'prompt':
      if (typeof r.prompt !== 'string') return null;
      return { toolName: '', family: 'prompt', known: true, rawInput: r.prompt, args: { prompt: r.prompt } };
    default:
      return none;
  }
}

function readNativeEvent(r: Record<string, unknown>): HookEventV2 | null {
  const eventName = r.hook_event_name as string;
  if (!own(CURSOR_EVENT_PHASES, eventName) && !CURSOR_PERMISSION_EVENTS.includes(eventName)
    && !['sessionEnd', 'stop', 'preCompact', 'subagentStop', 'afterAgentResponse', 'workspaceOpen'].includes(eventName)) return null;
  const phase: HookPhase = own(CURSOR_EVENT_PHASES, eventName) ? CURSOR_EVENT_PHASES[eventName]! : 'other';
  const tool = readTool(eventName, r);
  if (!tool) return null;
  const roots = Array.isArray(r.workspace_roots) ? r.workspace_roots : [];
  const args = tool.args;
  if (eventName === 'sessionStart') {
    if (typeof r.composer_mode === 'string') args.composer_mode = r.composer_mode;
    if (typeof r.is_background_agent === 'boolean') args.is_background_agent = r.is_background_agent;
  }
  const event: HookEventV2 = {
    runtime: 'cursor',
    dialect: 'cursor',
    hookSource: 'native',
    eventName,
    phase,
    toolUseId: strOrNull(r.tool_use_id),
    generationId: strOrNull(r.generation_id),
    sessionId: nonEmpty(r.conversation_id) ? r.conversation_id : nonEmpty(r.session_id) ? r.session_id : 'unknown-session',
    cwd: typeof r.cwd === 'string' ? r.cwd : typeof roots[0] === 'string' ? roots[0] : '',
    permissionMode: null,
    transcriptPath: strOrNull(r.transcript_path),
    runtimeVersion: strOrNull(r.cursor_version),
    family: tool.family,
    toolName: tool.toolName,
    known: tool.known,
    rawInput: tool.rawInput,
    args,
    ...(tool.mcp ?? {}),
  };
  if (tool.response !== undefined) event.response = tool.response;
  return event;
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

const messageRule: OutputRule = { type: 'string', nonEmpty: true };
const allowDeny: OutputRule = { type: 'enum', values: ['allow', 'deny'] };

/**
 * The keys this adapter may print, per event: a subset of what the Cursor
 * hooks reference documents for each (read 2026-10-15), all top level and
 * snake_case. Left out on purpose: `ask` on `preToolUse` (accepted, not
 * enforced), sessionStart's `env`, `continue` and `user_message` (not
 * enforced), and `followup_message` on `stop` and `subagentStop`. An event
 * that is not listed gets no stdout at all. `capabilities.json` records no
 * per-event output schema, so this lives here; the record gates only the
 * rewrite fields and the ask (`./capabilities.ts`).
 */
export const CURSOR_OUTPUT_KEYS: Readonly<Record<string, EventOutputKeys>> = Object.freeze({
  preToolUse: { top: { permission: allowDeny, user_message: messageRule, agent_message: messageRule, updated_input: { type: 'object' } }, specific: null },
  beforeShellExecution: { top: { permission: { type: 'enum', values: ['allow', 'deny', 'ask'] }, user_message: messageRule, agent_message: messageRule }, specific: null },
  beforeMCPExecution: { top: { permission: { type: 'enum', values: ['allow', 'deny', 'ask'] }, user_message: messageRule, agent_message: messageRule }, specific: null },
  beforeReadFile: { top: { permission: allowDeny, user_message: messageRule }, specific: null },
  subagentStart: { top: { permission: allowDeny, user_message: messageRule }, specific: null },
  beforeTabFileRead: { top: { permission: allowDeny }, specific: null },
  beforeSubmitPrompt: { top: { continue: { type: 'boolean' }, user_message: messageRule }, specific: null },
  postToolUse: { top: { updated_mcp_tool_output: { type: 'object' }, additional_context: messageRule }, specific: null },
  postToolUseFailure: { top: { additional_context: messageRule }, specific: null },
  sessionStart: { top: { additional_context: messageRule }, specific: null },
});

/** The keys an output must carry when it is printed: a permission hook its `permission`, a prompt hook its `continue`. */
const REQUIRED_KEYS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  preToolUse: ['permission'],
  beforeShellExecution: ['permission'],
  beforeMCPExecution: ['permission'],
  beforeReadFile: ['permission'],
  subagentStart: ['permission'],
  beforeTabFileRead: ['permission'],
  beforeSubmitPrompt: ['continue'],
});

/**
 * What is wrong with an output for a Cursor event, against
 * `CURSOR_OUTPUT_KEYS`: stdout is empty or exactly one compact JSON object;
 * every key is one this adapter prints for the event, with the documented
 * type; a permission hook carries `permission` and a prompt hook `continue`;
 * a deny, an ask and a `continue: false` carry a non-empty `user_message`
 * wherever the event takes one. Empty when the output is valid.
 */
export function cursorOutputProblems(eventName: string, stdout: string): string[] {
  if (stdout === '') return [];
  let parsed: unknown;
  try { parsed = JSON.parse(stdout); } catch { return ['stdout is not JSON']; }
  if (JSON.stringify(parsed) !== stdout) return ['stdout is not exactly one compact JSON object'];
  if (!isPlainObject(parsed)) return ['stdout must be a JSON object'];
  const schema = own(CURSOR_OUTPUT_KEYS, eventName) ? CURSOR_OUTPUT_KEYS[eventName]! : null;
  if (!schema) return [`this adapter prints nothing for ${eventName}`];
  const out: string[] = [];
  for (const [k, v] of Object.entries(parsed)) {
    if (own(schema.top, k)) out.push(...outputRuleProblems(v, schema.top[k]!, k));
    else out.push(`${k} is not a key this adapter prints for ${eventName}`);
  }
  for (const k of REQUIRED_KEYS[eventName] ?? []) if (!own(parsed, k)) out.push(`${k} is required`);
  const blocks = parsed.permission === 'deny' || parsed.permission === 'ask' || parsed.continue === false;
  if (blocks && own(schema.top, 'user_message') && !own(parsed, 'user_message')) out.push('a deny or an ask needs a user_message');
  if (blocks && own(schema.top, 'agent_message') && !own(parsed, 'agent_message')) out.push('a deny or an ask needs an agent_message');
  return out;
}

const DENY_FALLBACK = 'Govern Agents: denied';
const ASK_FALLBACK = 'Govern Agents: approval required';
const INPUT_REWRITE_DROPPED = 'Govern Agents: the tool-input rewrite is not verified for this Cursor version, so it was not applied';
const OUTPUT_REWRITE_DROPPED = 'Govern Agents: the tool-output rewrite is not verified for this Cursor version and tool, so it was not applied';

const print = (json: unknown, stderr: string, exitCode: 0 | 2): HookOutput => ({ stdout: json === undefined ? '' : JSON.stringify(json), stderr, exitCode });
const nothing = (stderr = ''): HookOutput => ({ stdout: '', stderr, exitCode: 0 });
const blocking = (o: HookDecisionV2['outcome']) => o === 'deny' || o === 'wait';

/** The deny for a native Cursor event (see the table above). Without an event it is the §3 recipe, Cursor's permission-hook form. */
function denyFor(event: HookEventV2 | undefined, why: string): HookOutput {
  if (!event || event.dialect !== 'cursor') return denyRecipe('cursor', why);
  switch (event.eventName) {
    case 'preToolUse':
    case 'beforeShellExecution':
    case 'beforeMCPExecution':
      return denyRecipe('cursor', why);
    case 'beforeReadFile':
    case 'subagentStart':
      return print({ permission: 'deny', user_message: why }, why, 2);
    case 'beforeTabFileRead':
      return print({ permission: 'deny' }, why, 2);
    case 'beforeSubmitPrompt':
      return print({ continue: false, user_message: why }, why, 2);
    case 'postToolUse':
    case 'postToolUseFailure':
      return print({ additional_context: why }, why, 0);
    default:
      return nothing(why);
  }
}

export interface CursorAdapterOptions {
  /** The capabilities record to read rewrites and the ask from; the committed `capabilities.json` by default. Tests pass their own. */
  capabilities?: CapabilitiesFile;
}

/** The Cursor v2 adapter, reading the record from `opts.capabilities`. `cursorHooksV2` is the one with the committed record. */
export function createCursorHooksV2(opts: CursorAdapterOptions = {}): HookAdapterV2 {
  const record = opts.capabilities ?? CAPABILITIES;
  // An imported Claude Code hook is Claude Code's format end to end, on the same record.
  const claude = createClaudeCodeHooksV2({ capabilities: record });
  const imported = (event: HookEventV2 | undefined) => event?.dialect === 'claude' && event.hookSource === 'claude-import';
  /** The record for the Cursor version that sent the event: that exact version, never a neighbour's values (none when it was not recorded). */
  const capsFor = (event: HookEventV2): ResolvedCapabilities | undefined => capabilitiesFor('cursor', event.runtimeVersion ?? undefined, record);

  const preToolUse = (d: HookDecisionV2, event: HookEventV2): HookOutput => {
    if (blocking(d.outcome)) return denyFor(event, reasonOrFallback(d.reason, DENY_FALLBACK));
    // "ask" on preToolUse is "accepted by the schema but not enforced" (the hooks reference): a gated call would run.
    if (d.outcome === 'ask') return denyFor(event, reasonOrFallback(d.reason, ASK_FALLBACK));
    if (!isPlainObject(d.updatedInput)) return print({ permission: 'allow' }, '', 0);
    if (!rewriteWorks(capsFor(event), 'input', rewriteSurfaceFor(event.family), 'updated_input')) return print({ permission: 'allow' }, INPUT_REWRITE_DROPPED, 0);
    return print({ permission: 'allow', updated_input: d.updatedInput }, '', 0);
  };

  const shellOrMcp = (d: HookDecisionV2, event: HookEventV2): HookOutput => {
    if (blocking(d.outcome)) return denyFor(event, reasonOrFallback(d.reason, DENY_FALLBACK));
    if (d.outcome === 'ask') {
      const why = reasonOrFallback(d.reason, ASK_FALLBACK);
      const version = event.runtimeVersion ?? undefined;
      // A version a recorded run saw run the call after an ask gets a deny instead.
      if (version !== undefined && askProceeds(capabilitiesFor('cursor', version, record), ideCapabilitiesFor('cursor', version, record))) return denyFor(event, why);
      return print({ permission: 'ask', user_message: why, agent_message: why }, '', 0);
    }
    return print({ permission: 'allow' }, '', 0);
  };

  /** A note for the model after the tool ran. Before it runs Cursor documents no such key on an allow, so nothing is printed there. */
  const noteFor = (d: HookDecisionV2): { additional_context?: string } => (d.outcome === 'allow' && typeof d.additionalContext === 'string' && d.additionalContext.trim() !== '' ? { additional_context: d.additionalContext } : {});

  const postToolUse = (d: HookDecisionV2, event: HookEventV2): HookOutput => {
    if (blocking(d.outcome)) return denyFor(event, reasonOrFallback(d.reason, DENY_FALLBACK));
    // `updated_mcp_tool_output` is an object, for MCP tools only (the hooks reference).
    const works = event.family === 'mcp' && isPlainObject(d.updatedOutput) && rewriteWorks(capsFor(event), 'output', 'mcp', 'updated_mcp_tool_output');
    const extra = { ...(works ? { updated_mcp_tool_output: d.updatedOutput } : {}), ...noteFor(d) };
    const stderr = d.updatedOutput !== undefined && !works ? OUTPUT_REWRITE_DROPPED : '';
    return Object.keys(extra).length ? print(extra, stderr, 0) : nothing(stderr);
  };

  return {
    toEvent(input) {
      const detected = detectDialect(input);
      if (!detected) return null;
      if (detected.dialect === 'claude' && detected.hookSource === 'claude-import') return claude.toEvent(input);
      if (detected.dialect !== 'cursor') return null;
      return readNativeEvent(input as Record<string, unknown>);
    },
    toOutput(d, event) {
      if (event) d = withLeaseRewrite(d, event);
      if (imported(event)) return claude.toOutput(d, event);
      if (!event || event.dialect !== 'cursor') return d.outcome === 'allow' ? nothing() : denyFor(undefined, reasonOrFallback(d.reason, d.outcome === 'ask' ? ASK_FALLBACK : DENY_FALLBACK));
      const deny = () => denyFor(event, reasonOrFallback(d.reason, d.outcome === 'ask' ? ASK_FALLBACK : DENY_FALLBACK));
      switch (event.eventName) {
        case 'preToolUse':
          return preToolUse(d, event);
        case 'beforeShellExecution':
        case 'beforeMCPExecution':
          return shellOrMcp(d, event);
        case 'beforeReadFile':
        case 'subagentStart':
        case 'beforeTabFileRead':
          return d.outcome === 'allow' ? print({ permission: 'allow' }, '', 0) : deny();
        case 'beforeSubmitPrompt':
          return d.outcome === 'allow' ? print({ continue: true }, '', 0) : deny();
        case 'postToolUse':
          return postToolUse(d, event);
        case 'postToolUseFailure':
          if (blocking(d.outcome)) return deny();
          return noteFor(d).additional_context ? print(noteFor(d), '', 0) : nothing();
        case 'sessionStart':
          if (blocking(d.outcome)) return deny();
          return typeof d.additionalContext === 'string' && d.additionalContext.trim() !== '' ? print({ additional_context: d.additionalContext }, '', 0) : nothing();
        default:
          return blocking(d.outcome) ? deny() : nothing();
      }
    },
    refusal(reason, event) {
      if (imported(event)) return claude.refusal(reason, event);
      return denyFor(event, reasonOrFallback(reason, DENY_FALLBACK));
    },
  };
}

/** The Cursor v2 adapter on the committed capabilities record. */
export const cursorHooksV2: HookAdapterV2 = createCursorHooksV2();
