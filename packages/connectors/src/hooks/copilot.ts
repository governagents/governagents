/**
 * HookAdapter v2 for GitHub Copilot CLI ("Dialect and timeout" and "Offline floor"), and for the Copilot cloud agent: `createCopilotCloudAgentHooks` is the same reading and the same output
 * with the runtime `copilot-cloud-agent` and that runtime's capabilities record, because GitHub
 * documents one payload and output format for both surfaces, selected by the event name's casing.
 * `copilotRepoFileSurface` tells a VS Code Local harness payload from a cloud-agent one, for the one
 * repository file both read.
 *
 * VS Code agent mode: `createCopilotVscodeHooks` reads both of
 * VS Code's harnesses from the payload alone (`copilotVscodeHarness`), and `copilotCliFileRuntime`
 * tells a VS Code Local harness payload from a Copilot CLI one for the user file and `policy.d`,
 * which call `hook copilot-cli`. See "VS Code agent mode" below.
 *
 * Pure and cedar-free: the compiled `governagents hook copilot-cli` (1.4) and the server
 * (`POST /t/{slug}/hooks/copilot-cli`) run this same code. Vendor behaviour is from GitHub's
 * hooks reference (docs.github.com/en/copilot/reference/hooks-reference and
 * .../copilot-cli-reference/cli-hooks-reference) and its Copilot CLI tutorials, read 2026-10-16;
 * the captures under `test/fixtures/copilot-cli/<version>/` confirm or correct it.
 *
 * Two dialects, read from the payload alone (`./dialect.ts`):
 *   - `claude-compatible`: the PascalCase events the writers register (`PreToolUse`,
 *     `PostToolUse`), with `hook_event_name`, `session_id`, an ISO `timestamp`, `cwd`, `tool_name`
 *     (the Claude tool name on PreToolUse) and `tool_input` (an object, or the JSON string Copilot
 *     could not parse). VS Code's Local harness reads the same user hook file and calls
 *     `hook copilot-cli` too; its `tool_use_id` and `transcript_path`
 *     (code.visualstudio.com hooks reference) are read when present.
 *   - `copilot-camel`: the camelCase events, which carry no event name. The event is read from the
 *     fields GitHub documents for each: `toolName` with `toolArgs` (a JSON string) is a
 *     `preToolUse`, with `toolResult` too a `postToolUse`, with `error` a `postToolUseFailure`;
 *     `prompt` alone is `userPromptSubmitted`; `source` is `sessionStart`. A `toolName` without
 *     `toolArgs` is refused (null), so a tool call is never read as something else.
 *   No documented field names a tool call, so `toolUseId` is null unless VS Code sent one; the
 *   server then pairs a post event with its pre by the content of the call (`hook-attempt.ts`).
 *   `PermissionRequest` (and `permissionRequest`) is not installed by Govern Agents and GitHub documents
 *   no input for it, so it is phase `other`: nothing is printed and Copilot's own permission
 *   service runs; the call was already decided at PreToolUse.
 *
 * Tool families (`./families.ts`, map `copilot-cli`): the runtime names and the Claude-format
 * names, both spellings to the same family. An unknown tool (an MCP tool among them, whose name
 * form GitHub does not document) is `other` with `known: false` and fails closed.
 *
 * `toOutput(decision, event)` prints only the keys GitHub documents for the event
 * (`COPILOT_CLI_OUTPUT_KEYS`): flat top-level keys in both dialects, never `hookSpecificOutput`.
 *
 *   pre (PreToolUse, preToolUse)  deny, `wait` (the hook's deadline passed) and `ask`: the §3
 *                 recipe, byte for byte `denyRecipe('copilot-cli', …)`:
 *                 `{"permissionDecision":"deny","permissionDecisionReason":…}`, the reason on
 *                 stderr, exit 2 (exit 2 denies the call "even if stdout says allow"). Never `ask`:
 *                 Copilot turns `ask` into a deny in autopilot and the cloud agent, and -p mode is
 *                 unsettled (0.8); a gated call waits in the hook (1.4) and is then denied with the
 *                 approval id and the 1.11 pending line in the reason.
 *                 allow: nothing (an empty output "falls through to default behavior", Copilot's own
 *                 permission flow), never `permissionDecision: "allow"`, which would skip Copilot's
 *                 own prompt; except `modifiedArgs` from `decision.updatedInput` (the lease
 *                 rewrite) where the record observed it working (`inputRewrite.<surface>.modifiedArgs`
 *                 is `blocks`; today it is `unverified`, so it is never printed).
 *   post (PostToolUse, postToolUse, …Failure)  deny and `wait`: nothing on stdout, the reason on
 *                 stderr, exit 2 (a warning there; the tool already ran); on PostToolUse and
 *                 postToolUse with a redacted result the record lets it print, `modifiedResult` and
 *                 the reason on stderr, exit 0, because the deny cannot undo the call and the model
 *                 must not get the unredacted result (review of 2b.3). allow: nothing, or
 *                 `modifiedResult` from `decision.updatedOutput` where the record observed it
 *                 working (`outputRewrite.<surface>.modifiedResult`; `unverified` today).
 *   prompt (UserPromptSubmit, userPromptSubmitted)  a config-file hook's output is dropped for
 *                 this event, so nothing is printed; a deny puts the reason on stderr with exit 2,
 *                 which Copilot shows as a warning and does not block on.
 *   session-start  allow and ask: nothing, or `additionalContext` (1.4's explanation of waits).
 *                 deny and `wait`: the reason on stderr, exit 2.
 *   any other event  nothing on stdout, exit 0 (the reason on stderr for a deny).
 *
 * A rewrite the record does not confirm is left out, and a line on stderr says so. A blank reason
 * gets a fallback, so nothing here throws and no deny goes out without a reason.
 */
import { withLeaseRewrite } from './lease';
import type { HookAdapterV2 } from './adapter';
import { CAPABILITIES, capabilitiesFor, denyContextWorks, rewriteSurfaceFor, rewriteWorks, type CapabilitiesFile, type ResolvedCapabilities } from './capabilities';
import { outputRuleProblems, type EventOutputKeys, type OutputRule } from './claude';
import { detectDialect } from './dialect';
import type { HookDecisionV2, HookDialect, HookEventV2, HookPhase, HookRawInput, ToolFamily } from './event';
import { patchTargetsFromText } from '@governagents/policy/commands';
import { classifyTool, type ToolNameMap } from './families';
import { copilotPreToolUseJson, denyRecipe, HOOK_ADAPTER_RUNTIMES, reasonOrFallback, type DenyRuntime, type HookOutput } from './output';

/** The runtime word of `governagents hook copilot-cli` and its route. */
export const COPILOT_CLI_RUNTIME = 'copilot-cli' as const;

/**
 * The runtime word of `governagents hook copilot-vscode` and its route. The 5.10 plugin's
 * `hooks.json` names it directly; a VS Code Local harness payload that arrives through the Copilot user
 * file or the repository file is routed to it by the payload (`copilotCliFileRuntime`, `copilotRepoFileRuntime`).
 */
export const COPILOT_VSCODE_RUNTIME = 'copilot-vscode' as const;

/**
 * The runtime word of `governagents hook copilot-cloud-agent` and its route, the one the
 * repository file `.github/hooks/governagents.json` names. The cloud agent sends the payloads Copilot CLI
 * sends ("The format is selected by event-name casing, not by surface", hooks reference, read
 * 2026-10-16) and reads the same output, so its adapter is this one with its own runtime and its own
 * capabilities record (`createCopilotCloudAgentHooks`).
 */
export const COPILOT_CLOUD_AGENT_RUNTIME = 'copilot-cloud-agent' as const;

/** The Copilot runtimes this file's adapter serves. */
export type CopilotHookRuntime = typeof COPILOT_CLI_RUNTIME | typeof COPILOT_CLOUD_AGENT_RUNTIME;

/** Every runtime an adapter in this file reads payloads as (VS Code's adds its two harnesses). */
type CopilotAdapterRuntime = CopilotHookRuntime | typeof COPILOT_VSCODE_RUNTIME;

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

/** The PascalCase events Govern Agents governs, and their phase. Every other event (PermissionRequest, Stop, …) is phase `other`. */
export const COPILOT_CLI_PASCAL_EVENT_PHASES: Readonly<Record<string, Exclude<HookPhase, 'other' | 'permission-request'>>> = Object.freeze({
  SessionStart: 'session-start',
  UserPromptSubmit: 'prompt',
  PreToolUse: 'pre',
  PostToolUse: 'post',
  PostToolUseFailure: 'post',
});

/** The camelCase events the adapter reads from their fields, and their phase. Any other camelCase payload is `other`. */
export const COPILOT_CLI_CAMEL_EVENT_PHASES: Readonly<Record<string, Exclude<HookPhase, 'other' | 'permission-request'>>> = Object.freeze({
  sessionStart: 'session-start',
  userPromptSubmitted: 'prompt',
  preToolUse: 'pre',
  postToolUse: 'post',
  postToolUseFailure: 'post',
});

/** The name the adapter gives a camelCase payload that is none of the events above (no event name is sent). */
export const COPILOT_CLI_CAMEL_OTHER_EVENT = 'other' as const;

/** The PascalCase events that carry `tool_name` and `tool_input` and must, to be read. */
export const COPILOT_CLI_TOOL_EVENTS: readonly string[] = Object.freeze(['PreToolUse', 'PostToolUse', 'PostToolUseFailure']);

/** The two dialects this adapter reads. */
export const COPILOT_CLI_DIALECTS: readonly HookDialect[] = Object.freeze(['claude-compatible', 'copilot-camel']);

const own = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);
const isPlainObject = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v !== '';
const strOrNull = (v: unknown): string | null => (typeof v === 'string' ? v : null);

/**
 * A tool input as the raw value received and a normalised copy for classification; null when it is neither an object nor
 * a JSON string of one. The Copilot engine sends an `apply_patch` call's input as the bare patch text (`Edit` in the
 * PascalCase payload; VS Code 1.148.0, recorded 2026-12-26): a file edit's text that is not JSON is read as `{ patch }`,
 * the field the patch reader and the wire format know.
 */
function readToolInput(v: unknown, fileEdit = false): { raw: Record<string, unknown> | string; args: Record<string, unknown> } | null {
  if (isPlainObject(v)) return { raw: v, args: structuredClone(v) };
  if (typeof v === 'string') {
    let parsed: unknown;
    try { parsed = JSON.parse(v); } catch { return fileEdit && v.trim() !== '' ? { raw: { [COPILOT_PATCH_FIELD]: v }, args: { [COPILOT_PATCH_FIELD]: v } } : null; }
    return isPlainObject(parsed) ? { raw: v, args: parsed } : null;
  }
  return null;
}

/** The field a bare patch text is read into, and sent to the server as. */
export const COPILOT_PATCH_FIELD = 'patch' as const;

/** The camelCase event a payload is, from the fields GitHub documents for each. */
export function copilotCamelEventName(r: Record<string, unknown>): string {
  if (own(r, 'toolName')) {
    if (own(r, 'error')) return 'postToolUseFailure';
    if (own(r, 'toolResult')) return 'postToolUse';
    return 'preToolUse';
  }
  if (typeof r.prompt === 'string' && !own(r, 'transformedPrompt')) return 'userPromptSubmitted';
  if (typeof r.source === 'string') return 'sessionStart';
  return COPILOT_CLI_CAMEL_OTHER_EVENT;
}

interface Fields {
  eventName: string;
  phase: HookPhase;
  tool: unknown;
  input: unknown;
  hasInput: boolean;
  toolEvent: boolean;
  sessionId: unknown;
  result: { key: string } | null;
}

/**
 * A Claude-compatible PostToolUse's result field: Copilot's `tool_result`, or the `tool_response` VS Code's
 * Local harness sends instead (code.visualstudio.com/docs/agents/reference/hooks-reference, read 2026-10-17).
 */
function pascalResultKey(eventName: string, r: Record<string, unknown>): { key: string } | null {
  if (eventName !== 'PostToolUse') return null;
  if (own(r, 'tool_result')) return { key: 'tool_result' };
  return own(r, 'tool_response') ? { key: 'tool_response' } : null;
}

function fieldsOf(dialect: HookDialect, r: Record<string, unknown>): Fields | null {
  if (dialect === 'claude-compatible') {
    const eventName = r.hook_event_name as string;
    if (!own(COPILOT_CLI_PASCAL_EVENT_PHASES, eventName) && !['PermissionRequest', 'Stop', 'SessionEnd', 'Notification', 'PreCompact', 'PostCompact', 'SubagentStart', 'SubagentStop', 'ErrorOccurred'].includes(eventName)) return null;
    const phase: HookPhase = own(COPILOT_CLI_PASCAL_EVENT_PHASES, eventName) ? COPILOT_CLI_PASCAL_EVENT_PHASES[eventName]! : 'other';
    return { eventName, phase, tool: r.tool_name, input: r.tool_input, hasInput: own(r, 'tool_input'), toolEvent: COPILOT_CLI_TOOL_EVENTS.includes(eventName), sessionId: r.session_id, result: pascalResultKey(eventName, r) };
  }
  const eventName = copilotCamelEventName(r);
  // A tool name without its arguments is no documented event: refused, never read as another one.
  if (own(r, 'toolName') && !own(r, 'toolArgs')) return null;
  const phase: HookPhase = own(COPILOT_CLI_CAMEL_EVENT_PHASES, eventName) ? COPILOT_CLI_CAMEL_EVENT_PHASES[eventName]! : 'other';
  return { eventName, phase, tool: r.toolName, input: r.toolArgs, hasInput: own(r, 'toolArgs'), toolEvent: own(r, 'toolName'), sessionId: r.sessionId, result: eventName === 'postToolUse' ? { key: 'toolResult' } : null };
}

/**
 * The tool-name map a payload's tools are read with: Copilot's (`copilot-cli`), except a VS Code Local harness payload,
 * which carries VS Code's own Local tool names (`copilot-vscode`; recorded names only, so an unrecorded one fails
 * closed). VS Code's Copilot harness (the Agent Host) "uses the same SDK hook implementation as Copilot CLI"
 * (code.visualstudio.com/docs/copilot/customization/hooks, read 2026-10-17), so its payloads take Copilot's names.
 */
function toolMapFor(runtime: CopilotAdapterRuntime, input: unknown): ToolNameMap {
  return runtime === COPILOT_VSCODE_RUNTIME && copilotVscodeHarness(input) === 'local' ? 'copilot-vscode' : 'copilot-cli';
}

function readCopilotEvent(runtime: CopilotAdapterRuntime, input: unknown): HookEventV2 | null {
  const detected = detectDialect(input);
  if (!detected || !COPILOT_CLI_DIALECTS.includes(detected.dialect)) return null;
  const r = input as Record<string, unknown>;
  const f = fieldsOf(detected.dialect, r);
  if (!f) return null;

  let toolName = '';
  let family: ToolFamily = f.phase === 'prompt' ? 'prompt' : 'other';
  let known = true;
  let rawInput: HookRawInput = null;
  let args: Record<string, unknown> = {};
  let mcp: { mcpServer: string; mcpTool: string } | null = null;
  if (f.toolEvent && !nonEmpty(f.tool)) return null;
  if (f.toolEvent) {
    // One tool-name table for both surfaces: the hooks reference's table scopes no tool to Copilot CLI (it notes only that
    // `powershell` does not appear under the cloud agent's Linux sandbox and that `ask_user` has no user to ask there).
    // A VS Code Local harness payload is read with VS Code's own map instead (`toolMapFor`).
    const c = classifyTool(toolMapFor(runtime, input), f.tool);
    const ti = readToolInput(f.input, c.family === 'file.write');
    if (!ti) return null;
    toolName = f.tool as string;
    family = c.family;
    known = c.known;
    if (c.family === 'mcp') mcp = { mcpServer: c.mcpServer, mcpTool: c.mcpTool };
    args = ti.args;
    if (family === 'file.write' && typeof args[COPILOT_PATCH_FIELD] === 'string') {
      // A patch that only deletes files is a delete, as Codex's (`./codex.ts`).
      const t = patchTargetsFromText(args[COPILOT_PATCH_FIELD]);
      if (t.ok && t.targets.length > 0 && t.targets.every((x) => x.access === 'delete')) family = 'file.delete';
    }
    // The shell family's raw input is the command's exact text (approval matching hashes it, 1.2.1).
    rawInput = family === 'shell' && typeof ti.args.command === 'string' ? ti.args.command : ti.raw;
  } else if (f.phase === 'prompt') {
    if (typeof r.prompt !== 'string') return null;
    rawInput = r.prompt;
    args = { prompt: r.prompt };
  } else if (f.phase === 'session-start' && typeof r.source === 'string') {
    args = { source: r.source };
  }

  const event: HookEventV2 = {
    runtime,
    dialect: detected.dialect,
    hookSource: 'native',
    eventName: f.eventName,
    phase: f.phase,
    // GitHub documents no tool-call id; both VS Code harnesses send `tool_use_id` in this file's dialect.
    toolUseId: detected.dialect === 'claude-compatible' ? strOrNull(r.tool_use_id) : null,
    generationId: null,
    sessionId: nonEmpty(f.sessionId) ? f.sessionId : 'unknown-session',
    cwd: typeof r.cwd === 'string' ? r.cwd : '',
    permissionMode: null,
    transcriptPath: strOrNull(detected.dialect === 'claude-compatible' ? r.transcript_path : r.transcriptPath),
    runtimeVersion: null,
    family,
    toolName,
    known,
    rawInput,
    args,
    ...(mcp ?? {}),
  };
  if (f.result) event.response = r[f.result.key];
  if (f.eventName === 'PostToolUseFailure' || f.eventName === 'postToolUseFailure') event.response = own(r, 'error') ? { error: r.error } : {};
  return event;
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

/** The keys this adapter may print, per event: a subset of what GitHub documents for each (read 2026-10-16). */
export interface CopilotEventOutputKeys {
  keys: Readonly<Record<string, OutputRule>>;
  /** Keys that must be there whenever stdout is not empty. */
  required?: readonly string[];
}

const reasonRule: OutputRule = { type: 'string', nonEmpty: true };
const preToolUseKeys: CopilotEventOutputKeys = {
  // Only `deny`: the adapter never prints `allow` (it would skip Copilot's own prompt) and never `ask`.
  keys: { permissionDecision: { type: 'enum', values: ['deny'] }, permissionDecisionReason: reasonRule, modifiedArgs: { type: 'object' } },
};
const postToolUseKeys: CopilotEventOutputKeys = {
  keys: { modifiedResult: { type: 'object', keys: { resultType: { type: 'enum', values: ['success'] }, textResultForLlm: { type: 'string' } }, required: ['resultType', 'textResultForLlm'] } },
  required: ['modifiedResult'],
};
const sessionStartKeys: CopilotEventOutputKeys = { keys: { additionalContext: { type: 'string', nonEmpty: true } }, required: ['additionalContext'] };

/**
 * The keys this adapter prints per event, in both dialects: GitHub documents one flat output object
 * per event (`permissionDecision`, `permissionDecisionReason` and `modifiedArgs` on preToolUse;
 * `modifiedResult` and `additionalContext` on postToolUse; `additionalContext` on sessionStart).
 * The documented keys Govern Agents has no use for (`additionalContext` on postToolUse, `modifiedPrompt`,
 * which a config-file hook cannot set) are left out on purpose. An event that is not listed gets
 * no stdout at all.
 */
export const COPILOT_CLI_OUTPUT_KEYS: Readonly<Record<string, CopilotEventOutputKeys>> = Object.freeze({
  PreToolUse: preToolUseKeys,
  preToolUse: preToolUseKeys,
  PostToolUse: postToolUseKeys,
  postToolUse: postToolUseKeys,
  SessionStart: sessionStartKeys,
  sessionStart: sessionStartKeys,
});

/**
 * What is wrong with an output for an event, against `COPILOT_CLI_OUTPUT_KEYS`: stdout is empty or
 * exactly one compact JSON object; every key is one this adapter prints for the event, with the
 * documented type; a `permissionDecision` carries a reason. Empty when the output is valid.
 */
export function copilotCliOutputProblems(eventName: string, stdout: string): string[] {
  if (stdout === '') return [];
  let parsed: unknown;
  try { parsed = JSON.parse(stdout); } catch { return ['stdout is not JSON']; }
  if (JSON.stringify(parsed) !== stdout) return ['stdout is not exactly one compact JSON object'];
  if (!isPlainObject(parsed)) return ['stdout must be a JSON object'];
  const schema = own(COPILOT_CLI_OUTPUT_KEYS, eventName) ? COPILOT_CLI_OUTPUT_KEYS[eventName]! : null;
  if (!schema) return [`this adapter prints nothing for ${eventName}`];
  const out = outputRuleProblems(parsed, { type: 'object', keys: schema.keys }, 'stdout');
  for (const k of schema.required ?? []) if (!own(parsed, k)) out.push(`${k} is required`);
  if (own(parsed, 'permissionDecision') && !own(parsed, 'permissionDecisionReason')) out.push('a permissionDecision needs a reason');
  if (Object.keys(parsed).length === 0) out.push('an empty object is printed as nothing');
  return out;
}

const DENY_FALLBACK = 'Govern Agents: denied';
const ASK_FALLBACK = 'Govern Agents: approval required';
const SURFACE_NAME: Readonly<Record<CopilotAdapterRuntime, string>> = Object.freeze({ 'copilot-cli': 'Copilot CLI version', 'copilot-cloud-agent': 'Copilot cloud agent service date', 'copilot-vscode': 'VS Code version' });
const inputRewriteDropped = (runtime: CopilotAdapterRuntime, field = 'modifiedArgs') => `Govern Agents: the tool-input rewrite (${field}) is not verified for this ${SURFACE_NAME[runtime]}, so it was not applied`;
const outputRewriteDropped = (runtime: CopilotAdapterRuntime) => `Govern Agents: the tool-output rewrite (modifiedResult) is not verified for this ${SURFACE_NAME[runtime]}, so it was not applied`;

const print = (json: unknown, stderr: string, exitCode: 0 | 2): HookOutput => ({ stdout: json === undefined ? '' : JSON.stringify(json), stderr, exitCode });
const nothing = (stderr = ''): HookOutput => ({ stdout: '', stderr, exitCode: 0 });
const blocking = (o: HookDecisionV2['outcome']) => o === 'deny' || o === 'wait';
const ours = (event: HookEventV2 | undefined): event is HookEventV2 => Boolean(event) && COPILOT_CLI_DIALECTS.includes(event!.dialect);

/**
 * The deny for an event (see the table above). Without an event, or for an event in another dialect, it is the §3
 * recipe of `recipe`: the runtime's own, or Copilot CLI's flat one for VS Code's Agent Host, which reads it.
 */
function denyFor(recipe: DenyRuntime, event: HookEventV2 | undefined, why: string): HookOutput {
  if (!ours(event) || event.phase === 'pre') return denyRecipe(recipe, why);
  switch (event.phase) {
    case 'post':
    case 'prompt':
    case 'session-start':
      return print(undefined, why, 2);
    default:
      return nothing(why);
  }
}

/** The text Copilot shows the model in place of the tool's result: the redacted result's own text field, or the redacted text itself. */
function resultText(updated: unknown): string | null {
  if (typeof updated === 'string') return updated;
  if (!isPlainObject(updated)) return null;
  const text = updated.textResultForLlm ?? updated.text_result_for_llm;
  return typeof text === 'string' ? text : null;
}

export interface CopilotCliAdapterOptions {
  /** The capabilities record to read rewrites from; the committed `capabilities.json` by default. Tests pass their own. */
  capabilities?: CapabilitiesFile;
}

/** The Copilot CLI v2 adapter, reading rewrites from `opts.capabilities`. `copilotCliHooks` is the one with the committed record. */
export function createCopilotCliHooks(opts: CopilotCliAdapterOptions = {}): HookAdapterV2 {
  return createCopilotHooks(COPILOT_CLI_RUNTIME, opts);
}

/**
 * The Copilot cloud agent v2 adapter, on the record's `copilot-cloud-agent` entry (a hosted service,
 * keyed `service-<capture date>`). The same rules as Copilot CLI's: never `ask` ("A decision of "ask" is treated as
 * "deny" because no user is available to answer", hooks reference, read 2026-10-16), so a gated call waits in the hook
 * (1.4) against the job's time limit and is then denied with the approval id and the 1.11 pending line; the §3 deny
 * recipe on the pre-tool events; an allow prints nothing; `modifiedArgs` and `modifiedResult` only where the cloud
 * agent's own record observed them (none today: its rewrites are `unverified`, and its harness cannot see the model's
 * context). `copilotCloudAgentHooks` is the one with the committed record.
 */
export function createCopilotCloudAgentHooks(opts: CopilotCliAdapterOptions = {}): HookAdapterV2 {
  return createCopilotHooks(COPILOT_CLOUD_AGENT_RUNTIME, opts);
}

/**
 * The Copilot output (the table above) for `runtime`: its events are labelled with it and its record gates the
 * rewrites. `recipe` is the runtime whose deny JSON a pre-tool deny prints: the runtime's own, except VS Code's Agent
 * Host form, which prints Copilot's flat deny (`copilot-cli`'s bytes) because it runs Copilot's hooks.
 */
function createCopilotHooks(runtime: CopilotAdapterRuntime, opts: CopilotCliAdapterOptions, recipe: DenyRuntime = runtime): HookAdapterV2 {
  const record = opts.capabilities ?? CAPABILITIES;
  /** The newest recorded version of the runtime: the payload carries none. */
  const caps = (): ResolvedCapabilities | undefined => capabilitiesFor(runtime, undefined, record);
  const deny = (event: HookEventV2 | undefined, why: string) => denyFor(recipe, event, why);

  const preToolUse = (d: HookDecisionV2, event: HookEventV2): HookOutput => {
    // Never `ask`: a gated call is a deny here (the hook has already waited when it gets `wait`).
    if (blocking(d.outcome)) return deny(event, reasonOrFallback(d.reason, DENY_FALLBACK));
    if (d.outcome === 'ask') return deny(event, reasonOrFallback(d.reason, ASK_FALLBACK));
    if (!isPlainObject(d.updatedInput)) return nothing();
    if (!rewriteWorks(caps(), 'input', rewriteSurfaceFor(event.family), 'modifiedArgs')) return nothing(inputRewriteDropped(runtime));
    return print(copilotPreToolUseJson({ modifiedArgs: d.updatedInput }), '', 0);
  };

  const postToolUse = (d: HookDecisionV2, event: HookEventV2): HookOutput => {
    // Review of 2b.3: the tool already ran, so a deny or wait here is a warning that cannot undo it; where the record
    // observed modifiedResult working, the redacted result still goes to the model, with the reason on stderr.
    const works = d.updatedOutput !== undefined && rewriteWorks(caps(), 'output', rewriteSurfaceFor(event.family), 'modifiedResult');
    const text = works ? resultText(d.updatedOutput) : null;
    if (blocking(d.outcome)) {
      const reason = reasonOrFallback(d.reason, DENY_FALLBACK);
      return text === null ? deny(event, reason) : print({ modifiedResult: { resultType: 'success', textResultForLlm: text } }, reason, 0);
    }
    if (d.updatedOutput === undefined) return nothing();
    if (text === null) return nothing(outputRewriteDropped(runtime));
    return print({ modifiedResult: { resultType: 'success', textResultForLlm: text } }, '', 0);
  };

  return {
    toEvent: (input) => readCopilotEvent(runtime, input),
    toOutput(d, event) {
      if (event) d = withLeaseRewrite(d, event);
      if (!ours(event)) return d.outcome === 'allow' ? nothing() : deny(undefined, reasonOrFallback(d.reason, d.outcome === 'ask' ? ASK_FALLBACK : DENY_FALLBACK));
      switch (event.phase) {
        case 'pre':
          return preToolUse(d, event);
        case 'post':
          return event.eventName === 'PostToolUse' || event.eventName === 'postToolUse' ? postToolUse(d, event) : blocking(d.outcome) ? deny(event, reasonOrFallback(d.reason, DENY_FALLBACK)) : nothing();
        case 'prompt':
          // A config-file hook's output is dropped for this event: an allow prints nothing, and anything else cannot block.
          return d.outcome === 'allow' ? nothing() : deny(event, reasonOrFallback(d.reason, d.outcome === 'ask' ? ASK_FALLBACK : DENY_FALLBACK));
        case 'session-start':
          if (blocking(d.outcome)) return deny(event, reasonOrFallback(d.reason, DENY_FALLBACK));
          return typeof d.additionalContext === 'string' && d.additionalContext.trim() !== '' ? print({ additionalContext: d.additionalContext }, '', 0) : nothing();
        default:
          return blocking(d.outcome) ? nothing(reasonOrFallback(d.reason, DENY_FALLBACK)) : nothing();
      }
    },
    refusal(reason, event) {
      return deny(event, reasonOrFallback(reason, DENY_FALLBACK));
    },
  };
}

// ---------------------------------------------------------------------------
// VS Code agent mode
// ---------------------------------------------------------------------------

/*
 * VS Code runs agent-mode hooks in two harnesses, and each speaks its own contract:
 *
 *   local       the Local harness (code.visualstudio.com/docs/agents/reference/hooks-reference and
 *               .../docs/copilot/customization/hooks, read 2026-10-17). It reads `.github/hooks/*.json`,
 *               `~/.copilot/hooks/*.json`, hooks in agent plugins (and Claude-format files only with
 *               `chat.useClaudeHooks`); "if you select Local, this reference applies even when the hook file
 *               uses a Copilot or Claude-compatible format". Input: `timestamp` (ISO), `cwd`, `session_id`,
 *               `hook_event_name` (PascalCase), `transcript_path`; PreToolUse adds `tool_name`, `tool_input` and
 *               `tool_use_id`, PostToolUse also `tool_response`; UserPromptSubmit `prompt`; SessionStart
 *               `source`. No `permission_mode`, so `detectDialect` reads it as `claude-compatible`. Output:
 *               PreToolUse `hookSpecificOutput` { `hookEventName`, `permissionDecision` (allow, deny, ask),
 *               `permissionDecisionReason`, `updatedInput`, `additionalContext` }; PostToolUse top-level
 *               `decision: "block"` and `reason`; SessionStart `hookSpecificOutput.additionalContext`;
 *               UserPromptSubmit only the common output. Exit 2 is a blocking error whose stderr goes to the
 *               model; any other non-zero exit is a warning and processing continues. Tool names are VS
 *               Code's own Local names, which no page documents ("Tool names and input schemas differ between
 *               harnesses"): they come from the captures only (`./families.ts`, map `copilot-vscode`), so
 *               until the first VS Code capture every Local tool is unknown and fails closed.
 *   agent-host  the Copilot harness on VS Code 1.142+ (the Agent Host), which "uses the same SDK hook
 *               implementation as Copilot CLI": Copilot's payloads (GitHub's hooks reference, read
 *               2026-10-17: PascalCase without `tool_use_id`, or camelCase) and Copilot's flat output. Tool
 *               names are Copilot's (`copilot-cli` map). Which hook sources the Agent Host reads, `policy.d`
 *               included, is measured; the vendors disagree (GitHub labels policy hooks "Copilot CLI
 *               only"; VS Code says Policy Hooks apply to Copilot harness sessions).
 *
 * Which harness sent a payload is read from the payload alone (`copilotVscodeHarness`), never from the
 * environment: a camelCase payload, a Claude-compatible tool event without a `tool_use_id`, or one that names a
 * tool of Copilot's own (`isCopilotToolName`) is the Agent Host's; every other Claude-compatible payload is the
 * Local harness's, the one `hook copilot-vscode` is written for (the 5.10 plugin's `hooks.json`). The id alone
 * does not tell them apart: VS Code documents it on every Local tool event, GitHub documents none on a Copilot
 * payload, and VS Code 1.148.0's Agent Host sends one all the same (recorded 2026-12-26).
 *
 * Output, Local harness:
 *   PreToolUse        deny, `wait` and `ask`: `denyRecipe('copilot-vscode', …)`, the `hookSpecificOutput`
 *                     deny with the reason on stderr and exit 2 (`additionalContext` on it only where the
 *                     record observed such a deny blocking, `denyContext.additionalContext`; none today).
 *                     Never `ask`: VS Code's own confirmation would let the user run a call the tenant gated;
 *                     a gated call waits in the hook (1.4), then is denied with the approval id and the 1.11
 *                     pending line. allow: nothing (VS Code's own confirmation flow decides), never
 *                     `permissionDecision: "allow"`; `updatedInput` (the lease) only where the record
 *                     observed it (`inputRewrite.<surface>.updatedInput`; none today, so never printed).
 *   PostToolUse       deny and `wait`: `{"decision":"block","reason":…}`, the reason on stderr, exit 2 (the
 *                     tool already ran). VS Code documents no tool-output rewrite, so a redacted output
 *                     is never printed; a line on stderr says so.
 *   UserPromptSubmit  allow: nothing; anything else: the reason on stderr, exit 2 (a blocking error).
 *   SessionStart      allow: nothing, or `hookSpecificOutput.additionalContext` (1.4's note on waits); deny
 *                     and `wait`: the reason on stderr, exit 2.
 *   any other event   nothing (the reason on stderr for a deny), exit 0.
 * Output, Agent Host: exactly Copilot CLI's (the table at the top of this file), labelled `copilot-vscode`,
 * its rewrites gated on the `copilot-vscode` record, its pre-tool deny Copilot's flat recipe.
 */

/** The two VS Code harnesses (`VSCODE_HARNESSES` in `../capabilities.ts`). */
export type CopilotVscodeHarness = 'local' | 'agent-host';

const isToolEventName = (name: unknown): boolean => typeof name === 'string' && COPILOT_CLI_TOOL_EVENTS.includes(name);

/** Whether a tool name is one of Copilot's own (`copilot-cli` map, both spellings): `Bash`, `bash`, `Read`, `apply_patch`, … */
const isCopilotToolName = (name: unknown): boolean => typeof name === 'string' && classifyTool('copilot-cli', name).known;

/**
 * Whether a payload is a VS Code Local harness tool event: the Claude-compatible dialect, a tool event, a non-empty
 * `tool_use_id`, which VS Code documents on every Local PreToolUse and PostToolUse (read 2026-10-17), and a tool name
 * that is not Copilot's. The Copilot engine sends the id too (VS Code 1.148.0's Agent Host, recorded 2026-12-26), so
 * without the name check its `Bash` was read with VS Code's empty Local map and went by as an unknown tool. The rule `copilotRepoFileSurface` and `copilotCliFileRuntime` both apply. Non-tool events
 * (SessionStart, UserPromptSubmit) carry no such field, so they cannot be told apart this way; the Copilot files
 * Govern Agents writes register neither.
 */
export function isVscodeLocalToolPayload(payload: unknown): boolean {
  const detected = detectDialect(payload);
  if (!detected || detected.dialect !== 'claude-compatible') return false;
  const r = payload as Record<string, unknown>;
  return isToolEventName(r.hook_event_name) && nonEmpty(r.tool_use_id) && !isCopilotToolName(r.tool_name);
}

/** The VS Code harness a payload came from (see above), or null for a payload in neither Copilot dialect. Total. */
export function copilotVscodeHarness(payload: unknown): CopilotVscodeHarness | null {
  const detected = detectDialect(payload);
  if (!detected || !COPILOT_CLI_DIALECTS.includes(detected.dialect)) return null;
  if (detected.dialect === 'copilot-camel') return 'agent-host';
  const r = payload as Record<string, unknown>;
  return isToolEventName(r.hook_event_name) && (!nonEmpty(r.tool_use_id) || isCopilotToolName(r.tool_name)) ? 'agent-host' : 'local';
}

/** The VS Code harness of an event this file's adapter read: the same rule on the event's fields. */
export function copilotVscodeHarnessOf(event: Pick<HookEventV2, 'dialect' | 'eventName' | 'toolUseId' | 'toolName'>): CopilotVscodeHarness {
  if (event.dialect === 'copilot-camel') return 'agent-host';
  return isToolEventName(event.eventName) && (!nonEmpty(event.toolUseId) || isCopilotToolName(event.toolName)) ? 'agent-host' : 'local';
}

const vscodeEventName = (name: string): OutputRule => ({ type: 'enum', values: [name] });

/**
 * The keys the VS Code adapter prints on the Local harness, per event: a subset of what VS Code's Local hooks reference
 * documents (read 2026-10-17). `permissionDecision` is only ever `deny`; `allow` and `ask` are never printed. The
 * common keys (`continue`, `stopReason`, `systemMessage`) and PostToolUse's `additionalContext` are left out on
 * purpose. An event that is not listed gets no stdout.
 */
export const COPILOT_VSCODE_LOCAL_OUTPUT_KEYS: Readonly<Record<string, EventOutputKeys>> = Object.freeze({
  PreToolUse: {
    top: {},
    specific: { hookEventName: vscodeEventName('PreToolUse'), permissionDecision: { type: 'enum', values: ['deny'] }, permissionDecisionReason: reasonRule, updatedInput: { type: 'object' }, additionalContext: { type: 'string', nonEmpty: true } },
  },
  PostToolUse: {
    top: { decision: { type: 'enum', values: ['block'] }, reason: reasonRule },
    specific: null,
  },
  SessionStart: {
    top: {},
    specific: { hookEventName: vscodeEventName('SessionStart'), additionalContext: { type: 'string', nonEmpty: true } },
  },
});

/** What is wrong with a Local harness output for an event, against `COPILOT_VSCODE_LOCAL_OUTPUT_KEYS`; empty when valid. */
export function copilotVscodeLocalOutputProblems(eventName: string, stdout: string): string[] {
  if (stdout === '') return [];
  let parsed: unknown;
  try { parsed = JSON.parse(stdout); } catch { return ['stdout is not JSON']; }
  if (JSON.stringify(parsed) !== stdout) return ['stdout is not exactly one compact JSON object'];
  if (!isPlainObject(parsed)) return ['stdout must be a JSON object'];
  const schema = own(COPILOT_VSCODE_LOCAL_OUTPUT_KEYS, eventName) ? COPILOT_VSCODE_LOCAL_OUTPUT_KEYS[eventName]! : null;
  if (!schema) return [`this adapter prints nothing for ${eventName} on the VS Code Local harness`];
  const out: string[] = [];
  for (const [k, v] of Object.entries(parsed)) {
    if (k === 'hookSpecificOutput' && schema.specific) out.push(...outputRuleProblems(v, { type: 'object', keys: schema.specific, required: ['hookEventName'] }, 'hookSpecificOutput'));
    else if (own(schema.top, k)) out.push(...outputRuleProblems(v, schema.top[k]!, k));
    else out.push(`${k} is not a key this adapter prints for ${eventName} on the VS Code Local harness`);
  }
  if (own(parsed, 'decision') && !own(parsed, 'reason')) out.push('a block needs a reason');
  const hso = parsed.hookSpecificOutput;
  if (isPlainObject(hso) && own(hso, 'permissionDecision') && !own(hso, 'permissionDecisionReason')) out.push('a permissionDecision needs a reason');
  if (Object.keys(parsed).length === 0) out.push('an empty object is printed as nothing');
  return out;
}

/** What is wrong with the VS Code adapter's output for an event, in the event's harness: Local's keys, or Copilot's on the Agent Host. */
export function copilotVscodeOutputProblems(event: Pick<HookEventV2, 'dialect' | 'eventName' | 'toolUseId' | 'toolName'>, stdout: string): string[] {
  return copilotVscodeHarnessOf(event) === 'agent-host' ? copilotCliOutputProblems(event.eventName, stdout) : copilotVscodeLocalOutputProblems(event.eventName, stdout);
}

const VSCODE_OUTPUT_REWRITE_NOT_DOCUMENTED = 'Govern Agents: VS Code\'s Local harness documents no tool-output rewrite, so the redacted tool output was not applied (the original stays in the session)';

/**
 * The VS Code agent mode v2 adapter, on the record's `copilot-vscode` entry (keyed by the VS Code
 * version; the payload carries none, so the newest recorded one). Both harnesses, told apart by the payload (see the
 * section comment): the Local harness in VS Code's own Local format, the Agent Host in Copilot's. `copilotVscodeHooks`
 * is the one with the committed record.
 */
export function createCopilotVscodeHooks(opts: CopilotCliAdapterOptions = {}): HookAdapterV2 {
  const record = opts.capabilities ?? CAPABILITIES;
  const caps = (): ResolvedCapabilities | undefined => capabilitiesFor(COPILOT_VSCODE_RUNTIME, undefined, record);
  // The Agent Host runs Copilot's hooks: Copilot's output, with Copilot's flat deny.
  const agentHost = createCopilotHooks(COPILOT_VSCODE_RUNTIME, opts, COPILOT_CLI_RUNTIME);

  /** The Local harness's deny for an event; without one (or in another dialect), the PreToolUse recipe. */
  const localDeny = (event: HookEventV2 | undefined, why: string): HookOutput => {
    if (!ours(event) || event.phase === 'pre') return denyRecipe(COPILOT_VSCODE_RUNTIME, why);
    switch (event.phase) {
      case 'post':
        return event.eventName === 'PostToolUse' ? print({ decision: 'block', reason: why }, why, 2) : print(undefined, why, 2);
      case 'prompt':
      case 'session-start':
        return print(undefined, why, 2);
      default:
        return nothing(why);
    }
  };

  /** 1.11: a deny also carries the pending line as `additionalContext` only where the record observed such a deny blocking. */
  const localPreDeny = (d: HookDecisionV2, event: HookEventV2, fallback: string): HookOutput => {
    const why = reasonOrFallback(d.reason, fallback);
    const context = blocking(d.outcome) && typeof d.additionalContext === 'string' && d.additionalContext.trim() !== '' ? d.additionalContext : null;
    if (!context || event.eventName !== 'PreToolUse' || !denyContextWorks(caps(), 'additionalContext')) return localDeny(event, why);
    return print({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: why, additionalContext: context } }, why, 2);
  };

  const localOutput = (d: HookDecisionV2, event: HookEventV2): HookOutput => {
    switch (event.phase) {
      case 'pre': {
        // Never `ask`: a gated call is a deny here (the hook has already waited when it gets `wait`).
        if (blocking(d.outcome)) return localPreDeny(d, event, DENY_FALLBACK);
        if (d.outcome === 'ask') return localPreDeny(d, event, ASK_FALLBACK);
        if (!isPlainObject(d.updatedInput)) return nothing();
        if (!rewriteWorks(caps(), 'input', rewriteSurfaceFor(event.family), 'updatedInput')) return nothing(inputRewriteDropped(COPILOT_VSCODE_RUNTIME, 'updatedInput'));
        return print({ hookSpecificOutput: { hookEventName: 'PreToolUse', updatedInput: d.updatedInput } }, '', 0);
      }
      case 'post':
        if (blocking(d.outcome)) return localDeny(event, reasonOrFallback(d.reason, DENY_FALLBACK));
        return d.updatedOutput === undefined ? nothing() : nothing(VSCODE_OUTPUT_REWRITE_NOT_DOCUMENTED);
      case 'prompt':
        return d.outcome === 'allow' ? nothing() : localDeny(event, reasonOrFallback(d.reason, d.outcome === 'ask' ? ASK_FALLBACK : DENY_FALLBACK));
      case 'session-start':
        if (blocking(d.outcome)) return localDeny(event, reasonOrFallback(d.reason, DENY_FALLBACK));
        return typeof d.additionalContext === 'string' && d.additionalContext.trim() !== '' && event.eventName === 'SessionStart'
          ? print({ hookSpecificOutput: { hookEventName: 'SessionStart', additionalContext: d.additionalContext } }, '', 0)
          : nothing();
      default:
        return blocking(d.outcome) ? nothing(reasonOrFallback(d.reason, DENY_FALLBACK)) : nothing();
    }
  };

  return {
    toEvent: (input) => readCopilotEvent(COPILOT_VSCODE_RUNTIME, input),
    toOutput(d, event) {
      if (event) d = withLeaseRewrite(d, event);
      if (!ours(event)) return d.outcome === 'allow' ? nothing() : localDeny(undefined, reasonOrFallback(d.reason, d.outcome === 'ask' ? ASK_FALLBACK : DENY_FALLBACK));
      return copilotVscodeHarnessOf(event) === 'agent-host' ? agentHost.toOutput(d, event) : localOutput(d, event);
    },
    refusal(reason, event) {
      if (ours(event) && copilotVscodeHarnessOf(event) === 'agent-host') return agentHost.refusal(reason, event);
      return localDeny(ours(event) ? event : undefined, reasonOrFallback(reason, DENY_FALLBACK));
    },
  };
}

/**
 * The runtime `governagents hook copilot-cli` answers and routes a payload as.
 * The Copilot user file (`~/.copilot/hooks/governagents.json`) and `policy.d` name `hook copilot-cli`, and VS Code's Local
 * harness reads the user file too: a VS Code Local tool payload (`isVscodeLocalToolPayload`) goes to VS Code's adapter
 * and route when that runtime is admitted (`admitted`, `HOOK_ADAPTER_RUNTIMES` by default). Everything else stays
 * Copilot CLI's, which includes VS Code's Agent Host: it sends Copilot's payloads, no field tells it from Copilot CLI,
 * so its calls through `policy.d` are labelled `copilot-cli` and signed with that agent (the guide and the console say
 * so). Either way the call gets the full floor; only the label, the agent key and the output dialect differ.
 */
export function copilotCliFileRuntime(payload: unknown, admitted: readonly string[] = HOOK_ADAPTER_RUNTIMES): typeof COPILOT_VSCODE_RUNTIME | typeof COPILOT_CLI_RUNTIME {
  return isVscodeLocalToolPayload(payload) && admitted.includes(COPILOT_VSCODE_RUNTIME) ? COPILOT_VSCODE_RUNTIME : COPILOT_CLI_RUNTIME;
}

// ---------------------------------------------------------------------------
// One repository file, two surfaces
// ---------------------------------------------------------------------------

/**
 * Which surface sent a payload that arrived through the repository file
 * `.github/hooks/governagents.json`, which names `hook copilot-cloud-agent` and which the VS Code Local
 * harness reads too (code.visualstudio.com hooks reference: `.github/hooks/*.json`). Read from the
 * payload alone, never from the environment:
 *
 *   - VS Code's Local harness documents `tool_use_id` as a required PreToolUse and PostToolUse input
 *     (code.visualstudio.com/docs/agents/reference/hooks-reference, read 2026-10-16);
 *   - GitHub documents no tool-call id on any Copilot payload, cloud agent included (the PascalCase
 *     PreToolUse input is `hook_event_name`, `session_id`, `timestamp`, `cwd`, `tool_name`,
 *     `tool_input`; docs.github.com/en/copilot/reference/hooks-reference, read 2026-10-16), and says
 *     no field identifies the surface.
 *
 * So a Claude-compatible tool event carrying a non-empty `tool_use_id` and a tool name that is not Copilot's
 * is the VS Code Local harness's; anything else is the cloud agent's (VS Code's Copilot engine included, which
 * sends the id with Copilot's tool names). Documented, not captured (capabilities.json `copilot-cloud-agent` finding
 * `repo-file-surface-detection`): a cloud-agent capture that carries a `tool_use_id` breaks the rule,
 * and the first sandbox run checks it. Non-tool events (SessionStart, UserPromptSubmit)
 * carry no such field; the repository file registers neither.
 */
export function copilotRepoFileSurface(payload: unknown): 'copilot-vscode' | typeof COPILOT_CLOUD_AGENT_RUNTIME {
  // The one rule, shared with the Copilot user file (`isVscodeLocalToolPayload`, `copilotCliFileRuntime`).
  return isVscodeLocalToolPayload(payload) ? 'copilot-vscode' : COPILOT_CLOUD_AGENT_RUNTIME;
}

/**
 * The runtime `governagents hook copilot-cloud-agent` answers and routes a payload as: VS Code's own
 * (`copilot-vscode`, with its adapter and its route) when the payload is VS Code's and that runtime's
 * adapter is admitted (`admitted`, `HOOK_ADAPTER_RUNTIMES` by default; admits it), otherwise the
 * cloud agent's. Before this feature a VS Code Local call from the repository file was labelled as a cloud-agent
 * call (the fallback, reported in the PR); a binary built before this feature still does that.
 * Either way the call gets the full floor; only the label and the output dialect differ.
 */
export function copilotRepoFileRuntime(payload: unknown, admitted: readonly string[] = HOOK_ADAPTER_RUNTIMES): 'copilot-vscode' | typeof COPILOT_CLOUD_AGENT_RUNTIME {
  const surface = copilotRepoFileSurface(payload);
  return surface === 'copilot-vscode' && admitted.includes('copilot-vscode') ? 'copilot-vscode' : COPILOT_CLOUD_AGENT_RUNTIME;
}

/** The Copilot CLI v2 adapter on the committed capabilities record. */
export const copilotCliHooks: HookAdapterV2 = createCopilotCliHooks();

/** The Copilot cloud agent v2 adapter on the committed capabilities record. */
export const copilotCloudAgentHooks: HookAdapterV2 = createCopilotCloudAgentHooks();

/** The VS Code agent mode v2 adapter on the committed capabilities record. */
export const copilotVscodeHooks: HookAdapterV2 = createCopilotVscodeHooks();

/**
 * The runtime a payload is answered and sent as, for the runtime `governagents hook` was invoked as
 * (`invoked`): the repository file's (`copilotRepoFileRuntime`), the Copilot user file's and `policy.d`'s
 * (`copilotCliFileRuntime`), and otherwise the invoked runtime itself (`hook copilot-vscode` from the 5.10 plugin needs
 * no detection). From the payload alone, never the environment. The heartbeat `payloadRuntime` reads this.
 */
export function copilotPayloadRuntime(invoked: string, payload: unknown, admitted: readonly string[] = HOOK_ADAPTER_RUNTIMES): string {
  if (invoked === COPILOT_CLOUD_AGENT_RUNTIME) return copilotRepoFileRuntime(payload, admitted);
  if (invoked === COPILOT_CLI_RUNTIME) return copilotCliFileRuntime(payload, admitted);
  return invoked;
}

/** VS Code's documented Local harness hook timeout, when the record gives none (code.visualstudio.com/docs/agents/reference/hooks-reference, read 2026-10-17: "The default is 30 seconds"). */
export const VSCODE_LOCAL_DEFAULT_TIMEOUT_SECONDS = 30;

/** The capabilities.json `copilot-vscode` finding: does the Local harness honour a Copilot-format file's `timeoutSec`? */
export const COPILOT_FORMAT_TIMEOUTSEC_FINDING = 'copilot-format-timeoutsec';

/**
 * How long VS Code's Local harness may let a hook from a Copilot-format file run (the Copilot
 * user file and the repository file, both `timeoutSec: 600`), or null when the file's own timeout is known to hold.
 *
 * VS Code documents only its own `timeout` key (default 30 s), and says it maps a Copilot file's property names without
 * naming `timeoutSec` (code.visualstudio.com/docs/copilot/customization/hooks and docs/agents/reference/hooks-reference,
 * read 2026-10-17). If it ignores `timeoutSec`, it kills the hook at 30 s and the Local harness lets the call proceed,
 * so a gated call would run unapproved. Until every VS Code version that records `copilot-format-timeoutsec` answers
 * `yes`, this is the Local harness's default (the record's observed value, else its documented one, else 30 s), and
 * `governagents hook` caps its wait for such a payload by it: it denies with the approval id and the pending line before
 * VS Code's timeout. The 5.10 plugin's own entries (VS Code format, `timeout`) are not capped.
 */
export function vscodeCopilotFormatTimeoutCap(record: CapabilitiesFile = CAPABILITIES): number | null {
  const versions = Object.values(record.runtimes['copilot-vscode']?.versions ?? {});
  const answers = versions.map((v) => v.findings?.[COPILOT_FORMAT_TIMEOUTSEC_FINDING]?.answer).filter((a) => a !== undefined);
  if (answers.length > 0 && answers.every((a) => a === 'yes')) return null;
  const seconds = versions
    .map((v) => {
      const d = v.vscode?.harnesses?.local?.hookTimeout?.defaultSeconds;
      const n = typeof d?.value === 'number' ? d.value : d?.documented?.value;
      return typeof n === 'number' && n > 0 ? n : undefined;
    })
    .filter((n): n is number => n !== undefined);
  return seconds.length ? Math.min(...seconds) : VSCODE_LOCAL_DEFAULT_TIMEOUT_SECONDS;
}
