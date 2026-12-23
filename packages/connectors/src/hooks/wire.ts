/**
 * The hook's wire format (and §4 "What data reaches
 * Govern Agents' servers").
 *
 * The compiled `governagents hook` (`packages/cli/src/hook/wire-payload.ts`)
 * builds what it sends from this table, and the server
 * (`packages/mcp-gateway/src/hooks.ts`, `hook-local.ts`) reads the same
 * shapes back. Pure and cedar-free: only `./event`, `./ecd` and the
 * `@governagents/policy/commands` subpath.
 *
 * The allowlist is keyed by runtime (the `<runtime>` of
 * `governagents hook <runtime>`, which is also the route
 * `POST /t/{slug}/hooks/{runtime}` whose adapter reads the payload), then by
 * the event name the runtime's adapter reports (`HookEventV2.eventName`).
 * Each runtime has an envelope (the fields every one of its events may
 * carry: the event name, the session, the working directory and the fields
 * the dialect is detected by) and one rule per event. A field a rule does not
 * name is not sent. The fields of every entry are the fields the runtime's
 * HookAdapter v2 reads (`./claude.ts`, `./cursor.ts`, `./codex.ts`), which follow the
 * vendors' hook references; nothing here names a field those references do
 * not document.
 *
 * Adding a runtime:
 * add its key to `WIRE_ALLOWLISTS` with the fields its adapter reads, per
 * event. Until it has an entry, every event the runtime's adapter governs
 * (phase `pre`, `post`, `prompt` or `permission-request`) is refused by the
 * hook before anything is sent (`wireRuleFor` returns null), so a new
 * runtime can never send its raw payload by default.
 * `packages/connectors/test/hook-wire.test.ts` checks every governed event
 * of every adapter has a rule, and no rule names a never-sent field.
 *
 * Per field (`WireFieldTreatment`):
 *   - `keep`: sent as received, after the local secret scan replaced
 *     every secret with its fingerprint token;
 *   - `cwd`: the working directory, sent relative to the workspace root the
 *     hook found (`.` for the root itself), the root with the home directory
 *     replaced by `~` (`homeRelative`);
 *   - `tool-input`: the tool's input, by tool family: a shell command keeps
 *     only the fields `shellInput` names (the command), and its numbers and
 *     booleans; a file write or delete keeps its path fields, numbers and
 *     booleans, and every other string becomes a `WireContentSummary`
 *     (SHA-256, size, fingerprints and redacted excerpts of at most
 *     `WIRE_EXCERPT_MAX_BYTES` around each finding), with a patch tool's
 *     patch text reduced to the header lines that name its files
 *     (`patchSkeleton`, so the server still reads the targets) beside its
 *     summary (`WIRE_PATCH_FIELD`); every other family keeps its input;
 *   - `hash`: a content summary with no excerpts (Cursor `beforeReadFile`'s
 *     `content`, a failed tool's error text).
 * Never sent, whatever a rule says (`WIRE_NEVER_SENT`): the payload's
 * identity fields, transcript paths, scratch directories and model names.
 * The hook adds its own fields beside the runtime's (`WIRE_HOOK_FIELDS`).
 */
import { AGENT_DEFINITION_MAX_BYTES, MAX_PATCH_BYTES, patchHeaderLines } from '@governagents/policy/commands';
import { codexSessionFields } from './codex';
import { ecdHashText } from './ecd';
import type { HookEventRuntime, HookPhase } from './event';

/** The version of the content summary and excerpt shapes below. */
export const WIRE_FORMAT_VERSION = 1 as const;

export type WireFieldTreatment = 'keep' | 'cwd' | 'tool-input' | 'hash';
/** A shell tool input's string field: kept as typed (the command), or a path with the home directory replaced by `~`. */
export type WireShellInputTreatment = 'keep' | 'home-path';

export interface WireEventRule {
  /** The event's own fields besides the runtime's envelope. */
  fields: Readonly<Record<string, WireFieldTreatment>>;
  /**
   * For a `tool-input` field of the shell family: the string (or argv) fields kept, and how.
   * Every other string, object and array in the input is dropped (the model-written
   * `description`, for one); numbers and booleans (`timeout`, `run_in_background`) are kept.
   */
  shellInput?: Readonly<Record<string, WireShellInputTreatment>>;
}

export interface WireRuntimeRules {
  /** Fields every event of this runtime may carry. */
  envelope: Readonly<Record<string, WireFieldTreatment>>;
  /** One rule per event name (`HookEventV2.eventName`). */
  events: Readonly<Record<string, WireEventRule>>;
}

/** A resolved rule: the envelope and the event's fields together. */
export interface WireRule {
  fields: Readonly<Record<string, WireFieldTreatment>>;
  shellInput: Readonly<Record<string, WireShellInputTreatment>>;
}

/** The fields the hook sends that are not the runtime's (each split off by the server before the adapter reads the payload). */
export const WIRE_HOOK_FIELDS = [
  
  'swayantra_invocation_id',
  'swayantra_approval_id',
  'swayantra_attempt_id',
  // What the laptop knows.
  'workspace_root',
  'git_branch',
  'swayantra_local_verdicts',
  // The execution-context digest.
  'ecd',
  // A post event's output and a prompt, as summaries.
  'swayantra_output',
  'swayantra_prompt',
  // How a failed run ended (failed, interrupted or timed-out), read on the machine before the error becomes a hash.
  'swayantra_post_result',
  // The home directory, only when the runtime's own fields already name it (`WIRE_HOME_FIELD`).
  'swayantra_home',
  // An agent definition write's secret-free text, the file it replaces and its link facts (`WIRE_AGENT_DEFINITIONS_FIELD`).
  'swayantra_agent_definitions',
  // How the run was started, as a fixed vocabulary (`--run-label`, the runtime's and CI's own signals).
  'swayantra_run',
  // The copy of the project saved before a risky command (`WIRE_UNDO_FIELD`): counts, its id, or why there is none.
  'swayantra_undo_copy',
] as const;

/**
 * Fields no rule may name (§4 "Never sent"): payload identity (identity comes from enrollment,
 * 1.2), transcript paths, scratch directories and model names. `hook-wire.test.ts` checks the table.
 */
export const WIRE_NEVER_SENT: readonly string[] = Object.freeze([
  'user',
  'user_email',
  'swayantra_agent',
  'transcript_path',
  'scratchpad_dir',
  'model',
  'model_id',
  'model_params',
  'subagent_model',
]);

/** The phases whose events must have a rule to be sent; any other event (phase `other`) is sent as its envelope only. */
export const WIRE_GOVERNED_PHASES: ReadonlySet<HookPhase> = new Set(['pre', 'post', 'prompt', 'permission-request']);

const CLAUDE_TOOL: Readonly<Record<string, WireFieldTreatment>> = Object.freeze({ tool_name: 'keep', tool_use_id: 'keep', tool_input: 'tool-input' });
const CLAUDE_SHELL_INPUT: Readonly<Record<string, WireShellInputTreatment>> = Object.freeze({ command: 'keep' });

/**
 * Claude Code (code.claude.com/docs/en/hooks, read 2026-10-15; the fields `./claude.ts` reads).
 * Envelope: `hook_event_name`, `session_id`, `cwd` and `permission_mode` (which tells the
 * `claude` dialect from `claude-compatible`, `./dialect.ts`). Not sent: `transcript_path`,
 * `scratchpad_dir`, `prompt_id`, `permission_suggestions`, `duration_ms`, `model` and every
 * other field. The output fields (`tool_response`) are removed by before this table applies
 * and travel as `swayantra_output`.
 */
const CLAUDE_EVENTS: Readonly<Record<string, WireEventRule>> = Object.freeze({
  PreToolUse: { fields: CLAUDE_TOOL, shellInput: CLAUDE_SHELL_INPUT },
  PermissionRequest: { fields: CLAUDE_TOOL, shellInput: CLAUDE_SHELL_INPUT },
  PostToolUse: { fields: CLAUDE_TOOL, shellInput: CLAUDE_SHELL_INPUT },
  PostToolUseFailure: { fields: { ...CLAUDE_TOOL, error: 'hash', is_interrupt: 'keep' }, shellInput: CLAUDE_SHELL_INPUT },
  // The prompt goes on to the minimisation, which sends only its fingerprint tokens.
  UserPromptSubmit: { fields: { prompt: 'keep' } },
  // Answered by the hook itself (1.4); listed so the table covers every governed phase.
  SessionStart: { fields: { source: 'keep' } },
});

/** The fields Cursor adds to an imported Claude Code payload that its adapter reads (`./claude.ts`, `hookSource: 'claude-import'`). */
const CURSOR_IMPORT_ENVELOPE: Readonly<Record<string, WireFieldTreatment>> = Object.freeze({ cursor_version: 'keep', generation_id: 'keep', conversation_id: 'keep' });

const CURSOR_TOOL: Readonly<Record<string, WireFieldTreatment>> = Object.freeze({ tool_name: 'keep', tool_use_id: 'keep', tool_input: 'tool-input' });
const CURSOR_SHELL_INPUT: Readonly<Record<string, WireShellInputTreatment>> = Object.freeze({ command: 'keep', working_directory: 'home-path' });
/**
 * The Cursor IDE 3.24 release notes (cursor.com/docs/release-notes/ide, 9 October 2026) say "Shell and
 * MCP execution hooks now receive a `tool_use_id` that matches the `preToolUse` event"; the server pairs the two pre
 * events of one call by it (`packages/mcp-gateway/src/hook-same-call.ts`), and a post event by it as `correlation_ref`.
 */
const CURSOR_EXECUTION_ID: Readonly<Record<string, WireFieldTreatment>> = Object.freeze({ tool_use_id: 'keep' });
const CURSOR_MCP: Readonly<Record<string, WireFieldTreatment>> = Object.freeze({ tool_name: 'keep', mcp_server_name: 'keep', tool_input: 'tool-input', ...CURSOR_EXECUTION_ID });

/**
 * Cursor (cursor.com/docs/agent/hooks, read 2026-10-15; the fields `./cursor.ts` reads).
 * Envelope: `hook_event_name`, `cursor_version` (the dialect marker), `conversation_id`,
 * `session_id`, `generation_id` (the double-registration key) and `cwd` (the hook writes
 * the adapter's working directory there, which falls back to the first of `workspace_roots`).
 * Not sent: `model`, `user_email`, `transcript_path`, `workspace_roots`, `attachments`,
 * `agent_message`, an MCP server's `command`, `url` and `mcp_server_url`, `duration` and every
 * other field. The Claude Code events are the payloads of a Claude Code hook Cursor imported.
 */
const CURSOR_EVENTS: Readonly<Record<string, WireEventRule>> = Object.freeze({
  preToolUse: { fields: CURSOR_TOOL, shellInput: CURSOR_SHELL_INPUT },
  postToolUse: { fields: CURSOR_TOOL, shellInput: CURSOR_SHELL_INPUT },
  postToolUseFailure: { fields: { ...CURSOR_TOOL, error_message: 'hash', failure_type: 'keep', is_interrupt: 'keep' }, shellInput: CURSOR_SHELL_INPUT },
  beforeShellExecution: { fields: { command: 'keep', ...CURSOR_EXECUTION_ID } },
  afterShellExecution: { fields: { command: 'keep', ...CURSOR_EXECUTION_ID } },
  beforeMCPExecution: { fields: CURSOR_MCP },
  afterMCPExecution: { fields: CURSOR_MCP },
  // The path itself, not only its class (§4's row says "path class, hash and verdict"): the server classifies the read
  // from it (`secrets.read` of `~/.ssh` or `~/.swayantra/keys`, `outsideWorkspace`, the tenant's path rules), and the
  // hook cannot vouch for a class it computed. Under home it travels with `swayantra_home`, as every absolute path does.
  beforeReadFile: { fields: { file_path: 'keep', content: 'hash' } },
  afterFileEdit: { fields: { file_path: 'keep' } },
  beforeSubmitPrompt: { fields: { prompt: 'keep' } },
  sessionStart: { fields: { composer_mode: 'keep', is_background_agent: 'keep' } },
  // A Claude Code hook Cursor imported (Claude Code's own fields; Cursor's go in the envelope).
  PreToolUse: { fields: { ...CLAUDE_TOOL, permission_mode: 'keep' }, shellInput: CLAUDE_SHELL_INPUT },
  PermissionRequest: { fields: { ...CLAUDE_TOOL, permission_mode: 'keep' }, shellInput: CLAUDE_SHELL_INPUT },
  PostToolUse: { fields: { ...CLAUDE_TOOL, permission_mode: 'keep' }, shellInput: CLAUDE_SHELL_INPUT },
  PostToolUseFailure: { fields: { ...CLAUDE_TOOL, permission_mode: 'keep', error: 'hash', is_interrupt: 'keep' }, shellInput: CLAUDE_SHELL_INPUT },
  UserPromptSubmit: { fields: { prompt: 'keep', permission_mode: 'keep' } },
  SessionStart: { fields: { source: 'keep', permission_mode: 'keep' } },
});

const CODEX_TOOL: Readonly<Record<string, WireFieldTreatment>> = Object.freeze({ tool_name: 'keep', tool_use_id: 'keep', tool_input: 'tool-input' });
/** A Codex shell input: the command, plus the fields `capabilities.json` lists as marking a terminal or stdin session (`codexSessionFields`; none yet), so the server reads the same session the hook read. */
const CODEX_SHELL_INPUT: Readonly<Record<string, WireShellInputTreatment>> = Object.freeze({ command: 'keep', ...Object.fromEntries(codexSessionFields().map((f) => [f.field, 'keep' as const])) });

/**
 * Codex (learn.chatgpt.com/docs/hooks, read 2026-10-16; the fields `./codex.ts`
 * reads). Envelope: `hook_event_name`, `session_id`, `cwd` and `permission_mode`. Per event:
 * PreToolUse and PostToolUse `tool_name`, `tool_use_id` and `tool_input`; PermissionRequest
 * `tool_name` and `tool_input` (Codex sends no `tool_use_id` there); UserPromptSubmit `prompt`
 * (the minimisation then sends only its fingerprint tokens). Not sent: `transcript_path`,
 * `model`, `turn_id`, `tool_response` (removed by before this table applies and sent as
 * `swayantra_output`), a PermissionRequest's `tool_input.description` on a shell call (a string
 * the shell rule drops; on a patch it is summarised like any other content) and every other field.
 */
const CODEX_EVENTS: Readonly<Record<string, WireEventRule>> = Object.freeze({
  PreToolUse: { fields: CODEX_TOOL, shellInput: CODEX_SHELL_INPUT },
  PermissionRequest: { fields: { tool_name: 'keep', tool_input: 'tool-input' }, shellInput: CODEX_SHELL_INPUT },
  PostToolUse: { fields: CODEX_TOOL, shellInput: CODEX_SHELL_INPUT },
  UserPromptSubmit: { fields: { prompt: 'keep' } },
});

const COPILOT_PASCAL_TOOL: Readonly<Record<string, WireFieldTreatment>> = Object.freeze({ tool_name: 'keep', tool_use_id: 'keep', tool_input: 'tool-input' });
const COPILOT_CAMEL_TOOL: Readonly<Record<string, WireFieldTreatment>> = Object.freeze({ toolName: 'keep', toolArgs: 'tool-input' });
const COPILOT_SHELL_INPUT: Readonly<Record<string, WireShellInputTreatment>> = Object.freeze({ command: 'keep' });

/**
 * GitHub Copilot CLI (docs.github.com/en/copilot/reference/hooks-reference, read
 * 2026-10-16; the fields `./copilot.ts` reads). Envelope: both dialects' common fields,
 * `hook_event_name`, `session_id` and `sessionId`, `cwd`, and `timestamp`, which the dialect is
 * detected by (`./dialect.ts`: a PascalCase payload with a `timestamp` and no `permission_mode` is
 * Claude-compatible; a camelCase one has a numeric `timestamp`). Per event, PascalCase:
 * PreToolUse and PostToolUse `tool_name`, `tool_use_id` (VS Code's Local harness sends one through
 * this file) and `tool_input`; PostToolUseFailure the same plus `error` as a hash; UserPromptSubmit
 * `prompt`; SessionStart `source`. camelCase, which
 * names no event, so every field the adapter infers the event from is kept: preToolUse `toolName`
 * and `toolArgs` (a JSON string, minimised as the object it holds and sent as a string again);
 * postToolUse also `toolResult` as a hash (no excerpts), which marks it as a post event on the
 * server; postToolUseFailure `error` as a hash; userPromptSubmitted `prompt`; sessionStart
 * `source`. Not sent: `tool_result` (removed by before this table applies and sent as
 * `swayantra_output`), `transcript_path` and `transcriptPath`, `initial_prompt` and `initialPrompt`
 * (prompt text), and every other field. PermissionRequest is phase `other` (`./copilot.ts`): its
 * envelope only.
 */
const COPILOT_CLI_EVENTS: Readonly<Record<string, WireEventRule>> = Object.freeze({
  PreToolUse: { fields: COPILOT_PASCAL_TOOL, shellInput: COPILOT_SHELL_INPUT },
  PostToolUse: { fields: COPILOT_PASCAL_TOOL, shellInput: COPILOT_SHELL_INPUT },
  PostToolUseFailure: { fields: { ...COPILOT_PASCAL_TOOL, error: 'hash' }, shellInput: COPILOT_SHELL_INPUT },
  UserPromptSubmit: { fields: { prompt: 'keep' } },
  // Answered by the hook itself (1.4); listed so the table covers every governed phase.
  SessionStart: { fields: { source: 'keep' } },
  preToolUse: { fields: COPILOT_CAMEL_TOOL, shellInput: COPILOT_SHELL_INPUT },
  postToolUse: { fields: { ...COPILOT_CAMEL_TOOL, toolResult: 'hash' }, shellInput: COPILOT_SHELL_INPUT },
  postToolUseFailure: { fields: { ...COPILOT_CAMEL_TOOL, error: 'hash' }, shellInput: COPILOT_SHELL_INPUT },
  userPromptSubmitted: { fields: { prompt: 'keep' } },
  sessionStart: { fields: { source: 'keep' } },
});

/**
 * The allowlist, by runtime. This adds `codex`, `copilot-cli`, `copilot-vscode` and
 * `copilot-cloud-agent` here, each with
 * the fields its adapter reads per event; a runtime without an entry sends no governed event.
 */
export const WIRE_ALLOWLISTS: Readonly<Partial<Record<HookEventRuntime, WireRuntimeRules>>> = Object.freeze({
  'claude-code': {
    envelope: { hook_event_name: 'keep', session_id: 'keep', cwd: 'cwd', permission_mode: 'keep' },
    events: CLAUDE_EVENTS,
  },
  cursor: {
    envelope: { hook_event_name: 'keep', conversation_id: 'keep', session_id: 'keep', generation_id: 'keep', cursor_version: 'keep', cwd: 'cwd', ...CURSOR_IMPORT_ENVELOPE },
    events: CURSOR_EVENTS,
  },
  codex: {
    envelope: { hook_event_name: 'keep', session_id: 'keep', cwd: 'cwd', permission_mode: 'keep' },
    events: CODEX_EVENTS,
  },
  'copilot-cli': {
    envelope: { hook_event_name: 'keep', session_id: 'keep', sessionId: 'keep', timestamp: 'keep', cwd: 'cwd' },
    events: COPILOT_CLI_EVENTS,
  },
  // VS Code agent mode. The Local harness sends VS Code's own PascalCase payloads, whose fields the Copilot table
  // already names (`hook_event_name`, `session_id`, `timestamp`, `cwd`, and `tool_name`, `tool_use_id`, `tool_input` on
  // PreToolUse and PostToolUse; `prompt`; `source`; code.visualstudio.com/docs/agents/reference/hooks-reference, read
  // 2026-10-17); its `tool_response` is taken out by before this table applies and sent as `swayantra_output`, and
  // its `transcript_path` is never sent. The Agent Host sends Copilot's payloads (both dialects). One table for both.
  'copilot-vscode': {
    envelope: { hook_event_name: 'keep', session_id: 'keep', sessionId: 'keep', timestamp: 'keep', cwd: 'cwd' },
    events: COPILOT_CLI_EVENTS,
  },
  // The cloud agent sends Copilot CLI's payloads (one format for both surfaces, hooks reference, read 2026-10-16),
  // and its adapter reads the same fields, so it gets the same table.
  'copilot-cloud-agent': {
    envelope: { hook_event_name: 'keep', session_id: 'keep', sessionId: 'keep', timestamp: 'keep', cwd: 'cwd' },
    events: COPILOT_CLI_EVENTS,
  },
});

const own = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);

/**
 * The rule for one event of `runtime`: its envelope and its event fields. An event without an
 * entry is sent as its envelope when its phase is not governed (`other`: Stop, Notification, …,
 * which the server ignores), and refused (null) when it is.
 */
export function wireRuleFor(runtime: string, eventName: string, phase: HookPhase): WireRule | null {
  const rules = own(WIRE_ALLOWLISTS, runtime) ? WIRE_ALLOWLISTS[runtime as HookEventRuntime] : undefined;
  if (!rules) return null;
  const event = own(rules.events, eventName) ? rules.events[eventName] : undefined;
  if (!event) return WIRE_GOVERNED_PHASES.has(phase) ? null : { fields: rules.envelope, shellInput: {} };
  return { fields: { ...rules.envelope, ...event.fields }, shellInput: event.shellInput ?? {} };
}

/** Why the hook sends nothing for an event without a rule (it denies, 1.4's fail-closed path). */
export function noWireRuleReason(runtime: string, eventName: string): string {
  return `governagents hook: no field allowlist for ${runtime} ${JSON.stringify(eventName.slice(0, 64))} events, so nothing was sent`;
}

// ---------------------------------------------------------------------------
// Content summaries
// ---------------------------------------------------------------------------

/** The key that marks a content summary (its value is `WIRE_FORMAT_VERSION`). */
export const WIRE_CONTENT_MARK = 'swayantra_content' as const;
/** Each excerpt is at most this many UTF-8 bytes (§4: "a redacted excerpt of at most 512 bytes around each finding"). */
export const WIRE_EXCERPT_MAX_BYTES = 512;
/** At most this many excerpts per summary; the rest are counted (`excerptsOmitted`). */
export const WIRE_MAX_EXCERPTS = 16;
/** At most this many fingerprint tokens per summary. */
export const WIRE_MAX_FINGERPRINTS = 64;
/** A patch tool's input: the patch text becomes `patchSkeleton(text)` and its summary goes here, beside it. */
export const WIRE_PATCH_FIELD = 'swayantra_patch' as const;

/**
 * What a file's content (or a failed tool's error text) becomes on the wire: its SHA-256 (as
 * lower-case base32, `wireHashText`: hex reads to the PII and card detectors as numbers), its
 * UTF-8 size, the fingerprint tokens of the secrets in it, and, for a file write, the redacted
 * excerpts around each finding (secrets as their tokens; other classes as typed, as the local
 * scan leaves them, so the server's DLP still finds their class). `limitExceeded` when part of
 * the content was past the scan limit (1 MiB): the server reads it as its own scan's limit.
 */
export interface WireContentSummary {
  [WIRE_CONTENT_MARK]: typeof WIRE_FORMAT_VERSION;
  sha256: string;
  bytes: number;
  fingerprints: string[];
  excerpts?: string[];
  excerptsOmitted?: number;
  limitExceeded?: true;
}

/** SHA-256 bytes as the wire writes them (52 lower-case base32 characters, the `ecd1` alphabet). */
export function wireHashText(digest: Uint8Array): string {
  return ecdHashText(digest);
}

const B32 = 'abcdefghijklmnopqrstuvwxyz234567';
const WIRE_HASH_RE = /^[a-z2-7]{52}$/;

/** A wire hash back as hex (64 characters), or null when it is not one. */
export function wireHashHex(text: unknown): string | null {
  if (typeof text !== 'string' || !WIRE_HASH_RE.test(text)) return null;
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const ch of text) {
    value = ((value << 5) | B32.indexOf(ch)) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (bytes.length !== 32) return null;
  return bytes.map((b) => b.toString(16).padStart(2, '0')).join('');
}

const isRecord = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);

/** True when `v` is a content summary (its mark, a wire hash and a size). */
export function isWireContentSummary(v: unknown): v is WireContentSummary {
  return isRecord(v) && v[WIRE_CONTENT_MARK] === WIRE_FORMAT_VERSION && typeof v.sha256 === 'string' && WIRE_HASH_RE.test(v.sha256) && typeof v.bytes === 'number' && Number.isSafeInteger(v.bytes) && v.bytes >= 0;
}

/** Every content summary in `value` (a tool input), at most `max`, walking at most 8 levels. */
export function wireContentSummaries(value: unknown, max = 256): WireContentSummary[] {
  const out: WireContentSummary[] = [];
  const walk = (v: unknown, depth: number) => {
    if (out.length >= max || depth > 8 || v === null || typeof v !== 'object') return;
    if (isWireContentSummary(v)) { out.push(v); return; }
    for (const x of Array.isArray(v) ? v : Object.values(v)) walk(x, depth + 1);
  };
  walk(value, 0);
  return out;
}

// ---------------------------------------------------------------------------
// Patches
// ---------------------------------------------------------------------------

/**
 * The lines of a patch the server's patch reader (`patchTargetsFromText` in
 * `@governagents/policy/commands`) reads, and nothing else (`patchHeaderLines`, format-aware): for an `apply_patch` envelope, its `*** ` lines from `*** Begin Patch`
 * through `*** End Patch` (the add, update, delete and move lines, and any other, which the reader
 * refuses); for a unified diff, the `diff --git`, `--- `, `+++ `, `rename from`/`rename to` and
 * `deleted file mode` lines outside its hunks, counted from each `@@` header as `git apply`
 * counts them. Every content line is left out, a removed `-- comment` or an added `++ x` too
 * (which read `--- …` and `+++ …`), so the file contents never travel and the server still reads
 * the same targets. Text over the reader's size limit becomes an envelope the reader refuses, as
 * it refused the original.
 */
export function patchSkeleton(text: string): string {
  if (text.length > MAX_PATCH_BYTES) return '*** Begin Patch\n*** Unreadable: the patch is over the size limit\n*** End Patch';
  return patchHeaderLines(text).join('\n');
}

// ---------------------------------------------------------------------------
// The home directory
// ---------------------------------------------------------------------------

/**
 * The signed-body field that names the home directory: sent only when the runtime's own
 * fields that are sent (a command, a file path) already hold it, so it adds nothing that names the
 * user; the server then expands `~` with it, and classifies those absolute paths exactly as before.
 * Without it the server expands `~` with `WIRE_SYNTHETIC_HOME`.
 */
export const WIRE_HOME_FIELD = 'swayantra_home' as const;
/**
 * The home the server puts under `~` when the hook sent none: home-shaped (`/home/<name>`), so the
 * path classifier treats paths under it as under a home directory, and no real account has it.
 */
export const WIRE_SYNTHETIC_HOME = '/home/~';

/** True when `p` starts at the home directory (`~`, `~/…`, `~\…`). */
export function isHomeAnchored(p: string): boolean {
  return p === '~' || p.startsWith('~/') || p.startsWith('~\\');
}

const trimSep = (p: string) => (p.length > 1 ? p.replace(/[\\/]+$/, '') : p);

/** `p` with a leading `home` replaced by `~` (`/Users/a/x` → `~/x`); unchanged when it is not under `home`. */
export function homeRelative(p: string, home: string | null | undefined): string {
  if (!home || !p) return p;
  const h = trimSep(home);
  if (h === '' || h === '/' || !p.startsWith(h)) return p;
  const rest = p.slice(h.length);
  if (rest === '') return '~';
  return rest[0] === '/' || rest[0] === '\\' ? `~${rest}` : p;
}

/** `p` with a leading `~` replaced by `home`; unchanged when it does not start at home. */
export function expandHome(p: string, home: string): string {
  if (!isHomeAnchored(p)) return p;
  return p === '~' ? trimSep(home) : `${trimSep(home)}${p.slice(1)}`;
}

/** True when `text` holds `home` as a path (followed by a separator, a quote, white space or the end), not as the start of a longer name. */
export function mentionsHome(text: string, home: string | null | undefined): boolean {
  if (!home) return false;
  const h = trimSep(home);
  if (h === '' || h === '/') return false;
  let at = text.indexOf(h);
  while (at >= 0) {
    const next = text[at + h.length];
    if (next === undefined || /[\\/"'\s:;,)\]}]/.test(next)) return true;
    at = text.indexOf(h, at + 1);
  }
  return false;
}

// ---------------------------------------------------------------------------
// Gated excerpts
// ---------------------------------------------------------------------------

/** Bounds on `POST /t/{slug}/agent/approvals/{id}/excerpts`, applied by the hook and enforced by the server. */
export const WIRE_EXCERPT_LIMITS = Object.freeze({
  /** Resolved script bodies per upload. */
  scripts: 8,
  /** UTF-8 bytes of one script's excerpt. */
  scriptBytes: 2_048,
  /** UTF-8 bytes of a Terraform plan summary. */
  planBytes: 4_096,
  /** The whole request body. */
  bodyBytes: 32_768,
  nameChars: 512,
  pathChars: 4_096,
});

/** One resolved script body as the hook uploads it for a gated call: capped and redacted on the laptop, redacted again on the server. */
export interface WireScriptExcerpt {
  /** The indirection kind (`package-script`, `make-recipe`, `script-file`, …). */
  kind: string;
  /** The script, target or file name as the command names it. */
  name: string;
  /** The file it was read from, with the home directory as `~`. */
  path: string;
  /** SHA-256 (hex) of the whole body, as the local verdicts reported it. */
  sha256: string;
  /** The first `scriptBytes` of the body, secrets as fingerprint tokens. */
  text: string;
  /** UTF-8 bytes of the body left out. */
  truncatedBytes: number;
}

/** The upload body: the session that raised the approval, the scripts, and a Terraform plan summary when the hook has one. */
export interface WireApprovalExcerpts {
  v: typeof WIRE_FORMAT_VERSION;
  session_id: string;
  scripts: WireScriptExcerpt[];
  terraformPlan?: { summary: string; planFile: string | null; planFileHash: string | null };
}

// ---------------------------------------------------------------------------
// Agent definitions
// ---------------------------------------------------------------------------

/**
 * The hook context field that carries the report on an agent definition write (maintainer
 * of 17 October 2026 and its change): the one place a file's text leaves the laptop whole. The
 * compiled hook (`packages/cli/src/hook/agent-definitions.ts`) sends an entry only when all of these hold: the local
 * profile says `agentDefinitions.attachContent` (the tenant's setting is not `block`); every target of the call is an
 * `agent-definition` change and nothing else; the (runtime, tool) pair is a row of `WHOLE_FILE_TOOLS`; the local scan
 * found no secret in the text and did not reach its limit; and the text is at most `textBytes`. Anything else sends no
 * entry, and the hook raises `agent.definition-escalation` as a local verdict. The server splits the field off before
 * its adapter and the request hash see the payload (`packages/mcp-gateway/src/hook-local.ts`), binds each text to the
 * call's own content summary by SHA-256 and size, and runs its own inspector. A missing, malformed or unbound
 * report escalates there.
 */
export const WIRE_AGENT_DEFINITIONS_FIELD = 'swayantra_agent_definitions' as const;
/** The version of one entry's shape. */
export const WIRE_AGENT_DEFINITION_VERSION = 1 as const;

/** Bounds on the report, applied by the hook and enforced by the server (`parseWireAgentDefinitions`). */
export const WIRE_AGENT_DEFINITION_LIMITS = Object.freeze({
  /** Entries per report, one per target. A call with more agent definition targets sends none and escalates. */
  entries: 8,
  /** UTF-8 bytes of one text (the new text or the file it replaces): the inspector's own limit. Copilot caps a prompt at 30,000 characters anyway. */
  textBytes: AGENT_DEFINITION_MAX_BYTES,
  /** UTF-8 bytes of every text in the report together. A larger report is not sent, and the call escalates. */
  reportBytes: 4 * AGENT_DEFINITION_MAX_BYTES,
  /** Characters of a path. */
  pathChars: 4_096,
  /** The largest link count an entry may carry. */
  links: 2_147_483_647,
});

/** The file a write or delete replaces, as the hook read it before the call. */
export interface WireAgentDefinitionPrevious {
  /** Whether a file was at the path. */
  exists: boolean;
  /** Its text exactly as read (UTF-8, a BOM kept), when it is a regular file within `textBytes` and its local scan found no secret. */
  text?: string;
  /** It exists, and its text is not sent: too large, not UTF-8, not a regular file, a link, unreadable, or it holds a secret. The server escalates. */
  unreadable?: true;
}

/** One target of the call. */
export interface WireAgentDefinitionEntry {
  v: typeof WIRE_AGENT_DEFINITION_VERSION;
  /** The target's path exactly as the call names it (a `Write`'s `file_path`, a patch header's path). */
  path: string;
  op: 'write' | 'delete';
  /**
   * `write` only: the full text the call carries, exactly as the runtime sent it, so its SHA-256 (`wireHashText`) and
   * UTF-8 size equal the call's own content summary: a Claude Code `Write`'s `content` (summarised in
   * `tool_input.content`), or a Codex `apply_patch` envelope whole (summarised in `tool_input.swayantra_patch`), from which
   * the server takes the path's Add File body itself. A `delete` carries none.
   */
  text?: string;
  previous: WireAgentDefinitionPrevious;
  /** The file, or a folder on its path from the agent folder down (`.claude`, `.claude/agents`, …), is a symbolic link or junction. */
  symlink: boolean;
  /** The file's link count (`nlink`; above 1 is a hard link); 0 when there is no file. */
  links: number;
}

/** A report from untrusted JSON: its entries, or why it is malformed (kept as malformed, which escalates; never thrown). */
export type WireAgentDefinitionsParse = { ok: true; entries: WireAgentDefinitionEntry[] } | { ok: false; reason: string };

const AGENT_DEFINITION_ENTRY_KEYS: ReadonlySet<string> = new Set(['v', 'path', 'op', 'text', 'previous', 'symlink', 'links']);
const AGENT_DEFINITION_PREVIOUS_KEYS: ReadonlySet<string> = new Set(['exists', 'text', 'unreadable']);
// eslint-disable-next-line no-control-regex
const PATH_CONTROL = /[\u0000-\u001f\u007f]/;

/** UTF-8 bytes of `s` as `Buffer.byteLength` counts them (a lone surrogate is three, as it is encoded as U+FFFD). */
export function wireUtf8Bytes(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length && (s.charCodeAt(i + 1) & 0xfc00) === 0xdc00) {
      n += 4;
      i++;
    } else n += 3;
  }
  return n;
}

/**
 * The report from the signed body, checked for shape and bounds: a list of 1 to `entries` entries, each with exactly the
 * fields of `WireAgentDefinitionEntry`, `v` 1, a path named once, a `write` with its text and a `delete` without one, a
 * `previous` that exists with exactly one of `text` or `unreadable` (or does not exist, with neither and a link count of
 * 0), each text within `textBytes` and all of them within `reportBytes`. Anything else is `ok: false`. Total: never throws.
 */
export function parseWireAgentDefinitions(v: unknown): WireAgentDefinitionsParse {
  const bad = (reason: string): WireAgentDefinitionsParse => ({ ok: false, reason });
  const L = WIRE_AGENT_DEFINITION_LIMITS;
  try {
    if (!Array.isArray(v)) return bad('not a list');
    if (v.length === 0) return bad('no entries');
    if (v.length > L.entries) return bad(`more than ${L.entries} entries`);
    const entries: WireAgentDefinitionEntry[] = [];
    const paths = new Set<string>();
    let total = 0;
    for (let i = 0; i < v.length; i++) {
      const e: unknown = v[i];
      const at = `entry ${i}`;
      if (!isRecord(e)) return bad(`${at} is not an object`);
      if (Object.keys(e).some((k) => !AGENT_DEFINITION_ENTRY_KEYS.has(k))) return bad(`${at} has a field the format does not name`);
      if (e.v !== WIRE_AGENT_DEFINITION_VERSION) return bad(`${at}: v must be ${WIRE_AGENT_DEFINITION_VERSION}`);
      if (typeof e.path !== 'string' || e.path === '' || e.path.length > L.pathChars || PATH_CONTROL.test(e.path)) return bad(`${at}: path`);
      if (paths.has(e.path)) return bad(`${at}: a path named twice`);
      paths.add(e.path);
      if (e.op !== 'write' && e.op !== 'delete') return bad(`${at}: op`);
      const hasText = own(e, 'text');
      if (e.op === 'write' ? !hasText || typeof e.text !== 'string' : hasText) return bad(`${at}: text (a write carries its text, a delete none)`);
      const p: unknown = e.previous;
      if (!isRecord(p) || Object.keys(p).some((k) => !AGENT_DEFINITION_PREVIOUS_KEYS.has(k)) || typeof p.exists !== 'boolean') return bad(`${at}: previous`);
      const prevText = own(p, 'text');
      const prevUnreadable = own(p, 'unreadable');
      if (prevUnreadable && p.unreadable !== true) return bad(`${at}: previous.unreadable`);
      if (prevText && typeof p.text !== 'string') return bad(`${at}: previous.text`);
      if (p.exists ? prevText === prevUnreadable : prevText || prevUnreadable) return bad(`${at}: previous (a file that exists has its text or is unreadable; one that does not has neither)`);
      if (typeof e.symlink !== 'boolean') return bad(`${at}: symlink`);
      if (typeof e.links !== 'number' || !Number.isSafeInteger(e.links) || e.links < 0 || e.links > L.links || (!p.exists && e.links !== 0)) return bad(`${at}: links`);
      const textBytes = hasText ? wireUtf8Bytes(e.text as string) : 0;
      const prevBytes = prevText ? wireUtf8Bytes(p.text as string) : 0;
      if (textBytes > L.textBytes || prevBytes > L.textBytes) return bad(`${at}: a text over ${L.textBytes} bytes`);
      total += textBytes + prevBytes;
      if (total > L.reportBytes) return bad(`the texts are over ${L.reportBytes} bytes together`);
      const previous: WireAgentDefinitionPrevious = { exists: p.exists, ...(prevText ? { text: p.text as string } : {}), ...(prevUnreadable ? { unreadable: true as const } : {}) };
      entries.push({ v: WIRE_AGENT_DEFINITION_VERSION, path: e.path, op: e.op, ...(hasText ? { text: e.text as string } : {}), previous, symlink: e.symlink, links: e.links });
    }
    return { ok: true, entries };
  } catch {
    return bad('unreadable');
  }
}
