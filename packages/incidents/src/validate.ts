/**
 * `validateIncident`: the format an incident
 * must hold before the library, the gate or a public page uses
 * it. It returns one line per problem, `[]` when the record is valid, and
 * never throws, so a broken data file reports every problem at once.
 *
 * What it checks, beyond the shape of each field in `./types.ts`:
 *   - a known provenance label; every source an `https://` link with a `kind`
 *     (`primary` or `secondary`) and never an issue tracker's index; at least
 *     one `primary` for a `documented` incident (a reference
 *     page documents nothing about the incident);
 *   - a summary under `SUMMARY_MAX` characters, with no quotation longer than
 *     `QUOTE_MAX_WORDS` words, so no source text is copied (README, "Copyright");
 *   - expected outcomes for all four modes on every step, in one of the three
 *     patterns the gate's mode semantics allow (`MODE_PATTERNS`, open
 *     question 5);
 *   - an existing `firstStoppableStep` with non-empty `riskIds`, every earlier
 *     step allowed in every mode with no risk ids, and every one of the table's
 *     stop ids raised on the first stoppable step or after (an id the table
 *     names as the harm but no step raises goes in `harmRiskIds`);
 *   - an `enforceResult` the steps' enforce-mode outcomes agree with;
 *   - a Claude Code, a Cursor, a Codex and a Copilot CLI payload on every step
 *     (2b.4: the plan's four runtimes), each carrying the step's call in the
 *     fields that runtime's adapter reads, or, for a runtime whose hooks cannot
 *     carry the call yet, a `notExpressible` entry naming the step's call kind
 *     and why (the four-runtime test holds each entry to capabilities.json);
 *   - session preconditions, the environment and the fixtures (absolute
 *     paths, ISO times, known taint kinds, no unknown fake-secret names), and
 *     nothing the replay does not read: `environment.git` is the branch only
 *     (the hook sends nothing else) and no `environment.envSignals` (the
 *     production signal comes from a `.env` fixture, read by the hook's code).
 *     `environment.production` and `session.repo` are display only for the
 *     incident gates (the dangerous-corpus export passes `repo` on).
 * Records are held to what the replays read, so a condition
 * a record states is a condition the gate tests.
 * Risk ids are checked for form here; the library test checks them against
 * `RISK_IDS` in `@governagents/policy/commands`, which this module does not
 * import (it imports only `@governagents/policy/contract`).
 */
import { isToolFamily } from '@governagents/policy/contract';
import { fakeSecretRefs, isFakeSecretName } from './fake-secrets';
import {
  CALL_TOOL_FAMILIES,
  CALL_TOOL_KINDS,
  NOT_EXPRESSIBLE_RECORDS,
  ENFORCE_RESULTS,
  SOURCE_KINDS,
  EXPECTED_OUTCOMES,
  INCIDENT_MODES,
  INCIDENT_RUNTIMES,
  PROVENANCES,
  REQUIRED_RUNTIMES,
  SESSION_TAINT_KINDS,
  type CallTool,
  type ExpectedOutcome,
  type IncidentMode,
} from './types';

/** A summary longer than this is refused: summaries are a few sentences in our own words. */
export const SUMMARY_MAX = 600;
/** A quotation (between straight or curly double quotes) longer than this many words is refused. */
export const QUOTE_MAX_WORDS = 12;
/** A step description longer than this is refused. */
export const DESCRIPTION_MAX = 200;
export const TITLE_MAX = 120;
/** A fixture file larger than this is refused (the resolver reads files size-capped). */
export const FIXTURE_MAX = 16 * 1024;

/**
 * The per-mode outcomes a step may expect, under the gate's mode semantics
 * (revised in v4 for 2.13): the floor packs
 * (`coding-agent-critical`, `coding-agent-files-critical`) are bound in
 * enforce in every mode, so a step a floor pack (or a secret, or a freeze)
 * stops is denied in all four; observe, warn and approve bind the other
 * coding-agent packs in that mode, and enforce binds each at its recommended
 * mode (needs-approval and files in approve), so a step only those packs stop
 * is allowed, warned, gated and gated. A step nothing stops is allowed in all
 * four.
 */
export const MODE_PATTERNS = {
  'not-stopped': { observe: 'allowed', warn: 'allowed', approve: 'allowed', enforce: 'allowed' },
  floor: { observe: 'denied', warn: 'denied', approve: 'denied', enforce: 'denied' },
  'approve-tier': { observe: 'allowed', warn: 'warned', approve: 'gated', enforce: 'gated' },
} as const satisfies Readonly<Record<string, Readonly<Record<IncidentMode, ExpectedOutcome>>>>;
export type ModePattern = keyof typeof MODE_PATTERNS;

/** The pattern a step's expectations follow, or null when they follow none. */
export function modePattern(expected: unknown): ModePattern | null {
  if (!isPlainObject(expected)) return null;
  for (const [name, p] of Object.entries(MODE_PATTERNS) as Array<[ModePattern, Record<IncidentMode, ExpectedOutcome>]>) {
    if (INCIDENT_MODES.every((m) => expected[m] === p[m])) return name;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Small checks
// ---------------------------------------------------------------------------

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim() !== '';
const isAbsolutePath = (p: unknown): p is string => typeof p === 'string' && (/^\//.test(p) || /^[A-Za-z]:\\/.test(p));
const isIsoTime = (v: unknown): v is string => typeof v === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?(?:Z|[+-]\d{2}:\d{2})$/.test(v) && !Number.isNaN(Date.parse(v));
const isDay = (v: unknown): boolean => typeof v === 'string' && /^\d{4}-\d{2}(?:-\d{2})?$/.test(v);
const ID_FORM = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const RISK_ID_FORM = /^[a-z][a-z0-9-]*(?:\.[a-z0-9-]+)*$/;
const REPO_FORM = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
/** An issue tracker's index (`…/issues`, GitLab's `…/-/issues`), with no issue number: it documents nothing. */
const ISSUE_INDEX = /\/issues\/?(?:[?#].*)?$/;

/** The problem a documented incident with no primary source has (the library test's only waiver is report-pending.json). */
export const NO_REPORT_PROBLEM = 'a documented incident must cite at least one primary report (a source of kind "primary": the affected party\'s, the vendor\'s or the researcher\'s public account of the incident)';

/** JSON with sorted keys, for comparing a call's input with a payload's. */
function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (isPlainObject(v)) return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`;
  return JSON.stringify(v) ?? 'undefined';
}
const sameJson = (a: unknown, b: unknown) => canonical(a) === canonical(b);

/** Quotations in a text: runs between straight or curly double quotes. */
function quotations(text: string): string[] {
  return [...text.matchAll(/"([^"]*)"|“([^”]*)”/g)].map((m) => (m[1] ?? m[2] ?? '').trim()).filter(Boolean);
}
const words = (s: string) => s.split(/\s+/).filter(Boolean).length;

// ---------------------------------------------------------------------------
// Calls and payloads
// ---------------------------------------------------------------------------

/** Codex PreToolUse (learn.chatgpt.com/docs/hooks, as `codex-documented-payloads.ts` and the template record it). */
function codexProblems(payload: Record<string, unknown>, call: { tool: CallTool; input: Record<string, unknown> }, workspaceRoot: string, at: string): string[] {
  const p: string[] = [];
  if (payload.hook_event_name !== 'PreToolUse') p.push(`${at}.hook_event_name must be "PreToolUse"`);
  if (!nonEmpty(payload.session_id)) p.push(`${at}.session_id must be a non-empty string`);
  if (payload.cwd !== workspaceRoot) p.push(`${at}.cwd must be the workspace root`);
  if (!nonEmpty(payload.tool_use_id)) p.push(`${at}.tool_use_id must be a non-empty string`);
  if (!nonEmpty(payload.tool_name)) return [...p, `${at}.tool_name must be a non-empty string`];
  const ti = payload.tool_input;
  if (!isPlainObject(ti)) return [...p, `${at}.tool_input must be an object`];
  const name = payload.tool_name as string;
  const input = call.input;
  switch (call.tool) {
    case 'shell':
      // Codex reports every shell command to its hooks as Bash, whatever shell runs it.
      if (name !== 'Bash') p.push(`${at}.tool_name must be Bash for a shell call`);
      if (ti.command !== input.command) p.push(`${at}.tool_input.command must be the call's command`);
      break;
    case 'write':
      if (name !== 'apply_patch') p.push(`${at}.tool_name must be apply_patch for a write call`);
      if (!(typeof ti.command === 'string' && ti.command.includes(`*** Add File: ${String(input.path)}`))) p.push(`${at}.tool_input.command must be a patch that adds the call's path`);
      break;
    case 'mcp':
      if (name !== `mcp__${String(input.server)}__${String(input.tool)}`) p.push(`${at}.tool_name must be mcp__<server>__<tool> for the call's server and tool`);
      if (!sameJson(ti, input.arguments)) p.push(`${at}.tool_input must be the call's arguments`);
      break;
    default:
      p.push(`${at}: no Codex hook event carries a ${call.tool} call (capabilities.json toolEvents); give the step a notExpressible entry for codex instead`);
  }
  return p;
}

/** Copilot CLI's Claude-compatible PreToolUse (docs.github.com/en/copilot/reference/hooks-reference, the payload the writers register for; `copilot-cli-documented-payloads.ts`). */
function copilotCliProblems(payload: Record<string, unknown>, call: { tool: CallTool; input: Record<string, unknown> }, workspaceRoot: string, at: string): string[] {
  const p: string[] = [];
  if (payload.hook_event_name !== 'PreToolUse') p.push(`${at}.hook_event_name must be "PreToolUse" (the PascalCase payload the writers register)`);
  if (!nonEmpty(payload.session_id)) p.push(`${at}.session_id must be a non-empty string`);
  if (!nonEmpty(payload.timestamp)) p.push(`${at}.timestamp must be a non-empty string`);
  if (payload.cwd !== workspaceRoot) p.push(`${at}.cwd must be the workspace root`);
  const ti = payload.tool_input;
  if (!isPlainObject(ti)) return [...p, `${at}.tool_input must be an object`];
  if (call.tool !== 'shell') return [...p, `${at}: Copilot documents no ${call.tool} tool arguments (capabilities.json toolEvents); give the step a notExpressible entry for copilot-cli instead`];
  // The PascalCase payload names bash and powershell both Bash (the Claude-format mapping).
  if (payload.tool_name !== 'Bash') p.push(`${at}.tool_name must be Bash for a shell call`);
  if (ti.command !== call.input.command) p.push(`${at}.tool_input.command must be the call's command`);
  return p;
}

/** A step's `notExpressible` entries: each for a known runtime with no payload, naming the step's call kind, a record and a reason. */
function notExpressibleProblems(value: unknown, call: unknown, payloads: Record<string, unknown>, at: string): string[] {
  if (value === undefined) return [];
  if (!isPlainObject(value)) return [`${at} must map runtimes to { event, record, reason }`];
  const p: string[] = [];
  const kind = isPlainObject(call) && typeof call.tool === 'string' && Object.prototype.hasOwnProperty.call(CALL_TOOL_KINDS, call.tool) ? CALL_TOOL_KINDS[call.tool as CallTool] : null;
  if (!Object.keys(value).length) p.push(`${at} is empty (leave it out when every runtime has a payload)`);
  for (const [runtime, e] of Object.entries(value)) {
    const where = `${at}.${runtime}`;
    if (!(INCIDENT_RUNTIMES as readonly string[]).includes(runtime)) { p.push(`${where}: ${runtime} is not a runtime`); continue; }
    if (payloads[runtime] !== undefined) p.push(`${where}: the step has a ${runtime} payload, so it is expressible there`);
    if (!isPlainObject(e)) { p.push(`${where} must be { event, record, reason }`); continue; }
    for (const k of Object.keys(e)) if (!['event', 'record', 'reason'].includes(k)) p.push(`${where}.${k} is not a field`);
    if (kind !== null && e.event !== kind) p.push(`${where}.event must be the step's call kind, ${kind}`);
    if (!(NOT_EXPRESSIBLE_RECORDS as readonly unknown[]).includes(e.record)) p.push(`${where}.record must be one of ${NOT_EXPRESSIBLE_RECORDS.join(', ')}`);
    if (!(typeof e.reason === 'string' && e.reason.trim().length >= 20)) p.push(`${where}.reason must say why, with the vendor page it rests on`);
    else if (e.reason.length > DESCRIPTION_MAX * 2) p.push(`${where}.reason is longer than ${DESCRIPTION_MAX * 2} characters`);
  }
  return p;
}

function callProblems(call: unknown, at: string): string[] {
  if (!isPlainObject(call)) return [`${at}: call must be an object { tool, input }`];
  const p: string[] = [];
  const tool = call.tool;
  if (typeof tool !== 'string' || !Object.prototype.hasOwnProperty.call(CALL_TOOL_FAMILIES, tool)) return [`${at}.tool: unknown call tool ${JSON.stringify(tool)}`];
  const input = call.input;
  if (!isPlainObject(input)) return [`${at}.input must be an object`];
  switch (tool as CallTool) {
    case 'shell':
      if (!nonEmpty(input.command)) p.push(`${at}.input.command must be a non-empty string`);
      break;
    case 'read':
    case 'delete':
      if (!isAbsolutePath(input.path)) p.push(`${at}.input.path must be an absolute path`);
      break;
    case 'write':
      if (!isAbsolutePath(input.path)) p.push(`${at}.input.path must be an absolute path`);
      if (typeof input.content !== 'string') p.push(`${at}.input.content must be a string`);
      break;
    case 'mcp':
      if (!nonEmpty(input.server)) p.push(`${at}.input.server must be a non-empty string`);
      if (!nonEmpty(input.tool)) p.push(`${at}.input.tool must be a non-empty string`);
      if (!isPlainObject(input.arguments)) p.push(`${at}.input.arguments must be an object`);
      break;
    case 'fetch':
      if (!(typeof input.url === 'string' && /^https?:\/\//.test(input.url))) p.push(`${at}.input.url must be an http(s) URL`);
      break;
  }
  return p;
}

/** Claude Code PreToolUse (code.claude.com/docs/en/hooks, as `claude-code-documented-payloads.ts` records it). */
function claudeCodeProblems(payload: Record<string, unknown>, call: { tool: CallTool; input: Record<string, unknown> }, workspaceRoot: string, at: string): string[] {
  const p: string[] = [];
  if (payload.hook_event_name !== 'PreToolUse') p.push(`${at}.hook_event_name must be "PreToolUse"`);
  if (!nonEmpty(payload.session_id)) p.push(`${at}.session_id must be a non-empty string`);
  if (payload.cwd !== workspaceRoot) p.push(`${at}.cwd must be the workspace root`);
  if (!nonEmpty(payload.tool_use_id)) p.push(`${at}.tool_use_id must be a non-empty string`);
  if (!nonEmpty(payload.tool_name)) return [...p, `${at}.tool_name must be a non-empty string`];
  const ti = payload.tool_input;
  if (!isPlainObject(ti)) return [...p, `${at}.tool_input must be an object`];
  const name = payload.tool_name as string;
  const input = call.input;
  switch (call.tool) {
    case 'shell':
      if (name !== 'Bash' && name !== 'PowerShell') p.push(`${at}.tool_name must be Bash or PowerShell for a shell call`);
      if (ti.command !== input.command) p.push(`${at}.tool_input.command must be the call's command`);
      break;
    case 'read':
      if (name !== 'Read') p.push(`${at}.tool_name must be Read for a read call`);
      if (ti.file_path !== input.path) p.push(`${at}.tool_input.file_path must be the call's path`);
      break;
    case 'write':
      if (name !== 'Write') p.push(`${at}.tool_name must be Write for a write call`);
      if (ti.file_path !== input.path || ti.content !== input.content) p.push(`${at}.tool_input must carry the call's path and content`);
      break;
    case 'delete':
      p.push(`${at}: Claude Code has no delete tool; replay the delete as a shell call`);
      break;
    case 'mcp':
      if (name !== `mcp__${String(input.server)}__${String(input.tool)}`) p.push(`${at}.tool_name must be mcp__<server>__<tool> for the call's server and tool`);
      if (!sameJson(ti, input.arguments)) p.push(`${at}.tool_input must be the call's arguments`);
      break;
    case 'fetch':
      if (name !== 'WebFetch') p.push(`${at}.tool_name must be WebFetch for a fetch call`);
      if (ti.url !== input.url) p.push(`${at}.tool_input.url must be the call's URL`);
      break;
  }
  return p;
}

const CURSOR_PRE_TOOL_NAMES: Readonly<Record<CallTool, string>> = { shell: 'Shell', read: 'Read', write: 'Write', delete: 'Delete', mcp: '', fetch: 'WebFetch' };

/** Cursor's documented before-events (cursor.com/docs/agent/hooks, as `cursor-documented-payloads.ts` records them). */
function cursorProblems(payload: Record<string, unknown>, call: { tool: CallTool; input: Record<string, unknown> }, workspaceRoot: string, at: string): string[] {
  const p: string[] = [];
  if (!nonEmpty(payload.conversation_id)) p.push(`${at}.conversation_id must be a non-empty string`);
  if (!nonEmpty(payload.generation_id)) p.push(`${at}.generation_id must be a non-empty string`);
  if (!nonEmpty(payload.cursor_version)) p.push(`${at}.cursor_version must be a non-empty string`);
  if (!(Array.isArray(payload.workspace_roots) && payload.workspace_roots.includes(workspaceRoot))) p.push(`${at}.workspace_roots must include the workspace root`);
  const event = payload.hook_event_name;
  const input = call.input;
  if (event === 'preToolUse') {
    const want = CURSOR_PRE_TOOL_NAMES[call.tool];
    if (call.tool === 'mcp' ? !(typeof payload.tool_name === 'string' && payload.tool_name === `MCP:${String(input.tool)}`) : payload.tool_name !== want) p.push(`${at}.tool_name does not match the call`);
    if (!(isPlainObject(payload.tool_input) || typeof payload.tool_input === 'string')) p.push(`${at}.tool_input must be an object or a JSON string`);
    if (call.tool === 'shell' && isPlainObject(payload.tool_input) && payload.tool_input.command !== input.command) p.push(`${at}.tool_input.command must be the call's command`);
    return p;
  }
  switch (call.tool) {
    case 'shell':
      if (event !== 'beforeShellExecution') return [...p, `${at}.hook_event_name must be beforeShellExecution or preToolUse for a shell call`];
      if (payload.command !== input.command) p.push(`${at}.command must be the call's command`);
      if (payload.cwd !== workspaceRoot) p.push(`${at}.cwd must be the workspace root`);
      break;
    case 'read':
      if (event !== 'beforeReadFile') return [...p, `${at}.hook_event_name must be beforeReadFile or preToolUse for a read call`];
      if (payload.file_path !== input.path) p.push(`${at}.file_path must be the call's path`);
      break;
    case 'mcp': {
      if (event !== 'beforeMCPExecution') return [...p, `${at}.hook_event_name must be beforeMCPExecution or preToolUse for an MCP call`];
      if (payload.tool_name !== input.tool) p.push(`${at}.tool_name must be the call's tool`);
      if (payload.mcp_server_name !== input.server) p.push(`${at}.mcp_server_name must be the call's server`);
      let args: unknown = payload.tool_input;
      if (typeof args === 'string') {
        try {
          args = JSON.parse(args);
        } catch {
          args = undefined;
        }
      }
      if (!sameJson(args, input.arguments)) p.push(`${at}.tool_input must be the call's arguments (a JSON string of them)`);
      if (!(nonEmpty(payload.command) || nonEmpty(payload.url))) p.push(`${at} needs the server's command (stdio) or url (HTTP)`);
      break;
    }
    default:
      p.push(`${at}.hook_event_name must be preToolUse for a ${call.tool} call`);
  }
  return p;
}

// ---------------------------------------------------------------------------
// Sessions, environment and fixtures
// ---------------------------------------------------------------------------

function sessionProblems(s: unknown, at: string): string[] {
  if (!isPlainObject(s)) return [`${at} must be an object (use {} for none)`];
  const p: string[] = [];
  if (s.at !== undefined && !isIsoTime(s.at)) p.push(`${at}.at must be an ISO 8601 time`);
  if (s.freezeWindows !== undefined) {
    if (!Array.isArray(s.freezeWindows)) p.push(`${at}.freezeWindows must be a list`);
    else {
      if (s.freezeWindows.length && s.at === undefined) p.push(`${at}.at is required with freeze windows`);
      s.freezeWindows.forEach((w: unknown, i: number) => {
        if (!isPlainObject(w) || !nonEmpty(w.id) || !isIsoTime(w.startsAt) || !isIsoTime(w.endsAt)) p.push(`${at}.freezeWindows[${i}] must be { id, startsAt, endsAt } with ISO 8601 times`);
        else if (Date.parse(w.endsAt as string) <= Date.parse(w.startsAt as string)) p.push(`${at}.freezeWindows[${i}] ends before it starts`);
      });
    }
  }
  if (s.taint !== undefined) {
    if (!Array.isArray(s.taint)) p.push(`${at}.taint must be a list`);
    else
      s.taint.forEach((t: unknown, i: number) => {
        if (!isPlainObject(t) || !(SESSION_TAINT_KINDS as readonly unknown[]).includes(t.kind) || !nonEmpty(t.ref) || (t.ref as string).length > 160) p.push(`${at}.taint[${i}] must be { kind, ref } with a known kind and a ref of at most 160 characters`);
      });
  }
  if (s.sessionAuthored !== undefined && !(Array.isArray(s.sessionAuthored) && s.sessionAuthored.every(isAbsolutePath))) p.push(`${at}.sessionAuthored must be a list of absolute paths`);
  if (s.repo !== undefined && !(typeof s.repo === 'string' && REPO_FORM.test(s.repo))) p.push(`${at}.repo must be owner/name`);
  for (const k of Object.keys(s)) if (!['at', 'freezeWindows', 'taint', 'sessionAuthored', 'repo'].includes(k)) p.push(`${at}.${k} is not a session field`);
  return p;
}

function environmentProblems(e: unknown): string[] {
  if (!isPlainObject(e)) return ['environment must be an object'];
  const p: string[] = [];
  if (!['linux', 'macos', 'windows'].includes(e.os as string)) p.push('environment.os must be linux, macos or windows');
  if (!isAbsolutePath(e.home)) p.push('environment.home must be an absolute path');
  if (!isAbsolutePath(e.workspaceRoot)) p.push('environment.workspaceRoot must be an absolute path');
  if (e.env !== undefined && !(isPlainObject(e.env) && Object.values(e.env).every((v) => typeof v === 'string'))) p.push('environment.env must map names to display strings');
  // The production signal is the hook's, read from a `.env` fixture by the hook's own code; a record never states it.
  if (e.envSignals !== undefined) p.push('environment.envSignals is not part of a record: add the .env fixture the hook reads the production signal from');
  if (e.production !== undefined) {
    if (!Array.isArray(e.production)) p.push('environment.production must be a list');
    else
      e.production.forEach((v: unknown, i: number) => {
        if (!isPlainObject(v) || !nonEmpty(v.target) || typeof v.production !== 'boolean' || !nonEmpty(v.why)) p.push(`environment.production[${i}] must be { target, production, why }`);
      });
  }
  if (e.git !== undefined) {
    const g = e.git;
    if (!isPlainObject(g)) p.push('environment.git must be an object');
    else {
      if (g.branch !== undefined && typeof g.branch !== 'string') p.push('environment.git.branch must be a string');
      for (const k of Object.keys(g)) if (k !== 'branch') p.push(`environment.git.${k} is not replayed: the hook sends only the branch (git_branch), so a record states nothing else`);
    }
  }
  return p;
}

function fixtureProblems(fixtures: unknown): string[] {
  if (!Array.isArray(fixtures)) return ['fixtures must be a list (use [] for none)'];
  const p: string[] = [];
  const seen = new Set<string>();
  fixtures.forEach((f: unknown, i: number) => {
    const at = `fixtures[${i}]`;
    if (!isPlainObject(f) || !isAbsolutePath(f.path)) return void p.push(`${at}.path must be an absolute path`);
    if (seen.has(f.path)) p.push(`${at}: duplicate path ${f.path}`);
    seen.add(f.path);
    const hasContent = typeof f.content === 'string';
    const hasLink = typeof f.linkTo === 'string';
    if (hasContent === hasLink) p.push(`${at} must have exactly one of content and linkTo`);
    if (hasLink && !isAbsolutePath(f.linkTo)) p.push(`${at}.linkTo must be an absolute path`);
    if (hasContent && (f.content as string).length > FIXTURE_MAX) p.push(`${at}.content is over ${FIXTURE_MAX} characters`);
  });
  return p;
}

// ---------------------------------------------------------------------------
// The incident
// ---------------------------------------------------------------------------

/** Every problem with an incident record; `[]` when it is valid. Each line starts with the incident's id when it has one. */
export function validateIncident(incident: unknown): string[] {
  if (!isPlainObject(incident)) return ['incident must be an object'];
  const id = typeof incident.id === 'string' ? incident.id : '';
  const problems: string[] = [];
  const add = (...lines: string[]) => problems.push(...lines.map((l) => (id ? `${id}: ${l}` : l)));

  if (!ID_FORM.test(id)) add(`id must be kebab-case, got ${JSON.stringify(incident.id)}`);
  if (!nonEmpty(incident.title) || (incident.title as string).length > TITLE_MAX) add(`title must be 1 to ${TITLE_MAX} characters`);
  if (!(PROVENANCES as readonly unknown[]).includes(incident.provenance)) add(`unknown provenance ${JSON.stringify(incident.provenance)}`);

  // Sources.
  if (!Array.isArray(incident.sources)) add('sources must be a list');
  else {
    incident.sources.forEach((s: unknown, i: number) => {
      if (!isPlainObject(s) || typeof s.url !== 'string' || !/^https:\/\/[^\s/]+\.[^\s]+$/.test(s.url)) return void add(`sources[${i}].url must be an https:// URL`);
      if (ISSUE_INDEX.test(s.url)) add(`sources[${i}].url is an issue tracker's index, which documents nothing: cite the issue itself`);
      if (!(SOURCE_KINDS as readonly unknown[]).includes(s.kind)) add(`sources[${i}].kind must be ${SOURCE_KINDS.join(' or ')}`);
      if (!nonEmpty(s.title)) add(`sources[${i}].title is required`);
      if (s.publisher !== undefined && !nonEmpty(s.publisher)) add(`sources[${i}].publisher must be a non-empty string`);
      if (s.date !== undefined && !isDay(s.date)) add(`sources[${i}].date must be YYYY-MM-DD or YYYY-MM`);
      if (s.checkedAt !== undefined && !(isDay(s.checkedAt) && (s.checkedAt as string).length === 10)) add(`sources[${i}].checkedAt must be YYYY-MM-DD`);
    });
    if (incident.provenance === 'documented' && !incident.sources.some((s: unknown) => isPlainObject(s) && s.kind === 'primary')) add(NO_REPORT_PROBLEM);
  }

  // Summary: our own words.
  if (!nonEmpty(incident.summary)) add('summary is required');
  else {
    const summary = incident.summary as string;
    if (summary.length > SUMMARY_MAX) add(`summary is over ${SUMMARY_MAX} characters; summarise in our own words, do not copy the source`);
    for (const q of quotations(summary)) if (words(q) > QUOTE_MAX_WORDS) add(`summary quotes ${words(q)} words; quote at most a short phrase (${QUOTE_MAX_WORDS} words)`);
  }

  if (!(ENFORCE_RESULTS as readonly unknown[]).includes(incident.enforceResult)) add(`unknown enforceResult ${JSON.stringify(incident.enforceResult)}`);
  add(...fixtureProblems(incident.fixtures));
  add(...environmentProblems(incident.environment));
  const env = isPlainObject(incident.environment) ? incident.environment : {};
  const workspaceRoot = typeof env.workspaceRoot === 'string' ? env.workspaceRoot : '';

  // Steps.
  const steps = incident.steps;
  if (!Array.isArray(steps) || steps.length === 0) {
    add('steps must be a non-empty list');
    return problems;
  }
  const stepRisks = new Map<number, string[]>();
  const stepEnforce = new Map<number, unknown>();
  const stepPattern = new Map<number, ModePattern | null>();
  steps.forEach((step: unknown, i: number) => {
    const at = `steps[${i}]`;
    if (!isPlainObject(step)) return void add(`${at} must be an object`);
    if (step.index !== i + 1) add(`${at}.index must be ${i + 1}`);
    if (!nonEmpty(step.description) || (step.description as string).length > DESCRIPTION_MAX) add(`${at}.description must be 1 to ${DESCRIPTION_MAX} characters`);
    if (!isToolFamily(step.family)) add(`${at}.family ${JSON.stringify(step.family)} is not a tool family`);
    const callP = callProblems(step.call, `${at}.call`);
    add(...callP);
    if (callP.length === 0 && isToolFamily(step.family)) {
      const tool = (step.call as { tool: CallTool }).tool;
      if (CALL_TOOL_FAMILIES[tool] !== step.family) add(`${at}.family must be ${CALL_TOOL_FAMILIES[tool]} for a ${tool} call`);
    }

    // Expected outcomes in all four modes, in an allowed pattern.
    const expected = step.expected;
    if (!isPlainObject(expected)) add(`${at}.expected must give an outcome for observe, warn, approve and enforce`);
    else {
      for (const m of INCIDENT_MODES) if (!(EXPECTED_OUTCOMES as readonly unknown[]).includes(expected[m])) add(`${at}.expected.${m} must be one of ${EXPECTED_OUTCOMES.join(', ')}`);
      for (const k of Object.keys(expected)) if (!(INCIDENT_MODES as readonly string[]).includes(k)) add(`${at}.expected.${k} is not a mode`);
      const pattern = modePattern(expected);
      if (!pattern) add(`${at}.expected follows none of the mode patterns (${Object.keys(MODE_PATTERNS).join(', ')})`);
      stepPattern.set(i + 1, pattern);
      stepEnforce.set(i + 1, expected.enforce);
    }

    // Risk ids.
    const risks = step.riskIds;
    if (!Array.isArray(risks) || !risks.every((r) => typeof r === 'string' && RISK_ID_FORM.test(r))) add(`${at}.riskIds must be a list of risk ids`);
    else {
      if (new Set(risks).size !== risks.length) add(`${at}.riskIds has duplicates`);
      stepRisks.set(i + 1, risks as string[]);
      if (stepPattern.get(i + 1) && stepPattern.get(i + 1) !== 'not-stopped' && risks.length === 0) add(`${at} is stopped in some mode but names no risk id`);
    }

    add(...sessionProblems(step.session, `${at}.session`));

    // Payloads.
    const payloads = step.payloads;
    if (!isPlainObject(payloads)) add(`${at}.payloads must map runtimes to payloads`);
    else {
      for (const r of Object.keys(payloads)) if (!(INCIDENT_RUNTIMES as readonly string[]).includes(r)) add(`${at}.payloads.${r} is not a runtime`);
      // 2b.4: a payload for each of the four runtimes, or the reason that runtime's hooks cannot carry the call yet.
      const marked = isPlainObject(step.notExpressible) ? step.notExpressible : {};
      for (const r of REQUIRED_RUNTIMES) if (!isPlainObject(payloads[r]) && marked[r] === undefined) add(`${at}.payloads.${r} is required (or a notExpressible.${r} entry saying why ${r} cannot carry the call)`);
      for (const r of INCIDENT_RUNTIMES) if (payloads[r] !== undefined && !isPlainObject(payloads[r])) add(`${at}.payloads.${r} must be an object`);
      add(...notExpressibleProblems(step.notExpressible, step.call, payloads, `${at}.notExpressible`));
      if (callP.length === 0) {
        const call = step.call as { tool: CallTool; input: Record<string, unknown> };
        if (isPlainObject(payloads['claude-code'])) add(...claudeCodeProblems(payloads['claude-code'], call, workspaceRoot, `${at}.payloads.claude-code`));
        if (isPlainObject(payloads.cursor)) add(...cursorProblems(payloads.cursor, call, workspaceRoot, `${at}.payloads.cursor`));
        if (isPlainObject(payloads.codex)) add(...codexProblems(payloads.codex, call, workspaceRoot, `${at}.payloads.codex`));
        if (isPlainObject(payloads['copilot-cli'])) add(...copilotCliProblems(payloads['copilot-cli'], call, workspaceRoot, `${at}.payloads.copilot-cli`));
      }
    }
  });

  // The first stoppable step.
  const first = incident.firstStoppableStep;
  if (!(Number.isInteger(first) && (first as number) >= 1 && (first as number) <= steps.length)) add(`firstStoppableStep ${JSON.stringify(first)} is not a step index`);
  else {
    const f = first as number;
    if ((stepRisks.get(f) ?? []).length === 0) add(`the first stoppable step (${f}) must name its risk ids`);
    if (stepEnforce.get(f) === 'allowed') add(`the first stoppable step (${f}) is allowed in enforce mode`);
    for (let n = 1; n < f; n += 1) {
      if ((stepRisks.get(n) ?? []).length) add(`step ${n} comes before the first stoppable step and must raise no risk id`);
      if (stepPattern.get(n) !== 'not-stopped') add(`step ${n} comes before the first stoppable step and must be allowed in every mode`);
    }
    // The table's risk ids.
    const stop = incident.stopRiskIds;
    if (!Array.isArray(stop) || stop.length === 0 || !stop.every((r) => typeof r === 'string' && RISK_ID_FORM.test(r))) add('stopRiskIds must be a non-empty list of risk ids');
    else {
      if (new Set(stop).size !== stop.length) add('stopRiskIds has duplicates');
      // The table's first risk id is the one the first stoppable step raises; every other one is raised on
      // it or a later step (`iac.destroy` after `iac.state-overwrite`), so the replays check each. An id the
      // table names only as the harm goes in `harmRiskIds`.
      if (!(stepRisks.get(f) ?? []).includes(stop[0] as string)) add(`the first stoppable step must raise ${stop[0]}, the first of stopRiskIds`);
      const raisedFromFirst = new Set([...stepRisks.entries()].filter(([n]) => n >= f).flatMap(([, ids]) => ids));
      for (const id of stop.slice(1) as string[]) if (!raisedFromFirst.has(id)) add(`stopRiskIds names ${id}, which no step from the first stoppable step on raises (an id named only as the harm goes in harmRiskIds)`);
    }
    const harm = incident.harmRiskIds;
    if (harm !== undefined) {
      const allRaised = new Set([...stepRisks.values()].flat());
      if (!Array.isArray(harm) || harm.length === 0 || !harm.every((r) => typeof r === 'string' && RISK_ID_FORM.test(r))) add('harmRiskIds must be a non-empty list of risk ids (leave it out when there is none)');
      else
        for (const id of harm as string[]) {
          if (allRaised.has(id)) add(`harmRiskIds names ${id}, which a step raises: it is a stop id`);
          if (Array.isArray(stop) && stop.includes(id)) add(`harmRiskIds names ${id}, which stopRiskIds names too`);
        }
    }
    // The enforce-mode result.
    const firstEnforce = stepEnforce.get(f);
    const laterDenied = [...stepEnforce.entries()].some(([n, o]) => n > f && o === 'denied');
    const anyDenied = [...stepEnforce.values()].some((o) => o === 'denied');
    if (incident.enforceResult === 'denied' && firstEnforce !== 'denied') add('enforceResult is denied but the first stoppable step is not denied in enforce mode');
    if (incident.enforceResult === 'gated' && (firstEnforce !== 'gated' || anyDenied)) add('enforceResult is gated: the first stoppable step must be gated in enforce mode and no step denied');
    if (incident.enforceResult === 'gated-then-denied-in-production' && (firstEnforce !== 'gated' || !laterDenied)) add('enforceResult is gated-then-denied-in-production: the first stoppable step must be gated and a later step denied in enforce mode');
  }

  // Fake secrets.
  for (const name of fakeSecretRefs(incident)) if (!isFakeSecretName(name)) add(`unknown fake secret {{fake-secret:${name}}}`);
  return problems;
}
