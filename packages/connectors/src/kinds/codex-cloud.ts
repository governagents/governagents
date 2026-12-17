/**
 * Codex cloud evidence. Codex cloud runs no command hooks ("T6, plus T1 for network through egress"), so what it did is imported after the fact through the
 * Codex connector (`POST /connectors/{id}/import`, `importEvidence`, `source = 'import'`). An
 * imported action is "not checked" (the `gate_missing`) unless a hook pre decision of the same
 * agent names its call id, so a Codex cloud change shows in the console's broken-gate view. Two
 * shapes, besides the hook-event NDJSON `./codex.ts` already reads:
 *
 *   1. A GitHub pull-request export: one JSON object holding three GitHub REST responses for a pull
 *      request Codex opened, `{ "pull_request": <GET /repos/{o}/{r}/pulls/{n}>, "files": <GET
 *      …/pulls/{n}/files, every page>, "commits": <GET …/pulls/{n}/commits, every page> }` (field
 *      names from docs.github.com/en/rest/pulls/pulls, read 2026-10-16; `docs/connectors/codex.md`
 *      has the `gh api` recipe). One action per changed file: server `codex-cloud`, tool
 *      `file.write` (`file.delete` for a removed file), and a preview of the path, GitHub's status,
 *      the blob SHA and, for a rename or a copy, the previous path. Never the patch, the file URLs
 *      (a raw URL of a private repository can carry a token), the title, the body or a commit
 *      message (no file contents). An `unchanged` file is skipped. The session is the pull
 *      request (`github-pr:<owner>/<repo>#<n>`), the time the newest commit's, the principal its
 *      author (`github:<login>`), evidence only.
 *   2. OTLP/JSON logs: an `ExportLogsServiceRequest` (`resourceLogs` → `scopeLogs` → `logRecords`,
 *      or the protobuf field names), as an OTLP/HTTP exporter with `protocol = "json"` or a
 *      collector's file exporter writes it, one per line or an array. Each `codex.tool_decision`
 *      record gives one action with the tool name and the decision mapped to `outcome`
 *      (`toolDecisionOutcome`). Every other event (`codex.tool_result`, which carries the tool's
 *      arguments and an output snippet, `codex.user_prompt`, `codex.api_request`, …) is skipped.
 *      The field names are OpenAI's: `event.name`, `event.timestamp`, `conversation.id`,
 *      `app.version`, `auth_mode`, `user.account_id`, `terminal.type`, `model` and `slug` on every
 *      event; `tool_name`, `call_id`, `decision` (`approved`, `approved_for_session`, `denied`,
 *      `abort`) and `source` (`config` or `user`) on `codex.tool_decision` (the "otel" section of
 *      docs/config.md in github.com/openai/codex at rust-v0.46.0, and its
 *      codex-rs/otel/src/otel_event_manager.rs). The current pages
 *      (learn.chatgpt.com/docs/config-file/config-advanced, read 2026-10-16) still list the event,
 *      without its attribute names, and the approval values approved, approved with amendment,
 *      approved for session, denied and abort. The event carries no arguments, so the preview holds
 *      the decision and its source; `call_id` is the correlation ref; the session is
 *      `conversation.id`; the principal `openai-account:<user.account_id>`, else
 *      `session:<conversation.id>` (the hook evidence's form). The model, `slug`, `terminal.type`
 *      and any `user.email` are never kept. Built-in tools are filed under server `codex` (the
 *      event does not say whether Codex ran locally or in the cloud); `mcp__<server>__<tool>`
 *      keeps its server.
 *
 * No Codex cloud export has been recorded yet (the sandbox environment needs the maintainer's
 * accounts): the tests run on exports built from those documented fields with fake
 * values (`test/codex-cloud-documented-exports.ts`). The recorded sandbox exports replace them.
 *
 * Pure: no I/O. Never throws: a malformed export yields what it can, and a record of neither shape
 * is left to the hook-event parser.
 */
import { actionClassFor, argKeys, argumentPreview, get, otlpAttributes, sha256, str, toDate } from '../parse';
import type { ExternalPrincipal, ImportedAction, ImportedOutcome } from '../types';

/** The server a Codex cloud pull-request change is filed under. */
export const CODEX_CLOUD_SERVER = 'codex-cloud';
/** The OTLP event the import reads ("OTLP import of `codex.tool_decision`"). */
export const CODEX_TOOL_DECISION_EVENT = 'codex.tool_decision';
/** GitHub's pull-request file statuses (docs.github.com/en/rest/pulls/pulls, read 2026-10-16). */
export const PULL_REQUEST_FILE_STATUSES = ['added', 'removed', 'modified', 'renamed', 'copied', 'changed', 'unchanged'] as const;
export type PullRequestFileStatus = (typeof PULL_REQUEST_FILE_STATUSES)[number];

type Rec = Record<string, unknown>;
const isObject = (v: unknown): v is Rec => Boolean(v) && typeof v === 'object' && !Array.isArray(v);

/** A runtime call id, as the hook's `correlation_ref` rule takes one: a string of 1 to 256 characters. */
function refOf(v: unknown): string | null {
  return typeof v === 'string' && v.length > 0 && v.length <= 256 ? v : null;
}

function toolOf(name: string, server: string): { server: string; tool: string } {
  const m = name.match(/^mcp__([^_]+(?:_[^_]+)*)__(.+)$/);
  return m ? { server: m[1]!, tool: m[2]! } : { server, tool: name };
}

// ---- pull-request exports ----

/** Whether a record is a pull-request export (`pull_request` object and `files` array). */
export function isPullRequestExport(r: unknown): r is Rec & { pull_request: Rec; files: unknown[] } {
  return isObject(r) && isObject(r.pull_request) && Array.isArray(r.files);
}

interface PullRequestMeta { repo: string; number: number; session: string; principal: ExternalPrincipal }

function pullRequestMeta(pr: Rec): PullRequestMeta | null {
  const number = pr.number;
  if (typeof number !== 'number' || !Number.isInteger(number) || number < 1) return null;
  const repo = str(get(pr, 'base.repo.full_name')) || str(get(pr, 'head.repo.full_name'));
  const session = `github-pr:${repo || 'unknown-repo'}#${number}`;
  const login = str(get(pr, 'user.login'));
  return {
    repo,
    number,
    session,
    principal: { externalId: login ? `github:${login}` : session, display: login || session, attributes: { repository: repo, pullRequest: number, authorType: str(get(pr, 'user.type')) } },
  };
}

/** The newest commit date in a pull request's commits (committer date, else author date); undefined when none parses. */
function newestCommitDate(commits: unknown): string | undefined {
  if (!Array.isArray(commits)) return undefined;
  let best = Number.NaN;
  let raw: string | undefined;
  for (const c of commits) {
    const d = get(c, 'commit.committer.date') ?? get(c, 'commit.author.date');
    const t = typeof d === 'string' ? Date.parse(d) : Number.NaN;
    if (!Number.isNaN(t) && (Number.isNaN(best) || t > best)) { best = t; raw = d as string; }
  }
  return raw;
}

const BLOB_SHA = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/i;

/** One action per changed file of a pull-request export (see the file comment). Never throws. */
export function parseCodexPullRequestExport(record: unknown): ImportedAction[] {
  if (!isPullRequestExport(record)) return [];
  try {
    const meta = pullRequestMeta(record.pull_request);
    if (!meta) return [];
    const pr = record.pull_request;
    const occurredAt = toDate(newestCommitDate(record.commits) ?? pr.updated_at ?? pr.created_at);
    const out: ImportedAction[] = [];
    for (const f of record.files) {
      if (!isObject(f)) continue;
      const path = typeof f.filename === 'string' ? f.filename : '';
      if (!path) continue;
      const raw = str(f.status);
      const status: PullRequestFileStatus | 'unknown' = (PULL_REQUEST_FILE_STATUSES as readonly string[]).includes(raw) ? (raw as PullRequestFileStatus) : 'unknown';
      if (status === 'unchanged') continue;
      const blobSha = typeof f.sha === 'string' && BLOB_SHA.test(f.sha) ? f.sha.toLowerCase() : null;
      const previousPath = typeof f.previous_filename === 'string' && f.previous_filename ? f.previous_filename : null;
      const preview: Rec = { path, status, blobSha, ...(previousPath ? { previousPath } : {}) };
      out.push({
        importRef: sha256({ k: 'codex-cloud-pr-file', repo: meta.repo, n: meta.number, path, status, sha: blobSha }),
        principal: meta.principal,
        occurredAt,
        server: CODEX_CLOUD_SERVER,
        toolName: status === 'removed' ? 'file.delete' : 'file.write',
        action: 'tool.call',
        // A change in a pull request is reviewed before it lands: reversible until merged.
        actionClass: 'reversible-write',
        outcome: 'allowed',
        argKeys: argKeys(preview),
        argumentPreview: argumentPreview(preview),
        responseHash: null,
        traceId: meta.session,
        costCents: 0,
        error: null,
        correlationRef: null,
      });
    }
    return out;
  } catch {
    return [];
  }
}

// ---- OTLP/JSON logs ----

const pick = (o: Rec, camel: string, snake: string): unknown => o[camel] ?? o[snake];

/** Whether a record is an OTLP/JSON logs export (`resourceLogs`, or `resource_logs`). */
export function isOtlpLogsExport(r: unknown): r is Rec {
  return isObject(r) && Array.isArray(pick(r, 'resourceLogs', 'resource_logs'));
}

/** Every log record of an export, in order. */
function logRecordsOf(exp: Rec): Rec[] {
  const out: Rec[] = [];
  const rls = pick(exp, 'resourceLogs', 'resource_logs');
  if (!Array.isArray(rls)) return out;
  for (const rl of rls) {
    if (!isObject(rl)) continue;
    const sls = pick(rl, 'scopeLogs', 'scope_logs');
    if (!Array.isArray(sls)) continue;
    for (const sl of sls) {
      if (!isObject(sl)) continue;
      const lrs = pick(sl, 'logRecords', 'log_records');
      if (Array.isArray(lrs)) for (const lr of lrs) if (isObject(lr)) out.push(lr);
    }
  }
  return out;
}

/** The record's event name: the `event.name` attribute, else the record's own `eventName`, else a string body. */
function eventNameOf(lr: Rec, a: Rec): string {
  const name = a['event.name'] ?? pick(lr, 'eventName', 'event_name');
  if (typeof name === 'string' && name) return name;
  const body = lr.body;
  const b = isObject(body) ? pick(body, 'stringValue', 'string_value') : body;
  return typeof b === 'string' ? b : '';
}

/** OTLP nanoseconds since the epoch (a decimal string in OTLP/JSON, or a number) as milliseconds; null for 0, garbage or out of range. */
function nanosToMs(v: unknown): number | null {
  let ms: number | null = null;
  if (typeof v === 'string' && /^\d{1,24}$/.test(v)) ms = Number(BigInt(v) / BigInt(1_000_000));
  else if (typeof v === 'number' && Number.isFinite(v)) ms = Math.floor(v / 1e6);
  return ms !== null && ms > 0 && !Number.isNaN(new Date(ms).getTime()) ? ms : null;
}

/** When the decision happened: `event.timestamp`, else the record's time, else its observed time; `raw` feeds the import ref. */
function decisionTime(lr: Rec, a: Rec): { at: Date; raw: unknown } {
  const ts = a['event.timestamp'];
  if (typeof ts === 'string' && !Number.isNaN(Date.parse(ts))) return { at: new Date(ts), raw: ts };
  for (const [camel, snake] of [['timeUnixNano', 'time_unix_nano'], ['observedTimeUnixNano', 'observed_time_unix_nano']] as const) {
    const v = pick(lr, camel, snake);
    const ms = nanosToMs(v);
    if (ms !== null) return { at: new Date(ms), raw: v };
  }
  return { at: toDate(undefined), raw: null };
}

/**
 * A `codex.tool_decision` value as an import outcome: any `approved…` value (`approved`,
 * `approved_for_session`, an approval with an amendment) is allowed; `denied` and `abort` are
 * denied (the call did not run); anything else is an error that names the value, so an
 * unrecognised decision is recorded, never dropped or guessed.
 */
export function toolDecisionOutcome(decision: unknown): { outcome: ImportedOutcome; error: string | null } {
  const d = str(decision).trim().toLowerCase();
  if (d === 'denied' || d === 'abort') return { outcome: 'denied', error: null };
  if (d.startsWith('approved')) return { outcome: 'allowed', error: null };
  return { outcome: 'error', error: `codex.tool_decision: unrecognised decision ${JSON.stringify(d.slice(0, 40))}` };
}

function otlpPrincipal(a: Rec): ExternalPrincipal {
  const account = str(a['user.account_id']);
  const session = str(a['conversation.id']) || 'unknown-session';
  return { externalId: account ? `openai-account:${account}` : `session:${session}`, display: account || session, attributes: { sessionId: session, appVersion: str(a['app.version']) } };
}

export interface CodexOtlpOptions {
  /** The server built-in tools are filed under (`codex`). */
  server: string;
  /** Built-in tool name → action class (`CODEX_TOOL_CLASSES`); anything else falls back to the verb heuristic. */
  toolClasses: Readonly<Record<string, string>>;
}

/** One action per `codex.tool_decision` record of an OTLP/JSON logs export (see the file comment). Never throws. */
export function parseCodexOtlpToolDecisions(record: unknown, opts: CodexOtlpOptions): ImportedAction[] {
  if (!isOtlpLogsExport(record)) return [];
  const out: ImportedAction[] = [];
  try {
    for (const lr of logRecordsOf(record)) {
      const a = otlpAttributes(lr);
      if (eventNameOf(lr, a) !== CODEX_TOOL_DECISION_EVENT) continue;
      const toolName = str(a.tool_name);
      if (!toolName) continue;
      const decision = str(a.decision).trim().toLowerCase();
      const source = str(a.source).trim().toLowerCase();
      const { outcome, error } = toolDecisionOutcome(decision);
      const { at, raw } = decisionTime(lr, a);
      const { server, tool } = toolOf(toolName, opts.server);
      const callId = refOf(a.call_id);
      const principal = otlpPrincipal(a);
      const session = str(a['conversation.id']);
      const preview: Rec = { decision: decision || null, source: source || null };
      out.push({
        importRef: sha256({ k: 'codex-otlp-tool-decision', s: session, id: callId, t: tool, srv: server, d: decision, src: source, at: raw }),
        principal,
        occurredAt: at,
        server,
        toolName: tool,
        action: 'tool.call',
        actionClass: actionClassFor(tool, undefined, server === opts.server ? (opts.toolClasses as Record<string, string>) : undefined),
        outcome,
        argKeys: [],
        argumentPreview: argumentPreview(preview),
        responseHash: null,
        traceId: session || null,
        costCents: 0,
        error,
        correlationRef: callId,
      });
    }
  } catch {
    /* a malformed export yields what it parsed so far */
  }
  return out;
}

/** The principal of a Codex cloud record, for `identity.extract`: the pull request's author, or the first tool decision's; null otherwise. */
export function codexCloudPrincipal(record: unknown): ExternalPrincipal | null {
  try {
    if (isPullRequestExport(record)) return pullRequestMeta(record.pull_request)?.principal ?? null;
    if (isOtlpLogsExport(record)) {
      for (const lr of logRecordsOf(record)) {
        const a = otlpAttributes(lr);
        if (eventNameOf(lr, a) === CODEX_TOOL_DECISION_EVENT && str(a.tool_name)) return otlpPrincipal(a);
      }
    }
  } catch {
    /* not a principal */
  }
  return null;
}
