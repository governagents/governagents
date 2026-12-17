/**
 * Hook-event evidence for the coding-agent runtimes: Codex and
 * Copilot's three surfaces. One parser reads the three record shapes such a log holds, NDJSON or
 * an array, and keeps only the runtime it was built for:
 *
 *   1. The runtime's own hook stdin payloads in the Claude-compatible snake_case form:
 *      `hook_event_name` (`PreToolUse` or `PostToolUse`), `session_id`, `cwd`, `tool_name`,
 *      `tool_input` (an object, or a JSON string of one), `tool_use_id` when the runtime sends it,
 *      and the tool's result in `tool_response` (Codex, VS Code) or `tool_result` (Copilot).
 *      Sources, read 2026-10-16: learn.chatgpt.com/docs/hooks (developers.openai.com/codex/hooks
 *      redirects there), docs.github.com/en/copilot/reference/hooks-reference ("PascalCase"),
 *      code.visualstudio.com/docs/agents/reference/hooks-reference.
 *   2. Copilot's camelCase payloads (docs.github.com hooks reference, "camelCase"): `sessionId`,
 *      `timestamp` (Unix ms), `cwd`, `toolName`, `toolArgs` (a JSON string) and, on a post
 *      event, `toolResult`. The payload names no event, so a record with `toolResult` is a post
 *      and one without it a pre.
 *   3. The entries of the compiled hook's offline log (`~/.swayantra/logs/hook.ndjson`,
 *      `packages/cli/src/hook/offline-log.ts`): the evidence-log entry format, `after.runtime`
 *      naming the runtime, `after.arguments` already redacted. Decision entries
 *      (`decision.allowed`, `decision.denied`) are imported; an `event.recorded` entry (a post the
 *      hook recorded) only when no decision entry in the same input names its tool-use id.
 *
 * Identity: the principal is an evidence attribute only (`swayantra_agent`, the offline entry's
 * `actor`, else the session). Who made a governed call is the signed agent (1.2), never a payload
 * field. Neither the transcript path nor the model name is kept.
 *
 * Import refs are stable per record: the runtime's tool-use id when it sends one, the offline
 * log's (log id, seq) for an offline entry, else a hash of the session, tool, arguments, the raw
 * timestamp field (absent on Codex) and the event. A record with no usable timestamp is dated
 * when it is imported, as the Claude Code parser does.
 *
 * Pure: no I/O.
 */
import { actionClassFor, argKeys, argumentPreview, parseRecords, sha256, str, toDate } from '../parse';
import type { ExternalPrincipal, ImportedAction } from '../types';

export interface HookEvidenceOptions {
  /** The runtime whose records are imported (`codex`, `copilot-cli`, …); offline-log entries of any other runtime are skipped. */
  runtime: string;
  /** The server a built-in tool is filed under: the runtime's own name. MCP tools (`mcp__<server>__<tool>`) keep their server. */
  server: string;
  /** Built-in tool name → action class; anything else falls back to the verb heuristic. */
  toolClasses: Readonly<Record<string, string>>;
}

const DECISION_ACTIONS = new Set(['decision.allowed', 'decision.denied']);
const RECORDED_ACTION = 'event.recorded';
const SNAKE_EVENTS = new Set(['PreToolUse', 'PostToolUse']);

const isObject = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);

/** The hook's `correlation_ref` rule (`hookAttemptRefs`): the runtime's tool-use id when it is a string of 1 to 256 characters. */
function refOf(v: unknown): string | null {
  return typeof v === 'string' && v.length > 0 && v.length <= 256 ? v : null;
}

function toolOf(name: string, server: string): { server: string; tool: string } {
  const m = name.match(/^mcp__([^_]+(?:_[^_]+)*)__(.+)$/);
  return m ? { server: m[1]!, tool: m[2]! } : { server, tool: name };
}

/** A tool input as an object: an object as is, a JSON string of an object parsed, anything else empty. */
function argsOf(v: unknown): Record<string, unknown> {
  if (isObject(v)) return v;
  if (typeof v === 'string') {
    try { const p = JSON.parse(v) as unknown; return isObject(p) ? p : {}; } catch { return {}; }
  }
  return {};
}

function errorOf(response: unknown): string | null {
  return isObject(response) && response.error ? str(response.error) : null;
}

function sessionOf(r: Record<string, unknown>): string {
  return str(r.session_id ?? r.sessionId, 'unknown-session');
}

/** Who the record says made the call: evidence only. */
function payloadPrincipal(r: Record<string, unknown>): ExternalPrincipal {
  const agent = str(r.swayantra_agent);
  const session = sessionOf(r);
  return { externalId: agent || `session:${session}`, display: agent || session, attributes: { sessionId: session, cwd: str(r.cwd) } };
}

function offlinePrincipal(r: Record<string, unknown>, after: Record<string, unknown>): ExternalPrincipal {
  const actor = str(r.actor);
  const session = str(after.sessionId, 'unknown-session');
  return { externalId: actor || `session:${session}`, display: actor || session, attributes: { sessionId: session, cwd: str(after.cwd), offlineLog: str(after.log) } };
}

function isOfflineEntry(r: Record<string, unknown>): r is Record<string, unknown> & { after: Record<string, unknown> } {
  return typeof r.seq === 'number' && typeof r.action === 'string' && isObject(r.after) && typeof r.after.runtime === 'string' && typeof r.after.log === 'string';
}

/** The principal of one record, for `identity.extract`: null for a record this parser does not import. */
export function hookEvidencePrincipal(record: unknown, opts: Pick<HookEvidenceOptions, 'runtime'>): ExternalPrincipal | null {
  if (!isObject(record)) return null;
  if (isOfflineEntry(record)) return record.after.runtime === opts.runtime ? offlinePrincipal(record, record.after) : null;
  if (typeof record.tool_name === 'string' || typeof record.toolName === 'string') return payloadPrincipal(record);
  return null;
}

function action(opts: HookEvidenceOptions, fields: { ref: string; principal: ExternalPrincipal; at: Date; toolName: string; args: Record<string, unknown>; outcome: ImportedAction['outcome']; response: unknown; error: string | null; traceId: string | null; correlationRef: string | null }): ImportedAction {
  const { server, tool } = toolOf(fields.toolName, opts.server);
  return {
    importRef: fields.ref,
    principal: fields.principal,
    occurredAt: fields.at,
    server,
    toolName: tool,
    action: 'tool.call',
    actionClass: actionClassFor(tool, undefined, server === opts.server ? (opts.toolClasses as Record<string, string>) : undefined),
    outcome: fields.outcome,
    argKeys: argKeys(fields.args),
    argumentPreview: argumentPreview(fields.args),
    responseHash: fields.response === undefined ? null : sha256(fields.response),
    traceId: fields.traceId,
    costCents: 0,
    error: fields.error,
    correlationRef: fields.correlationRef,
  };
}

/** Parses a hook-event log of one runtime (see the file comment). Unparseable records are skipped, never thrown. */
export function parseHookEventLog(input: string | unknown, opts: HookEvidenceOptions): ImportedAction[] {
  const records = parseRecords(input).filter(isObject);
  // Tool-use ids that an offline decision entry of this runtime names: their `event.recorded` twins are not imported again.
  const decided = new Set<string>();
  for (const r of records) {
    if (isOfflineEntry(r) && r.after.runtime === opts.runtime && DECISION_ACTIONS.has(str(r.action))) {
      const id = refOf(r.after.toolUseId);
      if (id) decided.add(id);
    }
  }
  const out: ImportedAction[] = [];
  for (const r of records) {
    if (isOfflineEntry(r)) {
      const after = r.after;
      if (after.runtime !== opts.runtime) continue;
      const act = str(r.action);
      const correlationRef = refOf(after.toolUseId);
      if (!DECISION_ACTIONS.has(act) && !(act === RECORDED_ACTION && !(correlationRef && decided.has(correlationRef)))) continue;
      const toolName = str(after.toolName);
      if (!toolName) continue;
      out.push(action(opts, {
        ref: sha256({ k: 'offline', rt: opts.runtime, log: str(after.log), seq: r.seq }),
        principal: offlinePrincipal(r, after),
        at: toDate(r.ts),
        toolName,
        args: argsOf(after.arguments),
        outcome: act === 'decision.denied' || after.outcome === 'deny' ? 'denied' : 'allowed',
        response: undefined,
        error: null,
        traceId: str(after.sessionId) || null,
        correlationRef,
      }));
      continue;
    }
    // The Claude-compatible snake_case payload.
    if (typeof r.hook_event_name === 'string') {
      const event = r.hook_event_name;
      const toolName = str(r.tool_name);
      if (!toolName || !SNAKE_EVENTS.has(event)) continue;
      const rawArgs = r.tool_input;
      const response = r.tool_response ?? r.tool_result;
      const err = errorOf(response);
      const id = refOf(r.tool_use_id);
      const session = sessionOf(r);
      out.push(action(opts, {
        ref: id ? sha256({ rt: opts.runtime, s: session, id, e: event }) : sha256({ rt: opts.runtime, s: session, t: toolName, a: rawArgs ?? null, at: r.timestamp ?? r.ts ?? null, e: event }),
        principal: payloadPrincipal(r),
        at: toDate(r.timestamp ?? r.ts),
        toolName,
        args: argsOf(rawArgs),
        outcome: err ? 'error' : r.permission_decision === 'deny' ? 'denied' : 'allowed',
        response,
        error: err,
        traceId: str(r.session_id) || null,
        correlationRef: id,
      }));
      continue;
    }
    // Copilot's camelCase payload: no event name; `toolResult` marks a post.
    if (typeof r.toolName === 'string' && r.toolName !== '') {
      const post = r.toolResult !== undefined;
      const err = errorOf(r.toolResult);
      const session = sessionOf(r);
      out.push(action(opts, {
        ref: sha256({ rt: opts.runtime, s: session, t: r.toolName, a: r.toolArgs ?? null, at: r.timestamp ?? null, e: post ? 'postToolUse' : 'preToolUse' }),
        principal: payloadPrincipal(r),
        at: toDate(r.timestamp),
        toolName: r.toolName,
        args: argsOf(r.toolArgs),
        outcome: err ? 'error' : 'allowed',
        response: post ? r.toolResult : undefined,
        error: err,
        traceId: str(r.sessionId) || null,
        correlationRef: null,
      }));
    }
  }
  return out;
}

/**
 * One offline-log entry (the format) for a conformance fixture: what the compiled hook
 * appends while the control plane is unreachable. The hashes are fixed fake values; the parser
 * reads `seq`, `ts`, `actor`, `action` and `after`.
 */
export function offlineLogFixtureEntry(fields: { seq: number; ts: string; agentId: string; runtime: string; action: 'decision.allowed' | 'decision.denied' | 'event.recorded'; eventName: string; phase: string; family: string; toolName: string; sessionId: string; toolUseId: string | null; arguments: Record<string, unknown>; reason: string }): Record<string, unknown> {
  const hash = (n: number) => n.toString(16).padStart(64, '0');
  return {
    seq: fields.seq,
    ts: fields.ts,
    tenant_id: 'acme',
    actor: `agent:${fields.agentId}`,
    role: 'operator',
    action: fields.action,
    resource: `coding-agent/${fields.family}`,
    request_id: `00000000-0000-4000-8000-${String(fields.seq).padStart(12, '0')}`,
    status: fields.action === 'decision.denied' ? 403 : 200,
    before_hash: hash(1),
    after_hash: hash(2),
    prev_hash: hash(fields.seq + 2),
    line_hash: hash(fields.seq + 3),
    after: {
      log: 'log_0000000000000000000000000000d0c1',
      runtime: fields.runtime,
      event: fields.eventName,
      phase: fields.phase,
      toolName: fields.toolName,
      family: fields.family,
      known: true,
      sessionId: fields.sessionId,
      toolUseId: fields.toolUseId,
      cwd: '/workspace/doc',
      outcome: fields.action === 'event.recorded' ? 'recorded' : fields.action === 'decision.denied' ? 'deny' : 'allow',
      reason: fields.reason,
      bundle: { state: 'missing' },
      transport: 'fetch failed',
      arguments: fields.arguments,
      dataClasses: [],
    },
  };
}
