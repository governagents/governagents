/**
 * Output scrubbing and prompt minimisation in the hook.
 *
 * Post events (the tool already ran). `minimisePostEvent` finds the tool's
 * output in the runtime's payload (`outputFieldOf`), scans it on the laptop
 * with the built-in detectors and the tenant's own (every class, not only
 * secrets), and applies the tenant's response actions from the local profile
 * (`actions[class].onResponse`; without a profile, the defaults: secrets and
 * PHI redact, PII and financial flag):
 *   - `redact` masks each span: a secret becomes its fingerprint token
 *     `⟦secret:<detector>:<fingerprint>⟧`, any other class `[REDACTED:<class>]`;
 *     text past the scan limit becomes `[UNSCANNED]` when the secret class
 *     redacts, as the server's response scan does;
 *   - `block` withholds the output: every string in it becomes a notice (a
 *     shape key such as an MCP content item's `type` stays), so the shape the
 *     runtime validates stays the same;
 *   - `flag` and `allow` keep it.
 * The runtime gets the result through its rewrite field (`updatedOutput` on
 * the decision, which the adapters print as Claude Code's
 * `updatedToolOutput` or, for an MCP tool on Cursor, `updated_mcp_tool_output`,
 * and the Copilot adapter as `modifiedResult` (2b.3: both of Copilot's
 * dialects), only where the capabilities record observed the field working). The control
 * plane gets none of the output: the field is removed from what is sent, and
 * `swayantra_output` carries the classes, the fingerprints, the action and a
 * SHA-256 of the output as the runtime gave it.
 *
 * What stays true (docs/dev/secrets.md): the runtime's own telemetry and
 * transcript still hold the original output, and a runtime whose rewrite is
 * not confirmed shows the model the original, so prevention stays before the
 * tool runs.
 *
 * Prompts. `minimisePromptEvent` takes the prompt after the local scan
 * (`./local-scan.ts` already replaced each secret with its token) and sends
 * only the tokens, plus `swayantra_prompt` with the length and the local
 * verdict (`block` when the scan found a secret). When the hook blocked the
 * prompt and the tenant opted in (`promptExcerptOnBlock`), it sends a
 * redacted excerpt around the first secret instead of the bare tokens, so the
 * decision shows what the secret was next to. The control plane decides the
 * prompt from the tokens (a token is that detector's finding), so a secret in
 * a prompt is still denied.
 *
 * Fixture contexts: when a file-read post event read one file and that
 * file is inside one of the tenant's fixture-context globs (the local
 * profile's `fixtureContexts`, read relative to the event's working
 * directory), a sandbox or public secret in the output is left as it is (deny,
 * redact or block become flag for it); a live or elevated secret, every other
 * class and text past the scan limit keep the tenant's actions. Detection does
 * not change: its fingerprint is still in the summary, and the summary says
 * how many were left visible and under which glob (`fixtureExempted`,
 * `fixtureContext`), which the control plane records as `dlp.exempted`. The
 * hook cannot see the session's network history, so this softening is for what
 * the agent reads only; the server never softens a value the session already
 * sent to a network surface.
 *
 * Import rule: part of the hook graph (`scripts/lint-hook-imports.mjs`); only
 * the cedar-free `@governagents/policy/classify` subpath.
 */
import { createHash } from 'node:crypto';
import { BUILTIN_DETECTORS, compileDetector, fingerprintSecret, fingerprintToken, matchPathGlob, parseFingerprintTokens, redactText, redactValue, SCAN_LIMIT, type Detector, type TextFinding } from '@governagents/policy/classify';
import type { HookEventV2 } from '@governagents/connectors/hooks';
import { decodeFingerprintKey, type LocalProfile } from './local-profile';
import { scanFailedReason } from './local-scan';

export type ResponseAction = 'allow' | 'flag' | 'redact' | 'block';

/** The response actions without a profile: the server's defaults (`DEFAULT_DLP_SETTINGS`). */
export const DEFAULT_RESPONSE_ACTIONS: Readonly<Record<string, ResponseAction>> = Object.freeze({ secret: 'redact', phi: 'redact', pii: 'flag', financial: 'flag' });
const RANK: Record<ResponseAction, number> = { allow: 0, flag: 1, redact: 2, block: 3 };
const isAction = (v: unknown): v is ResponseAction => typeof v === 'string' && Object.prototype.hasOwnProperty.call(RANK, v);

/** At most this many fingerprints go in a summary. */
export const MAX_SUMMARY_FINGERPRINTS = 64;
/** A prompt excerpt keeps at most this many characters around the first secret. */
export const PROMPT_EXCERPT_CHARS = 512;

/** What a withheld output's strings become. */
export function withheldNotice(classes: readonly string[]): string {
  return `[withheld by Govern Agents: the tool output held ${classes.join(', ') || 'data'} the tenant blocks]`;
}

// ---------------------------------------------------------------------------
// Where the output is
// ---------------------------------------------------------------------------

/** How the runtime carries the output: a structured value, a JSON string, or plain text. */
export type OutputEncoding = 'value' | 'json-string' | 'text';

/**
 * The payload field that holds a post event's output, per runtime and event:
 * Claude Code `PostToolUse.tool_response` (structured; also for a hook Cursor
 * imported); Cursor `postToolUse.tool_output` and `afterMCPExecution.result_json`
 * (JSON strings), `afterShellExecution.output` (text) and `afterFileEdit.edits`
 * (the edits); Copilot CLI's Claude-compatible `PostToolUse.tool_result` (`{ result_type,
 * text_result_for_llm }`), or VS Code's Local harness's `PostToolUse.tool_response` in the same dialect
 * (a string or an object). Null when the event carries none. A failure event's error text
 * is not output; the local scan still replaces any secret in it. Copilot's camelCase
 * `postToolUse.toolResult` (`{ resultType, textResultForLlm }`) is scrubbed too (2b.3, so
 * `modifiedResult` carries the redacted text there as well) but `keep`s its place in the payload:
 * that payload names no event, so the field stays and the field allowlist sends it as a hash
 * (`@governagents/connectors/hooks` wire.ts), which is what tells the server it is a post event.
 */
export function outputFieldOf(payload: Record<string, unknown>, event: Pick<HookEventV2, 'dialect' | 'eventName' | 'phase'>): { key: string; encoding: OutputEncoding; keep?: true } | null {
  if (event.phase !== 'post') return null;
  const own = (k: string) => Object.prototype.hasOwnProperty.call(payload, k);
  if (event.dialect === 'claude') return event.eventName === 'PostToolUse' && own('tool_response') ? { key: 'tool_response', encoding: 'value' } : null;
  // 2b.3: Copilot's camelCase postToolUse. The field stays for the allowlist to hash (the event marker); its summary goes beside it.
  if (event.dialect === 'copilot-camel') return event.eventName === 'postToolUse' && own('toolResult') ? { key: 'toolResult', encoding: typeof payload.toolResult === 'string' ? 'text' : 'value', keep: true } : null;
  if (event.dialect === 'claude-compatible') {
    if (event.eventName !== 'PostToolUse') return null;
    if (own('tool_result')) return { key: 'tool_result', encoding: 'value' };
    // VS Code's Local harness; it documents no output rewrite, so the scrubbed value only feeds the summary.
    return own('tool_response') ? { key: 'tool_response', encoding: typeof payload.tool_response === 'string' ? 'text' : 'value' } : null;
  }

  if (event.dialect !== 'cursor') return null;
  switch (event.eventName) {
    case 'postToolUse':
      return own('tool_output') ? { key: 'tool_output', encoding: typeof payload.tool_output === 'string' ? 'json-string' : 'value' } : null;
    case 'afterMCPExecution':
      return own('result_json') ? { key: 'result_json', encoding: typeof payload.result_json === 'string' ? 'json-string' : 'value' } : null;
    case 'afterShellExecution':
      return own('output') ? { key: 'output', encoding: 'text' } : null;
    case 'afterFileEdit':
      return own('edits') ? { key: 'edits', encoding: 'value' } : null;
    default:
      return null;
  }
}

// ---------------------------------------------------------------------------
// The scan
// ---------------------------------------------------------------------------

/** The unredacted output goes only to the local daemon, before the wire summary is built. */
export function leaseScanText(payload: Record<string, unknown>, event: HookEventV2): string | null {
  const field = outputFieldOf(payload, event);
  if (!field) return null;
  const pending: unknown[] = [payload[field.key]], strings: string[] = [];
  let bytes = 0;
  const add = (value: string) => {
    bytes += Buffer.byteLength(value) + 1;
    if (bytes > SCAN_LIMIT) throw new Error('local lease output scan limit exceeded');
    strings.push(value);
  };
  while (pending.length) {
    const value = pending.pop();
    if (typeof value === 'string') add(value);
    else if (Array.isArray(value)) { for (const part of value) pending.push(part); }
    else if (value && typeof value === 'object') {
      for (const [key, part] of Object.entries(value)) { add(key); pending.push(part); }
    } else if (value !== undefined && value !== null) add(String(value));
  }
  return strings.join('\n');
}

const compiledCache = new WeakMap<LocalProfile, { ok: true; detectors: readonly Detector[] } | { ok: false; reason: string }>();

/** Every built-in detector plus the profile's tenant detectors of every class, compiled with the server's check. */
export function outputDetectors(profile: LocalProfile | null): { ok: true; detectors: readonly Detector[] } | { ok: false; reason: string } {
  if (!profile || profile.detectors.length === 0) return { ok: true, detectors: BUILTIN_DETECTORS };
  const hit = compiledCache.get(profile);
  if (hit) return hit;
  const detectors: Detector[] = [...BUILTIN_DETECTORS];
  let out: { ok: true; detectors: readonly Detector[] } | { ok: false; reason: string } = { ok: true, detectors };
  for (const spec of profile.detectors) {
    const c = compileDetector({ id: spec.id, cls: spec.cls, kind: spec.kind, pattern: spec.pattern });
    if (!c.ok) { out = { ok: false, reason: scanFailedReason(`the tenant detector ${spec.id} does not compile here: ${c.error}`) }; break; }
    detectors.push(c.detector);
  }
  compiledCache.set(profile, out);
  return out;
}

/** The response action for a class: the profile's, else the default; a class with neither is flagged. */
export function responseActionFor(profile: LocalProfile | null, cls: string): ResponseAction {
  const own = profile?.actions[cls]?.onResponse;
  if (isAction(own)) return own;
  return DEFAULT_RESPONSE_ACTIONS[cls] ?? 'flag';
}

export interface ScrubbedOutput {
  /** The output for the runtime: redacted or withheld in the same shape; the input when nothing changed. */
  value: unknown;
  /** True when `value` differs from the input. */
  changed: boolean;
  classes: string[];
  /** The secret fingerprint tokens found, unique, at most `MAX_SUMMARY_FINGERPRINTS`. */
  fingerprints: string[];
  action: ResponseAction;
  redactions: number;
  limitExceeded: boolean;
  /** SHA-256 (hex) and UTF-8 size of the output as the runtime gave it (its text, or its JSON). */
  sha256: string;
  bytes: number;
  /** Sandbox or public secrets a fixture context left visible (0 when none, or when the tenant's action kept them anyway). */
  fixtureExempted: number;
  /** The fixture-context glob that covered the file read; null when none did. */
  fixtureContext: string | null;
}

/** Options for `scrubOutput`. */
export interface ScrubOptions {
  /** The fixture-context glob that covers the file this output was read from; null or absent when none does. */
  fixtureContext?: string | null;
}

/** A secret finding a fixture context may leave visible: sandbox or public, with its mask exactly over its value. */
function fixtureExempt(f: TextFinding): boolean {
  return f.cls === 'secret' && (f.secret?.secretClass === 'sandbox' || f.secret?.secretClass === 'public') && f.valueStart === undefined && f.valueEnd === undefined;
}

/** Keys whose string values name a shape, not content (an MCP content item's `type`, a `mimeType`): kept when an output is withheld. */
const SHAPE_KEYS: ReadonlySet<string> = new Set(['type', 'mimeType', 'resultType']);

function withheld(value: unknown, notice: string, depth = 0): unknown {
  if (typeof value === 'string') return notice;
  if (depth > 16 || value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((v) => withheld(v, notice, depth + 1));
  return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([k, v]) => [k, SHAPE_KEYS.has(k) && typeof v === 'string' && v.length <= 64 && !/\s/.test(v) ? v : withheld(v, notice, depth + 1)]));
}

/**
 * Scan and redact one output value. Total: a failure (a tenant detector that
 * does not compile) is `{ ok: false }`, which the hook answers with a deny,
 * as the local scan does.
 */
export function scrubOutput(value: unknown, profile: LocalProfile | null, opts: ScrubOptions = {}): ({ ok: true } & ScrubbedOutput) | { ok: false; reason: string } {
  try {
    const compiled = outputDetectors(profile);
    if (!compiled.ok) return compiled;
    const text = typeof value === 'string' ? value : (JSON.stringify(value) ?? '');
    const sha256 = createHash('sha256').update(text).digest('hex');
    const bytes = Buffer.byteLength(text, 'utf8');
    const key = profile ? decodeFingerprintKey(profile.fingerprintKey.key) : null;
    const fingerprints = new Set<string>();
    const mask = (f: TextFinding, v: string): string => {
      if (f.cls !== 'secret') return `[REDACTED:${f.cls}]`;
      const fp = f.fingerprint ?? (key ? fingerprintSecret(key, f.detector, v) : null);
      if (!fp) return `[REDACTED:secret:${f.detector}]`;
      const token = fingerprintToken(f.detector, fp);
      if (fingerprints.size < MAX_SUMMARY_FINGERPRINTS) fingerprints.add(token);
      return token;
    };
    // Under a fixture context, count the secrets it may leave visible and the ones it may not.
    const fixture = opts.fixtureContext ?? null;
    let exempt = 0;
    let strict = 0;
    const firstMask = (f: TextFinding, v: string): string => {
      if (fixture && f.cls === 'secret') { if (fixtureExempt(f)) exempt += 1; else strict += 1; }
      return mask(f, v);
    };
    // One pass finds every class (and every secret's fingerprint); a second masks only the classes that redact.
    const found = redactValue(value, compiled.detectors, { mask: firstMask });
    const classes = found.classes;
    const secretAction = responseActionFor(profile, 'secret');
    // When every secret is one the fixture context covers, the secret class is flagged at most.
    const softSecrets = fixture !== null && exempt > 0 && strict === 0 && RANK[secretAction] > RANK.flag;
    const classAction = (cls: string): ResponseAction => (cls === 'secret' && softSecrets ? 'flag' : responseActionFor(profile, cls));
    let action: ResponseAction = 'allow';
    for (const cls of classes) { const a = classAction(cls); if (RANK[a] > RANK[action]) action = a; }
    if (found.limitExceeded && RANK[secretAction] > RANK[action]) action = secretAction;
    // Left visible: every covered secret when the class is softened; the covered ones beside stricter secrets when it redacts.
    const fixtureExempted = fixture !== null && exempt > 0 && action !== 'block' && RANK[secretAction] > RANK.flag ? exempt : 0;
    const base = { classes, fingerprints: [...fingerprints].sort(), action, limitExceeded: found.limitExceeded, sha256, bytes, fixtureExempted, fixtureContext: fixtureExempted > 0 ? fixture : null };
    if (action === 'block') {
      if (typeof value === 'string') {
        let parsed: unknown;
        try { parsed = JSON.parse(value); } catch { parsed = undefined; }
        const notice = withheldNotice(classes);
        return { ok: true, ...base, value: parsed !== undefined && typeof parsed === 'object' && parsed !== null ? JSON.stringify(withheld(parsed, notice)) : notice, changed: true, redactions: found.redactions };
      }
      return { ok: true, ...base, value: withheld(value, withheldNotice(classes)), changed: true, redactions: found.redactions };
    }
    const toRedact = new Set(classes.filter((c) => classAction(c) === 'redact'));
    const maskUnscanned = found.limitExceeded && secretAction === 'redact';
    if (toRedact.size === 0 && !maskUnscanned) return { ok: true, ...base, value, changed: false, redactions: 0 };
    if (maskUnscanned) toRedact.add('secret');
    // A covered secret keeps its text (its mask spans exactly its value), whatever else is masked.
    const keepMask = fixtureExempted > 0 ? (f: TextFinding, v: string) => (fixtureExempt(f) ? v : mask(f, v)) : mask;
    const redacted = redactValue(value, compiled.detectors, { classes: toRedact, mask: keepMask, unscanned: maskUnscanned ? 'mask' : 'keep' });
    return { ok: true, ...base, value: redacted.value, changed: redacted.redactions > 0 || maskUnscanned, redactions: redacted.redactions };
  } catch (err) {
    return { ok: false, reason: scanFailedReason(err instanceof Error ? err.name : 'an error') };
  }
}

// ---------------------------------------------------------------------------
// Post events
// ---------------------------------------------------------------------------

export type MinimisedPost =
  | {
      ok: true;
      /** What goes on to the local scan and the control plane: the output field removed, `swayantra_output` added. */
      payload: Record<string, unknown>;
      /** The rewrite for the runtime (`HookDecisionV2.updatedOutput`), when the output changed and the runtime has a field for it. */
      updatedOutput: unknown;
      scrub: ScrubbedOutput | null;
    }
  | { ok: false; reason: string };

/** The one file a file-read post event read (`file_path`, `path`, `filePath`, `target_file`), or null. */
export function readTargetOf(event: Partial<Pick<HookEventV2, 'family' | 'args' | 'phase'>>): string | null {
  if (event.phase !== 'post' || event.family !== 'file.read' || !event.args) return null;
  for (const k of ['file_path', 'path', 'filePath', 'target_file']) {
    const v = event.args[k];
    if (typeof v === 'string' && v) return v;
  }
  return null;
}

/** The profile's fixture-context glob that covers the file this post event read, or null. */
export function fixtureContextFor(event: Partial<Pick<HookEventV2, 'family' | 'args' | 'phase' | 'cwd'>>, profile: LocalProfile | null): string | null {
  const globs = profile?.fixtureContexts ?? [];
  if (globs.length === 0) return null;
  const target = readTargetOf(event);
  if (!target) return null;
  return globs.find((g) => matchPathGlob(g, target, event.cwd || null)) ?? null;
}

/** The rewrite value for the runtime's field, or undefined when it has none (or the value does not fit it). */
function rewriteFor(event: Pick<HookEventV2, 'dialect' | 'eventName' | 'family'>, encoding: OutputEncoding, value: unknown): unknown {
  if (event.dialect === 'claude') return event.eventName === 'PostToolUse' ? value : undefined;
  // Copilot's `modifiedResult` takes the redacted `tool_result` or camelCase `toolResult` (the adapter
  // prints its `textResultForLlm` as `{ resultType: "success", textResultForLlm }`, where recorded working).
  if (event.dialect === 'claude-compatible') return event.eventName === 'PostToolUse' ? value : undefined;
  if (event.dialect === 'copilot-camel') return event.eventName === 'postToolUse' ? value : undefined;
  // Cursor: `updated_mcp_tool_output` is an object, for MCP tools only, on postToolUse.
  if (event.dialect !== 'cursor' || event.eventName !== 'postToolUse' || event.family !== 'mcp') return undefined;
  if (encoding !== 'json-string' || typeof value !== 'string') return value && typeof value === 'object' && !Array.isArray(value) ? value : undefined;
  try {
    const parsed = JSON.parse(value) as unknown;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : undefined;
  } catch {
    return undefined;
  }
}

/**
 * A post event as the hook sends it: the output scrubbed for the runtime and replaced by its
 * summary. An event without an output field is returned as it is. `profile` null (offline, no
 * profile yet) scrubs with the defaults and no fingerprints.
 */
export function minimisePostEvent(payload: Record<string, unknown>, event: Pick<HookEventV2, 'dialect' | 'eventName' | 'phase' | 'family'> & Partial<Pick<HookEventV2, 'args' | 'cwd'>>, profile: LocalProfile | null): MinimisedPost {
  const field = outputFieldOf(payload, event);
  if (!field) return { ok: true, payload, updatedOutput: undefined, scrub: null };
  const scrub = scrubOutput(payload[field.key], profile, { fixtureContext: fixtureContextFor(event, profile) });
  if (!scrub.ok) return scrub;
  // A `keep` field (Copilot's camelCase toolResult) stays for the allowlist, which sends it only as a hash.
  const { [field.key]: _output, ...without } = payload;
  const rest = field.keep ? payload : without;
  const summary = { v: 1, classes: scrub.classes, fingerprints: scrub.fingerprints, sha256: scrub.sha256, bytes: scrub.bytes, action: scrub.action, redactions: scrub.redactions, limitExceeded: scrub.limitExceeded, ...(scrub.fixtureExempted > 0 ? { fixtureExempted: scrub.fixtureExempted, fixtureContext: scrub.fixtureContext } : {}) };
  const { ok: _ok, ...scrubbed } = scrub;
  return { ok: true, payload: { ...rest, swayantra_output: summary }, updatedOutput: scrub.changed ? rewriteFor(event, field.encoding, scrub.value) : undefined, scrub: scrubbed };
}

// ---------------------------------------------------------------------------
// Prompts
// ---------------------------------------------------------------------------

/** The excerpt around the first token: at most `PROMPT_EXCERPT_CHARS`, other classes masked, tokens kept, `…` where it was cut. */
function excerptOf(scanned: string, at: number, detectors: readonly Detector[]): string {
  const start = Math.max(0, at - Math.floor(PROMPT_EXCERPT_CHARS / 2));
  const end = Math.min(scanned.length, start + PROMPT_EXCERPT_CHARS);
  // Never cut a token in half: widen to the token's end, and back to a token's start.
  let s = start;
  let e = end;
  for (const t of parseFingerprintTokens(scanned)) {
    if (t.start < s && t.end > s) s = t.start;
    if (t.start < e && t.end > e) e = t.end;
  }
  const part = scanned.slice(s, e);
  const masked = redactText(part, detectors, { mask: (f) => (f.cls === 'secret' ? (f.fingerprint ? fingerprintToken(f.detector, f.fingerprint) : `[REDACTED:secret:${f.detector}]`) : `[REDACTED:${f.cls}]`), unscanned: 'mask' }).text;
  return `${s > 0 ? '…' : ''}${masked}${e < scanned.length ? '…' : ''}`;
}

/**
 * A prompt event as the hook sends it: `prompt` holds only the fingerprint tokens the local
 * scan put in it (empty when it found none), or a redacted excerpt when the hook blocked the prompt
 * and the tenant set `promptExcerptOnBlock`; `swayantra_prompt` carries the length as typed, the
 * fingerprints and the local verdict. Any other event is returned as it is.
 */
export function minimisePromptEvent(scanned: Record<string, unknown>, original: Record<string, unknown>, event: Pick<HookEventV2, 'phase'>, profile: LocalProfile): Record<string, unknown> {
  if (event.phase !== 'prompt' || typeof scanned.prompt !== 'string') return scanned;
  const text = scanned.prompt;
  const typed = typeof original.prompt === 'string' ? original.prompt : text;
  const found = parseFingerprintTokens(text);
  const tokens = [...new Set(found.map((t) => text.slice(t.start, t.end)))];
  const block = tokens.length > 0;
  const compiled = outputDetectors(profile);
  const excerpt = block && profile.promptExcerptOnBlock && compiled.ok ? excerptOf(text, found[0]!.start, compiled.detectors) : null;
  return {
    ...scanned,
    prompt: excerpt ?? tokens.join(' '),
    swayantra_prompt: { v: 1, length: typed.length, fingerprints: tokens.slice(0, MAX_SUMMARY_FINGERPRINTS), localVerdict: block ? 'block' : 'pass', excerpt: excerpt !== null },
  };
}

/**
 * The event the offline log keeps when the hook has no local profile yet:
 * a prompt as its length and a local verdict only (the built-in secret detectors; no fingerprint key,
 * so no token), never its text; a post event without the tool's output. Every other event is kept as
 * it is (the offline log redacts its arguments with the built-in detectors). Never throws.
 */
export function offlineEventWithoutProfile(event: HookEventV2): HookEventV2 {
  if (event.phase === 'prompt') {
    const text = typeof event.args?.prompt === 'string' ? event.args.prompt : '';
    let block = true;
    try {
      const scan = redactText(text, BUILTIN_DETECTORS.filter((d) => d.cls === 'secret'));
      block = scan.classes.includes('secret') || scan.limitExceeded;
    } catch {
      block = true;
    }
    return { ...event, args: { prompt: '', swayantra_prompt: { v: 1, length: text.length, fingerprints: [], localVerdict: block ? 'block' : 'pass', excerpt: false } } };
  }
  if (event.phase === 'post' && event.response !== undefined) {
    const { response: _output, ...rest } = event;
    return rest as HookEventV2;
  }
  return event;
}
