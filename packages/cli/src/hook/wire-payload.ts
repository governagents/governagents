/**
 * What the hook sends, field by field (and §4).
 *
 * `buildWirePayload(payload, event, opts)` runs after this step has taken a post
 * event's output out (`./post-output.ts`) and before the local secret scan
 * (`./local-scan.ts`). It keeps only the fields the runtime's rule names
 * (`wireRuleFor` in `@governagents/connectors/hooks`, keyed by runtime and event)
 * and minimises the tool input by family:
 *   - shell: the command (scanned next, so its secrets leave as fingerprint
 *     tokens), the fields the rule names, and numbers and booleans; the
 *     model-written `description` and anything else are dropped;
 *   - file write, edit and delete: the path fields, numbers and booleans; every
 *     other string becomes a `WireContentSummary` (SHA-256, size, fingerprint
 *     tokens and redacted excerpts of at most 512 bytes around each finding);
 *     a patch tool's patch text keeps only its header lines (`patchSkeleton`)
 *     with its summary beside it;
 *   - every other family keeps its input (scanned next): the agent family (a subagent's `prompt`), `web.fetch` (its
 *     `prompt`), `web.search` and the known `other` tools send their input as the runtime sent it, secrets as
 *     fingerprint tokens (docs/dev/connectors.md lists them; §4 has no row for them).
 * A field with the `hash` treatment (Cursor `beforeReadFile`'s `content`, a
 * failed tool's error text) becomes a summary without excerpts. An event whose
 * runtime has no rule for it is refused: nothing is sent and the hook denies.
 *
 * Excerpts. The content is scanned with the local scan's catalog (the built-in
 * secret detectors and the tenant's secret-class ones, `profileDetectors`; replaces secrets only), on the whole text, before any window is cut: each
 * secret becomes its fingerprint token first, so a window can only hold whole
 * tokens, never part of a secret. Windows of at most `WIRE_EXCERPT_MAX_BYTES`
 * UTF-8 bytes are centred on each finding, merged when they overlap, at most
 * `WIRE_MAX_EXCERPTS` of them. PII, financial and PHI values in a file's
 * content are not looked for here (the whole catalog on 1 MB would break the
 * 10 ms budget), so the server sees them only where they sit inside an
 * excerpt. Content past the scan limit (1 MiB) is not scanned: the summary says
 * `limitExceeded`, and the server's DLP reads that as its own scan's limit (so
 * the call is never treated as free of secrets).
 *
 * `minimiseLocation(body, home)` runs on the finished body (after the local
 * context and the execution-context digest are added): the working directory
 * relative to the workspace root, the root, the resolved scripts' paths and
 * the digest's display values with the home directory as `~`, and
 * `swayantra_home` only when the runtime's own fields that are sent already
 * name the home directory (`mentionsHome`).
 *
 * `minimiseWithoutProfile(payload, event, opts)` is the same cut without the tenant key, for the offline log when
 * no local profile is held: content as its hash and size only, home as `~` everywhere.
 *
 * Import rule: part of the hook graph (`scripts/lint-hook-imports.mjs`): only
 * the connectors hooks subpath and the cedar-free policy subpaths.
 */
import { createHash } from 'node:crypto';
import { realpathSync } from 'node:fs';
import * as path from 'node:path';
import {
  homeRelative as posixHomeRelative,
  mentionsHome as posixMentionsHome,
  noWireRuleReason,
  patchSkeleton,
  WIRE_CONTENT_MARK,
  WIRE_EXCERPT_MAX_BYTES,
  WIRE_FORMAT_VERSION,
  WIRE_HOME_FIELD,
  WIRE_HOOK_FIELDS,
  WIRE_MAX_EXCERPTS,
  WIRE_MAX_FINGERPRINTS,
  WIRE_PATCH_FIELD,
  wireHashText,
  wireRuleFor,
  type HookEventV2,
  type WireContentSummary,
  type WireRule,
} from '@governagents/connectors/hooks';
import { findingValue, fingerprintSecret, fingerprintToken, scanString, type Detector, type TextFinding } from '@governagents/policy/classify';
import { FILE_PATH_FIELDS, FILE_PATHS_FIELDS, PATCH_FIELDS, PATCH_TOOLS } from '@governagents/policy/commands';
import { isWindowsPath, mentionsWindowsHome, tildeAllWindows, windowsHomeRelative } from '../platform/windows-paths';
import { decodeFingerprintKey, missingKeyReason, type LocalProfile } from './local-profile';

/**
 * `p` with a leading home as `~`. A Windows home matches case-insensitively, with the drive letter
 * normalised, either separator and the Git Bash form `/c/Users/<name>`; a POSIX home is matched as
 * `@governagents/connectors/hooks` matches it, unchanged.
 */
export function homeRelative(p: string, home: string | null | undefined): string {
  if (home && isWindowsPath(home)) return p ? windowsHomeRelative(p, home) : p;
  return posixHomeRelative(p, home);
}

/** True when `text` holds the home as a path (Windows: any spelling, case-insensitively). */
export function mentionsHome(text: string, home: string | null | undefined): boolean {
  if (home && isWindowsPath(home)) return mentionsWindowsHome(text, home);
  return posixMentionsHome(text, home);
}
import { nativeHmacSha256, profileDetectors, scanFailedReason } from './local-scan';

export interface WireOptions {
  /** The `<runtime>` the hook was started for (`governagents hook <runtime>`): the allowlist's key. */
  runtime: string;
  /** The tenant's fingerprint key and detectors. */
  profile: LocalProfile;
  /** The OS account's home directory (a Cursor shell input's `working_directory` is sent with it as `~`); null when unknown. */
  home: string | null;
  /** Hook fields already in the payload to carry through (the `swayantra_output`, when it summarised the output). */
  carry?: readonly string[];
}

/**
 * `timings` (milliseconds): `prepareMs` builds the detector plan (a fixed cost per process, as the local scan's), `scanMs`
 * is the detector pass over the contents summarised (the local scan's work, moved here), and `totalMs` the whole build
 * (the hashes and the summaries' assembly included), which the hook reports as `wire-ms`.
 */
export type WireResult = { ok: true; payload: Record<string, unknown>; summaries: number; replaced: number; prescanned: ReadonlySet<object>; timings: { prepareMs: number; scanMs: number; totalMs: number } } | { ok: false; reason: string };

const own = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);
const isRecord = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const PATH_KEYS: ReadonlySet<string> = new Set<string>([...FILE_PATH_FIELDS, ...FILE_PATHS_FIELDS]);
const PATCH_KEYS: readonly string[] = PATCH_FIELDS;
const BEGIN_PATCH = /^\*\*\* Begin Patch\s*$/m;
/** Containers nested deeper than this in a file tool's input become one summary of their JSON. */
const MAX_INPUT_DEPTH = 8;

interface SummaryContext {
  detectors: readonly Detector[];
  /** The tenant's fingerprint key; null for the offline log's key-less form (`minimiseWithoutProfile`): no scan, no excerpts. */
  key: Uint8Array | null;
  count: number;
  /** Summary objects already scanned with this detector catalog; the following whole-payload scan skips only these identities. */
  prescanned: Set<object>;
  /** Secret findings replaced while the summaries were built. */
  replaced: number;
  /** Milliseconds in the detector pass (`scanString`) and the token masks. */
  scanMs: number;
}

const clock = (): number => (typeof performance !== 'undefined' ? performance.now() : Date.now());

/** The fingerprint token of a secret finding (the token itself when the text already held one). */
function tokenOf(key: Uint8Array, text: string, f: TextFinding): string {
  return fingerprintToken(f.detector, f.fingerprint ?? fingerprintSecret(key, f.detector, findingValue(text, f), nativeHmacSha256));
}

const byteLen = (s: string) => Buffer.byteLength(s, 'utf8');

/** The longest prefix of `s` whose UTF-8 is at most `max` bytes (never half a surrogate pair). */
function fitBytes(s: string, max: number): string {
  if (byteLen(s) <= max) return s;
  let lo = 0;
  let hi = s.length;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (byteLen(s.slice(0, mid)) <= max) lo = mid;
    else hi = mid - 1;
  }
  let cut = lo;
  const c = s.charCodeAt(cut - 1);
  if (cut > 0 && c >= 0xd800 && c <= 0xdbff) cut -= 1;
  return s.slice(0, cut);
}

/**
 * Excerpts of `masked` around each span (`[start, end)` in `masked`), at most `WIRE_EXCERPT_MAX_BYTES`
 * each, merged when they overlap; a window never cuts a token (`tokens`: their spans in `masked`).
 */
function excerptsOf(masked: string, spans: ReadonlyArray<[number, number]>, tokens: ReadonlyArray<[number, number]>): { excerpts: string[]; omitted: number } {
  const windows: Array<[number, number]> = [];
  for (const [s, e] of spans) {
    const len = e - s;
    const room = Math.max(0, Math.floor((WIRE_EXCERPT_MAX_BYTES - Math.min(len, WIRE_EXCERPT_MAX_BYTES)) / 2));
    let ws = Math.max(0, s - room);
    let we = Math.min(masked.length, e + room);
    // Never half a token at either edge: move the edge out of it (shrinking the window).
    for (const [ts, te] of tokens) {
      if (ts < ws && te > ws) ws = te;
      if (ts < we && te > we) we = ts;
    }
    if (we <= ws) continue;
    const last = windows[windows.length - 1];
    if (last && ws <= last[1]) last[1] = Math.max(last[1], we);
    else windows.push([ws, we]);
  }
  const out: string[] = [];
  let omitted = 0;
  for (const [ws, we] of windows) {
    if (out.length >= WIRE_MAX_EXCERPTS) { omitted += 1; continue; }
    // A merged window can pass the byte cap: keep its first part, cut before any token it would split.
    let text = fitBytes(masked.slice(ws, we), WIRE_EXCERPT_MAX_BYTES);
    const end = ws + text.length;
    for (const [ts, te] of tokens) if (ts < end && te > end) text = masked.slice(ws, ts);
    if (text) out.push(text);
  }
  return { excerpts: out, omitted };
}

/**
 * The summary of one content value: its SHA-256 and size (of its text, or of its JSON), the
 * fingerprint tokens of its secrets and, with `excerpts`, the windows around each finding.
 */
export function summariseContent(value: unknown, ctx: SummaryContext, opts: { excerpts: boolean }): WireContentSummary {
  ctx.count += 1;
  const text = typeof value === 'string' ? value : (JSON.stringify(value) ?? '');
  const digest = createHash('sha256').update(text, 'utf8').digest();
  const key = ctx.key;
  // Without the tenant key (the offline log before any profile was fetched): the hash and size only, nothing scanned or cut out.
  if (!key) {
    const summary: WireContentSummary = { [WIRE_CONTENT_MARK]: WIRE_FORMAT_VERSION, sha256: wireHashText(new Uint8Array(digest)), bytes: byteLen(text), fingerprints: [] };
    ctx.prescanned.add(summary);
    return summary;
  }
  const scanStarted = clock();
  const scan = scanString(text, ctx.detectors);
  // The masked text: secrets as tokens, every other class as typed; each finding's span in it.
  let masked = '';
  let cursor = 0;
  const spans: Array<[number, number]> = [];
  const tokens: Array<[number, number]> = [];
  const fingerprints = new Set<string>();
  for (const f of scan.findings) {
    masked += text.slice(cursor, f.start);
    const start = masked.length;
    if (f.cls === 'secret') {
      ctx.replaced += 1;
      const token = tokenOf(key, text, f);
      if (fingerprints.size < WIRE_MAX_FINGERPRINTS) fingerprints.add(token);
      masked += token;
      tokens.push([start, masked.length]);
    } else masked += text.slice(f.start, f.end);
    spans.push([start, masked.length]);
    cursor = f.end;
  }
  masked += text.slice(cursor, scan.scanned);
  ctx.scanMs += clock() - scanStarted;
  const summary: WireContentSummary = { [WIRE_CONTENT_MARK]: WIRE_FORMAT_VERSION, sha256: wireHashText(new Uint8Array(digest)), bytes: byteLen(text), fingerprints: [...fingerprints].sort() };
  if (opts.excerpts && spans.length) {
    const ex = excerptsOf(masked, spans, tokens);
    if (ex.excerpts.length) summary.excerpts = ex.excerpts;
    if (ex.omitted) summary.excerptsOmitted = ex.omitted;
  }
  if (scan.limitExceeded) summary.limitExceeded = true;
  ctx.prescanned.add(summary);
  return summary;
}

/** The patch text of a file tool's input, and its field, when the tool takes a patch (as `fileToolTargets` decides it). */
function patchFieldOf(input: Record<string, unknown>, toolName: string): string | null {
  for (const f of PATCH_KEYS) {
    const v = input[f];
    if (typeof v === 'string' && v.trim()) return PATCH_TOOLS.has(toolName) || BEGIN_PATCH.test(v) ? f : null;
  }
  return null;
}

/** A file tool's input: paths, numbers and booleans kept; every other string a summary; a patch as its skeleton and summary. */
function fileInput(value: Record<string, unknown>, toolName: string, ctx: SummaryContext, depth: number): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const patch = depth === 0 ? patchFieldOf(value, toolName) : null;
  for (const [k, v] of Object.entries(value)) {
    if (k === WIRE_PATCH_FIELD) continue;
    if (k === patch && typeof v === 'string') {
      out[k] = patchSkeleton(v);
      out[WIRE_PATCH_FIELD] = summariseContent(v, ctx, { excerpts: true });
      continue;
    }
    out[k] = fileValue(v, PATH_KEYS.has(k), toolName, ctx, depth + 1);
  }
  return out;
}

function fileValue(v: unknown, isPath: boolean, toolName: string, ctx: SummaryContext, depth: number): unknown {
  if (v === null || v === undefined || typeof v === 'number' || typeof v === 'boolean') return v;
  if (typeof v === 'string') return isPath ? v : summariseContent(v, ctx, { excerpts: true });
  if (depth > MAX_INPUT_DEPTH) return summariseContent(v, ctx, { excerpts: true });
  if (Array.isArray(v)) return v.map((x) => fileValue(x, isPath, toolName, ctx, depth + 1));
  if (isRecord(v)) return fileInput(v, toolName, ctx, depth);
  return summariseContent(String(v), ctx, { excerpts: true });
}

/** A shell tool's input: the fields the rule names (a `home-path` one with home as `~`), numbers and booleans. */
function shellInput(value: Record<string, unknown>, rule: WireRule, home: string | null): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value)) {
    const how = own(rule.shellInput, k) ? rule.shellInput[k] : undefined;
    if (how === 'keep') out[k] = v;
    else if (how === 'home-path') { if (typeof v === 'string') out[k] = homeRelative(v, home); }
    else if (typeof v === 'number' || typeof v === 'boolean') out[k] = v;
  }
  return out;
}

/** The tool input minimised for its family. A JSON-string input (Cursor MCP) is minimised as the object it holds and sent as a string again. */
function toolInput(value: unknown, event: Pick<HookEventV2, 'family' | 'toolName' | 'rawInput'>, rule: WireRule, ctx: SummaryContext, home: string | null): unknown {
  const family = event.family;
  if (family !== 'shell' && family !== 'file.write' && family !== 'file.delete') return value;
  let obj: Record<string, unknown> | null = isRecord(value) ? value : null;
  let asString = false;
  if (!obj && typeof value === 'string') {
    try {
      const parsed: unknown = JSON.parse(value);
      if (isRecord(parsed)) { obj = parsed; asString = true; }
    } catch {
      // A bare patch text, which the Copilot adapter read as `{ patch }`: sent as that object. Anything else is summarised below.
      if (family !== 'shell' && isRecord(event.rawInput)) obj = event.rawInput;
    }
  }
  // An input that is neither an object nor a JSON string of one: the adapter refuses it for a tool event anyway.
  if (!obj) return family === 'shell' ? value : summariseContent(value, ctx, { excerpts: true });
  const out = family === 'shell' ? shellInput(obj, rule, home) : fileInput(obj, event.toolName, ctx, 0);
  return asString ? JSON.stringify(out) : out;
}

/**
 * The runtime's payload cut to its rule, tool input minimised, before the local scan.
 * Total: never throws; a failure (no rule, no fingerprint key, a tenant detector that does not
 * compile here) is a reason, and the hook sends nothing.
 */
export function buildWirePayload(payload: Record<string, unknown>, event: HookEventV2, opts: WireOptions): WireResult {
  try {
    const rule = wireRuleFor(opts.runtime, event.eventName, event.phase);
    if (!rule) return { ok: false, reason: noWireRuleReason(opts.runtime, event.eventName) };
    const key = decodeFingerprintKey(opts.profile.fingerprintKey.key);
    if (!key) return { ok: false, reason: missingKeyReason('the local profile holds no usable key') };
    const compiled = profileDetectors(opts.profile);
    if (!compiled.ok) return compiled;
    const started = clock();
    // The detector plan (the keyword automaton) first, timed apart, as the local scan does: a fixed cost per process.
    scanString(' ', compiled.detectors);
    const prepareMs = clock() - started;
    const ctx: SummaryContext = { detectors: compiled.detectors, key, count: 0, prescanned: new Set(), replaced: 0, scanMs: 0 };
    const out = ruleFields(payload, event, rule, ctx, opts.home);
    for (const k of opts.carry ?? []) if (own(payload, k) && (WIRE_HOOK_FIELDS as readonly string[]).includes(k)) out[k] = payload[k];
    return { ok: true, payload: out, summaries: ctx.count, replaced: ctx.replaced, prescanned: ctx.prescanned, timings: { prepareMs, scanMs: ctx.scanMs, totalMs: clock() - started } };
  } catch (err) {
    return { ok: false, reason: scanFailedReason(err instanceof Error ? err.name : 'an error') };
  }
}

/** The fields `rule` names, each by its treatment (`cwd` from the adapter's working directory, `minimiseLocation` makes it relative). */
function ruleFields(payload: Record<string, unknown>, event: HookEventV2, rule: WireRule, ctx: SummaryContext, home: string | null): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, how] of Object.entries(rule.fields)) {
    if (how === 'cwd') {
      // The adapter's working directory (Cursor falls back to `workspace_roots`).
      if (event.cwd) out[k] = event.cwd;
      continue;
    }
    if (!own(payload, k)) continue;
    const v = payload[k];
    if (how === 'keep') out[k] = v;
    else if (how === 'hash') out[k] = summariseContent(v, ctx, { excerpts: false });
    else out[k] = toolInput(v, event, rule, ctx, home);
  }
  return out;
}

/**
 * What the offline log keeps of an event when the hook has no local profile (a first run while the
 * control plane is unreachable, or a cache it cannot use then), whose entries are uploaded on the next successful call. The same allowlist and family minimisation as `buildWirePayload`, without the tenant key: fields no rule
 * names are dropped, the shell `description` too, every non-path string of a file write, edit or delete and every
 * `hash` field becomes `{ swayantra_content, sha256, bytes }` with no fingerprints and no excerpts (nothing is scanned
 * here; the offline log's own redaction, `decisionAfter`, then masks what the built-in detectors find in the strings
 * that are kept), a patch keeps its skeleton, and `cwd` and every other string name the home directory only as `~`
 * (`tildeValue`). Prompts and post-event output are reduced by `offlineEventWithoutProfile` after this. A governed event
 * whose runtime has no rule for it is refused, as online: nothing is logged.
 */
export function minimiseWithoutProfile(payload: Record<string, unknown>, event: HookEventV2, opts: { runtime: string; home: string | null; homes?: readonly string[] }): { ok: true; payload: Record<string, unknown> } | { ok: false; reason: string } {
  try {
    const rule = wireRuleFor(opts.runtime, event.eventName, event.phase);
    if (!rule) return { ok: false, reason: noWireRuleReason(opts.runtime, event.eventName) };
    const ctx: SummaryContext = { detectors: [], key: null, count: 0, prescanned: new Set(), replaced: 0, scanMs: 0 };
    const out = ruleFields(payload, event, rule, ctx, opts.home);
    return { ok: true, payload: tildeValue(out, opts.homes ?? homeSpellings(opts.home)) as Record<string, unknown> };
  } catch (err) {
    return { ok: false, reason: scanFailedReason(err instanceof Error ? err.name : 'an error') };
  }
}

/**
 * `value` with every path occurrence of the home directory (any of `homes`, the longest spelling first, so a real path
 * that holds a shorter spelling is replaced whole) as `~`, in every string at any depth (keys unchanged). What the
 * offline log keeps names the home directory only as `~`.
 */
export function tildeValue(value: unknown, homes: readonly string[], depth = 0): unknown {
  if (!homes.length) return value;
  const ordered = [...homes].sort((a, b) => b.length - a.length);
  const walk = (v: unknown, d: number): unknown => {
    if (typeof v === 'string') return ordered.reduce((acc, h) => tildeAll(acc, h), v);
    if (v === null || typeof v !== 'object') return v;
    // Deeper than the offline log keeps anyway (`boundedPreview` cuts at 6 levels).
    if (d > MAX_INPUT_DEPTH * 2) return '[truncated]';
    if (Array.isArray(v)) return v.map((x) => walk(x, d + 1));
    return Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, walk(x, d + 1)]));
  };
  return walk(value, depth);
}

// ---------------------------------------------------------------------------
// Location
// ---------------------------------------------------------------------------

/** `value` with every path occurrence of `home` replaced by `~` (a display value may list several paths). */
export function tildeAll(value: string, home: string | null): string {
  if (!home) return value;
  if (isWindowsPath(home)) return tildeAllWindows(value, home);
  const h = home.length > 1 ? home.replace(/[\\/]+$/, '') : home;
  if (h === '' || h === '/' || !value.includes(h)) return value;
  const escaped = h.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return value.replace(new RegExp(`${escaped}(?=$|[\\\\/"'\\s:;,)\\]}])`, 'g'), '~');
}

/** The working directory relative to `root` (`.` for the root itself), or with home as `~` when it is not under the root. */
export function cwdOnWire(cwd: string, root: string | null, home: string | null): string {
  if (!cwd) return cwd;
  if (root && path.isAbsolute(cwd) && path.isAbsolute(root)) {
    const rel = path.relative(root, cwd);
    if (rel === '') return '.';
    if (!rel.startsWith('..') && !path.isAbsolute(rel)) return rel.split(path.sep).join('/');
  }
  return homeRelative(cwd, home);
}

/** The home directory and the other spellings of it (its real path, when a link leads there): each is put as `~`. */
export function homeSpellings(home: string | null, realpath: (p: string) => string | null = safeRealpath): string[] {
  if (!home) return [];
  const real = realpath(home);
  return [...new Set([home, ...(real ? [real] : [])])];
}

function safeRealpath(p: string): string | null {
  try { return realpathSync(p); } catch { return null; }
}

/** `p` with the first home spelling it starts with as `~`. */
function tildeOf(p: string, homes: readonly string[]): string {
  for (const h of homes) {
    const t = homeRelative(p, h);
    if (t !== p) return t;
  }
  return p;
}

/**
 * The finished body with its location minimised: `cwd` relative to the workspace root,
 * `workspace_root`, the resolved scripts' paths and the digest's display values with home as `~`
 * (`homes`: the home directory and its other spellings, `homeSpellings`), and `swayantra_home` set
 * only when the runtime's own fields name the home directory already.
 */
export function minimiseLocation(body: Record<string, unknown>, home: string | null, homes: readonly string[] = home ? [home] : []): Record<string, unknown> {
  const out: Record<string, unknown> = { ...body };
  delete out[WIRE_HOME_FIELD];
  const root = typeof body.workspace_root === 'string' && body.workspace_root ? body.workspace_root : null;
  if (typeof body.cwd === 'string') {
    const rel = cwdOnWire(body.cwd, root, null);
    out.cwd = rel === body.cwd ? tildeOf(body.cwd, homes) : rel;
  }
  if (root) out.workspace_root = tildeOf(root, homes);
  const verdicts = body.swayantra_local_verdicts;
  if (isRecord(verdicts) && Array.isArray(verdicts.indirections)) {
    out.swayantra_local_verdicts = { ...verdicts, indirections: verdicts.indirections.map((i) => (isRecord(i) && Array.isArray(i.paths) ? { ...i, paths: i.paths.map((p) => (typeof p === 'string' ? tildeOf(p, homes) : p)) } : i)) };
  }
  const ecd = body.ecd;
  if (isRecord(ecd) && isRecord(ecd.display)) {
    out.ecd = { ...ecd, display: Object.fromEntries(Object.entries(ecd.display).map(([k, v]) => [k, typeof v === 'string' ? homes.reduce((acc, h) => tildeAll(acc, h), v) : v])) };
  }
  if (home) {
    // The runtime's own fields as they go out (the hook's fields name home only as `~` now).
    const runtimeFields = JSON.stringify(Object.fromEntries(Object.entries(out).filter(([k]) => !(WIRE_HOOK_FIELDS as readonly string[]).includes(k))));
    // As JSON writes it too: a Windows home's backslashes are escaped there.
    if (homes.some((h) => mentionsHome(runtimeFields, h) || mentionsHome(runtimeFields, JSON.stringify(h).slice(1, -1)))) out[WIRE_HOME_FIELD] = home.length > 1 ? home.replace(/[\\/]+$/, '') : home;
  }
  return out;
}
