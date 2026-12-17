/**
 * Pure, no dependencies, and
 * open (the OSS packages may use it).
 *
 * C2, "missing is never clean" (an earlier product's workbench replay: MISSING_INPUT, INCOMPLETE_INPUT and NO_MATCH, each
 * with a reason). A check's result is one of:
 *   - `missing-input`: it had nothing to check (no package named, an empty change, nothing in the window);
 *   - `incomplete-input`: it checked part of its input (a size passed, a source, a scanner or a review failed),
 *     whatever it found in that part;
 *   - `match`: it checked all of its input and found something;
 *   - `no-match`: it checked all of its input and found nothing it knows. Never "healthy" or "safe": it says only
 *     that no known pattern matched.
 * The order is the rule: missing before incomplete before match.
 *
 * C4, "uninspected, never allowed, in the record" (an earlier product's WAF adapter: `full`, `partial` with the reason,
 * `uninspected` with the reason). How much of a governed call the inspection steps saw: `inspected` (all of it),
 * `partially-inspected` (a scan passed its budget, the classifier could not read part of it) or `uninspected` (the
 * inspection did not run). Recording it never changes the decision: every step decides exactly as before, and this
 * is only what the record says about it.
 */

// ---------------------------------------------------------------------------
// C2: missing is never clean
// ---------------------------------------------------------------------------

export const CHECK_RESULTS = ['missing-input', 'incomplete-input', 'match', 'no-match'] as const;
export type CheckResult = (typeof CHECK_RESULTS)[number];

export interface CheckCoverage {
  result: CheckResult;
  /** Why the input was missing or incomplete (unique, in the order found); empty for `match` and `no-match`. */
  reasons: string[];
}

/**
 * The one rule for a check's result (C2). `checked`: how many inputs the check actually examined (packages looked up,
 * a change's lines, decisions in a window); `matched`: what it found; `incomplete`: why part of the input was not
 * examined; `missingReason`: why there was nothing to examine, said when `checked` is zero.
 */
export function checkCoverage(input: { checked: number; matched: number; incomplete?: readonly string[]; missingReason?: string }): CheckCoverage {
  const incomplete = [...new Set((input.incomplete ?? []).filter((r) => typeof r === 'string' && r.length > 0))];
  if (!(input.checked > 0)) return { result: 'missing-input', reasons: [input.missingReason || 'nothing was checked', ...incomplete] };
  if (incomplete.length) return { result: 'incomplete-input', reasons: incomplete };
  return { result: input.matched > 0 ? 'match' : 'no-match', reasons: [] };
}

/** A result that may be read as "nothing found on the whole input". Only `no-match` is; missing and incomplete never are. */
export const isCompleteNoMatch = (c: Pick<CheckCoverage, 'result'>): boolean => c.result === 'no-match';

// ---------------------------------------------------------------------------
// C4: uninspected, never allowed, in the record
// ---------------------------------------------------------------------------

export const INSPECTION_STATES = ['inspected', 'partially-inspected', 'uninspected'] as const;
export type InspectionState = (typeof INSPECTION_STATES)[number];

/** Why an inspection did not see all of a call, with the sentence a report shows for it. */
export const INSPECTION_REASONS = {
  'dlp-request-scan-limit': 'The request DLP scan passed its size, match or depth budget, so part of the request was not scanned.',
  'hook-content-scan-limit': 'The hook could not scan a file\'s content in full and sent its summary marked as past the scan limit.',
  'classifier-unread': 'The command classifier could not read part of the call (risk id shell.opaque).',
  'model-scrub-limit': 'The LLM gateway\'s scrubber passed its scan budget, so part of the prompt was not scanned.',
  'response-dlp-scan-limit': 'The response DLP scan passed its budget, so part of the response was not scanned.',
  'hook-output-scan-limit': 'The hook\'s scan of the tool output passed its budget, so part of the output was not scanned.',
  'scan-incomplete': 'The package or code scan was partial or had nothing to scan (see the scan run\'s failures).',
  'gateway-failure': 'The LLM gateway failed before its decision and passed the request through (fail-open).',
  'response-not-text': 'The response body was not text, so the response DLP scan did not read it.',
  // The proxy's image checks (packages/mcp-gateway/src/image-checks/).
  'image-check-skipped': 'An image was not checked for personal data (sent by link, not a PNG, or past the size or count budget), so it passed through unchanged.',
  'image-check-failed': 'The image check failed on an image (the text reader or the vision model did not answer, or the image could not be read), so it passed through unchanged.',
} as const;
export type InspectionReason = keyof typeof INSPECTION_REASONS;
export const INSPECTION_REASON_IDS = Object.keys(INSPECTION_REASONS) as InspectionReason[];
export const isInspectionReason = (v: unknown): v is InspectionReason => typeof v === 'string' && Object.hasOwn(INSPECTION_REASONS, v);

/** What a decision record says about its inspection (`decisions.resource_snapshot.inspection`). */
export interface InspectionRecord {
  state: InspectionState;
  /** Why it was not inspected in full; empty when `inspected`. Unique and sorted. */
  reasons: InspectionReason[];
}

const STATE_RANK: Record<InspectionState, number> = { inspected: 0, 'partially-inspected': 1, uninspected: 2 };
const uniqueSorted = (reasons: Iterable<InspectionReason>): InspectionReason[] => [...new Set(reasons)].filter(isInspectionReason).sort();

/**
 * The record for what the inspection steps saw: `uninspected` when any inspection did not run, else
 * `partially-inspected` when any saw only part of the call, else `inspected`.
 */
export function inspectionRecord(gaps: { partial?: Iterable<InspectionReason>; uninspected?: Iterable<InspectionReason> } = {}): InspectionRecord {
  const uninspected = uniqueSorted(gaps.uninspected ?? []);
  const partial = uniqueSorted(gaps.partial ?? []);
  const reasons = uniqueSorted([...uninspected, ...partial]);
  if (uninspected.length) return { state: 'uninspected', reasons };
  if (partial.length) return { state: 'partially-inspected', reasons };
  return { state: 'inspected', reasons: [] };
}

/** The stricter of two records, with both records' reasons (a gap found after the decision adds to the record). */
export function mergeInspection(a: InspectionRecord | null | undefined, b: InspectionRecord): InspectionRecord {
  if (!a) return { state: b.state, reasons: uniqueSorted(b.reasons) };
  const state = STATE_RANK[a.state] >= STATE_RANK[b.state] ? a.state : b.state;
  const reasons = uniqueSorted([...a.reasons, ...b.reasons]);
  return state === 'inspected' ? { state, reasons: [] } : { state, reasons };
}

/**
 * A stored record read back, or null when there is none or it does not parse. Null means "not recorded" (a decision
 * recorded before C4, or by a path that does not record it), never "inspected": missing is never clean.
 */
export function parseInspection(value: unknown): InspectionRecord | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const v = value as { state?: unknown; reasons?: unknown };
  if (typeof v.state !== 'string' || !(INSPECTION_STATES as readonly string[]).includes(v.state)) return null;
  const reasons = Array.isArray(v.reasons) ? uniqueSorted(v.reasons.filter(isInspectionReason)) : [];
  const state = v.state as InspectionState;
  // A partial or missing inspection with no reason it can name keeps its state; an `inspected` record never has reasons.
  return state === 'inspected' ? { state, reasons: [] } : { state, reasons };
}

/** The sentences a report shows for a record's reasons. */
export const inspectionReasonText = (r: Pick<InspectionRecord, 'reasons'>): string[] => r.reasons.map((id) => INSPECTION_REASONS[id]);

/**
 * The inspection record of each request in a hash-chained evidence log (the OSS proxy's JSONL, an exported
 * `audit-chain-bundle`): a `decision.*` line's `after.inspection`, made stricter by the inspection on the request's
 * later lines (`tool.result`, `egress.response`: the response scan) with the same `request_id`. A request whose decision
 * line has no record (a line written before the field existed) is absent from the map: not recorded, never inspected.
 * Lines are read in order; a response line before its decision line is not merged.
 */
export function evidenceInspectionByRequest(entries: ReadonlyArray<{ action?: unknown; request_id?: unknown; after?: unknown }>): Map<string, InspectionRecord> {
  const out = new Map<string, InspectionRecord>();
  for (const e of entries) {
    if (!e || typeof e.request_id !== 'string' || typeof e.action !== 'string') continue;
    const after = e.after && typeof e.after === 'object' && !Array.isArray(e.after) ? (e.after as { inspection?: unknown }) : null;
    const record = parseInspection(after?.inspection);
    if (!record) continue;
    if (e.action.startsWith('decision.')) {
      out.set(e.request_id, mergeInspection(out.get(e.request_id), record));
      continue;
    }
    const base = out.get(e.request_id);
    if (base) out.set(e.request_id, mergeInspection(base, record));
  }
  return out;
}
