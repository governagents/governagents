/**
 * Pure.
 *
 * The negative controls mirror an earlier product's upgrade test (`internal/iam/m3f_upgrade_integration_test.go`): a check
 * whose input is missing must report MISSING_INPUT, not a silent NO_MATCH; one whose input is partial must report
 * INCOMPLETE_INPUT even when it found something; and a record that is absent or unreadable is "not recorded", never
 * "inspected".
 */
import { describe, expect, it } from 'bun:test';
import { checkCoverage, evidenceInspectionByRequest, INSPECTION_REASON_IDS, INSPECTION_REASONS, inspectionReasonText, inspectionRecord, isCompleteNoMatch, mergeInspection, parseInspection } from '../src/coverage';

describe('C2: checkCoverage, one rule for every check', () => {
  it('negative control: nothing checked is missing input, never a no-match, even with nothing found', () => {
    const c = checkCoverage({ checked: 0, matched: 0, missingReason: 'no package was named' });
    expect(c).toEqual({ result: 'missing-input', reasons: ['no package was named'] });
    expect(isCompleteNoMatch(c)).toBe(false);
    // Without a reason it still says why, and a NaN or negative count is never read as checked.
    expect(checkCoverage({ checked: Number.NaN, matched: 0 }).result).toBe('missing-input');
    expect(checkCoverage({ checked: -1, matched: 0 }).reasons).toEqual(['nothing was checked']);
  });

  it('negative control: part of the input unchecked is incomplete, whatever was found in the rest', () => {
    expect(checkCoverage({ checked: 3, matched: 0, incomplete: ['a source failed'] })).toEqual({ result: 'incomplete-input', reasons: ['a source failed'] });
    expect(checkCoverage({ checked: 3, matched: 2, incomplete: ['a source failed', 'a source failed', ''] })).toEqual({ result: 'incomplete-input', reasons: ['a source failed'] });
  });

  it('missing beats incomplete, and keeps the incomplete reasons beside its own', () => {
    expect(checkCoverage({ checked: 0, matched: 0, incomplete: ['the command was cut'], missingReason: 'nothing was read' })).toEqual({ result: 'missing-input', reasons: ['nothing was read', 'the command was cut'] });
  });

  it('positive control: a full check says match or no-match, and only no-match is "nothing found on the whole input"', () => {
    expect(checkCoverage({ checked: 5, matched: 1 })).toEqual({ result: 'match', reasons: [] });
    const clean = checkCoverage({ checked: 5, matched: 0 });
    expect(clean).toEqual({ result: 'no-match', reasons: [] });
    expect(isCompleteNoMatch(clean)).toBe(true);
  });
});

describe('C4: the inspection record', () => {
  it('no gap is inspected; a partial gap is partially inspected; any uninspected gap wins', () => {
    expect(inspectionRecord()).toEqual({ state: 'inspected', reasons: [] });
    expect(inspectionRecord({ partial: ['dlp-request-scan-limit', 'classifier-unread', 'dlp-request-scan-limit'] })).toEqual({ state: 'partially-inspected', reasons: ['classifier-unread', 'dlp-request-scan-limit'] });
    expect(inspectionRecord({ partial: ['model-scrub-limit'], uninspected: ['gateway-failure'] })).toEqual({ state: 'uninspected', reasons: ['gateway-failure', 'model-scrub-limit'] });
  });

  it('a gap found later never lowers the state and keeps both reasons', () => {
    const decided = inspectionRecord({ partial: ['dlp-request-scan-limit'] });
    expect(mergeInspection(decided, inspectionRecord({ partial: ['response-dlp-scan-limit'] }))).toEqual({ state: 'partially-inspected', reasons: ['dlp-request-scan-limit', 'response-dlp-scan-limit'] });
    expect(mergeInspection(inspectionRecord({ uninspected: ['gateway-failure'] }), inspectionRecord({ partial: ['model-scrub-limit'] })).state).toBe('uninspected');
    expect(mergeInspection(inspectionRecord(), inspectionRecord({ partial: ['hook-output-scan-limit'] }))).toEqual({ state: 'partially-inspected', reasons: ['hook-output-scan-limit'] });
    // No record yet (a decision recorded before C4): the gap is the record, never "inspected" plus a reason.
    expect(mergeInspection(null, inspectionRecord({ partial: ['response-dlp-scan-limit'] }))).toEqual({ state: 'partially-inspected', reasons: ['response-dlp-scan-limit'] });
  });

  it('negative control: an absent or unreadable stored record is "not recorded" (null), never inspected', () => {
    for (const v of [undefined, null, 'inspected', [], {}, { state: 'clean' }, { state: 1 }]) expect(parseInspection(v)).toBeNull();
    expect(parseInspection({ state: 'partially-inspected', reasons: ['dlp-request-scan-limit', 'made-up', 7] })).toEqual({ state: 'partially-inspected', reasons: ['dlp-request-scan-limit'] });
    // A partial record whose reasons were lost stays partial; an inspected record never carries reasons.
    expect(parseInspection({ state: 'uninspected' })).toEqual({ state: 'uninspected', reasons: [] });
    expect(parseInspection({ state: 'inspected', reasons: ['classifier-unread'] })).toEqual({ state: 'inspected', reasons: [] });
  });

  it('every reason has a sentence a report can show', () => {
    expect(INSPECTION_REASON_IDS.length).toBeGreaterThan(0);
    for (const id of INSPECTION_REASON_IDS) expect(INSPECTION_REASONS[id]).toMatch(/\.$/);
    expect(inspectionReasonText(inspectionRecord({ partial: ['classifier-unread'] }))).toEqual([INSPECTION_REASONS['classifier-unread']]);
  });
});

describe('evidence log inspection per request (OSS proxy)', () => {
  const line = (action: string, request_id: string, inspection?: unknown) => ({ action, request_id, after: inspection === undefined ? { x: 1 } : { inspection } });

  it('the decision line is the record; the response line with the same request makes it stricter', () => {
    const m = evidenceInspectionByRequest([
      line('decision.allowed', 'a', { state: 'inspected', reasons: [] }),
      line('tool.result', 'a', { state: 'partially-inspected', reasons: ['response-dlp-scan-limit'] }),
      line('decision.denied', 'b', { state: 'partially-inspected', reasons: ['dlp-request-scan-limit'] }),
      line('egress.response', 'c', { state: 'partially-inspected', reasons: ['response-not-text'] }),
    ]);
    expect(m.get('a')).toEqual({ state: 'partially-inspected', reasons: ['response-dlp-scan-limit'] });
    expect(m.get('b')).toEqual({ state: 'partially-inspected', reasons: ['dlp-request-scan-limit'] });
    // A response line with no decision line (the decision was in another export) makes no record.
    expect(m.has('c')).toBe(false);
  });

  it('negative control: a decision line written before the field is absent (not recorded), even with a recorded response', () => {
    const m = evidenceInspectionByRequest([
      line('decision.allowed', 'old'),
      line('tool.result', 'old', { state: 'inspected', reasons: [] }),
      line('decision.allowed', 'junk', 'inspected'),
      { action: 'decision.allowed', request_id: 7, after: { inspection: { state: 'inspected', reasons: [] } } },
      null as unknown as { action: string },
    ]);
    expect(m.size).toBe(0);
  });

  it('response-not-text is a known reason with a sentence', () => {
    expect(parseInspection({ state: 'partially-inspected', reasons: ['response-not-text'] })).toEqual({ state: 'partially-inspected', reasons: ['response-not-text'] });
    expect(INSPECTION_REASONS['response-not-text']).toMatch(/not text/);
  });
});
