import { describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import { BUILTIN_DETECTORS, CHUNK_SIZE, classifyArguments, compileDetector, redactForTransmission, redactText, redactValue, SCAN_LIMIT, scanText, type Detector } from '../src/classify';

describe('DLP detectors', () => {
  it('detects PHI, JWTs, Google keys and secret assignments; ordinary text stays clean', () => {
    expect(classifyArguments({ note: 'MRN: 00123456 admitted' })).toEqual(['phi']);
    // A ten-digit provider id is also a phone-shaped run: both classes are reported.
    expect(classifyArguments({ note: 'NPI 1234567893' })).toEqual(['phi', 'pii']);
    expect(classifyArguments({ note: 'diagnosis code E11.9' })).toEqual(['phi']);
    expect(classifyArguments({ note: 'patient was diagnosed with hypertension' })).toEqual(['phi']);
    expect(classifyArguments({ t: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U' })).toEqual(['secret']);
    expect(classifyArguments({ k: 'AIzaSyA-12345abcdefghijklmnopqrstuvwxyz' })).toEqual(['secret']);
    expect(classifyArguments({ cfg: 'api_key = ab12cd34ef56gh78' })).toEqual(['secret']);
    expect(classifyArguments({ text: 'Fix the flaky test in CI, see run 42', labels: ['bug'] })).toEqual([]);
  });

  it('scans spans without overlap and redacts text and nested values', () => {
    const text = 'mail jane@example.com, card 4111 1111 1111 1111, key sk_live_abcdefghijklmnop';
    expect(scanText(text).map((f) => f.cls)).toEqual(['pii', 'financial', 'secret']);
    expect(redactText(text).text).toBe('mail [REDACTED:pii], card [REDACTED:financial], key [REDACTED:secret]');
    expect(redactText(text, BUILTIN_DETECTORS, { classes: new Set(['secret']) })).toMatchObject({ text: 'mail jane@example.com, card 4111 1111 1111 1111, key [REDACTED:secret]', classes: ['secret'], redactions: 1 });
    const r = redactValue({ a: ['x', { email: 'bob@example.com' }], card: 4111111111111111, n: 3 });
    expect(r.value).toEqual({ a: ['x', { email: '[REDACTED:pii]' }], card: '[REDACTED:financial]', n: 3 });
    expect(r).toMatchObject({ classes: ['financial', 'pii'], redactions: 2 });
    expect(redactValue(null).value).toBeNull();
    
    expect(redactText(text).limitExceeded).toBe(false);
    expect(r.limitExceeded).toBe(false);
  });

  it('uses stable detector provenance and never returns a partial value for transmission', () => {
    const secret = `sk_live_${crypto.randomBytes(24).toString('hex')}`;
    const aroundBoundary = `${'x'.repeat(CHUNK_SIZE - 12)} ${secret}\nsecond line`;
    const scan = scanText(aroundBoundary);
    expect(scan.map(({ detector, cls }) => ({ detector, cls }))).toEqual([{ detector: 'secret.stripe-live-key', cls: 'secret' }]);
    const redacted = redactForTransmission({ [`token_${secret}`]: [`first ${secret}`, { nested: aroundBoundary }] }, BUILTIN_DETECTORS, {
      classes: new Set(['secret']),
      mask: (finding) => `[REDACTED:${finding.cls}:${finding.detector}]`,
    });
    expect(redacted.ok).toBe(true);
    if (redacted.ok) {
      expect(redacted.classes).toEqual(['secret']);
      expect(JSON.stringify(redacted.value)).not.toContain(secret);
      expect(JSON.stringify(redacted.value)).toContain('[REDACTED:secret:secret.stripe-live-key]');
    }

    expect(redactForTransmission({ content: 'x'.repeat(SCAN_LIMIT + 1) })).toEqual({ ok: false, reason: 'scan-incomplete' });
    const throwingDetector: Detector = { id: 'throws', cls: 'secret', re: /ordinary/g };
    throwingDetector.re.exec = () => { throw new Error('test'); };
    expect(redactForTransmission({ content: 'ordinary' }, [throwingDetector])).toEqual({ ok: false, reason: 'scan-failed' });
  });

  
  it('names the split Stripe detector and its class on each finding', () => {
    const body = ['Zq8R2mXv', '7LpK4nTd', '9WcY3bHf'].join('');
    const text = `live sk_live_${body} test sk_test_${body} pub pk_live_${body} org sk_org_${body} hook whsec_${body}`;
    expect(scanText(text).map((f) => [f.detector, f.secret?.secretClass, f.secret?.confidence])).toEqual([
      ['secret.stripe-live-key', 'live', 'high'],
      ['secret.stripe-test-key', 'sandbox', 'medium'],
      ['secret.stripe-publishable-key', 'public', 'high'],
      ['secret.stripe-org-key', 'live', 'high'],
      ['secret.stripe-webhook-secret', 'live', 'high'],
    ]);
    expect(redactText(text).text).toBe('live [REDACTED:secret] test [REDACTED:secret] pub [REDACTED:secret] org [REDACTED:secret] hook [REDACTED:secret]');
  });

  it('compiles tenant detectors: keywords are escaped and word-bounded; bad or oversized regexes are rejected', () => {
    const kw = compileDetector({ id: 'conf', cls: 'confidential', kind: 'keyword', pattern: 'C.O.N.F' });
    expect(kw.ok).toBe(true);
    if (kw.ok) {
      expect(classifyArguments({ t: 'this is C.O.N.F material' }, [kw.detector])).toEqual(['confidential']);
      expect(classifyArguments({ t: 'CXOXNXF' }, [kw.detector])).toEqual([]);
    }
    const re = compileDetector({ id: 'tck', cls: 'ticket', kind: 'regex', pattern: 'TCK-\\d{6}' });
    expect(re.ok).toBe(true);
    if (re.ok) expect(redactValue({ t: 'see TCK-123456' }, [re.detector]).value).toEqual({ t: 'see [REDACTED:ticket]' });
    expect(compileDetector({ id: 'bad', cls: 'x', kind: 'regex', pattern: '(' }).ok).toBe(false);
    expect(compileDetector({ id: 'big', cls: 'x', kind: 'regex', pattern: 'a'.repeat(301) }).ok).toBe(false);
    expect(compileDetector({ id: 'empty', cls: 'x', kind: 'keyword', pattern: '' }).ok).toBe(false);
  });
});
