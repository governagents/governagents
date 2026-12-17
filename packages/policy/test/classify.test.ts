import { describe, expect, it } from 'bun:test';
import { benchText } from '../scripts/bench-text';
import { BUILTIN_DETECTORS, classifyArguments, LEGACY_SECRET_DETECTORS, NON_SECRET_DETECTORS, scanText } from '../src/classify';

// CI fix (22 Oct 2026): `DIGIT_RUN` builds only its matches of ten digits or more, which are all the phone and card
// detectors accept; the plain pattern returns every match. Their findings must be the same, and so must every
// match of ten digits, its span and the `lastIndex` after it.
describe('the digit-run pattern of pii.phone and financial.card', () => {
  const gated = NON_SECRET_DETECTORS.find((d) => d.id === 'pii.phone')!.re;
  const plain = new RegExp(gated.source, gated.flags);
  const PLAIN = BUILTIN_DETECTORS.map((d) => (d.re === gated ? { ...d, re: plain } : d));
  const digits = (m: string) => [...m].filter((c) => c >= '0' && c <= '9').length;
  /** Every match from `re`'s own `exec` loop: index, text and the `lastIndex` after it. */
  const execAll = (re: RegExp, s: string) => {
    const out: string[] = [];
    re.lastIndex = 0;
    for (let m = re.exec(s); m !== null; m = re.exec(s)) out.push(`${m.index}:${m[0]}:${re.lastIndex}`);
    expect(re.lastIndex).toBe(0);
    return out;
  };
  const PIECES = ['0', '1', '2', '5', '9', '42', '4111', ' ', ' ', '\t', '\n', '\r', '\r\n', '(', ')', '.', '-', '+', '++', 'a', 'x', '_', ':', ' ', ' ', '﻿', ' ', '　', '—', '😀', 'é'];
  let seed = 0x5eed;
  const rnd = (n: number) => ((seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) % n);
  const fuzz = (len: number) => {
    let s = '';
    while (s.length < len) s += rnd(5) < 3 ? String(rnd(10)) : PIECES[rnd(PIECES.length)]!;
    return s;
  };

  it('keeps the pattern\'s source and flags, and a copy is a plain RegExp that returns every match', () => {
    expect(gated.source).toBe(String.raw`\+?\d[\d\s().-]{6,}\d`);
    expect(gated.flags).toBe('g');
    expect(Object.getPrototypeOf(plain)).toBe(RegExp.prototype);
    const s = 'call 2026-10-16 or +1 (415) 555-0123, card 4111 1111 1111 1111';
    expect([...s.matchAll(gated)].map((m) => m[0])).toEqual([...s.matchAll(plain)].map((m) => m[0]));
    expect([...s.matchAll(gated)].map((m) => m[0])).toEqual(['2026-10-16', '+1 (415) 555-0123', '4111 1111 1111 1111']);
    expect(execAll(gated, s)).toEqual(execAll(plain, s).filter((x) => digits(x.split(':')[1]!) >= 10));
    expect(gated.test('2026-10-16')).toBe(false);
    expect(plain.test('2026-10-16')).toBe(true);
    plain.lastIndex = 0;
  });

  it('returns exactly the plain pattern\'s matches of ten digits or more, and the detectors find the same, on fuzzed text', () => {
    let tens = 0;
    for (let i = 0; i < 20_000; i++) {
      const s = fuzz(1 + rnd(i % 100 === 0 ? 3_000 : 90));
      const want = execAll(plain, s).filter((x) => digits(x.split(':')[1]!) >= 10);
      expect(execAll(gated, s)).toEqual(want);
      tens += want.length;
      if (i % 4 === 0) expect(scanText(s)).toEqual(scanText(s, PLAIN));
    }
    expect(tens).toBeGreaterThan(5_000);
    // A search from inside a run: the match starts at the first digit from there.
    for (const s of ['12 34 56 78 90 12', '+1 2345678901', 'x+12345678901', '555 0123 4567 8901']) {
      for (let from = 0; from < s.length; from++) {
        gated.lastIndex = from;
        plain.lastIndex = from;
        const g = gated.exec(s);
        let p = plain.exec(s);
        while (p !== null && digits(p[0]) < 10) p = plain.exec(s);
        expect([g?.index, g?.[0], gated.lastIndex]).toEqual([p?.index, p?.[0], plain.lastIndex]);
      }
    }
  });

  it('finds the same on the bench texts and the corpus-shaped numbers', () => {
    for (const variant of ['representative', 'ascii', 'repo'] as const) {
      const { text } = benchText(400_000, variant);
      expect(scanText(text)).toEqual(scanText(text, PLAIN));
    }
    for (const s of ['+1 (415) 555-0123', '4111 1111 1111 1111', '4111-1111-1111-1111', '(415) 555 0123', 'tel:+14155550123', '2026-10-16T12:00:00.123Z', `xoxb-${'1234567890'}-abc`]) {
      expect(scanText(s)).toEqual(scanText(s, PLAIN));
    }
  });
});

describe('classifyArguments', () => {
  it('does not treat the next env line as an empty assignment value, but detects same-line secrets', () => {
    const secret = ['Qw3rTy8u', 'Io9pAs2d', 'Fg4hJk6l'].join('');
    for (const newline of ['\n', '\r\n', '\r']) {
      const empty = `ANTHROPIC_API_KEY= \t${newline}ANTHROPIC_MODEL=`;
      expect(scanText(empty).filter((f) => f.detector === 'secret.assignment')).toEqual([]);
      expect(classifyArguments({ env: empty })).toEqual([]);
      expect(scanText(`API_KEY${newline}= ${secret}`).filter((f) => f.detector === 'secret.assignment')).toEqual([]);
    }
    for (const assignment of [`API_KEY=${secret}`, `ANTHROPIC_API_KEY \t= \t"${secret}"`, `password: '${secret}'`]) {
      expect(scanText(assignment, LEGACY_SECRET_DETECTORS).some((f) => f.detector === 'secret.assignment')).toBe(true);
      expect(classifyArguments({ env: assignment })).toContain('secret');
    }
  });
  it('finds pii, secrets and financial data anywhere in nested arguments', () => {
    expect(classifyArguments({ to: 'jane@example.com', body: 'hi' })).toEqual(['pii']);
    expect(classifyArguments({ headers: { authorization: 'Bearer abcdefghijklmnopqrstuvwxyz' } })).toEqual(['secret']);
    expect(classifyArguments({ note: 'card 4111 1111 1111 1111' })).toEqual(['financial']);
    expect(classifyArguments({ a: ['x', { key: 'sk_live_abcdefghijklmnop' }], b: 'call +1 (415) 555-0123', c: 'DE89370400440532013000' })).toEqual(['financial', 'pii', 'secret']);
  });
  
  it('runs the secret catalog: env assignments past the old word-boundary miss, and database URLs as secrets, not PII', () => {
    const name = ['OPENAI', 'API', 'KEY'].join('_');
    expect(classifyArguments({ env: `${name}=${['Qw3rTy8u', 'Io9pAs2d', 'Fg4hJk6l'].join('')}` })).toEqual(['secret']);
    expect(classifyArguments({ url: ['postgres', '://app:', 'S3cr3tPassw0rd', '@db.example.com/app'].join('') })).toEqual(['secret']);
    // A deep or oversized value is not silently clean: scanValue (and the DLP verdicts) say limitExceeded.
    let deep: unknown = 'x';
    for (let i = 0; i < 8; i++) deep = [deep];
    expect(classifyArguments(deep)).toEqual([]);
  });
  
  it('classifies every split Stripe key, the public pk_ keys included, as a secret', () => {
    const body = ['Zq8R2mXv', '7LpK4nTd', '9WcY3bHf'].join('');
    for (const prefix of ['sk_live_', 'rk_live_', 'sk_test_', 'rk_test_', 'pk_live_', 'pk_test_', 'sk_org_', 'whsec_']) {
      expect({ prefix, classes: classifyArguments({ k: `${prefix}${body}` }) }).toEqual({ prefix, classes: ['secret'] });
    }
    expect(classifyArguments({ k: 'sk_live_xxxxxxxxxxxxxxxx' })).toEqual([]);
  });
  it('returns nothing for ordinary arguments', () => {
    expect(classifyArguments({ repo: 'acme/app', title: 'Fix flaky test', labels: ['bug'], n: 3 })).toEqual([]);
    expect(classifyArguments(null)).toEqual([]);
  });
});
