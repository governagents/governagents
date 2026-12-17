/**
 * The faster detector engine (2.7 bench work: four-lane prefilter over bytes,
 * required characters, shared digit-run regex, the rebuilt automaton) finds
 * exactly what the engine found before it (`helpers/engine-reference.ts`, a
 * frozen copy of `src/secrets/engine.ts` at 20c227a): the same findings with
 * the same spans, value spans, fingerprints and secret classifications, the
 * same classes, `scanned` and `limitExceeded`, the same budget left, and the
 * same keyword-prefilter windows. Compared on every fixture, the labelled
 * secret corpus, the parser corpus, the bench texts, and seeded random text
 * built from keywords, secrets, punctuation and characters outside ASCII, at
 * the production chunking and at small chunk sizes, with and without the
 * prefilter, for the built-in detectors, the hook's secret-only set and sets
 * with tenant and odd detectors.
 *
 * Compared on the three bench texts
 * (`representative`, `ascii`, `repo`) at the lane and chunk thresholds and at 1 MB, for every set and the hook's
 * secret-only set, and on seeded random text built for those paths.
 *
 * Detector-shaped values come from the base64 fixtures or are built at run
 * time, so this file holds no literal token.
 */
import { describe, expect, it } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { benchText } from '../scripts/bench-classify';
import { BENCH_TEXT_VARIANTS, benchText as variantText } from '../scripts/bench-text';
import { decodeFixture, PATHS, type EncodedFixture } from '../scripts/port-secret-rules';
import { readCorpus } from '../scripts/secret-quality';
import { BUILTIN_DETECTORS, compileDetector, fingerprintToken, type Detector, type EngineOptions } from '../src/classify';
import * as NEW from '../src/secrets/engine';
import { SECRET_RULES } from '../src/secrets/rules.generated';
import * as OLD from './helpers/engine-reference';

const fake = (...parts: string[]) => parts.join('');
/** Each case runs both engines over megabytes of text: a generous limit for a loaded CI runner. */
const SLOW = 120_000;
const fixtures = readdirSync(PATHS.fixtures)
  .filter((f) => f.endsWith('.json'))
  .sort()
  .map((f) => decodeFixture(JSON.parse(readFileSync(join(PATHS.fixtures, f), 'utf8')) as EncodedFixture));
const commands = readFileSync(join(import.meta.dir, 'corpus', 'parser', 'commands.jsonl'), 'utf8')
  .split('\n')
  .filter(Boolean)
  .map((l) => (JSON.parse(l) as { command: string }).command);
const POSITIVES = fixtures.flatMap((f) => f.truePositives.map((t) => t.input));
const CORPUS: string[] = [
  ...POSITIVES,
  ...fixtures.flatMap((f) => f.placeholderNegatives.map((n) => n.input)),
  ...readCorpus().map((r) => r.text),
  ...commands,
  `mail jane@example.com, card 4111 1111 1111 1111, key ${fake('sk_', 'live_', 'Zq8R2mXv7LpK4nTd')}`,
  `DATABASE_URL=${fake('postgres', 'ql://app:', 'S3cr3tPassw0rd', '@db.internal.example.com:5432/app')} and call +1 (415) 555-0123`,
  'NPI 1234567893 diagnosis code E11.9, patient was diagnosed with hypertension; MRN: 99-12345, DEA AB1234563',
  POSITIVES.join('\n'),
  POSITIVES.join(' ⟦é😀⟧ '),
];

const SECRET_ONLY = BUILTIN_DETECTORS.filter((d) => d.cls === 'secret');
const tenant = (spec: Parameters<typeof compileDetector>[0]): Detector => {
  const c = compileDetector(spec);
  if (!c.ok) throw new Error(c.error);
  return c.detector;
};
const SHARED_RE = /\d[\d -]{4,}\d/g;
/** Odd detectors: tenant classes (no keywords, whole text), a regex two detectors share, a keyword outside ASCII, long keywords, a non-global regex, a bounded keyed one, a `u` regex. */
const ODD: Detector[] = [
  tenant({ id: 'acme-key', cls: 'secret', kind: 'regex', pattern: 'acme_[a-z0-9]{12}' }),
  tenant({ id: 'project-x', cls: 'confidential', kind: 'keyword', pattern: 'Project Falcon' }),
  tenant({ id: 'ticket', cls: 'internal', kind: 'regex', pattern: '\\bTKT-\\d{4,8}\\b' }),
  { id: 'odd.digits-even', cls: 'internal', re: SHARED_RE, accept: (m) => m.length % 2 === 0 },
  { id: 'odd.digits-odd', cls: 'internal', re: SHARED_RE, accept: (m) => m.length % 2 === 1 },
  { id: 'odd.accented', cls: 'internal', re: /café=\w+/g, keywords: ['café'] },
  { id: 'odd.long-keyword', cls: 'internal', re: /lorem ipsum dolor sit amet[^.]{0,20}@/g, keywords: ['lorem ipsum dolor sit amet'], maxLength: 60 },
  { id: 'odd.sticky-free', cls: 'secret', re: /swy_[a-z]{6}:[0-9]{4}/, keywords: ['swy_'], maxLength: 15 },
  { id: 'odd.unicode', cls: 'internal', re: /\u{1F600}x@/gu, keywords: ['x@'] },
  // A required character as a match's first and last character.
  { id: 'odd.at-start', cls: 'internal', re: /@[a-z]{3,10}=/g, keywords: ['='], maxLength: 12 },
  { id: 'odd.whole-tail', cls: 'internal', re: /tail:[a-z]+;/g, keywords: ['tail:'] },
  // A keyword longer than a quarter of a 4,096-character text: the prefilter takes one lane there.
  { id: 'odd.huge-keyword', cls: 'internal', re: /z{1100}/g, keywords: ['z'.repeat(1_100)], maxLength: 1_100 },
];
const SETS: Array<[string, readonly Detector[]]> = [
  ['builtin', BUILTIN_DETECTORS],
  ['secret-only', SECRET_ONLY],
  ['builtin+odd', [...BUILTIN_DETECTORS, ...ODD]],
  ['odd', ODD],
];

/** Seeded random text from pieces that exercise every engine path. */
function rng(seed: number) {
  let s = seed | 0;
  return (n: number) => {
    s = (s + 0x6d2b79f5) | 0;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) % n;
  };
}
const KEYWORDS = [...new Set([...BUILTIN_DETECTORS, ...ODD].flatMap((d) => d.keywords ?? []))];
const FILLER = ['export const x = 1;', 'SELECT * FROM t WHERE id = $1', 'https://example.org/path', 'user@host', 'a=b', '"quoted"', "'single'", '\n', '\\n', '  ', '\t', '%20', '=', ':', '@', '://', '-', '_', '.', '/', 'é', '⟦', '⟧', '😀', '\ud800', 'İ', '4111 1111 1111 1111', '555-0123', '123-45-6789', 'GB82WEST12345698765432', 'Project Falcon', 'TKT-12345', 'acme_abcdef012345', 'café=au_lait', 'lorem ipsum dolor sit amet, consectetur @', '12 34 56 78', 'swy_abcdef:1234', 'z'.repeat(1_200)];
function randomText(r: (n: number) => number, target: number): string {
  const parts: string[] = [];
  let size = 0;
  while (size < target) {
    const k = r(10);
    let p: string;
    if (k <= 2) {
      const kw = KEYWORDS[r(KEYWORDS.length)]!;
      p = r(2) ? kw.toUpperCase() : kw;
    } else if (k === 3) p = POSITIVES[r(POSITIVES.length)]!;
    else if (k === 4) p = fingerprintToken(BUILTIN_DETECTORS[r(BUILTIN_DETECTORS.length)]!.id, 'abcdef0123456789abcdef01'.slice(0, 24));
    else if (k <= 6) p = FILLER[r(FILLER.length)]!;
    else {
      const n = 1 + r(r(8) === 0 ? 3_000 : 40);
      p = '';
      for (let i = 0; i < n; i++) p += 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 '[r(63)];
    }
    parts.push(p);
    size += p.length;
  }
  return parts.join(r(3) === 0 ? '' : ' ');
}

const same = (text: string, detectors: readonly Detector[], opts: EngineOptions = {}, remaining?: number): void => {
  const bo = remaining === undefined ? undefined : OLD.newScanBudget(remaining);
  const bn = remaining === undefined ? undefined : NEW.newScanBudget(remaining);
  const o = OLD.scanString(text, detectors, bo, opts);
  const n = NEW.scanString(text, detectors, bn, opts);
  expect(n).toEqual(o);
  if (bo && bn) expect(bn).toEqual(bo);
};
const sameHits = (text: string, detectors: readonly Detector[], opts: EngineOptions = {}): void => {
  expect(NEW.prefilterHits(text, detectors, opts)).toEqual(OLD.prefilterHits(text, detectors, opts));
};

describe('the faster engine finds exactly what the engine before it found', () => {
  it('on every fixture, the labelled corpus and the parser corpus, for every detector set', () => {
    let findings = 0;
    for (const [, ds] of SETS) {
      for (const t of CORPUS) {
        same(t, ds);
        sameHits(t, ds);
        findings += NEW.scanString(t, ds).findings.length;
      }
    }
    expect(findings).toBeGreaterThan(500);
  }, SLOW);

  it('on the bench texts, at every size around the lane and chunk thresholds, with and without the prefilter', () => {
    for (const bytes of [1_000, 4_095, 4_096, 4_097, 16_384, 65_536, 65_553, 200_000, 1_000_000]) {
      const { text } = benchText(bytes);
      for (const [, ds] of SETS) {
        same(text, ds);
        sameHits(text, ds);
      }
      if (bytes <= 200_000) same(text, BUILTIN_DETECTORS, { prefilter: false });
    }
    // One past the scan limit: the cut, `scanned` and `limitExceeded` agree too.
    const { text } = benchText(1_100_000);
    same(text, BUILTIN_DETECTORS);
  }, SLOW);

  it('on seeded random text with keywords, secrets, tokens and characters outside ASCII, at several chunkings', () => {
    const r = rng(0x5eed);
    const sizes = [0, 1, 7, 64, 500, 4_000, 4_096, 5_000, 9_000, 20_000, 70_000, 140_000];
    let texts = 0;
    for (let round = 0; round < 6; round++) {
      for (const size of sizes) {
        const text = randomText(r, size);
        texts += 1;
        for (const [, ds] of SETS) {
          same(text, ds);
          sameHits(text, ds);
        }
        if (text.length <= 25_000) {
          for (const opts of [{ chunkSize: 97 }, { chunkSize: 1_000, overlap: 50 }, { chunkSize: 4_096, overlap: 0 }, { prefilter: false }] as EngineOptions[]) {
            same(text, BUILTIN_DETECTORS, opts);
            sameHits(text, BUILTIN_DETECTORS, opts);
          }
          same(text, [...BUILTIN_DETECTORS, ...ODD], { chunkSize: 513, overlap: 80 });
        }
      }
    }
    expect(texts).toBe(sizes.length * 6);
  }, SLOW);

  it('where a character outside ASCII sits inside a keyword (it must reset the automaton, whatever its low bits)', () => {
    // Each keyword with one inner character replaced by characters whose low seven bits are that character's, so an
    // automaton that read them as ASCII would see the keyword. Alone in filler no keyword holds (`~`), short (the
    // one-lane walk) and long (the four lanes, at a lane's start, inside it and across a lane's lead-in).
    let texts = 0;
    for (const kw of KEYWORDS.filter((k) => k.length >= 2 && k.length < 40 && !k.includes('~'))) {
      const at = kw.length >> 1;
      const c = kw.charCodeAt(at);
      for (const hi of [0x80, 0x100, 0x2000, 0xd800]) {
        const piece = `${kw.slice(0, at)}${String.fromCharCode(hi + c)}${kw.slice(at + 1)}`;
        const variants = [`~~ ${piece} ~~`, ...[0, 1_249, 1_270, 2_490, 3_745, 4_990].map((k) => `${'~'.repeat(k)}${piece}${'~'.repeat(5_000 - k)}`)];
        for (const text of variants) {
          texts += 1;
          sameHits(text, BUILTIN_DETECTORS);
          sameHits(text, ODD);
        }
        same(variants[3]!, BUILTIN_DETECTORS);
      }
    }
    expect(texts).toBeGreaterThan(3_000);
    // And mixed into one long text with the keywords themselves.
    const mixed = KEYWORDS.map((kw, i) => `${kw.slice(0, 1)}${String.fromCharCode(0x2000 + kw.charCodeAt(1 % kw.length))}${kw.slice(2)} ${i % 3 === 0 ? kw : ''}`).join(' ');
    for (const [, ds] of SETS) {
      same(mixed, ds);
      sameHits(mixed, ds);
    }
  }, SLOW);

  it('with the characters a detector needs placed at every offset around a window edge', () => {
    // `secret.url-userinfo-password` needs `@` and `secret.database-url-password` and `pii.email` too: the
    // character at the window's last position, or just past it, must be judged as the engine before judged the match.
    const url = fake('https', '://deploy:', 'Wq7rTz2pLm', '@build.example.net/x');
    const mail = 'jane.doe@example.com';
    for (const piece of [url, mail]) {
      for (let off = 960; off < 1_040; off++) {
        const text = `${'q '.repeat(off >> 1)}${off % 2 ? 'q' : ''}${piece} tail`;
        for (const opts of [{ chunkSize: 1_000, overlap: 64 }, { chunkSize: 1_000, overlap: 200 }] as EngineOptions[]) same(text, BUILTIN_DETECTORS, opts);
      }
    }
    // A match whose required character is the text's first or last character, at every chunking.
    for (const text of ['@abcd= x', 'lorem ipsum dolor sit amet, consectetur @', `${'~'.repeat(5_000)}lorem ipsum dolor sit amet, consectetur @`, `@abcd=${'~'.repeat(5_000)}`, 'x tail:abc;', `${'~'.repeat(5_000)}tail:abc;`]) {
      for (const opts of [{}, { chunkSize: 97 }, { chunkSize: 1_000, overlap: 100 }] as EngineOptions[]) {
        same(text, ODD, opts);
        expect(NEW.scanString(text, ODD, undefined, opts).findings.length).toBe(1);
      }
    }
  }, SLOW);

  it('a keyword whose end is recorded just as the lane loop\'s event buffer fills still marks its window', () => {
    // 1,024 one-character keyword ends (`@`), then `xoxb-`: its end is the 1,025th event of the four-lane loop.
    for (const tail of ['~', '~é']) {
      for (let extra = 0; extra < 8; extra++) {
        const text = `${'@'.repeat(1_020 + extra)}xoxb-${tail.repeat(8_000)}`;
        sameHits(text, BUILTIN_DETECTORS);
        same(text, BUILTIN_DETECTORS);
      }
    }
  }, SLOW);

  it('secret detectors that share a regex are each held to the match limit', () => {
    const re = /k\d/g;
    const pair: Detector[] = [{ id: 'lim.a', cls: 'secret', re }, { id: 'lim.b', cls: 'secret', re }];
    const text = 'k1 '.repeat(12_000);
    same(text, pair);
    expect(NEW.scanString(text, pair).limitExceeded).toBe(true);
  }, SLOW);

  it('keyword-led whole-text detectors (run only where a keyword starts) find what a full scan found', () => {
    const pk = SECRET_RULES.find((r) => r.id === 'secret.private-key')!;
    const keyBlock = POSITIVES.find((t) => /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(t)) ?? '';
    expect(keyBlock).not.toBe('');
    // Tenant-style classes; since every keyed detector, secrets too, runs anchored (`Plan.anchors`) when its pattern reads as one.
    const led: Detector[] = [
      // The private-key rule as a whole-text one: an extended finding moves the scan past its own block.
      { id: 'led.private-key', cls: 'internal', re: pk.re, keywords: pk.keywords, rule: { ...pk, maxLength: null } },
      // Three keywords of 4,000 starts each, under the 4,096 noted per keyword.
      { id: 'led.tok', cls: 'internal', re: /(?:tok|tak|tik)_[a-z0-9]{4,}/g, keywords: ['tok_', 'tak_', 'tik_'] },
      // A match from a start inside the previous match would reach past it.
      { id: 'led.reach', cls: 'internal', re: /ab[^c]{0,3}/g, keywords: ['ab'] },
      // The same as a secret: it keeps the whole-text scan, and the match limit.
      { id: 'led.tok-secret', cls: 'secret', re: /(?:tok|tak|tik)_[a-z0-9]{4,}/g, keywords: ['tok_', 'tak_', 'tik_'] },
      // A non-global regex, and one whose keywords overlap.
      { id: 'led.ng', cls: 'internal', re: /(?:ab|abc)d+/, keywords: ['ab'] },
      // Keyword starts inside a match: the scan goes on from the match's end, as a whole-text scan does.
      { id: 'led.inner', cls: 'internal', re: /key[a-z]*/g, keywords: ['key'] },
    ];
    const texts = [
      `${keyBlock}\n${keyBlock.replace(/\n/g, '\\n')} ${fake('-----BEGIN', ' PRIVATE', ' KEY-----')} x ${keyBlock}`,
      'tok_ab12 tak_cd34 tik_ef56 '.repeat(4_000),
      'xx ababxyz ababab abcab '.repeat(50),
      `${'abcd abd ab abcdd '.repeat(400)}${'~'.repeat(5_000)}abcd`,
      // More starts than `KEYWORD_STARTS_LIMIT` (4,096): the detector falls back to a whole-text scan.
      `${'dx '.repeat(5_000)} diagnosis code E11.9 dx: A01 ${'idx '.repeat(3_000)}`,
      `${'patient '.repeat(10)}${'npi '.repeat(4_200)}NPI 1234567893 DEA AB1234563 ${'idea '.repeat(500)}`,
      `${'ghp_'.repeat(10)} ${POSITIVES.join(' ghp_ ')}`,
      `keykey keyxkey key ${'keyKEYkey '.repeat(300)}${'~'.repeat(4_500)}KEYkey`,
    ];
    for (const t of texts) {
      for (const ds of [led, BUILTIN_DETECTORS, [...BUILTIN_DETECTORS, ...led]]) {
        same(t, ds);
        same(t, ds, { chunkSize: 1_000, overlap: 100 });
      }
    }
    const capped = NEW.scanString(texts[1]!, led);
    expect(capped.limitExceeded).toBe(true);
    expect(NEW.scanString(texts[1]!, led.filter((d) => d.id === 'led.tok')).findings.length).toBe(12_000);
  }, SLOW);

  it('keyword-led runs go on from a match\'s end, and a regex only partly led by its keywords scans the whole text', () => {
    // A secret claims the start of the first match; a match tried from a keyword start inside it would be a new class.
    const claim: Detector = { id: 'sec.claim', cls: 'secret', re: /ab(?=x)/g, keywords: ['ab'], maxLength: 2 };
    const reach: Detector = { id: 'led.reach2', cls: 'internal', re: /ab[^c]{0,3}/g, keywords: ['ab'] };
    for (const t of ['abxabyz', `${'~'.repeat(5_000)}abxabyz ${'q'.repeat(100)}`]) {
      same(t, [claim, reach]);
      expect(NEW.scanString(t, [claim, reach]).classes).toEqual(['secret']);
    }
    // `zz` leads too, and is no keyword: the detector is not keyword-led.
    const partial: Detector = { id: 'odd.partial-lead', cls: 'internal', re: /\b(?:dx|zz)\d{2}\b/gi, keywords: ['dx'] };
    for (const t of ['dx12 zz34', `zz56 ${'~'.repeat(5_000)} dx78 zz90`]) {
      same(t, [partial]);
      expect(NEW.scanString(t, [partial]).findings.length).toBe(t.startsWith('dx') ? 2 : 3);
    }
  }, SLOW);

  it('with a budget already part spent, so the leaf floor cuts the string', () => {
    const r = rng(0xb0d9e7);
    for (const size of [70_000, 140_000]) {
      const text = randomText(r, size);
      for (const remaining of [0, 10, 65_536, 100_000]) same(text, BUILTIN_DETECTORS, {}, remaining);
    }
  }, SLOW);

  it('on nested values: scanValue and scanValueFindings agree, keys included', () => {
    const r = rng(0x7a1e);
    for (let i = 0; i < 25; i++) {
      const leaf = () => randomText(r, r(3) === 0 ? 30_000 : 200);
      const value = { [leaf().slice(0, 40)]: leaf(), list: [leaf(), 4111111111111111, true, { deep: { deeper: [leaf(), { k: leaf() }] } }], body: { text: leaf() } };
      for (const [, ds] of SETS) {
        expect(NEW.scanValue(value, ds)).toEqual(OLD.scanValue(value, ds));
        expect(NEW.scanValueFindings(value, ds)).toEqual(OLD.scanValueFindings(value, ds));
      }
    }
  }, SLOW);
});

/** Detectors whose patterns take each branch of the anchor reading (`anchorOf`), and ones it must leave alone. */
class CountingRegExp extends RegExp {}
const ANCHOR_ODD: Detector[] = [
  // A run, then a bounded tail before the keyword (the reading's `b` part).
  { id: 'an.run-tail', cls: 'internal', re: /(?:^|[^a-z])[a-z]*?[0-9]{0,3}kw:\d+/g, keywords: ['kw:'] },
  // A lookbehind before the keyword, as a secret (secrets are anchored too).
  { id: 'an.lookbehind', cls: 'secret', re: /(?<=[=:]\s?)tok_[a-z0-9]{6}/g, keywords: ['tok_'] },
  // `^` with `m`: not narrowed to the string's start.
  { id: 'an.multiline', cls: 'internal', re: /^[ \t]*key=\S+/gm, keywords: ['key='] },
  // A backreference after the keyword, a capture group before it.
  { id: 'an.backref', cls: 'internal', re: /(["'])kw2=[a-z]+\1/g, keywords: ['kw2='] },
  // An optional prefix and an alternation the reading distributes.
  { id: 'an.distribute', cls: 'internal', re: /\b(?:ab|cd)?-?(?:xk1|yk2)\.\w+/gi, keywords: ['xk1', 'yk2'] },
  // `.` with `s`, bounded.
  { id: 'an.dotall', cls: 'internal', re: /.{0,3}kw3:[^\n]{2,}/gs, keywords: ['kw3:'], maxLength: 4_000 },
  // A run whose atom holds characters outside ASCII, case-insensitively.
  { id: 'an.wide-run', cls: 'internal', re: /[a-zé.]+@[a-z]+/gi, keywords: ['@'] },
  // A bounded detector run per chunk, with required characters (`withRequired`).
  { id: 'an.bounded', cls: 'internal', re: /\bzz:\/\/[a-z]{0,20}:[a-z]{2,8}@[a-z.]{1,30}/g, keywords: ['://'], maxLength: 70 },
  // A run with a minimum length, over keyword letters: the run's start is read once for two keyword starts in it.
  { id: 'an.run-min', cls: 'internal', re: /[a-z]{3,}kw=\w+/g, keywords: ['kw'] },
  // A fixed lead of two or three characters before the keyword (no run).
  { id: 'an.fixed-lead', cls: 'internal', re: /(?:abc|de)kw5=\w+/g, keywords: ['kw5='] },
  // A run whose ASCII atoms are no lead character, but whose character outside ASCII is both: a match starts inside it.
  { id: 'an.wide-disjoint', cls: 'internal', re: /(?:^|[^a-z_])[a-zé]*kw9=\w+/g, keywords: ['kw9='] },
  // Left alone: a modifier group, a subclass of RegExp, a sticky regex, a `u` regex.
  { id: 'an.modifier', cls: 'internal', re: /(?i:q)key4=\w+/g, keywords: ['key4='] },
  { id: 'an.subclass', cls: 'internal', re: new CountingRegExp('(?:^|[^a-z])[a-z]*key5=\\w+', 'g'), keywords: ['key5='] },
  { id: 'an.sticky', cls: 'internal', re: /key6=\w+/y, keywords: ['key6='] },
  { id: 'an.unicode', cls: 'internal', re: /[a-z]*key7=\w+/gu, keywords: ['key7='] },
];
const ANCHOR_SETS: Array<[string, readonly Detector[]]> = [
  ['builtin+anchor-odd', [...BUILTIN_DETECTORS, ...ANCHOR_ODD]],
  ['secret-only', SECRET_ONLY],
];

/** ASCII pieces that drive the anchored paths: assignments after long words, e-mail runs, URLs with and without userinfo. */
const ANCHOR_PIECES = [
  'token', 'Token', 'TOKEN', 'secret', '_secret', 'password', 'api_key', 'apiKey', 'client-secret', 'access_token', 'auth-token',
  ' = ', '=', ': ', ':=', '=>', '"', "'", ' ', '\t', '\n', '.', '-', '(', '{', ',', ';', 'é', 'aé', '😀',
  'refresh', 'my', 'GITHUB_', 'x'.repeat(63), 'y'.repeat(64), 'z'.repeat(65), 'w'.repeat(300),
  '"Zq8R2mXv7LpK4nTd"', "'Wq7rTz2pLm9Xc'", 'Zq8R2mXv7LpK4nTd9', 'abc', '123',
  'jane.doe@example.com', 'a@b', '@', '@@', 'x@', '.@.', 'user.name+tag@mail.example.org',
  'https://', 'http://localhost:8080', 'ftp://', '://', 'deploy:Wq7rTz2pLm@build.example.net/x', 'zz://ab:cdef@host.io',
  'kw:12', 'abc7kw:3', 'tok_ab12cd', '= tok_ab12cd', 'key=v', '\n  key=v', '"kw2=ab"', "'kw2=ab\"", 'ab-xk1.z', 'cd-YK2.q', 'kw3:xy', 'é@é',
  'qkey4=1', 'abckey5=2', 'key6=3', 'key7=4',
  'abkwkw=1', 'xabkwkwkw=2', 'kwkwkw=3', 'abckw5=1', 'dekw5=2', 'bckw5=3', '_aaéabkw9=v', '_éé_aéakw9=w', 'kw9=x',
];
function anchorText(r: (n: number) => number, target: number, wide: boolean): string {
  let out = '';
  while (out.length < target) {
    const k = r(12);
    if (k < 8) out += ANCHOR_PIECES[r(ANCHOR_PIECES.length)]!;
    else if (k < 10) out += FILLER[r(FILLER.length)]!;
    else if (k === 10) out += POSITIVES[r(POSITIVES.length)]!;
    else out += ' ';
  }
  return wide ? out : out.replace(/[^\x00-\x7f]/g, '~');
}

describe('The paths that make the scan fast on real text find what the engine before them found', () => {
  it('on the representative, ASCII and repository bench texts, at the lane and chunk thresholds and at 1 MB, for every set and the hook\'s', () => {
    for (const variant of BENCH_TEXT_VARIANTS) {
      for (const bytes of [4_097, 65_553, 1_000_000]) {
        const { text } = variantText(bytes, variant);
        for (const [, ds] of [...SETS, ['secret-only', SECRET_ONLY] as const]) {
          same(text, ds);
          sameHits(text, ds);
        }
      }
      // Chunked small, so window starts fall inside words and URLs.
      const { text } = variantText(60_000, variant);
      for (const opts of [{ chunkSize: 1_000, overlap: 50 }, { chunkSize: 4_096, overlap: 900 }] as EngineOptions[]) same(text, BUILTIN_DETECTORS, opts);
    }
  }, SLOW);

  it('a 16-bit text: characters outside ASCII at the lane edges and lead-ins, in pairs and alone, and more runs than the projection takes', () => {
    const r = rng(0xa11ce);
    const base = (n: number) => randomText(r, n).replace(/[^\x00-\x7f]/g, '~').slice(0, n);
    let texts = 0;
    for (const n of [4_096, 8_191, 70_001]) {
      const ascii = base(n);
      const q = Math.ceil(ascii.length / 4);
      const at = [0, 1, q - 2, q - 1, q, q + 1, 2 * q - 1, 2 * q, 3 * q - 30, 3 * q, ascii.length - 2, ascii.length - 1];
      for (const piece of ['é', '😀', '\ud800', '\udc00', '—', 'İ', '\u0080', '￿']) {
        let text = ascii;
        for (const p of at) if (p >= 0 && p < text.length) text = text.slice(0, p) + piece + text.slice(p + piece.length);
        texts += 1;
        for (const [, ds] of [...SETS, ['secret-only', SECRET_ONLY] as const]) {
          same(text, ds);
          sameHits(text, ds);
        }
      }
    }
    // Long runs outside ASCII whose UTF-8 does not fit the buffer's eighth of room (the stretch-by-stretch projection),
    // in one run, a few, and next to keywords and secrets; then the same with the UTF-8 fitting (compacted in place).
    for (const [piece, count] of [['é', 20_000], ['中', 9_000], ['😀', 7_000], ['é', 2_000], ['\ud800', 3_000]] as Array<[string, number]>) {
      const run = piece.repeat(count);
      for (const text of [`${base(30_000)}${run}${base(30_000)}`, `${run}token=${'Zq8R2mXv7LpK4nTd'}${run}`, `${base(50_000)} ${run.slice(0, 1_000)}xoxb-${run.slice(0, 1_000)} ${base(50_000)}${run}`]) {
        texts += 1;
        for (const [, ds] of [...SETS, ['secret-only', SECRET_ONLY] as const]) {
          same(text, ds);
          sameHits(text, ds);
        }
      }
    }
    // A keyword with one of its letters replaced by a character outside ASCII must not be found, whichever projection
    // reads it: in a short text (the UTF-8 compacted in place) and after a long run (projected stretch by stretch).
    const spelled: string[] = [];
    for (const kw of KEYWORDS.filter((k) => k.length >= 3 && k.length < 30)) {
      for (let i = 0; i < kw.length; i++) if (/[a-z]/i.test(kw[i]!)) spelled.push(`${kw.slice(0, i)}é${kw.slice(i + 1)}`);
    }
    // Eighty at a time: few enough runs for the projection to take. Short, the UTF-8 fits and is compacted in place; after
    // 300,000 CJK code units (900,000 UTF-8 bytes) it fits no buffer a scan can have grown (at most 1 MiB and an eighth),
    // so it is projected stretch by stretch.
    const longRun = '中'.repeat(300_000);
    for (let g = 0; g < spelled.length; g += 80) {
      const body = spelled.slice(g, g + 80).join(g % 160 === 0 ? ' ' : '~');
      for (const text of [`${'~'.repeat(4_096)}${body}`, `${longRun}~${body}~${'q'.repeat(400_000)}`]) {
        texts += 1;
        sameHits(text, BUILTIN_DETECTORS);
        sameHits(text, SECRET_ONLY);
      }
    }
    // Run counts either side of what the projection takes (n / 512 + 16), and one character outside ASCII in the whole text.
    for (const every of [9, 300, 2_000, 33_000, 200_000]) {
      const text = base(200_000).replace(new RegExp(`(.{${every - 1}}).`, 'gs'), '$1é');
      texts += 1;
      same(text, BUILTIN_DETECTORS);
      sameHits(text, BUILTIN_DETECTORS);
    }
    expect(texts).toBeGreaterThan(40);
  }, SLOW);

  it('anchored detectors: long words before a keyword, every lead character, the lazy bound of 64, e-mail runs and URL userinfo at the length bound', () => {
    const cases: string[] = [];
    for (const lead of ['', ' ', '.', '-', '(', '\n', 'é', '_', '/', ':', '"']) {
      for (const n of [0, 1, 7, 63, 64, 65, 200, 3_000]) {
        cases.push(`${lead}${'a'.repeat(n)}token = "Zq8R2mXv7LpK4nTd"`, `${lead}${'b'.repeat(n)}_secret: 'Wq7rTz2pLm9Xc12'`, `${lead}${'C'.repeat(n)}PASSWORD=Zq8R2mXv7LpK4nTd9 x`);
        cases.push(`${lead}${'d'.repeat(n)}api-key: "Zq8R2mXv7LpK4nTd"`, `${lead}${'e'.repeat(n)}é_token="Zq8R2mXv7LpK4nTd"`);
      }
    }
    for (const local of ['a', 'jane.doe', 'x'.repeat(70), 'é.x', '.', 'a+b%c', 'q'.repeat(3_000)]) cases.push(`${local}@example.com`, `${local}@`, `mail ${local}@x.y.z, ${local}@@q.io`);
    for (const k of [1, 200, 250, 254, 255, 256, 257, 300]) {
      cases.push(fake('https', '://user:', 'p'.repeat(k), '@host.example.net/x'), fake('https', '://', 'u'.repeat(k), ':pw12@host.io'), `${fake('http', '://localhost:8080')} ${'-'.repeat(k)}@x`);
    }
    let found = 0;
    for (const t of cases) {
      for (const [, ds] of ANCHOR_SETS) {
        same(t, ds);
        same(`${'~'.repeat(5_000)}${t}${'~'.repeat(5_000)}`, ds);
      }
      for (const opts of [{ chunkSize: 97 }, { chunkSize: 1_000, overlap: 64 }, { chunkSize: 1_000, overlap: 900 }] as EngineOptions[]) same(t, BUILTIN_DETECTORS, opts);
      found += NEW.scanString(t, BUILTIN_DETECTORS).findings.length;
    }
    expect(found).toBeGreaterThan(300);
  }, SLOW);

  it('fallbacks: a dense keyword, more candidate places than the cap, and a detector the reading leaves alone', () => {
    const texts = [
      // More than 4,096 starts of one keyword: its detectors run over the whole text as before.
      'token=Zq8R2mXv7LpK4nTd '.repeat(5_000),
      '@x.io '.repeat(5_000),
      // One `@` after a 60,000-character local part: every place in it is a candidate, past the cap.
      `${'a'.repeat(60_000)}@example.com`,
      `${'w'.repeat(60_000)}token = "Zq8R2mXv7LpK4nTd"`,
      // Each odd detector's own shape.
      ANCHOR_PIECES.join(' '),
      ANCHOR_PIECES.join(''),
      ANCHOR_PIECES.map((p, i) => (i % 3 === 0 ? p.toUpperCase() : p)).join('\n'),
    ];
    for (const t of texts) {
      for (const [, ds] of ANCHOR_SETS) {
        same(t, ds);
        sameHits(t, ds);
      }
      same(t, ANCHOR_ODD, { chunkSize: 1_000, overlap: 100 });
    }
    expect(NEW.scanString(ANCHOR_PIECES.join(' '), ANCHOR_ODD).findings.length).toBeGreaterThan(5);
  }, SLOW);

  it('on seeded random text built for the anchored paths, ASCII and 16-bit, at several chunkings and with a budget part spent', () => {
    const r = rng(0x7ac4a);
    let texts = 0;
    for (let round = 0; round < 8; round++) {
      for (const size of [50, 500, 4_096, 9_000, 30_000, 140_000]) {
        for (const wide of [false, true]) {
          const text = anchorText(r, size, wide);
          texts += 1;
          for (const [, ds] of [...ANCHOR_SETS, ['builtin', BUILTIN_DETECTORS] as const]) {
            same(text, ds);
            sameHits(text, ds);
          }
          if (text.length <= 30_000) {
            for (const opts of [{ chunkSize: 97 }, { chunkSize: 1_000, overlap: 50 }, { chunkSize: 4_096, overlap: 0 }, { prefilter: false }] as EngineOptions[]) same(text, [...BUILTIN_DETECTORS, ...ANCHOR_ODD], opts);
          }
          if (size === 140_000) for (const remaining of [0, 70_000]) same(text, BUILTIN_DETECTORS, {}, remaining);
        }
      }
    }
    expect(texts).toBe(8 * 6 * 2);
  }, SLOW);

  it('a reading is used only for its own pattern: a rule changed under the same id and keywords is read again', () => {
    // The URL userinfo rule with a six-letter scheme the generated reading (a lead of two to five) does not allow.
    const d = BUILTIN_DETECTORS.find((x) => x.id === 'secret.url-userinfo-password')!;
    const wider: Detector = { ...d, re: new RegExp(d.re.source.replace('(?:[Hh][Tt][Tt][Pp][Ss]?', '(?:[Hh][Tt][Tt][Pp][Ss][Xx]|[Hh][Tt][Tt][Pp][Ss]?'), d.re.flags), ...(d.rule ? { rule: { ...d.rule, re: new RegExp(d.rule.re.source.replace('(?:[Hh][Tt][Tt][Pp][Ss]?', '(?:[Hh][Tt][Tt][Pp][Ss][Xx]|[Hh][Tt][Tt][Pp][Ss]?'), d.rule.re.flags), maxLength: (d.rule.maxLength ?? 0) + 1 } } : {}) };
    expect(wider.re.source).not.toBe(d.re.source);
    const t = `x ${fake('httpsx', '://deploy:', 'Wq7rTz2pLm', '@build.example.net/x')} y`;
    for (const opts of [{}, { chunkSize: 1_000, overlap: 900 }] as EngineOptions[]) {
      same(t, [wider], opts);
      expect(NEW.scanString(t, [wider], undefined, opts).findings.length).toBe(1);
    }
  }, SLOW);

  it('the readings the build computed are what the engine would read: a changed pattern is read again, with the same findings', () => {
    // The same rules with their patterns respelled (an equivalent source): no generated reading matches, so the engine reads them.
    const respelled = BUILTIN_DETECTORS.map((d) => ({ ...d, re: new RegExp(`(?:${d.re.source})`, d.re.flags), ...(d.rule ? { rule: { ...d.rule, re: new RegExp(`(?:${d.rule.re.source})`, d.rule.re.flags) } } : {}) }));
    for (const t of [variantText(200_000, 'representative').text, variantText(200_000, 'repo').text, ANCHOR_PIECES.join(' ')]) {
      expect(NEW.scanString(t, respelled)).toEqual(OLD.scanString(t, respelled));
      expect(NEW.scanString(t, respelled).findings.map((f) => [f.start, f.end, f.cls])).toEqual(NEW.scanString(t, BUILTIN_DETECTORS).findings.map((f) => [f.start, f.end, f.cls]));
    }
  }, SLOW);
});

/**
 * CI fix (22 Oct 2026): the scanner as it is now against the scanner as it was. The engine before the fix found
 * exactly what the frozen engine (`OLD`) finds, on everything above; the fix changed the keyword prefilter's literal scan
 * (`src/secrets/keyword-scan.ts`: hashed grams instead of the automaton), how the prefilter hands keyword starts to the
 * anchored detectors (pooled, grouped by keyword), the anchored detectors' required characters (looked up once per
 * keyword start, from a per-scan index), and the phone and card detectors' shared digit-run pattern (`DIGIT_RUN` in
 * `src/classify.ts`, which builds only the matches with ten digits or more). So `OLD` runs here with the pattern as it
 * was, a plain `RegExp`, and the new engine with the detectors as they are, on the whole corpus (fixtures, the labelled
 * secret-quality corpus and the parser corpus) and on generated text: padded around the byte walk's threshold and the
 * chunk edges, nested values (keys included), multi-line, CRLF, characters outside ASCII (in pairs, alone, and more of
 * them than the UTF-8 buffer takes) and digit runs with every separator the pattern reads.
 */
const PHONE = BUILTIN_DETECTORS.find((d) => d.id === 'pii.phone')!;
const PLAIN_DIGIT_RUN = new RegExp(PHONE.re.source, PHONE.re.flags);
const BEFORE = new Map<readonly Detector[], Detector[]>();
/** `ds` as the scanner before the fix read it: the digit-run pattern a plain `RegExp` (shared, as `DIGIT_RUN` is). */
const before = (ds: readonly Detector[]): Detector[] => {
  let b = BEFORE.get(ds);
  if (!b) BEFORE.set(ds, (b = ds.map((d) => (d.re === PHONE.re ? { ...d, re: PLAIN_DIGIT_RUN } : d))));
  return b;
};
const sameAsBefore = (text: string, ds: readonly Detector[], opts: EngineOptions = {}): void => {
  expect(NEW.scanString(text, ds, undefined, opts)).toEqual(OLD.scanString(text, before(ds), undefined, opts));
  expect(NEW.retainedScanBytes()).toBe(0);
};
const sameValueAsBefore = (value: unknown, ds: readonly Detector[]): void => {
  expect(NEW.scanValueFindings(value, ds)).toEqual(OLD.scanValueFindings(value, before(ds)));
  expect(NEW.scanValue(value, ds)).toEqual(OLD.scanValue(value, before(ds)));
};
/** Digit runs: digits with the separators the pattern reads (JavaScript white space included), a `+`, and what breaks a run. */
const DIGIT_PIECES = ['0', '1', '4111', '1111', '555', '0123', '415', '+1', '+', '(', ')', '.', '-', ' ', '\t', '\n', '\r\n', ' ', ' ', '　', '﻿', 'x', '_', ':', '/', 'é', '—', '123-45-6789', 'DE89370400440532013000', 'NPI 1234567893'];
function digitText(r: (n: number) => number, target: number): string {
  let out = '';
  while (out.length < target) out += r(4) === 0 ? FILLER[r(FILLER.length)]! : DIGIT_PIECES[r(DIGIT_PIECES.length)]!;
  return out;
}

describe('CI fix (22 Oct 2026): the new scanner finds exactly what the scanner before it found', () => {
  it('on the whole corpus, the labelled secret-quality corpus and the parser corpus, for every detector set', () => {
    let findings = 0;
    for (const [, ds] of [...SETS, ...ANCHOR_SETS]) {
      for (const t of CORPUS) sameAsBefore(t, ds);
      findings += CORPUS.reduce((n, t) => n + NEW.scanString(t, ds).findings.length, 0);
    }
    expect(findings).toBeGreaterThan(1_000);
    // And the corpus as one text: multi-line, CRLF, and padded past the byte threshold and a chunk edge.
    const joined = CORPUS.join('\n');
    for (const t of [joined, CORPUS.join('\r\n'), `${' '.repeat(255)}${joined}`, `${'\n'.repeat(65_530)}${joined}`]) {
      for (const [, ds] of SETS) sameAsBefore(t, ds);
    }
  }, SLOW);

  it('on padded text: positives and keywords at every offset around 256 characters and around a chunk edge', () => {
    const pieces = [...POSITIVES.slice(0, 40), ...KEYWORDS.slice(0, 60), 'jane@example.com', '+1 (415) 555-0123', '4111 1111 1111 1111'];
    for (const piece of pieces) {
      for (const at of [0, 1, 2, 3, 250, 253, 254, 255, 256, 257]) {
        for (const pad of [' ', '\n', '\r\n', 'é']) sameAsBefore(`${pad.repeat(at)}${piece}${pad.repeat(260 - at)}`, BUILTIN_DETECTORS);
      }
      for (const at of [NEW.CHUNK_SIZE - 5, NEW.CHUNK_SIZE - 1, NEW.CHUNK_SIZE, NEW.CHUNK_SIZE + 3]) sameAsBefore(`${'q'.repeat(at)}${piece}${'q'.repeat(40)}`, BUILTIN_DETECTORS);
    }
  }, SLOW);

  it('on seeded random multi-line, CRLF and unicode text, at the production chunking and small ones', () => {
    const r = rng(0xc1f1);
    for (let round = 0; round < 6; round++) {
      for (const size of [40, 255, 256, 300, 5_000, 70_000]) {
        const base = randomText(r, size);
        const texts = [base, base.replace(/ /g, '\n'), base.replace(/ /g, '\r\n'), base.replace(/[a-m]/g, (c) => (r(9) === 0 ? 'é' : c)), `${'中'.repeat(size >> 3)}${base}`];
        for (const t of texts) {
          for (const [, ds] of SETS) sameAsBefore(t, ds);
          if (t.length <= 20_000) sameAsBefore(t, [...BUILTIN_DETECTORS, ...ODD, ...ANCHOR_ODD], { chunkSize: 1_000, overlap: 120 });
        }
      }
    }
  }, SLOW);

  it('on digit runs: phone and card numbers with every separator, runs of fewer and more than ten digits, a leading +', () => {
    const r = rng(0xd161);
    let numbers = 0;
    for (let round = 0; round < 400; round++) {
      const t = digitText(r, 1 + r(round % 50 === 0 ? 20_000 : 200));
      sameAsBefore(t, BUILTIN_DETECTORS);
      numbers += NEW.scanString(t, BUILTIN_DETECTORS).findings.filter((f) => f.detector === 'pii.phone' || f.detector === 'financial.card').length;
    }
    expect(numbers).toBeGreaterThan(200);
  }, SLOW);

  it('on nested values, keys included, with a shared budget', () => {
    const r = rng(0x9e57);
    for (let i = 0; i < 30; i++) {
      const leaf = () => (r(4) === 0 ? digitText(r, 300) : randomText(r, r(3) === 0 ? 30_000 : 300));
      const value = { [leaf().slice(0, 40)]: leaf(), list: [leaf(), 4111111111111111, 15551234567, true, { deep: { deeper: [leaf(), { [leaf().slice(0, 20)]: leaf() }] } }], body: { text: leaf(), crlf: leaf().replace(/ /g, '\r\n') } };
      for (const [, ds] of SETS) sameValueAsBefore(value, ds);
    }
  }, SLOW);
});
