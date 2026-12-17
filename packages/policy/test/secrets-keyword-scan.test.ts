/**
 * The keyword prefilter's literal scan (`src/secrets/keyword-scan.ts`, CI fix of 22 Oct 2026): every occurrence,
 * ASCII case-insensitively, of every keyword, against a naive search, on every path the scan takes. The byte walk over
 * ASCII text and over UTF-8 (each occurrence mapped back to its code-unit index), the walk over code units for a short
 * text or one whose UTF-8 does not fit the buffer, keywords of every length (one and two characters are found with
 * `indexOf`; three and four with a free character in a gram; five and more by two grams), at every offset modulo four
 * and at the text's two ends, next to characters outside ASCII (whose low bits read as a keyword's), in CRLF and NUL
 * text. The engine-level comparison (the windows and starts the engine builds from these occurrences, and its
 * findings) is in `secrets-engine-differential.test.ts`.
 */
import { describe, expect, it } from 'bun:test';
import { BENCH_TEXT_VARIANTS, benchText } from '../scripts/bench-text';
import { BUILTIN_DETECTORS } from '../src/classify';
import { buildKeywordScanner, keywordScanner, portableKeywordBytes, retainedScanBytes, scanKeywords, unpackKeywordScanner } from '../src/secrets/keyword-scan';
import { KEYWORD_SCANNERS } from '../src/secrets/keyword-scanners.generated';
import { generatedKeywordScanners } from '../scripts/generate-keyword-scanners';
import { readFileSync } from 'node:fs';

/** The engine's keyword list for a detector set: lower-cased, first-listed order, ASCII only (`planFor`). */
function keywordsOf(detectors: ReadonlyArray<{ keywords?: readonly string[] }>): string[] {
  const out: string[] = [];
  for (const d of detectors) {
    const kws = (d.keywords ?? []).filter((k) => k.length > 0);
    if (!kws.length || !kws.every((k) => /^[\x00-\x7f]+$/.test(k))) continue;
    for (const k of kws) if (!out.includes(k.toLowerCase())) out.push(k.toLowerCase());
  }
  return out;
}

const fold = (c: number) => (c >= 65 && c <= 90 ? c + 32 : c);
/** Every occurrence, the slow way: `k:start`, sorted. */
function naive(keywords: readonly string[], text: string): string[] {
  const out: string[] = [];
  keywords.forEach((kw, k) => {
    for (let p = 0; p + kw.length <= text.length; p++) {
      let j = 0;
      while (j < kw.length && fold(text.charCodeAt(p + j)) === kw.charCodeAt(j)) j++;
      if (j === kw.length) out.push(`${k}:${p}`);
    }
  });
  return out.sort();
}
function scanned(keywords: readonly string[], text: string, sc = keywordScanner(keywords)): string[] {
  const r = scanKeywords(sc, text);
  const out: string[] = [];
  for (let x = 0; x < r.count; x++) out.push(`${r.kw[x]}:${r.at[x]}`);
  return out.sort();
}
const expectSame = (keywords: readonly string[], text: string, sc = keywordScanner(keywords)) => {
  expect(scanned(keywords, text, sc)).toEqual(naive(keywords, text));
  expect(retainedScanBytes()).toBe(0);
};

const BUILTIN = keywordsOf(BUILTIN_DETECTORS);
/** Keywords of every length and shape, overlapping each other, with punctuation, digits, spaces and long ones. */
const ODD = ['@', 'x@', 'dx', 'aa', 'a', '9', '://', 'sv=', 'abc', 'aaa', 'abcd', 'aaaa', 'abcde', 'xoxe.', 'xoxe-', 'xoxe.xoxb-', '-----begin', '"auth"', 'medical record ', 'lorem ipsum dolor sit amet', 'z'.repeat(70), 'q1-q2-q3-q4-q5-q6-q7-q8-q9-q10-q11-q12-q13-q14-q15-q16-q17-q18-q19-q20-q21-q22-end', '\t:\t', 'a\nb'];
const SETS: Array<[string, string[]]> = [
  ['builtin', BUILTIN],
  ['odd', ODD],
  ['builtin+odd', [...new Set([...BUILTIN, ...ODD])]],
];

function rng(seed: number) {
  let s = seed | 0;
  return (n: number) => {
    s = (s + 0x6d2b79f5) | 0;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) % n;
  };
}
/** Characters outside ASCII, some with a keyword character in their low byte or low seven bits (`š` is 0x161, `ɔ` 0x254). */
const WIDE = ['é', '—', '😀', '\ud800', '\udc00', '中', 'š', 'ɔ', '\u0140', '\u2040', '\uff40', '\u00a0', '\u2028', '\ufeff', 'İ', 'ſ', 'K'];
const PIECES = [' ', '\n', '\r\n', '\t', '\0', '=', ':', '"', "'", '_', '-', '.', '/', '@', '%20', '\\n', 'idx', 'idea', 'export ', 'token', 'TOKEN', 'Secret', 'https://h/p', 'a@b.co', '0123456789'];
function randomText(r: (n: number) => number, keywords: readonly string[], target: number, wide = 8): string {
  let out = '';
  while (out.length < target) {
    const k = r(10);
    if (k <= 2) {
      const kw = keywords[r(keywords.length)]!;
      // A random case for each letter, sometimes a character outside ASCII inside it.
      let p = '';
      for (const ch of kw) p += r(2) ? ch.toUpperCase() : ch;
      if (r(6) === 0 && p.length > 1) {
        const at = r(p.length);
        p = p.slice(0, at) + WIDE[r(WIDE.length)]! + p.slice(at + 1);
      }
      out += p;
    } else if (k <= 4) out += PIECES[r(PIECES.length)]!;
    else if (k < 4 + wide / 4) out += WIDE[r(WIDE.length)]!;
    else {
      const n = 1 + r(r(8) === 0 ? 400 : 12);
      for (let i = 0; i < n; i++) out += 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 '[r(63)];
    }
  }
  return out.slice(0, target);
}

describe('scanKeywords reports every keyword occurrence, exactly', () => {
  it('generated common tables match the generic builder byte for byte, including the portable browser decoder', () => {
    expect(readFileSync(new URL('../src/secrets/keyword-scanners.generated.ts', import.meta.url), 'utf8')).toBe(generatedKeywordScanners());
    for (const packed of KEYWORD_SCANNERS) {
      const generic = buildKeywordScanner(packed.words);
      expect(keywordScanner(packed.words)).toEqual(generic);
      expect(unpackKeywordScanner(packed, portableKeywordBytes)).toEqual(generic);
      const text = benchText(1_000_000, 'representative').text;
      expect(scanned(packed.words, text, keywordScanner(packed.words))).toEqual(scanned(packed.words, text, generic));
    }
    expect(keywordScanner(ODD)).toEqual(buildKeywordScanner(ODD));
  });
  it('on the bench texts at sizes around the byte walk, chunk and lane thresholds', () => {
    for (const variant of BENCH_TEXT_VARIANTS) {
      for (const bytes of [1_000, 4_097, 65_553, 200_000, 1_000_000]) {
        const { text } = benchText(bytes, variant);
        for (const [, kws] of SETS) expectSame(kws, text);
      }
    }
  }, 120_000);

  it('on short texts (read as code units) and around the 256-character byte threshold', () => {
    const r = rng(0x1eaf);
    for (const size of [0, 1, 2, 3, 4, 5, 7, 8, 63, 64, 255, 256, 257, 258, 259, 511, 1_024]) {
      for (let round = 0; round < 12; round++) {
        const text = randomText(r, BUILTIN, size, round % 3 === 0 ? 0 : 8);
        for (const [, kws] of SETS) expectSame(kws, text);
      }
    }
  }, 120_000);

  it('with a keyword at every offset modulo four, at the text\'s start and end, and next to characters outside ASCII', () => {
    for (const kws of [ODD, BUILTIN.filter((_, i) => i % 7 === 0)]) {
      const sc = keywordScanner(kws);
      for (const kw of kws) {
        for (const lead of ['', 'q', 'qq', 'qqq', 'é', 'éq', '😀', '😀q']) {
          for (const pad of [0, 300]) {
            const filler = '~'.repeat(pad);
            for (const tail of ['', 'q', 'qq', 'qqq', 'é', '—']) {
              expectSame(kws, `${lead}${filler}${kw}${tail}`, sc);
              expectSame(kws, `${filler}${lead}${kw.toUpperCase()}${tail}${filler}`, sc);
            }
          }
        }
      }
    }
  }, 120_000);

  it('on seeded random text with keywords in every case, CRLF, NUL and characters outside ASCII', () => {
    const r = rng(0x5ca1);
    for (let round = 0; round < 8; round++) {
      for (const size of [300, 4_000, 20_000, 70_000]) {
        for (const [, kws] of SETS) expectSame(kws, randomText(r, kws, size));
      }
    }
  }, 120_000);

  it('when the UTF-8 does not fit the buffer (more than one code unit in sixteen outside ASCII): read as code units', () => {
    const r = rng(0xc1c);
    for (const size of [400, 5_000, 80_000]) {
      // Mostly CJK, three bytes each in UTF-8.
      let text = '';
      while (text.length < size) text += r(3) === 0 ? BUILTIN[r(BUILTIN.length)]! : '中文字符'.repeat(1 + r(4));
      for (const [, kws] of SETS) expectSame(kws, text);
      // Just past the room (n / 16 three-byte characters): the boundary either way.
      const base = 'x'.repeat(size);
      for (const extra of [-2, 0, 2]) {
        const wide = Math.max(0, Math.floor(size / 16) + extra);
        const t = `${'中'.repeat(wide)}${base.slice(wide)} token sk-ant- ://@ dx`;
        for (const [, kws] of SETS) expectSame(kws, t);
      }
    }
  }, 120_000);

  it('never reports a keyword whose character outside ASCII reads as ASCII in its low bits', () => {
    const kws = ['token', 'abcd', 'abc', 'dx', '@'];
    const sc = keywordScanner(kws);
    for (const hi of [0x100, 0x2000, 0xd800, 0xff00]) {
      const fake = (s: string) => [...s].map((ch, i) => (i === 1 ? String.fromCharCode(hi + ch.charCodeAt(0)) : ch)).join('');
      const text = kws.map(fake).join(' ').repeat(80);
      expect(scanned(kws, text, sc)).toEqual(naive(kws, text));
      expect(scanned(kws, text, sc).filter((x) => !x.startsWith('4:'))).toEqual([]);
    }
  });

  it('keeps nothing of the text in its byte buffer between scans', () => {
    const sc = keywordScanner(BUILTIN);
    for (const t of [`${'a'.repeat(5_000)} token=${'b'.repeat(40)}`, `${'é'.repeat(100)}${'c'.repeat(9_000)} password`, `${'中'.repeat(4_000)}${'d'.repeat(1_000)}`]) {
      scanKeywords(sc, t);
      expect(retainedScanBytes()).toBe(0);
    }
  });
});
