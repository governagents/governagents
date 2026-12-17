/**
 * `requiredChars` (2.7 bench work on the engine): the ASCII digits and
 * punctuation every match of a regex must contain. The engine skips a detector
 * on a range that lacks one, so the reader must never name a character some
 * match lacks. Checked four ways: known patterns, every built-in detector's
 * real matches on the corpus, an independent reading of each catalog rule's
 * RE2 tree, and random regexes against random text.
 *
 * Detector-shaped values come from the base64 fixtures, so this file holds no
 * literal token.
 */
import { describe, expect, it } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { decodeFixture, PATHS, ruleFiles, type EncodedFixture } from '../scripts/port-secret-rules';
import { readCorpus } from '../scripts/secret-quality';
import { BUILTIN_DETECTORS, scanString, type Detector } from '../src/classify';
import { parseRe2, type Re2Node } from '../src/secrets/re2';
import { anchorOf, atomAsciiTable, leadingStrings, requiredChars, type Anchor } from '../src/secrets/required-chars';
import { benchText } from '../scripts/bench-text';
import { SECRET_RULES } from '../src/secrets/rules.generated';

const fixtures = readdirSync(PATHS.fixtures)
  .filter((f) => f.endsWith('.json'))
  .sort()
  .map((f) => decodeFixture(JSON.parse(readFileSync(join(PATHS.fixtures, f), 'utf8')) as EncodedFixture));
const TEXTS: string[] = [
  ...fixtures.flatMap((f) => [...f.truePositives.map((t) => t.input), ...f.placeholderNegatives.map((n) => n.input)]),
  ...readCorpus().map((r) => r.text),
  ...readFileSync(join(import.meta.dir, 'corpus', 'parser', 'commands.jsonl'), 'utf8')
    .split('\n')
    .filter(Boolean)
    .map((l) => (JSON.parse(l) as { command: string }).command),
];

/** Every non-empty match of `re` in `text`, as the engine iterates them. */
function matches(re0: RegExp, text: string): string[] {
  const re = new RegExp(re0.source, re0.flags.includes('g') ? re0.flags : `${re0.flags}g`);
  const out: string[] = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    if (m[0].length === 0) {
      re.lastIndex += 1;
      continue;
    }
    out.push(m[0]);
  }
  return out;
}

describe('requiredChars', () => {
  it('reads literals and escaped punctuation in the sequence, across groups, and only what every branch holds', () => {
    const cases: Array<[RegExp, string[]]> = [
      [/a@b/, ['@']],
      [/x:\/\/y/, ['/', ':']],
      [/\b(?:https?|ftp):\/\/[^@]{0,9}@h/g, ['/', ':', '@']],
      [/(?:a=1|b=2)/, ['=']],
      [/(?:a=1|b:2)/, []],
      [/(?<name>k-)v/, ['-']],
      [/(?:x\.)?y_/, ['_']],
      [/a(?:-b)*c/, []],
      [/a(?:-b)+c/, ['-']],
      [/a(?:-b){0,3}c/, []],
      [/a(?:-b){2}c/, ['-']],
      [/a(?:-b){1,}?c/, ['-']],
      [/[@:]x/, []],
      [/\d{3}-\d{2}/, ['-']],
      [/(?=@)x/, []],
      [/(?<=:)x/, []],
      [/(?!@)x/, []],
      [/\x40/, []],
      [/\u0040/, []],
      [/\\/, ['\\']],
      [/a\.b/, ['.']],
      [/[\]@]/, []],
      [/[]@/, ['@']],
      [/(?i:Q=)/, ['=']],
      [/^\s*#\s*$/m, ['#']],
      [/a|@/, []],
      [/KEY=/i, ['=']],
      [/x@y/u, []],
      [new RegExp('x@y', 'v'), []],
      [/a{,2}@/, []],
      [/a{/, []],
      [/\c@/, []],
      [/(a)\1@/, ['@']],
      // `\k` with no named group: an identity escape in a regex without `u` (built from a string, as TypeScript refuses the literal).
      [new RegExp('\\k<n>@'), ['@']],
      [/(?<n>q)\k<n>@/, ['@']],
    ];
    for (const [re, want] of cases) expect([re.source, requiredChars(re)]).toEqual([re.source, want]);
  });

  it('never throws: an unreadable pattern or something that is not a RegExp is no characters', () => {
    expect(requiredChars({} as unknown as RegExp)).toEqual([]);
    expect(requiredChars({ source: 'a@', get flags(): string { throw new Error('no'); } } as unknown as RegExp)).toEqual([]);
    expect(requiredChars({ source: '(a@', flags: '' } as unknown as RegExp)).toEqual([]);
    expect(requiredChars({ source: 'a@)', flags: '' } as unknown as RegExp)).toEqual([]);
    expect(requiredChars({ source: '[a@', flags: '' } as unknown as RegExp)).toEqual([]);
    expect(requiredChars({ source: '(?P<x>@)', flags: '' } as unknown as RegExp)).toEqual([]);
  });

  it('reads the URL userinfo rules as needing @, so a window with :// but no @ never runs them', () => {
    for (const id of ['secret.url-userinfo-password', 'secret.url-userinfo-token', 'secret.database-url-password']) {
      const d = BUILTIN_DETECTORS.find((x) => x.id === id)!;
      expect(requiredChars(d.re)).toContain('@');
    }
  });

  it('every character it names is in every match of every built-in detector on the corpus', () => {
    let checked = 0;
    for (const d of BUILTIN_DETECTORS) {
      const req = requiredChars(d.re);
      if (req.length === 0) continue;
      for (const t of TEXTS) {
        for (const m of matches(d.re, t)) {
          checked += 1;
          for (const c of req) if (!m.includes(c)) throw new Error(`${d.id}: a match lacks ${JSON.stringify(c)}`);
        }
      }
    }
    expect(checked).toBeGreaterThan(200);
  }, 60_000);

  it('names no character that the rule\'s own RE2 tree does not require (an independent reading)', () => {
    const fromTree = (n: Re2Node): Set<string> => {
      switch (n.t) {
        case 'set': {
          if (n.ranges.length !== 1 || n.ranges[0]![0] !== n.ranges[0]![1]) return new Set();
          const c = String.fromCharCode(n.ranges[0]![0]);
          return /^[\x21-\x7e]$/.test(c) && !/[A-Za-z]/.test(c) ? new Set([c]) : new Set();
        }
        case 'seq':
          return new Set(n.items.flatMap((x) => [...fromTree(x)]));
        case 'alt': {
          const [first, ...rest] = n.branches.map(fromTree);
          return new Set([...(first ?? [])].filter((c) => rest.every((r) => r.has(c))));
        }
        case 'group':
          return fromTree(n.body);
        case 'repeat':
          return n.min >= 1 ? fromTree(n.body) : new Set();
        default:
          return new Set();
      }
    };
    const specs = new Map(ruleFiles().flatMap((f) => f.rules.map((r) => [r.id, r.regex] as const)));
    let named = 0;
    for (const rule of SECRET_RULES) {
      const tree = fromTree(parseRe2(specs.get(rule.id)!).ast);
      const mine = requiredChars(rule.re);
      named += mine.length;
      for (const c of mine) expect([rule.id, c, tree.has(c)]).toEqual([rule.id, c, true]);
    }
    expect(named).toBeGreaterThan(40);
  });

  it('holds on random regexes against random text', () => {
    let seed = 0x2b7e1516;
    const rnd = (n: number) => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return (((t ^ (t >>> 14)) >>> 0) % n);
    };
    const pick = <T>(xs: readonly T[]): T => xs[rnd(xs.length)]!;
    const ALPHA = 'ab@:=/-_.1';
    const atom = (depth: number): string => {
      const k = rnd(depth > 2 ? 6 : 9);
      if (k <= 2) return pick(['a', 'b', '@', ':', '=', '1', '\\/', '\\-', '\\.', '_']);
      if (k === 3) return pick(['[ab]', '[@:]', '[^@]', '\\d', '\\w', '.', '[]', '[^]']);
      if (k === 4) return pick(['\\b', '^', '$', '(?=@)', '(?!:)', '(?<=a)', '(?<!@)']);
      if (k === 5) return pick(['\\x40', '\\u003a', '\\1', '\\0']);
      if (k === 6) return `(?:${alt(depth + 1)})`;
      if (k === 7) return `(${alt(depth + 1)})`;
      return `(?<g${rnd(1000)}>${alt(depth + 1)})`;
    };
    const quant = () => pick(['', '', '', '?', '*', '+', '{2}', '{0,2}', '{1,3}', '+?', '*?']);
    const seq = (depth: number): string => {
      let s = '';
      for (let i = 1 + rnd(4); i > 0; i--) {
        const a = atom(depth);
        s += /^(?:\\b|\^|\$|\(\?<?[=!])/.test(a) ? a : a + quant();
      }
      return s;
    };
    const alt = (depth: number): string => (rnd(4) === 0 ? `${seq(depth)}|${seq(depth)}` : seq(depth));
    let regexes = 0;
    let checked = 0;
    for (let r = 0; r < 1200; r++) {
      const src = alt(0);
      let re: RegExp;
      try {
        re = new RegExp(src, pick(['g', 'gi', 'gm', 'gs']));
      } catch {
        continue;
      }
      regexes += 1;
      const req = requiredChars(re);
      for (let k = 0; k < 20; k++) {
        let text = '';
        // Short text: a random regex can nest quantifiers, and backtracking over long text could take minutes.
        for (let i = rnd(14); i > 0; i--) text += ALPHA[rnd(ALPHA.length)];
        for (const m of matches(re, text)) {
          checked += 1;
          for (const c of req) if (!m.includes(c)) throw new Error(`/${src}/ matched ${JSON.stringify(m)} without ${JSON.stringify(c)}`);
        }
      }
    }
    expect(regexes).toBeGreaterThan(900);
    expect(checked).toBeGreaterThan(3000);
  }, 60_000);
});

describe('leadingStrings', () => {
  it('reads the strings every match starts with, after zero-width assertions, through groups, alternations, small classes and optional characters', () => {
    const cases: Array<[RegExp, string[] | null]> = [
      [/abc/, ['abc']],
      [/ABC/i, ['abc']],
      [/\bnpi\s*\d/i, ['npi']],
      [/(?<=^|[^a-z])gh[pousr]_x/, ['gho_x', 'ghp_x', 'ghr_x', 'ghs_x', 'ghu_x']],
      [/(?:\b|(?<=%20))bearer\s/, ['bearer']],
      [/\b(?:ICD-?10|dx)\s/i, ['dx', 'icd-10', 'icd10']],
      [/(?:x\.)?ab-/, ['ab-', 'x.ab-']],
      [/a+b/, ['a']],
      [/a{2}b/, ['a']],
      [/a{0}b/, ['b']],
      [/a*b/, null],
      [/ab*/, ['a']],
      [/[a-z]x/, null],
      [/[^x]y/, null],
      [/.x/, null],
      [/\dx/, null],
      [/a|/, null],
      [/|a/, null],
      [/(?:)a/, ['a']],
      [/(?=b)a/, ['a']],
      [/\x61/, null],
      [/\/x/, ['/x']],
      [/ab/u, null],
      [/k\nx/, ['k']],
      [/é/, null],
      [/(?i:K=)/, ['k=']],
      // Escaped punctuation, and a `-` first or last, are literals in a class; a range or a class escape is not read.
      [/[\-_]x/, ['-x', '_x']],
      [/a[_-]b/, ['a-b', 'a_b']],
      [/[-_]/, ['-', '_']],
      [/[a\-z]/, ['-', 'a', 'z']],
      [/[-]x/, ['-x']],
      [/[a-c]x/, null],
      [/[\w-]x/, null],
      [/[\d]x/, null],
      [/[\b]x/, null],
    ];
    for (const [re, want] of cases) expect([re.source, leadingStrings(re)]).toEqual([re.source, want]);
    expect(leadingStrings({} as unknown as RegExp)).toBeNull();
    // Past 64 strings they stop growing: each is still a true start, only shorter.
    const many = leadingStrings(/(?:a|b|c|d|e|f|g|h)(?:a|b|c|d|e|f|g|h)(?:a|b)x/)!;
    expect(many.length).toBe(128);
    expect(many.every((l) => l.length === 3 && !l.endsWith('x'))).toBe(true);
  });

  it('reads the keyword-led built-in detectors: PHI terms, GitHub, JWT and bearer start with a keyword', () => {
    const led = (id: string) => {
      const d = BUILTIN_DETECTORS.find((x) => x.id === id)!;
      const leads = leadingStrings(d.re);
      return leads !== null && leads.every((l) => (d.keywords ?? []).some((k) => l.startsWith(k.toLowerCase())));
    };
    for (const id of ['phi.icd10', 'phi.npi', 'phi.dea', 'phi.mrn', 'phi.context', 'secret.github', 'secret.jwt', 'secret.bearer']) expect([id, led(id)]).toEqual([id, true]);
    // A keyword in the middle (`://`, `@`) or an optional prefix the keywords do not cover: not keyword-led.
    for (const id of ['secret.url-userinfo-password', 'pii.email', 'secret.slack', 'secret.assignment']) expect([id, led(id)]).toEqual([id, false]);
  });

  it('every match of every built-in detector on the corpus starts with one of its leading strings', () => {
    let checked = 0;
    for (const d of BUILTIN_DETECTORS) {
      const leads = leadingStrings(d.re);
      if (!leads) continue;
      for (const t of TEXTS) {
        for (const m of matches(d.re, t)) {
          checked += 1;
          const head = m.slice(0, 64).replace(/[A-Z]/g, (c) => c.toLowerCase());
          if (!leads.some((l) => head.startsWith(l))) throw new Error(`${d.id}: a match starts with none of its leading strings`);
        }
      }
    }
    expect(checked).toBeGreaterThan(100);
  }, 60_000);

  it('holds on random regexes against random text', () => {
    let seed = 0x13198a2e;
    const rnd = (n: number) => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) % n;
    };
    const pick = <T>(xs: readonly T[]): T => xs[rnd(xs.length)]!;
    const ALPHA = 'abAB@:-_.1 ';
    const atom = (depth: number): string => {
      const k = rnd(depth > 2 ? 6 : 9);
      if (k <= 2) return pick(['a', 'b', 'A', '@', ':', '1', '\\-', '\\.', '_', ' ']);
      if (k === 3) return pick(['[ab]', '[aB]', '[@:]', '[^@]', '\\d', '\\w', '.', '[a-b]', '[]']);
      if (k === 4) return pick(['\\b', '\\B', '^', '$', '(?=a)', '(?!:)', '(?<=a)', '(?<!@)']);
      if (k === 5) return pick(['\\x61', '\\u003a', '\\1', '\\0', '\\s']);
      if (k === 6) return `(?:${alt(depth + 1)})`;
      if (k === 7) return `(${alt(depth + 1)})`;
      return `(?i:${alt(depth + 1)})`;
    };
    const quant = () => pick(['', '', '', '?', '*', '+', '{2}', '{0,2}', '{1,3}', '+?', '??', '{0}']);
    const seq = (depth: number): string => {
      let s = '';
      for (let i = 1 + rnd(4); i > 0; i--) {
        const a = atom(depth);
        s += /^(?:\\[bB]|\^|\$|\(\?<?[=!])/.test(a) ? a : a + quant();
      }
      return s;
    };
    const alt = (depth: number): string => (rnd(4) === 0 ? `${seq(depth)}|${seq(depth)}` : seq(depth));
    let regexes = 0;
    let checked = 0;
    for (let r = 0; r < 1200; r++) {
      const src = alt(0);
      let re: RegExp;
      try {
        re = new RegExp(src, pick(['g', 'gi', 'gm', 'gs']));
      } catch {
        continue;
      }
      const leads = leadingStrings(re);
      if (!leads) continue;
      regexes += 1;
      for (let k = 0; k < 20; k++) {
        let text = '';
        // Short text: a random regex can nest quantifiers, and backtracking over long text could take minutes.
        for (let i = rnd(14); i > 0; i--) text += ALPHA[rnd(ALPHA.length)];
        for (const m of matches(re, text)) {
          checked += 1;
          const head = m.replace(/[A-Z]/g, (c) => c.toLowerCase());
          if (!leads.some((l) => head.startsWith(l))) throw new Error(`/${src}/${re.flags} matched ${JSON.stringify(m)}, which starts with none of ${JSON.stringify(leads)}`);
        }
      }
    }
    expect(regexes).toBeGreaterThan(300);
    expect(checked).toBeGreaterThan(1000);
  }, 60_000);
});

/** A URL with a user and password, built at run time (no literal credential in the repository). */
const USERINFO = ['https://', 'user', ':', 'pw1234', '@host.example'].join('');

describe('the engine with required characters', () => {
  /** A detector whose regex counts how often the engine runs it. */
  function counted(id: string, source: string, keywords: string[], maxLength?: number): { d: Detector; runs: () => number } {
    let runs = 0;
    class Counting extends RegExp {
      override exec(s: string): RegExpExecArray | null {
        if (this.lastIndex === 0) runs += 1;
        return super.exec(s);
      }
    }
    const d: Detector = { id, cls: 'secret', re: new Counting(source, 'g'), keywords, ...(maxLength !== undefined ? { maxLength } : {}) };
    return { d, runs: () => runs };
  }

  it('skips a window that lacks a required character and runs one that holds it, with the same findings as with no prefilter', () => {
    const { d, runs } = counted('t.userinfo', String.raw`\bhttps?:\/\/[a-z]{1,20}:[a-z0-9]{3,20}@[a-z.]{1,40}`, ['://'], 90);
    const pad = 'filler text with no at sign; '.repeat(3_000);
    const text = `${pad}https://example.org/x ${pad}${USERINFO} ${pad}`;
    const chunked = { chunkSize: 4_096, overlap: 512 };
    const r = scanString(text, [d], undefined, chunked);
    expect(r.findings.map((f) => text.slice(f.start, f.end))).toEqual([USERINFO]);
    // Two windows hold `://`; only the one with `@` runs the regex.
    expect(runs()).toBe(1);
    expect(scanString(text, [d], undefined, { ...chunked, prefilter: false }).findings).toEqual(r.findings);
    const before = runs();
    expect(scanString(`${pad}https://example.org/x`, [d], undefined, chunked).findings).toEqual([]);
    expect(runs()).toBe(before);
  });

  it('a window after one that held the character is judged on its own characters', () => {
    const { d, runs } = counted('t.userinfo2', String.raw`\bhttps?:\/\/[a-z]{1,20}:[a-z0-9]{3,20}@[a-z.]{1,40}`, ['://'], 90);
    const pad = 'filler text with no at sign; '.repeat(1_000);
    // The first window holds `://` and `@`; the windows after it hold `://` and no `@`.
    const text = `${USERINFO} ${pad}https://example.org/a ${pad}https://example.org/b ${pad}`;
    const r = scanString(text, [d], undefined, { chunkSize: 4_096, overlap: 512 });
    expect(r.findings.length).toBe(1);
    expect(runs()).toBe(1);
  });

  it('a whole-text detector runs only when every required character occurs somewhere', () => {
    // A subclass of RegExp (it counts its runs) is never anchored, so the whole text is scanned when it runs.
    const { d, runs } = counted('t.whole', String.raw`[a-z]?key=[a-z0-9]+@`, ['key=']);
    expect(scanString('a key=abc123 and nothing else', [d]).findings).toEqual([]);
    expect(runs()).toBe(0);
    expect(scanString('a key=abc123@ here', [d]).findings.length).toBe(1);
    expect(runs()).toBe(1);
  });
});

/** ASCII lower case only (the keywords' and the automaton's folding). */
const asciiLower = (t: string) => t.replace(/[A-Z]/g, (c) => c.toLowerCase());
const atomRes = new Map<string, RegExp>();
const atomRe = (src: string, flags: string) => {
  const key = `${flags}/${src}`;
  let re = atomRes.get(key);
  if (!re) atomRes.set(key, (re = new RegExp(`^(?:${src})$`, flags)));
  return re;
};

/**
 * `Anchor`'s contract at p, read independently of the engine: a first term holds at p, and for some prefix and some
 * keyword start q in the match, text[p, q) is what the prefix describes; and the match is no longer than `maxWidth`.
 */
function contractHolds(a: Anchor, kws: readonly string[], text: string, lower: string, p: number, end: number): boolean {
  if (end - p > a.maxWidth) return false;
  const c = text[p]!;
  if (!a.first.some((f) => (!f.atStart || p === 0) && (f.atom === null || atomRe(f.atom, a.atomFlags).test(c)))) return false;
  for (let q = p; q < end; q++) {
    if (!kws.some((k) => lower.startsWith(k, q))) continue;
    if (a.suffix) {
      const suffix = new RegExp(a.suffix, `${a.atomFlags}y`);
      suffix.lastIndex = q;
      if (!suffix.test(text)) continue;
    }
    for (const pr of a.prefixes) {
      const d = q - p;
      if (!pr.run) {
        if (d >= pr.aMin && d <= pr.aMax) return true;
        continue;
      }
      for (let x = pr.aMin; x <= pr.aMax; x++) {
        for (let y = pr.bMin; y <= pr.bMax; y++) {
          const k = d - x - y;
          if (k < pr.run.min || k > pr.run.max) continue;
          let ok = true;
          for (let i = p + x; i < p + x + k && ok; i++) ok = atomRe(pr.run.atom, a.atomFlags).test(text[i]!);
          if (ok) return true;
        }
      }
    }
  }
  return false;
}

/** Every place a sticky copy of `re` matches (non-empty) in `text`, with the match's end. */
function stickyMatches(re0: RegExp, text: string): Array<[number, number]> {
  const re = new RegExp(re0.source, re0.flags.replace(/[gy]/g, '') + 'y');
  const out: Array<[number, number]> = [];
  for (let p = 0; p < text.length; p++) {
    re.lastIndex = p;
    const m = re.exec(text);
    if (m && m[0].length > 0) out.push([p, p + m[0].length]);
  }
  return out;
}

describe('anchorOf', () => {
  const byId = (id: string) => BUILTIN_DETECTORS.find((d) => d.id === id)!;
  const anchor = (id: string) => anchorOf(byId(id).re, byId(id).keywords ?? []);

  it('reads the context rules, e-mail and the URL userinfo rules (the costly whole-text scans) as anchored', () => {
    expect(anchor('secret.env-assignment')).toEqual({
      prefixes: [{ aMin: 0, aMax: 1, run: { atom: '\\w', min: 0, max: Infinity }, bMin: 0, bMax: 0 }],
      first: expect.arrayContaining([{ atStart: false, atom: '[^\\--:A-Z_a-z]' }, { atStart: true, atom: '\\w' }]),
      atomFlags: '',
      maxWidth: Infinity,
      suffix: expect.any(String),
    });
    expect(anchor('secret.env-assignment')!.first.some((f) => !f.atStart && f.atom === '\\w')).toBe(false);
    expect(anchor('secret.quoted-assignment')!.prefixes).toEqual([{ aMin: 0, aMax: 1, run: { atom: '[\\-0-9A-Z_a-z]', min: 0, max: 64 }, bMin: 0, bMax: 0 }]);
    expect(anchor('pii.email')).toEqual({ prefixes: [{ aMin: 0, aMax: 0, run: { atom: '[A-Z0-9._%+-]', min: 1, max: Infinity }, bMin: 0, bMax: 0 }], first: [{ atStart: false, atom: '[A-Z0-9._%+-]' }], atomFlags: 'i', maxWidth: Infinity, suffix: expect.any(String) });
    expect(anchor('secret.url-userinfo-password')!.prefixes).toEqual([{ aMin: 2, aMax: 5, run: null, bMin: 0, bMax: 0 }]);
    expect(anchor('secret.url-userinfo-password')!.maxWidth).toBe(778);
    // A rule change that drops one of these anchors brings back a scan of every position (the 2.7 and benches).
    for (const id of ['secret.env-assignment', 'secret.quoted-assignment', 'secret.assignment', 'pii.email', 'secret.url-userinfo-password', 'secret.url-userinfo-token', 'secret.database-url-password', 'secret.http-auth-header', 'secret.bearer', 'secret.npmrc-auth', 'secret.cli-credential-flag', 'secret.curl-user', 'phi.icd10', 'phi.dea', 'phi.npi', 'phi.mrn', 'phi.context']) {
      expect([id, anchor(id) !== null]).toEqual([id, true]);
    }
  });

  it('reads nothing it cannot prove: keywords that do not lead every match, a modifier group, `u`, a backreference before the keyword, no keywords', () => {
    // `secret-access_key` holds none of the rule's keywords at its start.
    expect(anchor('secret.aws-secret-access-key')).toBeNull();
    expect(anchorOf(/(?i:x)key=\w+/g, ['key='])).toBeNull();
    expect(anchorOf(/[a-z]*key=\w+/gu, ['key='])).toBeNull();
    expect(anchorOf(/(a)\1key=/g, ['key='])).toBeNull();
    expect(anchorOf(/[a-z]*key=/g, [])).toBeNull();
    expect(anchorOf(/x*y*key=/g, ['key='])).toBeNull();
    expect(anchorOf(/(?:a|b)*key=/g, ['key='])).toBeNull();
    expect(anchorOf(/key=|other/g, ['key='])).toBeNull();
    expect(anchorOf({} as unknown as RegExp, ['k'])).toBeNull();
  });

  it('keeps the original regex when a suffix contains a backreference', () => {
    const re = /x*key=(a)\1/g;
    const a = anchorOf(re, ['key=']);
    expect(a).not.toBeNull();
    expect(a!.suffix).toBeUndefined();
    const d = { id: 'tenant.backreference', cls: 'custom', re, keywords: ['key='] };
    expect(scanString('xxxkey=aa key=ab', [d]).findings).toEqual(scanString('xxxkey=aa key=ab', [d], undefined, { prefilter: false }).findings);
  });

  it('holds for every match of every built-in detector at every place, on the corpus and the bench texts', () => {
    let checked = 0;
    const texts = [...TEXTS, benchText(20_000, 'representative').text, benchText(20_000, 'repo').text];
    for (const d of BUILTIN_DETECTORS) {
      const kws = (d.keywords ?? []).map(asciiLower);
      const a = anchorOf(d.re, d.keywords ?? []);
      if (!a) continue;
      for (const t of texts) {
        const lower = asciiLower(t);
        if (!kws.some((k) => lower.includes(k))) continue;
        for (const [p, end] of stickyMatches(d.re, t)) {
          checked += 1;
          if (!contractHolds(a, kws, t, lower, p, end)) throw new Error(`${d.id}: a match at ${p} breaks its anchor`);
        }
      }
    }
    expect(checked).toBeGreaterThan(300);
  }, 120_000);

  it('holds on random keyword-led regexes against random text', () => {
    let seed = 0x0a7c40f;
    const rnd = (n: number) => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) % n;
    };
    const pick = <T>(xs: readonly T[]): T => xs[rnd(xs.length)]!;
    const KW = ['ab', 'tok', 'x@', 'k-k', 'Z9'];
    const ALPHA = 'abtokx@-Z9zAB _.é';
    const atom = (): string => pick(['a', 'b', 'z', '-', '_', ' ', '.', '[ab]', '[^a]', '[a-z]', '[\\-_]', '\\w', '\\d', '\\s', '.', '\\b', '^', '$', '(?=a)', '(?<=b)', '(?<!z)', '(?:a|bz)', '(?:-|)', 'é', '[é_]']);
    const quant = () => pick(['', '', '?', '*', '+', '{2}', '{0,3}', '{1,2}', '*?', '+?']);
    const part = () => {
      let s = '';
      for (let i = rnd(4); i > 0; i--) {
        const a = atom();
        s += /^(?:\\b|\^|\$|\(\?<?[=!])/.test(a) ? a : a + quant();
      }
      return s;
    };
    let anchored = 0;
    let checked = 0;
    for (let r = 0; r < 1_500; r++) {
      const kws = [...new Set([pick(KW), pick(KW)])];
      const led = kws.map((k) => k.replace(/[-.]/g, (c) => `\\${c}`)).join('|');
      const src = rnd(5) === 0 ? `${part()}(?:${led})${part()}|${part()}(?:${led})` : `${part()}(?:${led})${part()}`;
      let re: RegExp;
      try {
        re = new RegExp(src, pick(['g', 'gi', 'gm', 'gs', 'gim']));
      } catch {
        continue;
      }
      const a = anchorOf(re, kws.map(asciiLower));
      if (!a) continue;
      anchored += 1;
      for (let k = 0; k < 12; k++) {
        let text = '';
        for (let i = rnd(24); i > 0; i--) text += rnd(3) === 0 ? pick(KW) : ALPHA[rnd(ALPHA.length)];
        const lower = asciiLower(text);
        for (const [p, end] of stickyMatches(re, text)) {
          checked += 1;
          if (!contractHolds(a, kws.map(asciiLower), text, lower, p, end)) throw new Error(`/${src}/${re.flags} at ${p} of ${JSON.stringify(text)} breaks ${JSON.stringify(a)}`);
        }
      }
    }
    expect(anchored).toBeGreaterThan(400);
    expect(checked).toBeGreaterThan(2_000);
  }, 120_000);
});

describe('atomAsciiTable', () => {
  const engineTable = (src: string, flags: string) => {
    const re = new RegExp(`^(?:${src})$`, flags);
    return Uint8Array.from({ length: 128 }, (_, c) => (re.test(String.fromCharCode(c)) ? 1 : 0));
  };

  it('answers as the regex engine does for every atom of every built-in detector\'s anchor, under every flag set', () => {
    const atoms = new Set<string>();
    for (const d of BUILTIN_DETECTORS) {
      const a = anchorOf(d.re, d.keywords ?? []);
      if (!a) continue;
      for (const p of a.prefixes) if (p.run) atoms.add(p.run.atom);
      for (const f of a.first) if (f.atom !== null) atoms.add(f.atom);
    }
    expect(atoms.size).toBeGreaterThan(40);
    for (const src of atoms) {
      for (const flags of ['', 'i', 's', 'is']) {
        const t = atomAsciiTable(src, flags);
        expect([src, flags, t !== null]).toEqual([src, flags, true]);
        expect([src, flags, [...t!]]).toEqual([src, flags, [...engineTable(src, flags)]]);
      }
    }
  });

  it('answers as the regex engine does for random atoms and classes, or not at all', () => {
    let seed = 0x5ca1ab1e;
    const rnd = (n: number) => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) % n;
    };
    const ITEMS = ['a', 'Z', 'k', 's', '0', '9', '-', '_', ' ', '"', "'", '`', '{', '^', '[', '/', '\\d', '\\w', '\\s', '\\D', '\\W', '\\S', '\\n', '\\t', '\\v', '\\f', '\\r', '\\b', '\\-', '\\]', '\\\\', '\\/', '\\.', '\\^', '\\x41', '\\x4', '\\u0061', '\\u00e9', '\\cA', '\\cz', 'a-z', 'A-F', '0-9', '!-/', ':-@', '\\x20-\\x2f', '\\--:', 'é', 'é-ü', 'K'];
    const SINGLE = ['.', 'a', 'Z', '-', '\\d', '\\w', '\\s', '\\D', '\\W', '\\S', '\\n', '\\v', '\\x41', '\\x4g', '\\u0061', '\\cJ', '\\-', '\\/', '\\a', '\\k', '\\p', 'é', '\\u00e9', ']', '}'];
    let evaluated = 0;
    for (let r = 0; r < 4_000; r++) {
      let src: string;
      if (rnd(4) === 0) src = SINGLE[rnd(SINGLE.length)]!;
      else {
        let body = rnd(3) === 0 ? '^' : '';
        for (let i = rnd(5); i > 0; i--) body += ITEMS[rnd(ITEMS.length)];
        if (rnd(6) === 0) body = rnd(2) ? `-${body}` : `${body}-`;
        src = `[${body}]`;
      }
      for (const flags of ['', 'i', 's', 'is']) {
        let want: Uint8Array;
        try {
          want = engineTable(src, flags);
        } catch {
          continue;
        }
        const t = atomAsciiTable(src, flags);
        if (t === null) continue;
        evaluated += 1;
        if ([...t].join('') !== [...want].join('')) throw new Error(`atomAsciiTable(${JSON.stringify(src)}, ${JSON.stringify(flags)}) differs from the engine`);
      }
    }
    expect(evaluated).toBeGreaterThan(5_000);
  });
});
