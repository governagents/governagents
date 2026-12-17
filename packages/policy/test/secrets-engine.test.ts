/**
 * The detector engine: full scan in overlapping chunks up
 * to 1 MiB, the keyword prefilter, secrets before PII, overlap suppression,
 * the scan limits, and tenant-keyed fingerprints and their tokens.
 *
 * Detector-shaped values are built at run time or decoded from the base64
 * fixtures, so this file holds no literal token.
 */
import { describe, expect, it } from 'bun:test';
import { createHmac, webcrypto } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { decodeFixture, PATHS, ruleFiles, type EncodedFixture } from '../scripts/port-secret-rules';
import {
  BUILTIN_DETECTORS,
  CHUNK_OVERLAP,
  CHUNK_SIZE,
  classifyArguments,
  CONTEXT_SECRET_RULE_IDS,
  exceedsScanLimits,
  fingerprintSecret,
  fingerprintSecretAsync,
  fingerprintToken,
  FINGERPRINT_HEX_LENGTH,
  LEGACY_SECRET_DETECTORS,
  MAX_SCAN_DEPTH,
  NON_SECRET_DETECTORS,
  parseFingerprintTokens,
  portableHmacSha256,
  redactText,
  redactValue,
  replaceWithFingerprints,
  SCAN_LIMIT,
  scanString,
  scanText,
  scanValue,
  SECRET_CATALOG_DETECTORS,
  UNKNOWN_SECRET,
  UNKNOWN_TOKEN_DETECTOR,
  UNSCANNED_MASK,
  webCryptoHmac,
  type Detector,
  type TextFinding,
} from '../src/classify';
import { CHUNK_LEAD, LEAF_FLOOR, retainedScanBytes } from '../src/secrets/engine';
import { sha256 } from '../src/secrets/fingerprint';
import { parseRe2, type Re2Node } from '../src/secrets/re2';
import { SECRET_RULES } from '../src/secrets/rules.generated';

const fake = (...parts: string[]) => parts.join('');
/** A Stripe-shaped live key (`secret.stripe-live-key`, which split out of the legacy `secret.stripe`). */
const LIVE = fake('sk_', 'live_', 'Zq8R2mXv7LpK4nTd');
/** A database URL with a password (`secret.database-url-password`). */
const PG_URL = fake('postgres', 'ql://app:', 'S3cr3tPassw0rd', '@db.internal.example.com:5432/app');
const PG_PASSWORD = 'S3cr3tPassw0rd';
const KEY = new Uint8Array(32).map((_, i) => i + 1);

const fixtures = readdirSync(PATHS.fixtures)
  .filter((f) => f.endsWith('.json'))
  .sort()
  .map((f) => decodeFixture(JSON.parse(readFileSync(join(PATHS.fixtures, f), 'utf8')) as EncodedFixture));
const commands = readFileSync(join(import.meta.dir, 'corpus', 'parser', 'commands.jsonl'), 'utf8')
  .split('\n')
  .filter(Boolean)
  .map((l) => (JSON.parse(l) as { command: string }).command);

/** Everything the engine is compared on: every fixture, the parser corpus, and mixed texts with secrets, PII and padding. */
const CORPUS: string[] = [
  ...fixtures.flatMap((f) => [...f.truePositives.map((t) => t.input), ...f.placeholderNegatives.map((n) => n.input)]),
  ...commands,
  `mail jane@example.com, card 4111 1111 1111 1111, key ${LIVE}`,
  `DATABASE_URL=${PG_URL} and call +1 (415) 555-0123`,
  'NPI 1234567893 diagnosis code E11.9, patient was diagnosed with hypertension',
  `export ${fake('OPENAI_', 'API_KEY')}=${fake('sk-proj-', 'Qw3rTy8uIo9pAs2dFg4hJk6l')} && curl -u admin:${fake('Hun', 'ter2', 'Pass')} https://api.example.com`,
  fixtures.map((f) => f.truePositives[0]!.input).join('\n'),
];

const strip = (fs: readonly TextFinding[]) => fs.map((f) => `${f.detector}@${f.start}-${f.end}`);

describe('full scan up to 1 MiB', () => {
  it('finds and redacts a secret after 20 KB of padding (the old MAX_STRING slice missed it)', () => {
    const text = `${'a '.repeat(10_000)}${LIVE}`;
    const found = scanText(text);
    expect(found.map((f) => [f.detector, text.slice(f.start, f.end)])).toEqual([['secret.stripe-live-key', LIVE]]);
    const r = redactText(text);
    expect(r).toMatchObject({ classes: ['secret'], redactions: 1, limitExceeded: false });
    expect(r.text.endsWith('[REDACTED:secret]')).toBe(true);
    expect(classifyArguments({ body: text })).toEqual(['secret']);
  });

  it('finds and redacts a secret that ends just under 1 MiB', () => {
    const text = `${'b'.repeat(SCAN_LIMIT - LIVE.length - 1)} ${LIVE}`;
    expect(text.length).toBe(SCAN_LIMIT);
    const scan = scanString(text, BUILTIN_DETECTORS);
    expect(scan.limitExceeded).toBe(false);
    expect(scan.findings.map((f) => text.slice(f.start, f.end))).toEqual([LIVE]);
    expect(redactText(text).text.endsWith(' [REDACTED:secret]')).toBe(true);
    expect(scanValue([text], BUILTIN_DETECTORS)).toEqual({ classes: ['secret'], limitExceeded: false });
    // Object keys are charged to the same budget, so `{ body: text }` is four characters over it: its last four are not scanned.
    expect(scanValue({ body: text }, BUILTIN_DETECTORS)).toEqual({ classes: ['secret'], limitExceeded: true });
  });

  it('past 1 MiB returns limitExceeded, scans the first 1 MiB, and keeps or masks the rest', () => {
    const early = `${LIVE} ${'c'.repeat(SCAN_LIMIT)}`;
    const late = `${'c'.repeat(SCAN_LIMIT)}${LIVE}`;
    expect(scanString(early, BUILTIN_DETECTORS)).toMatchObject({ limitExceeded: true, scanned: SCAN_LIMIT });
    expect(scanString(early, BUILTIN_DETECTORS).findings).toHaveLength(1);
    expect(scanString(late, BUILTIN_DETECTORS)).toMatchObject({ findings: [], limitExceeded: true });
    expect(scanValue({ body: late }, BUILTIN_DETECTORS)).toEqual({ classes: [], limitExceeded: true });
    // Forwarding keeps the unscanned tail unchanged; evidence masks it.
    expect(redactText(late)).toMatchObject({ text: late, limitExceeded: true, redactions: 0 });
    const masked = redactText(late, BUILTIN_DETECTORS, { unscanned: 'mask' });
    expect(masked.text).toBe(`${'c'.repeat(SCAN_LIMIT)}${UNSCANNED_MASK}`);
    expect(masked.limitExceeded).toBe(true);
  });

  it('the limit is one budget per value: strings that are each small but together pass 1 MiB exceed it, and each still gets LEAF_FLOOR scanned', () => {
    const half = 'd'.repeat(SCAN_LIMIT / 2);
    expect(scanValue([half, half], BUILTIN_DETECTORS).limitExceeded).toBe(false);
    // Past the budget the short field is still scanned (padding one field must not hide another).
    expect(scanValue([half, half, LIVE], BUILTIN_DETECTORS)).toEqual({ classes: ['secret'], limitExceeded: true });
    const r = redactValue([half, half, LIVE], BUILTIN_DETECTORS, { unscanned: 'mask' });
    expect(r.value).toEqual([half, half, '[REDACTED:secret]']);
    expect(r.limitExceeded).toBe(true);
    // A string past the budget is scanned for LEAF_FLOOR characters; the rest of it is unscanned.
    const long = `${'e'.repeat(LEAF_FLOOR)} ${LIVE}`;
    expect(scanValue([half, half, long], BUILTIN_DETECTORS)).toEqual({ classes: [], limitExceeded: true });
    expect(redactValue([half, half, long], BUILTIN_DETECTORS, { unscanned: 'mask' }).value).toEqual([half, half, `${'e'.repeat(LEAF_FLOOR)}${UNSCANNED_MASK}`]);
  });

  it('a secret nested deeper than the depth limit returns limitExceeded', () => {
    let atLimit: unknown = LIVE;
    for (let i = 0; i < MAX_SCAN_DEPTH; i++) atLimit = { n: atLimit };
    expect(scanValue(atLimit, BUILTIN_DETECTORS)).toEqual({ classes: ['secret'], limitExceeded: false });
    const deeper = { n: atLimit };
    expect(scanValue(deeper, BUILTIN_DETECTORS)).toEqual({ classes: [], limitExceeded: true });
    expect(classifyArguments(deeper)).toEqual([]);
    // Empty or null values below the limit hold nothing to miss.
    let empty: unknown = { x: null, y: {}, z: [], s: '' };
    for (let i = 0; i < MAX_SCAN_DEPTH; i++) empty = { n: empty };
    expect(scanValue(empty, BUILTIN_DETECTORS).limitExceeded).toBe(false);
    expect(scanValue({ n: empty }, BUILTIN_DETECTORS).limitExceeded).toBe(true);
  });

  it('exceedsScanLimits agrees with limitExceeded without running a rule', () => {
    const half = 'e'.repeat(SCAN_LIMIT / 2);
    let deep: unknown = 'x';
    for (let i = 0; i <= MAX_SCAN_DEPTH; i++) deep = [deep];
    const values: unknown[] = [
      'git status', '', null, undefined, 42, true, { a: 'x'.repeat(SCAN_LIMIT) }, 'x'.repeat(SCAN_LIMIT + 1), [half, half], [half, half, 'f'],
      [half, half, 7], deep, [[[[[['ok']]]]]], { a: [{ b: { c: { d: { e: { f: 'too deep' } } } } }] }, { a: [{ b: { c: { d: { e: {} } } } }] }, ...CORPUS,
    ];
    for (const v of values) expect(exceedsScanLimits(v)).toBe(scanValue(v, BUILTIN_DETECTORS).limitExceeded);
    // Runs no rule: a detector that throws is never called.
    const boom: Detector = { id: 'boom', cls: 'x', re: { get global() { throw new Error('ran a rule'); } } as unknown as RegExp };
    expect(() => scanValue('text', [boom])).toThrow(/ran a rule/);
    expect(exceedsScanLimits('text')).toBe(false);
    expect(exceedsScanLimits('x'.repeat(SCAN_LIMIT + 1))).toBe(true);
  });
});

// Review fix (17 Oct 2026): the prefilter's reusable byte buffer held a raw copy of the last large text scanned,
// secrets included, for the life of the process (on the server, across tenants).
describe('the reusable byte buffer keeps nothing after a scan', () => {
  it('is all zero after an ASCII scan, after a non-ASCII scan (whose UTF-8 prefix was written), and after a shorter scan', () => {
    const pad = 'x'.repeat(100_000);
    const big = `${pad}\nSTRIPE_KEY=${LIVE}\n${pad}`;
    const r = scanString(big, BUILTIN_DETECTORS);
    expect(r.findings.some((f) => f.detector === 'secret.stripe-live-key')).toBe(true);
    expect(retainedScanBytes()).toBe(0);
    // A non-ASCII text: encodeInto writes its ASCII prefix before the check fails.
    scanString(`${pad}${LIVE}\u00e9${pad}`, BUILTIN_DETECTORS);
    expect(retainedScanBytes()).toBe(0);
    // A shorter scan after a longer one: nothing of the longer one's tail is left either.
    scanString(`${'z'.repeat(5_000)} ${PG_URL}`, BUILTIN_DETECTORS);
    expect(retainedScanBytes()).toBe(0);
    // A 16-bit text walked as one byte a code unit (its UTF-8 was written whole first), one with more runs
    // outside ASCII than the projection takes (it falls back to the walk over the string), pairs and lone surrogates,
    // one longer than any before (the buffer grows), and one whose UTF-8 does not fit the buffer's room (projected
    // stretch by stretch).
    for (const t of [`${pad} ${LIVE}—${pad}é ${PG_URL}`, `${pad}${'é~'.repeat(4_000)}${LIVE}`, `${pad}😀${LIVE}\ud800${pad}\udc00`, `${'é'.repeat(3)}${pad}${pad}${pad} ${LIVE}`, `${'中'.repeat(30_000)} ${LIVE} ${pad}`]) {
      expect(scanString(t, BUILTIN_DETECTORS).findings.some((f) => f.detector === 'secret.stripe-live-key')).toBe(true);
      expect(retainedScanBytes()).toBe(0);
    }
    // And the findings are what they were (the walk read the bytes before they were cleared).
    expect(scanString(big, BUILTIN_DETECTORS).findings).toEqual(r.findings);
    expect(retainedScanBytes()).toBe(0);
  });
});

describe('chunks', () => {
  it('a secret at every offset around a chunk boundary is found once, with its exact span', () => {
    for (let shift = -40; shift <= 20; shift++) {
      const at = CHUNK_SIZE + shift;
      const text = `${'g'.repeat(at - 1)} ${LIVE} tail`;
      expect(scanText(text).map((f) => [f.detector, f.start, f.end])).toEqual([['secret.stripe-live-key', at, at + LIVE.length]]);
      // With a word character in front there is no word boundary, so no match, at the boundary as anywhere (the lead sees it).
      expect(scanText(`${'g'.repeat(at)}${LIVE} tail`)).toEqual([]);
    }
  });

  it('every fixture true positive placed across a chunk boundary is found as in one window', () => {
    for (const f of fixtures) {
      for (const tp of f.truePositives) {
        for (const back of [1, 7, Math.floor(tp.input.length / 2), tp.input.length - 1]) {
          const text = `${' '.repeat(CHUNK_SIZE - back)}${tp.input}\n`;
          expect(strip(scanText(text))).toEqual(strip(scanString(text, BUILTIN_DETECTORS, undefined, { chunkSize: SCAN_LIMIT }).findings));
        }
      }
    }
  });

  it('the overlap is at least the longest bounded catalog match', () => {
    const maxLen = (n: Re2Node): number => {
      switch (n.t) {
        case 'empty': case 'assert': return 0;
        case 'set': return 1;
        case 'seq': return n.items.reduce((a, x) => a + maxLen(x), 0);
        case 'alt': return Math.max(0, ...n.branches.map(maxLen));
        case 'group': return maxLen(n.body);
        case 'repeat': { const b = maxLen(n.body); return b === 0 ? 0 : n.max === Infinity ? Infinity : b * n.max; }
      }
    };
    const lengths = ruleFiles().flatMap((file) => file.rules.map((r) => [r.id, maxLen(parseRe2(r.regex).ast)] as const));
    expect(lengths.length).toBe(SECRET_RULES.length);
    const bounded = lengths.filter(([, n]) => n !== Infinity);
    expect(bounded.length).toBeGreaterThan(0);
    for (const [id, n] of bounded) expect({ id, fits: n + CHUNK_LEAD <= CHUNK_OVERLAP }).toEqual({ id, fits: true });
  });

  it('a match longer than the overlap that crosses a window end keeps its full extent', () => {
    // A Fly token is FlyV1 followed by comma-joined fm2_ macaroons, so its length has no bound.
    const macaroon = (i: number) => fake('fm2_', `Ab${i}Cd9Ef8Gh7Ij6Kl5Mn4Op3Qr2St1Uv0Wx`.repeat(20));
    const token = Array.from({ length: 12 }, (_, i) => macaroon(i)).join(',');
    expect(token.length).toBeGreaterThan(CHUNK_OVERLAP);
    const text = `${'h '.repeat((CHUNK_SIZE - 100) / 2)}Authorization: ${fake('Fly', 'V1')} ${token} end`;
    const found = scanText(text).filter((f) => f.detector === 'secret.fly-macaroon');
    expect(found).toHaveLength(1);
    expect(text.slice(found[0]!.start, found[0]!.end)).toBe(token);
  });

  it('chunked scanning gives the same findings as one window on the corpus, at any chunk size', () => {
    const big = CORPUS.join('\n');
    const whole = strip(scanString(big, BUILTIN_DETECTORS, undefined, { chunkSize: SCAN_LIMIT }).findings);
    expect(whole.length).toBeGreaterThan(20);
    expect(strip(scanText(big))).toEqual(whole);
    // Every corpus match is shorter than the overlap, so any chunk size gives the same answer.
    for (const chunkSize of [13, 97, 1_000, 4_096]) expect(strip(scanString(big, BUILTIN_DETECTORS, undefined, { chunkSize }).findings)).toEqual(whole);
    for (const s of CORPUS) expect(strip(scanString(s, BUILTIN_DETECTORS, undefined, { chunkSize: 13 }).findings)).toEqual(strip(scanText(s)));
  });
});

describe('the keyword prefilter', () => {
  it('gives the same result as a full run on the corpus', () => {
    for (const s of CORPUS) {
      expect(strip(scanString(s, BUILTIN_DETECTORS).findings)).toEqual(strip(scanString(s, BUILTIN_DETECTORS, undefined, { prefilter: false }).findings));
      expect(scanString(s, BUILTIN_DETECTORS).classes).toEqual(scanString(s, BUILTIN_DETECTORS, undefined, { prefilter: false }).classes);
    }
    const big = `${'i '.repeat(200_000)}${CORPUS.join(' ')}`;
    expect(strip(scanText(big))).toEqual(strip(scanString(big, BUILTIN_DETECTORS, undefined, { prefilter: false }).findings));
  });

  it('every fixture true positive contains one of its rule\'s keywords and is masked by the engine', () => {
    const byId = new Map(BUILTIN_DETECTORS.map((d) => [d.id, d]));
    for (const f of fixtures) {
      const d = byId.get(f.rule)!;
      for (const tp of f.truePositives) {
        expect(d.keywords!.some((k) => tp.input.toLowerCase().includes(k))).toBe(true);
        // Its own rule, or a higher-ranked one on the same span (a provider rule over a context rule), masks the secret.
        const s = tp.input.indexOf(tp.expect);
        const hit = scanText(tp.input).find((x) => x.cls === 'secret' && x.start < s + tp.expect.length && s < x.end);
        expect({ rule: f.rule, note: tp.note, masked: hit !== undefined }).toEqual({ rule: f.rule, note: tp.note, masked: true });
      }
    }
  });

  it('runs a rule only where its keyword appears, ASCII case-insensitively, including overlapping keywords', () => {
    const calls: string[] = [];
    const spy = (id: string, keywords: string[]): Detector => {
      const re = /x(?!)/g;
      return { id, cls: 'secret', re: new Proxy(re, { get: (t, p) => (p === 'exec' ? (s: string) => (calls.push(id), RegExp.prototype.exec.call(t, s)) : Reflect.get(t, p)) }) as RegExp, keywords };
    };
    const ds = [spy('a', ['--token']), spy('b', ['token']), spy('c', ['absent']), spy('d', [])];
    scanString('run --TOKEN=1', ds);
    expect(calls.sort()).toEqual(['a', 'b', 'd']);
  });

  it('only the chunks that hold a keyword run its rule', () => {
    const calls: number[] = [];
    const re = /zzz_[a-z]{3}/g;
    const d: Detector = { id: 'secret.zzz', cls: 'secret', keywords: ['zzz_'], re: new Proxy(re, { get: (t, p) => (p === 'exec' ? (s: string) => (calls.push(s.length), RegExp.prototype.exec.call(t, s)) : Reflect.get(t, p)) }) as RegExp };
    const text = `${'j'.repeat(CHUNK_SIZE * 4)}zzz_abc${'k'.repeat(CHUNK_SIZE)}`;
    const found = scanString(text, [d]).findings;
    // A secret detector with no metadata is classified as an unknown secret (high, live, no hosts).
    expect(found).toEqual([{ detector: 'secret.zzz', cls: 'secret', start: CHUNK_SIZE * 4, end: CHUNK_SIZE * 4 + 7, secret: UNKNOWN_SECRET }]);
    // The keyword sits at the start of chunk 4, inside chunk 3's overlap: two windows run, not five.
    expect(new Set(calls).size).toBeLessThanOrEqual(2);
  });

  it('with no keyword hits, keeps unkeyed findings and tokens from keyed detectors', () => {
    const ds: Detector[] = [
      { id: 'secret.keyed', cls: 'secret', re: /keyed_value/g, keywords: ['keyed_value'] },
      { id: 'secret.whole', cls: 'secret', re: /long +value/g },
      { id: 'pii.local', cls: 'pii', re: /local-value/g, maxLength: 11 },
    ];
    const fingerprint = 'c'.repeat(FINGERPRINT_HEX_LENGTH);
    const input = `long   value ${fingerprintToken('secret.keyed', fingerprint)} local-value`;
    const result = scanString(input, ds, undefined, { chunkSize: 13 });
    expect(result.findings.map((finding) => finding.detector)).toEqual(['secret.whole', 'secret.keyed', 'pii.local']);
    expect(result.findings[1]?.fingerprint).toBe(fingerprint);
    expect(result).toEqual(scanString(input, ds, undefined, { chunkSize: 13, prefilter: false }));
  });
});

describe('secrets first, then overlap suppression', () => {
  it('a Postgres URL is a secret, not PII', () => {
    expect(classifyArguments({ env: PG_URL })).toEqual(['secret']);
    const found = scanText(PG_URL);
    expect(found).toHaveLength(1);
    expect(found[0]).toMatchObject({ detector: 'secret.database-url-password', cls: 'secret' });
    expect(PG_URL.slice(found[0]!.start, found[0]!.end)).toBe(PG_PASSWORD);
    // Without the catalog the same text is PII: the password and host look like an email address.
    expect(classifyArguments({ env: PG_URL }, NON_SECRET_DETECTORS)).toEqual(['pii']);
  });

  it('digit runs inside a claimed secret are not phone or card numbers', () => {
    const token = fake('API_', 'TOKEN=', '4155550123', 'abcdefABCDEF', '4111111111111111');
    expect(classifyArguments({ t: token }, NON_SECRET_DETECTORS)).toEqual(['financial', 'pii']);
    expect(classifyArguments({ t: token })).toEqual(['secret']);
  });

  it('a provider rule wins over a context rule on the same span, so evidence names the provider', () => {
    const pat = fake('github_', 'pat_', '11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUV');
    const text = `GITHUB_TOKEN=${pat}`;
    const found = scanText(text);
    expect(found).toHaveLength(1);
    expect(found[0]!.detector).toBe('secret.github-fine-grained-pat');
    expect(CONTEXT_SECRET_RULE_IDS.has('secret.env-assignment')).toBe(true);
  });

  it('the winner\'s mask widens over the secret matches it beat, and its value span keeps the fingerprint exact', () => {
    const text = `curl -H "Authorization: Bearer ${LIVE}" https://api.example.com`;
    const found = scanText(text);
    expect(found).toHaveLength(1);
    const f = found[0]!;
    // secret.stripe-live-key wins (high confidence), but secret.bearer (medium) flagged "Bearer <key>": the mask covers both.
    expect(f.detector).toBe('secret.stripe-live-key');
    expect(text.slice(f.start, f.end)).toBe(`Bearer ${LIVE}`);
    expect(text.slice(f.valueStart!, f.valueEnd!)).toBe(LIVE);
    expect(redactText(text).text).toBe('curl -H "Authorization: [REDACTED:secret]" https://api.example.com');
    const masked = redactText(text, BUILTIN_DETECTORS, { mask: (x, value) => `<${x.detector}:${value.length}>` }).text;
    expect(masked).toBe(`curl -H "Authorization: <secret.stripe-live-key:${LIVE.length}>" https://api.example.com`);
    const replaced = replaceWithFingerprints(text, found, KEY);
    expect(replaced).toBe(`curl -H "Authorization: ${fingerprintToken('secret.stripe-live-key', fingerprintSecret(KEY, 'secret.stripe-live-key', LIVE))}" https://api.example.com`);
    // Two winners next to each other never share or swallow each other's value.
    const two = `${LIVE} ${PG_URL}`;
    const pair = scanText(two);
    expect(pair.map((x) => [x.detector, two.slice(x.valueStart ?? x.start, x.valueEnd ?? x.end)])).toEqual([['secret.stripe-live-key', LIVE], ['secret.database-url-password', PG_PASSWORD]]);
    for (let i = 1; i < pair.length; i++) expect(pair[i]!.start).toBeGreaterThanOrEqual(pair[i - 1]!.end);
  });

  it('overlapping non-secret matches keep the earliest and longest span but both classes count', () => {
    expect(scanText('NPI 1234567893').map((f) => f.detector)).toEqual(['phi.npi']);
    expect(classifyArguments({ note: 'NPI 1234567893' })).toEqual(['phi', 'pii']);
  });

  it('the built-in list orders provider secrets, then context secrets, then everything else', () => {
    const ids = BUILTIN_DETECTORS.map((d) => d.id);
    const firstContext = ids.findIndex((id) => CONTEXT_SECRET_RULE_IDS.has(id) || id === 'secret.bearer' || id === 'secret.assignment');
    const firstOther = BUILTIN_DETECTORS.findIndex((d) => d.cls !== 'secret');
    expect(BUILTIN_DETECTORS.slice(0, firstContext).every((d) => d.cls === 'secret' && !CONTEXT_SECRET_RULE_IDS.has(d.id))).toBe(true);
    expect(BUILTIN_DETECTORS.slice(firstContext, firstOther).every((d) => d.cls === 'secret')).toBe(true);
    expect(BUILTIN_DETECTORS.slice(firstOther).every((d) => d.cls !== 'secret')).toBe(true);
    // The catalog, the legacy secret detectors and the PII/financial/PHI detectors, each once.
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids.length).toBe(SECRET_CATALOG_DETECTORS.length + LEGACY_SECRET_DETECTORS.length + NON_SECRET_DETECTORS.length);
    expect(SECRET_CATALOG_DETECTORS.map((d) => d.id)).toEqual(SECRET_RULES.map((r) => r.id));
    for (const id of CONTEXT_SECRET_RULE_IDS) expect(ids).toContain(id);
    for (const d of [...LEGACY_SECRET_DETECTORS, ...SECRET_CATALOG_DETECTORS]) expect(d.keywords!.length).toBeGreaterThan(0);
  });
});

describe('fingerprints', () => {
  it('the portable HMAC-SHA-256 matches RFC 4231 and node:crypto', () => {
    const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
    const enc = (s: string) => new TextEncoder().encode(s);
    // RFC 4231 test case 2.
    expect(hex(portableHmacSha256(enc('Jefe'), enc('what do ya want for nothing?')))).toBe('5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843');
    // RFC 4231 test case 6: a key longer than the block.
    expect(hex(portableHmacSha256(new Uint8Array(131).fill(0xaa), enc('Test Using Larger Than Block-Size Key - Hash Key First')))).toBe('60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54');
    expect(hex(sha256(new Uint8Array(0)))).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    for (const len of [0, 1, 55, 56, 63, 64, 65, 200, 5_000]) {
      const msg = new Uint8Array(len).map((_, i) => (i * 31) & 255);
      expect(hex(portableHmacSha256(KEY, msg))).toBe(createHmac('sha256', KEY).update(msg).digest('hex'));
    }
  });

  it('is tenant-keyed, detector-scoped, 24 hex, and the same through WebCrypto', async () => {
    const fp = fingerprintSecret(KEY, 'secret.stripe-live-key', LIVE);
    expect(fp).toMatch(new RegExp(`^[0-9a-f]{${FINGERPRINT_HEX_LENGTH}}$`));
    expect(fingerprintSecret(KEY, 'secret.stripe-live-key', LIVE)).toBe(fp);
    expect(fingerprintSecret(new Uint8Array(32), 'secret.stripe-live-key', LIVE)).not.toBe(fp);
    expect(fingerprintSecret(KEY, 'secret.other', LIVE)).not.toBe(fp);
    expect(await fingerprintSecretAsync(KEY, 'secret.stripe-live-key', LIVE, webCryptoHmac(webcrypto.subtle as unknown as SubtleCrypto))).toBe(fp);
    expect(await fingerprintSecretAsync(KEY, 'secret.stripe-live-key', LIVE)).toBe(fp);
    // Any synchronous adapter can stand in, e.g. node:crypto on the server.
    const nodeHmac = (k: Uint8Array, m: Uint8Array) => new Uint8Array(createHmac('sha256', k).update(m).digest());
    expect(fingerprintSecret(KEY, 'secret.stripe-live-key', LIVE, nodeHmac)).toBe(fp);
  });

  it('replaceWithFingerprints swaps only secrets for tokens, and the tokens parse back to findings', () => {
    const text = `mail jane@example.com key ${LIVE} url ${PG_URL}`;
    const findings = scanText(text);
    const replaced = replaceWithFingerprints(text, findings, KEY);
    expect(replaced).not.toContain(LIVE);
    expect(replaced).not.toContain(PG_PASSWORD);
    expect(replaced).toContain('jane@example.com');
    const tokens = parseFingerprintTokens(replaced, new Set(BUILTIN_DETECTORS.filter((d) => d.cls === 'secret').map((d) => d.id)));
    expect(tokens.map((t) => [t.detector, t.fingerprint, t.known, t.confidence])).toEqual([
      ['secret.stripe-live-key', fingerprintSecret(KEY, 'secret.stripe-live-key', LIVE), true, null],
      ['secret.database-url-password', fingerprintSecret(KEY, 'secret.database-url-password', PG_PASSWORD), true, null],
    ]);
    for (const t of tokens) expect(replaced.slice(t.start, t.end)).toBe(fingerprintToken(t.detector, t.fingerprint));
    // The server treats each token as a secret finding, ahead of any detector; it fingerprints them again as themselves.
    const again = scanText(replaced);
    expect(again.filter((f) => f.cls === 'secret').map((f) => [f.detector, f.fingerprint])).toEqual(tokens.map((t) => [t.detector, t.fingerprint]));
    expect(replaceWithFingerprints(replaced, again, KEY)).toBe(replaced);
    expect(classifyArguments({ command: replaced })).toEqual(['pii', 'secret']);
  });

  it('a token naming an unknown detector is a high-confidence secret; malformed tokens are not tokens', () => {
    const unknown = fingerprintToken('secret.from-a-newer-hook', 'c'.repeat(FINGERPRINT_HEX_LENGTH));
    expect(parseFingerprintTokens(`x ${unknown} y`)).toEqual([{ detector: 'secret.from-a-newer-hook', fingerprint: 'c'.repeat(24), start: 2, end: 2 + unknown.length, known: false, confidence: 'high' }]);
    // the engine records it under a fixed id: the detector slot is the sender's text
    expect(scanText(`x ${unknown}`)).toEqual([{ detector: UNKNOWN_TOKEN_DETECTOR, cls: 'secret', start: 2, end: 2 + unknown.length, fingerprint: 'c'.repeat(24), secret: UNKNOWN_SECRET }]);
    expect(classifyArguments({ prompt: unknown }, [])).toEqual(['secret']);
    for (const bad of [fingerprintToken('Secret.Upper', 'c'.repeat(24)), fingerprintToken('secret.x', 'c'.repeat(23)), fingerprintToken('secret.x', 'C'.repeat(24)), '⟦secret:secret.x⟧', fingerprintToken('a:b', 'c'.repeat(24))]) {
      expect(parseFingerprintTokens(bad)).toEqual([]);
    }
  });
});

describe('cost', () => {
  it('scans 1 MiB of mixed text with every built-in detector in well under a second (2.7 gates the 5 ms target)', () => {
    const line = 'npm run build && git commit -m "fix: tidy" # see https://example.com/docs?id=42 for details\n';
    const text = `${line.repeat(Math.floor((SCAN_LIMIT - 200) / line.length))}${LIVE}`;
    scanText(text);
    const started = performance.now();
    const found = scanText(text);
    const ms = performance.now() - started;
    expect(found.map((f) => f.detector)).toEqual(['secret.stripe-live-key']);
    expect(ms).toBeLessThan(1_000);
  });
});
