/**
 * The keyword prefilter's literal scan (CI fix, 22 Oct 2026). It replaces the four-lane Aho-Corasick walk of the 2.7
 * bench work, which read every character with one dependent table read and cost 1.1 ms a megabyte on an M-series Mac
 * (2.6 ms on CI's ubuntu-latest runner): a third of the classifier bench (`scripts/bench-classify.ts`).
 *
 * The engine (`./engine.ts`) needs every occurrence, ASCII case-insensitively, of every detector keyword in a text: the
 * windows each keyed detector runs on, and where the keywords of an anchored detector start. This finds exactly those
 * occurrences, two characters a step:
 *
 *   - A keyword of five characters or more holds two grams of four characters, at offsets o and o + 1, so wherever it
 *     starts, one of the two starts at an even index. A four-character keyword is one gram at an even start; at an odd
 *     start, three of its characters and the character before or after them. A three-character keyword: itself and the
 *     character after it (even start), or the character before it and itself (odd start). The grams are folded (each
 *     byte `| 0x20`, which maps A-Z onto a-z and never maps a byte outside ASCII into it; it maps a few other
 *     characters together too, which only means more comparisons) and set in a bitset of 2^20 bits by a multiplicative
 *     hash. A free character is set as each of the 128 values a folded byte can take.
 *   - The scan reads the text as bytes (`encodeInto`: ASCII, or UTF-8 when the text holds characters outside ASCII and
 *     its UTF-8 fits the buffer), four at a time (`Int32Array`), and looks up the folded gram at each even index. Only
 *     where a bit is set does it look at the keywords whose grams hash there and compare each one where it would start.
 *     A set bit is necessary for an occurrence and the comparison decides it, so the occurrences reported are exactly
 *     the keyword occurrences (`test/secrets-engine-differential.test.ts` compares the windows with the plain automaton
 *     of `test/helpers/engine-reference.ts`, and `test/secrets-keyword-scan.test.ts` the occurrences with a naive search).
 *   - A keyword of one or two characters (`@`, `dx`) is found with `indexOf` (native) on its rarer character, in each
 *     case, and compared around it.
 *   - A keyword is ASCII, so in UTF-8 it is the same bytes and an occurrence is found at its byte offset. The scan notes
 *     each four-byte step that holds a byte outside ASCII; the lead bytes there give each occurrence's code-unit index
 *     (a sequence of two or three bytes is one code unit, of four, two).
 *   - A short text, or one whose UTF-8 does not fit, is read as code units (`charCodeAt`, each one outside ASCII as
 *     0x80), with the same grams.
 *
 * Which grams a keyword uses only changes how often the comparison runs, never what is found: they are chosen to be
 * rare in source text (`COMMON_BIGRAMS`). On the bench's representative megabyte the comparison runs at about 8,000 of
 * the 500,000 even indices.
 *
 * The byte buffer is zeroed after every scan, as the automaton's was (review fix of 17 Oct 2026): the engine keeps no
 * part of a scanned text past the scan (`retainedScanBytes`).
 *
 * Imports only generated keyword metadata: part of the hook's cedar-free graph (`@swayantra/policy/classify`).
 */
import { KEYWORD_SCANNERS, type PackedKeywordScanner } from './keyword-scanners.generated';

/** Bits of the gram hash: a bitset of 2^20 bits (128 KiB). About 9,000 grams are set for the built-in keywords. */
const BITS = 20;
const SHIFT = 32 - BITS;
/** 0x9e3779b1 (Knuth's multiplicative constant) as an int32. */
const MUL = -1640531535;
const FOLD4 = 0x20202020;
/** Byte steps that hold a byte outside ASCII, in a UTF-8 scan. */
const HIGH4 = 0x80808080 | 0;
/** Gram hash buckets for the comparison step: the hash's top 12 bits. */
const BUCKET_SHIFT = BITS - 12;
/** Texts shorter than this are read as code units: `encodeInto` costs more than the walk saves. */
const BYTES_MIN = 256;

/**
 * Folded bigrams, the most frequent first, measured over this repository's tracked sources (TypeScript, JSON, Markdown,
 * YAML, shell and SQL; 49 million bigrams, 22 Oct 2026): the gram choice avoids them. Only a performance hint.
 */
const COMMON_BIGRAMS =
  "  \n , onrein: e sterteen t at nts thanescoat chedese sor;\ntiedit rrod  irilendn alecns 'totrngetpe pid }iove = onactas {lime-- e);ne ( feaex narisunr tagetsprra= ) illlouaccemachur `la wno',aipa dom{ apusfipout,\ncasiowncsolo).ket(otaghaodssy  bhos.ol \"elad.ta rsic mruwadiamok{\nrtemclooplevbeppulim l *fouetuxpopl crovie})t.* ))` scs:wi h uh she(vaefckayepf ifda()nu. mp('ls> ')rymie:";
/** Characters, the most frequent first (same measurement): a short keyword is found by its rarer character. */
const COMMON_CHARS = " etnsaoricdlpu\n.hm,')(gf:-wbyv;`k/=}{x\"*_0>]1[qj|?2<$43&65\\!z#978@+~";

let bigramWeight: Map<number, number> | null = null;
/** How common the folded bigram (a, b) is: 0 when it is not among `COMMON_BIGRAMS`, else higher the more common. */
function weightOf(a: number, b: number): number {
  if (!bigramWeight) {
    bigramWeight = new Map();
    const count = COMMON_BIGRAMS.length >> 1;
    for (let r = 0; r < count; r++) {
      const key = (fold(COMMON_BIGRAMS.charCodeAt(2 * r)) << 8) | fold(COMMON_BIGRAMS.charCodeAt(2 * r + 1));
      if (!bigramWeight.has(key)) bigramWeight.set(key, count - r);
    }
  }
  return bigramWeight.get((fold(a) << 8) | fold(b)) ?? 0;
}

/** How rare a character is: higher is rarer (a character not in `COMMON_CHARS` is rarest). */
function rarity(c: number): number {
  const at = COMMON_CHARS.indexOf(String.fromCharCode(fold(c)));
  return at === -1 ? COMMON_CHARS.length : at;
}

const fold = (c: number): number => (c >= 65 && c <= 90 ? c + 32 : c);
const hashOf = (gram: number): number => Math.imul(gram | FOLD4, MUL) >>> SHIFT;

/** The 128 values a byte takes once folded (`| 0x20`): what a free character of a gram is set as. */
const FOLDED_BYTES: Int32Array = (() => {
  const out = new Int32Array(128);
  let w = 0;
  for (let b = 0; b < 256; b++) if ((b & 0x20) !== 0) out[w++] = b;
  return out;
})();

/** A built scanner for one keyword list (lower-case ASCII, non-empty, distinct), numbered as the list is. */
export interface KeywordScanner {
  readonly count: number;
  /** Keyword `k`'s characters are chars[start[k], start[k + 1]). */
  readonly chars: Uint8Array;
  readonly start: Int32Array;
  /** The gram bitset (`BITS` bits). */
  readonly bits: Int32Array;
  /**
   * The comparisons, grouped by the gram hash's top 12 bits (`buckets[b]` is where bucket b starts): hash `keys[x]` asks
   * for keyword `items[x] >> 6` at offset `(items[x] & 63) - 1` from the gram.
   */
  readonly keys: Int32Array;
  readonly items: Int32Array;
  readonly buckets: Int32Array;
  /** Keywords of one or two characters, found with `indexOf`: keyword, the index of the character searched, and that character in each case (as a string and as a code). */
  readonly short: ReadonlyArray<{ k: number; at: number; search: readonly string[]; codes: readonly number[] }>;
}

/**
 * Build the scanner for `keywords`: each non-empty lower-case ASCII, each reported under its own index. Typed arrays and
 * one counting pass, no sort. Custom lists use this builder; the two common catalogs load generated tables below,
 * avoiding these temporary allocations and gram construction on every cold hook process.
 */
export function buildKeywordScanner(keywords: readonly string[]): KeywordScanner {
  const K = keywords.length;
  const start = new Int32Array(K + 1);
  let total = 0;
  for (let k = 0; k < K; k++) {
    start[k] = total;
    total += keywords[k]!.length;
  }
  start[K] = total;
  const chars = new Uint8Array(total);
  for (let k = 0; k < K; k++) for (let j = 0; j < keywords[k]!.length; j++) chars[start[k]! + j] = keywords[k]!.charCodeAt(j);
  // The grams, five numbers each: four character codes (-1 for the one free character a gram may have) and the item.
  const grams: number[] = [];
  const gram = (g0: number, g1: number, g2: number, g3: number, k: number, off: number) => grams.push(g0, g1, g2, g3, (k << 6) | (off + 1));
  const short: Array<{ k: number; at: number; search: string[]; codes: number[] }> = [];
  // How common a gram's bigrams are (free characters count as rare): the gram choice prefers the lowest.
  const score = (c0: number, c1: number, c2: number, c3: number) => weightOf(c0, c1) + weightOf(c1, c2) + (c3 < 0 ? 0 : weightOf(c2, c3));
  for (let k = 0; k < K; k++) {
    const base = start[k]!;
    const m = start[k + 1]! - base;
    const c = (j: number) => chars[base + j]!;
    if (m <= 2) {
      const at = m === 2 && rarity(c(1)) > rarity(c(0)) ? 1 : 0;
      const ch = String.fromCharCode(c(at));
      const upper = ch.toUpperCase();
      const search = upper !== ch && upper.length === 1 ? [ch, upper] : [ch];
      short.push({ k, at, search, codes: search.map((s) => s.charCodeAt(0)) });
    } else if (m === 3) {
      gram(c(0), c(1), c(2), -1, k, 0);
      gram(-1, c(0), c(1), c(2), k, -1);
    } else if (m === 4) {
      gram(c(0), c(1), c(2), c(3), k, 0);
      if (score(c(0), c(1), c(2), -1) <= score(c(1), c(2), c(3), -1)) gram(-1, c(0), c(1), c(2), k, -1);
      else gram(c(1), c(2), c(3), -1, k, 1);
    } else {
      // Offsets o and o + 1 (o + 1 below 63, the item's offset field), the pair whose grams are least common.
      let best = 0;
      let bestScore = Infinity;
      for (let o = 0; o + 5 <= m && o < 62; o++) {
        const s = score(c(o), c(o + 1), c(o + 2), c(o + 3)) + score(c(o + 1), c(o + 2), c(o + 3), c(o + 4));
        if (s < bestScore) {
          bestScore = s;
          best = o;
        }
      }
      gram(c(best), c(best + 1), c(best + 2), c(best + 3), k, best);
      gram(c(best + 1), c(best + 2), c(best + 3), c(best + 4), k, best + 1);
    }
  }
  // Every hash a gram sets: one, or 128 for a gram with a free character.
  let E = 0;
  for (let g = 0; g < grams.length; g += 5) E += grams[g]! < 0 || grams[g + 3]! < 0 ? 128 : 1;
  const hs = new Int32Array(E);
  const its = new Int32Array(E);
  let e = 0;
  for (let g = 0; g < grams.length; g += 5) {
    const g0 = grams[g]!;
    const g3 = grams[g + 3]!;
    const mid = ((grams[g + 1]! | 0x20) << 8) | ((grams[g + 2]! | 0x20) << 16);
    const item = grams[g + 4]!;
    if (g0 < 0) for (let v = 0; v < 128; v++) {
      hs[e] = hashOf(FOLDED_BYTES[v]! | mid | ((g3 | 0x20) << 24));
      its[e++] = item;
    }
    else if (g3 < 0) for (let v = 0; v < 128; v++) {
      hs[e] = hashOf((g0 | 0x20) | mid | (FOLDED_BYTES[v]! << 24));
      its[e++] = item;
    }
    else {
      hs[e] = hashOf((g0 | 0x20) | mid | ((g3 | 0x20) << 24));
      its[e++] = item;
    }
  }
  const bits = new Int32Array(1 << (BITS - 5));
  for (let x = 0; x < E; x++) bits[hs[x]! >>> 5] = bits[hs[x]! >>> 5]! | (1 << (hs[x]! & 31));
  // Group by bucket (one counting pass), dropping a (hash, item) pair already in its bucket.
  const NB = 1 << (BITS - BUCKET_SHIFT);
  const at = new Int32Array(NB + 1);
  for (let x = 0; x < E; x++) at[(hs[x]! >>> BUCKET_SHIFT) + 1] += 1;
  for (let b = 0; b < NB; b++) at[b + 1] = at[b + 1]! + at[b]!;
  const keys = new Int32Array(E);
  const items = new Int32Array(E);
  const fill = at.slice(0, NB);
  for (let x = 0; x < E; x++) {
    const b = hs[x]! >>> BUCKET_SHIFT;
    let dup = false;
    for (let y = at[b]!; y < fill[b]!; y++) if (keys[y] === hs[x] && items[y] === its[x]) dup = true;
    if (dup) continue;
    keys[fill[b]!] = hs[x]!;
    items[fill[b]!] = its[x]!;
    fill[b] = fill[b]! + 1;
  }
  // Close the gaps the repeats left.
  const buckets = new Int32Array(NB + 1);
  let w = 0;
  for (let b = 0; b < NB; b++) {
    buckets[b] = w;
    for (let y = at[b]!; y < fill[b]!; y++) {
      keys[w] = keys[y]!;
      items[w] = items[y]!;
      w += 1;
    }
  }
  buckets[NB] = w;
  return { count: K, chars, start, bits, keys: keys.subarray(0, w), items: items.subarray(0, w), buckets, short };
}

const packedCache = new Map<PackedKeywordScanner, KeywordScanner>();
/** Portable fallback for browsers and Node versions without Uint8Array.fromBase64. Contains only public keyword metadata. */
export const portableKeywordBytes = (value: string): Uint8Array => Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
/** Decode generated immutable tables; the corpus/fuzz tests compare these with the builder byte for byte. */
export function unpackKeywordScanner(packed: PackedKeywordScanner, decode?: (value: string) => Uint8Array): KeywordScanner {
  const native = (Uint8Array as unknown as { fromBase64?: (s: string) => Uint8Array }).fromBase64;
  const read = decode ?? (native ? (s: string) => native.call(Uint8Array, s) : portableKeywordBytes);
  const arrays = packed.arrays.map(read);
  const ints = (i: number) => new Int32Array(arrays[i]!.buffer, arrays[i]!.byteOffset, arrays[i]!.byteLength / 4);
  return { count: packed.words.length, chars: Uint8Array.from(packed.chars), start: ints(0), bits: ints(1), keys: ints(2), items: ints(3), buckets: ints(4), short: packed.short };
}
/** Common catalogs reuse build-time tables; every other ordered keyword list retains the exact generic builder. */
export function keywordScanner(keywords: readonly string[]): KeywordScanner {
  if (LITTLE_ENDIAN) {
    const packed = KEYWORD_SCANNERS.find((p) => p.words.length === keywords.length && p.words.every((word, i) => word === keywords[i]));
    if (packed) {
      let scanner = packedCache.get(packed);
      if (!scanner) { scanner = unpackKeywordScanner(packed); packedCache.set(packed, scanner); }
      return scanner;
    }
  }
  return buildKeywordScanner(keywords);
}

/** The occurrences one scan found: keyword `kw[x]` starts at code unit `at[x]`, for x below `count`, in no particular order. */
export interface KeywordHits {
  kw: Int32Array;
  at: Int32Array;
  count: number;
}

// The reusable state of a scan (the engine scans one text at a time): the byte buffer and its four-byte view, the
// occurrences, and the steps holding a byte outside ASCII. Only the byte buffer ever holds text, and it is zeroed after
// every scan.
let encoder: TextEncoder | null = null;
let bytes: Uint8Array | null = null;
let quads: Int32Array | null = null;
let hitKw = new Int32Array(1_024);
let hitAt = new Int32Array(1_024);
let hitCount = 0;
let wide = new Int32Array(256);
let wideCount = 0;
let leadsPool = new Int32Array(1_025);
let extraPool = new Int32Array(1_025);

function push(k: number, at: number): void {
  if (hitCount === hitKw.length) {
    const kw = new Int32Array(hitCount * 2);
    kw.set(hitKw);
    hitKw = kw;
    const a = new Int32Array(hitCount * 2);
    a.set(hitAt);
    hitAt = a;
  }
  hitKw[hitCount] = k;
  hitAt[hitCount] = at;
  hitCount += 1;
}

/**
 * Every occurrence of every keyword of `sc` in `text`, ASCII case-insensitively, as keyword index and start (code
 * units). The arrays are reused by the next scan.
 */
export function scanKeywords(sc: KeywordScanner, text: string): KeywordHits {
  hitCount = 0;
  const n = text.length;
  if (n >= BYTES_MIN && LITTLE_ENDIAN) {
    // Room for the UTF-8 of a text with up to n/16 code units outside ASCII (three bytes each), and eight zero bytes
    // past the end, which the last step reads.
    const room = n + (n >> 3);
    if (!bytes || bytes.length < room + 8) {
      bytes = new Uint8Array((room + 8 + 3) & ~3);
      quads = new Int32Array(bytes.buffer, 0, bytes.length >> 2);
    }
    encoder ??= new TextEncoder();
    const r = encoder.encodeInto(text, bytes.subarray(0, bytes.length - 8));
    try {
      if (r.read === n) {
        const utf8 = r.written !== n;
        wideCount = 0;
        walkBytes(sc, r.written, utf8 ? HIGH4 : 0);
        shortBytes(sc, r.written);
        if (utf8) toCodeUnits();
      }
    } finally {
      bytes.fill(0, 0, r.written);
    }
    // Every character read: the scan is done. Else its UTF-8 did not fit; read the code units.
    if (r.read === n) return { kw: hitKw, at: hitAt, count: hitCount };
  }
  walkText(sc, text);
  shortKeywords(sc, text);
  return { kw: hitKw, at: hitAt, count: hitCount };
}

const LITTLE_ENDIAN = new Uint8Array(Int32Array.of(1).buffer)[0] === 1;

/** The scan over `n` bytes of `bytes`; `high` is `HIGH4` for UTF-8 (steps holding a byte outside ASCII are noted), else 0. */
function walkBytes(sc: KeywordScanner, n: number, high: number): void {
  const q32 = quads!;
  const bits = sc.bits;
  const steps = (n + 3) >> 2;
  let a = q32[0]!;
  for (let q = 0; q < steps; q++) {
    const b = q32[q + 1]!;
    const h0 = Math.imul(a | FOLD4, MUL) >>> SHIFT;
    const h1 = Math.imul((a >>> 16) | (b << 16) | FOLD4, MUL) >>> SHIFT;
    if ((((bits[h0 >>> 5]! >>> h0) | (bits[h1 >>> 5]! >>> h1)) & 1) !== 0 || (a & high) !== 0) step(sc, q, a, h0, h1, n, high);
    a = b;
  }
}

/** One step of `walkBytes` with a gram bit set or a byte outside ASCII. */
function step(sc: KeywordScanner, q: number, a: number, h0: number, h1: number, n: number, high: number): void {
  if ((a & high) !== 0) {
    if (wideCount === wide.length) {
      const w = new Int32Array(wideCount * 2);
      w.set(wide);
      wide = w;
    }
    wide[wideCount++] = q;
  }
  const bits = sc.bits;
  if (((bits[h0 >>> 5]! >>> h0) & 1) !== 0) compareBytes(sc, q << 2, h0, n);
  if (((bits[h1 >>> 5]! >>> h1) & 1) !== 0) compareBytes(sc, (q << 2) + 2, h1, n);
}

/** Compare, in `bytes`, each keyword whose gram hashes to `h` at index `i`, where it would start. */
function compareBytes(sc: KeywordScanner, i: number, h: number, n: number): void {
  const buf = bytes!;
  const { keys, items, chars, start } = sc;
  for (let x = sc.buckets[h >>> BUCKET_SHIFT]!, end = sc.buckets[(h >>> BUCKET_SHIFT) + 1]!; x < end; x++) {
    if (keys[x] !== h) continue;
    const it = items[x]!;
    const k = it >> 6;
    const s = i - ((it & 63) - 1);
    const c0 = start[k]!;
    const m = start[k + 1]! - c0;
    if (s < 0 || s + m > n) continue;
    let j = 0;
    while (j < m) {
      const c = buf[s + j]!;
      if ((c >= 65 && c <= 90 ? c + 32 : c) !== chars[c0 + j]) break;
      j += 1;
    }
    if (j === m) push(k, s);
  }
}

/**
 * The occurrences of a UTF-8 scan, from byte offsets to code-unit indices: each lead byte (0xC0 and up) in a noted step
 * starts a sequence that takes one byte more than its code units (two bytes) or two more (three or four bytes).
 */
function toCodeUnits(): void {
  const buf = bytes!;
  // Each lead's byte offset, and the bytes the sequences before it took more than their code units (extra[0] = 0).
  if (leadsPool.length < wideCount * 4 + 1) {
    leadsPool = new Int32Array(wideCount * 8 + 1);
    extraPool = new Int32Array(wideCount * 8 + 1);
  }
  const leads = leadsPool;
  const extra = extraPool;
  extra[0] = 0;
  let L = 0;
  for (let w = 0; w < wideCount; w++) {
    const base = wide[w]! << 2;
    for (let t = 0; t < 4; t++) {
      const c = buf[base + t]!;
      if (c < 0xc0) continue;
      leads[L] = base + t;
      extra[L + 1] = extra[L]! + (c >= 0xe0 ? 2 : 1);
      L += 1;
    }
  }
  // The occurrences come nearly in order (the walk's, then each short keyword's), so the count of leads before each
  // one is found by moving from the last one's.
  let lo = 0;
  for (let x = 0; x < hitCount; x++) {
    const b = hitAt[x]!;
    while (lo < L && leads[lo]! < b) lo += 1;
    while (lo > 0 && leads[lo - 1]! >= b) lo -= 1;
    hitAt[x] = b - extra[lo]!;
  }
}

/** The scan over the code units of `text` (each one outside ASCII read as 0x80), for a short text or one whose UTF-8 did not fit. */
function walkText(sc: KeywordScanner, text: string): void {
  const n = text.length;
  const bits = sc.bits;
  const unit = (i: number): number => {
    if (i >= n) return 0;
    const c = text.charCodeAt(i);
    return c > 127 ? 0x80 : c;
  };
  let c0 = unit(0);
  let c1 = unit(1);
  for (let i = 0; i < n; i += 2) {
    const c2 = unit(i + 2);
    const c3 = unit(i + 3);
    const h = Math.imul(c0 | (c1 << 8) | (c2 << 16) | (c3 << 24) | FOLD4, MUL) >>> SHIFT;
    if (((bits[h >>> 5]! >>> h) & 1) !== 0) compareText(sc, text, i, h);
    c0 = c2;
    c1 = c3;
  }
}

/** `compareBytes` over the code units of `text`. */
function compareText(sc: KeywordScanner, text: string, i: number, h: number): void {
  const n = text.length;
  const { keys, items, chars, start } = sc;
  for (let x = sc.buckets[h >>> BUCKET_SHIFT]!, end = sc.buckets[(h >>> BUCKET_SHIFT) + 1]!; x < end; x++) {
    if (keys[x] !== h) continue;
    const it = items[x]!;
    const k = it >> 6;
    const s = i - ((it & 63) - 1);
    const c0 = start[k]!;
    const m = start[k + 1]! - c0;
    if (s < 0 || s + m > n) continue;
    if (sameAt(text, s, chars, c0, m)) push(k, s);
  }
}

/** True when text[s, s + m) is chars[c0, c0 + m) ASCII case-insensitively (`chars` is lower case). */
function sameAt(text: string, s: number, chars: Uint8Array, c0: number, m: number): boolean {
  for (let j = 0; j < m; j++) {
    const c = text.charCodeAt(s + j);
    if ((c >= 65 && c <= 90 ? c + 32 : c) !== chars[c0 + j]) return false;
  }
  return true;
}

/** `shortKeywords` over the first `n` bytes of `bytes` (byte offsets, which `toCodeUnits` then maps). */
function shortBytes(sc: KeywordScanner, n: number): void {
  const buf = bytes!;
  const { chars, start } = sc;
  for (const { k, at, codes } of sc.short) {
    const c0 = start[k]!;
    const m = start[k + 1]! - c0;
    for (const code of codes) {
      // Past `n` the buffer is zero, and no keyword character is.
      for (let p = buf.indexOf(code); p !== -1 && p < n; p = buf.indexOf(code, p + 1)) {
        const s = p - at;
        if (s < 0 || s + m > n) continue;
        let j = 0;
        while (j < m) {
          const c = buf[s + j]!;
          if ((c >= 65 && c <= 90 ? c + 32 : c) !== chars[c0 + j]) break;
          j += 1;
        }
        if (j === m) push(k, s);
      }
    }
  }
}

/** The keywords of one or two characters: each case of the searched character with `indexOf`, then the keyword around it. */
function shortKeywords(sc: KeywordScanner, text: string): void {
  const n = text.length;
  for (const { k, at, search } of sc.short) {
    const c0 = sc.start[k]!;
    const m = sc.start[k + 1]! - c0;
    for (const ch of search) {
      for (let p = text.indexOf(ch); p !== -1; p = text.indexOf(ch, p + 1)) {
        const s = p - at;
        if (s >= 0 && s + m <= n && sameAt(text, s, sc.chars, c0, m)) push(k, s);
      }
    }
  }
}

/**
 * Diagnostics and tests only: how many bytes of the reusable buffer are not zero. Always 0 between scans; it reports a
 * count, never the bytes.
 */
export function retainedScanBytes(): number {
  if (!bytes) return 0;
  let k = 0;
  for (let i = 0; i < bytes.length; i++) if (bytes[i] !== 0) k += 1;
  return k;
}
