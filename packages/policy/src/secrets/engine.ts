/**
 * The detector engine ("Engine").
 *
 *   - A keyword prefilter runs as one literal scan over every detector's
 *     keywords, ASCII case-folded, so only the detectors whose keywords appear
 *     run, and only on the chunks where they appear. A detector without
 *     keywords always runs. The scan (`./keyword-scan.ts`; CI fix of 22 Oct
 *     2026, it replaced the four-lane Aho-Corasick walk of the 2.7 bench work:
 *     budget, the full set on 1 MB under 5 ms p99 in Bun, and the hook's local
 *     scan under 10 ms p99) looks up a hashed four-character gram at every
 *     other index of the text's bytes and compares a keyword only where its
 *     gram's bit is set; it reports every occurrence, as the automaton did.
 *     A detector also skips a range that lacks a character every one of its
 *     matches contains (`requiredChars`, `./required-chars.ts`: `@` for the
 *     URL userinfo rules); a keyed detector whose pattern reads as an anchor
 *     (`anchorOf`: a bounded lead, at most one repeated atom, then a part
 *     every match of which starts with a keyword) is tried, sticky, only where
 *     a match can start given where its keywords start (`runAnchored`, Track
 *     A; it replaced the PHI terms' keyword-led run), with the readings of the
 *     built-in patterns computed by the build (`./regex-readings.generated`);
 *     and a regex two non-secret detectors share (the phone and card digit
 *     runs) runs once per scan. None of it changes a finding:
 *     `test/secrets-engine-differential.test.ts` runs the engine as it was
 *     before (`test/helpers/engine-reference.ts`) side by side with this one.
 *   - Secrets first: every `secret`-class detector (and every
 *     `⟦secret:<detector>:<fingerprint>⟧` token the hook left) runs before the
 *     PII, financial, PHI and tenant detectors, and a later match that
 *     overlaps a claimed secret span is dropped, so a database URL or a hex
 *     token is a secret and not PII.
 *   - Overlapping spans are suppressed: among secrets the higher confidence
 *     wins (high, then medium, then low, then a secret detector with no
 *     confidence), then the earlier detector in the list (the catalog orders
 *     provider rules before context rules), then the earlier start, then the
 *     longer span, and the winner's mask
 *     widens over the secret matches it beat, so nothing a secret detector
 *     flagged stays visible. A secret glued inside a winner (it starts after
 *     the winner's start) whose class is stricter (elevated, then live, then
 *     sandbox, then public) takes the finding over, so a live token glued to
 *     a public key is never classed public. Among the rest the earlier start
 *     wins, then the longer span. Classes follow the spans, except that two
 *     overlapping non-secret matches both count (an NPI is PHI and
 *     phone-shaped), as classification always did.
 *   - Strings are scanned in full, in overlapping chunks. Each chunk owns
 *     `CHUNK_SIZE` characters and is scanned with `CHUNK_LEAD` characters
 *     before it (so `\b` and `^` see the real preceding character) and
 *     `CHUNK_OVERLAP` after it. A detector whose longest match fits in the
 *     overlap (a catalog rule's `maxLength`, a detector's own `maxLength`)
 *     runs per chunk, and a match is kept only by the chunk where it starts;
 *     every other detector (an unbounded or unknown length) runs once over
 *     the whole scanned text, so a long token crossing a window is never cut.
 *   - A secret detector reports at most `MATCH_LIMIT` matches per string;
 *     one that reaches it stops and the scan carries `limitExceeded`.
 *   - One scan has a budget of `SCAN_LIMIT` characters: one string, or every
 *     string (keys included) of one value together. Every string still gets
 *     at least `LEAF_FLOOR` characters scanned once the budget is spent, so
 *     padding one field never hides a secret in another. Past the budget or
 *     below `MAX_SCAN_DEPTH` the result carries `limitExceeded`;
 *     `exceedsScanLimits` reports the same condition without running a rule.
 *
 *   - Every secret finding carries what it is: its detector's
 *     confidence, class and provider host set, refined by the context around
 *     it (`classifySecretFinding` in `./classes`). A built-in secret
 *     detector's match that is a placeholder in the key body's position is not
 *     a finding (`isPlaceholder` in `./placeholders`).
 *
 * Imports only `./rule`, `./fingerprint`, `./classes`, `./placeholders`,
 * `./keyword-scan` (and its generated public lookup tables), `./required-chars` and
 * `./regex-readings.generated` (data, and a type from the reader): the hook compiles this in with no
 * cedar-wasm (`@swayantra/policy/classify`).
 */
import { acceptedSpan, type SecretRule } from './rule';
import { classifySecretFinding, CONFIDENCE_RANK, type SecretClass, type SecretClassification, type SecretMeta } from './classes';
import { FINGERPRINT_TOKEN_PREFIX, parseFingerprintTokens, UNKNOWN_TOKEN_DETECTOR } from './fingerprint';
import { keywordScanner, scanKeywords, type KeywordScanner } from './keyword-scan';
export { retainedScanBytes } from './keyword-scan';
import { isPlaceholder } from './placeholders';
import { REGEX_READINGS } from './regex-readings.generated';
import { anchorOf, asciiTableOfHex, atomAsciiTable, requiredChars, type Anchor, type RegexReading } from './required-chars';

/** One detector: a built-in or tenant regex, or a catalog rule. */
export interface Detector {
  /** Stable id, e.g. `pii.email`, `secret.github-fine-grained-pat` or a tenant class slug. */
  id: string;
  /** The data class a match carries. */
  cls: string;
  /** Global regex; `lastIndex` is reset before every scan. */
  re: RegExp;
  /** Optional filter on the matched text (digit runs use it to tell phones from cards). */
  accept?: (match: string) => boolean;
  /**
   * Lowercase ASCII literals, one of which every match contains: the detector
   * runs on a chunk only when one appears in it. Absent or empty: always runs.
   */
  keywords?: readonly string[];
  /** Set for a catalog rule: its secret group, entropy, allow list, stopwords and validator decide the finding. */
  rule?: SecretRule;
  /**
   * Confidence, class and provider host set, for a built-in secret
   * detector (a catalog rule's come from the rule). A `secret` detector
   * without it (a tenant class) ranks after every one with it, and its
   * findings are `UNKNOWN_SECRET`; it also skips the placeholder check, which
   * needs a known key shape.
   */
  secret?: SecretMeta;
  /**
   * The longest match the regex can produce, when it is bounded. A detector whose longest match
   * fits in the chunk overlap runs per chunk; one without it (unbounded, or unknown, as for a
   * tenant regex) runs once over the whole scanned text. A catalog rule's comes from the rule.
   */
  maxLength?: number;
}

/**
 * One finding. `start`/`end` are the span that is masked: a catalog rule's
 * secret group, else the whole match, widened over any overlapping secret
 * match that lost to it (see `select`).
 */
export interface TextFinding {
  detector: string;
  cls: string;
  start: number;
  end: number;
  /** Set when the finding is a `⟦secret:…⟧` token: the fingerprint it carries. */
  fingerprint?: string;
  /** Set when the mask is wider than the detected value: the value's span, which a fingerprint covers. */
  valueStart?: number;
  valueEnd?: number;
  /** Set on every `secret` finding: confidence, class, provider hosts and any sub-class, after the context refinements. */
  secret?: SecretClassification;
}

/** The detected value of a finding (what a fingerprint covers): its value span, else its span. */
export function findingValue(text: string, f: Pick<TextFinding, 'start' | 'end' | 'valueStart' | 'valueEnd'>): string {
  return text.slice(f.valueStart ?? f.start, f.valueEnd ?? f.end);
}

/** Characters (UTF-16 code units; bytes for ASCII) one scan covers: 1 MiB. */
export const SCAN_LIMIT = 1_048_576;
/** Nesting depth below which values are not scanned (the top-level value is depth 0). */
export const MAX_SCAN_DEPTH = 6;
/** Characters each chunk owns. */
export const CHUNK_SIZE = 65_536;
/** Characters scanned past a chunk's end. Longer than any bounded catalog match (about 2,300 characters). */
export const CHUNK_OVERLAP = 4_096;
/** Characters scanned before a chunk's start, so a boundary or anchor sees the real preceding character. */
export const CHUNK_LEAD = 16;
/**
 * Characters of every string that are scanned even after the scan budget is spent: 64 KiB, more
 * than the 20 KB per string scanned before this feature. The budget still reports `limitExceeded`.
 */
export const LEAF_FLOOR = 65_536;
/**
 * Matches one secret detector may report in one string scan. A rule that reaches it stops there and
 * the scan carries `limitExceeded`, so keyword-dense input (`_password=` repeated over 1 MiB) cannot
 * buy unbounded work per call. `findSecrets` in `./rule` stops at 1,000.
 */
export const MATCH_LIMIT = 10_000;

/** Engine knobs; the defaults are the production values. Tests use them to prove the prefilter and the chunking change nothing. */
export interface EngineOptions {
  /** false runs every detector on every chunk. */
  prefilter?: boolean;
  chunkSize?: number;
  overlap?: number;
}

/**
 * What is left of one scan's character allowance. `limitExceeded` is set once the strings charged
 * to it hold more than its limit together (each string is charged in full), or a value sat below
 * the depth limit; a string past the budget still gets `LEAF_FLOOR` characters scanned.
 */
export interface ScanBudget {
  remaining: number;
  limitExceeded: boolean;
}

export const newScanBudget = (limit: number = SCAN_LIMIT): ScanBudget => ({ remaining: limit, limitExceeded: false });

export interface StringScan {
  findings: TextFinding[];
  /** Sorted classes found (see `select`: overlapping non-secret matches all count). */
  classes: string[];
  /** How many leading characters were scanned (the rest was past the limit and `LEAF_FLOOR`). */
  scanned: number;
  /** The scan budget was exceeded by this string (or before it): see `ScanBudget`. `scanned < text.length` says whether this string was cut. */
  limitExceeded: boolean;
}

// ---------------------------------------------------------------------------
// The keyword prefilter: every keyword occurrence (`./keyword-scan.ts`)
// ---------------------------------------------------------------------------

const isAscii = (s: string) => /^[\x00-\x7f]+$/.test(s);

interface Plan {
  detectors: readonly Detector[];
  /** Detector indices in the order they run: secrets first, then the rest. */
  secretOrder: number[];
  otherOrder: number[];
  /** The same orders restricted to detectors with no usable keyword prefilter. */
  unkeyedSecretOrder: number[];
  unkeyedOtherOrder: number[];
  /** True for a detector the prefilter gates. */
  keyed: boolean[];
  /** The literal scan over every keyed detector's keywords (lower-cased, numbered in first-listed order); null when there are none. */
  scanner: KeywordScanner | null;
  /** Per keyword: its length, and the detectors that list it. */
  kwLength: Int32Array;
  owners: number[][];
  /** Each keyword's number (lower-cased keyword to index). */
  kwIndex: Map<string, number>;
  /** Ids of the secret-class detectors, so a token can be called known. */
  knownSecrets: Set<string>;
  /** Overlap rank of each detector: confidence first, then list order. Lower wins. */
  rank: number[];
  /** Class severity of each detector (`SEVERITY`); -1 for a non-secret detector. */
  severity: number[];
  /** True for a detector that runs once over the whole scanned text instead of per chunk. */
  whole: boolean[];
  /** Confidence, class and host set by detector id (the first detector with that id). */
  metaById: Map<string, SecretMeta>;
  /** The overlap the `whole` flags were computed for. */
  overlap: number;
  /**
   * True for a whole-text detector that is not a secret and has no catalog rule, whose regex
   * another such detector also uses (the phone and card digit runs). Its regex runs once per scan
   * and each detector reads the matches: with no match limit and no span extension, which matches a
   * regex returns does not depend on the detector reading them.
   */
  shared: boolean[];
  /**
   * Characters every match of each detector's regex contains (`requiredChars`), read the first time
   * the detector is about to run: it runs on a window only when each of them occurs in it, and over
   * the whole text only when each occurs anywhere. Part of the prefilter (`EngineOptions.prefilter:
   * false` runs every detector anyway).
   */
  required: Array<readonly string[] | undefined>;
  /** Each detector's keywords, as the scanner numbers them. */
  kwOf: number[][];
  /** Per keyword: 1 when a keyed detector lists it, so the prefilter notes where it starts (`Prefiltered.starts`). */
  noteKw: Uint8Array;
  /**
   * Per keyed detector, read the first time it is about to run: where its matches can start, given where its keywords
   * start (`anchorOf` in `./required-chars`), with its sticky regex and its atoms as character tests; null when the
   * pattern does not read as one. An anchored detector's regex is tried only at those places (`runAnchored`), over the
   * whole text or in a chunk window, instead of being run over all of it (17 Oct 2026; it replaces the
   * keyword-led run of the PHI terms, which is the case of an anchor with nothing before the keyword). The context
   * rules (`secret.quoted-assignment`, `secret.env-assignment`, `secret.assignment`), `pii.email` and the URL userinfo
   * rules start with a class or a lazy run the regex engine tries at every position: 0.5 to 3 ms a megabyte each on
   * text that holds `token`, `secret` or `@` a few hundred times, which real source does.
   */
  anchors: Array<AnchorRun | null | undefined>;
}

/** Class severity for overlap resolution: a stricter class is higher. A secret without metadata counts as live (`UNKNOWN_SECRET`). */
const SEVERITY: Readonly<Record<SecretClass, number>> = { public: 0, sandbox: 1, live: 2, elevated: 3 };
const severityOf = (m: SecretMeta | undefined) => (m ? SEVERITY[m.secretClass] : SEVERITY.live);

/** The longest match of `d`, or Infinity when unbounded or unknown. */
function maxLengthOf(d: Detector): number {
  if (d.rule) return d.rule.maxLength ?? Infinity;
  return d.maxLength ?? Infinity;
}

/** The detector's metadata: a catalog rule's own fields, else its `secret` field. */
function metaOf(d: Detector): SecretMeta | undefined {
  if (d.rule) return { confidence: d.rule.confidence, secretClass: d.rule.secretClass, providerHosts: d.rule.providerHosts };
  return d.secret;
}

const plans = new WeakMap<readonly Detector[], Plan>();

function planFor(detectors: readonly Detector[], overlap: number): Plan {
  const hit = plans.get(detectors);
  if (hit && hit.overlap === overlap) return hit;
  const keywordOwners = new Map<string, number[]>();
  const keyed: boolean[] = [];
  const secretOrder: number[] = [];
  const otherOrder: number[] = [];
  const knownSecrets = new Set<string>();
  const rank: number[] = [];
  const severity: number[] = [];
  const whole: boolean[] = [];
  const metaById = new Map<string, SecretMeta>();
  const D = detectors.length;
  detectors.forEach((d, i) => {
    const m = d.cls === 'secret' ? metaOf(d) : undefined;
    rank.push((m ? CONFIDENCE_RANK[m.confidence] : 3) * D + i);
    severity.push(d.cls === 'secret' ? severityOf(m) : -1);
    whole.push(maxLengthOf(d) + CHUNK_LEAD > overlap);
    if (m && !metaById.has(d.id)) metaById.set(d.id, m);
    const kws = (d.keywords ?? []).filter((k) => k.length > 0);
    // A non-ASCII keyword cannot be matched by the ASCII scan: such a detector always runs.
    const usable = kws.length > 0 && kws.every(isAscii);
    keyed.push(usable);
    if (usable) for (const k of kws) keywordOwners.set(k.toLowerCase(), [...(keywordOwners.get(k.toLowerCase()) ?? []), i]);
    if (d.cls === 'secret') {
      secretOrder.push(i);
      knownSecrets.add(d.id);
    } else otherOrder.push(i);
  });
  const sharable = (i: number) => whole[i]! && !detectors[i]!.rule && detectors[i]!.cls !== 'secret';
  const shared = detectors.map((d, i) => sharable(i) && detectors.some((e, j) => j !== i && e.re === d.re && sharable(j)));
  const required = new Array<readonly string[] | undefined>(D).fill(undefined);
  // Keywords are numbered in the order the scanner takes them (the map's insertion order).
  const kwIndex = new Map<string, number>();
  for (const kw of keywordOwners.keys()) kwIndex.set(kw, kwIndex.size);
  const kwOf = detectors.map((d, i) => (keyed[i] ? [...new Set((d.keywords ?? []).filter((k) => k.length > 0).map((k) => kwIndex.get(k.toLowerCase())!))] : []));
  const noteKw = new Uint8Array(kwIndex.size);
  for (const ks of kwOf) for (const k of ks) noteKw[k] = 1;
  const anchors = new Array<AnchorRun | null | undefined>(D).fill(undefined);
  const words = [...keywordOwners.keys()];
  const scanner = words.length > 0 ? keywordScanner(words) : null;
  const kwLength = Int32Array.from(words, (w) => w.length);
  const owners = [...keywordOwners.values()];
  const unkeyedSecretOrder = secretOrder.filter((i) => !keyed[i]);
  const unkeyedOtherOrder = otherOrder.filter((i) => !keyed[i]);
  const plan: Plan = { detectors, secretOrder, otherOrder, unkeyedSecretOrder, unkeyedOtherOrder, keyed, scanner, kwLength, owners, kwIndex, knownSecrets, rank, severity, whole, metaById, overlap, shared, required, kwOf, noteKw, anchors };
  plans.set(detectors, plan);
  return plan;
}

/**
 * Whether characters occur in ranges of one text, for `Plan.required`. Each character keeps the
 * first index at or after the last range start it was asked about (one native `indexOf`), so ranges
 * asked in increasing order cost one pass over the text per character at most.
 */
class CharPresence {
  private readonly from = new Map<string, number>();
  private readonly at = new Map<string, number>();
  constructor(private readonly text: string) {}

  /** True when every character of `chars` occurs in text[start, end). */
  all(chars: readonly string[], start: number, end: number): boolean {
    for (const ch of chars) {
      const from = this.from.get(ch);
      let at = this.at.get(ch) ?? -1;
      // The cached index is the first occurrence at or after `from` (-1: none there or later).
      if (from === undefined || from > start || (at !== -1 && at < start)) {
        at = this.text.indexOf(ch, start);
        this.from.set(ch, start);
        this.at.set(ch, at);
      }
      if (at === -1 || at >= end) return false;
    }
    return true;
  }
}

/**
 * Starts noted per keyword; a keyword that starts more often is dense, and its detectors scan as before (an anchored
 * detector would try its regex at more places than the scan of the text costs).
 */
const KEYWORD_STARTS_LIMIT = 4_096;

/** What the prefilter found: the windows each keyed detector runs on, and where the noted keywords start. */
interface Prefiltered {
  hits: Uint8Array;
  /**
   * Where each noted keyword starts, grouped by keyword: keyword k's starts are starts[first[k], first[k + 1]),
   * unordered (`keywordStarts` sorts them); none for a keyword no keyed detector lists or a dense one. Null without a
   * scanner. The arrays are reused by the next scan (CI fix, 22 Oct 2026: an array per keyword, grown by `push`, was a
   * good part of a scan's garbage).
   */
  starts: Int32Array | null;
  first: Int32Array | null;
  /** Per keyword: 1 when it started more than `KEYWORD_STARTS_LIMIT` times (its starts are dropped). */
  dense: Uint8Array | null;
}

let startsPool = new Int32Array(1_024);

/**
 * Which detectors each chunk window must run: hits[chunk * D + detector].
 *
 * A keyword occurrence [start, end] (every one, from `scanKeywords` in `./keyword-scan.ts`) marks every window that holds
 * it whole, for every detector that lists the keyword; marking is idempotent, so the result depends only on the set of
 * occurrences. Window j is [j * chunkSize - CHUNK_LEAD, (j + 1) * chunkSize + overlap). The start of a keyword a keyed
 * detector lists is noted for its anchored run (`Plan.noteKw`). With no
 * keyword hits, return null and let the caller run only unkeyed detectors.
 */
function prefilter(plan: Plan, text: string, chunks: number, chunkSize: number, overlap: number): Prefiltered | null {
  const sc = plan.scanner;
  if (!sc) return null;
  const found = scanKeywords(sc, text);
  if (found.count === 0) return null;
  const D = plan.detectors.length;
  const hits = new Uint8Array(chunks * D);
  const K = sc.count;
  const { kwLength, owners, noteKw } = plan;
  const { kw, at, count: n } = found;
  // Occurrences per keyword, then each noted keyword's slice of `starts` (a dense keyword's is empty).
  const first = new Int32Array(K + 1);
  for (let x = 0; x < n; x++) first[kw[x]! + 1] += 1;
  const dense = new Uint8Array(K);
  for (let k = 0; k < K; k++) {
    const c = first[k + 1]!;
    if (c > KEYWORD_STARTS_LIMIT) dense[k] = 1;
    first[k + 1] = first[k]! + (noteKw[k] === 1 && dense[k] === 0 ? c : 0);
  }
  if (startsPool.length < first[K]!) startsPool = new Int32Array(Math.max(first[K]!, startsPool.length * 2));
  const starts = startsPool;
  const fill = first.slice(0, K);
  // Indexed, not `for…of`: this runs on every keyword occurrence, and in a hook process before the JIT has warmed up.
  for (let x = 0; x < n; x++) {
    const k = kw[x]!;
    const start = at[x]!;
    if (fill[k]! < first[k + 1]!) {
      starts[fill[k]!] = start;
      fill[k] = fill[k]! + 1;
    }
    const end = start + kwLength[k]! - 1;
    const jMax = Math.min(chunks - 1, Math.floor((start + CHUNK_LEAD) / chunkSize));
    const jMin = Math.max(0, Math.ceil((end + 1 - overlap) / chunkSize) - 1);
    const ds = owners[k]!;
    for (let j = jMin; j <= jMax; j++) {
      if (start < j * chunkSize - CHUNK_LEAD || end >= (j + 1) * chunkSize + overlap) continue;
      for (let y = 0; y < ds.length; y++) hits[j * D + ds[y]!] = 1;
    }
  }
  return { hits, starts, first, dense };
}

// ---------------------------------------------------------------------------
// Running one detector over one chunk window
// ---------------------------------------------------------------------------

type IndexedMatch = RegExpExecArray & { indices?: Array<[number, number] | undefined> };

const clones = new WeakMap<RegExp, RegExp>();
/** A private copy of a detector's regex for re-running on the whole text without disturbing the chunk scan. */
function cloneOf(re: RegExp): RegExp {
  let c = clones.get(re);
  if (!c) {
    c = new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`);
    clones.set(re, c);
  }
  return c;
}

/** The finding for one match `m` of `d` found in a window starting at `base` of `text` (the whole scanned text), or null. */
function findingOf(d: Detector, m: IndexedMatch, base: number, text: string): TextFinding | null {
  if (d.rule) {
    const span = acceptedSpan(d.rule, m, text, base);
    return span === null ? null : { detector: d.id, cls: d.cls, start: span[0], end: span[1] };
  }
  if (d.accept && !d.accept(m[0])) return null;
  if (d.secret && d.cls === 'secret' && isPlaceholder({ keywords: d.keywords ?? [] }, m[0])) return null;
  return { detector: d.id, cls: d.cls, start: base + m.index, end: base + m.index + m[0].length };
}

/**
 * Every non-empty match of `re` in `text`, in order: what `runDetector` iterates over the whole
 * text for a detector with no match limit and no span extension (`Plan.shared`).
 */
function wholeTextMatches(re0: RegExp, text: string): IndexedMatch[] {
  const re = re0.global ? re0 : cloneOf(re0);
  const out: IndexedMatch[] = [];
  re.lastIndex = 0;
  let m: IndexedMatch | null;
  try {
    while ((m = re.exec(text) as IndexedMatch | null) !== null) {
      if (m[0].length === 0) {
        re.lastIndex += 1;
        continue;
      }
      out.push(m);
    }
  } finally {
    re.lastIndex = 0;
  }
  return out;
}

/**
 * Matches of `d` that start in [ownedStart, ownedEnd), found in the window
 * `slice` = text[windowStart, windowEnd). `text` is the whole scanned text.
 */
function runDetector(d: Detector, text: string, slice: string, windowStart: number, windowEnd: number, ownedStart: number, ownedEnd: number, out: TextFinding[], limit: number = Infinity): void {
  // A detector's regex must be global for `lastIndex` to advance; a non-global one runs as a global copy.
  const re = d.re.global ? d.re : cloneOf(d.re);
  re.lastIndex = 0;
  let m: IndexedMatch | null;
  try {
    while ((m = re.exec(slice) as IndexedMatch | null) !== null) {
      if (m[0].length === 0) {
        re.lastIndex += 1;
        continue;
      }
      const start = windowStart + m.index;
      if (start < ownedStart) continue;
      if (start >= ownedEnd) break;
      if (start + m[0].length === windowEnd && windowEnd < text.length) {
        // The window may have cut this match short (or let `$` match early): re-run on the whole text from here.
        const full = re === d.re ? cloneOf(re) : new RegExp(re.source, re.flags);
        full.lastIndex = start;
        const fm = full.exec(text) as IndexedMatch | null;
        full.lastIndex = 0;
        if (fm === null || fm.index >= ownedEnd) break;
        const f = findingOf(d, fm, 0, text);
        if (f) out.push(f);
        if (out.length >= limit) break;
        // An extended finding (a key block) resumes after its end, so extension work stays linear.
        const next = Math.max(fm.index + Math.max(fm[0].length, 1), f ? f.end : 0) - windowStart;
        if (next >= slice.length) break;
        re.lastIndex = next;
        continue;
      }
      const f = findingOf(d, m, windowStart, text);
      if (f) {
        out.push(f);
        // An extended finding (a key block) resumes after its end, so extension work stays linear.
        const resume = f.end - windowStart;
        if (resume > re.lastIndex) {
          if (resume >= slice.length) break;
          re.lastIndex = resume;
        }
      }
      if (out.length >= limit) break;
    }
  } finally {
    re.lastIndex = 0;
  }
}

// ---------------------------------------------------------------------------
// Anchored runs: a detector's regex tried only where a match can start
// ---------------------------------------------------------------------------

/**
 * Whether one code unit matches an anchor's atom (a one-code-unit piece of a detector's pattern, such as `\w` or
 * `[^0-9A-Za-z]`), as the regex engine itself judges it: the atom is compiled alone with the pattern's `i` and `s`
 * flags, and its answer for each ASCII code unit is kept. Shared by every detector in the process.
 */
class CharTest {
  /**
   * Per ASCII code unit, 1 when it matches and 0 when not: read from the atom's syntax (`atomAsciiTable`), or, for
   * syntax that reader does not evaluate, asked of the regex engine for each of the 128 once. A code unit outside ASCII
   * is always asked of the engine (`has`).
   */
  readonly table: Uint8Array;
  private readonly re: RegExp;
  /** `known`: the table the build computed for this atom (`RegexReading.tables`), if any. */
  constructor(src: string, flags: string, known?: string) {
    // Compiled now, so an atom that does not compile alone fails its anchor, never a scan.
    this.re = new RegExp(`^(?:${src})$`, flags);
    const t = (known !== undefined ? asciiTableOfHex(known) : null) ?? atomAsciiTable(src, flags);
    if (t) this.table = t;
    else {
      this.table = new Uint8Array(128);
      for (let c = 0; c < 128; c++) this.table[c] = this.re.test(String.fromCharCode(c)) ? 1 : 0;
    }
  }

  has(c: number): boolean {
    return c < 128 ? this.table[c] === 1 : this.re.test(String.fromCharCode(c));
  }
}

const charTests = new Map<string, CharTest>();
function charTest(src: string, flags: string, known?: string): CharTest {
  const key = `${flags}/${src}`;
  let t = charTests.get(key);
  if (!t) {
    t = new CharTest(src, flags, known);
    charTests.set(key, t);
  }
  return t;
}

/** A detector's anchor (`anchorOf`), ready to run: its sticky regex, and its atoms as character tests. */
interface AnchorRun {
  hasRuns: boolean;
  sticky: RegExp;
  suffix: RegExp | null;
  /** `disjoint`: no ASCII code unit is both an atom of the run and one a match can start on away from the string's start (`firstAt`). */
  prefixes: ReadonlyArray<{ aMin: number; aMax: number; run: { test: CharTest; min: number; max: number } | null; bMin: number; bMax: number; disjoint: boolean }>;
  first: ReadonlyArray<{ atStart: boolean; test: CharTest | null }>;
  /**
   * The first terms over ASCII, as one table each: `firstAt[c]` is 1 when a match can start on code unit c anywhere
   * (a term that does not need the string's start holds on it), `firstAtStart[c]` when it can at the string's start
   * (any term holds on it).
   */
  firstAt: Uint8Array;
  firstAtStart: Uint8Array;
  /** The most code units a match consumes (`Anchor.maxWidth`), and the characters every match holds (`requiredChars`). */
  maxWidth: number;
  required: readonly string[];
}

const stickies = new WeakMap<RegExp, RegExp>();
/** A private sticky copy of a detector's regex: `exec` matches at `lastIndex` or not at all. */
function stickyOf(re: RegExp): RegExp {
  let c = stickies.get(re);
  if (!c) {
    c = new RegExp(re.source, `${re.flags}y`);
    stickies.set(re, c);
  }
  return c;
}

const readingKey = (flags: string, keywords: readonly string[], source: string) => `${flags}\u0000${keywords.join('\u0001')}\u0000${source}`;
let readings: Map<string, RegexReading> | null = null;

/**
 * What the regex reader reads from detector `d`'s pattern, when the build already read it (`./regex-readings.generated`,
 * the built-in detectors): only for exactly the same flags, source and keywords, so a pattern that changed since is read
 * here, as a tenant detector's is. A hook process is new every call, and reading the patterns of the detectors that run
 * cost it about 1.5 to 2 ms before the JIT warmed up.
 */
function regexReading(d: Detector): RegexReading | undefined {
  if (typeof d.re.source !== 'string' || typeof d.re.flags !== 'string') return undefined;
  readings ??= new Map(REGEX_READINGS.map((r) => [readingKey(r.flags, r.keywords, r.source), r]));
  return readings.get(readingKey(d.re.flags, d.keywords ?? [], d.re.source));
}

/** `requiredChars` of detector `d`'s regex (`Plan.required`). */
function requiredOf(d: Detector): readonly string[] {
  return regexReading(d)?.required ?? requiredChars(d.re);
}

/**
 * The anchor of detector `d`, or null. Only a regex that is a plain `RegExp` (a subclass may run its own `exec`, which
 * a sticky copy would not) and not sticky already (a sticky scan stops at its first miss).
 */
function anchorRunOf(d: Detector): AnchorRun | null {
  try {
    if (Object.getPrototypeOf(d.re) !== RegExp.prototype || d.re.sticky) return null;
    const known = regexReading(d);
    const a: Anchor | null = known ? known.anchor : anchorOf(d.re, d.keywords ?? []);
    if (!a) return null;
    const tables = known?.tables;
    const tableOf = (src: string) => (tables && Object.prototype.hasOwnProperty.call(tables, src) ? tables[src] : undefined);
    const first = a.first.map((f) => ({ atStart: f.atStart, test: f.atom === null ? null : charTest(f.atom, a.atomFlags, tableOf(f.atom)) }));
    const firstAt = new Uint8Array(128);
    const firstAtStart = new Uint8Array(128);
    for (const f of first) {
      for (let c = 0; c < 128; c++) {
        if (f.test !== null && f.test.table[c] !== 1) continue;
        firstAtStart[c] = 1;
        if (!f.atStart) firstAt[c] = 1;
      }
    }
    const prefixes = a.prefixes.map((p) => {
      const test = p.run ? charTest(p.run.atom, a.atomFlags, tableOf(p.run.atom)) : null;
      let disjoint = test !== null;
      if (test) for (let c = 0; c < 128; c++) if (test.table[c] === 1 && firstAt[c] === 1) disjoint = false;
      return { aMin: p.aMin, aMax: p.aMax, run: test && p.run ? { test, min: p.run.min, max: p.run.max } : null, bMin: p.bMin, bMax: p.bMax, disjoint };
    });
    // A required character every keyword holds (`:` and `/` of `://`, the `@` of `pii.email`) is next to every place
    // tried, as its keyword is: `withRequired` would look it up for each place to keep them all (CI fix, 22 Oct 2026).
    // The bound is a necessary condition, so a shorter list only keeps more places, which the sticky regex then decides.
    const keywords = (d.keywords ?? []).filter((k) => k.length > 0);
    const required = requiredOf(d).filter((c) => !(keywords.length > 0 && keywords.every((k) => k.includes(c))));
    return {
      hasRuns: prefixes.some((p) => p.run !== null),
      sticky: stickyOf(d.re),
      suffix: a.suffix ? new RegExp(a.suffix, `${d.re.flags.replace(/[gdy]/g, '')}y`) : null,
      prefixes,
      first,
      firstAt,
      firstAtStart,
      maxWidth: a.maxWidth,
      required,
    };
  } catch {
    return null;
  }
}

/**
 * Where detector `i`'s keywords start, ascending and without repeats (cached per scan in `cache`). Null when the
 * detector is not keyed, or one of its keywords is dense (or was not noted): then it runs as before.
 */
function keywordStarts(plan: Plan, pf: Prefiltered, i: number, cache: Array<Int32Array | null | undefined>): Int32Array | null {
  const hit = cache[i];
  if (hit !== undefined) return hit;
  let out: Int32Array | null = null;
  const { starts, first, dense } = pf;
  if (plan.keyed[i] && starts !== null && first !== null && dense !== null) {
    let total = 0;
    let ok = true;
    for (const k of plan.kwOf[i]!) {
      if (dense[k] === 1 || plan.noteKw[k] !== 1) ok = false;
      total += first[k + 1]! - first[k]!;
    }
    if (ok) {
      const all = arenaTake(total);
      let w = 0;
      for (const k of plan.kwOf[i]!) for (let x = first[k]!; x < first[k + 1]!; x++) all[w++] = starts[x]!;
      all.sort();
      let u = 0;
      for (let r = 0; r < w; r++) if (r === 0 || all[r] !== all[r - 1]) all[u++] = all[r]!;
      out = all.subarray(0, u);
    }
  }
  cache[i] = out;
  return out;
}

/**
 * The sorted keyword starts of one scan's anchored detectors (`keywordStarts`), cut from one reused buffer: `arenaReset`
 * at the start of every `scanString`, which is never re-entered, and nothing the scan returns points into it.
 */
let arena = new Int32Array(4_096);
let arenaUsed = 0;
const arenaReset = (): void => {
  arenaUsed = 0;
};
function arenaTake(n: number): Int32Array {
  if (arenaUsed + n > arena.length) {
    // Slices already handed out keep the old buffer; new ones come from a bigger one.
    arena = new Int32Array(Math.max(arena.length * 2, n));
    arenaUsed = 0;
  }
  const out = arena.subarray(arenaUsed, arenaUsed + n);
  arenaUsed += n;
  return out;
}

/** Index of the first value in `xs` (ascending) at or after `v`. */
function lowerBound(xs: Int32Array, v: number): number {
  let lo = 0;
  let hi = xs.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (xs[mid]! < v) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/**
 * The places `anchoredStarts` finds, reused by every call (CI fix, 22 Oct 2026: an array grown by `push`, copied and
 * sorted, cost more than finding the places). The places of one call are read (`runAnchored`) before the next call.
 */
let places = new Int32Array(1_024);
const NO_PLACES = new Int32Array(0);

/**
 * Every place p in [from, to] where one of `a`'s first terms holds (the string being matched starts at `lo`), written to
 * `places` from index `w`; returns the new length.
 */
function emitStarts(a: AnchorRun, text: string, lo: number, from: number, to: number, w: number): number {
  if (to < from) return w;
  if (w + (to - from + 1) > places.length) {
    const grown = new Int32Array(Math.max(places.length * 2, w + (to - from + 1)));
    grown.set(places.subarray(0, w));
    places = grown;
  }
  const out = places;
  const { firstAt, firstAtStart } = a;
  for (let p = from; p <= to; p++) {
    const c = text.charCodeAt(p);
    if (c < 128) {
      if ((p === lo ? firstAtStart[c] : firstAt[c]) === 1) out[w++] = p;
      continue;
    }
    // A code unit outside ASCII: each first term asked in turn.
    for (const t of a.first) {
      if (t.atStart && p !== lo) continue;
      if (t.test === null || t.test.has(c)) {
        out[w++] = p;
        break;
      }
    }
  }
  return w;
}

/**
 * Where a match of anchor `a` can start in the string text[lo, hi) (a scan of `slice`, which is that range), given
 * where its keywords start (`qs`): ascending, without repeats. Every place a match can start is in it (see `Anchor`):
 * for each keyword start q and prefix, the places p before q that the prefix allows (its run of atoms read backward from
 * the keyword, as long as the atoms hold and its maximum allows), kept when one of the anchor's first terms holds at p.
 * Null when there are more than `max(1024, (hi - lo) / 32)` of them: then trying each would cost more than the scan.
 *
 * For one prefix the stretch allowed depends only on where the run ends (e, ascending as q ascends); its two ends never
 * move back as e moves on, so each place is looked at once (`done`), and the run's start is found once per stretch of
 * atoms (`mE`, `mR`): the work is linear in the text whatever the keyword starts.
 */
/**
 * Where the anchored detectors' required characters occur in one scan's text (CI fix, 22 Oct 2026): `next(c, from)` is
 * `text.indexOf(c, from)`, answered from the list of c's positions, read once per scan with `indexOf` and kept (in the
 * arena) when c occurs at most `REQUIRED_POSITIONS_CAP` times. Several detectors, in every chunk window, ask for the next
 * `@` after a place: each asking scanned up to the next `@`, a few kilobytes away in source text, about a megabyte per
 * detector in all. A character more common than the cap is never far away, and is asked of `indexOf` as before.
 */
const REQUIRED_POSITIONS_CAP = 1_024;
let positionsScratch = new Int32Array(REQUIRED_POSITIONS_CAP);
let nextRequiredScratch = new Int32Array(8);
/** Used synchronously by one candidate pass at a time; retains offsets only, never scanned text. */
function nextRequired(n: number): Int32Array {
  if (nextRequiredScratch.length < n) nextRequiredScratch = new Int32Array(n);
  nextRequiredScratch.fill(-2, 0, n);
  return nextRequiredScratch;
}

class RequiredIndex {
  private readonly lists = new Map<string, Int32Array | null>();
  constructor(
    private readonly text: string,
    private readonly plan: Plan,
    private readonly pf: Prefiltered,
  ) {}

  /**
   * The positions of c, ascending, or null. A required character is never a letter, so when it is itself a keyword
   * (`@`, `pii.email`'s) the prefilter's starts of that keyword are exactly its positions, and the text is not read again.
   */
  private listOf(c: string): Int32Array | null {
    const { starts, first, dense } = this.pf;
    const k = this.plan.kwIndex.get(c);
    if (k !== undefined && starts !== null && first !== null && dense !== null && dense[k] === 0 && this.plan.noteKw[k] === 1) {
      const list = arenaTake(first[k + 1]! - first[k]!);
      list.set(starts.subarray(first[k]!, first[k + 1]!));
      return list.sort();
    }
    let n = 0;
    let p = this.text.indexOf(c);
    while (p !== -1 && n < REQUIRED_POSITIONS_CAP) {
      positionsScratch[n++] = p;
      p = this.text.indexOf(c, p + 1);
    }
    if (p !== -1) return null;
    const list = arenaTake(n);
    list.set(positionsScratch.subarray(0, n));
    return list;
  }

  next(c: string, from: number): number {
    let list = this.lists.get(c);
    if (list === undefined) {
      list = this.listOf(c);
      this.lists.set(c, list);
    }
    if (list === null) return this.text.indexOf(c, from);
    const k = lowerBound(list, from);
    return k < list.length ? list[k]! : -1;
  }
}

/** Fixed-width prefixes need no backwards run walk. Keep their hot loop small enough to compile quickly. */
function boundedAnchoredStarts(a: AnchorRun, text: string, qs: Int32Array, lo: number, hi: number, req: RequiredIndex): Int32Array | null {
  const cap = Math.max(1_024, (hi - lo) >> 5);
  const start = lowerBound(qs, lo);
  const { required, maxWidth } = a;
  const next = required.length ? nextRequired(required.length) : null;
  let w = 0;
  for (const pr of a.prefixes) {
    let done = lo - 1;
    if (next) next.fill(-2, 0, required.length);
    for (let x = start; x < qs.length; x++) {
      const q = qs[x]!;
      if (q >= hi) break;
      if (a.suffix) { a.suffix.lastIndex = q; if (!a.suffix.test(text)) continue; }
      if (next) {
        const from = Math.max(lo, q - pr.aMax);
        const to = maxWidth === Infinity ? hi : Math.min(hi, q - pr.aMin + maxWidth);
        let missing = false;
        for (let r = 0; r < required.length; r++) {
          let at = next[r]!;
          if (at === -2 || (at >= 0 && at < from)) { at = req.next(required[r]!, from); next[r] = at; }
          if (at < 0 || at >= to) { missing = true; break; }
        }
        if (missing) continue;
      }
      const from = Math.max(q - pr.aMax, done + 1, lo);
      const to = Math.min(q - pr.aMin, hi - 1);
      w = emitStarts(a, text, lo, from, to, w);
      if (to > done) done = to;
    }
    if (w > cap) return null;
  }
  return finishAnchoredStarts(a, req, hi, w);
}

function anchoredStarts(a: AnchorRun, text: string, qs: Int32Array, lo: number, hi: number, req: RequiredIndex): Int32Array | null {
  const cap = Math.max(1_024, (hi - lo) >> 5);
  // The places found so far: places[0, w).
  let w = 0;
  const start = lowerBound(qs, lo);
  const { required, maxWidth } = a;
  const R = required.length;
  // Per required character: its first occurrence at or after the last stretch start asked (-1: none; -2: not asked).
  const next = R > 0 ? nextRequired(R) : null;
  for (const pr of a.prefixes) {
    // The last place looked at for this prefix: stretches come in order, and none is looked at twice.
    let done = lo - 1;
    const run = pr.run;
    // The run's last computed end, the start of the longest stretch of atoms before it, and whether that stretch holds
    // a code unit outside ASCII.
    let mE = -1;
    let mR = -1;
    let mWide = false;
    let lastE = lo - 1;
    // CI fix (22 Oct 2026): the places a keyword start allows lie in [q - lead, q - tail], so a match from any of them
    // lies in [q - lead, q - tail + maxWidth); a required character missing there rules all of them out, as
    // `withRequired` would one by one (`secret.url-userinfo-*` need an `@` within 778 characters of `://`, which most
    // `://` in source text lack). `lead` and `tail` bound the prefix: its lead, and a run's own length.
    const lead = run === null ? pr.aMax : pr.bMax + run.max + pr.aMax;
    const tail = run === null ? pr.aMin : pr.bMin + run.min + pr.aMin;
    if (next) next.fill(-2, 0, R);
    for (let x = start; x < qs.length; x++) {
      const q = qs[x]!;
      if (q >= hi) break;
      if (a.suffix) {
        a.suffix.lastIndex = q;
        if (!a.suffix.test(text)) continue;
      }
      if (next) {
        // The stretch's start never moves back as q moves on, so each character's next occurrence is looked up once a stretch.
        const from = lead === Infinity ? lo : Math.max(lo, q - lead);
        const to = maxWidth === Infinity ? hi : Math.min(hi, q - tail + maxWidth);
        let missing = false;
        for (let r = 0; r < R; r++) {
          let at = next[r]!;
          if (at === -2 || (at >= 0 && at < from)) {
            at = req.next(required[r]!, from);
            next[r] = at;
          }
          if (at < 0 || at >= to) {
            missing = true;
            break;
          }
        }
        if (missing) continue;
      }
      if (run === null) {
        let from = q - pr.aMax;
        let to = q - pr.aMin;
        if (from <= done) from = done + 1;
        if (from < lo) from = lo;
        if (to > hi - 1) to = hi - 1;
        w = emitStarts(a, text, lo, from, to, w);
        if (to > done) done = to;
        continue;
      }
      const tbl = run.test.table;
      for (let e = Math.max(q - pr.bMax, lastE + 1, lo); e <= q - pr.bMin; e++) {
        lastE = e;
        // The longest stretch of atoms ending at e (never before lo), then at most `run.max` of it.
        let r = e;
        let wide = false;
        while (r > lo) {
          const c = text.charCodeAt(r - 1);
          if (c < 128 ? tbl[c] !== 1 : !run.test.has(c)) break;
          if (c >= 128) wide = true;
          r -= 1;
          if (r === mE) {
            r = mR;
            wide = wide || mWide;
            break;
          }
        }
        mE = e;
        mR = r;
        mWide = wide;
        if (run.max !== Infinity && e - r > run.max) r = e - run.max;
        if (e - r < run.min) continue;
        let from = r - pr.aMax;
        let to = e - run.min - pr.aMin;
        if (from <= done) from = done + 1;
        if (from < lo) from = lo;
        if (to > hi - 1) to = hi - 1;
        // Inside the stretch, [r, e - 1], every code unit is an atom of the run; when no ASCII atom of the run is a
        // character a match can start on (`AnchorRun.prefixes[].disjoint`) and the stretch is all ASCII, no match starts
        // there except at the string's start.
        const bodyLo = Math.max(from, r);
        const bodyHi = Math.min(to, e - 1);
        if (pr.disjoint && !wide && bodyLo <= bodyHi) {
          w = emitStarts(a, text, lo, from, bodyLo - 1, w);
          if (lo >= bodyLo && lo <= bodyHi) w = emitStarts(a, text, lo, lo, lo, w);
          w = emitStarts(a, text, lo, bodyHi + 1, to, w);
        } else w = emitStarts(a, text, lo, from, to, w);
        if (to > done) done = to;
      }
      if (w > cap) return null;
    }
    if (w > cap) return null;
  }
  return finishAnchoredStarts(a, req, hi, w);
}

function finishAnchoredStarts(a: AnchorRun, req: RequiredIndex, hi: number, w: number): Int32Array {
  if (w === 0) return NO_PLACES;
  // One prefix finds its places in order, each once (`done`); several are merged.
  const all = places.subarray(0, w);
  let ordered = true;
  for (let r = 1; r < w && ordered; r++) if (all[r]! <= all[r - 1]!) ordered = false;
  let u = w;
  if (!ordered) {
    all.sort();
    u = 0;
    for (let r = 0; r < w; r++) if (r === 0 || all[r] !== all[r - 1]) all[u++] = all[r]!;
  }
  return withRequired(u === all.length ? all : all.subarray(0, u), req, a.required, a.maxWidth, hi);
}

/**
 * `cands` (ascending) without the places where a match cannot fit its required characters: a match at p lies in
 * [p, min(p + maxWidth, hi)) and holds each of `required` (both read from the pattern: lookarounds consume nothing and
 * name nothing), so a place whose stretch lacks one is dropped. Each character's next occurrence is looked up once per
 * stretch it covers (`RequiredIndex.next`, moving forward only).
 */
function withRequired(cands: Int32Array, req: RequiredIndex, required: readonly string[], maxWidth: number, hi: number): Int32Array {
  if (required.length === 0 || cands.length === 0) return cands;
  // Per character: its first occurrence at or after the last place asked (-1: none there or later; -2: not asked yet).
  const next = nextRequired(required.length);
  let w = 0;
  outer: for (let x = 0; x < cands.length; x++) {
    const p = cands[x]!;
    const end = maxWidth === Infinity ? hi : Math.min(hi, p + maxWidth);
    for (let r = 0; r < required.length; r++) {
      let at = next[r]!;
      if (at === -2 || (at >= 0 && at < p)) {
        at = req.next(required[r]!, p);
        next[r] = at;
      }
      if (at < 0 || at >= end) continue outer;
    }
    cands[w++] = p;
  }
  return w === cands.length ? cands : cands.subarray(0, w);
}

/**
 * `runDetector` for an anchored detector: the same loop, with `re.exec(slice)` from the scan's position replaced by
 * the sticky regex tried at each candidate start (`cands`, absolute, ascending) from that position on. A global scan
 * returns, from where it stands, the match at the first place one exists; no match starts outside `cands`, and a sticky
 * exec at a place returns what the global scan returns there, so the two find the same matches, and every other step
 * (the owned range, the re-run on the whole text of a match at the window's end, the resume past an extended finding,
 * the match limit) is the original's.
 */
function runAnchored(d: Detector, a: AnchorRun, cands: Int32Array, text: string, slice: string, windowStart: number, windowEnd: number, ownedStart: number, ownedEnd: number, out: TextFinding[], limit: number = Infinity): void {
  const st = a.sticky;
  const nc = cands.length;
  let ci = 0;
  // The scan's `lastIndex`, in `slice`.
  let li = 0;
  try {
    for (;;) {
      // `re.exec(slice)` from `li`: the sticky regex at each candidate from there on, the first that matches. `li` only
      // grows (past each match's start), so the cursor only moves forward.
      const from = windowStart + li;
      while (ci < nc && cands[ci]! < from) ci += 1;
      let m: IndexedMatch | null = null;
      for (; ci < nc; ci++) {
        st.lastIndex = cands[ci]! - windowStart;
        m = st.exec(slice) as IndexedMatch | null;
        if (m !== null) break;
      }
      if (m === null) break;
      li = m.index + m[0].length;
      if (m[0].length === 0) {
        li += 1;
        continue;
      }
      const start = windowStart + m.index;
      if (start < ownedStart) continue;
      if (start >= ownedEnd) break;
      if (start + m[0].length === windowEnd && windowEnd < text.length) {
        // The window may have cut this match short (or let `$` match early): re-run on the whole text from here.
        const full = cloneOf(d.re);
        full.lastIndex = start;
        const fm = full.exec(text) as IndexedMatch | null;
        full.lastIndex = 0;
        if (fm === null || fm.index >= ownedEnd) break;
        const f = findingOf(d, fm, 0, text);
        if (f) out.push(f);
        if (out.length >= limit) break;
        // An extended finding (a key block) resumes after its end, so extension work stays linear.
        const resume = Math.max(fm.index + Math.max(fm[0].length, 1), f ? f.end : 0) - windowStart;
        if (resume >= slice.length) break;
        li = resume;
        continue;
      }
      const f = findingOf(d, m, windowStart, text);
      if (f) {
        out.push(f);
        // An extended finding (a key block) resumes after its end, so extension work stays linear.
        const resume = f.end - windowStart;
        if (resume > li) {
          if (resume >= slice.length) break;
          li = resume;
        }
      }
      if (out.length >= limit) break;
    }
  } finally {
    st.lastIndex = 0;
  }
}

/**
 * Detector `i`'s candidate starts in text[lo, hi), with its anchor; null when it has none (it runs as before): not
 * anchored, a keyword dense, or too many candidates.
 */
function anchoredRun(plan: Plan, pf: Prefiltered | null, req: RequiredIndex | null, i: number, text: string, lo: number, hi: number, cache: Array<Int32Array | null | undefined>): { a: AnchorRun; cands: Int32Array } | null {
  if (pf === null || req === null || !plan.keyed[i]) return null;
  const qs = keywordStarts(plan, pf, i, cache);
  if (qs === null) return null;
  let a = plan.anchors[i];
  if (a === undefined) a = plan.anchors[i] = anchorRunOf(plan.detectors[i]!);
  if (a === null) return null;
  const cands = a.hasRuns ? anchoredStarts(a, text, qs, lo, hi, req) : boundedAnchoredStarts(a, text, qs, lo, hi, req);
  return cands === null ? null : { a, cands };
}

// ---------------------------------------------------------------------------
// Selection: secrets claim spans first, then the rest fill the gaps
// ---------------------------------------------------------------------------

/** Index of the first span in `spans` (sorted, non-overlapping) whose end is after `start`. */
function firstEndingAfter(spans: readonly TextFinding[], start: number): number {
  let lo = 0;
  let hi = spans.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (spans[mid]!.end <= start) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

const overlapsAny = (spans: readonly TextFinding[], f: TextFinding): boolean => {
  const i = firstEndingAfter(spans, f.start);
  return i < spans.length && spans[i]!.start < f.end;
};

function insertSorted(spans: TextFinding[], f: TextFinding): void {
  spans.splice(firstEndingAfter(spans, f.start), 0, f);
}

/**
 * The findings, and the classes they carry.
 *
 * Secrets: the winners are chosen on their own spans (rank, then start, then
 * length). A secret match that lost to a winner it overlaps still widens that
 * winner's mask to cover it, clipped so masks never overlap and never reach
 * into the next winner's value, so redaction hides everything any secret
 * detector flagged (`Bearer <stripe key>` masks whole) while the finding keeps
 * the winner's detector and exact value (`valueStart`/`valueEnd`) for its
 * fingerprint.
 *
 * A loser that starts inside a winner and has a stricter class (`SEVERITY`)
 * takes the winner's finding over (detector and value span); the mask still
 * covers both, so a live token glued to a public key with `-` is classed live
 * with its own provider hosts, and a host check sees the live token.
 *
 * Classes: a class counts when a secret claimed the span, or when a
 * non-secret match does not touch a claimed mask; two overlapping non-secret
 * matches (a ten-digit NPI is also phone-shaped) both count, as before this feature,
 * though only one is in the spans.
 */
type Candidate = TextFinding & { rank: number; severity: number };

function select(secrets: Candidate[], others: Candidate[]): { findings: TextFinding[]; classes: Set<string> } {
  secrets.sort((a, b) => a.rank - b.rank || a.start - b.start || b.end - a.end);
  const winners: Candidate[] = [];
  const losers: Candidate[] = [];
  for (const f of secrets) {
    if (overlapsAny(winners, f)) losers.push(f);
    else insertSorted(winners, f);
  }
  const lo = winners.map((w) => w.start);
  const hi = winners.map((w) => w.end);
  // What each winner's finding is: the winner itself, or a stricter secret glued inside it.
  const identity: Candidate[] = [...winners];
  for (const l of losers) {
    for (let i = firstEndingAfter(winners, l.start); i < winners.length && winners[i]!.start < l.end; i++) {
      lo[i] = Math.min(lo[i]!, l.start);
      hi[i] = Math.max(hi[i]!, l.end);
      // A secret that starts inside the winner and is of a stricter class (a live token glued to a
      // public key with `-`) is a second value, not another reading of the same one (a generic JWT
      // or `Bearer` over a Supabase anon key starts where the winner starts, or before it).
      const cur = identity[i]!;
      // A `⟦secret:…⟧` token the hook left is one value already replaced; a match inside its
      // own characters (a generic `NAME=` rule reading `secret:…` as a value) never takes its finding over,
      // so a sandbox token in an assignment keeps its detector, class and fingerprint.
      if (winners[i]!.fingerprint !== undefined) continue;
      if (l.start > winners[i]!.start && (l.severity > cur.severity || (l.severity === cur.severity && cur !== winners[i] && l.rank < cur.rank))) identity[i] = l;
    }
  }
  const claimed: TextFinding[] = [];
  const classes = new Set<string>();
  let prevEnd = 0;
  for (const [i, w] of winners.entries()) {
    const id = identity[i]!;
    const start = Math.max(lo[i]!, prevEnd);
    const end = Math.min(hi[i]!, i + 1 < winners.length ? winners[i + 1]!.start : Infinity);
    const vs = Math.max(id.start, start);
    const ve = Math.min(id.end, end);
    const base: TextFinding = { detector: id.detector, cls: id.cls, start: vs, end: ve, ...(id.fingerprint ? { fingerprint: id.fingerprint } : {}) };
    claimed.push(start === vs && end === ve ? base : { ...base, start, end, valueStart: vs, valueEnd: ve });
    prevEnd = end;
    classes.add(w.cls);
  }
  others.sort((a, b) => a.start - b.start || b.end - a.end || a.rank - b.rank);
  const rest: TextFinding[] = [];
  let cursor = -1;
  for (const f of others) {
    if (overlapsAny(claimed, f)) continue;
    classes.add(f.cls);
    if (f.start < cursor) continue;
    rest.push({ detector: f.detector, cls: f.cls, start: f.start, end: f.end });
    cursor = f.end;
  }
  if (rest.length === 0) return { findings: claimed, classes };
  const all = [...claimed, ...rest];
  all.sort((a, b) => a.start - b.start || b.end - a.end);
  return { findings: all, classes };
}

// ---------------------------------------------------------------------------
// Scans
// ---------------------------------------------------------------------------

/**
 * Scan one string with `detectors`, charging `budget`. Returns the
 * non-overlapping findings, earliest first, and whether part of the string
 * was past the limit (then only its first `scanned` characters were scanned).
 */
export function scanString(text: string, detectors: readonly Detector[], budget: ScanBudget = newScanBudget(), opts: EngineOptions = {}): StringScan {
  // Every string is charged in full; one that passes the budget still gets LEAF_FLOOR characters.
  const limitExceeded = text.length > budget.remaining;
  const allowed = Math.min(text.length, Math.max(budget.remaining, LEAF_FLOOR));
  if (limitExceeded) budget.limitExceeded = true;
  budget.remaining = Math.max(0, budget.remaining - text.length);
  if (allowed === 0) return { findings: [], classes: [], scanned: 0, limitExceeded };
  const s = allowed < text.length ? text.slice(0, allowed) : text;
  const chunkSize = Math.max(1, opts.chunkSize ?? CHUNK_SIZE);
  const overlap = Math.max(0, opts.overlap ?? CHUNK_OVERLAP);
  const plan = planFor(detectors, overlap);
  const chunks = Math.max(1, Math.ceil(s.length / chunkSize));
  const usePrefilter = opts.prefilter !== false;
  arenaReset();
  const pf = usePrefilter ? prefilter(plan, s, chunks, chunkSize, overlap) : null;
  const hits = pf?.hits ?? null;
  const D = detectors.length;
  const anyHit = (i: number): boolean => {
    if (!hits || !plan.keyed[i]) return true;
    for (let j = 0; j < chunks; j++) if (hits[j * D + i] === 1) return true;
    return false;
  };
  // Characters a detector's every match holds (`Plan.required`): absent from a range, it cannot match there.
  const presence = usePrefilter ? new CharPresence(s) : null;
  const holds = (i: number, start: number, end: number): boolean => {
    if (presence === null) return true;
    const chars = (plan.required[i] ??= requiredOf(detectors[i]!));
    return chars.length === 0 || presence.all(chars, start, end);
  };

  const secrets: Candidate[] = [];
  const others: Candidate[] = [];
  const orderAndTargets = usePrefilter && pf === null
    ? [[plan.unkeyedSecretOrder, secrets], [plan.unkeyedOtherOrder, others]] as const
    : [[plan.secretOrder, secrets], [plan.otherOrder, others]] as const;
  const severityOfToken = (detector: string) => (plan.knownSecrets.has(detector) ? severityOf(plan.metaById.get(detector)) : SEVERITY.live);
  // Tokens the hook left are secrets already; they outrank every detector. A token naming a detector this plan does
  // not know is recorded as `UNKNOWN_TOKEN_DETECTOR`: its detector slot is the sender's text, never repeated.
  if (s.includes(FINGERPRINT_TOKEN_PREFIX)) {
    for (const t of parseFingerprintTokens(s, plan.knownSecrets)) secrets.push({ detector: t.known ? t.detector : UNKNOWN_TOKEN_DETECTOR, cls: 'secret', start: t.start, end: t.end, fingerprint: t.fingerprint, rank: -1, severity: severityOfToken(t.detector) });
  }
  const buf: TextFinding[] = [];
  // Count matches only once a secret detector finds one. A detector at MATCH_LIMIT stops and makes the scan incomplete.
  let used: Int32Array | null = null;
  let capped = false;
  const allowance = (i: number) => (plan.severity[i]! >= 0 ? MATCH_LIMIT - (used?.[i] ?? 0) : Infinity);
  const push = (i: number, target: Candidate[]) => {
    if (buf.length === 0) return;
    for (const f of buf) target.push({ ...f, rank: plan.rank[i]!, severity: plan.severity[i]! });
    if (plan.severity[i]! >= 0) {
      used ??= new Int32Array(D);
      used[i] = used[i]! + buf.length;
      if (used[i]! >= MATCH_LIMIT) capped = true;
    }
  };
  // Detectors whose matches can be longer than the overlap run once over the whole text.
  // A regex two detectors share (`Plan.shared`) runs once, and each reads its matches.
  // An anchored detector (`Plan.anchors`) is tried only where its matches can start.
  const startsCache = new Array<Int32Array | null | undefined>(pf ? D : 0);
  const req = pf ? new RequiredIndex(s, plan, pf) : null;
  let sharedMatches: Map<RegExp, IndexedMatch[]> | null = null;
  for (const [order, target] of orderAndTargets) {
    for (const i of order) {
      if (!plan.whole[i] || !anyHit(i) || !holds(i, 0, s.length)) continue;
      buf.length = 0;
      const d = detectors[i]!;
      if (plan.shared[i]) {
        sharedMatches ??= new Map();
        let ms = sharedMatches.get(d.re);
        if (!ms) {
          ms = wholeTextMatches(d.re, s);
          sharedMatches.set(d.re, ms);
        }
        for (const m of ms) {
          const f = findingOf(d, m, 0, s);
          if (f) buf.push(f);
        }
      } else {
        const an = anchoredRun(plan, pf, req, i, s, 0, s.length, startsCache);
        if (an) runAnchored(d, an.a, an.cands, s, s, 0, s.length, 0, s.length, buf, allowance(i));
        else runDetector(d, s, s, 0, s.length, 0, s.length, buf, allowance(i));
      }
      push(i, target);
    }
  }
  for (let j = 0; j < chunks; j++) {
    const ownedStart = j * chunkSize;
    const ownedEnd = Math.min(s.length, ownedStart + chunkSize);
    const windowStart = Math.max(0, ownedStart - CHUNK_LEAD);
    const windowEnd = Math.min(s.length, ownedEnd + overlap);
    const slice = chunks === 1 ? s : s.slice(windowStart, windowEnd);
    for (const [order, target] of orderAndTargets) {
      for (const i of order) {
        if (plan.whole[i] || allowance(i) <= 0) continue;
        if (hits && plan.keyed[i] && hits[j * D + i] === 0) continue;
        if (!holds(i, windowStart, windowEnd)) continue;
        buf.length = 0;
        const an = anchoredRun(plan, pf, req, i, s, windowStart, windowEnd, startsCache);
        if (an) runAnchored(detectors[i]!, an.a, an.cands, s, slice, windowStart, windowEnd, ownedStart, ownedEnd, buf, allowance(i));
        else runDetector(detectors[i]!, s, slice, windowStart, windowEnd, ownedStart, ownedEnd, buf, allowance(i));
        push(i, target);
      }
    }
  }
  if (capped) budget.limitExceeded = true;
  const incomplete = limitExceeded || capped;
  if (secrets.length === 0 && others.length === 0) return { findings: [], classes: [], scanned: allowed, limitExceeded: incomplete };
  const picked = select(secrets, others);
  for (const f of picked.findings) {
    if (f.cls !== 'secret') continue;
    const vs = f.valueStart ?? f.start;
    const ve = f.valueEnd ?? f.end;
    f.secret = classifySecretFinding(f.detector, plan.metaById.get(f.detector), s, vs, ve, f.fingerprint === undefined ? s.slice(vs, ve) : null);
  }
  return { findings: picked.findings, classes: [...picked.classes].sort(), scanned: allowed, limitExceeded: incomplete };
}

const isEmptyContainer = (v: unknown): boolean => (Array.isArray(v) ? v.length === 0 : typeof v === 'object' && v !== null && Object.keys(v as object).length === 0);

/** True when `v`, found below the depth limit, holds anything a scan would have looked at. */
function holdsData(v: unknown): boolean {
  if (v === null || v === undefined) return false;
  if (typeof v === 'string') return v.length > 0;
  if (typeof v === 'number' || typeof v === 'boolean') return true;
  if (typeof v === 'object') return !isEmptyContainer(v);
  return false;
}

/**
 * Every scannable leaf of `value` (strings, and numbers and booleans as
 * text), depth first, as the scans visit them. An object's own keys are
 * leaves too, each visited just before its value (an agent controls the keys
 * of MCP arguments and egress headers, so a key can carry a secret). A leaf
 * below the depth limit is not visited; `onDeep` is told instead.
 */
export function visitLeaves(value: unknown, onLeaf: (s: string) => boolean | void, onDeep: () => boolean | void, depth = 0): boolean {
  if (value === null || value === undefined) return false;
  if (depth > MAX_SCAN_DEPTH) return holdsData(value) ? onDeep() === true : false;
  if (typeof value === 'string') return onLeaf(value) === true;
  if (typeof value === 'number' || typeof value === 'boolean') return onLeaf(String(value)) === true;
  if (Array.isArray(value)) {
    for (const v of value) if (visitLeaves(v, onLeaf, onDeep, depth + 1)) return true;
    return false;
  }
  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      // A key belongs to its object's level: an object that is visited has its keys scanned.
      if (k.length > 0 && onLeaf(k) === true) return true;
      if (visitLeaves(v, onLeaf, onDeep, depth + 1)) return true;
    }
  }
  return false;
}

export interface ValueScan {
  /** Sorted, de-duplicated data classes found. */
  classes: string[];
  /** Part of the value was past `SCAN_LIMIT` or below `MAX_SCAN_DEPTH`, so it was not scanned. */
  limitExceeded: boolean;
}

/** Scan every leaf of `value` against one shared budget. */
export function scanValue(value: unknown, detectors: readonly Detector[], opts: EngineOptions = {}): ValueScan {
  const budget = newScanBudget();
  const found = new Set<string>();
  visitLeaves(
    value,
    (s) => {
      for (const c of scanString(s, detectors, budget, opts).classes) found.add(c);
    },
    () => {
      budget.limitExceeded = true;
    },
  );
  return { classes: [...found].sort(), limitExceeded: budget.limitExceeded };
}

/** One finding of `scanValueFindings`, with the value it covers (in memory only: never stored, logged or sent). */
export interface ValueFinding {
  detector: string;
  cls: string;
  /** Set on every `secret` finding. */
  secret?: SecretClassification;
  /** The detected value (`findingValue`); null for a `⟦secret:…⟧` token the hook left, whose value it never sent. */
  value: string | null;
  /** Set for a `⟦secret:…⟧` token: the fingerprint it carries (exemptions match it). */
  fingerprint?: string;
}

export interface DetailedValueScan extends ValueScan {
  findings: ValueFinding[];
}

/**
 * `scanValue`, with every finding: the same leaves, budget
 * and classes, plus each finding's detector, class, secret classification and
 * value, which the per-surface DLP rules (`./actions.ts`) read and the broker
 * check compares. Callers keep the values in memory for the one decision.
 */
export function scanValueFindings(value: unknown, detectors: readonly Detector[], opts: EngineOptions = {}): DetailedValueScan {
  const budget = newScanBudget();
  const found = new Set<string>();
  const findings: ValueFinding[] = [];
  visitLeaves(
    value,
    (s) => {
      const scan = scanString(s, detectors, budget, opts);
      for (const c of scan.classes) found.add(c);
      for (const f of scan.findings) findings.push({ detector: f.detector, cls: f.cls, ...(f.secret ? { secret: f.secret } : {}), value: f.fingerprint === undefined ? findingValue(s, f) : null, ...(f.fingerprint !== undefined ? { fingerprint: f.fingerprint } : {}) });
    },
    () => {
      budget.limitExceeded = true;
    },
  );
  return { classes: [...found].sort(), limitExceeded: budget.limitExceeded, findings };
}

/**
 * True when a scan of `value` would carry `limitExceeded`: its leaves (object
 * keys included) hold more than `SCAN_LIMIT` characters together, or a value
 * sits below `MAX_SCAN_DEPTH`. Runs no rule.
 */
export function exceedsScanLimits(value: unknown): boolean {
  let total = 0;
  return visitLeaves(
    value,
    (s) => {
      total += s.length;
      return total > SCAN_LIMIT;
    },
    () => true,
  );
}

/**
 * Test seam: the keyword prefilter's window-by-detector matrix for `text`, 1 where a keyed detector
 * runs on that window (`test/secrets-engine-differential.test.ts` compares it with the engine as it
 * was before the 2.7 bench work). The `Plan.required` characters are not part of it.
 */
export function prefilterHits(text: string, detectors: readonly Detector[], opts: EngineOptions = {}): Uint8Array {
  const chunkSize = Math.max(1, opts.chunkSize ?? CHUNK_SIZE);
  const overlap = Math.max(0, opts.overlap ?? CHUNK_OVERLAP);
  const chunks = Math.max(1, Math.ceil(text.length / chunkSize));
  return prefilter(planFor(detectors, overlap), text, chunks, chunkSize, overlap)?.hits ?? new Uint8Array(chunks * detectors.length);
}
