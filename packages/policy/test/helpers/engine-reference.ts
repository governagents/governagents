/**
 * FROZEN REFERENCE: the detector engine as it was before the 2.7 bench work
 * (`packages/policy/src/secrets/engine.ts` at 20c227a, with its
 * review fixes), kept so `test/secrets-engine-differential.test.ts` can prove
 * the faster engine returns exactly the same findings. Do not edit it to follow
 * the engine: a change to what the engine finds must show up as a difference
 * there and be reviewed as a detection change. Only the import paths differ,
 * and `prefilterHits` at the end exposes its keyword prefilter for the
 * window-by-window comparison.
 */
/**
 * The detector engine ("Engine").
 *
 *   - A keyword prefilter runs as one literal scan (an Aho-Corasick automaton
 *     over every detector's keywords, ASCII case-folded), so only the
 *     detectors whose keywords appear run, and only on the chunks where they
 *     appear. A detector without keywords always runs.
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
 * Imports only `./rule`, `./fingerprint`, `./classes` and `./placeholders`,
 * which import nothing else: the hook compiles this in with no cedar-wasm
 * (`@swayantra/policy/classify`).
 */
import { acceptedSpan, type SecretRule } from '../../src/secrets/rule';
import { classifySecretFinding, CONFIDENCE_RANK, type SecretClass, type SecretClassification, type SecretMeta } from '../../src/secrets/classes';
import { FINGERPRINT_TOKEN_PREFIX, parseFingerprintTokens, UNKNOWN_TOKEN_DETECTOR } from '../../src/secrets/fingerprint';
import { isPlaceholder } from '../../src/secrets/placeholders';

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
// The keyword prefilter: one Aho-Corasick pass
// ---------------------------------------------------------------------------

interface Automaton {
  /** delta[state * 128 + asciiLower] -> next state. */
  delta: Int32Array;
  /** Keywords ending in each state (through failure links). */
  out: Array<readonly number[]>;
  kwLength: number[];
  /** Keyword index -> detector indices that list it. */
  owners: number[][];
}

const LOWER = new Uint8Array(128).map((_, c) => (c >= 65 && c <= 90 ? c + 32 : c));
const isAscii = (s: string) => /^[\x00-\x7f]+$/.test(s);

function buildAutomaton(keywordOwners: Map<string, number[]>): Automaton | null {
  if (keywordOwners.size === 0) return null;
  const goto: Array<Map<number, number>> = [new Map()];
  const own: number[][] = [[]];
  const kwLength: number[] = [];
  const owners: number[][] = [];
  for (const [kw, ds] of keywordOwners) {
    const k = kwLength.length;
    kwLength.push(kw.length);
    owners.push(ds);
    let s = 0;
    for (let i = 0; i < kw.length; i++) {
      const c = LOWER[kw.charCodeAt(i)]!;
      let next = goto[s]!.get(c);
      if (next === undefined) {
        next = goto.length;
        goto.push(new Map());
        own.push([]);
        goto[s]!.set(c, next);
      }
      s = next;
    }
    own[s]!.push(k);
  }
  const n = goto.length;
  const delta = new Int32Array(n * 128);
  const fail = new Int32Array(n);
  const out: number[][] = own.map((o) => [...o]);
  const queue: number[] = [];
  for (let c = 0; c < 128; c++) {
    const t = goto[0]!.get(c);
    if (t !== undefined) {
      delta[c] = t;
      fail[t] = 0;
      queue.push(t);
    }
  }
  for (let qi = 0; qi < queue.length; qi++) {
    const s = queue[qi]!;
    out[s] = [...out[s]!, ...out[fail[s]!]!];
    for (let c = 0; c < 128; c++) {
      const t = goto[s]!.get(c);
      if (t !== undefined) {
        fail[t] = delta[fail[s]! * 128 + c]!;
        queue.push(t);
        delta[s * 128 + c] = t;
      } else {
        delta[s * 128 + c] = delta[fail[s]! * 128 + c]!;
      }
    }
  }
  return { delta, out, kwLength, owners };
}

interface Plan {
  detectors: readonly Detector[];
  /** Detector indices in the order they run: secrets first, then the rest. */
  secretOrder: number[];
  otherOrder: number[];
  /** True for a detector the prefilter gates. */
  keyed: boolean[];
  automaton: Automaton | null;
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
    // A non-ASCII keyword cannot be matched by the ASCII automaton: such a detector always runs.
    const usable = kws.length > 0 && kws.every(isAscii);
    keyed.push(usable);
    if (usable) for (const k of kws) keywordOwners.set(k.toLowerCase(), [...(keywordOwners.get(k.toLowerCase()) ?? []), i]);
    if (d.cls === 'secret') {
      secretOrder.push(i);
      knownSecrets.add(d.id);
    } else otherOrder.push(i);
  });
  const plan: Plan = { detectors, secretOrder, otherOrder, keyed, automaton: buildAutomaton(keywordOwners), knownSecrets, rank, severity, whole, metaById, overlap };
  plans.set(detectors, plan);
  return plan;
}

/** Which detectors each chunk window must run: hits[chunk * D + detector]. */
function prefilter(plan: Plan, text: string, chunks: number, chunkSize: number, overlap: number): Uint8Array {
  const D = plan.detectors.length;
  const hits = new Uint8Array(chunks * D);
  const a = plan.automaton;
  if (!a) return hits;
  const { delta, out, kwLength, owners } = a;
  let s = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    s = code < 128 ? delta[s * 128 + LOWER[code]!]! : 0;
    const ends = out[s]!;
    if (ends.length === 0) continue;
    for (const k of ends) {
      const start = i - kwLength[k]! + 1;
      // The windows that hold [start, i]: window j is [j*C - LEAD, (j+1)*C + overlap).
      const jMax = Math.min(chunks - 1, Math.floor((start + CHUNK_LEAD) / chunkSize));
      const jMin = Math.max(0, Math.ceil((i + 1 - overlap) / chunkSize) - 1);
      for (let j = jMin; j <= jMax; j++) {
        if (start < j * chunkSize - CHUNK_LEAD || i >= (j + 1) * chunkSize + overlap) continue;
        for (const d of owners[k]!) hits[j * D + d] = 1;
      }
    }
  }
  return hits;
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
  const hits = usePrefilter ? prefilter(plan, s, chunks, chunkSize, overlap) : null;
  const D = detectors.length;
  const anyHit = (i: number): boolean => {
    if (!hits || !plan.keyed[i]) return true;
    for (let j = 0; j < chunks; j++) if (hits[j * D + i] === 1) return true;
    return false;
  };

  const secrets: Candidate[] = [];
  const others: Candidate[] = [];
  const severityOfToken = (detector: string) => (plan.knownSecrets.has(detector) ? severityOf(plan.metaById.get(detector)) : SEVERITY.live);
  // Tokens the hook left are secrets already; they outrank every detector. A token naming a detector this plan does
  // not know is recorded as `UNKNOWN_TOKEN_DETECTOR`: its detector slot is the sender's text, never repeated.
  if (s.includes(FINGERPRINT_TOKEN_PREFIX)) {
    for (const t of parseFingerprintTokens(s, plan.knownSecrets)) secrets.push({ detector: t.known ? t.detector : UNKNOWN_TOKEN_DETECTOR, cls: 'secret', start: t.start, end: t.end, fingerprint: t.fingerprint, rank: -1, severity: severityOfToken(t.detector) });
  }
  const buf: TextFinding[] = [];
  // Matches left per secret detector (MATCH_LIMIT); a detector that runs out stops and the scan is incomplete.
  const left = new Int32Array(D).fill(MATCH_LIMIT);
  let capped = false;
  const allowance = (i: number) => (plan.severity[i]! >= 0 ? left[i]! : Infinity);
  const push = (i: number, target: Candidate[]) => {
    for (const f of buf) target.push({ ...f, rank: plan.rank[i]!, severity: plan.severity[i]! });
    if (plan.severity[i]! >= 0) {
      left[i] = left[i]! - buf.length;
      if (left[i]! <= 0) capped = true;
    }
  };
  // Detectors whose matches can be longer than the overlap run once over the whole text.
  for (const [order, target] of [[plan.secretOrder, secrets], [plan.otherOrder, others]] as const) {
    for (const i of order) {
      if (!plan.whole[i] || !anyHit(i)) continue;
      buf.length = 0;
      runDetector(detectors[i]!, s, s, 0, s.length, 0, s.length, buf, allowance(i));
      push(i, target);
    }
  }
  for (let j = 0; j < chunks; j++) {
    const ownedStart = j * chunkSize;
    const ownedEnd = Math.min(s.length, ownedStart + chunkSize);
    const windowStart = Math.max(0, ownedStart - CHUNK_LEAD);
    const windowEnd = Math.min(s.length, ownedEnd + overlap);
    const slice = chunks === 1 ? s : s.slice(windowStart, windowEnd);
    for (const [order, target] of [[plan.secretOrder, secrets], [plan.otherOrder, others]] as const) {
      for (const i of order) {
        if (plan.whole[i] || allowance(i) <= 0) continue;
        if (hits && plan.keyed[i] && hits[j * D + i] === 0) continue;
        buf.length = 0;
        runDetector(detectors[i]!, s, slice, windowStart, windowEnd, ownedStart, ownedEnd, buf, allowance(i));
        push(i, target);
      }
    }
  }
  const picked = select(secrets, others);
  for (const f of picked.findings) {
    if (f.cls !== 'secret') continue;
    const vs = f.valueStart ?? f.start;
    const ve = f.valueEnd ?? f.end;
    f.secret = classifySecretFinding(f.detector, plan.metaById.get(f.detector), s, vs, ve, f.fingerprint === undefined ? s.slice(vs, ve) : null);
  }
  if (capped) budget.limitExceeded = true;
  return { findings: picked.findings, classes: [...picked.classes].sort(), scanned: allowed, limitExceeded: limitExceeded || capped };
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

/** Test seam (reference copy only): the prefilter's window-by-detector matrix, 1 where a detector runs. */
export function prefilterHits(text: string, detectors: readonly Detector[], opts: EngineOptions = {}): Uint8Array {
  const chunkSize = Math.max(1, opts.chunkSize ?? CHUNK_SIZE);
  const overlap = Math.max(0, opts.overlap ?? CHUNK_OVERLAP);
  const chunks = Math.max(1, Math.ceil(text.length / chunkSize));
  return prefilter(planFor(detectors, overlap), text, chunks, chunkSize, overlap);
}
