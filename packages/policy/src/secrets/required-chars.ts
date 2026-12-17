/**
 * What every match of a regex must hold, read
 * from the regex's source. The engine (`./engine.ts`) uses both answers to skip work that cannot
 * produce a match, so neither ever changes a finding:
 *
 *   - `requiredChars(re)`: the ASCII digits and punctuation that every match contains: a literal
 *     character, or an identity escape such as `\/`, that sits in the pattern's sequence outside
 *     every character class, lookaround and optional repetition, directly or inside groups that
 *     must match, and in every branch of an alternation. A detector skips a window that lacks one:
 *     `secret.url-userinfo-password` needs `@`, so a window with `://` but no `@` never runs it.
 *   - `leadingStrings(re)`: strings, lower-cased, one of which every match starts with (ASCII
 *     case-insensitively): the literal characters and small explicit classes (`[pousr]`) after any
 *     zero-width assertion, through groups, alternations and optional characters, up to the first
 *     thing that is not a literal. When each starts with one of the detector's keywords, a match
 *     can only start where a keyword starts, and the engine runs the regex at those places only
 *     (`secret.github`: `ghp_`, `gho_`, … after its lookbehind).
 *
 * Only what is certain counts:
 *   - `requiredChars` never names a letter, so case folding (`i`) never matters there; digits and
 *     punctuation match themselves only, also under `i` (ECMAScript's canonicalisation never maps
 *     a character outside ASCII onto one inside it). `leadingStrings` folds letters to lower case,
 *     which can only widen the places the engine tries;
 *   - a regex with the `u` or `v` flag, or any syntax this reader does not know (an unbalanced
 *     group, a `{` that is not a quantifier, `\c` without a letter, an unknown `(?` form), yields
 *     nothing (no characters, no strings), which only means the detector runs as before;
 *   - character classes (but small explicit ones for `leadingStrings`), `.`, class and control
 *     escapes (`\d`, `\n`, …), backreferences, `\x`/`\u`/`\c` escapes and lookarounds contribute
 *     nothing, and end a leading string.
 *
 * Imports nothing: part of the hook's cedar-free graph (`@swayantra/policy/classify`).
 */

/**
 * The pattern, as far as these readings need it. `src` (17 Oct 2026, for `anchorOf`) is the source of an
 * atom that consumes exactly one code unit, so it can be compiled alone to test one character against it.
 */
type Node =
  | { k: 'char'; c: string; src: string }
  /** A class: its characters when it is a short list of plain characters, else null. */
  | { k: 'set'; chars: string[] | null; src: string }
  /** Consumes something this reader does not follow (`.`, `\d`, a backreference, …); `src` only when it is one code unit. */
  | { k: 'other'; src?: string }
  /** Consumes nothing: `^` (`caret`), `$`, `\b`, `\B`, lookarounds. */
  | { k: 'zero'; caret?: boolean }
  /** `mod`: a modifier group (`(?i:…)`), whose atoms do not read as the pattern's flags say. */
  | { k: 'group'; alts: Node[][]; mod?: boolean }
  | { k: 'rep'; node: Node; min: number; max: number };

const isLetter = (c: string) => (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
const isDigit = (c: string) => c >= '0' && c <= '9';
const isHex = (c: string | undefined) => c !== undefined && /^[0-9A-Fa-f]$/.test(c);
/** An ASCII character that is neither a letter nor a control character: it matches only itself. */
const countable = (c: string) => c.length === 1 && c > ' ' && c <= '~' && !isLetter(c);
/** A printable ASCII character, letters included. */
const printable = (c: string) => c.length === 1 && c >= ' ' && c <= '~';
const lower = (c: string) => (c >= 'A' && c <= 'Z' ? String.fromCharCode(c.charCodeAt(0) + 32) : c);

/** Syntax the reader does not know: the regex yields nothing. */
class Unreadable extends Error {}

/**
 * The characters of a class body (between `[` and `]`) when it is a short list of plain characters, else null: printable
 * ASCII characters other than `^`, `[` and `\`; escaped punctuation (`\-`, `\.`: the character itself without `u`); and
 * a `-` as the first or last item, which is a literal there (17 Oct 2026: `[\-_]` and `[_-]`, which the context
 * rules use between `api` and `key`, read as `-` and `_`). A range, a negation, a class escape (`\w`, and `\b`, which is
 * a backspace in a class) or anything else: null.
 */
function plainClass(body: string): string[] | null {
  if (body.length === 0 || body.length > 16) return null;
  const items: string[] = [];
  for (let i = 0; i < body.length; i++) {
    const c = body[i]!;
    if (c === '\\') {
      const e = body[i + 1];
      if (e === undefined || !countable(e)) return null;
      items.push(e);
      i += 1;
      continue;
    }
    if (c === '-') {
      if (i !== 0 && i !== body.length - 1) return null;
      items.push(c);
      continue;
    }
    if (c === '^' || c === '[' || !printable(c)) return null;
    items.push(c);
  }
  return items.length <= 8 ? items : null;
}

/** The regex as alternatives of node sequences, or null when it cannot be read. */
/**
 * Parsed patterns by regex (17 Oct 2026): `requiredChars`, `leadingStrings` and `anchorOf` read the same
 * tree, which none of them changes, and a regex's source and flags never change, so each regex is read once.
 */
const parsed = new WeakMap<object, Node[][] | null>();

function parse(re: RegExp): Node[][] | null {
  const cacheable = typeof re === 'object' && re !== null;
  if (cacheable && parsed.has(re)) return parsed.get(re)!;
  let out: Node[][] | null = null;
  try {
    const { flags, source } = re;
    if (typeof flags === 'string' && typeof source === 'string' && !flags.includes('u') && !flags.includes('v')) {
      const r = new Reader(source);
      const alts = r.disjunction();
      out = r.i === source.length ? alts : null;
    }
  } catch {
    out = null;
  }
  if (cacheable) parsed.set(re, out);
  return out;
}

/**
 * The ASCII digits and punctuation every match of `re` contains, sorted. Never throws: anything it
 * cannot read (including something that is not a RegExp) is no characters.
 */
export function requiredChars(re: RegExp): string[] {
  const alts = parse(re);
  return alts ? [...requiredOf(alts)].sort() : [];
}

function requiredOf(alts: Node[][]): Set<string> {
  const each = alts.map((seq) => {
    const req = new Set<string>();
    for (const n of seq) for (const c of requiredOfNode(n)) req.add(c);
    return req;
  });
  const [first, ...rest] = each;
  return new Set([...(first ?? [])].filter((c) => rest.every((r) => r.has(c))));
}

function requiredOfNode(n: Node): Set<string> {
  if (n.k === 'char') return countable(n.c) ? new Set([n.c]) : new Set();
  if (n.k === 'group') return requiredOf(n.alts);
  if (n.k === 'rep') return n.min >= 1 ? requiredOfNode(n.node) : new Set();
  return new Set();
}

/** At most this many leading strings are followed; past it they stop growing (shorter strings stay true). */
const MAX_LEADS = 64;

interface Lead {
  s: string;
  /** True while `s` is everything the sequence so far consumes, so the next literal extends it. */
  open: boolean;
}

/**
 * Lower-cased strings, one of which every match of `re` starts with (ASCII case-insensitively),
 * sorted and without duplicates; null when that cannot be said (a match could start with
 * anything). Never throws.
 */
export function leadingStrings(re: RegExp): string[] | null {
  const alts = parse(re);
  if (!alts) return null;
  const leads = leadsOfAlts([{ s: '', open: true }], alts);
  const out = [...new Set(leads.map((l) => l.s))].sort();
  return out.length > 0 && out.every((s) => s.length > 0) ? out : null;
}

/** `from` followed by one of `alts`. */
function leadsOfAlts(from: Lead[], alts: Node[][]): Lead[] {
  const out: Lead[] = [];
  for (const seq of alts) {
    let cur = from;
    for (const n of seq) cur = leadsOfNode(cur, n);
    out.push(...cur);
  }
  return capped(out);
}

function leadsOfNode(cur: Lead[], n: Node): Lead[] {
  switch (n.k) {
    case 'zero':
      return cur;
    case 'char':
      return printable(n.c) ? capped(cur.map((l) => (l.open ? { s: l.s + lower(n.c), open: true } : l))) : close(cur);
    case 'set':
      if (!n.chars) return close(cur);
      return capped(cur.flatMap((l) => (l.open ? [...new Set(n.chars!.map(lower))].map((c) => ({ s: l.s + c, open: true })) : [l])));
    case 'other':
      return close(cur);
    case 'group':
      return capped(cur.flatMap((l) => (l.open ? leadsOfAlts([l], n.alts) : [l])));
    case 'rep': {
      if (n.max === 0) return cur;
      if (n.min === 1 && n.max === 1) return leadsOfNode(cur, n.node);
      // Optional once: with or without it.
      if (n.min === 0 && n.max === 1) return capped(cur.flatMap((l) => (l.open ? [l, ...leadsOfNode([l], n.node)] : [l])));
      // Once at least, maybe more: what one repetition starts with, then unknown.
      if (n.min >= 1) return close(leadsOfNode(cur, n.node));
      // Zero or more: unknown from here.
      return close(cur);
    }
  }
}

// ---------------------------------------------------------------------------
// Anchors: where a match can start, given where a keyword starts
// ---------------------------------------------------------------------------

/**
 * What one alternative of a pattern can consume before the keyword its matches hold: `a` code units of anything
 * (aMin..aMax), then `run` (one atom repeated `min`..`max` times, `max` Infinity when unbounded), then `b` code units of
 * anything (bMin..bMax). With `run` null, the whole stretch is aMin..aMax code units.
 */
export interface AnchorPrefix {
  aMin: number;
  aMax: number;
  run: { atom: string; min: number; max: number } | null;
  bMin: number;
  bMax: number;
}

/** A way a match can start: at the string's start only (`atStart`, from a leading `^`), on a character `atom` matches (null: any). */
export interface AnchorFirst {
  atStart: boolean;
  atom: string | null;
}

/**
 * Where every match of a regex can start (17 Oct 2026): `anchorOf`.
 *
 * For a match of the regex in a string S that starts at p, there are a prefix P in `prefixes` and a position q at or
 * after p where one of the keywords starts (ASCII case-insensitively), such that S[p, q) is what P describes; and one
 * term of `first` holds at p. An atom is the source of a one-code-unit pattern (`[^0-9A-Za-z]`, `\w`, `@`), to be tested
 * with `atomFlags` (the pattern's `i` and `s`). Every match is at least one code unit long (it holds a keyword).
 */
export interface Anchor {
  prefixes: AnchorPrefix[];
  first: AnchorFirst[];
  atomFlags: string;
  /** The most code units a match consumes, read from the pattern (lookarounds consume none); Infinity when unbounded. */
  maxWidth: number;
  /** Necessary consuming suffix, starting at the keyword; assertions are omitted (a superset). */
  suffix?: string;
}

/**
 * What `requiredChars` and `anchorOf` read from one pattern with one keyword list, computed ahead of time for the
 * built-in detectors (`scripts/gen-regex-readings.ts`, `./regex-readings.generated.ts`).
 */
export interface RegexReading {
  id: string;
  flags: string;
  source: string;
  keywords: readonly string[];
  required: readonly string[];
  anchor: Anchor | null;
  /** Each atom of the anchor with its ASCII table (`atomAsciiTable`) as 32 hex digits, code 0 first: 4 bits a hex digit, low bit first. */
  tables: Readonly<Record<string, string>>;
}

/** `atomAsciiTable`'s answer as 32 hex digits (`RegexReading.tables`), and back. */
export function asciiTableHex(t: Uint8Array): string {
  let out = '';
  for (let c = 0; c < 128; c += 4) out += ((t[c]! & 1) | ((t[c + 1]! & 1) << 1) | ((t[c + 2]! & 1) << 2) | ((t[c + 3]! & 1) << 3)).toString(16);
  return out;
}

export function asciiTableOfHex(hex: string): Uint8Array | null {
  if (typeof hex !== 'string' || hex.length !== 32) return null;
  const t = new Uint8Array(128);
  for (let k = 0; k < 32; k++) {
    const v = parseInt(hex[k]!, 16);
    if (!(v >= 0 && v <= 15)) return null;
    for (let b = 0; b < 4; b++) t[4 * k + b] = (v >> b) & 1;
  }
  return t;
}

/** Limits that keep an anchor tight enough to be worth using (and its analysis small). */
const ANCHOR_MAX_LEAD = 256;
const ANCHOR_MAX_TAIL_SPREAD = 64;
const ANCHOR_MAX_PREFIXES = 32;
const ANCHOR_MAX_FIRST = 64;
const ANCHOR_FIRST_BUDGET = 4_000;

/** Single-alternative groups (and `{1}` repetitions) inlined: they match exactly as their contents in sequence. */
function flatten(seq: readonly Node[]): Node[] {
  const out: Node[] = [];
  for (const n of seq) {
    if (n.k === 'group' && n.alts.length === 1) out.push(...flatten(n.alts[0]!));
    else if (n.k === 'rep' && n.min === 1 && n.max === 1) out.push(...flatten([n.node]));
    else out.push(n);
  }
  return out;
}

const isAtom = (n: Node): n is Node & { src: string } => (n.k === 'char' || n.k === 'set' || n.k === 'other') && typeof n.src === 'string';

/** [min, max] code units `n` consumes (max Infinity when unbounded); null when unknown (a backreference). */
function widthOf(n: Node): [number, number] | null {
  switch (n.k) {
    case 'zero':
      return [0, 0];
    case 'char':
    case 'set':
      return [1, 1];
    case 'other':
      return n.src === undefined ? null : [1, 1];
    case 'group': {
      let lo = Infinity;
      let hi = 0;
      for (const alt of n.alts) {
        const w = widthOfSeq(alt);
        if (!w) return null;
        lo = Math.min(lo, w[0]);
        hi = Math.max(hi, w[1]);
      }
      return n.alts.length === 0 ? [0, 0] : [lo, hi];
    }
    case 'rep': {
      const w = widthOf(n.node);
      if (!w) return null;
      if (n.max === 0 || w[1] === 0) return [n.min * w[0], 0];
      return [n.min * w[0], n.max === Infinity || w[1] === Infinity ? Infinity : n.max * w[1]];
    }
  }
}

function widthOfSeq(seq: readonly Node[]): [number, number] | null {
  let lo = 0;
  let hi = 0;
  for (const n of seq) {
    const w = widthOf(n);
    if (!w) return null;
    lo += w[0];
    hi += w[1];
  }
  return [lo, hi];
}

/** True when every match of `seq` starts with one of `kws` (lower-cased ASCII), ASCII case-insensitively. */
function ledBy(seq: readonly Node[], kws: readonly string[]): boolean {
  // As `leadsOfAlts` over the one sequence, stopping once no lead is open (the rest leaves closed leads as they are),
  // or once a closed lead starts with no keyword (it stays that way).
  const starts = (l: Lead) => kws.some((k) => l.s.startsWith(k));
  let cur: Lead[] = [{ s: '', open: true }];
  for (const n of seq) {
    cur = leadsOfNode(cur, n);
    if (cur.some((l) => !l.open && !starts(l))) return false;
    if (!cur.some((l) => l.open)) break;
  }
  cur = capped(cur);
  return cur.length > 0 && cur.every(starts);
}

/** The prefix spec of `nodes` (what comes before the keyword), or null when it is not of the form a · run · b. */
function prefixSpec(nodes: readonly Node[]): AnchorPrefix | null {
  let runAt = -1;
  let best = -1;
  nodes.forEach((n, i) => {
    if (n.k === 'rep' && isAtom(n.node) && n.max >= best && n.max > 0) {
      best = n.max;
      runAt = i;
    }
  });
  if (runAt < 0) {
    const w = widthOfSeq(nodes);
    if (!w || w[1] > ANCHOR_MAX_LEAD) return null;
    return { aMin: w[0], aMax: w[1], run: null, bMin: 0, bMax: 0 };
  }
  const a = widthOfSeq(nodes.slice(0, runAt));
  const b = widthOfSeq(nodes.slice(runAt + 1));
  if (!a || !b || a[1] > ANCHOR_MAX_LEAD || b[1] - b[0] > ANCHOR_MAX_TAIL_SPREAD || b[1] === Infinity) return null;
  const r = nodes[runAt] as Extract<Node, { k: 'rep' }>;
  return { aMin: a[0], aMax: a[1], run: { atom: (r.node as { src: string }).src, min: r.min, max: r.max }, bMin: b[0], bMax: b[1] };
}

/** Consuming syntax only: omitting assertions widens the language; unknown syntax disables this filter. */
function consumingSource(seq: readonly Node[]): string | null {
  const parts: string[] = [];
  for (const n of seq) {
    if (n.k === 'zero') continue;
    if (isAtom(n)) { parts.push(n.src); continue; }
    if (n.k === 'group') {
      if (n.mod) return null;
      const alts = n.alts.map(consumingSource);
      if (alts.some((s) => s === null)) return null;
      parts.push(`(?:${alts.join('|')})`);
    } else if (n.k === 'rep') {
      const body = consumingSource([n.node]);
      if (body === null) return null;
      parts.push(`(?:${body}){${n.min},${n.max === Infinity ? '' : n.max}}`);
    } else return null; // Backreferences and unknown syntax cannot supply a necessary suffix.
  }
  return parts.join('');
}

/**
 * Split an alternative where every match of the rest starts with a keyword. When necessary, distribute one
 * alternation group over the sequence (`a(?:b|c)d` becomes `abd` and `acd`). Null when no split works.
 */
function splitAlternative(seq: readonly Node[], kws: readonly string[], depth: number, suffixes: Array<string | null>): AnchorPrefix[] | null {
  const s = flatten(seq);
  for (let j = 0; j < s.length; j++) {
    if (!ledBy(s.slice(j), kws)) continue;
    const spec = prefixSpec(s.slice(0, j));
    if (spec) { suffixes.push(consumingSource(s.slice(j))); return [spec]; }
  }
  if (depth >= 3) return null;
  const g = s.findIndex((n) => n.k === 'group' && n.alts.length > 1);
  if (g < 0) return null;
  const out: AnchorPrefix[] = [];
  for (const alt of (s[g] as Extract<Node, { k: 'group' }>).alts) {
    const r = splitAlternative([...s.slice(0, g), ...alt, ...s.slice(g + 1)], kws, depth + 1, suffixes);
    if (!r) return null;
    out.push(...r);
    if (out.length > ANCHOR_MAX_PREFIXES) return null;
  }
  return out;
}

/** The ways a match can start (see `AnchorFirst`), or null past the budget. */
function firstTerms(alts: Node[][], multiline: boolean): AnchorFirst[] | null {
  const out = new Map<string, AnchorFirst>();
  let budget = ANCHOR_FIRST_BUDGET;
  const add = (atStart: boolean, atom: string | null) => out.set(`${atStart ? 1 : 0}${atom === null ? '' : `:${atom}`}`, { atStart, atom });
  // Every path through `nodes[i..]`, from a match start (`atStart`: a `^` has held there): the first atom it consumes.
  const walk = (nodes: readonly Node[], i: number, atStart: boolean): boolean => {
    if (--budget < 0) return false;
    for (; i < nodes.length; i++) {
      const n = nodes[i]!;
      if (n.k === 'zero') {
        // Without `m`, `^` holds only at the string's start; with it, also after a line terminator (not narrowed).
        if (n.caret && !multiline) atStart = true;
        continue;
      }
      if (n.k === 'char' || n.k === 'set') {
        add(atStart, n.src);
        return true;
      }
      if (n.k === 'other') {
        if (n.src !== undefined) {
          add(atStart, n.src);
          return true;
        }
        // A backreference: it may consume anything, or nothing.
        add(atStart, null);
        continue;
      }
      const rest = nodes.slice(i + 1);
      if (n.k === 'group') {
        for (const alt of n.alts) if (!walk([...alt, ...rest], 0, atStart)) return false;
        return true;
      }
      if (n.max === 0) continue;
      const again: Node[] = n.max === 1 ? rest : [{ k: 'rep', node: n.node, min: Math.max(0, n.min - 1), max: n.max - 1 }, ...rest];
      if (!walk([n.node, ...again], 0, atStart)) return false;
      return n.min === 0 ? walk(rest, 0, atStart) : true;
    }
    // The path ends having consumed nothing more: no character starts it.
    return true;
  };
  for (const seq of alts) if (!walk(seq, 0, false)) return null;
  return out.size > ANCHOR_MAX_FIRST ? null : [...out.values()];
}

const WHITESPACE_ASCII = [9, 10, 11, 12, 13, 32];
const isWordCode = (c: number) => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
const hexValue = (s: string) => (/^[0-9A-Fa-f]+$/.test(s) ? parseInt(s, 16) : -1);

/**
 * The escape at `src[i]` (a backslash) as one code unit, or a class escape (`\d`, `\D`, `\w`, `\W`, `\s`, `\S`) as a
 * set of ASCII codes with its complement flag; `inClass` reads `\b` as a backspace. Null for what is not evaluated
 * here (digits, which may be octal or backreferences; `\c` without a letter). Returns [value, characters read].
 */
function escapeValue(src: string, i: number, inClass: boolean): [number | { codes: (c: number) => boolean }, number] | null {
  const e = src[i + 1];
  if (e === undefined) return null;
  switch (e) {
    case 'd':
      return [{ codes: (c) => c >= 48 && c <= 57 }, 2];
    case 'D':
      return [{ codes: (c) => !(c >= 48 && c <= 57) }, 2];
    case 'w':
      return [{ codes: isWordCode }, 2];
    case 'W':
      return [{ codes: (c) => !isWordCode(c) }, 2];
    case 's':
      return [{ codes: (c) => WHITESPACE_ASCII.includes(c) }, 2];
    case 'S':
      return [{ codes: (c) => !WHITESPACE_ASCII.includes(c) }, 2];
    case 'n':
      return [10, 2];
    case 'r':
      return [13, 2];
    case 't':
      return [9, 2];
    case 'v':
      return [11, 2];
    case 'f':
      return [12, 2];
    case 'b':
      return inClass ? [8, 2] : null;
    case 'c': {
      const l = src[i + 2];
      return l !== undefined && isLetter(l) ? [l.charCodeAt(0) % 32, 3] : null;
    }
    case 'x': {
      const v = hexValue(src.slice(i + 2, i + 4));
      return v >= 0 && src.slice(i + 2, i + 4).length === 2 ? [v, 4] : [120, 2];
    }
    case 'u': {
      const v = hexValue(src.slice(i + 2, i + 6));
      return v >= 0 && src.slice(i + 2, i + 6).length === 4 ? [v, 6] : [117, 2];
    }
    default:
      // Digits are octal escapes or backreferences: not evaluated. Anything else is itself (an identity escape without `u`).
      return isDigit(e) || e.charCodeAt(0) > 0xffff ? null : [e.charCodeAt(0), 2];
  }
}

/**
 * Whether each ASCII code unit matches an anchor atom (`Anchor`): `out[c]` is 1 or 0, evaluated here without the regex
 * engine for the syntax the patterns use (a literal, `.`, an escape, a class of literals, escapes and ranges, negated or
 * not), with `i` as ECMAScript reads it without `u`: an ASCII code unit matches when it, or its other case for a letter,
 * is in the set (a character outside ASCII never canonicalises into ASCII), and a negated class is that set's complement.
 * Null for anything else (the engine is asked instead). `test/secrets-required-chars.test.ts` checks it against the
 * regex engine for every atom of every built-in detector and for random classes.
 */
export function atomAsciiTable(src: string, flags: string): Uint8Array | null {
  const icase = flags.includes('i');
  const set = new Uint8Array(128);
  const addCode = (c: number) => {
    if (c >= 0 && c < 128) set[c] = 1;
  };
  const addRange = (lo: number, hi: number) => {
    for (let c = Math.max(0, lo); c <= Math.min(127, hi); c++) set[c] = 1;
  };
  const addClass = (f: (c: number) => boolean) => {
    for (let c = 0; c < 128; c++) if (f(c)) set[c] = 1;
  };
  let negate = false;
  if (src === '.') {
    const dotAll = flags.includes('s');
    for (let c = 0; c < 128; c++) set[c] = dotAll || (c !== 10 && c !== 13) ? 1 : 0;
    return set;
  }
  if (src.length === 1) addCode(src.charCodeAt(0));
  else if (src[0] === '\\') {
    const v = escapeValue(src, 0, false);
    if (!v || v[1] !== src.length) return null;
    if (typeof v[0] === 'number') addCode(v[0]);
    else addClass(v[0].codes);
  } else if (src[0] === '[' && src[src.length - 1] === ']' && src.length >= 2) {
    let i = 1;
    const end = src.length - 1;
    if (src[i] === '^') {
      negate = true;
      i += 1;
    }
    // One class atom at i: a code unit, or a class escape; null when not evaluated.
    const atomAt = (k: number): [number | { codes: (c: number) => boolean }, number] | null => {
      const ch = src[k]!;
      if (ch === '\\') return escapeValue(src, k, true);
      // The reader closes a class at its first unescaped `]`, so one inside the body is not this reader's syntax.
      if (ch === ']') return null;
      return [src.charCodeAt(k), 1];
    };
    while (i < end) {
      const a = atomAt(i);
      if (!a) return null;
      const next = i + a[1];
      // A range `x-y` (a `-` after an atom, followed by an atom before the end).
      if (src[next] === '-' && next + 1 < end) {
        const b = atomAt(next + 1);
        if (!b) return null;
        if (typeof a[0] !== 'number' || typeof b[0] !== 'number') return null;
        if (a[0] > b[0]) return null;
        addRange(a[0], b[0]);
        i = next + 1 + b[1];
        continue;
      }
      if (typeof a[0] === 'number') addCode(a[0]);
      else addClass(a[0].codes);
      i = next;
    }
    if (i !== end) return null;
  } else return null;
  const out = new Uint8Array(128);
  for (let c = 0; c < 128; c++) {
    let hit = set[c] === 1;
    if (!hit && icase && ((c >= 65 && c <= 90) || (c >= 97 && c <= 122))) hit = set[c ^ 0x20] === 1;
    out[c] = hit !== negate ? 1 : 0;
  }
  return out;
}

function hasModifierGroup(alts: readonly Node[][]): boolean {
  const inNode = (n: Node): boolean => (n.k === 'group' ? n.mod === true || hasModifierGroup(n.alts) : n.k === 'rep' ? inNode(n.node) : false);
  return alts.some((seq) => seq.some(inNode));
}

/**
 * Where every match of `re` can start, from where one of `keywords` starts (see `Anchor`); null when the pattern does
 * not read as one (or more) bounded lead, at most one repeated atom, then a part every match of which starts with a
 * keyword. Never throws. Null for a regex with the `u` or `v` flag, a modifier group, or syntax the reader does not know,
 * which only means the engine runs the detector as before.
 */
export function anchorOf(re: RegExp, keywords: readonly string[]): Anchor | null {
  try {
    const alts = parse(re);
    if (!alts || hasModifierGroup(alts)) return null;
    const kws = keywords.filter((k) => typeof k === 'string' && k.length > 0).map((k) => [...k].map(lower).join(''));
    if (kws.length === 0) return null;
    const prefixes: AnchorPrefix[] = [];
    const suffixes: Array<string | null> = [];
    const seen = new Set<string>();
    for (const seq of alts) {
      const ps = splitAlternative(seq, kws, 0, suffixes);
      if (!ps) return null;
      for (const p of ps) {
        const key = JSON.stringify(p);
        if (!seen.has(key)) {
          seen.add(key);
          prefixes.push(p);
        }
      }
      if (prefixes.length > ANCHOR_MAX_PREFIXES) return null;
    }
    const first = firstTerms(alts, re.flags.includes('m'));
    if (!first || first.length === 0) return null;
    const atomFlags = `${re.flags.includes('i') ? 'i' : ''}${re.flags.includes('s') ? 's' : ''}`;
    const width = widthOf({ k: 'group', alts });
    // Variable prefixes otherwise try a full regex at every keyword-like word.
    // The suffix rejects impossible followers before walking backwards through
    // that prefix. Dropping assertions only widens it; the original regex still
    // decides every finding. Fixed-prefix detectors need no extra regex pass.
    const suffix = prefixes.some((p) => p.run !== null) && suffixes.length > 0 && suffixes.every((s) => s !== null)
      ? `(?:${[...new Set(suffixes)].join('|')})` : null;
    return { prefixes, first, atomFlags, maxWidth: width ? width[1] : Infinity, ...(suffix && suffix.length <= 20_000 ? { suffix } : {}) };
  } catch {
    return null;
  }
}

const close = (cur: Lead[]): Lead[] => cur.map((l) => (l.open ? { s: l.s, open: false } : l));
/** Duplicates dropped; too many strings: stop growing them (each is still a true prefix). */
function capped(cur: Lead[]): Lead[] {
  const seen = new Set<string>();
  const out: Lead[] = [];
  for (const l of cur) {
    const key = `${l.open ? 1 : 0}${l.s}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(l);
  }
  return out.length > MAX_LEADS ? close(out) : out;
}

class Reader {
  i = 0;
  constructor(readonly src: string) {}

  private fail(): never {
    throw new Unreadable();
  }

  /** `a|b|…`. */
  disjunction(): Node[][] {
    const alts: Node[][] = [this.alternative()];
    while (this.src[this.i] === '|') {
      this.i += 1;
      alts.push(this.alternative());
    }
    return alts;
  }

  /** A sequence of terms, each with its quantifier. */
  private alternative(): Node[] {
    const seq: Node[] = [];
    while (this.i < this.src.length && this.src[this.i] !== '|' && this.src[this.i] !== ')') {
      const atom = this.term();
      const q = this.quantifier();
      seq.push(q === null ? atom : { k: 'rep', node: atom, min: q[0], max: q[1] });
    }
    return seq;
  }

  /** One atom or assertion. */
  private term(): Node {
    const s = this.src;
    const c = s[this.i]!;
    if (c === '^' || c === '$') {
      this.i += 1;
      return c === '^' ? { k: 'zero', caret: true } : { k: 'zero' };
    }
    if (c === '.') {
      this.i += 1;
      return { k: 'other', src: '.' };
    }
    if (c === '\\') return this.escape();
    if (c === '[') return this.charClass();
    if (c === '(') return this.group();
    // A quantifier with nothing to repeat, or a `{` that is not a quantifier: not read.
    if (c === '*' || c === '+' || c === '?' || c === '{') this.fail();
    this.i += 1;
    // `]` and `}` on their own are literals (Annex B); they are not followed.
    return c === ']' || c === '}' ? { k: 'other', src: c } : { k: 'char', c, src: c };
  }

  private escape(): Node {
    const s = this.src;
    const start = this.i;
    const e = s[this.i + 1];
    if (e === undefined) this.fail();
    this.i += 2;
    if (e === 'b' || e === 'B') return { k: 'zero' };
    if (e === 'x') {
      if (isHex(s[this.i]) && isHex(s[this.i + 1])) this.i += 2;
      return { k: 'other', src: s.slice(start, this.i) };
    }
    if (e === 'u') {
      if ([0, 1, 2, 3].every((k) => isHex(s[this.i + k]))) this.i += 4;
      return { k: 'other', src: s.slice(start, this.i) };
    }
    if (e === 'c') {
      const l = s[this.i];
      if (l === undefined || !isLetter(l)) this.fail();
      this.i += 1;
      return { k: 'other', src: s.slice(start, this.i) };
    }
    if (isDigit(e)) {
      // A backreference, `\0` or a legacy octal escape: nothing certain.
      while (isDigit(s[this.i] ?? '')) this.i += 1;
      return { k: 'other' };
    }
    if (e === 'k' && s[this.i] === '<') {
      const close = s.indexOf('>', this.i);
      if (close < 0) this.fail();
      this.i = close + 1;
      return { k: 'other' };
    }
    // Class and control escapes and escaped letters: not followed. Escaped punctuation is itself. Each is one code
    // unit without `u` (`\d`, `\w`, `\s`, `\n`, `\t`, an identity escape such as `\/` or `\a`).
    const src = s.slice(start, this.i);
    return countable(e) ? { k: 'char', c: e, src } : { k: 'other', src };
  }

  /**
   * `[…]`, as JavaScript reads it without `u`: `]` right after `[` or `[^` closes it (an empty
   * class). Its characters are kept only for a short list of plain characters (no `^`, range,
   * escape or `[`).
   */
  private charClass(): Node {
    const s = this.src;
    const open = this.i;
    this.i += 1;
    if (s[this.i] === '^') this.i += 1;
    while (this.i < s.length) {
      const c = s[this.i]!;
      if (c === '\\') {
        this.i += 2;
        continue;
      }
      this.i += 1;
      if (c === ']') return { k: 'set', chars: plainClass(s.slice(open + 1, this.i - 1)), src: s.slice(open, this.i) };
    }
    this.fail();
  }

  private group(): Node {
    const s = this.src;
    this.i += 1;
    let assertion = false;
    let mod = false;
    if (s[this.i] === '?') {
      const rest = s.slice(this.i + 1, this.i + 3);
      if (rest.startsWith('=') || rest.startsWith('!')) {
        assertion = true;
        this.i += 2;
      } else if (rest === '<=' || rest === '<!') {
        assertion = true;
        this.i += 3;
      } else if (rest.startsWith(':')) this.i += 2;
      else if (rest.startsWith('<')) {
        const close = s.indexOf('>', this.i);
        if (close < 0 || !/^[A-Za-z_$][\w$]*$/.test(s.slice(this.i + 2, close))) this.fail();
        this.i = close + 1;
      } else {
        // Modifiers (`(?i:…)`, `(?-i:…)`, `(?ims-s:…)`): they change letters, `.`, `^` and `$` only.
        const m = /^\?[ims]*(?:-[ims]*)?:/.exec(s.slice(this.i));
        if (!m || m[0] === '?-:' || m[0] === '?:') this.fail();
        this.i += m[0].length;
        mod = true;
      }
    }
    const alts = this.disjunction();
    if (s[this.i] !== ')') this.fail();
    this.i += 1;
    return assertion ? { k: 'zero' } : mod ? { k: 'group', alts, mod } : { k: 'group', alts };
  }

  /** The quantifier at the reader as [min, max] (max Infinity when unbounded), or null; consumes it and a lazy `?`. */
  private quantifier(): [number, number] | null {
    const s = this.src;
    const c = s[this.i];
    let q: [number, number];
    if (c === '*') q = [0, Infinity];
    else if (c === '?') q = [0, 1];
    else if (c === '+') q = [1, Infinity];
    else if (c === '{') {
      const m = /^\{(\d+)(?:(,)(\d*))?\}/.exec(s.slice(this.i, this.i + 32));
      // A `{` that is not a quantifier is a literal (Annex B): the next term refuses it.
      if (!m) return null;
      const min = Number(m[1]);
      q = [min, m[2] === undefined ? min : m[3] === '' ? Infinity : Number(m[3])];
      this.i += m[0].length - 1;
    } else return null;
    this.i += 1;
    if (s[this.i] === '?') this.i += 1;
    return q;
  }
}
