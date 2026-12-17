/**
 * RE2 to JavaScript regex translation.
 *
 * Upstream secret rules (Gitleaks, Betterleaks) and our clean-room rules are
 * written in RE2 syntax: Go's `regexp/syntax` with Perl flags. RE2 runs in
 * linear time; JavaScript's backtracking engine does not, so every pattern is
 * parsed here into a small tree, which the ReDoS check (`redos.ts`) inspects
 * and which renders to an equivalent JavaScript source.
 *
 * What the translation does:
 *   - flags `i`, `s`, `m` and `U`, global (`(?i)` at the start), mid-group
 *     (`a(?i)b`, to the end of the group) or scoped (`(?i:…)`, `(?-i:…)`),
 *     are applied in the tree, so the output needs no flag but `g`: case
 *     folding expands letters into classes (`[kK]`), `s` makes `.` match
 *     `\n`, `m` turns `^`/`$` into line assertions, `U` swaps greediness;
 *   - `(?P<name>…)` becomes `(?<name>…)`;
 *   - `\A` and `\z`, POSIX classes (`[[:alnum:]]`, `[[:^space:]]`), `\Q…\E`,
 *     `\x{…}`, octal escapes and RE2's ASCII `\s` (`[\t\n\f\r ]`) are rendered
 *     exactly;
 *   - `.` without `s` is `[^\n]` (RE2's meaning; JavaScript's `.` also excludes
 *     `\r`, U+2028 and U+2029).
 *
 * What it refuses, with a reason: lookarounds and backreferences (not RE2),
 * Unicode classes (`\p{…}`, which need the `u` flag), characters outside the
 * Basic Multilingual Plane, `\C`, invalid escapes, nested repetition operators
 * (`a**`) and repeat counts above 1,000, as Go's parser does.
 *
 * Case folding is simple folding for ASCII; outside ASCII it uses the
 * single-character `toLowerCase`/`toUpperCase` pairs, and folds a range only
 * when it spans at most 4,096 code points.
 */

export type Ranges = Array<[number, number]>;

export type Re2Node =
  | { t: 'empty' }
  | { t: 'set'; ranges: Ranges }
  | { t: 'assert'; kind: 'textStart' | 'textEnd' | 'lineStart' | 'lineEnd' | 'wordb' | 'nwordb' }
  | { t: 'seq'; items: Re2Node[] }
  | { t: 'alt'; branches: Re2Node[] }
  | { t: 'group'; capture: boolean; name?: string; body: Re2Node }
  | { t: 'repeat'; body: Re2Node; min: number; max: number; lazy: boolean };

export class Re2Error extends Error {
  constructor(message: string, readonly pattern: string, readonly at: number) {
    super(`${message} at offset ${at}`);
    this.name = 'Re2Error';
  }
}

const MAX_CP = 0xffff;
const MAX_REPEAT = 1000;
const FOLD_SPAN_LIMIT = 4096;

// ── character sets ────────────────────────────────────────────────────────────

export function normalize(ranges: Ranges): Ranges {
  const sorted = ranges.map(([a, b]) => [a, b] as [number, number]).sort((x, y) => x[0] - y[0] || x[1] - y[1]);
  const out: Ranges = [];
  for (const r of sorted) {
    const last = out[out.length - 1];
    if (last && r[0] <= last[1] + 1) last[1] = Math.max(last[1], r[1]);
    else out.push([r[0], r[1]]);
  }
  return out;
}

export function union(...sets: Ranges[]): Ranges {
  return normalize(sets.flat());
}

export function complement(ranges: Ranges): Ranges {
  const out: Ranges = [];
  let next = 0;
  for (const [a, b] of normalize(ranges)) {
    if (a > next) out.push([next, a - 1]);
    next = b + 1;
  }
  if (next <= MAX_CP) out.push([next, MAX_CP]);
  return out;
}

export function intersects(x: Ranges, y: Ranges): boolean {
  let i = 0;
  let j = 0;
  while (i < x.length && j < y.length) {
    const [a1, b1] = x[i]!;
    const [a2, b2] = y[j]!;
    if (a1 <= b2 && a2 <= b1) return true;
    if (b1 < b2) i += 1;
    else j += 1;
  }
  return false;
}

export function sameSet(x: Ranges, y: Ranges): boolean {
  const a = normalize(x);
  const b = normalize(y);
  return a.length === b.length && a.every(([lo, hi], i) => lo === b[i]![0] && hi === b[i]![1]);
}

function single(cp: number): Ranges {
  return [[cp, cp]];
}

export function foldCase(ranges: Ranges): Ranges {
  const extra: Ranges = [];
  for (const [a, b] of ranges) {
    // ASCII letters: shift the overlap with a–z and A–Z.
    const lo = Math.max(a, 0x61);
    const hi = Math.min(b, 0x7a);
    if (lo <= hi) extra.push([lo - 0x20, hi - 0x20]);
    const ulo = Math.max(a, 0x41);
    const uhi = Math.min(b, 0x5a);
    if (ulo <= uhi) extra.push([ulo + 0x20, uhi + 0x20]);
    // Outside ASCII: single-character case pairs, for narrow ranges only.
    const nlo = Math.max(a, 0x80);
    if (nlo <= b && b - nlo < FOLD_SPAN_LIMIT) {
      for (let cp = nlo; cp <= b; cp += 1) {
        const ch = String.fromCharCode(cp);
        for (const other of [ch.toLowerCase(), ch.toUpperCase()]) {
          if (other.length === 1 && other !== ch) extra.push(single(other.charCodeAt(0))[0]!);
        }
      }
    }
  }
  return union(ranges, extra);
}

export const DIGIT: Ranges = [[0x30, 0x39]];
export const WORD: Ranges = [[0x30, 0x39], [0x41, 0x5a], [0x5f, 0x5f], [0x61, 0x7a]];
/** RE2's `\s`: ASCII only. */
export const SPACE: Ranges = [[0x09, 0x0a], [0x0c, 0x0d], [0x20, 0x20]];
export const ANY: Ranges = [[0, MAX_CP]];
const NEWLINE: Ranges = [[0x0a, 0x0a]];

const POSIX: Record<string, Ranges> = {
  alnum: [[0x30, 0x39], [0x41, 0x5a], [0x61, 0x7a]],
  alpha: [[0x41, 0x5a], [0x61, 0x7a]],
  ascii: [[0x00, 0x7f]],
  blank: [[0x09, 0x09], [0x20, 0x20]],
  cntrl: [[0x00, 0x1f], [0x7f, 0x7f]],
  digit: DIGIT,
  graph: [[0x21, 0x7e]],
  lower: [[0x61, 0x7a]],
  print: [[0x20, 0x7e]],
  punct: [[0x21, 0x2f], [0x3a, 0x40], [0x5b, 0x60], [0x7b, 0x7e]],
  space: [[0x09, 0x0d], [0x20, 0x20]],
  upper: [[0x41, 0x5a]],
  word: WORD,
  xdigit: [[0x30, 0x39], [0x41, 0x46], [0x61, 0x66]],
};

// ── parser ────────────────────────────────────────────────────────────────────

interface Flags {
  i: boolean;
  m: boolean;
  s: boolean;
  U: boolean;
}

export interface ParsedRe2 {
  ast: Re2Node;
  /** Number of capture groups. */
  groups: number;
}

class Parser {
  pos = 0;
  groups = 0;
  readonly names = new Set<string>();
  constructor(readonly src: string) {}

  fail(message: string, at = this.pos): never {
    throw new Re2Error(message, this.src, at);
  }

  peek(offset = 0): string | undefined {
    return this.src[this.pos + offset];
  }

  eat(s: string): boolean {
    if (this.src.startsWith(s, this.pos)) {
      this.pos += s.length;
      return true;
    }
    return false;
  }

  parseAlt(flags: Flags): Re2Node {
    const branches = [this.parseSeq(flags)];
    while (this.peek() === '|') {
      this.pos += 1;
      branches.push(this.parseSeq(flags));
    }
    return branches.length === 1 ? branches[0]! : { t: 'alt', branches };
  }

  /** Parses one alternation branch. `flags` is the enclosing group's, so `(?i)` reaches its end. */
  parseSeq(flags: Flags): Re2Node {
    const items: Re2Node[] = [];
    for (;;) {
      const ch = this.peek();
      if (ch === undefined || ch === '|' || ch === ')') break;
      const at = this.pos;
      if (ch === '\\' && this.peek(1) === 'Q') {
        // \Q…\E: each character is its own literal, so a repetition after \E applies to the last one, as in Go.
        const lits = this.parseQuoted(flags);
        if (lits.length === 0) continue;
        items.push(...lits.slice(0, -1), this.parseRepeats(lits[lits.length - 1]!, flags, at));
        continue;
      }
      if (ch === '*' || ch === '+' || ch === '?') this.fail('missing argument to repetition operator');
      if (ch === '{' && this.readRepeat(true) !== null) this.fail('missing argument to repetition operator');
      const atom = this.parseAtom(flags);
      if (atom === null) continue; // a flag group such as (?i)
      items.push(this.parseRepeats(atom, flags, at));
    }
    if (items.length === 0) return { t: 'empty' };
    return items.length === 1 ? items[0]! : { t: 'seq', items };
  }

  parseRepeats(atom: Re2Node, flags: Flags, at: number): Re2Node {
    const op = this.readRepeatOp();
    if (op === null) return atom;
    if (atom.t === 'assert') this.fail('repetition of an assertion', at);
    let lazy = this.eat('?');
    if (flags.U) lazy = !lazy;
    const node: Re2Node = { t: 'repeat', body: atom, min: op.min, max: op.max, lazy };
    const save = this.pos;
    if (this.readRepeatOp() !== null) this.fail('invalid nested repetition operator', save);
    return node;
  }

  readRepeatOp(): { min: number; max: number } | null {
    const ch = this.peek();
    if (ch === '*') { this.pos += 1; return { min: 0, max: Infinity }; }
    if (ch === '+') { this.pos += 1; return { min: 1, max: Infinity }; }
    if (ch === '?') { this.pos += 1; return { min: 0, max: 1 }; }
    if (ch === '{') return this.readRepeat(false);
    return null;
  }

  /** `{n}`, `{n,}` or `{n,m}`; anything else is a literal `{` (null). With `peekOnly` the position is kept. */
  readRepeat(peekOnly: boolean): { min: number; max: number } | null {
    const m = /^\{(\d+)(,(\d*))?\}/.exec(this.src.slice(this.pos));
    if (!m) return null;
    const min = Number(m[1]);
    const max = m[2] === undefined ? min : m[3] === '' ? Infinity : Number(m[3]);
    if (!peekOnly) {
      if (min > MAX_REPEAT || (max !== Infinity && max > MAX_REPEAT)) this.fail(`repeat count above ${MAX_REPEAT}`);
      if (max < min) this.fail('invalid repeat count');
      this.pos += m[0].length;
    }
    return { min, max };
  }

  lit(cp: number, flags: Flags): Re2Node {
    const ranges = single(cp);
    return { t: 'set', ranges: flags.i ? foldCase(ranges) : ranges };
  }

  parseAtom(flags: Flags): Re2Node | null {
    const ch = this.peek()!;
    const at = this.pos;
    if (ch === '(') return this.parseGroup(flags);
    if (ch === '[') return this.parseClass(flags);
    if (ch === '.') {
      this.pos += 1;
      return { t: 'set', ranges: flags.s ? ANY : complement(NEWLINE) };
    }
    if (ch === '^') {
      this.pos += 1;
      return { t: 'assert', kind: flags.m ? 'lineStart' : 'textStart' };
    }
    if (ch === '$') {
      this.pos += 1;
      return { t: 'assert', kind: flags.m ? 'lineEnd' : 'textEnd' };
    }
    if (ch === '\\') {
      const nx = this.peek(1);
      if (nx === 'A') { this.pos += 2; return { t: 'assert', kind: 'textStart' }; }
      if (nx === 'z') { this.pos += 2; return { t: 'assert', kind: 'textEnd' }; }
      if (nx === 'b') { this.pos += 2; return { t: 'assert', kind: 'wordb' }; }
      if (nx === 'B') { this.pos += 2; return { t: 'assert', kind: 'nwordb' }; }
      const esc = this.parseEscape();
      if (typeof esc === 'number') return this.lit(esc, flags);
      return { t: 'set', ranges: flags.i ? foldCase(esc) : esc };
    }
    if (ch === ')') this.fail('unexpected )');
    this.pos += ch.length;
    const cp = this.src.codePointAt(at)!;
    if (cp > MAX_CP) this.fail('character outside the Basic Multilingual Plane', at);
    return this.lit(cp, flags);
  }

  /** `\Q…\E` (or to the end of the pattern): the quoted characters as literals. */
  parseQuoted(flags: Flags): Re2Node[] {
    const at = this.pos;
    this.pos += 2;
    const end = this.src.indexOf('\\E', this.pos);
    const text = end < 0 ? this.src.slice(this.pos) : this.src.slice(this.pos, end);
    this.pos = end < 0 ? this.src.length : end + 2;
    return [...text].map((c) => this.lit(this.codePoint(c, at), flags));
  }

  codePoint(c: string, at: number): number {
    const cp = c.codePointAt(0)!;
    if (cp > MAX_CP) this.fail('character outside the Basic Multilingual Plane', at);
    return cp;
  }

  parseGroup(flags: Flags): Re2Node | null {
    const at = this.pos;
    this.pos += 1; // (
    let capture = true;
    let name: string | undefined;
    let inner: Flags = { ...flags };
    if (this.peek() === '?') {
      if (this.eat('?P<') || (this.peek(1) === '<' && this.peek(2) !== '=' && this.peek(2) !== '!' && this.eat('?<'))) {
        const m = /^([A-Za-z_][A-Za-z0-9_]*)>/.exec(this.src.slice(this.pos));
        if (!m) this.fail('invalid group name');
        name = m[1]!;
        if (this.names.has(name)) this.fail(`duplicate group name ${name}`);
        this.names.add(name);
        this.pos += m[0].length;
      } else if (this.src.startsWith('?=', this.pos) || this.src.startsWith('?!', this.pos) || this.src.startsWith('?<=', this.pos) || this.src.startsWith('?<!', this.pos)) {
        this.fail('lookaround is not RE2 syntax');
      } else {
        this.pos += 1; // ?
        const m = /^([imsU]*)(?:-([imsU]*))?([:)])/.exec(this.src.slice(this.pos));
        if (!m) this.fail('invalid or unsupported group flags');
        if (m[2] !== undefined && m[2] === '') this.fail('missing flags after -');
        if (m[1] === '' && m[2] === undefined && m[3] === ')') this.fail('empty flag group');
        const next = { ...flags };
        for (const f of m[1]!) next[f as keyof Flags] = true;
        for (const f of m[2] ?? '') next[f as keyof Flags] = false;
        this.pos += m[0].length;
        if (m[3] === ')') {
          // (?flags): the rest of the enclosing group.
          Object.assign(flags, next);
          return null;
        }
        capture = false;
        inner = next;
      }
    }
    if (capture) this.groups += 1;
    const body = this.parseAlt(inner);
    if (!this.eat(')')) this.fail('missing )', at);
    return name === undefined ? { t: 'group', capture, body } : { t: 'group', capture, name, body };
  }

  /** An escape after `\`. Returns a code point, or a set for class escapes. */
  parseEscape(): number | Ranges {
    const at = this.pos;
    this.pos += 1; // backslash
    const c = this.peek();
    if (c === undefined) this.fail('trailing backslash', at);
    this.pos += 1;
    switch (c) {
      case 'd': return DIGIT;
      case 'D': return complement(DIGIT);
      case 'w': return WORD;
      case 'W': return complement(WORD);
      case 's': return SPACE;
      case 'S': return complement(SPACE);
      case 'a': return 0x07;
      case 'f': return 0x0c;
      case 't': return 0x09;
      case 'n': return 0x0a;
      case 'r': return 0x0d;
      case 'v': return 0x0b;
      case 'p':
      case 'P': return this.fail('Unicode classes (\\p, \\P) are not supported; they need the JavaScript u flag', at);
      case 'C': return this.fail('\\C is not supported', at);
      case 'x': {
        const braced = /^\{([0-9A-Fa-f]{1,6})\}/.exec(this.src.slice(this.pos));
        if (braced) {
          this.pos += braced[0].length;
          const cp = parseInt(braced[1]!, 16);
          if (cp > MAX_CP) this.fail('character outside the Basic Multilingual Plane', at);
          return cp;
        }
        const two = /^[0-9A-Fa-f]{2}/.exec(this.src.slice(this.pos));
        if (!two) this.fail('invalid \\x escape', at);
        this.pos += 2;
        return parseInt(two[0], 16);
      }
    }
    if (c >= '0' && c <= '7') {
      const more = /^[0-7]{0,2}/.exec(this.src.slice(this.pos))![0];
      if (c !== '0' && more === '') this.fail('backreferences are not RE2 syntax', at);
      this.pos += more.length;
      return parseInt(c + more, 8);
    }
    if (/[A-Za-z0-9]/.test(c) || c.charCodeAt(0) >= 0x80) return this.fail(`invalid escape \\${c}`, at);
    // Escaped ASCII punctuation (and space) is the character itself, in a class or not.
    return c.charCodeAt(0);
  }

  parseClass(flags: Flags): Re2Node {
    const at = this.pos;
    this.pos += 1; // [
    const negate = this.eat('^');
    const parts: Ranges[] = [];
    let first = true;
    for (;;) {
      const ch = this.peek();
      if (ch === undefined) this.fail('missing ]', at);
      if (ch === ']' && !first) {
        this.pos += 1;
        break;
      }
      first = false;
      const posix = /^\[:(\^?)([a-z]+):\]/.exec(this.src.slice(this.pos));
      if (posix) {
        const set = POSIX[posix[2]!];
        if (!set) this.fail(`unknown POSIX class ${posix[2]}`);
        parts.push(posix[1] ? complement(set) : set);
        this.pos += posix[0].length;
        continue;
      }
      const lo = this.classAtom();
      if (typeof lo !== 'number') {
        parts.push(lo);
        continue;
      }
      if (this.peek() === '-' && this.peek(1) !== undefined && this.peek(1) !== ']') {
        const dash = this.pos;
        this.pos += 1;
        const hi = this.classAtom();
        if (typeof hi !== 'number') this.fail('invalid range in class', dash);
        if (hi < lo) this.fail('invalid range in class', dash);
        parts.push([[lo, hi]]);
        continue;
      }
      parts.push(single(lo));
    }
    let set = union(...parts);
    if (flags.i) set = foldCase(set);
    if (negate) set = complement(set);
    return { t: 'set', ranges: set };
  }

  classAtom(): number | Ranges {
    const ch = this.peek()!;
    if (ch === '\\') {
      if (this.peek(1) === 'Q') this.fail('\\Q inside a class is not supported');
      return this.parseEscape();
    }
    const at = this.pos;
    const cp = this.src.codePointAt(at)!;
    this.pos += cp > MAX_CP ? 2 : 1;
    if (cp > MAX_CP) this.fail('character outside the Basic Multilingual Plane', at);
    return cp;
  }
}

/** Parses an RE2 pattern. Throws `Re2Error` on anything outside the supported subset. */
export function parseRe2(pattern: string): ParsedRe2 {
  const p = new Parser(pattern);
  const ast = p.parseAlt({ i: false, m: false, s: false, U: false });
  if (p.pos < pattern.length) p.fail(p.peek() === ')' ? 'unexpected )' : 'unexpected character');
  return { ast, groups: p.groups };
}

// ── renderer ──────────────────────────────────────────────────────────────────

const META = new Set([...'\\^$.|?*+()[]{}/']);
const CLASS_META = new Set([...'\\]^-[/']);

function hex(cp: number): string {
  return cp <= 0xff ? `\\x${cp.toString(16).padStart(2, '0')}` : `\\u${cp.toString(16).padStart(4, '0')}`;
}

function charOut(cp: number, meta: Set<string>): string {
  if (cp < 0x20 || cp === 0x7f || cp > 0x7e) {
    if (cp === 0x09) return '\\t';
    if (cp === 0x0a) return '\\n';
    if (cp === 0x0d) return '\\r';
    return hex(cp);
  }
  const ch = String.fromCharCode(cp);
  return meta.has(ch) ? `\\${ch}` : ch;
}

function classBody(ranges: Ranges): string {
  let out = '';
  for (const [a, b] of ranges) {
    if (a === b) out += charOut(a, CLASS_META);
    else if (b === a + 1) out += charOut(a, CLASS_META) + charOut(b, CLASS_META);
    else out += `${charOut(a, CLASS_META)}-${charOut(b, CLASS_META)}`;
  }
  return out;
}

export function renderSet(ranges: Ranges): string {
  const r = normalize(ranges);
  if (r.length === 1 && r[0]![0] === r[0]![1]) return charOut(r[0]![0], META);
  if (sameSet(r, ANY)) return '[\\s\\S]';
  if (sameSet(r, DIGIT)) return '\\d';
  if (sameSet(r, WORD)) return '\\w';
  if (sameSet(r, complement(DIGIT))) return '\\D';
  if (sameSet(r, complement(WORD))) return '\\W';
  const neg = complement(r);
  return neg.length < r.length ? `[^${classBody(neg)}]` : `[${classBody(r)}]`;
}

function quant(min: number, max: number): string {
  if (min === 0 && max === Infinity) return '*';
  if (min === 1 && max === Infinity) return '+';
  if (min === 0 && max === 1) return '?';
  if (max === Infinity) return `{${min},}`;
  if (min === max) return `{${min}}`;
  return `{${min},${max}}`;
}

const ASSERT_JS: Record<Extract<Re2Node, { t: 'assert' }>['kind'], string> = {
  textStart: '^',
  textEnd: '$',
  lineStart: '(?<![^\\n])',
  lineEnd: '(?![^\\n])',
  wordb: '\\b',
  nwordb: '\\B',
};

/** JavaScript source for a parsed tree, meant for the flags `g` (and `d`) only. */
export function renderJs(node: Re2Node): string {
  switch (node.t) {
    case 'empty': return '(?:)';
    case 'set': return renderSet(node.ranges);
    case 'assert': return ASSERT_JS[node.kind];
    case 'seq': return node.items.map((n) => (n.t === 'empty' ? '' : renderJs(n))).join('');
    case 'alt': return node.branches.map((b) => (b.t === 'empty' ? '' : renderJs(b))).join('|');
    case 'group': {
      const body = node.body.t === 'empty' ? '' : renderJs(node.body);
      if (!node.capture) return `(?:${body})`;
      return node.name === undefined ? `(${body})` : `(?<${node.name}>${body})`;
    }
    case 'repeat': {
      const body = node.body.t === 'set' || node.body.t === 'group' ? renderJs(node.body) : `(?:${renderJs(node.body)})`;
      return `${body}${quant(node.min, node.max)}${node.lazy ? '?' : ''}`;
    }
  }
}

export interface TranslatedRegex {
  source: string;
  groups: number;
  ast: Re2Node;
}

/** Translates an RE2 pattern to a JavaScript source that compiles with flag `g` (and `d`). */
export function translateRe2(pattern: string): TranslatedRegex {
  const { ast, groups } = parseRe2(pattern);
  const source = renderJs(ast);
  try {
    new RegExp(source, 'gd');
  } catch (err) {
    throw new Re2Error(`translation does not compile in JavaScript: ${(err as Error).message}`, pattern, 0);
  }
  return { source, groups, ast };
}
