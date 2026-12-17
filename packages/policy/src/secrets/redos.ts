/**
 * ReDoS check for secret rules.
 *
 * RE2 guarantees linear time; JavaScript's backtracking engine does not, so a
 * rule that is safe in Gitleaks can hang the hook. Every rule passes two
 * checks before it reaches `rules.generated.ts`:
 *
 * 1. A static check on the parsed tree (`staticRedosCheck`):
 *    - nested quantifier: a repetition (max above 1) whose body can match
 *      strings of different lengths, e.g. `(a+)+`, `(\w+\s?)*`, `(a?){2,9}`.
 *      The one exemption is a delimited body, whose first or last element is
 *      a mandatory single character that nothing else in the body can match,
 *      e.g. `(?:,fm2_[A-Za-z0-9+/=]{20,})*` or `(?:[a-z]+\.)*`: every
 *      iteration then starts (or ends) at a delimiter, so the split is unique;
 *    - overlapping alternation under a repetition, e.g. `(a|ab)*`, where two
 *      branches can start with the same character (or both match empty).
 *    These are the patterns that blow up exponentially.
 * 2. A timed adversarial probe (`probeRegex`), like `compileDetector`'s
 *    `PROBE`: long runs of every character the rule mentions, keyword-prefixed
 *    runs and repeated keywords, at 1, 4, 16 and 64 KB, each scanned for all
 *    matches the way the engine scans. A linear rule stays in single-digit
 *    milliseconds at 64 KB; a quadratic one takes hundreds. A run over the
 *    budget is retried once before it fails, so one GC pause does not fail CI.
 *    The sizes escalate so a polynomial rule fails at a small size instead of
 *    hanging at a large one; exponential shapes never reach the probe.
 *
 * The build script runs the probe in a child process with a hard timeout
 * (`packages/policy/scripts/port-secret-rules.ts`), so even a rule that slips
 * past both checks fails the build instead of hanging it.
 */
import { intersects, type Ranges, type Re2Node, union } from './re2';

export interface RedosIssue {
  kind: 'nested-quantifier' | 'overlapping-alternation';
  detail: string;
}

function lengthRange(n: Re2Node): [number, number] {
  switch (n.t) {
    case 'empty':
    case 'assert': return [0, 0];
    case 'set': return [1, 1];
    case 'group': return lengthRange(n.body);
    case 'seq': {
      let lo = 0;
      let hi = 0;
      for (const item of n.items) {
        const [a, b] = lengthRange(item);
        lo += a;
        hi += b;
      }
      return [lo, hi];
    }
    case 'alt': {
      const ranges = n.branches.map(lengthRange);
      return [Math.min(...ranges.map((r) => r[0])), Math.max(...ranges.map((r) => r[1]))];
    }
    case 'repeat': {
      const [a, b] = lengthRange(n.body);
      const hi = n.max === 0 || b === 0 ? 0 : n.max === Infinity || b === Infinity ? Infinity : n.max * b;
      return [n.min * a, hi];
    }
  }
}

function charsOf(n: Re2Node): Ranges {
  switch (n.t) {
    case 'empty':
    case 'assert': return [];
    case 'set': return n.ranges;
    case 'group':
    case 'repeat': return charsOf(n.body);
    case 'seq': return union(...n.items.map(charsOf));
    case 'alt': return union(...n.branches.map(charsOf));
  }
}

function firstOf(n: Re2Node): { ranges: Ranges; nullable: boolean } {
  switch (n.t) {
    case 'empty':
    case 'assert': return { ranges: [], nullable: true };
    case 'set': return { ranges: n.ranges, nullable: false };
    case 'group': return firstOf(n.body);
    case 'repeat': {
      const f = firstOf(n.body);
      return { ranges: f.ranges, nullable: n.min === 0 || f.nullable };
    }
    case 'seq': {
      const acc: Ranges[] = [];
      for (const item of n.items) {
        const f = firstOf(item);
        acc.push(f.ranges);
        if (!f.nullable) return { ranges: union(...acc), nullable: false };
      }
      return { ranges: union(...acc), nullable: true };
    }
    case 'alt': {
      const fs = n.branches.map(firstOf);
      return { ranges: union(...fs.map((f) => f.ranges)), nullable: fs.some((f) => f.nullable) };
    }
  }
}

function unwrap(n: Re2Node): Re2Node {
  return n.t === 'group' ? unwrap(n.body) : n;
}

/** True when every iteration of `body` starts or ends at a character nothing else in the body can match. */
function delimited(body: Re2Node): boolean {
  const core = unwrap(body);
  if (core.t !== 'seq') return false;
  const items = core.items.filter((i) => i.t !== 'assert');
  if (items.length < 2) return false;
  const rest = (from: number, to: number): Ranges => union(...items.slice(from, to).map(charsOf));
  const head = items[0]!;
  if (head.t === 'set' && !intersects(head.ranges, rest(1, items.length))) return true;
  const tail = items[items.length - 1]!;
  return tail.t === 'set' && !intersects(tail.ranges, rest(0, items.length - 1));
}

function collectAlts(n: Re2Node, out: Array<Extract<Re2Node, { t: 'alt' }>>): void {
  switch (n.t) {
    case 'alt': out.push(n); n.branches.forEach((b) => collectAlts(b, out)); return;
    case 'seq': n.items.forEach((i) => collectAlts(i, out)); return;
    case 'group':
    case 'repeat': collectAlts(n.body, out); return;
    default: return;
  }
}

function describe(n: Re2Node): string {
  // A short, stable label for messages: the node kind and its length range.
  const [lo, hi] = lengthRange(n);
  return `${n.t} of length ${lo}–${hi === Infinity ? '∞' : hi}`;
}

/** Static nested-quantifier and overlapping-alternation check over a parsed RE2 tree. */
export function staticRedosCheck(ast: Re2Node): RedosIssue[] {
  const issues: RedosIssue[] = [];
  const visit = (n: Re2Node): void => {
    switch (n.t) {
      case 'seq': n.items.forEach(visit); return;
      case 'alt': n.branches.forEach(visit); return;
      case 'group': visit(n.body); return;
      case 'repeat': {
        if (n.max > 1) {
          const [lo, hi] = lengthRange(n.body);
          if (lo !== hi && !delimited(n.body)) {
            issues.push({ kind: 'nested-quantifier', detail: `a repetition {${n.min},${n.max === Infinity ? '' : n.max}} over a variable-length body (${describe(n.body)}) with no delimiter` });
          }
          const alts: Array<Extract<Re2Node, { t: 'alt' }>> = [];
          collectAlts(n.body, alts);
          for (const alt of alts) {
            const fs = alt.branches.map(firstOf);
            outer: for (let i = 0; i < fs.length; i += 1) {
              for (let j = i + 1; j < fs.length; j += 1) {
                if (intersects(fs[i]!.ranges, fs[j]!.ranges) || (fs[i]!.nullable && fs[j]!.nullable)) {
                  issues.push({ kind: 'overlapping-alternation', detail: `branches ${i + 1} and ${j + 1} of an alternation under a repetition can start with the same character` });
                  break outer;
                }
              }
            }
          }
        }
        visit(n.body);
        return;
      }
      default: return;
    }
  };
  visit(ast);
  return issues;
}

// ── timed probe ───────────────────────────────────────────────────────────────

export const PROBE_SIZES: readonly number[] = [1024, 4096, 16384, 65536];
/**
 * Per input, per size. The slowest linear clean-room rule scans its worst
 * 64 KB input in about 10 ms; the simplest quadratic pattern (`[a-z]+=` over a
 * run of letters) takes about 500 ms, so 50 ms leaves room on both sides.
 */
export const PROBE_BUDGET_MS = 50;
const MAX_SAMPLES = 16;
const GENERIC_SAMPLES = ['a', 'A', '0', ' ', '-', '_', '=', '.', '/', '"', ':'];
const LEGACY = 'lorem ipsum 4111 1111 1111 1111 jane@example.com token=abc123 Authorization: Basic ';

const printable = (cp: number) => (cp >= 0x20 && cp <= 0x7e) || cp === 0x09 || cp === 0x0a;

/** Representative characters: a few from every character set the pattern uses, then generic ones. */
export function probeSamples(ast: Re2Node): string[] {
  const out: string[] = [];
  const add = (cp: number) => {
    const ch = String.fromCharCode(cp);
    if (printable(cp) && !out.includes(ch)) out.push(ch);
  };
  const sets: Ranges[] = [];
  const walk = (n: Re2Node): void => {
    if (n.t === 'set') sets.push(n.ranges);
    else if (n.t === 'seq') n.items.forEach(walk);
    else if (n.t === 'alt') n.branches.forEach(walk);
    else if (n.t === 'group' || n.t === 'repeat') walk(n.body);
  };
  walk(ast);
  for (const ranges of sets) {
    const ascii = ranges.filter(([a]) => a <= 0x7e);
    for (const [a, b] of ascii.slice(0, 3)) {
      let lo = a;
      while (lo <= b && !printable(lo)) lo += 1;
      if (lo <= b) add(lo);
      if (b !== lo && b <= 0x7e && printable(b)) add(b);
    }
    if (out.length >= MAX_SAMPLES) break;
  }
  for (const g of GENERIC_SAMPLES) if (out.length < MAX_SAMPLES * 2) add(g.charCodeAt(0));
  return out;
}

export interface ProbeInput {
  name: string;
  text: string;
}

const fill = (unit: string, size: number) => (unit.length === 0 ? '' : unit.repeat(Math.ceil(size / unit.length)).slice(0, size));

/** The adversarial inputs for one size. */
export function probeInputs(samples: readonly string[], keywords: readonly string[], size: number): ProbeInput[] {
  const inputs: ProbeInput[] = [];
  for (const c of samples) inputs.push({ name: `run ${JSON.stringify(c)}`, text: fill(c, size) });
  const kws = keywords.slice(0, 3).flatMap((k) => (k.toUpperCase() === k ? [k] : [k, k.toUpperCase()]));
  for (const k of kws) {
    for (const c of samples.slice(0, 4)) inputs.push({ name: `${JSON.stringify(k)} then run ${JSON.stringify(c)}`, text: k + fill(c, Math.max(0, size - k.length)) });
    for (const sep of ['', '=', ' ']) inputs.push({ name: `${JSON.stringify(k + sep)} repeated`, text: fill(k + sep, size) });
  }
  inputs.push({ name: 'sample cycle', text: fill(samples.join(''), size) });
  inputs.push({ name: 'legacy probe', text: fill(LEGACY, size) });
  return inputs;
}

function scanAll(re: RegExp, text: string): void {
  re.lastIndex = 0;
  let guard = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null && guard < text.length + 1) {
    guard += 1;
    if (m[0].length === 0) re.lastIndex += 1;
  }
}

export interface ProbeResult {
  ok: boolean;
  /** Slowest single input, in milliseconds. */
  worstMs: number;
  worst: string;
  /** Wall time of the whole probe. */
  totalMs: number;
  failure?: { size: number; input: string; ms: number };
}

export interface ProbeOptions {
  sizes?: readonly number[];
  budgetMs?: number;
}

/** Times `re` (any flags; it is cloned with `g`) over the adversarial inputs, escalating sizes. */
export function probeRegex(re: RegExp, samples: readonly string[], keywords: readonly string[], opts: ProbeOptions = {}): ProbeResult {
  const sizes = opts.sizes ?? PROBE_SIZES;
  const budget = opts.budgetMs ?? PROBE_BUDGET_MS;
  const clone = new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`);
  const started = performance.now();
  let worstMs = 0;
  let worst = '';
  for (const size of sizes) {
    for (const input of probeInputs(samples, keywords, size)) {
      let ms = 0;
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const t0 = performance.now();
        scanAll(clone, input.text);
        ms = performance.now() - t0;
        if (ms <= budget) break;
      }
      if (ms > worstMs) {
        worstMs = ms;
        worst = `${input.name} at ${size} chars`;
      }
      if (ms > budget) return { ok: false, worstMs, worst, totalMs: performance.now() - started, failure: { size, input: input.name, ms } };
    }
  }
  return { ok: true, worstMs, worst, totalMs: performance.now() - started };
}

