/**
 * Where a normalised segment's input comes from, for the SQL and HTTP
 * sub-classifiers.
 *
 * `psql <<EOF … EOF`, `echo 'DROP TABLE t' | mysql`, `curl -d @- … <<< '{…}'`
 * and `env | curl -d @- https://…` all hand the program its payload on
 * standard input. `stdinSources` lists those sources for one segment: a
 * here-document or here-string (text known), a file redirect (path known,
 * text not), or the previous stage of its pipeline (text known when that
 * stage is a literal `echo`, `printf` or a `cat` of a here-document).
 *
 * Pipelines are matched by nesting depth and the parse segment's pipeline
 * position. Two separate nested strings at the same depth (`bash -c 'a | b';
 * bash -c 'c | d'`) can be confused with each other; that over-reports a
 * pipe, never hides one. A segment inside a nested string that has no input
 * of its own inherits whatever feeds the string (`env | bash -c 'curl -d @-
 * …'`); `inheritsStdin` says so, and the callers treat that input as unknown
 * and possibly piped.
 *
 * Pure: type imports only.
 */
import type { NormalisedCommand, NormalisedSegment } from './normalise';

export type StdinKind = 'heredoc' | 'herestring' | 'file' | 'pipe';

export interface StdinSource {
  kind: StdinKind;
  /** The text the program reads, when it is known (`""` otherwise; see `known`). */
  text: string;
  known: boolean;
  /** For `file`: the redirect target as written. */
  path: string;
  /** For `pipe`: the index (in `NormalisedCommand.segments`) of the segment that writes into the pipe; -1 otherwise. */
  from: number;
}

/** Input redirect operators (fd 0 or the default). */
const INPUT_OPS = new Set(['<', '<>', '<<', '<<-', '<<<']);

/** The sources of segment `i`'s standard input. An explicit redirect replaces the pipe, as in the shell. */
export function stdinSources(n: NormalisedCommand, i: number): StdinSource[] {
  const seg = n.segments[i]!;
  const out: StdinSource[] = [];
  for (const r of seg.origin.redirects) {
    if (!INPUT_OPS.has(r.op) || (r.fd !== '' && r.fd !== '0')) continue;
    if (r.heredoc) out.push({ kind: 'heredoc', text: r.heredoc.body, known: true, path: '', from: -1 });
    else if (r.op === '<<<') out.push({ kind: 'herestring', text: r.target?.value ?? '', known: true, path: '', from: -1 });
    else out.push({ kind: 'file', text: '', known: false, path: r.target?.value ?? '', from: -1 });
  }
  if (out.length) return out;
  for (const j of pipePredecessors(n, i, true)) {
    const text = literalOutput(n.segments[j]!);
    out.push({ kind: 'pipe', text: text ?? '', known: text !== undefined, path: '', from: j });
  }
  return out;
}

/**
 * Segments in an earlier stage of the same pipeline as segment `i` (only the
 * stage just before it when `immediate`), in order.
 */
export function pipePredecessors(n: NormalisedCommand, i: number, immediate = false): number[] {
  const seg = n.segments[i]!;
  const o = seg.origin;
  if (o.pipeline < 0 || o.stage <= 0) return [];
  const out: number[] = [];
  n.segments.forEach((s, j) => {
    if (j === i || s.depth !== seg.depth) return;
    const so = s.origin;
    if (so.pipeline !== o.pipeline || so.stage < 0) return;
    if (immediate ? so.stage === o.stage - 1 : so.stage < o.stage) out.push(j);
  });
  return out;
}

/** The segment's standard input is whatever feeds the nested string it runs in: it has no pipe or redirect of its own at its level. */
export function inheritsStdin(seg: NormalisedSegment): boolean {
  if (seg.depth === 0) return false;
  if (seg.origin.stage > 0) return false;
  return !seg.origin.redirects.some((r) => INPUT_OPS.has(r.op) && (r.fd === '' || r.fd === '0'));
}

/**
 * Segments that run inside a command or process substitution in segment
 * `i`'s words or redirects (`curl -d "$(env)"`, `-d @<(env)`), nested ones
 * included: same depth, `parent` pointing at it or at one of them.
 */
export function substitutionsOf(n: NormalisedCommand, i: number): number[] {
  const seg = n.segments[i]!;
  const parents = new Set([seg.origin.index]);
  const out: number[] = [];
  let grew = true;
  while (grew) {
    grew = false;
    n.segments.forEach((s, j) => {
      if (j === i || out.includes(j) || s.depth !== seg.depth || s.origin === seg.origin) return;
      if (s.origin.parent >= 0 && parents.has(s.origin.parent)) {
        out.push(j);
        parents.add(s.origin.index);
        grew = true;
      }
    });
  }
  return out.sort((a, b) => a - b);
}

/** What a literal producer writes: `echo` and `printf` operands, a `cat` of a here-document or here-string. `undefined` when it cannot be known. */
export function literalOutput(seg: NormalisedSegment): string | undefined {
  if (seg.program === 'echo') {
    const words = seg.args.filter((a, k) => !(k === 0 && /^-[neE]+$/.test(a)));
    return words.join(' ');
  }
  if (seg.program === 'printf') {
    const ops = seg.args.filter((a) => !a.startsWith('-') || a === '-');
    return ops.join(' ').replace(/\\n/g, '\n');
  }
  if (seg.program === 'cat' && seg.args.length === 0) {
    for (const r of seg.origin.redirects) {
      if (r.heredoc) return r.heredoc.body;
      if (r.op === '<<<') return r.target?.value ?? '';
    }
  }
  return undefined;
}

/** Output redirect targets of a segment (`> f`, `>> f`, `&> f`, `| tee f` is not one), as written. */
export function outputTargets(seg: NormalisedSegment): string[] {
  const out: string[] = [];
  for (const r of seg.origin.redirects) {
    if (!r.target || r.heredoc) continue;
    if (r.op === '>' || r.op === '>>' || r.op === '>|' || r.op === '&>' || r.op === '&>>' || (r.op === '>&' && !/^\d+$|^-$/.test(r.target.value))) out.push(r.target.value);
  }
  return out;
}

/** A word holds something the parser cannot know (`$VAR`, `$(…)`, a backtick), so its value is not what runs. */
export function isUnresolved(value: string): boolean {
  return /\$|`/.test(value);
}
