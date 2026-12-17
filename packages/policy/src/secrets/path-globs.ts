/**
 * Path and repository globs for DLP exemptions and fixture contexts ("optional repo or path globs" and "Fixture contexts.
 * These are path globs declared by an admin, such as `**\/test/fixtures/**`
 * and `.env.example`").
 *
 * The syntax is small on purpose, so an admin can read what a glob covers:
 *   - `*` matches any run of characters inside one path segment, `?` one
 *     character (dots included: `*.json` matches `.env.json`);
 *   - `**` is a whole segment that matches zero or more segments;
 *   - a glob without `/` matches the last segment (the file name) anywhere,
 *     as `.gitignore` does: `.env.example` matches `apps/web/.env.example`;
 *   - a glob with `/` matches the whole path relative to the workspace root:
 *     `test/fixtures/**` matches `test/fixtures/a/b.json` but not
 *     `src/test/fixtures/a.json`; `**\/test/fixtures/**` matches both.
 * Refused when saved (`pathGlobProblem`): an empty glob, one over 256
 * characters or 32 segments, an absolute or home-relative one (`/x`, `C:\x`,
 * `~/x`), a backslash, a `.` or `..` segment, an empty segment (`a//b`), `**`
 * inside a segment (`a**`), and the characters `[ ] { } !` (no classes,
 * alternatives or negation).
 *
 * Matching fails closed: a path with a `..` segment never matches (so
 * `test/fixtures/../../src/config.ts` is not a fixture), and a path that is
 * absolute and outside the workspace root matches only file-name globs and
 * globs that start with `**`.
 *
 * Repository globs match the repository's directory name only (the last
 * segment of the workspace root the hook reports): `payments-*`, never a
 * path. A call with no workspace root (MCP, egress) matches none.
 *
 * The matcher is a segment-wise wildcard match with no regular expression, so
 * no glob can make it backtrack without bound (`*` within a segment is the
 * classic linear two-pointer match; `**` over segments is memoised). Imports
 * nothing: the hook compiles it in (`@swayantra/policy/classify`).
 */

export const PATH_GLOB_LIMITS = Object.freeze({ chars: 256, segments: 32, pathChars: 4_096, pathSegments: 256 });

const CONTROL = /[\u0000-\u001f\u007f]/;
const UNSUPPORTED = /[[\]{}!]/;

/** Why `glob` cannot be saved as a path glob, or null when it can. */
export function pathGlobProblem(glob: unknown): string | null {
  if (typeof glob !== 'string') return 'a glob is a string';
  const g = glob.trim();
  if (!g) return 'a glob cannot be empty';
  if (g.length > PATH_GLOB_LIMITS.chars) return `a glob is at most ${PATH_GLOB_LIMITS.chars} characters`;
  if (CONTROL.test(g)) return 'a glob cannot hold control characters';
  if (g.includes('\\')) return 'use / between path segments, not \\';
  if (g.startsWith('/') || g.startsWith('~') || /^[A-Za-z]:/.test(g)) return 'a glob is relative to the repository (no leading /, ~ or drive letter)';
  if (UNSUPPORTED.test(g)) return 'only *, ** and ? are supported (no [ ], { } or !)';
  const segs = (g.startsWith('./') ? g.slice(2) : g).split('/');
  if (segs.length > PATH_GLOB_LIMITS.segments) return `a glob has at most ${PATH_GLOB_LIMITS.segments} segments`;
  for (const s of segs) {
    if (s === '') return 'a glob cannot have an empty segment (// or a trailing /)';
    if (s === '.' || s === '..') return 'a glob cannot have a . or .. segment';
    if (s.includes('**') && s !== '**') return '** must be a whole segment (a/**/b), not part of one';
  }
  return null;
}

/** Why `glob` cannot be saved as a repository glob (a directory name, no `/`), or null when it can. */
export function repoGlobProblem(glob: unknown): string | null {
  const p = pathGlobProblem(glob);
  if (p) return p;
  const g = (glob as string).trim();
  if (g.includes('/')) return 'a repository glob matches the repository directory name only (no /)';
  if (g === '**') return 'use * to match every repository';
  return null;
}

/** The glob as it is stored and matched: trimmed, without a leading `./`. */
export function normaliseGlob(glob: string): string {
  const g = glob.trim();
  return g.startsWith('./') ? g.slice(2) : g;
}

/** `*` and `?` inside one segment: the linear two-pointer wildcard match. */
export function segmentMatch(pattern: string, s: string): boolean {
  let p = 0;
  let i = 0;
  let star = -1;
  let mark = 0;
  while (i < s.length) {
    if (p < pattern.length && (pattern[p] === '?' || pattern[p] === s[i])) {
      p += 1;
      i += 1;
    } else if (p < pattern.length && pattern[p] === '*') {
      star = p;
      mark = i;
      p += 1;
    } else if (star !== -1) {
      p = star + 1;
      mark += 1;
      i = mark;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern[p] === '*') p += 1;
  return p === pattern.length;
}

/** A path's segments for matching: `\` read as `/`, empty and `.` segments dropped; null when it holds `..` or is out of bounds. */
export function pathSegments(path: string): string[] | null {
  if (typeof path !== 'string' || path.length === 0 || path.length > PATH_GLOB_LIMITS.pathChars || CONTROL.test(path)) return null;
  const segs = path.replace(/\\/g, '/').split('/').filter((s) => s !== '' && s !== '.');
  if (segs.length === 0 || segs.length > PATH_GLOB_LIMITS.pathSegments || segs.includes('..')) return null;
  return segs;
}

function segmentsMatch(pat: readonly string[], segs: readonly string[]): boolean {
  const memo = new Map<number, boolean>();
  const go = (pi: number, si: number): boolean => {
    const key = pi * (segs.length + 1) + si;
    const hit = memo.get(key);
    if (hit !== undefined) return hit;
    let out: boolean;
    if (pi === pat.length) out = si === segs.length;
    else if (pat[pi] === '**') out = go(pi + 1, si) || (si < segs.length && go(pi, si + 1));
    else out = si < segs.length && segmentMatch(pat[pi]!, segs[si]!) && go(pi + 1, si + 1);
    memo.set(key, out);
    return out;
  };
  return go(0, 0);
}

/**
 * `path` relative to `root` when it is inside it (both read with `/`), else `path` as given. A
 * relative path is taken as relative to the root already.
 */
export function relativeToRoot(path: string, root: string | null | undefined): string {
  const p = path.replace(/\\/g, '/');
  if (!root) return p;
  const r = root.replace(/\\/g, '/').replace(/\/+$/, '');
  if (!r) return p;
  if (p === r) return '';
  return p.startsWith(`${r}/`) ? p.slice(r.length + 1) : p;
}

/** True when `glob` (saved form) covers `path`, read relative to `root` (the workspace root). */
export function matchPathGlob(glob: string, path: string, root?: string | null): boolean {
  const g = normaliseGlob(glob);
  if (pathGlobProblem(g) !== null) return false;
  const segs = pathSegments(relativeToRoot(path, root));
  if (!segs) return false;
  // An absolute path outside the root keeps its leading `/`: only a file-name glob or one that starts with `**` reaches it.
  const outside = /^(?:\/|[A-Za-z]:)/.test(relativeToRoot(path, root).replace(/\\/g, '/'));
  if (!g.includes('/')) return segmentMatch(g, segs[segs.length - 1]!);
  const pat = g.split('/');
  if (outside && pat[0] !== '**') return false;
  return segmentsMatch(pat, segs);
}

/** True when `paths` is not empty and every path is covered by one of `globs`. */
export function allPathsMatch(globs: readonly string[], paths: readonly string[], root?: string | null): boolean {
  if (globs.length === 0 || paths.length === 0) return false;
  return paths.every((p) => globs.some((g) => matchPathGlob(g, p, root)));
}

/** True when the repository directory named by `workspaceRoot` is covered by one of `globs`. */
export function repoMatches(globs: readonly string[], workspaceRoot: string | null | undefined): boolean {
  if (globs.length === 0 || !workspaceRoot) return false;
  const segs = pathSegments(workspaceRoot);
  if (!segs) return false;
  const name = segs[segs.length - 1]!;
  return globs.some((g) => repoGlobProblem(g) === null && segmentMatch(normaliseGlob(g), name));
}
