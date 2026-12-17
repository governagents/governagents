/**
 * The 1 MB text both secret-scan benchmarks time: `bench-classify.ts` here (the server's classify
 * and DLP steps, p99 under 5 ms) and `packages/cli/scripts/bench-local-scan.ts` (the compiled
 * hook's local scan, p99 under 10 ms). One builder, so the two gates cannot drift apart.
 *
 * Review fix (17 Oct 2026): the text used to be pure ASCII with no `@`. Those are exactly the two things the
 * engine's fast paths depend on (`src/secrets/engine.ts`): the four-lane byte walk needs an all-ASCII string, and
 * the required-character skip leaves out the URL-userinfo, database-URL and e-mail rules only when the text has no
 * `@`. Real source has both: 708 of the repository's 1,271 tracked `.ts` files have a non-ASCII character and 888
 * an `@`. So the gates measured the engine's best case. The variants:
 *   - `representative` (the default, what the gates read): the old lines, plus lines real source has, inserted at
 *     about the density measured over six 1 MB windows of the repository's tracked TypeScript (17 Oct 2026, per MB):
 *     `@` 80 to 440 (here about 430, in scoped imports, JSDoc tags and an e-mail), e-mail addresses 0 to 68 (here
 *     about 28), non-ASCII characters 190 to 620 (here about 350, an em dash in a comment), `token` 40 to 1,270
 *     (about 1,170), `password` 2 to 140 (about 50), `secret` 40 to 610 (about 560), and `idx`, which holds PHI's
 *     `dx` keyword (about 780; real code has fewer);
 *   - `ascii`: the old text, kept to compare against (the engine's best case);
 *   - `repo`: this repository's own TypeScript sources (`packages/` and `apps/` `src/` files that git tracks, in
 *     path order) with the five secrets inserted between lines: real code, which costs far more than either
 *     (reported, so the budget question has a number; it reads the working tree, so it moves as the code does).
 */
import { randomBytes } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import * as path from 'node:path';

export const BENCH_TEXT_VARIANTS = ['representative', 'ascii', 'repo'] as const;
export type BenchTextVariant = (typeof BENCH_TEXT_VARIANTS)[number];

/** How many fake credentials the text carries. */
export const BENCH_SECRETS = 5;

/** The old lines: code, logs, a stack frame, SQL, prose, config. All ASCII, no `@`. */
const ASCII_LINES: readonly string[] = [
  'export function handler(req, res) { const id = req.params.id; return res.json({ ok: true, id }); }',
  '2026-10-16T12:00:00.123Z INFO request completed method=GET path=/api/v1/items status=200 duration_ms=12',
  '    at Object.<anonymous> (/workspace/app/src/server.ts:42:17)',
  'SELECT id, name, created_at FROM users WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 50;',
  '# The deploy script builds the image, pushes it and restarts the service; see docs/deploy.md.',
  'const config = { retries: 3, timeoutMs: 5000, endpoint: process.env.API_URL ?? "http://localhost:8080" };',
];

/**
 * What real source adds, each line with the interval (in lines; the text has about 11,000 lines per MB) at which it
 * replaces the line the rotation would have put there (the first in this list wins where two fall on one line).
 */
const REPRESENTATIVE_EXTRA: ReadonlyArray<{ every: number; line: string }> = [
  { every: 41, line: "import { z } from '@governagents/policy';" },
  { every: 83, line: ' * @param token the session token to refresh; idx is the row index in the result page.' },
  { every: 389, line: '// maintainer: jane.doe@example.com' },
  { every: 31, line: '// Retries with backoff — the deadline wins; see docs/retries.md.' },
  { every: 23, line: 'const token = await refreshToken(session, { idx, scope: "read" });' },
  { every: 211, line: 'for (let idx = 0; idx < rows.length; idx++) { if (rows[idx].password === undefined) continue; }' },
  { every: 53, line: 'const secretName = options.secretName ?? defaultSecretName(tenant);' },
];

const ALNUM = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
const pick = (n: number) => [...randomBytes(n)].map((b) => ALNUM[b % ALNUM.length]).join('');

/** The line at index `i` of a generated variant. */
function lineAt(variant: 'representative' | 'ascii', i: number): string {
  if (variant === 'representative') for (const x of REPRESENTATIVE_EXTRA) if (i % x.every === x.every - 1) return x.line;
  return ASCII_LINES[i % ASCII_LINES.length]!;
}

/** Every distinct line a generated variant uses. */
export function benchLines(variant: 'representative' | 'ascii' = 'representative'): readonly string[] {
  return variant === 'ascii' ? ASCII_LINES : [...ASCII_LINES, ...REPRESENTATIVE_EXTRA.map((x) => x.line)];
}

const REPO = path.resolve(import.meta.dir, '..', '..', '..');

/** The repository's tracked `src/` TypeScript under `packages/` and `apps/`, in path order, as lines (cached per process). */
let repoLines: string[] | null = null;
function readRepoLines(): string[] {
  if (repoLines) return repoLines;
  const r = spawnSync('git', ['ls-files', '-z', '--', 'packages/*/src/*.ts', 'packages/*/src/**/*.ts', 'apps/*/src/*.ts', 'apps/*/src/**/*.ts'], { cwd: REPO, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`bench text: git ls-files failed (${(r.stderr ?? '').trim() || `exit ${r.status}`}); --text repo needs a git checkout`);
  const files = r.stdout.split('\0').filter(Boolean).sort();
  const out: string[] = [];
  for (const f of files) {
    try { out.push(...readFileSync(path.join(REPO, f), 'utf8').split('\n')); } catch { /* a file deleted in the working tree */ }
  }
  if (out.length === 0) throw new Error('bench text: no tracked TypeScript sources found for --text repo');
  repoLines = out;
  return out;
}

/** `bytes` of text that looks like a working tree, with `BENCH_SECRETS` fake credentials (built at run time) spread through it. */
export function benchText(bytes: number, variant: BenchTextVariant = 'representative'): { text: string; secrets: string[]; variant: BenchTextVariant } {
  const secrets = [
    ['sk', 'live', pick(24)].join('_'),
    `${'AK'}${'IA'}${pick(16).toUpperCase().replace(/[^A-Z2-7]/g, 'Q')}`,
    `${'gh'}${'p_'}${pick(36)}`,
    ['sk', 'live', pick(30)].join('_'),
    `${'xo'}${'xb-'}${'1234567890'}-${pick(24)}`,
  ];
  const source = variant === 'repo' ? readRepoLines() : null;
  const parts: string[] = [];
  let size = 0;
  let i = 0;
  const every = Math.floor(bytes / (secrets.length + 1));
  let next = every;
  let s = 0;
  // `size` counts a newline after every line, one more than the joined text has, so stop only once the joined
  // text (size - 1) reaches `bytes`: with `size < bytes`, lines that sum to exactly `bytes` left it one short.
  while (size <= bytes) {
    let line = source ? source[i % source.length]! : lineAt(variant as 'representative' | 'ascii', i);
    if (size >= next && s < secrets.length) {
      line = `export const KEY_${s} = "${secrets[s]}";`;
      s += 1;
      next += every;
    }
    parts.push(line);
    size += line.length + 1;
    i += 1;
  }
  return { text: parts.join('\n').slice(0, bytes), secrets, variant };
}

export function parseBenchTextVariant(v: string | undefined, who: string): BenchTextVariant {
  if (!v || !(BENCH_TEXT_VARIANTS as readonly string[]).includes(v)) throw new Error(`${who}: --text takes ${BENCH_TEXT_VARIANTS.join(', ')}`);
  return v as BenchTextVariant;
}
