/**
 * Check the incident library's source links (run through `scripts/check-incident-sources.mjs`).
 *
 *   bun packages/incidents/scripts/check-sources.ts [--changed-since <git ref>] [--json] [--out <file>] [--timeout-ms <n>]
 *
 * With no flag it checks every source the library cites (the weekly run). `--changed-since` checks only the sources
 * the data files cite now that they did not cite at that ref (a pull request). Exit 1 when a source fails
 * (`source-check.ts`), 2 on a usage error; blocked links (401, 403, 429) are printed for a person to open, never fail.
 */
import { execFileSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { INCIDENTS } from '../src/index';
import { changedSources, checkSources, librarySources, sourceCheckText, type SourceRef } from '../src/source-check';
import type { Incident } from '../src/types';

const DATA_DIR = 'packages/incidents/data';

function usage(msg: string): never {
  console.error(`[check-incident-sources] ${msg}`);
  console.error('usage: node scripts/check-incident-sources.mjs [--changed-since <git ref>] [--json] [--out <file>] [--timeout-ms <n>]');
  process.exit(2);
}

export function parseArgs(argv: string[]): { changedSince?: string; json: boolean; out?: string; timeoutMs?: number } {
  const o: { changedSince?: string; json: boolean; out?: string; timeoutMs?: number } = { json: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    const value = () => { const v = argv[++i]; if (!v || v.startsWith('--')) usage(`${a} needs a value`); return v; };
    if (a === '--json') o.json = true;
    else if (a === '--changed-since') o.changedSince = value();
    else if (a === '--out') o.out = value();
    else if (a === '--timeout-ms') { const n = Number(value()); if (!Number.isInteger(n) || n <= 0) usage('--timeout-ms must be a positive integer'); o.timeoutMs = n; }
    else usage(`unknown argument ${a}`);
  }
  return o;
}

/** The library's records at a git ref, read from the data files (no checkout). */
function libraryAt(ref: string, repo: string): Array<Pick<Incident, 'id' | 'provenance' | 'sources'>> {
  const git = (...args: string[]) => execFileSync('git', args, { cwd: repo, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  let names: string[];
  try {
    names = git('ls-tree', '--name-only', `${ref}:${DATA_DIR}`).split('\n').filter((n) => n.endsWith('.json'));
  } catch {
    // the ref predates the data folder: every source is new
    return [];
  }
  return names.map((n) => JSON.parse(git('show', `${ref}:${DATA_DIR}/${n}`)) as Incident);
}

if (import.meta.main) {
  const args = parseArgs(process.argv.slice(2));
  const repo = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
  const refs: SourceRef[] = args.changedSince ? changedSources(libraryAt(args.changedSince, repo), INCIDENTS) : librarySources(INCIDENTS);
  const report = await checkSources(refs, { scope: args.changedSince ? 'changed' : 'all', ...(args.timeoutMs ? { timeoutMs: args.timeoutMs } : {}) });
  if (args.out) writeFileSync(args.out, `${JSON.stringify(report, null, 2)}\n`);
  if (args.json) console.log(JSON.stringify(report, null, 2));
  else for (const line of sourceCheckText(report)) console.log(line);
  process.exit(report.failures.length ? 1 : 0);
}
