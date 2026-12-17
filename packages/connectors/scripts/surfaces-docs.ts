#!/usr/bin/env bun
/**
 * Writes the surface matrix into `docs/connectors/README.md`, between its
 * markers, from `SURFACES` and the committed `capabilities.json` (`SURFACE_MATRIX`).
 *
 *   pnpm --filter @governagents/connectors run surfaces:docs              rewrite the table
 *   pnpm --filter @governagents/connectors run surfaces:docs -- --check   exit 1 if it is stale
 *   … -- --doc <path>                                                  another copy of the README
 *
 * `test/surfaces.test.ts` fails CI on a stale table too; run this after a change to
 * `src/surfaces.ts`, to §3 in `src/guarantees-expected.ts`, or after a harness run changed a
 * matrix row's status in `src/capabilities.json` (with `matrix:docs` in packages/agent-harness).
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { surfacesMarkdown, withSurfacesTable } from '../src/surfaces';

export const README = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', 'docs', 'connectors', 'README.md');

export function main(argv: string[], out: (l: string) => void = (l) => console.log(l)): number {
  const at = argv.indexOf('--doc');
  const doc = at >= 0 && argv[at + 1] ? resolve(argv[at + 1]!) : README;
  const current = readFileSync(doc, 'utf8');
  let next: string;
  try { next = withSurfacesTable(current, surfacesMarkdown()); } catch (e) { out(`surfaces:docs: ${(e as Error).message}`); return 1; }
  if (argv.includes('--check')) {
    if (next !== current) { out(`${doc} is stale: run \`pnpm --filter @governagents/connectors run surfaces:docs\` and commit it`); return 1; }
    out(`${doc} is current`);
    return 0;
  }
  if (next !== current) writeFileSync(doc, next);
  out(`${next === current ? 'unchanged' : 'wrote'} ${doc}`);
  return 0;
}

if (import.meta.main) process.exit(main(process.argv.slice(2)));
