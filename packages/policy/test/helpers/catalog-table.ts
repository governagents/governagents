/**
 * The risk-catalog table in `docs/dev/command-classifier.md`, generated from
 * `RISK_CATALOG` ("Docs"). `test/catalog.test.ts` fails when
 * the doc and the catalog differ; regenerate with
 *
 *   bun packages/policy/test/helpers/catalog-table.ts --write
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { RISK_CATALOG, type TierRule } from '../../src/commands/catalog';

export const CATALOG_DOC = join(import.meta.dir, '..', '..', '..', '..', 'docs', 'dev', 'command-classifier.md');
export const TABLE_START = '<!-- risk-catalog:start (generated from RISK_CATALOG; bun packages/policy/test/helpers/catalog-table.ts --write) -->';
export const TABLE_END = '<!-- risk-catalog:end -->';

function ruleText(r: TierRule): string {
  const parts = [r.base === 'none' ? 'no tier' : r.base];
  if (r.approveWhen.length) parts.push(`approve when ${r.approveWhen.join(', ')}`);
  if (r.criticalWhen.length) parts.push(`critical when ${r.criticalWhen.join(', ')}`);
  if (r.taints) parts.push('taints the session');
  return parts.join('; ');
}

export function renderCatalogTable(): string {
  const rows = RISK_CATALOG.map((e) => `| \`${e.id}\` | ${e.family} | ${e.title} | ${e.tierText} | ${ruleText(e.rule)} |`);
  return [TABLE_START, '', '| Risk id | Table | Title | Tier (plan) | `TIER_MAP` rule |', '|---|---|---|---|---|', ...rows, '', TABLE_END].join('\n');
}

/** The doc with the table replaced (or `undefined` when the markers are missing). */
export function docWithTable(doc: string): string | undefined {
  const a = doc.indexOf(TABLE_START);
  const b = doc.indexOf(TABLE_END);
  if (a < 0 || b < a) return undefined;
  return doc.slice(0, a) + renderCatalogTable() + doc.slice(b + TABLE_END.length);
}

if (import.meta.main && process.argv.includes('--write')) {
  const doc = readFileSync(CATALOG_DOC, 'utf8');
  const next = docWithTable(doc);
  if (!next) throw new Error(`markers not found in ${CATALOG_DOC}`);
  writeFileSync(CATALOG_DOC, next);
  console.log(`wrote ${RISK_CATALOG.length} rows to ${CATALOG_DOC}`);
}
