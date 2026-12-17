/**
 * `governagents policy add <pack> [dir]`: write a starter pack
 * into a policies-as-code directory (`./policy-dir.ts`), and, for a pack with a
 * recommended mode (the five coding-agent packs), its mode into
 * `bindings.json`, so `policy apply` binds it the way the plan recommends.
 *
 *   <dir>/<slug>.cedar     `// name`, `// description`, then the pack's Cedar
 *   <dir>/bindings.json    `{ "<slug>": { "mode": "<recommended mode>" } }`, merged into what is there
 *
 * An existing `<slug>.cedar` is kept unless `force`. An existing `bindings.json`
 * entry keeps its other fields; its mode is kept too unless `force`, so a mode
 * someone chose is never changed by re-adding a pack without asking.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { isEnforcementMode, starterPack, type EnforcementMode } from '@governagents/policy';

export interface AddPackResult {
  ok: boolean;
  /** One line per thing done or refused, for the terminal. */
  lines: string[];
  cedarFile?: string;
  /** The mode now in `bindings.json` for the pack, when the pack recommends one. */
  mode?: EnforcementMode;
}

export function addStarterPack(slug: string, dir = 'policies', opts: { force?: boolean } = {}): AddPackResult {
  const pack = starterPack(slug);
  if (!pack) return { ok: false, lines: [`unknown pack ${slug}; run: governagents policy packs`] };
  const abs = path.resolve(dir);
  mkdirSync(abs, { recursive: true });
  const file = path.join(abs, `${pack.slug}.cedar`);
  if (existsSync(file) && !opts.force) return { ok: false, lines: [`${file} exists (use --force)`] };
  const bindingsFile = path.join(abs, 'bindings.json');
  let bindings: Record<string, Record<string, unknown>> = {};
  if (pack.recommendedMode && existsSync(bindingsFile)) {
    try {
      const raw = JSON.parse(readFileSync(bindingsFile, 'utf8')) as unknown;
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('not an object');
      bindings = raw as Record<string, Record<string, unknown>>;
    } catch (err) {
      return { ok: false, lines: [`${bindingsFile} is not a JSON object (${(err as Error).message}); fix it, then add the pack again`] };
    }
  }
  writeFileSync(file, `// ${pack.name}\n// ${pack.description}\n${pack.cedar.trim()}\n`);
  const lines = [`wrote ${file}`];
  if (!pack.recommendedMode) return { ok: true, lines, cedarFile: file };
  const entry = bindings[pack.slug] && typeof bindings[pack.slug] === 'object' ? { ...bindings[pack.slug] } : {};
  const current = entry.mode;
  let mode: EnforcementMode = pack.recommendedMode;
  if (isEnforcementMode(current) && current !== pack.recommendedMode && !opts.force) {
    mode = current;
    lines.push(`bindings.json: kept ${pack.slug} in ${current} (recommended: ${pack.recommendedMode}; use --force to reset it)`);
  } else {
    lines.push(`bindings.json: ${pack.slug} → ${pack.recommendedMode} (the pack's recommended mode)`);
  }
  bindings[pack.slug] = { ...entry, mode };
  writeFileSync(bindingsFile, `${JSON.stringify(bindings, null, 2)}\n`);
  return { ok: true, lines, cedarFile: file, mode };
}
