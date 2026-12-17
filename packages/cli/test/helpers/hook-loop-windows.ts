/**
 * `update-windows.test.ts` runs it in its own process while an
 * update renames the exe aside and moves the new one in, so the hooks really race the renames.
 *
 *   bun test/helpers/hook-loop-windows.ts <exe> <stop file> <out file> <fixture>
 *
 * A spawn that fails to start (no file at the path, for that short moment) is counted; a hook that started must
 * print the deny recipe for "not configured" (the runner has no Govern Agents configuration), checked with the `recipeProblems`.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
// @ts-expect-error: a plain .mjs script with no type declarations
import { minimalEnv, recipeProblems } from '../../../../scripts/release/smoke-windows.mjs';

const [exe, stopFile, outFile, fixture] = process.argv.slice(2);
if (!exe || !stopFile || !outFile || !fixture) throw new Error('usage: hook-loop-windows.ts <exe> <stop file> <out file> <fixture>');
const input = readFileSync(fixture);
const env = minimalEnv(process.env) as Record<string, string>;
const result = { runs: 0, started: 0, spawnFailures: 0, spawnErrors: [] as string[], badRecipeCount: 0, badRecipes: [] as string[][] };
writeFileSync(`${outFile}.ready`, 'ready\n');
while (!existsSync(stopFile)) {
  result.runs += 1;
  const r = spawnSync(exe, ['hook', 'claude-code', '--timeout', '5'], { input, env, timeout: 30_000, windowsHide: true });
  if (r.error) {
    result.spawnFailures += 1;
    if (result.spawnErrors.length < 20) result.spawnErrors.push(String((r.error as NodeJS.ErrnoException).code ?? r.error.message));
    continue;
  }
  result.started += 1;
  const problems = recipeProblems({ status: r.status, stdout: r.stdout, stderr: r.stderr }) as string[];
  if (problems.length) {
    result.badRecipeCount += 1;
    if (result.badRecipes.length < 20) result.badRecipes.push(problems);
  }
}
writeFileSync(outFile, `${JSON.stringify(result, null, 2)}\n`);
