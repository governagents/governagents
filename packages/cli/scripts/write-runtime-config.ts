#!/usr/bin/env bun
/**
 * Runs one writer by hand, for the
 * live runs and the guarantee-matrix rows that must use the writer's own output
 * before `governagents init` exists. Prints the plan's diff by default, and
 * after `--apply` the steps no installer can do (Codex's `/hooks` trust step).
 *
 *   bun packages/cli/scripts/write-runtime-config.ts --runtime claude-code|cursor|codex|copilot-cli --binary <abs path>
 *       [--mode user|repo] [--home <dir>] [--project <dir>] [--apply | --remove | --verify | --detect]
 *
 * `--home` points every path at another home directory (a throwaway one for a
 * run), so the developer's own settings are untouched. Nothing here talks to
 * the network.
 */
import * as path from 'node:path';
import { platformFor } from '../src/platform/index';
import { isWriterRuntime, writerFor, type WriterEnv } from '../src/writers/index';

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : undefined;
}
const has = (name: string) => process.argv.includes(`--${name}`);

async function main(): Promise<number> {
  const runtime = arg('runtime');
  const mode = arg('mode') ?? 'user';
  if (!isWriterRuntime(runtime) || (mode !== 'user' && mode !== 'repo')) {
    process.stderr.write('usage: write-runtime-config.ts --runtime claude-code|cursor|codex|copilot-cli --binary <abs> [--mode user|repo] [--home <dir>] [--project <dir>] [--apply|--remove|--verify|--detect]\n');
    return 2;
  }
  const home = path.resolve(arg('home') ?? process.env.HOME ?? '');
  const project = arg('project');
  const env: WriterEnv = {
    mode,
    paths: { home, env: { ...process.env, HOME: home }, ...(project ? { projectDir: path.resolve(project) } : {}) },
    platform: platformFor(),
    binary: arg('binary') ?? null,
  };
  const w = writerFor(runtime, env);
  if (has('detect')) { process.stdout.write(`${JSON.stringify(await w.detect(), null, 2)}\n`); return 0; }
  if (has('verify')) { const v = await w.verify(); process.stdout.write(`${JSON.stringify(v, null, 2)}\n`); return v.ok ? 0 : 1; }
  if (has('remove')) { process.stdout.write(`${JSON.stringify(await w.remove(), null, 2)}\n`); return 0; }
  const plan = await w.plan();
  for (const f of plan.files) process.stdout.write(f.changed ? f.diff : `${f.path}: unchanged\n`);
  for (const n of plan.notes) process.stdout.write(`note: ${n}\n`);
  if (has('apply')) {
    process.stdout.write(`${JSON.stringify(await w.apply(plan), null, 2)}\n`);
    for (const step of plan.userSteps ?? []) process.stdout.write(`next: ${step}\n`);
  }
  return 0;
}

main().then((code) => process.exit(code), (e: Error) => { process.stderr.write(`write-runtime-config: ${e.message}\n`); process.exit(1); });
