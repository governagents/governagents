#!/usr/bin/env bun
/**
 * Writes the Govern Agents Claude Code plugin's generated files into
 * `packages/cli/claude-code-plugin/`: `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `hooks/hooks.json`
 * and `skills/governagents-approvals/SKILL.md`, from `src/claude-code-plugin/files.ts` (the writer's hook data, the
 * CLI version and the 1.11 skill), and the free starter skills plugin in `starter-skills/` (from the starter set in
 * @governagents/connectors). `README.md` is hand-written; its tier block is `scripts/build-public-claims.mjs`'s.
 *
 *   bun packages/cli/scripts/build-claude-code-plugin.ts           write the files
 *   bun packages/cli/scripts/build-claude-code-plugin.ts --check   write nothing; exit 1 when a file is stale or extra
 *
 * `test/claude-code-plugin.test.ts` runs the same comparison, so `pnpm --filter governagents test` fails on drift.
 * Nothing here talks to the network, and nothing here submits or publishes the plugin.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { CLAUDE_CODE_PLUGIN_DIR, claudeCodePluginFiles, rootMarketplaceText } from '../src/claude-code-plugin/files';

/** The files a plugin directory may hold besides the generated ones. */
export const HAND_WRITTEN = ['README.md'];

export function pluginRoot(): string {
  return path.join(import.meta.dir, '..', CLAUDE_CODE_PLUGIN_DIR);
}

/** The public repository's root marketplace file: kept in `oss/public/` here, and at the root of the public copy itself. */
export function rootMarketplacePath(): string {
  const repo = path.join(import.meta.dir, '..', '..', '..');
  const kept = path.join(repo, 'oss', 'public');
  return path.join(existsSync(kept) ? kept : repo, '.claude-plugin', 'marketplace.json');
}

/** Every file under the plugin directory, relative, sorted. */
export function listPluginFiles(root: string): string[] {
  const out: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir).sort()) {
      const p = path.join(dir, name);
      if (statSync(p).isDirectory()) walk(p);
      else out.push(path.relative(root, p).split(path.sep).join('/'));
    }
  };
  if (existsSync(root)) walk(root);
  return out;
}

/** What differs between the directory and the generator: stale or missing generated files, and files nobody generates or writes. */
export function pluginDrift(root: string = pluginRoot()): string[] {
  const problems: string[] = [];
  const files = claudeCodePluginFiles();
  for (const f of files) {
    const p = path.join(root, f.path);
    if (!existsSync(p)) problems.push(`${f.path} is missing`);
    else if (readFileSync(p, 'utf8') !== f.text) problems.push(`${f.path} is stale`);
  }
  const known = new Set([...files.map((f) => f.path), ...HAND_WRITTEN]);
  for (const f of listPluginFiles(root)) if (!known.has(f)) problems.push(`${f} is not a plugin file (nothing generates it and it is not ${HAND_WRITTEN.join(', ')})`);
  for (const f of HAND_WRITTEN) if (!existsSync(path.join(root, f))) problems.push(`${f} is missing`);
  return problems;
}

function main(argv: string[]): number {
  const root = pluginRoot();
  if (argv.includes('--check')) {
    const problems = pluginDrift(root);
    const market = rootMarketplacePath();
    if (!existsSync(market) || readFileSync(market, 'utf8') !== rootMarketplaceText()) problems.push(`${path.relative(process.cwd(), market)} is stale or missing`);
    for (const p of problems) process.stderr.write(`build-claude-code-plugin: ${p}\n`);
    if (problems.length) { process.stderr.write('build-claude-code-plugin: run `bun packages/cli/scripts/build-claude-code-plugin.ts` and commit the result\n'); return 1; }
    process.stdout.write('build-claude-code-plugin: current\n');
    return 0;
  }
  for (const f of claudeCodePluginFiles()) {
    const p = path.join(root, f.path);
    mkdirSync(path.dirname(p), { recursive: true });
    writeFileSync(p, f.text);
    process.stdout.write(`wrote ${path.relative(process.cwd(), p)}\n`);
  }
  const market = rootMarketplacePath();
  mkdirSync(path.dirname(market), { recursive: true });
  writeFileSync(market, rootMarketplaceText());
  process.stdout.write(`wrote ${path.relative(process.cwd(), market)}\n`);
  return 0;
}

if (import.meta.main) process.exit(main(process.argv.slice(2)));
