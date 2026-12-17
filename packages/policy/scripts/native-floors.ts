#!/usr/bin/env bun
/**
 * Print the offline floor for a runtime, or keep its snapshot in step.
 *
 *   bun packages/policy/scripts/native-floors.ts --runtime claude-code [--settings]
 *   bun packages/policy/scripts/native-floors.ts --runtime cursor-cli --home "$HOME" [--settings]
 *   bun packages/policy/scripts/native-floors.ts --runtime codex [--rules-file | --requirements-toml [--no-deny-read]]
 *   bun packages/policy/scripts/native-floors.ts --runtime copilot [--settings]
 *   bun packages/policy/scripts/native-floors.ts --check
 *   bun packages/policy/scripts/native-floors.ts --write-snapshot
 *
 * `--settings` prints a settings fragment the runtime reads as is: for Claude
 * Code `{ "permissions": { "deny": [...] } }` (pass it with
 * `claude --settings <file>`), for the Cursor CLI
 * `{ "permissions": { "allow": [], "deny": [...] } }` (a project's
 * `.cursor/cli.json`, where only permissions can be set), for Copilot the
 * managed-settings keys `{ "permissions": { "deny": [...],
 * "disableBypassPermissionsMode": "disable" } }`. For Codex, `--rules-file`
 * prints `~/.codex/rules/governagents.rules` (Starlark; `codex execpolicy check
 * --rules <file> -- <command>` reads it) and `--requirements-toml` the
 * `requirements.toml` tables. Without them, the compiled floor as JSON. The
 * live runs at the end of the build use this (docs/dev/command-classifier.md,
 * "Native floors"); the writers call `compileNativeFloor` directly.
 *
 * `--check` fails when the compiled rules differ from
 * `test/fixtures/floors/compiled.json` while `NATIVE_FLOOR_VERSION` is
 * unchanged (bump it, then `--write-snapshot`). `test/floors.test.ts` runs
 * the same check.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { codexRequirementsFragment, compileNativeFloor, copilotManagedSettingsFragment, isNativeFloorRuntime, NATIVE_FLOOR_RUNTIMES, NATIVE_FLOOR_VERSION, renderCodexRequirementsToml, renderCodexRulesFile, type NativeFloor, type NativeFloorRuntime } from '../src/floors';

/** The home directory the snapshot compiles the Cursor CLI's home-directory rules against (the corpus's default context). */
export const SNAPSHOT_HOME = '/home/dev';
export const SNAPSHOT_PATH = join(import.meta.dir, '..', 'test', 'fixtures', 'floors', 'compiled.json');

export interface FloorSnapshot {
  version: number;
  home: string;
  runtimes: Record<NativeFloorRuntime, { rule: string; riskId: string }[]>;
}

export function buildSnapshot(): FloorSnapshot {
  const runtimes = Object.fromEntries(NATIVE_FLOOR_RUNTIMES.map((r) => [r, compileNativeFloor(r, { homeDir: SNAPSHOT_HOME }).rules])) as FloorSnapshot['runtimes'];
  return { version: NATIVE_FLOOR_VERSION, home: SNAPSHOT_HOME, runtimes };
}

/** Why the committed snapshot does not hold, or null. */
export function snapshotProblem(committed: FloorSnapshot | null, fresh: FloorSnapshot = buildSnapshot()): string | null {
  if (!committed) return `no snapshot at ${SNAPSHOT_PATH}: run --write-snapshot`;
  if (committed.version > fresh.version) return `NATIVE_FLOOR_VERSION ${fresh.version} is lower than the snapshot's ${committed.version}`;
  const same = JSON.stringify(committed.runtimes) === JSON.stringify(fresh.runtimes) && committed.home === fresh.home;
  if (committed.version === fresh.version && !same) return `the compiled rules changed: bump NATIVE_FLOOR_VERSION (now ${fresh.version}) in packages/policy/src/floors/index.ts, then run --write-snapshot`;
  if (committed.version < fresh.version) return `NATIVE_FLOOR_VERSION is ${fresh.version} and the snapshot is ${committed.version}: run --write-snapshot`;
  return null;
}

export function readSnapshot(): FloorSnapshot | null {
  try {
    return JSON.parse(readFileSync(SNAPSHOT_PATH, 'utf8')) as FloorSnapshot;
  } catch {
    return null;
  }
}

export function settingsFragment(floor: NativeFloor): unknown {
  const deny = floor.rules.map((r) => r.rule);
  switch (floor.runtime) {
    case 'claude-code':
      return { permissions: { deny } };
    case 'cursor-cli':
      // The Cursor CLI reference shows no project-file example; "only permissions can be configured at the project level".
      return { permissions: { allow: [], deny } };
    case 'copilot':
      return copilotManagedSettingsFragment(floor);
    case 'codex':
      return codexRequirementsFragment(floor);
  }
}

function main(argv: string[]): number {
  const arg = (name: string) => {
    const i = argv.indexOf(name);
    return i >= 0 ? argv[i + 1] : undefined;
  };
  if (argv.includes('--check')) {
    const problem = snapshotProblem(readSnapshot());
    if (problem) {
      console.error(problem);
      return 1;
    }
    console.log(`native floors match the snapshot (version ${NATIVE_FLOOR_VERSION})`);
    return 0;
  }
  if (argv.includes('--write-snapshot')) {
    writeFileSync(SNAPSHOT_PATH, `${JSON.stringify(buildSnapshot(), null, 2)}\n`);
    console.log(`wrote ${SNAPSHOT_PATH}`);
    return 0;
  }
  const runtime = arg('--runtime');
  if (!isNativeFloorRuntime(runtime)) {
    console.error(`--runtime must be one of ${NATIVE_FLOOR_RUNTIMES.join(', ')}`);
    return 2;
  }
  const home = arg('--home');
  const floor = compileNativeFloor(runtime, home ? { homeDir: home } : {});
  for (const s of floor.skipped) console.error(`skipped (${s.riskId}) ${s.spec}: ${s.reason}`);
  if (runtime === 'codex' && argv.includes('--rules-file')) {
    process.stdout.write(renderCodexRulesFile(floor));
    return 0;
  }
  if (runtime === 'codex' && argv.includes('--requirements-toml')) {
    process.stdout.write(renderCodexRequirementsToml(floor, { denyRead: !argv.includes('--no-deny-read') }));
    return 0;
  }
  console.log(JSON.stringify(argv.includes('--settings') ? settingsFragment(floor) : floor, null, 2));
  return 0;
}

if (import.meta.main) process.exit(main(process.argv.slice(2)));
