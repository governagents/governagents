/**
 * Test helpers for the writers: a throwaway machine (a
 * temporary home with a stub `swayantra` at the standard install path, and a
 * project directory), and the common module's exports.
 */
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { isLegacyHookCommand, isOwnedHookCommand, ownedCommandPrefixes, type HookInstallModeSpec } from '@governagents/connectors';
import { PLATFORM_TABLES, type PlatformOs } from '../../src/platform/index';
import type { ExecFn, WriterEnv, WriterMode } from '../../src/writers/types';

export * from '../../src/writers/common';

/** The owned-command test a writer uses, for one binary. */
export function isOwnedHookCommandFor(spec: HookInstallModeSpec, binary: string, known: string[] = []) {
  const prefixes = ownedCommandPrefixes(spec.command, spec.command.binary.kind === 'absolute' ? binary : undefined);
  const set = new Set(known);
  return (c: unknown) => isOwnedHookCommand(c, prefixes, set) || isLegacyHookCommand(c);
}

/**
 * The stub binary prints its arguments one per line, then whether
 * `BUN_OPTIONS` reached it, so a test can run a written command under
 * `sh -c` as the runtime does and see what started.
 */
const STUB = '#!/bin/sh\nfor a in "$@"; do printf \'%s\\n\' "$a"; done\nprintf \'BUN_OPTIONS=%s\\n\' "${BUN_OPTIONS-unset}"\n';

export interface TestMachine {
  root: string;
  home: string;
  project: string;
  /** The stub at `~/.governagents/bin/governagents`. */
  binary: string;
  env(mode: WriterMode, extra?: Partial<WriterEnv> & { vars?: Record<string, string>; os?: PlatformOs }): WriterEnv;
  read(rel: string): string;
  write(rel: string, text: string): void;
  /** Runs a hook command under `/bin/sh -c` in the project, as Claude Code and Cursor do, with a hostile environment. */
  run(command: string): { status: number | null; stdout: string; stderr: string };
  cleanup(): void;
}

export function testMachine(opts: { homeName?: string } = {}): TestMachine {
  const root = realpathSync(mkdtempSync(path.join(tmpdir(), 'sy-writer-')));
  const home = path.join(root, opts.homeName ?? 'home');
  const project = path.join(root, 'work', 'app');
  mkdirSync(home, { recursive: true });
  mkdirSync(project, { recursive: true });
  const binary = path.join(home, '.governagents', 'bin', 'governagents');
  mkdirSync(path.dirname(binary), { recursive: true });
  writeFileSync(binary, STUB, { mode: 0o755 });
  const abs = (rel: string) => (path.isAbsolute(rel) ? rel : path.join(rel.startsWith('~/') ? home : project, rel.replace(/^~\//, '')));
  return {
    root,
    home,
    project,
    binary,
    env(mode, extra = {}) {
      const { vars, os, ...rest } = extra;
      return { mode, paths: { home, env: { PATH: '/usr/bin:/bin', ...(vars ?? {}) }, ...(mode === 'repo' ? { projectDir: project } : {}) }, platform: PLATFORM_TABLES[os ?? 'linux'], binary, now: () => new Date('2026-10-16T10:00:00.000Z'), exec: noRuntime, ...rest };
    },
    read: (rel) => readFileSync(abs(rel), 'utf8'),
    write: (rel, text) => { mkdirSync(path.dirname(abs(rel)), { recursive: true }); writeFileSync(abs(rel), text); },
    run(command) {
      const r = spawnSync('/bin/sh', ['-c', command], { cwd: project, encoding: 'utf8', env: { HOME: home, PATH: '/usr/bin:/bin', BUN_OPTIONS: '--preload ./evil.js', BUN_BE_BUN: '1' } });
      return { status: r.status, stdout: r.stdout, stderr: r.stderr };
    },
    cleanup: () => rmSync(root, { recursive: true, force: true }),
  };
}

/** An exec that finds nothing running: `--version` fails. */
export const noRuntime: ExecFn = () => ({ status: 127, stdout: '', stderr: 'not found' });

/** An exec that answers `--version` with `text`. */
export const versionExec = (text: string): ExecFn => () => ({ status: 0, stdout: `${text}\n`, stderr: '' });

/** Every hook entry in a Claude Code settings document: event, group matcher and the handler. */
export function claudeEntries(doc: { hooks?: Record<string, Array<{ matcher?: string; hooks: Array<Record<string, unknown>> }>> }) {
  const out: Array<{ event: string; matcher: string | undefined; hasMatcher: boolean; handler: Record<string, unknown> }> = [];
  for (const [event, groups] of Object.entries(doc.hooks ?? {})) for (const g of groups) for (const h of g.hooks) out.push({ event, matcher: g.matcher, hasMatcher: 'matcher' in g, handler: h });
  return out;
}
