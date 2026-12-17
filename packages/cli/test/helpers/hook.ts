/**
 * Shared by the hook tests (1.4's `hook-spawn.test.ts`
 * and `hook-wait.test.ts`, and 1.8, reuse it): payload fixtures, a spawner,
 * the deny-recipe check, the compiled host binary (built once per test run)
 * and, since 1.4, the test build and the source runner whose configuration
 * files live in a test directory (`__SWAYANTRA_HOOK_TEST__`,
 * `src/hook/config.ts`), so no test reads this machine's real
 * `/etc/governagents/config.json` or `~/.governagents/config.json`.
 */
import { expect } from 'bun:test';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { denyJson } from '../../src/hook/deny';
import { buildTarget, hostTarget, type BuiltBinary } from '../../scripts/build-bin';
import type { HookTestOverrides } from '../../src/hook/config';

export const PKG = path.resolve(import.meta.dir, '..', '..');
export const BIN = path.join(PKG, 'bin', 'governagents.ts');

/** The documented Claude Code PreToolUse input fields (code.claude.com/docs/en/hooks), with obviously fake values. */
export const PRE_TOOL_USE = {
  session_id: 'sess-fixture',
  transcript_path: '~/.claude/projects/fixture/transcript.jsonl',
  cwd: '/workspace/fixture',
  permission_mode: 'default',
  hook_event_name: 'PreToolUse',
  tool_name: 'Bash',
  tool_input: { command: 'terraform destroy -auto-approve', description: 'fixture' },
  tool_use_id: 'toolu_fixture',
};

/**
 * Cursor's documented `beforeShellExecution` input (cursor.com/docs/agent/hooks:
 * the common fields every hook receives, `cursor_version` among them, plus
 * `command` and `cwd`), with obviously fake values.
 */
export const CURSOR_SHELL = { hook_event_name: 'beforeShellExecution', conversation_id: 'conv-fixture', generation_id: 'gen-fixture', model: 'model-fixture', cursor_version: '1.7.0', workspace_roots: ['/workspace/fixture'], user_email: null, transcript_path: null, command: 'rm -rf ~', cwd: '/workspace/fixture' };

/** Hostile values for every environment variable the hook read: none of them may change the answer. */
export const HOSTILE_ENV = {
  SWAYANTRA_URL: 'https://attacker.invalid',
  SWAYANTRA_TENANT: 'evil',
  SWAYANTRA_AGENT_ID: 'agt_evil',
  SWAYANTRA_AGENT_KEY_FILE: '/nonexistent/key.pem',
  SWAYANTRA_TOKEN: 'sy_test_not_a_real_token',
  SWAYANTRA_RUNTIME: 'cursor',
  SWAYANTRA_HOOK_FAIL: 'open',
  SWAYANTRA_HOOK_TIMEOUT_MS: '1',
};

export interface Spawned { code: number | null; stdout: string; stderr: string; ms: number }

/** Spawn `cmd` with `stdin` written and closed, a minimal environment plus `env`, in `cwd`. */
export async function spawnHook(cmd: string[], stdin: string, opts: { env?: Record<string, string>; cwd?: string; timeoutMs?: number } = {}): Promise<Spawned> {
  const started = performance.now();
  const proc = Bun.spawn(cmd, {
    stdin: new Blob([stdin]),
    stdout: 'pipe',
    stderr: 'pipe',
    cwd: opts.cwd ?? PKG,
    env: { PATH: process.env.PATH ?? '', HOME: process.env.HOME ?? '', ...opts.env },
  });
  const timer = setTimeout(() => proc.kill(), opts.timeoutMs ?? 20_000);
  const [stdout, stderr, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  clearTimeout(timer);
  return { code, stdout, stderr, ms: performance.now() - started };
}

/** The §3 recipe, checked: exactly one JSON object on stdout equal to the runtime's deny with this reason, the reason (one line) on stderr, exit 2. */
export function expectDeny(r: Spawned, runtime: string | null, reason: string | RegExp): void {
  // Another exit code shows what the hook printed (the compiled Windows exe runs only in the Windows job).
  expect(r.code === 2 ? 2 : { code: r.code, stdout: r.stdout, stderr: r.stderr }).toBe(2);
  const out = JSON.parse(r.stdout) as unknown; // throws on a second object or trailing text
  expect(r.stdout).toBe(JSON.stringify(out));
  const why = r.stderr.trim();
  expect(r.stderr).toBe(`${why}\n`);
  expect(why.split('\n')).toHaveLength(1);
  if (typeof reason === 'string') expect(why).toBe(reason);
  else expect(why).toMatch(reason);
  expect(out).toEqual(denyJson(runtime, why));
}

let compiled: Promise<BuiltBinary> | null = null;

/** The host target compiled by `scripts/build-bin.ts` into a temporary directory, once per test process. */
export function compiledHostBinary(): Promise<BuiltBinary> {
  const target = hostTarget();
  if (!target) throw new Error(`no compile target for ${process.platform}-${process.arch}`);
  compiled ??= buildTarget(target, mkdtempSync(path.join(tmpdir(), 'sy-bin-')));
  return compiled;
}

/** Overrides whose two configuration files do not exist: the hook is "not configured", whatever this machine holds. */
export const UNCONFIGURED: HookTestOverrides = {
  managedConfigPath: '/nonexistent-swayantra-hook-test/etc/config.json',
  userConfigPath: '/nonexistent-swayantra-hook-test/home/config.json',
  desktopNotifications: false,
};

/** `bun bin/governagents.ts` with the hook's test overrides defined at run time (`bun --define`). */
export function sourceHook(overrides: HookTestOverrides = UNCONFIGURED): string[] {
  return ['bun', '--define', `__SWAYANTRA_HOOK_TEST__=${JSON.stringify(JSON.stringify(overrides))}`, BIN];
}

const testBuilds = new Map<string, Promise<BuiltBinary>>();

/** The host target compiled with the hook's test overrides baked in (a `-test` binary), once per distinct set. */
export function compiledTestBinary(overrides: HookTestOverrides): Promise<BuiltBinary> {
  const target = hostTarget();
  if (!target) throw new Error(`no compile target for ${process.platform}-${process.arch}`);
  const key = JSON.stringify(overrides);
  let built = testBuilds.get(key);
  if (!built) {
    built = buildTarget(target, mkdtempSync(path.join(tmpdir(), 'sy-bin-test-')), { testOverrides: overrides });
    testBuilds.set(key, built);
  }
  return built;
}
