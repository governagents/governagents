/**
 * `governagents doctor`'s `codex-hooks-trusted` check, beyond the seeded
 * fault in `doctor.test.ts`: `codexHookTrustState` (the local half the Codex writer `verify`
 * reuses) on every state, and the check's heartbeat fallback and managed note.
 *
 * Codex documents no trust location (learn.chatgpt.com/docs/hooks, read 2026-10-16: trust is
 * "recorded against the hook's current hash"), so the records here are made-up locations in the
 * shapes the reader supports. They exercise the reader; they say nothing about where Codex keeps
 * trust, which the committed `capabilities.json` records as `unverified`.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { mkdirSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { CAPABILITIES, connector, hookTrustName, renderHookCommand, type CapabilitiesFile, type HookTrustStoreRecord } from '@governagents/connectors';
import { codexHookTrustState, codexHooksTrusted, codexVersion } from '../src/doctor/checks/codex-hooks-trusted';
import { createDoctorContext, realDoctorFs, type DoctorFs, type DoctorOptions } from '../src/doctor/context';
import { runDoctor } from '../src/doctor/run';
import type { DoctorResult } from '../src/doctor/types';
import { PLATFORM_TABLES } from '../src/platform/index';
import type { ExecFn } from '../src/writers/index';
import { testMachine, type TestMachine } from './writers/helpers';

const VERSION = '0.162.1';
const PLATFORM = PLATFORM_TABLES.linux;
const SPEC = connector('codex')!.hookInstall!.user!;

let m: TestMachine | undefined;
afterEach(() => { m?.cleanup(); m = undefined; });

const record = (store: HookTrustStoreRecord | null): CapabilitiesFile => {
  const r = JSON.parse(JSON.stringify(CAPABILITIES)) as CapabilitiesFile;
  const e = r.runtimes.codex!.versions[VERSION]!;
  if (store) e.hookTrust!.store = store; else delete e.hookTrust!.store;
  return r;
};
const fileStore = (over: Partial<HookTrustStoreRecord> = {}): HookTrustStoreRecord => ({
  value: 'file', os: 'linux', date: '2026-10-16', measuredBy: 'test', evidence: 'made up for the test',
  file: { path: '~/.codex/test-trust.json', env: { name: 'CODEX_HOME', path: 'test-trust.json' }, format: 'json' },
  entries: { key: ['hooks', 'trusted'], match: 'sha256-command' },
  ...over,
});

/** Codex's user hooks as the hookInstall data gives them; `extra` adds a second, differently timed command. Returns the distinct commands. */
function installHooks(t: TestMachine, opts: { extra?: boolean; home?: string } = {}): string[] {
  const hooks: Record<string, unknown[]> = {};
  const commands: string[] = [];
  for (const e of SPEC.events) {
    const timeout = opts.extra && e.event === 'PostToolUse' ? 30 : e.timeoutSeconds;
    const command = renderHookCommand(SPEC.command, timeout, t.binary);
    commands.push(command);
    hooks[e.event] = [{ matcher: e.matcher, hooks: [{ type: 'command', command, timeout }] }];
  }
  const file = path.join(opts.home ?? t.home, '.codex', 'hooks.json');
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, `${JSON.stringify({ hooks }, null, 2)}\n`);
  return [...new Set(commands)];
}

const write = (file: string, text: string) => { mkdirSync(path.dirname(file), { recursive: true }); writeFileSync(file, text); };
const paths = (t: TestMachine, env: Record<string, string> = {}) => ({ home: t.home, env });

describe('codexHookTrustState', () => {
  it('no hook file, or one without a Govern Agents entry: no-hook', () => {
    m = testMachine();
    expect(codexHookTrustState(paths(m), VERSION, { platform: PLATFORM, record: record(fileStore()) })).toEqual({ state: 'no-hook', hooksFile: path.join(m.home, '.codex', 'hooks.json') });
    write(path.join(m.home, '.codex', 'hooks.json'), JSON.stringify({ hooks: { PreToolUse: [{ matcher: '', hooks: [{ type: 'command', command: 'echo hi' }] }] } }));
    expect(codexHookTrustState(paths(m), VERSION, { platform: PLATFORM, record: record(fileStore()) }).state).toBe('no-hook');
  });

  it('a hook file that is not JSON: hooks-unreadable', () => {
    m = testMachine();
    write(path.join(m.home, '.codex', 'hooks.json'), '{ nope');
    const s = codexHookTrustState(paths(m), VERSION, { platform: PLATFORM, record: record(fileStore()) });
    expect(s.state).toBe('hooks-unreadable');
  });

  it('trusted only when the record names every distinct Govern Agents command, in the recorded form', () => {
    m = testMachine();
    const commands = installHooks(m, { extra: true });
    expect(commands).toHaveLength(2);
    const trust = path.join(m.home, '.codex', 'test-trust.json');
    write(trust, JSON.stringify({ hooks: { trusted: [hookTrustName(commands[0]!, 'sha256-command')] } }));
    const partial = codexHookTrustState(paths(m), VERSION, { platform: PLATFORM, record: record(fileStore()) });
    expect(partial).toMatchObject({ state: 'untrusted', untrusted: [commands[1]], trustFileMissing: false, trustFile: trust, version: VERSION });
    // the plain command is not the recorded form (SHA-256): still untrusted
    write(trust, JSON.stringify({ hooks: { trusted: commands } }));
    expect(codexHookTrustState(paths(m), VERSION, { platform: PLATFORM, record: record(fileStore()) }).state).toBe('untrusted');
    write(trust, JSON.stringify({ hooks: { trusted: commands.map((c) => hookTrustName(c, 'sha256-command')) } }));
    expect(codexHookTrustState(paths(m), VERSION, { platform: PLATFORM, record: record(fileStore()) })).toMatchObject({ state: 'trusted', commands, trustFile: trust });
  });

  it('reads a TOML record and object entries by field, and follows the override variable', () => {
    m = testMachine();
    const commands = installHooks(m);
    const store = fileStore({ file: { path: '~/.codex/test-trust.toml', env: { name: 'CODEX_HOME', path: 'test-trust.toml' }, format: 'toml' }, entries: { key: ['trust'], match: 'command', field: 'command' } });
    const moved = path.join(m.root, 'codex-home');
    write(path.join(moved, 'test-trust.toml'), `[trust.one]\ncommand = ${JSON.stringify(commands[0])}\n`);
    // the record moved with CODEX_HOME; the hook file did not (the hooks page names only ~/.codex/hooks.json)
    expect(codexHookTrustState(paths(m, { CODEX_HOME: moved }), VERSION, { platform: PLATFORM, record: record(store) })).toMatchObject({ state: 'trusted', trustFile: path.join(moved, 'test-trust.toml') });
    expect(codexHookTrustState(paths(m), VERSION, { platform: PLATFORM, record: record(store) })).toMatchObject({ state: 'untrusted', trustFileMissing: true });
  });

  it('unknown, never a guess: no version, an unrecorded version, no store, none, unverified, an unreadable or reshaped record', () => {
    m = testMachine();
    installHooks(m);
    const at = (version: string | null, r: CapabilitiesFile) => codexHookTrustState(paths(m!), version, { platform: PLATFORM, record: r });
    const why = (s: ReturnType<typeof at>) => (s.state === 'unknown' ? s.why : `not unknown: ${s.state}`);
    expect(why(at(null, record(fileStore())))).toContain('the ChatGPT (Codex) version could not be read');
    expect(why(at('9.9.9', record(fileStore())))).toContain('ChatGPT (Codex) 9.9.9 is not in the capabilities record');
    expect(why(at(VERSION, record(null)))).toContain('does not say where ChatGPT (Codex)');
    expect(why(at(VERSION, record({ value: 'none', os: 'linux', date: '2026-10-16', measuredBy: 'test', reason: 'only a database changed' })))).toContain('keeps no hook-trust record doctor can read (only a database changed)');
    // the committed record: unverified
    expect(why(at(VERSION, CAPABILITIES))).toContain('has not been observed yet');
    const trust = path.join(m.home, '.codex', 'test-trust.json');
    write(trust, '{ broken');
    expect(why(at(VERSION, record(fileStore())))).toContain('is not valid JSON');
    write(trust, JSON.stringify({ other: true }));
    expect(why(at(VERSION, record(fileStore())))).toContain('does not have the shape');
    // a directory where the record should be: not readable, so unknown rather than untrusted
    const dirStore = fileStore({ file: { path: '~/.codex/trust-dir', format: 'json' } });
    mkdirSync(path.join(m.home, '.codex', 'trust-dir'), { recursive: true });
    expect(why(at(VERSION, record(dirStore)))).toContain('cannot read the trust record');
  });
});

describe('the codex-hooks-trusted check', () => {
  const options = (t: TestMachine, over: Partial<DoctorOptions> = {}): DoctorOptions => {
    const bin = path.join(t.root, 'bin');
    mkdirSync(bin, { recursive: true });
    writeFileSync(path.join(bin, 'codex'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    const exec: ExecFn = (file) => (path.basename(file) === 'codex' ? { status: 0, stdout: `codex-cli ${VERSION}\n`, stderr: '' } : { status: 127, stdout: '', stderr: '' });
    return { home: t.home, env: { PATH: `${bin}:/usr/bin:/bin` }, projectDir: null, platform: PLATFORM, uid: process.getuid!(), now: () => Date.now(), exec, systemRoot: path.join(t.root, 'system'), ...over };
  };
  const run = async (opts: DoctorOptions): Promise<DoctorResult[]> => runDoctor([codexHooksTrusted], createDoctorContext(opts));

  it('reads the version from codex --version, through the path table', () => {
    m = testMachine();
    const ctx = createDoctorContext(options(m));
    expect(codexVersion(ctx)).toEqual({ path: path.join(m.root, 'bin', 'codex'), version: VERSION });
    expect(codexVersion({ ...ctx, paths: { ...ctx.paths, env: { PATH: '/nonexistent' } } })).toEqual({ path: null, version: null });
  });

  it('a hook file that is not JSON warns; nothing is reported without a hook', async () => {
    m = testMachine();
    expect(await run(options(m))).toEqual([]);
    write(path.join(m.home, '.codex', 'hooks.json'), '{ nope');
    const r = await run(options(m));
    expect(r.map((x) => x.status)).toEqual(['warn']);
    expect(r[0]!.message).toContain('whether it trusts them, is unknown');
  });

  it('the heartbeat fallback: an evidence error is not verified, and so is a hook file whose change time is unknown', async () => {
    m = testMachine();
    installHooks(m);
    let calls = 0;
    const failing = async () => { calls++; throw new Error('GET /cli/me answered 503'); };
    let r = await run(options(m, { lastHookEvent: failing }));
    expect(r.map((x) => x.status)).toEqual(['warn']);
    expect(r[0]!.message).toContain('GET /cli/me answered 503');
    expect(calls).toBe(1);
    const noMtime: DoctorFs = { ...realDoctorFs, mtimeMs: undefined };
    r = await run(options(m, { fs: noMtime, lastHookEvent: async () => ({ state: 'seen', at: new Date(Date.now() + 60_000).toISOString() }) }));
    expect(r.map((x) => x.status)).toEqual(['warn']);
    expect(r[0]!.message).toContain('last changed is unknown');
  });

  it('managed hooks in requirements.toml are trusted by policy: ok, noted, beside the user install\'s result', async () => {
    m = testMachine();
    const managed = connector('codex')!.hookInstall!.managed!;
    const command = renderHookCommand(managed.command, 600, '/usr/local/bin/swayantra');
    write(path.join(m.root, 'system', 'etc', 'codex', 'requirements.toml'), `allow_managed_hooks_only = true\n\n[features]\nhooks = true\n\n[[hooks.PreToolUse]]\nmatcher = ""\n\n[[hooks.PreToolUse.hooks]]\ntype = "command"\ncommand = ${JSON.stringify(command)}\ntimeout = 600\n`);
    let r = await run(options(m));
    expect(r).toEqual([expect.objectContaining({ status: 'ok', runtime: 'codex', path: '/etc/codex/requirements.toml' })]);
    expect(r[0]!.message).toContain('trusted by policy');
    installHooks(m);
    r = await run(options(m));
    expect(r.map((x) => x.status)).toEqual(['ok', 'warn']);
  });

  it('declares a login check that reads only local files and the context\'s hook-event evidence', () => {
    expect(codexHooksTrusted).toMatchObject({ id: 'codex-hooks-trusted', network: 'login', step: '3.2b' });
  });
});
