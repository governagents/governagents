/**
 * `governagents doctor`, the local checks.
 *
 * A healthy machine is built the way `init` will build it: a temporary home with the stub binary at
 * `~/.governagents/bin/governagents`, the Claude Code and Cursor writers applied, the hook's config
 * and agent key, and the signed release manifest `install.sh` saves (with a throwaway test
 * key). Every check reports `ok` on it. Then one fault is seeded per test:
 *
 *   - the five beta faults of the plan's exit criterion that need no login: clock skew (a fake
 *     `Date` header), a missing binary, a disabled hook (entries removed, or a user-level
 *     `disableAllHooks`), double registration in one file, and a project-level `disableAllHooks`;
 *   - and the rest of each check: a tampered binary, an expired or untrusted manifest, open key
 *     modes, the file-credential fallback, an old or unmeasured runtime, an unreachable or unready
 *     control plane, a missing or refused config, a changed entry.
 *
 * No check in this step makes a request that needs a CLI login: the fake HTTP client records every
 * request, and the only one is an unauthenticated `GET /readyz`. This adds the untrusted-Codex-hook
 * fault, the Copilot repository `disableAllHooks` and `policy.d` owner faults, and cases on
 * its writers' output. This adds the login checks (`hooks-live`, `agents-per-runtime`, `region`) at the
 * end of this file: the healthy machine answers them from a fake `GET /cli/me` (`Fixture.me`), which
 * the context reads through `cliMe` and never through the readyz client.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { appendFileSync, chmodSync, existsSync, mkdirSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { doctorMain, parseDoctorArgs } from '../src/commands/doctor';
import { CAPABILITIES, connector, hookTrustName, renderHookCommand, type CapabilitiesFile } from '@governagents/connectors';
import { DOCTOR_CHECKS } from '../src/doctor/checks/index';
import { clockSkewMs } from '../src/doctor/checks/clock-skew';
import { runtimeVersions } from '../src/doctor/checks/runtime-versions';
import { createDoctorContext, gitRoot, type DoctorOptions } from '../src/doctor/context';
import { NO_LOGIN_REASON, type CliMeProbe } from '../src/doctor/login';
import { hookCommandBinary, shellWords } from '../src/doctor/hook-files';
import { doctorText, runDoctor } from '../src/doctor/run';
import type { DoctorResult } from '../src/doctor/types';
import type { HookFetch, HookRequestInit } from '../src/hook/http-client';
import { PLATFORM_TABLES } from '../src/platform/index';
import { canonicalManifest, utcSeconds, type ReleaseManifest } from '../src/release/manifest';
import { writerFor, type ExecFn } from '../src/writers/index';
import { installGitCredentialConfig } from '../src/writers/git-credential';
import { writeSideDoorConfigs } from '../src/writers/side-doors';
import { defaultBrokerSideDoors } from '@governagents/broker';
import { parseGitConfig } from '../src/hook/ecd';
import { sha256, signManifestWith, testKey, type TestKey } from './helpers/release';
import { testMachine, type TestMachine } from './writers/helpers';
import { installPlugin } from './helpers/claude-code-plugin';

const NOW = Date.parse('2026-10-16T10:00:00Z');
const DAY = 86_400_000;
const AGENT = 'agt-doctor-test-1';
const ORIGIN = 'https://app.example.test';
const UID = process.getuid!();
const VERSIONS: Record<string, string> = { claude: '2.1.299 (Claude Code)', 'cursor-agent': '2026.10.14-0f9edde' };

interface Request { url: string; init: HookRequestInit }

interface Fixture {
  m: TestMachine;
  /** The directory holding the fake `claude` and `cursor-agent` on PATH. */
  runtimes: string;
  key: TestKey;
  requests: Request[];
  /** What the fake control plane answers. */
  answer: { status: number; date: string | null; error: Error | null };
  versions: Record<string, string>;
  /** What the fake `GET /cli/me` answers the login checks (default: this machine's agent, heard from after every file here was written). */
  me: CliMeProbe;
  options(over?: Partial<DoctorOptions>): DoctorOptions;
  run(over?: Partial<DoctorOptions>): Promise<DoctorResult[]>;
  /** `~/…` or project-relative. */
  file(rel: string): string;
  json(rel: string): Record<string, unknown>;
  writeJson(rel: string, doc: unknown): void;
}

let f: Fixture | undefined;
afterEach(() => { f?.m.cleanup(); f = undefined; });

function writeManifest(m: TestMachine, key: TestKey, over: Partial<ReleaseManifest> = {}, sign: TestKey = key): void {
  const body = readFileSync(m.binary);
  const manifest: ReleaseManifest = {
    v: 'srm1',
    kid: key.kid,
    version: '0.2.0',
    channel: 'beta',
    issuedAt: utcSeconds(NOW - DAY),
    expiresAt: utcSeconds(NOW + 30 * DAY),
    artifacts: { 'linux-x64': { sha256: sha256(body), size: body.length, url: 'https://get.example.invalid/v0.2.0/swayantra-linux-x64' } },
    installScriptSha256: sha256('install.sh'),
    ...over,
  };
  const dir = path.join(m.home, '.governagents', 'release');
  mkdirSync(dir, { recursive: true });
  writeFileSync(path.join(dir, 'manifest.json'), `${canonicalManifest(manifest)}\n`);
  writeFileSync(path.join(dir, 'manifest.json.sig'), `${signManifestWith(sign.privateKey, manifest)}\n`);
}

/** A machine as `init` leaves it: both writers applied, the config, the key and the manifest in place. */
async function healthy(): Promise<Fixture> {
  const m = testMachine();
  const runtimes = path.join(m.root, 'runtime-bin');
  mkdirSync(runtimes);
  for (const name of Object.keys(VERSIONS)) writeFileSync(path.join(runtimes, name), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  for (const runtime of ['claude-code', 'cursor'] as const) {
    const w = writerFor(runtime, m.env('user'));
    await w.apply(await w.plan());
  }
  await installGitCredentialConfig(m.env('user'), m.binary);
  await writeSideDoorConfigs(m.env('user'), ['claude-code', 'cursor'], defaultBrokerSideDoors());
  const state = path.join(m.home, '.governagents');
  chmodSync(state, 0o700);
  mkdirSync(path.join(state, 'keys'), { mode: 0o700 });
  chmodSync(path.join(state, 'keys'), 0o700);
  writeFileSync(path.join(state, 'keys', `${AGENT}.pem`), '-----BEGIN PRIVATE KEY-----\nTEST-ONLY-NOT-A-KEY\n-----END PRIVATE KEY-----\n', { mode: 0o600 });
  writeFileSync(path.join(state, 'config.json'), `${JSON.stringify({ version: 1, url: ORIGIN, tenant: 'acme', agentId: AGENT, keyPath: `~/.governagents/keys/${AGENT}.pem`, pinnedHost: 'app.example.test' }, null, 2)}\n`, { mode: 0o600 });
  const key = testKey();
  writeManifest(m, key);
  const requests: Request[] = [];
  const answer: Fixture['answer'] = { status: 200, date: new Date(NOW).toUTCString(), error: null };
  const versions = { ...VERSIONS };
  // An hour from now, so after every file the fixture writes (their mtimes are the real clock's, not NOW).
  const heardAt = new Date(Date.now() + 3_600_000).toISOString();
  const me: CliMeProbe = { state: 'ok', me: { user: { id: 'usr-1', email: 'dev@example.test' }, tenant: { slug: 'acme', name: 'Acme' }, apiBase: ORIGIN, mfaEnrolled: true, agents: [{ id: AGENT, slug: 'claude-code-devbox-abc123', runtime: 'claude-code', status: 'active', installSource: 'cli', machine: { id: 'mch-1', hostname: 'devbox' }, lastHeartbeatAt: heardAt, lastSeenAt: heardAt }] } };
  const exec: ExecFn = (file) => {
    if (path.basename(file) === 'git') {
      const config = parseGitConfig(readFileSync(path.join(m.home, '.gitconfig'), 'utf8'));
      return { status: 0, stdout: [...config].flatMap(([key, values]) => values.map((value) => `${key}\n${value}\0`)).join(''), stderr: '' };
    }
    return versions[path.basename(file)] ? { status: 0, stdout: `${versions[path.basename(file)]}\n`, stderr: '' } : { status: 127, stdout: '', stderr: 'not found' };
  };
  const fetch: HookFetch = async (url, init) => {
    requests.push({ url, init });
    if (answer.error) throw answer.error;
    return { status: answer.status, headers: new Headers(answer.date ? { date: answer.date } : {}), text: async () => '{"status":"ready"}' };
  };
  const options = (over: Partial<DoctorOptions> = {}): DoctorOptions => ({
    home: m.home,
    env: { PATH: `${runtimes}:/usr/bin:/bin` },
    projectDir: m.project,
    platform: PLATFORM_TABLES.linux,
    uid: UID,
    account: { name: 'dev', uid: UID, home: m.home },
    now: () => NOW,
    build: { version: '0.2.0', target: 'linux-x64', compiled: true },
    daemonProbe: async () => ({ version: '0.2.0', mode: 0o600, uid: UID }),
    execPath: m.binary,
    releaseKeys: key.keys,
    systemRoot: path.join(m.root, 'system'),
    exec,
    fetch,
    cliMe: async () => fx.me,
    ...over,
  });
  const file = (rel: string) => (rel.startsWith('~/') ? path.join(m.home, rel.slice(2)) : path.join(m.project, rel));
  const fx: Fixture = {
    m, runtimes, key, requests, answer, versions, me, options,
    run: (over) => runDoctor(DOCTOR_CHECKS, createDoctorContext(options(over))),
    file,
    json: (rel) => JSON.parse(readFileSync(file(rel), 'utf8')) as Record<string, unknown>,
    writeJson: (rel, doc) => { mkdirSync(path.dirname(file(rel)), { recursive: true }); writeFileSync(file(rel), `${JSON.stringify(doc, null, 2)}\n`); },
  };
  f = fx;
  return fx;
}

const of = (results: DoctorResult[], check: string) => results.filter((r) => r.check === check);
/**
 * The Cursor file init writes registers preToolUse beside beforeShellExecution, beforeReadFile and
 * beforeMCPExecution. A file read is decided twice, and a shell or MCP call once only when Cursor sends preToolUse's
 * tool_use_id on its execution event, which doctor cannot see; doctor warns about it on every machine
 * init set up. The rest of a healthy machine is ok.
 */
const isCursorPairWarn = (r: DoctorResult) => r.check === 'double-registration' && r.runtime === 'cursor' && r.status === 'warn' && r.message.includes('runs both preToolUse and');
const notOk = (results: DoctorResult[]) => results.filter((r) => r.status !== 'ok' && !isCursorPairWarn(r));
const statusOf = (results: DoctorResult[], check: string, runtime?: string) => of(results, check).filter((r) => runtime === undefined || r.runtime === runtime).map((r) => r.status);

describe('a healthy machine', () => {
  it('reports every check ok, and every check reports', async () => {
    const fx = await healthy();
    const results = await fx.run();
    expect(notOk(results)).toEqual([]);
    // Checks about a runtime this machine does not have report nothing (the Copilot checks: test/doctor-copilot.test.ts;
    // the codex-hooks-trusted: below and test/doctor-codex.test.ts).
    // The vscode-harness: this machine has no VS Code (test/doctor-vscode-harness.test.ts).
    // The windows-managed: Windows only (test/doctor-windows.test.ts).
    const ABSENT_RUNTIME_CHECKS = new Set(['copilot-repo-disable-all-hooks', 'copilot-policy-d-owner', 'copilot-repo-hook-file', 'codex-hooks-trusted', 'vscode-harness', 'windows-managed']);
    for (const c of DOCTOR_CHECKS) {
      if (ABSENT_RUNTIME_CHECKS.has(c.id)) expect(of(results, c.id)).toEqual([]);
      else expect(of(results, c.id).length).toBeGreaterThan(0);
    }
    expect(statusOf(results, 'hooks-present')).toEqual(['ok', 'ok']);
    expect(of(results, 'hooks-present').map((r) => r.runtime)).toEqual(['claude-code', 'cursor']);
    expect(results.filter(isCursorPairWarn)).toHaveLength(1);
    expect(of(results, 'binary')[0]!.message).toContain('is the released governagents 0.2.0 (linux-x64)');
    expect(of(results, 'runtime-versions').map((r) => r.message)).toEqual([
      expect.stringContaining('Claude Code 2.1.299'),
      expect.stringContaining('Grok Build (Cursor) 2026.10.14-0f9edde'),
    ]);
  });

  it('in local mode says so, and asks for no workspace, heartbeat, region or daemon', async () => {
    const fx = await healthy();
    writeFileSync(fx.file('~/.governagents/config.json'), JSON.stringify({ version: 1, mode: 'local' }), { mode: 0o600 });
    const results = await fx.run({ daemonProbe: async () => { throw new Error('no daemon'); } });
    expect(of(results, 'hook-config')).toEqual([expect.objectContaining({ status: 'ok', message: expect.stringContaining('local mode') })]);
    for (const c of ['hooks-live', 'region', 'reachability', 'daemon']) expect(of(results, c)).toEqual([]);
    expect(results.filter((r) => r.status === 'fail')).toEqual([]);
  });

  it('notes, as ok, that Cursor also runs the Claude Code hooks (the server merges that arrival with Cursor\'s own)', async () => {
    const fx = await healthy();
    const info = of(await fx.run(), 'double-registration').find((r) => r.runtime === 'cursor' && r.status === 'ok');
    expect(info).toMatchObject({ status: 'ok' });
    expect(info!.message).toContain('Grok Build (Cursor) also runs the Claude Code hooks');
    expect(info!.message).toContain('merges that arrival with its own');
    expect(info!.message).not.toContain('one decision');
  });

  it('warns that the Cursor file init writes decides each file read twice, and a shell or MCP call twice unless Cursor sends the id', async () => {
    const fx = await healthy();
    const w = of(await fx.run(), 'double-registration').filter((r) => r.status === 'warn');
    expect(w).toEqual([expect.objectContaining({ runtime: 'cursor', path: fx.file('~/.cursor/hooks.json') })]);
    expect(w[0]!.message).toContain('Grok Build (Cursor) runs both preToolUse and beforeShellExecution, beforeReadFile or beforeMCPExecution for one shell, file read or MCP call');
    expect(w[0]!.message).toContain('each file read is decided twice (beforeReadFile carries no tool_use_id)');
    expect(w[0]!.message).toContain('each shell or MCP call is decided once only when Grok Build (Cursor) sends preToolUse\'s tool_use_id on beforeShellExecution or beforeMCPExecution');
    // The pairing does not cover an MCP call whose preToolUse is decided first.
    expect(w[0]!.message).toContain('; an MCP call whose preToolUse arrives first (it names no server) is decided twice');
    // without beforeMCPExecution there is no MCP pair to qualify
    const noMcp = fx.json('~/.cursor/hooks.json') as { hooks: Record<string, unknown> };
    delete noMcp.hooks.beforeMCPExecution;
    fx.writeJson('~/.cursor/hooks.json', noMcp);
    const w2 = of(await fx.run(), 'double-registration').filter((r) => r.status === 'warn');
    expect(w2[0]!.message).not.toContain('MCP call whose preToolUse arrives first');
    // a Cursor file without the specific before* events (preToolUse alone) has no such pair
    const doc = fx.json('~/.cursor/hooks.json') as { hooks: Record<string, unknown> };
    for (const e of ['beforeShellExecution', 'beforeReadFile', 'beforeMCPExecution']) delete doc.hooks[e];
    fx.writeJson('~/.cursor/hooks.json', doc);
    expect(of(await fx.run(), 'double-registration').filter((r) => r.status === 'warn')).toEqual([]);
  });

  it('makes no request that needs a CLI login: one unauthenticated GET /readyz, shared by reachability and clock-skew', async () => {
    const fx = await healthy();
    await fx.run();
    expect(fx.requests.map((r) => [r.init.method, r.url])).toEqual([['GET', `${ORIGIN}/readyz`]]);
    const headers = Object.keys((fx.requests[0]!.init.headers ?? {}) as Record<string, string>).map((h) => h.toLowerCase());
    expect(headers.filter((h) => h === 'authorization' || h === 'cookie' || h.startsWith('x-swayantra'))).toEqual([]);
    expect(fx.requests[0]!.init.body ?? null).toBeNull();
    expect(fx.requests[0]!.init.redirect).toBe('manual');
    expect(fx.requests[0]!.init.tls?.rejectUnauthorized).toBe(true);
    for (const c of DOCTOR_CHECKS.filter((x) => x.step === '5.6a')) expect(c.network === 'none' || c.network === 'anonymous').toBe(true);
    // The codex-hooks-trusted (only where Codex keeps no readable trust record) and the three read GET /cli/me
    // through the context's cliMe (the fake answer here), never through the readyz client.
    // The vscode-harness reads the VS Code heartbeat from it too.
    expect(DOCTOR_CHECKS.filter((x) => x.network === 'login').map((c) => c.id)).toEqual(['codex-hooks-trusted', 'hooks-live', 'agents-per-runtime', 'region', 'vscode-harness']);
  });

  it('governagents doctor --json prints the list and exits 0; text mode prints a line per result', async () => {
    const fx = await healthy();
    let out = '';
    const code = await doctorMain(['--json'], { out: (t) => { out += t; }, err: () => {}, options: fx.options() });
    expect(code).toBe(0);
    const doc = JSON.parse(out) as { doctor: number; ok: boolean; counts: Record<string, number>; results: DoctorResult[] };
    expect(doc).toMatchObject({ doctor: 1, ok: true, counts: { warn: 1, fail: 0 } });
    expect(doc.results.every((r) => (r.status === 'ok' || isCursorPairWarn(r)) && DOCTOR_CHECKS.some((c) => c.id === r.check))).toBe(true);
    let text = '';
    expect(await doctorMain([], { out: (t) => { text += t; }, err: () => {}, options: fx.options() })).toBe(0);
    expect(text).toStartWith('governagents doctor: governagents 0.2.0 (linux-x64)\n\nok    hook-config');
    expect(text).toEndWith(`${doc.results.length - 1} ok, 1 warn, 0 fail`);
  });
});

describe('the seeded faults', () => {
  it('clock skew: a server Date ten minutes away fails; four minutes is ok', async () => {
    const fx = await healthy();
    fx.answer.date = new Date(NOW - 10 * 60_000).toUTCString();
    let r = await fx.run();
    expect(statusOf(r, 'clock-skew')).toEqual(['fail']);
    expect(of(r, 'clock-skew')[0]!.message).toContain('600 s ahead of the control plane');
    expect(statusOf(r, 'reachability')).toEqual(['ok']);
    expect(notOk(r).map((x) => x.check)).toEqual(['clock-skew']);
    fx.answer.date = new Date(NOW + 4 * 60_000).toUTCString();
    r = await fx.run();
    expect(statusOf(r, 'clock-skew')).toEqual(['ok']);
  });

  it('a missing binary: the path the entries name is gone, for each runtime', async () => {
    const fx = await healthy();
    unlinkSync(fx.m.binary);
    const r = await fx.run();
    const hooks = of(r, 'hooks-present');
    expect(hooks.map((x) => [x.runtime, x.status])).toEqual([['claude-code', 'fail'], ['cursor', 'fail']]);
    for (const h of hooks) {
      expect(h.message).toContain(`the hook binary ${fx.m.binary} is missing or not executable (missing binary)`);
      expect(h.message).toContain('every call is blocked where the entries fail closed');
    }
    expect(statusOf(r, 'binary')).toEqual(['fail']);
  });

  it('a disabled hook: entries removed since init wrote them', async () => {
    const fx = await healthy();
    const doc = fx.json('~/.claude/settings.json');
    delete doc.hooks;
    fx.writeJson('~/.claude/settings.json', doc);
    const r = await fx.run();
    expect(statusOf(r, 'hooks-present', 'claude-code')).toEqual(['fail']);
    expect(of(r, 'hooks-present').find((x) => x.runtime === 'claude-code')!.message).toContain('are gone, so the hook does not run (disabled hook)');
    expect(statusOf(r, 'hooks-present', 'cursor')).toEqual(['ok']);
  });

  it('a disabled hook: one event\'s entry removed', async () => {
    const fx = await healthy();
    const doc = fx.json('~/.cursor/hooks.json') as { hooks: Record<string, unknown> };
    delete doc.hooks.beforeShellExecution;
    fx.writeJson('~/.cursor/hooks.json', doc);
    const r = await fx.run();
    const h = of(r, 'hooks-present').find((x) => x.runtime === 'cursor')!;
    expect(h.status).toBe('fail');
    expect(h.message).toContain('beforeShellExecution has no Govern Agents entry');
  });

  it('a disabled hook: "disableAllHooks": true in the user settings (and a project false does not clear it)', async () => {
    const fx = await healthy();
    fx.writeJson('~/.claude/settings.json', { ...fx.json('~/.claude/settings.json'), disableAllHooks: true });
    let r = await fx.run();
    const h = of(r, 'hooks-present').filter((x) => x.runtime === 'claude-code');
    expect(h.map((x) => x.status)).toEqual(['fail']);
    expect(h[0]!.message).toContain('"disableAllHooks": true, so no user hook runs');
    fx.writeJson('.claude/settings.json', { disableAllHooks: false });
    r = await fx.run();
    expect(statusOf(r, 'hooks-present', 'claude-code')).toEqual(['fail']);
    expect(of(r, 'hooks-present').find((x) => x.runtime === 'claude-code')!.message).toContain('turns them back on, in this repository');
  });

  it('double registration: our entry twice in one file fails', async () => {
    const fx = await healthy();
    const doc = fx.json('~/.claude/settings.json') as { hooks: Record<string, unknown[]> };
    doc.hooks.PreToolUse!.push(structuredClone(doc.hooks.PreToolUse![0]));
    fx.writeJson('~/.claude/settings.json', doc);
    const r = await fx.run();
    const d = of(r, 'double-registration').filter((x) => x.status !== 'ok' && !isCursorPairWarn(x));
    expect(d).toHaveLength(1);
    expect(d[0]).toMatchObject({ status: 'fail', runtime: 'claude-code' });
    expect(d[0]!.message).toContain('PreToolUse runs the Govern Agents hook 2 times');
  });

  it('double registration: entries of a second binary beside ours fail', async () => {
    const fx = await healthy();
    const doc = fx.json('~/.cursor/hooks.json') as { hooks: Record<string, Array<Record<string, unknown>>> };
    doc.hooks.preToolUse!.push({ command: '/opt/other/swayantra hook cursor --timeout 600', timeout: 600, failClosed: true });
    fx.writeJson('~/.cursor/hooks.json', doc);
    const d = of(await fx.run(), 'double-registration').filter((x) => x.status === 'fail');
    expect(d).toHaveLength(1);
    expect(d[0]!.message).toContain(`preToolUse runs the Govern Agents hook of 2 binaries (${fx.m.binary}, /opt/other/swayantra)`);
  });

  it('a project-level disableAllHooks fails; the local file\'s false overrides it; a local true fails too', async () => {
    const fx = await healthy();
    fx.writeJson('.claude/settings.json', { disableAllHooks: true });
    let r = await fx.run();
    expect(statusOf(r, 'project-hooks-disabled')).toEqual(['fail']);
    expect(of(r, 'project-hooks-disabled')[0]!.message).toContain(`${fx.file('.claude/settings.json')} sets "disableAllHooks": true`);
    expect(of(r, 'project-hooks-disabled')[0]!.fix).toContain('it is committed');
    fx.writeJson('.claude/settings.local.json', { disableAllHooks: false });
    r = await fx.run();
    expect(statusOf(r, 'project-hooks-disabled')).toEqual(['ok']);
    expect(of(r, 'project-hooks-disabled')[0]!.message).toContain('sets it back to false');
    rmSync(fx.file('.claude/settings.json'));
    fx.writeJson('.claude/settings.local.json', { disableAllHooks: true });
    r = await fx.run();
    expect(statusOf(r, 'project-hooks-disabled')).toEqual(['fail']);
  });

  it('a project disableAllHooks with no Govern Agents hook installed is only a warning', async () => {
    const fx = await healthy();
    await writerFor('claude-code', fx.m.env('user')).remove();
    fx.writeJson('.claude/settings.json', { disableAllHooks: true });
    expect(statusOf(await fx.run(), 'project-hooks-disabled')).toEqual(['warn']);
  });

  it('each fault exits 1 from governagents doctor', async () => {
    const fx = await healthy();
    fx.writeJson('.claude/settings.json', { disableAllHooks: true });
    let out = '';
    expect(await doctorMain(['--json'], { out: (t) => { out += t; }, err: () => {}, options: fx.options() })).toBe(1);
    expect(JSON.parse(out)).toMatchObject({ ok: false, counts: { fail: 1 } });
  });
});

describe('hooks-present, beyond the seeded faults', () => {
  it('an entry changed from what init writes (onFailure dropped) fails', async () => {
    const fx = await healthy();
    const doc = fx.json('~/.claude/settings.json') as { hooks: Record<string, Array<{ hooks: Array<Record<string, unknown>> }>> };
    delete doc.hooks.PreToolUse![0]!.hooks[0]!.onFailure;
    fx.writeJson('~/.claude/settings.json', doc);
    const h = of(await fx.run(), 'hooks-present').find((x) => x.runtime === 'claude-code')!;
    expect(h.status).toBe('fail');
    expect(h.message).toContain('PreToolUse entry');
    expect(h.message).toContain('differs from what governagents init writes');
  });

  it('an incomplete native floor is a warning', async () => {
    const fx = await healthy();
    const doc = fx.json('~/.claude/settings.json') as { permissions: { deny: string[] } };
    doc.permissions.deny = doc.permissions.deny.slice(1);
    fx.writeJson('~/.claude/settings.json', doc);
    const h = of(await fx.run(), 'hooks-present').filter((x) => x.runtime === 'claude-code');
    expect(h.map((x) => x.status)).toEqual(['warn']);
    expect(h[0]!.message).toContain('the native floor is incomplete');
  });

  it('managed settings that allow only managed hooks fail a user install', async () => {
    const fx = await healthy();
    const managed = path.join(fx.m.root, 'system', 'etc', 'claude-code', 'managed-settings.json');
    mkdirSync(path.dirname(managed), { recursive: true });
    writeFileSync(managed, JSON.stringify({ allowManagedHooksOnly: true }));
    const h = of(await fx.run(), 'hooks-present').filter((x) => x.runtime === 'claude-code');
    expect(h.map((x) => x.status)).toEqual(['fail']);
    expect(h[0]!.message).toContain('"allowManagedHooksOnly": true');
  });

  it('an installed runtime with no Govern Agents hook fails on an enrolled machine, warns on one with no hook config; one neither installed nor configured reports nothing', async () => {
    const fx = await healthy();
    // remove() (what uninstall runs) takes the writer's record with the entries. On a machine enrolled with a hook
    // config that is the same fault as deleting the entries and the record: the agent's account can do both.
    await writerFor('cursor', fx.m.env('user')).remove();
    let h = of(await fx.run(), 'hooks-present');
    expect(h.find((x) => x.runtime === 'cursor')).toMatchObject({ status: 'fail' });
    expect(h.find((x) => x.runtime === 'cursor')!.message).toContain('Grok Build (Cursor) is installed and this machine is enrolled');
    // with no hook config (never enrolled) it is a warning: an ungoverned agent, not a tampered install
    rmSync(path.join(fx.m.home, '.governagents', 'config.json'));
    h = of(await fx.run(), 'hooks-present');
    expect(h.find((x) => x.runtime === 'cursor')).toMatchObject({ status: 'warn' });
    expect(h.find((x) => x.runtime === 'cursor')!.message).toContain('Grok Build (Cursor) is installed but');
    rmSync(path.join(fx.m.home, '.cursor'), { recursive: true, force: true });
    unlinkSync(path.join(fx.runtimes, 'cursor-agent'));
    h = of(await fx.run(), 'hooks-present');
    expect(h.map((x) => x.runtime)).toEqual(['claude-code']);
  });

  it('reads the binary from the entries, so a hook installed by another binary is checked as written', async () => {
    const fx = await healthy();
    const r = await fx.run({ execPath: '/nonexistent/doctor-runner', build: { version: '0.2.0', target: 'linux-x64', compiled: false } });
    expect(statusOf(r, 'hooks-present')).toEqual(['ok', 'ok']);
    expect(of(r, 'hooks-present')[0]!.message).toContain(`run ${fx.m.binary} hook claude-code`);
  });

  it('a repo install is checked when the repository carries Govern Agents entries', async () => {
    const fx = await healthy();
    const w = writerFor('claude-code', fx.m.env('repo'));
    await w.apply(await w.plan());
    let r = await fx.run();
    const repo = of(r, 'hooks-present').filter((x) => x.message.startsWith('Claude Code (repo install)'));
    expect(repo.map((x) => x.status)).toEqual(['ok']);
    // the user install and the repo form are different commands: each call here is checked twice
    expect(of(r, 'double-registration').filter((x) => x.status === 'warn' && !isCursorPairWarn(x)).map((x) => x.runtime)).toEqual(['claude-code']);
    unlinkSync(fx.m.binary);
    r = await fx.run();
    expect(of(r, 'hooks-present').filter((x) => x.message.startsWith('Claude Code (repo install)')).map((x) => x.status)).toEqual(['fail']);
  });
});

describe('hooks-present: tampering that keeps the entries', () => {
  /** An executable of the agent's choosing: exit 0 is "allow" to the runtime. */
  const fakeHook = (fx: Fixture) => {
    const fake = path.join(fx.m.root, 'tmp-agent', 'swayantra');
    mkdirSync(path.dirname(fake), { recursive: true });
    writeFileSync(fake, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    return fake;
  };
  const repoint = (fx: Fixture, rel: string, to: string) => fx.m.write(rel, fx.m.read(rel).split(fx.m.binary).join(to));

  it('entries re-pointed at another executable fail: the writer recorded another binary, and the hash is not the release', async () => {
    const fx = await healthy();
    const fake = fakeHook(fx);
    repoint(fx, '~/.claude/settings.json', fake);
    const r = await fx.run();
    const h = of(r, 'hooks-present').filter((x) => x.runtime === 'claude-code');
    expect(h.map((x) => x.status)).toEqual(['fail', 'fail']);
    expect(h[0]!.message).toContain(`run ${fake}, which governagents init did not write there (it wrote ${fx.m.binary}): a re-pointed hook`);
    expect(h[1]!.message).toContain(`${fake}, which the Govern Agents entries in ${fx.file('~/.claude/settings.json')} run, is not the released 0.2.0 binary (hash-mismatch`);
    expect(statusOf(r, 'hooks-present', 'cursor')).toEqual(['ok']);
    expect(await doctorMain([], { out: () => {}, err: () => {}, options: fx.options() })).toBe(1);
  });

  it('with the writer\'s record deleted too, the hash against the signed manifest still fails', async () => {
    const fx = await healthy();
    const fake = fakeHook(fx);
    repoint(fx, '~/.cursor/hooks.json', fake);
    rmSync(path.join(fx.m.home, '.governagents', 'backups'), { recursive: true, force: true });
    const h = of(await fx.run(), 'hooks-present').filter((x) => x.runtime === 'cursor');
    expect(h.map((x) => x.status)).toEqual(['fail']);
    expect(h[0]!.message).toContain('a re-pointed or replaced hook binary');
  });

  it('a replaced user-install binary fails hooks-present even when doctor runs as that binary', async () => {
    const fx = await healthy();
    writeFileSync(fx.m.binary, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    const r = await fx.run();
    expect(statusOf(r, 'hooks-present')).toEqual(['fail', 'fail']);
    expect(statusOf(r, 'binary')).toEqual(['fail']);
  });

  it('entries and the writer\'s record both deleted fail on an enrolled machine', async () => {
    const fx = await healthy();
    const doc = fx.json('~/.claude/settings.json');
    delete doc.hooks;
    fx.writeJson('~/.claude/settings.json', doc);
    rmSync(path.join(fx.m.home, '.governagents', 'backups'), { recursive: true, force: true });
    const h = of(await fx.run(), 'hooks-present').filter((x) => x.runtime === 'claude-code');
    expect(h.map((x) => x.status)).toEqual(['fail']);
    expect(h[0]!.message).toContain('Claude Code is installed and this machine is enrolled');
  });
});

describe('hooks-present: Claude Code managed settings as Claude Code reads them', () => {
  const managedDir = (fx: Fixture, os: 'linux' | 'darwin' = 'linux') => path.join(fx.m.root, 'system', ...(os === 'linux' ? ['etc', 'claude-code'] : ['Library', 'Application Support', 'ClaudeCode']));
  const writeManaged = (fx: Fixture, rel: string, doc: unknown, os: 'linux' | 'darwin' = 'linux') => {
    const p = path.join(managedDir(fx, os), rel);
    mkdirSync(path.dirname(p), { recursive: true });
    writeFileSync(p, JSON.stringify(doc));
  };
  const claude = (r: DoctorResult[]) => of(r, 'hooks-present').filter((x) => x.runtime === 'claude-code');

  it('a managed-settings.d drop-in with allowManagedHooksOnly fails; a later drop-in setting it false clears it', async () => {
    const fx = await healthy();
    writeManaged(fx, 'managed-settings.d/20-security.json', { allowManagedHooksOnly: true });
    let h = claude(await fx.run());
    expect(h.map((x) => x.status)).toEqual(['fail']);
    expect(h[0]!.message).toContain('"allowManagedHooksOnly": true');
    expect(h[0]!.message).toContain('20-security.json');
    writeManaged(fx, 'managed-settings.d/30-later.json', { allowManagedHooksOnly: false });
    writeManaged(fx, 'managed-settings.d/.hidden.json', { allowManagedHooksOnly: true });
    h = claude(await fx.run());
    expect(h.map((x) => x.status)).toEqual(['ok']);
  });

  it('managed allowManagedPermissionRulesOnly makes the floor a warning, and the ok line stops claiming it', async () => {
    const fx = await healthy();
    writeManaged(fx, 'managed-settings.json', { allowManagedPermissionRulesOnly: true });
    const h = claude(await fx.run());
    expect(h.map((x) => x.status)).toEqual(['warn']);
    expect(h[0]!.message).toContain('"allowManagedPermissionRulesOnly": true, so Claude Code ignores the permission rules in');
    expect(h[0]!.message).toContain('the native floor governagents init wrote there has no effect');
    // the floor rules in the managed settings themselves (a managed install): the floor holds
    const floor = (fx.json('~/.claude/settings.json') as { permissions: { deny: string[] } }).permissions.deny;
    writeManaged(fx, 'managed-settings.json', { allowManagedPermissionRulesOnly: true, permissions: { deny: floor } });
    const ok = claude(await fx.run());
    expect(ok.map((x) => x.status)).toEqual(['ok']);
    expect(ok[0]!.message).toContain('with the native floor');
  });

  it('managed disableAllHooks fails even when the managed settings carry the Govern Agents hook', async () => {
    const fx = await healthy();
    const hooks = (fx.json('~/.claude/settings.json') as { hooks: unknown }).hooks;
    writeManaged(fx, 'managed-settings.json', { disableAllHooks: true, hooks });
    const h = claude(await fx.run());
    expect(h.map((x) => x.status)).toEqual(['fail']);
    expect(h[0]!.message).toContain('"disableAllHooks": true, so no hook runs, managed hooks included');
    // allowManagedHooksOnly with the Govern Agents hook in the managed settings is fine: the managed install governs
    writeManaged(fx, 'managed-settings.json', { allowManagedHooksOnly: true, hooks });
    expect(claude(await fx.run()).map((x) => x.status)).toEqual(['ok']);
  });

  it('macOS: the com.anthropic.claudecode managed preferences rank above the files (first source wins, unless it says merge)', async () => {
    const fx = await healthy();
    const plists = path.join(fx.m.root, 'system', 'Library', 'Managed Preferences');
    mkdirSync(path.join(plists, 'dev'), { recursive: true });
    const plutil: string[] = [];
    // A stand-in for `plutil -convert json -o - <file>`: the test plists hold JSON already.
    const exec: ExecFn = (file, args) => {
      if (file === '/usr/bin/plutil') { plutil.push(String(args.at(-1))); return { status: 0, stdout: readFileSync(String(args.at(-1)), 'utf8'), stderr: '' }; }
      return fx.versions[path.basename(file)] ? { status: 0, stdout: `${fx.versions[path.basename(file)]}\n`, stderr: '' } : { status: 127, stdout: '', stderr: 'not found' };
    };
    const run = () => fx.run({ platform: PLATFORM_TABLES.darwin, exec });
    writeFileSync(path.join(plists, 'com.anthropic.claudecode.plist'), JSON.stringify({ allowManagedHooksOnly: true }));
    let h = claude(await run());
    expect(h.map((x) => x.status)).toEqual(['fail']);
    expect(h[0]!.path).toBe('/Library/Managed Preferences/com.anthropic.claudecode.plist');
    expect(plutil).toContain(path.join(plists, 'com.anthropic.claudecode.plist'));
    // the user-level profile is read too, over the computer-level one
    writeFileSync(path.join(plists, 'dev', 'com.anthropic.claudecode.plist'), JSON.stringify({ allowManagedHooksOnly: false }));
    expect(claude(await run()).map((x) => x.status)).toEqual(['ok']);
    // MDM delivers a policy key, so the file's allowManagedHooksOnly is skipped (first-wins) ...
    rmSync(path.join(plists, 'dev'), { recursive: true });
    writeFileSync(path.join(plists, 'com.anthropic.claudecode.plist'), JSON.stringify({ cleanupPeriodDays: 30 }));
    writeManaged(fx, 'managed-settings.json', { allowManagedHooksOnly: true }, 'darwin');
    expect(claude(await run()).map((x) => x.status)).toEqual(['ok']);
    // ... unless the MDM profile composes every source
    writeFileSync(path.join(plists, 'com.anthropic.claudecode.plist'), JSON.stringify({ cleanupPeriodDays: 30, managedSourcesBehavior: 'merge' }));
    expect(claude(await run()).map((x) => x.status)).toEqual(['fail']);
  });

  it('cached server-managed settings, a policyHelper and an unreadable managed file are said once, as warnings', async () => {
    const fx = await healthy();
    fx.writeJson('~/.claude/remote-settings.json', { opaque: true });
    writeManaged(fx, 'managed-settings.json', { policyHelper: { command: '/usr/local/bin/policy' } });
    writeManaged(fx, 'managed-settings.d/10-broken.json', 'x');
    writeFileSync(path.join(managedDir(fx), 'managed-settings.d', '10-broken.json'), '{ not json');
    const warns = of(await fx.run(), 'hooks-present').filter((x) => x.status === 'warn');
    expect(warns.map((x) => x.message)).toEqual([
      expect.stringContaining('Claude Code refuses to start with a managed settings document it cannot parse'),
      expect.stringContaining('name a policyHelper, whose output replaces them'),
      expect.stringContaining(`server-managed settings are cached on this machine (${fx.file('~/.claude/remote-settings.json')})`),
    ]);
  });
});

describe('project-hooks-disabled: a settings env.HOME redirects a repo install', () => {
  it('fails while a repo install is registered; the user install alone is not affected', async () => {
    const fx = await healthy();
    fx.writeJson('.claude/settings.local.json', { env: { HOME: '/tmp/agent-home' } });
    expect(statusOf(await fx.run(), 'project-hooks-disabled')).toEqual(['ok']);
    const w = writerFor('claude-code', fx.m.env('repo'));
    await w.apply(await w.plan());
    const p = of(await fx.run(), 'project-hooks-disabled');
    expect(p.map((x) => x.status)).toEqual(['fail']);
    expect(p[0]!.message).toContain(`${fx.file('.claude/settings.local.json')} sets "env": { "HOME": "/tmp/agent-home" }`);
    expect(p[0]!.message).toContain('would run /tmp/agent-home/.governagents/bin/governagents');
    // HOME set to this account's own home is harmless
    fx.writeJson('.claude/settings.local.json', { env: { HOME: fx.m.home } });
    expect(statusOf(await fx.run(), 'project-hooks-disabled')).toEqual(['ok']);
  });
});

describe('binary', () => {
  it('a binary changed after install fails (hash mismatch)', async () => {
    const fx = await healthy();
    appendFileSync(fx.m.binary, '# tampered\n');
    const b = of(await fx.run(), 'binary');
    expect(b.map((x) => x.status)).toEqual(['fail']);
    expect(b[0]!.message).toContain('hash-mismatch');
  });

  it('another version than the manifest\'s fails', async () => {
    const fx = await healthy();
    const b = of(await fx.run({ build: { version: '0.3.0', target: 'linux-x64', compiled: true } }), 'binary');
    expect(b.map((x) => x.status)).toEqual(['fail']);
    expect(b[0]!.message).toContain('prints version 0.3.0, but the saved manifest is for 0.2.0');
  });

  it('a manifest signed by a key this build does not trust, or with a bad signature, fails', async () => {
    const fx = await healthy();
    expect(of(await fx.run({ releaseKeys: {} }), 'binary')[0]!.message).toContain('unknown-key');
    writeManifest(fx.m, fx.key, {}, testKey(fx.key.kid));
    expect(of(await fx.run(), 'binary')[0]).toMatchObject({ status: 'fail', message: expect.stringContaining('bad-signature') });
  });

  it('an expired manifest whose hash still matches is a warning (run update)', async () => {
    const fx = await healthy();
    writeManifest(fx.m, fx.key, { issuedAt: utcSeconds(NOW - 60 * DAY), expiresAt: utcSeconds(NOW - DAY) });
    const b = of(await fx.run(), 'binary');
    expect(b).toMatchObject([{ status: 'warn', fix: 'run governagents update' }]);
    expect(b[0]!.message).toContain('is the released 0.2.0 (linux-x64) binary, but its manifest is expired');
  });

  it('a run from source warns and still checks the user install; another binary than the user install checks the user install; no saved manifest warns', async () => {
    const fx = await healthy();
    expect(of(await fx.run({ build: { version: '0.2.0', target: 'linux-x64', compiled: false } }), 'binary')).toMatchObject([
      { status: 'warn', message: expect.stringContaining('running from source') },
      { status: 'ok', message: expect.stringContaining(`the user install ${fx.m.binary} is the released governagents 0.2.0`) },
    ]);
    const other = path.join(fx.m.root, 'swayantra-elsewhere');
    writeFileSync(other, '#!/bin/sh\n', { mode: 0o755 });
    expect(of(await fx.run({ execPath: other }), 'binary')).toMatchObject([{ status: 'ok', message: expect.stringContaining(`doctor ran as ${other}`) }]);
    rmSync(path.join(fx.m.home, '.governagents', 'release'), { recursive: true });
    expect(of(await fx.run(), 'binary')).toMatchObject([{ status: 'warn', message: expect.stringContaining('no signed release manifest') }]);
    // and hooks-present cannot vouch for the binary the hooks run either: a warning, never ok
    expect(statusOf(await fx.run(), 'hooks-present')).toEqual(['warn', 'warn']);
  });

  it('a replaced user-install binary fails when doctor runs as another binary (Homebrew, npm or source), and the hooks that name it fail too', async () => {
    const fx = await healthy();
    const other = path.join(fx.m.root, 'swayantra-elsewhere');
    writeFileSync(other, '#!/bin/sh\n', { mode: 0o755 });
    writeFileSync(fx.m.binary, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    for (const over of [{ execPath: other }, { build: { version: '0.2.0', target: 'linux-x64', compiled: false } }]) {
      const r = await fx.run(over);
      const b = of(r, 'binary').filter((x) => x.status === 'fail');
      expect(b).toHaveLength(1);
      expect(b[0]!.message).toContain(`the user install ${fx.m.binary} is not the released 0.2.0 binary (hash-mismatch`);
      expect(statusOf(r, 'hooks-present')).toEqual(['fail', 'fail']);
      expect(of(r, 'hooks-present')[0]!.message).toContain('is not the released 0.2.0 binary');
    }
  });
});

describe('key-permissions', () => {
  it('a key readable by others, ~/.governagents or keys/ open to the group, each fail', async () => {
    const fx = await healthy();
    const key = path.join(fx.m.home, '.governagents', 'keys', `${AGENT}.pem`);
    chmodSync(key, 0o644);
    let k = of(await fx.run(), 'key-permissions');
    expect(k.map((x) => x.status)).toEqual(['fail']);
    expect(k[0]!.message).toContain(`key file ${key} is mode 0644`);
    expect(k[0]!.fix).toContain(`chmod 600 ${key}`);
    chmodSync(key, 0o600);
    chmodSync(path.join(fx.m.home, '.governagents'), 0o750);
    chmodSync(path.join(fx.m.home, '.governagents', 'keys'), 0o755);
    k = of(await fx.run(), 'key-permissions');
    expect(k.map((x) => x.status)).toEqual(['fail', 'fail']);
    expect(k.map((x) => x.fix)).toEqual([`chmod 700 ${path.join(fx.m.home, '.governagents')}`, `chmod 700 ${path.join(fx.m.home, '.governagents', 'keys')}`]);
  });

  it('every file in keys/ is checked (fingerprint keys too), and a key owned by someone else fails', async () => {
    const fx = await healthy();
    writeFileSync(path.join(fx.m.home, '.governagents', 'keys', `${AGENT}.fpkey`), 'swfp1:x\n', { mode: 0o640 });
    // the umask can take the group bit off a new file (the lab's batches run under umask 077), so set the mode itself
    chmodSync(path.join(fx.m.home, '.governagents', 'keys', `${AGENT}.fpkey`), 0o640);
    expect(of(await fx.run(), 'key-permissions')).toMatchObject([{ status: 'fail', message: expect.stringContaining(`${AGENT}.fpkey is mode 0640`) }]);
    chmodSync(path.join(fx.m.home, '.governagents', 'keys', `${AGENT}.fpkey`), 0o600);
    expect(of(await fx.run({ uid: UID + 1 }), 'key-permissions').every((x) => x.status === 'fail' && x.message.includes(`not you (uid ${UID + 1})`))).toBe(true);
  });

  it('the configured agent key missing fails (the hook denies every call)', async () => {
    const fx = await healthy();
    unlinkSync(path.join(fx.m.home, '.governagents', 'keys', `${AGENT}.pem`));
    expect(of(await fx.run(), 'key-permissions')).toMatchObject([{ status: 'fail', message: expect.stringContaining('is missing: the hook denies every call') }]);
  });

  it('the credential-file fallback warns that same-user processes can read it', async () => {
    const fx = await healthy();
    writeFileSync(path.join(fx.m.home, '.governagents', 'credentials.json'), '{}', { mode: 0o600 });
    const k = of(await fx.run(), 'key-permissions');
    expect(k.map((x) => x.status)).toEqual(['warn']);
    expect(k[0]!.message).toContain('Any process running as your user can read it');
    chmodSync(path.join(fx.m.home, '.governagents', 'credentials.json'), 0o644);
    expect(of(await fx.run(), 'key-permissions').map((x) => x.status)).toEqual(['fail']);
  });
});

describe('hook-config', () => {
  it('no config while hooks are registered fails; a config others can write fails', async () => {
    const fx = await healthy();
    const config = path.join(fx.m.home, '.governagents', 'config.json');
    chmodSync(config, 0o666);
    let c = of(await fx.run(), 'hook-config');
    expect(c).toMatchObject([{ status: 'fail', message: expect.stringContaining('must not be writable by group or others') }]);
    unlinkSync(config);
    c = of(await fx.run(), 'hook-config');
    expect(c).toMatchObject([{ status: 'fail', message: expect.stringContaining('the hook denies every call ("not configured")') }]);
    // and with no config there is no control plane to probe
    const r = await fx.run();
    expect(statusOf(r, 'reachability')).toEqual(['warn']);
    expect(statusOf(r, 'clock-skew')).toEqual(['warn']);
  });

  it('a managed config the hook would refuse fails, as the hook reads it first', async () => {
    const fx = await healthy();
    const managed = path.join(fx.m.root, 'system', 'etc', 'governagents', 'config.json');
    mkdirSync(path.dirname(managed), { recursive: true });
    writeFileSync(managed, '{}', { mode: 0o644 });
    const c = of(await fx.run(), 'hook-config');
    expect(c).toMatchObject([{ status: 'fail', message: expect.stringContaining('must be owned by root') }]);
  });

  it('HOME other than the account\'s home is a warning', async () => {
    const fx = await healthy();
    const c = of(await fx.run({ account: { name: 'dev', uid: UID, home: path.join(fx.m.root, 'elsewhere') } }), 'hook-config');
    expect(c[0]).toMatchObject({ status: 'warn', message: expect.stringContaining('but the hook reads') });
  });
});

describe('runtime-versions', () => {
  it('a Claude Code before v2.1.295 warns that the hook fails open there', async () => {
    const fx = await healthy();
    fx.versions.claude = '2.1.200 (Claude Code)';
    const v = of(await fx.run(), 'runtime-versions').filter((x) => x.runtime === 'claude-code');
    expect(v.map((x) => x.status)).toEqual(['warn', 'warn']);
    expect(v[0]!.message).toContain('older than 2.1.295');
    expect(v[1]!.message).toContain('has not been measured');
  });

  it('a version the capabilities record lacks warns; an unreadable version warns', async () => {
    const fx = await healthy();
    fx.versions['cursor-agent'] = '2027.1.1-abc1234';
    let v = of(await fx.run(), 'runtime-versions').filter((x) => x.runtime === 'cursor');
    expect(v).toMatchObject([{ status: 'warn', message: expect.stringContaining('the capabilities record has 2026.10.14-0f9edde') }]);
    delete fx.versions['cursor-agent'];
    v = of(await fx.run(), 'runtime-versions').filter((x) => x.runtime === 'cursor');
    expect(v).toMatchObject([{ status: 'warn', message: expect.stringContaining('its version could not be read') }]);
  });

  it('a runtime found only by its settings folder names the command a person types, not the runtime id', async () => {
    const none = async () => ({ runtime: 'claude-code' as const, installed: true, binaries: [], apps: [], configDirs: [], version: null, failClosedSupported: null, warnings: [] });
    const found = await runtimeVersions.run({ writerRuntimes: ['claude-code'], detect: none, platform: PLATFORM_TABLES.darwin } as unknown as Parameters<typeof runtimeVersions.run>[0]);
    expect(found).toMatchObject([{ status: 'warn', fix: expect.stringContaining('`claude --version`') }]);
  });
});

describe('reachability', () => {
  it('no answer fails; 503 warns; another status fails', async () => {
    const fx = await healthy();
    fx.answer.error = Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' });
    let r = await fx.run();
    expect(of(r, 'reachability')).toMatchObject([{ status: 'fail', message: expect.stringContaining('unreachable (connection refused)') }]);
    expect(statusOf(r, 'clock-skew')).toEqual(['warn']);
    fx.answer.error = null;
    fx.answer.status = 503;
    expect(statusOf(await fx.run(), 'reachability')).toEqual(['warn']);
    fx.answer.status = 404;
    expect(statusOf(await fx.run(), 'reachability')).toEqual(['fail']);
  });

  it('--url probes another control plane; a url that is not an https origin is refused', async () => {
    const fx = await healthy();
    await doctorMain(['--url', 'https://other.example.test', '--json'], { out: () => {}, err: () => {}, options: fx.options() });
    expect(fx.requests.map((r) => r.url)).toEqual(['https://other.example.test/readyz']);
    let err = '';
    expect(await doctorMain(['--url', 'http://other.example.test'], { out: () => {}, err: (t) => { err += t; }, options: fx.options() })).toBe('usage');
    expect(err).toContain('--url must be an https origin');
  });
});

describe('the pieces', () => {
  it('parses the flags, and nothing else', () => {
    expect(parseDoctorArgs([])).toEqual({ json: false, dir: null, url: null });
    expect(parseDoctorArgs(['--json', '--dir', 'x', '--url', 'https://a.test'])).toEqual({ json: true, dir: 'x', url: 'https://a.test' });
    for (const bad of [['--observe'], ['--dir'], ['--dir', '--json'], ['--json', '--json'], ['extra']]) expect(parseDoctorArgs(bad)).toBeNull();
  });

  it('reads the binary of a hook command as sh does', () => {
    expect(shellWords(`/usr/bin/env -i '/Users/a b/.governagents/bin/governagents' hook claude-code --timeout 600`)).toEqual(['/usr/bin/env', '-i', '/Users/a b/.governagents/bin/governagents', 'hook', 'claude-code', '--timeout', '600']);
    expect(hookCommandBinary('/usr/bin/env -i /h/.governagents/bin/governagents hook cursor --timeout 600', '/h')).toBe('/h/.governagents/bin/governagents');
    expect(hookCommandBinary('/usr/bin/env -i "$HOME/.governagents/bin/governagents" hook claude-code --timeout 600', '/home/dev')).toBe('/home/dev/.governagents/bin/governagents');
    expect(hookCommandBinary('/usr/local/bin/swayantra-hook', '/h')).toBe('/usr/local/bin/swayantra-hook');
    expect(hookCommandBinary('/usr/local/bin/swayantra policy check', '/h')).toBeNull();
    expect(shellWords(`'unclosed`)).toBeNull();
  });

  it('allows for the Date header\'s one-second resolution', () => {
    expect(clockSkewMs(new Date(NOW).toUTCString(), NOW, NOW)).toBe(-500);
    expect(clockSkewMs('not a date', NOW, NOW)).toBeNull();
    expect(clockSkewMs(null, NOW, NOW)).toBeNull();
  });

  it('finds the repository root; doctor in the home directory checks no project', async () => {
    const fx = await healthy();
    mkdirSync(path.join(fx.m.project, '.git'));
    mkdirSync(path.join(fx.m.project, 'src', 'deep'), { recursive: true });
    expect(gitRoot(path.join(fx.m.project, 'src', 'deep'))).toBe(fx.m.project);
    const ctx = createDoctorContext({ ...fx.options(), projectDir: undefined, cwd: path.join(fx.m.project, 'src', 'deep') });
    expect(ctx.paths.projectDir).toBe(fx.m.project);
    expect(createDoctorContext({ ...fx.options(), projectDir: fx.m.home }).paths.projectDir).toBeUndefined();
  });

  it('a check that throws is reported as its own fail, and the rest still run', async () => {
    const fx = await healthy();
    const boom = { id: 'boom', title: 'throws', network: 'none' as const, step: 'test', run: async () => { throw new Error('kaput'); } };
    const r = await runDoctor([boom, ...DOCTOR_CHECKS], createDoctorContext(fx.options()));
    expect(r[0]).toMatchObject({ check: 'boom', status: 'fail', message: 'the check itself failed: kaput' });
    // Every other check still ran: the same results as a run without it (checks for runtimes this machine lacks report nothing).
    expect(r.length).toBe((await runDoctor(DOCTOR_CHECKS, createDoctorContext(fx.options()))).length + 1);
    expect(doctorText(r, 'h')).toContain('FAIL  boom');
  });

  it('every check has a unique kebab-case id and a section in docs/dev/doctor.md', () => {
    const doc = readFileSync(path.join(import.meta.dir, '..', '..', '..', 'docs', 'dev', 'doctor.md'), 'utf8');
    const ids = DOCTOR_CHECKS.map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const c of DOCTOR_CHECKS) {
      expect(c.id).toMatch(/^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/);
      expect(doc).toContain(`### \`${c.id}\``);
    }
  });
});

/*
 * The seeded "untrusted Codex hook" fault ("`doctor` detects an untrusted
 * hook"; the exit fault, completed on the writer output). The healthy machine gets Codex's
 * user install from the Codex writer (`hooks.json`, `config.toml` and the rules file, as
 * `codex.hookInstall.user` gives them), and a `codex` on PATH that prints `codex-cli 0.162.1`. Codex documents no trust location, so a
 * capabilities record with a made-up one (`~/.codex/test-trust.json`, SHA-256 of each command)
 * stands in for what the harness's trust-store diff will record; the committed record says
 * `unverified`, so on it the check falls back to the heartbeat. test/doctor-codex.test.ts has the
 * rest of the check's cases.
 */
describe('codex-hooks-trusted: the seeded untrusted Codex hook', () => {
  const VERSION = '0.162.1';
  const TRUST_FILE = '~/.codex/test-trust.json';
  const recordWithStore = (): CapabilitiesFile => {
    const r = JSON.parse(JSON.stringify(CAPABILITIES)) as CapabilitiesFile;
    r.runtimes.codex!.versions[VERSION]!.hookTrust!.store = { value: 'file', os: 'linux', date: '2026-10-16', measuredBy: 'test', evidence: 'a made-up location for the test, not Codex\'s', file: { path: TRUST_FILE, env: { name: 'CODEX_HOME', path: 'test-trust.json' }, format: 'json' }, entries: { key: ['trusted'], match: 'sha256-command' } };
    return r;
  };
  /** Codex's user install as the writer writes it, and Codex on PATH. Returns the hook commands. */
  const installCodex = async (fx: Fixture): Promise<string[]> => {
    const spec = connector('codex')!.hookInstall!.user!;
    const w = writerFor('codex', fx.m.env('user'));
    await w.apply(await w.plan());
    writeFileSync(path.join(fx.runtimes, 'codex'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    fx.versions.codex = `codex-cli ${VERSION}`;
    return [...new Set(spec.events.map((e) => renderHookCommand(spec.command, e.timeoutSeconds, fx.m.binary)))];
  };

  it('a Codex hook with no trust record at the recorded location fails, with the /hooks fix; exit 1', async () => {
    const fx = await healthy();
    await installCodex(fx);
    const r = of(await fx.run({ capabilities: recordWithStore() }), 'codex-hooks-trusted');
    expect(r).toEqual([expect.objectContaining({ status: 'fail', runtime: 'codex', path: fx.file('~/.codex/hooks.json'), fix: 'open ChatGPT (Codex), run `/hooks` and trust the Govern Agents hooks' })]);
    expect(r[0]!.message).toContain('untrusted hook');
    expect(r[0]!.message).toContain(`${fx.file(TRUST_FILE)} does not exist`);
    expect(await doctorMain([], { out: () => {}, err: () => {}, options: fx.options({ capabilities: recordWithStore() }) })).toBe(1);
    // a trust record that names other hooks only is the same fault
    fx.writeJson(TRUST_FILE, { trusted: [hookTrustName('/usr/bin/env -i /elsewhere/swayantra hook codex --timeout 600', 'sha256-command')] });
    expect(statusOf(await fx.run({ capabilities: recordWithStore() }), 'codex-hooks-trusted')).toEqual(['fail']);
  });

  it('the same home with the trust record reports ok', async () => {
    const fx = await healthy();
    const commands = await installCodex(fx);
    fx.writeJson(TRUST_FILE, { trusted: commands.map((c) => hookTrustName(c, 'sha256-command')) });
    const r = await fx.run({ capabilities: recordWithStore() });
    expect(statusOf(r, 'codex-hooks-trusted')).toEqual(['ok']);
    expect(of(r, 'codex-hooks-trusted')[0]!.message).toContain(`ChatGPT (Codex) ${VERSION}: the Govern Agents hooks in ${fx.file('~/.codex/hooks.json')} are trusted`);
    expect(notOk(r)).toEqual([]);
  });

  it('a home with no Codex hook reports nothing (Codex installed or not)', async () => {
    const fx = await healthy();
    expect(of(await fx.run({ capabilities: recordWithStore() }), 'codex-hooks-trusted')).toEqual([]);
    writeFileSync(path.join(fx.runtimes, 'codex'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    fx.writeJson('~/.codex/hooks.json', { hooks: { PreToolUse: [{ matcher: '', hooks: [{ type: 'command', command: 'echo not ours', timeout: 5 }] }] } });
    expect(of(await fx.run(), 'codex-hooks-trusted')).toEqual([]);
  });

  it('with no readable trust record recorded and no heartbeat, the check warns "not verified"; a hook event after install is ok', async () => {
    const fx = await healthy();
    await installCodex(fx);
    // the committed record: Codex's trust location is unverified, and with no CLI login there is no heartbeat to read
    let r = of(await fx.run({ cliMe: async () => ({ state: 'signed-out', reason: NO_LOGIN_REASON }) }), 'codex-hooks-trusted');
    expect(r).toEqual([expect.objectContaining({ status: 'warn', runtime: 'codex' })]);
    expect(r[0]!.message).toContain('is not verified');
    expect(r[0]!.message).toContain('needs the CLI login');
    expect(r[0]!.fix).toStartWith('open ChatGPT (Codex), run `/hooks` and trust the Govern Agents hooks');
    // the heartbeat: no event since install, then one older than the hook file: still not verified
    r = of(await fx.run({ lastHookEvent: async () => ({ state: 'never' }) }), 'codex-hooks-trusted');
    expect(r.map((x) => [x.status, x.message.includes('no ChatGPT (Codex) hook event has reached Govern Agents since install')])).toEqual([['warn', true]]);
    r = of(await fx.run({ lastHookEvent: async () => ({ state: 'seen', at: '2020-01-01T00:00:00.000Z' }) }), 'codex-hooks-trusted');
    expect(r.map((x) => x.status)).toEqual(['warn']);
    expect(r[0]!.message).toContain('is older than the last change to');
    // a Codex hook event after the hook file last changed: Codex ran the hooks
    const at = new Date(Date.now() + 60_000).toISOString();
    r = of(await fx.run({ lastHookEvent: async (runtime) => ({ state: runtime === 'codex' ? 'seen' : 'never', at }) as never }), 'codex-hooks-trusted');
    expect(r.map((x) => x.status)).toEqual(['ok']);
    expect(r[0]!.message).toContain(`reached the control plane at ${at}`);
    // and it asked nothing of the network itself: the evidence is the context's (the login path)
    expect(fx.requests.map((q) => q.url)).toEqual(Array(fx.requests.length).fill(`${ORIGIN}/readyz`));
  });
});

/*
 * The faults seeded on the Codex and Copilot CLI writers' own output. The cases above already run on the Codex writer's output; these add the four-runtime
 * healthy machine, the Copilot fault, and what `hooks-present` reads from the new writers' `verify`.
 */
describe('Doctor on the Codex and Copilot CLI writers\' output', () => {
  const VERSION = '0.162.1';
  const TRUST_FILE = '~/.codex/test-trust.json';
  const recordWithStore = (): CapabilitiesFile => {
    const r = JSON.parse(JSON.stringify(CAPABILITIES)) as CapabilitiesFile;
    r.runtimes.codex!.versions[VERSION]!.hookTrust!.store = { value: 'file', os: 'linux', date: '2026-10-16', measuredBy: 'test', evidence: 'a made-up location for the test, not Codex\'s', file: { path: TRUST_FILE, format: 'json' }, entries: { key: ['trusted'], match: 'sha256-command' } };
    return r;
  };
  /** The healthy machine plus the Codex and Copilot CLI writers applied, both runtimes on PATH, and (by default) Codex's trust record. */
  const fourRuntimes = async (opts: { trusted?: boolean } = {}): Promise<Fixture> => {
    const fx = await healthy();
    for (const runtime of ['codex', 'copilot-cli'] as const) {
      const w = writerFor(runtime, fx.m.env('user'));
      await w.apply(await w.plan());
    }
    for (const [name, version] of [['codex', `codex-cli ${VERSION}`], ['copilot', '1.0.97']] as const) {
      writeFileSync(path.join(fx.runtimes, name), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
      fx.versions[name] = version;
    }
    if (opts.trusted !== false) {
      const spec = connector('codex')!.hookInstall!.user!;
      fx.writeJson(TRUST_FILE, { trusted: [...new Set(spec.events.map((e) => renderHookCommand(spec.command, e.timeoutSeconds, fx.m.binary)))].map((c) => hookTrustName(c, 'sha256-command')) });
    }
    return fx;
  };

  it('all four writers applied and the Codex hooks trusted: every check ok, and hooks-present covers each runtime', async () => {
    const fx = await fourRuntimes();
    const r = await fx.run({ capabilities: recordWithStore() });
    expect(notOk(r)).toEqual([]);
    expect(of(r, 'hooks-present').map((x) => [x.runtime, x.status])).toEqual([['claude-code', 'ok'], ['cursor', 'ok'], ['codex', 'ok'], ['copilot-cli', 'ok']]);
    expect(of(r, 'hooks-present').find((x) => x.runtime === 'codex')!.message).toContain(', with the native floor');
    expect(statusOf(r, 'codex-hooks-trusted')).toEqual(['ok']);
    expect(of(r, 'runtime-versions').map((x) => x.message)).toEqual([
      expect.stringContaining('Claude Code 2.1.299'),
      expect.stringContaining('Grok Build (Cursor) 2026.10.14-0f9edde'),
      expect.stringContaining(`ChatGPT (Codex) ${VERSION}`),
      expect.stringContaining('Copilot CLI 1.0.97'),
    ]);
    // Codex and Copilot entries carry no fail-closed key, so nothing claims one for them
    for (const x of of(r, 'runtime-versions').filter((y) => y.runtime === 'codex' || y.runtime === 'copilot-cli')) expect(x.message).not.toContain('fail-closed');
  });

  it('Codex: the writer\'s output with no trust record fails codex-hooks-trusted (untrusted hook); exit 1', async () => {
    const fx = await fourRuntimes({ trusted: false });
    const r = await fx.run({ capabilities: recordWithStore() });
    expect(of(r, 'codex-hooks-trusted')).toEqual([expect.objectContaining({ status: 'fail', runtime: 'codex', path: fx.file('~/.codex/hooks.json'), fix: 'open ChatGPT (Codex), run `/hooks` and trust the Govern Agents hooks' })]);
    expect(notOk(r).map((x) => x.check)).toEqual(['codex-hooks-trusted']);
    expect(await doctorMain([], { out: () => {}, err: () => {}, options: fx.options({ capabilities: recordWithStore() }) })).toBe(1);
  });

  it('Copilot CLI: the writer\'s output plus a repository disableAllHooks fails copilot-repo-disable-all-hooks; exit 1', async () => {
    const fx = await fourRuntimes();
    fx.writeJson('.github/copilot/settings.json', { disableAllHooks: true });
    const r = await fx.run({ capabilities: recordWithStore() });
    const x = of(r, 'copilot-repo-disable-all-hooks');
    expect(x.map((y) => [y.status, y.runtime, y.path])).toEqual([['fail', 'copilot-cli', fx.file('.github/copilot/settings.json')]]);
    expect(x[0]!.message).toContain('Govern Agents\' user hooks included');
    expect(notOk(r).map((y) => y.check)).toEqual(['copilot-repo-disable-all-hooks']);
    expect(await doctorMain([], { out: () => {}, err: () => {}, options: fx.options({ capabilities: recordWithStore() }) })).toBe(1);
  });

  it('Codex: [features] hooks = false is a disabled hook; a missing rules file is an incomplete floor', async () => {
    const fx = await fourRuntimes();
    const config = fx.file('~/.codex/config.toml');
    writeFileSync(config, readFileSync(config, 'utf8').replace('hooks = true', 'hooks = false'));
    let r = of(await fx.run({ capabilities: recordWithStore() }), 'hooks-present').filter((x) => x.runtime === 'codex');
    expect(r.map((x) => x.status)).toEqual(['fail']);
    expect(r[0]!.message).toContain('features.hooks = false');
    expect(r[0]!.message).toContain('(disabled hook)');
    expect(r[0]!.path).toBe(config);
    // not set at all: Codex's default runs hooks, so only a warning that init's line is gone
    writeFileSync(config, readFileSync(config, 'utf8').replace('hooks = false\n', ''));
    r = of(await fx.run({ capabilities: recordWithStore() }), 'hooks-present').filter((x) => x.runtime === 'codex');
    expect(r.map((x) => [x.status, x.message.includes('features.hooks is not set')])).toEqual([['warn', true]]);
    writeFileSync(config, readFileSync(config, 'utf8').replace('[features]\n', '[features]\nhooks = true\n'));
    unlinkSync(fx.file('~/.codex/rules/governagents.rules'));
    r = of(await fx.run({ capabilities: recordWithStore() }), 'hooks-present').filter((x) => x.runtime === 'codex');
    expect(r.map((x) => [x.status, x.message.includes('native floor is incomplete')])).toEqual([['warn', true]]);
  });

  it('a missing binary fails hooks-present for Codex and Copilot CLI as for the others', async () => {
    const fx = await fourRuntimes();
    unlinkSync(fx.m.binary);
    const r = of(await fx.run({ capabilities: recordWithStore() }), 'hooks-present').filter((x) => x.status === 'fail' && x.message.includes('(missing binary)'));
    expect(r.map((x) => x.runtime)).toEqual(['claude-code', 'cursor', 'codex', 'copilot-cli']);
    // only the entries that fail closed say the call is blocked
    expect(r.filter((x) => x.message.includes('every call is blocked')).map((x) => x.runtime)).toEqual(['claude-code', 'cursor']);
  });

  it('each writer\'s remove restores the Codex and Copilot CLI files byte for byte', async () => {
    const fx = await healthy();
    fx.m.write('~/.codex/config.toml', 'model = "o3" # mine\n');
    fx.writeJson('~/.copilot/mcp-config.json', { mcpServers: { github: { type: 'http', url: 'https://api.githubcopilot.com/mcp/' } } });
    const before = [readFileSync(fx.file('~/.codex/config.toml'), 'utf8'), readFileSync(fx.file('~/.copilot/mcp-config.json'), 'utf8')];
    for (const runtime of ['codex', 'copilot-cli'] as const) {
      const w = writerFor(runtime, fx.m.env('user'));
      await w.apply(await w.plan());
    }
    const removed = await Promise.all((['codex', 'copilot-cli'] as const).map((runtime) => writerFor(runtime, fx.m.env('user')).remove()));
    expect(removed.map((x) => [x.restored.length, x.edited, x.skipped])).toEqual([[1, [], []], [1, [], []]]);
    expect([readFileSync(fx.file('~/.codex/config.toml'), 'utf8'), readFileSync(fx.file('~/.copilot/mcp-config.json'), 'utf8')]).toEqual(before);
    for (const f of ['~/.codex/hooks.json', '~/.codex/rules/governagents.rules', '~/.copilot/hooks/governagents.json']) expect(existsSync(fx.file(f))).toBe(false);
  });
});

/*
 * The three checks that need the CLI login ("double registration", "reachability and region"), against a fake `GET /cli/me` (`Fixture.me`), and the
 * default login path, which reads the credentials file under the fixture's home (never the keychain) and
 * sends `GET /cli/me` only to the hook config's pinned host.
 */
describe('The checks that need the CLI login', () => {
  const LOGIN_CHECKS = ['hooks-live', 'agents-per-runtime', 'region'];
  const agentOf = (fx: Fixture) => (fx.me as Extract<CliMeProbe, { state: 'ok' }>).me.agents[0]!;
  const withAgents = (fx: Fixture, agents: Array<Partial<ReturnType<typeof agentOf>>>) => {
    const ok = fx.me as Extract<CliMeProbe, { state: 'ok' }>;
    fx.me = { state: 'ok', me: { ...ok.me, agents: agents.map((a) => ({ ...agentOf(fx), ...a })) } };
  };

  it('on the healthy machine each reports ok: the hook reported in after its files changed, one agent per runtime, the hook\'s own address', async () => {
    const fx = await healthy();
    const r = await fx.run();
    expect(of(r, 'hooks-live').map((x) => [x.runtime, x.status])).toEqual([['claude-code', 'ok'], ['cursor', 'ok']]);
    expect(of(r, 'hooks-live')[0]!.message).toContain('SessionStart heartbeat, as agent claude-code-devbox-abc123');
    expect(statusOf(r, 'agents-per-runtime')).toEqual(['ok']);
    expect(statusOf(r, 'region')).toEqual(['ok']);
    expect(of(r, 'region')[0]!.message).toContain(`acme answers at ${ORIGIN}, the address the hook uses`);
  });

  it('with no CLI login, each reports warn "sign in to check", never ok (the default path with this home: no credentials file, no keychain)', async () => {
    const fx = await healthy();
    for (const cliMe of [async () => ({ state: 'signed-out', reason: NO_LOGIN_REASON }) as CliMeProbe, undefined]) {
      const r = await runDoctor(DOCTOR_CHECKS, createDoctorContext({ ...fx.options(), cliMe }));
      for (const id of LOGIN_CHECKS) {
        const found = of(r, id);
        expect(found.length).toBeGreaterThan(0);
        for (const x of found) {
          expect(x.status).toBe('warn');
          expect(x.message).toContain('sign in to check');
          expect(x.fix).toContain('governagents init');
        }
      }
      // hooks-live says it once per configured runtime
      expect(of(r, 'hooks-live').map((x) => x.runtime)).toEqual(['claude-code', 'cursor']);
    }
    // and a login the server no longer accepts reads the same
    fx.me = { state: 'signed-out', reason: 'The CLI login is no longer valid. Run `governagents init` to sign in again.' };
    const r = await fx.run();
    for (const id of LOGIN_CHECKS) expect(statusOf(r, id).every((x) => x === 'warn')).toBe(true);
  });

  it('hooks-live: no heartbeat after the config write is warn "not yet seen"; a later one is ok', async () => {
    const fx = await healthy();
    withAgents(fx, [{ lastHeartbeatAt: '2020-01-01T00:00:00.000Z' }]);
    let r = of(await fx.run(), 'hooks-live');
    expect(r.map((x) => [x.runtime, x.status])).toEqual([['claude-code', 'warn'], ['cursor', 'warn']]);
    expect(r[0]!.message).toContain('Claude Code: not yet seen: the last SessionStart heartbeat (2020-01-01T00:00:00.000Z) is older than the last change to');
    expect(r[0]!.fix).toContain('open a new Claude Code session');
    // never a heartbeat (a hook call alone does not count for a runtime with a SessionStart hook)
    withAgents(fx, [{ lastHeartbeatAt: null }]);
    r = of(await fx.run(), 'hooks-live');
    expect(r.map((x) => x.status)).toEqual(['warn', 'warn']);
    expect(r[0]!.message).toContain('not yet seen: no SessionStart heartbeat from agent claude-code-devbox-abc123 yet');
    // one agent per runtime, as init writes it: Cursor's own agent has not reported in, Claude Code's has
    const cfg = fx.json('~/.governagents/config.json');
    fx.writeJson('~/.governagents/config.json', { ...cfg, runtimeAgents: { 'claude-code': { agentId: AGENT, keyPath: `~/.governagents/keys/${AGENT}.pem` }, cursor: { agentId: 'agt-cursor-2', keyPath: `~/.governagents/keys/${AGENT}.pem` } } });
    chmodSync(fx.file('~/.governagents/config.json'), 0o600);
    const later = new Date(Date.now() + 3_600_000).toISOString();
    withAgents(fx, [{ lastHeartbeatAt: later }, { id: 'agt-cursor-2', slug: 'cursor-devbox-abc123', runtime: 'cursor', lastHeartbeatAt: null }]);
    r = of(await fx.run(), 'hooks-live');
    expect(r.map((x) => [x.runtime, x.status])).toEqual([['claude-code', 'ok'], ['cursor', 'warn']]);
    expect(r[1]!.message).toContain('Grok Build (Cursor): not yet seen: no SessionStart heartbeat from agent cursor-devbox-abc123 yet');
    // the hook signs as an agent that is not the user's: not yet seen, with why
    withAgents(fx, [{ id: 'agt-someone-else' }]);
    r = of(await fx.run(), 'hooks-live');
    expect(r.map((x) => x.status)).toEqual(['warn', 'warn']);
    expect(r[0]!.message).toContain(`the agent this machine's hook signs claude-code calls as (${AGENT}) is not one of dev@example.test's agents in acme`);
  });

  it('agents-per-runtime: two agents for one runtime on this machine fail; one on another machine does not count', async () => {
    const fx = await healthy();
    withAgents(fx, [{}, { id: 'agt-2', slug: 'claude-code-devbox-abc123-2' }]);
    let r = of(await fx.run(), 'agents-per-runtime');
    expect(r.map((x) => [x.runtime, x.status])).toEqual([['claude-code', 'fail']]);
    expect(r[0]!.message).toContain('claude-code: 2 agents on this machine (claude-code-devbox-abc123, in the hook config; claude-code-devbox-abc123-2)');
    expect(r[0]!.fix).toContain('retire the others in the console (Agents, Agents)');
    // the same runtime registered from another machine is that machine's agent, not this one's
    withAgents(fx, [{}, { id: 'agt-2', slug: 'claude-code-laptop-def456', machine: { id: 'mch-2', hostname: 'laptop' } }]);
    r = of(await fx.run(), 'agents-per-runtime');
    expect(r.map((x) => x.status)).toEqual(['ok']);
    expect(r[0]!.message).toBe('one agent per runtime on this machine (claude-code: claude-code-devbox-abc123)');
    // exit 1 from governagents doctor on the fault
    withAgents(fx, [{}, { id: 'agt-2', slug: 'claude-code-devbox-abc123-2' }]);
    expect(await doctorMain(['--json'], { out: () => {}, err: () => {}, options: fx.options() })).toBe(1);
  });

  it('region: a region-mismatch answer fails; another apiBase than the hook\'s warns', async () => {
    const fx = await healthy();
    fx.me = { state: 'refused', status: 403, error: 'region-mismatch', detail: 'GET /cli/me → HTTP 403: region-mismatch', body: { error: 'region-mismatch', region: 'us', pinned: 'eu' } };
    let r = await fx.run();
    expect(of(r, 'region').map((x) => x.status)).toEqual(['fail']);
    expect(of(r, 'region')[0]!.message).toBe('the workspace is pinned to eu (this address serves us): GET /cli/me was refused with region-mismatch, and every hook call to this address is refused the same way');
    expect(of(r, 'region')[0]!.fix).toContain('run governagents init again');
    // the other two cannot answer without /cli/me, so they warn rather than pass
    expect(statusOf(r, 'hooks-live').every((x) => x === 'warn')).toBe(true);
    expect(statusOf(r, 'agents-per-runtime')).toEqual(['warn']);
    // another refusal is not a region answer
    fx.me = { state: 'refused', status: 503, error: 'entitlements-unavailable', detail: 'GET /cli/me → HTTP 503', body: null };
    expect(statusOf(await fx.run(), 'region')).toEqual(['warn']);
    // it answers, but names another address than the one the hook talks to
    fx.me = (await healthy()).me;
    (fx.me as Extract<CliMeProbe, { state: 'ok' }>).me.apiBase = 'https://eu.app.example.test';
    r = await fx.run();
    expect(statusOf(r, 'region')).toEqual(['warn']);
    expect(of(r, 'region')[0]!.message).toContain(`the hook talks to ${ORIGIN}, but the workspace's address is https://eu.app.example.test`);
  });

  it('the default login path: the credentials file under this home, GET /cli/me to the pinned host only, with the CLI token; the evidence comes from it', async () => {
    const fx = await healthy();
    const state = fx.file('~/.governagents');
    const login = { version: 1, accessToken: 'swyc_test_access_not_real', refreshToken: 'swyc_test_refresh_not_real', accessExpiresAt: new Date(Date.now() + 3_600_000).toISOString(), tenant: { slug: 'acme', name: 'Acme' }, user: { email: 'dev@example.test' }, apiBase: ORIGIN, savedAt: new Date().toISOString() };
    writeFileSync(path.join(state, 'credentials.json'), JSON.stringify(login), { mode: 0o600 });
    const sent: Array<{ url: string; auth: string | null }> = [];
    const answer = (fx.me as Extract<CliMeProbe, { state: 'ok' }>).me;
    const cliFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      sent.push({ url: String(input), auth: new Headers(init?.headers).get('authorization') });
      return new Response(JSON.stringify({ ...answer, login: { id: 'cli-1' } }), { status: 200, headers: { 'content-type': 'application/json' } });
    }) as typeof fetch;
    const r = await runDoctor(DOCTOR_CHECKS, createDoctorContext({ ...fx.options(), cliMe: undefined, cliFetch }));
    for (const id of LOGIN_CHECKS) expect(statusOf(r, id).every((x) => x === 'ok')).toBe(true);
    // one request, memoised across the three checks, to the pinned host, with the CLI token
    expect(sent).toEqual([{ url: `${ORIGIN}/t/acme/api/v1/cli/me`, auth: 'Bearer swyc_test_access_not_real' }]);
    // a login for another host than the hook is pinned to is never sent
    writeFileSync(path.join(state, 'credentials.json'), JSON.stringify({ ...login, apiBase: 'https://elsewhere.example.test' }), { mode: 0o600 });
    sent.length = 0;
    const r2 = await runDoctor(DOCTOR_CHECKS, createDoctorContext({ ...fx.options(), cliMe: undefined, cliFetch }));
    expect(sent).toEqual([]);
    expect(statusOf(r2, 'region')).toEqual(['warn']);
    expect(of(r2, 'region')[0]!.message).toContain('this install is pinned to app.example.test');
    // LastHookEvent answers from the same GET /cli/me: this machine's agent of the runtime
    sent.length = 0;
    writeFileSync(path.join(state, 'credentials.json'), JSON.stringify(login), { mode: 0o600 });
    const ctx = createDoctorContext({ ...fx.options(), cliMe: undefined, cliFetch });
    expect(await ctx.lastHookEvent('codex')).toEqual({ state: 'seen', at: agentOf(fx).lastHeartbeatAt! });
    expect(sent).toHaveLength(1);
  });
});

describe('The Govern Agents Claude Code plugin', () => {
  const claudeFindings = (r: DoctorResult[], check: string) => of(r, check).filter((x) => x.runtime === 'claude-code');

  it('the plugin plus init\'s entries in ~/.claude/settings.json is double registration (warn); init then takes its entries out, and doctor is clean', async () => {
    const fx = await healthy();
    const p = installPlugin(fx.m.home);
    let r = await fx.run();
    const d = claudeFindings(r, 'double-registration').filter((x) => x.status === 'warn');
    expect(d).toHaveLength(1);
    expect(d[0]!.path).toBe(fx.file('~/.claude/settings.json'));
    expect(d[0]!.message).toContain(`the Govern Agents plugin (swayantra@swayantra, ${p.hooksFile}) and ${fx.file('~/.claude/settings.json')} both register the Govern Agents hook for PreToolUse, PostToolUse, UserPromptSubmit, SessionStart, so each call is decided twice (double registration)`);
    expect(d[0]!.fix).toContain('run governagents init');
    // both registrations are healthy on their own
    expect(claudeFindings(r, 'hooks-present').map((x) => x.status)).toEqual(['ok', 'ok']);
    expect(claudeFindings(r, 'hooks-present')[1]!.message).toContain(`Claude Code (plugin swayantra@swayantra): 4 events in ${p.hooksFile} run ${fx.m.binary} hook claude-code`);
    // init with the plugin installed: the settings keep the floor and lose the entries
    const w = writerFor('claude-code', fx.m.env('user'));
    await w.apply(await w.plan());
    r = await fx.run();
    expect(claudeFindings(r, 'double-registration').filter((x) => x.status !== 'ok')).toEqual([]);
    expect(notOk(r)).toEqual([]);
    expect(claudeFindings(r, 'hooks-present').map((x) => [x.status, x.path])).toEqual([['ok', p.hooksFile]]);
  });

  it('a repo install beside the plugin may be decided twice: the commands are identical, and Claude Code does not say whether it merges a plugin\'s', async () => {
    const fx = await healthy();
    installPlugin(fx.m.home);
    const repo = writerFor('claude-code', fx.m.env('repo'));
    await repo.apply(await repo.plan());
    // (the healthy machine's user install beside the repo install is the warn; this is the plugin's)
    const d = claudeFindings(await fx.run(), 'double-registration').filter((x) => x.status === 'warn' && x.path === fx.file('.claude/settings.json') && x.message.includes('the Govern Agents plugin'));
    expect(d).toHaveLength(1);
    expect(d[0]!.message).toContain('register the same Govern Agents hook command');
    expect(d[0]!.message).toContain('may be decided twice');
  });

  it('a plugin switched off, or gone after init left the settings to it, is a disabled hook; a missing binary fails', async () => {
    const fx = await healthy();
    const p = installPlugin(fx.m.home);
    const w = writerFor('claude-code', fx.m.env('user'));
    await w.apply(await w.plan());
    installPlugin(fx.m.home, { enabled: false });
    let h = claudeFindings(await fx.run(), 'hooks-present');
    expect(h.map((x) => x.status)).toEqual(['fail']);
    expect(h[0]!.message).toContain('the Govern Agents plugin (swayantra@swayantra) is installed but switched off ("enabledPlugins" in');
    expect(h[0]!.fix).toContain('claude plugin enable swayantra@swayantra');
    // gone
    rmSync(path.join(fx.m.home, '.claude', 'plugins'), { recursive: true, force: true });
    h = claudeFindings(await fx.run(), 'hooks-present');
    expect(h.map((x) => x.status)).toEqual(['fail']);
    expect(h[0]!.message).toContain('because the Govern Agents plugin carried them, and no enabled Govern Agents plugin is installed now');
    // back, enabled, with the binary missing
    installPlugin(fx.m.home, { enabled: true });
    unlinkSync(fx.m.binary);
    h = claudeFindings(await fx.run(), 'hooks-present');
    expect(h.some((x) => x.status === 'fail' && x.message.includes(`the plugin runs ${fx.m.binary}, which is missing or not executable (missing binary)`))).toBe(true);
    expect(p.id).toBe('swayantra@swayantra');
  });

  it('an older plugin without an event fails; disableAllHooks switches the plugin\'s hooks off too', async () => {
    const fx = await healthy();
    const shipped = JSON.parse(readFileSync(path.join(import.meta.dir, '..', 'claude-code-plugin', 'hooks', 'hooks.json'), 'utf8'));
    delete shipped.hooks.UserPromptSubmit;
    installPlugin(fx.m.home, { hooks: shipped });
    const w = writerFor('claude-code', fx.m.env('user'));
    await w.apply(await w.plan());
    let h = claudeFindings(await fx.run(), 'hooks-present');
    expect(h.map((x) => x.status)).toEqual(['fail']);
    expect(h[0]!.message).toContain('UserPromptSubmit is missing from the plugin\'s hooks file');
    installPlugin(fx.m.home);
    fx.writeJson('~/.claude/settings.json', { ...fx.json('~/.claude/settings.json'), disableAllHooks: true });
    h = claudeFindings(await fx.run(), 'hooks-present');
    expect(h.some((x) => x.status === 'fail' && x.message.includes('the Govern Agents plugin\'s included (disabled hook)'))).toBe(true);
  });
});
