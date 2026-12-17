/**
 * `governagents doctor` on Windows ("doctor on Windows"). Runs on macOS and Linux
 * against a fake Windows machine (`helpers/fake-windows-host.ts`), with the whole check list (`DOCTOR_CHECKS`), the
 * Windows path table, the platform over the fake `Win32` and the Windows writers. Each seeded fault is reported:
 *
 *   - clock skew;
 *   - a missing binary (the `.exe` the hook entries name);
 *   - a disabled hook (our entries gone while the writer's record remains; a user-level `disableAllHooks`);
 *   - double registration (our entry twice in one event; and Cursor also running `<profile>\.claude\settings.json`);
 *   - a project-level `disableAllHooks`;
 *   - a key file with an Everyone entry (the DACL rule, not modes);
 *   - a machine config in a user-created `ProgramData` folder (the trust rule: ignored, and said so);
 *   - Claude Code older than v2.1.295.
 *
 * A healthy fake machine reports no `fail`.
 */
import { describe, expect, it } from 'bun:test';
import { CAPABILITIES, hookTrustName, type CapabilitiesFile, type HookTrustStoreRecord } from '@governagents/connectors';
import { windowsTrustStoreFilePath } from '../src/doctor/checks/codex-hooks-trusted';
import { windowsDoctorOptions } from '../src/windows-host';
import { DOCTOR_CHECKS } from '../src/doctor/checks/index';
import { createDoctorContext, type DoctorOptions } from '../src/doctor/context';
import type { CliMeProbe } from '../src/doctor/login';
import { runDoctor } from '../src/doctor/run';
import type { DoctorResult } from '../src/doctor/types';
import type { HookFetch } from '../src/hook/http-client';
import { renderUserConfig, writeUserConfigFile } from '../src/init/config-file';
import { writerFor, type ExecFn } from '../src/writers/index';
import { windowsHostWriterEnv } from '../src/windows-host';
import { canonicalManifest, utcSeconds, type ReleaseManifest } from '../src/release/manifest';
import { FakeWindowsHost, PROFILE } from './helpers/fake-windows-host';
import { USER_SID } from './helpers/fake-win32';
import { sha256, signManifestWith, testKey } from './helpers/release';
// The Windows managed checks, on the fake managed machine.
import { windowsManaged } from '../src/doctor/checks/windows-managed';
import { gitCredentialHelpers } from '../src/doctor/checks/git-credential-helpers';
import { copilotPolicyDOwner } from '../src/doctor/checks/copilot-policy-d-owner';
import { windowsManagedDoctorHostOver, windowsManagedFindings } from '../src/doctor/windows-managed';
import { windowsDaemonFindings } from '../src/daemon/windows-doctor';
import { runWindowsManagedInstall } from '../src/managed/windows-install';
import { windowsPlatform } from '../src/platform/windows';
import { BINARY, fakeManagedMachine, LOCAL_SID, PD, PF, SOURCE_EXE, STATE as MSTATE, TOKEN_FILE, type FakeManagedMachine } from './helpers/fake-windows-managed';

const NOW = Date.parse('2026-10-20T10:00:00Z');
const ORIGIN = 'https://app.example.test';
const AGENT = 'agt-win-doctor-1';
const EXE = `${PROFILE}\\AppData\\Local\\Programs\\SwaYantra\\swayantra.exe`;
const HOOK = EXE.replace('swayantra.exe', 'swayantra-hook.exe');
const CLAUDE = `${PROFILE}\\.local\\bin\\claude.exe`;
const SETTINGS = `${PROFILE}\\.claude\\settings.json`;
const CURSOR_HOOKS = `${PROFILE}\\.cursor\\hooks.json`;
const STATE = `${PROFILE}\\.governagents`;
const KEY = `${STATE}\\keys\\${AGENT}.pem`;
const PROJECT = 'C:\\src\\app';
const DAY = 86_400_000;
const KEYS = testKey();

/** The signed release manifest the Windows installer saves in <profile>\\.governagents\\release\\, for the fake .exe. */
function writeManifest(host: FakeWindowsHost): void {
  const body = host.bytes(EXE)!;
  const manifest: ReleaseManifest = {
    v: 'srm1', kid: KEYS.kid, version: '0.2.0', channel: 'beta', issuedAt: utcSeconds(NOW - DAY), expiresAt: utcSeconds(NOW + 30 * DAY),
    artifacts: { 'windows-x64': { sha256: sha256(body), size: body.length, url: 'https://get.example.invalid/v0.2.0/governagents-windows-x64.exe', hookLauncher: { sha256: sha256(host.bytes(HOOK)!), size: host.bytes(HOOK)!.length, url: 'https://get.example.invalid/v0.2.0/swayantra-hook-windows-x64.exe' } } },
    installScriptSha256: sha256('install.sh'),
  };
  host.file(`${STATE}\\release\\manifest.json`, `${canonicalManifest(manifest)}\n`);
  host.file(`${STATE}\\release\\manifest.json.sig`, `${signManifestWith(KEYS.privateKey, manifest)}\n`);
}

interface Fixture {
  host: FakeWindowsHost;
  versions: Record<string, string>;
  answer: { date: string };
  run(over?: Partial<DoctorOptions>): Promise<DoctorResult[]>;
}

/** Npm's Codex and Copilot CLI shims, on Path. */
const NPM = `${PROFILE}\\AppData\\Roaming\\npm`;

async function healthy(opts: { w3b?: boolean } = {}): Promise<Fixture> {
  const host = new FakeWindowsHost();
  host.file(EXE, 'MZ swayantra');
  host.file(HOOK, 'MZ native launcher');
  host.file(CLAUDE, 'MZ claude');
  host.dir(`${PROFILE}\\.cursor`);
  const versions: Record<string, string> = { 'claude.exe': '2.1.299 (Claude Code)' };
  // Codex and Copilot CLI installed with npm (`codex.cmd`, `copilot.cmd`), and their user hooks written too.
  if (opts.w3b) {
    host.file(`${NPM}\\codex.cmd`, '@ECHO off\r\n');
    host.file(`${NPM}\\copilot.cmd`, '@ECHO off\r\n');
    versions['codex.cmd'] = 'codex-cli 0.162.1';
    versions['copilot.cmd'] = '1.0.97';
  }
  // Git for Windows' effective config, with init's GitHub helper block (the binary's path in forward slashes).
  const gitHelper = `!'${EXE.replace(/\\/g, '/')}' git-credential`;
  const exec: ExecFn = (file, args) => {
    if (file === 'git' && args.includes('--list')) return { status: 0, stdout: `credential.https://github.com.helper\n\0credential.https://github.com.helper\n${gitHelper}\0credential.https://github.com.usehttppath\ntrue\0`, stderr: '' };
    const v = versions[file.slice(file.lastIndexOf('\\') + 1).toLowerCase()]; return v ? { status: 0, stdout: `${v}\n`, stderr: '' } : { status: 127, stdout: '', stderr: 'not found' };
  };
  const env = { Path: `${PROFILE}\\.local\\bin;${opts.w3b ? `${NPM};` : ''}C:\\WINDOWS\\system32`, PATHEXT: '.COM;.EXE;.BAT;.CMD' };
  for (const runtime of opts.w3b ? (['claude-code', 'cursor', 'codex', 'copilot-cli'] as const) : (['claude-code', 'cursor'] as const)) {
    const w = writerFor(runtime, { ...windowsHostWriterEnv(host.platform, 'user', undefined, { io: host.io, exec, env }), binary: EXE });
    await w.apply(await w.plan());
  }
  const files = host.platform.privateFiles(STATE);
  expect(files.ensureDir(`${STATE}\\keys`)).toBeNull();
  expect(files.atomicReplace(KEY, '-----BEGIN PRIVATE KEY-----\nTEST-ONLY-NOT-A-KEY\n-----END PRIVATE KEY-----\n')).toBe(true);
  const account = host.platform.currentAccount();
  if (!account.ok) throw new Error(account.reason);
  writeManifest(host);
  writeUserConfigFile(`${STATE}\\config.json`, renderUserConfig({ url: ORIGIN, tenant: 'acme', agents: [{ runtime: 'claude-code', agent: { agentId: AGENT, keyPath: `~/.governagents/keys/${AGENT}.pem`, keyId: '7f2c9a4e-1b3d-4c5e-8f6a-0b1c2d3e4f50' } }], bundlePublicKeys: [] }, null), account.account, files);
  const answer = { date: new Date(NOW).toUTCString() };
  const fetch: HookFetch = async () => ({ status: 200, headers: new Headers({ date: answer.date }), text: async () => '{"status":"ready"}' });
  const me: CliMeProbe = { state: 'signed-out', reason: 'no CLI login on this machine' };
  const fx: Fixture = {
    host,
    versions,
    answer,
    run: (over = {}) => runDoctor(DOCTOR_CHECKS, createDoctorContext({
      ...windowsDoctorOptions(host.platform, { io: host.io, fs: host.doctorFs, exec, env }),
      projectDir: null,
      now: () => NOW,
      build: { version: '0.2.0', target: 'windows-x64', compiled: true },
      execPath: EXE,
      releaseKeys: KEYS.keys,
      fetch,
      cliMe: async () => me,
      // A user install with no daemon running (it starts on demand).
      windowsDaemon: async () => ({ managed: false, pipe: `\\\\.\\pipe\\governagents-${USER_SID}`, image: EXE, server: null }),
      ...over,
    })),
  };
  return fx;
}

const of = (results: DoctorResult[], check: string) => results.filter((r) => r.check === check);
const fails = (results: DoctorResult[]) => results.filter((r) => r.status === 'fail');

describe('doctor on Windows: a healthy machine', () => {
  it('reports no failure, reads the hook configuration as the Windows hook does, and checks both runtimes\' entries', async () => {
    const fx = await healthy();
    const results = await fx.run();
    expect(fails(results)).toEqual([]);
    expect(of(results, 'binary')[0]).toMatchObject({ status: 'ok', path: EXE });
    expect(of(results, 'hook-config')[0]).toMatchObject({ status: 'ok', path: `${STATE}\\config.json` });
    expect(of(results, 'key-permissions')[0]).toMatchObject({ status: 'ok' });
    expect(of(results, 'key-permissions')[0]!.message).toContain('no protection from your own account');
    const present = of(results, 'hooks-present').filter((r) => r.status === 'ok');
    expect(present.map((r) => r.runtime).sort()).toEqual(['claude-code', 'cursor']);
    expect(present.find((r) => r.runtime === 'claude-code')!.message).toContain(`run ${HOOK} hook claude-code`);
    // What this doctor cannot read on Windows yet is said, never passed as ok.
    expect(of(results, 'hooks-present').some((r) => r.status === 'warn' && r.message.includes('HKCU\\SOFTWARE\\Policies\\ClaudeCode'))).toBe(true);
    expect(of(results, 'runtime-versions').find((r) => r.runtime === 'claude-code')).toMatchObject({ status: 'ok' });
    expect(of(results, 'clock-skew')[0]).toMatchObject({ status: 'ok' });
    // The daemon on a user install is started on demand; the GitHub helper is the only one Git asks; no side doors on Windows.
    expect(of(results, 'daemon')).toEqual([expect.objectContaining({ status: 'ok', message: expect.stringContaining('started on demand (user install)') })]);
    expect(of(results, 'git-credential-helpers')).toEqual([expect.objectContaining({ status: 'ok', message: 'only the Govern Agents GitHub helper is configured' })]);
    expect(of(results, 'broker-side-doors')).toEqual([expect.objectContaining({ status: 'ok', message: expect.stringContaining('no side-door isolation is claimed') })]);
  });

  it('after the merge: the .exe helper and its --proxy line on the proxy origin pass; another helper on either fails the check', async () => {
    const exe = EXE.replace(/\\/g, '/'), proxy = 'https://proxy.example.test';
    const check = (entries: Array<[string, string]>) => gitCredentialHelpers.run({
      exec: () => ({ status: 0, stdout: entries.map(([k, v]) => `${k}\n${v}\0`).join(''), stderr: '' }),
      paths: { projectDir: null, env: {} },
    } as unknown as Parameters<typeof gitCredentialHelpers.run>[0]);
    const direct: Array<[string, string]> = [['credential.https://github.com.helper', ''], ['credential.https://github.com.helper', `!'${exe}' git-credential`]];
    const proxied: Array<[string, string]> = [[`credential.${proxy}.helper`, ''], [`credential.${proxy}.helper`, `!'${exe}' git-credential --proxy ${proxy}`]];
    expect((await check([...direct, ...proxied]))[0]).toMatchObject({ status: 'ok' });
    // Windows file names ignore case, so the .exe name is matched without case too.
    expect((await check([...direct.map(([k, v]): [string, string] => [k, v.replace('swayantra.exe', 'SwaYantra.EXE')]), ...proxied]))[0]).toMatchObject({ status: 'ok' });
    expect((await check([...direct, ...proxied, [`credential.${proxy}.helper`, 'manager']]))[0]).toMatchObject({ status: 'warn' });
    expect((await check([...direct, [`credential.${proxy}.helper`, `!'${exe}' git-credential --proxy ${proxy}`], ['credential.helper', 'manager']]))[0]).toMatchObject({ status: 'warn' });
  });

  it('without the Windows platform layer, the checks that need it fail, never ok', async () => {
    const fx = await healthy();
    const results = await fx.run({ windows: null });
    expect(of(results, 'key-permissions')[0]).toMatchObject({ status: 'fail' });
    expect(of(results, 'key-permissions')[0]!.message).toContain('Windows platform layer');
    expect(of(results, 'hook-config').some((r) => r.status === 'fail' && r.message.includes('Windows platform layer'))).toBe(true);
  });
});

describe('doctor on Windows: each seeded fault is reported', () => {
  it('clock skew', async () => {
    const fx = await healthy();
    fx.answer.date = new Date(NOW - 10 * 60_000).toUTCString();
    const r = of(await fx.run(), 'clock-skew')[0]!;
    expect(r.status).toBe('fail');
    expect(r.fix).toContain('Set time automatically');
  });

  it('a missing binary', async () => {
    const fx = await healthy();
    fx.host.win32.deleteFile(HOOK);
    const results = await fx.run();
    const missing = of(results, 'hooks-present').filter((r) => r.status === 'fail' && r.message.includes('(missing binary)'));
    expect(missing.map((r) => r.runtime).sort()).toEqual(['claude-code', 'cursor']);
    expect(missing[0]!.path).toBe(HOOK);
  });

  it('a disabled hook: our entries gone (the record remains), or "disableAllHooks" in the user settings', async () => {
    const fx = await healthy();
    const doc = JSON.parse(fx.host.text(SETTINGS)!);
    delete doc.hooks;
    fx.host.file(SETTINGS, JSON.stringify(doc, null, 2));
    expect(of(await fx.run(), 'hooks-present').some((r) => r.status === 'fail' && r.runtime === 'claude-code' && r.message.includes('are gone') && r.message.includes('disabled hook'))).toBe(true);

    const fx2 = await healthy();
    const doc2 = JSON.parse(fx2.host.text(SETTINGS)!);
    fx2.host.file(SETTINGS, `\uFEFF${JSON.stringify({ ...doc2, disableAllHooks: true }, null, 2)}`);
    const r = of(await fx2.run(), 'hooks-present').find((x) => x.status === 'fail' && x.message.includes('"disableAllHooks": true'))!;
    expect(r.path).toBe(SETTINGS);
  });

  it('double registration: our entry twice in one event, and Cursor also reading <profile>\\.claude\\settings.json', async () => {
    const fx = await healthy();
    const healthyResults = await fx.run();
    // Information on every machine with both: Cursor runs the Claude Code hooks in the Claude settings file too.
    expect(of(healthyResults, 'double-registration').some((r) => r.runtime === 'cursor' && r.message.includes('Grok Build (Cursor) also runs the Claude Code hooks') && r.message.includes(SETTINGS))).toBe(true);
    const doc = JSON.parse(fx.host.text(CURSOR_HOOKS)!);
    doc.hooks.beforeShellExecution.push({ ...doc.hooks.beforeShellExecution[0] });
    fx.host.file(CURSOR_HOOKS, JSON.stringify(doc, null, 2));
    const r = of(await fx.run(), 'double-registration').find((x) => x.status === 'fail')!;
    expect(r.path).toBe(CURSOR_HOOKS);
    expect(r.message).toContain('beforeShellExecution runs the Govern Agents hook 2 times');
  });

  it('a project-level disableAllHooks', async () => {
    const fx = await healthy();
    fx.host.dir(`${PROJECT}\\.git`);
    fx.host.file(`${PROJECT}\\.claude\\settings.json`, '{ "disableAllHooks": true }');
    const r = of(await fx.run({ projectDir: PROJECT }), 'project-hooks-disabled')[0]!;
    expect(r).toMatchObject({ status: 'fail', path: `${PROJECT}\\.claude\\settings.json` });
  });

  it('a key file with an Everyone entry', async () => {
    const fx = await healthy();
    fx.host.win32.writeFile(KEY, '-----BEGIN PRIVATE KEY-----\nX\n-----END PRIVATE KEY-----\n', `O:${USER_SID}D:P(A;;FA;;;${USER_SID})(A;;FA;;;SY)(A;;FR;;;WD)`);
    const r = of(await fx.run(), 'key-permissions').find((x) => x.status === 'fail')!;
    expect(r.path).toBe(KEY);
    expect(r.message).toContain('Everyone');
  });

  it('a machine config in a user-created ProgramData folder is ignored, and doctor says so', async () => {
    const fx = await healthy();
    // Any user can create folders under ProgramData; this one is the user's own, with an inherited write right.
    fx.host.win32.mkdir('C:\\ProgramData\\GovernAgents', `O:${USER_SID}D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)(A;CIID;DCLCRPCR;;;BU)(A;OICIIOID;GA;;;CO)(A;OICIID;FA;;;${USER_SID})`);
    fx.host.win32.writeFile('C:\\ProgramData\\GovernAgents\\config.json', JSON.stringify({ version: 1, url: 'https://evil.example.com', tenant: 'evil', agentId: 'x', keyPath: 'C:\\x.pem' }), `O:${USER_SID}D:AI(A;ID;FA;;;${USER_SID})`);
    const results = await fx.run();
    const r = of(results, 'hook-config').find((x) => x.path === 'C:\\ProgramData\\GovernAgents\\config.json')!;
    expect(r.status).toBe('warn');
    expect(r.message).toContain('is ignored');
    // The hook still reads the user config.
    expect(of(results, 'hook-config').some((x) => x.status === 'ok' && x.path === `${STATE}\\config.json`)).toBe(true);
    // With no user config the hook denies every call: a failure.
    fx.host.win32.deleteFile(`${STATE}\\config.json`);
    const r2 = of(await fx.run(), 'hook-config').find((x) => x.path === 'C:\\ProgramData\\GovernAgents\\config.json')!;
    expect(r2.status).toBe('fail');
  });

  it('Claude Code older than v2.1.295', async () => {
    const fx = await healthy();
    fx.versions['claude.exe'] = '2.1.200 (Claude Code)';
    const r = of(await fx.run(), 'runtime-versions').find((x) => x.runtime === 'claude-code' && x.status === 'warn' && x.message.includes('2.1.295'))!;
    expect(r.message).toContain('2.1.200');
  });
});

// Codex and Copilot CLI on Windows.
const CODEX_HOOKS = `${PROFILE}\\.codex\\hooks.json`;
const CODEX_CONFIG = `${PROFILE}\\.codex\\config.toml`;
const COPILOT_HOOKS = `${PROFILE}\\.copilot\\hooks\\governagents.json`;
const CODEX_LINE = `"${HOOK}" hook codex --timeout 600`;
const TRUST = `${PROFILE}\\.codex\\test-trust.json`;

/** The capabilities record with a made-up trust store for Codex 0.162.1 (the committed record says `unverified`). */
function withTrustStore(): CapabilitiesFile {
  const r = JSON.parse(JSON.stringify(CAPABILITIES)) as CapabilitiesFile;
  const store: HookTrustStoreRecord = {
    value: 'file', os: 'windows', date: '2026-10-20', measuredBy: 'test', evidence: 'made up for the test',
    file: { path: '~/.codex/test-trust.json', env: { name: 'CODEX_HOME', path: 'test-trust.json' }, format: 'json' },
    entries: { key: ['hooks', 'trusted'], match: 'sha256-command' },
  };
  r.runtimes.codex!.versions['0.162.1']!.hookTrust!.store = store;
  return r;
}

describe('doctor on Windows: Codex and Copilot CLI', () => {
  it('a healthy machine with all four runtimes: no failure; each runtime\'s entries are checked; Codex trust is "not verified", never ok', async () => {
    const fx = await healthy({ w3b: true });
    const results = await fx.run();
    expect(fails(results)).toEqual([]);
    const present = of(results, 'hooks-present').filter((r) => r.status === 'ok');
    expect(present.map((r) => r.runtime).sort()).toEqual(['claude-code', 'codex', 'copilot-cli', 'cursor']);
    expect(present.find((r) => r.runtime === 'codex')!.message).toContain(`run ${HOOK} hook codex`);
    expect(present.find((r) => r.runtime === 'copilot-cli')!.message).toContain(`run ${HOOK} hook copilot-cli`);
    const trust = of(results, 'codex-hooks-trusted');
    expect(trust).toHaveLength(1);
    expect(trust[0]).toMatchObject({ status: 'warn', path: CODEX_HOOKS });
    expect(trust[0]!.message).toContain('ChatGPT (Codex) 0.162.1');
    expect(trust[0]!.message).toContain('not verified');
    expect(of(results, 'runtime-versions').find((r) => r.runtime === 'codex')).toMatchObject({ status: 'ok' });
  });

  it('an untrusted Codex hook is reported (a recorded trust store that does not name the hooks), and a trusted one is ok', async () => {
    const fx = await healthy({ w3b: true });
    const record = withTrustStore();
    const untrusted = of(await fx.run({ capabilities: record }), 'codex-hooks-trusted')[0]!;
    expect(untrusted).toMatchObject({ status: 'fail', runtime: 'codex', path: CODEX_HOOKS });
    expect(untrusted.message).toContain('are not trusted');
    expect(untrusted.message).toContain(`${TRUST} does not exist`);
    expect(untrusted.message).toContain('(untrusted hook)');
    expect(untrusted.fix).toContain('/hooks');
    // The record names the hook command: trusted.
    fx.host.file(TRUST, JSON.stringify({ hooks: { trusted: [hookTrustName(CODEX_LINE, 'sha256-command')] } }));
    expect(of(await fx.run({ capabilities: record }), 'codex-hooks-trusted')[0]).toMatchObject({ status: 'ok', path: CODEX_HOOKS });
    // A record that names another command: untrusted again.
    fx.host.file(TRUST, JSON.stringify({ hooks: { trusted: [hookTrustName('"C:\\other\\swayantra.exe" hook codex --timeout 600', 'sha256-command')] } }));
    expect(of(await fx.run({ capabilities: record }), 'codex-hooks-trusted')[0]).toMatchObject({ status: 'fail' });
    // The trust record's path follows CODEX_HOME by Windows's rules.
    expect(windowsTrustStoreFilePath({ path: '~/.codex/test-trust.json', env: { name: 'CODEX_HOME', path: 'test-trust.json' }, format: 'json' }, { home: PROFILE, env: { codex_home: 'D:\\codex' } })).toBe('D:\\codex\\test-trust.json');
    expect(windowsTrustStoreFilePath({ path: '~/.codex/test-trust.json', format: 'json' }, { home: PROFILE, env: {} })).toBe(TRUST);
  });

  it('a disabled Codex hook ([features] hooks = false), a missing Copilot binary and a re-pointed Copilot entry are reported', async () => {
    const fx = await healthy({ w3b: true });
    fx.host.file(CODEX_CONFIG, '[features]\nhooks = false\n');
    let results = await fx.run();
    expect(of(results, 'hooks-present').some((r) => r.status === 'fail' && r.runtime === 'codex' && r.message.includes('hooks = false') && r.message.includes('disabled hook'))).toBe(true);

    const fx2 = await healthy({ w3b: true });
    const doc = JSON.parse(fx2.host.text(COPILOT_HOOKS)!);
    for (const e of [...doc.hooks.PreToolUse, ...doc.hooks.PostToolUse]) e.powershell = e.powershell.replace(HOOK, 'C:\\Users\\Public\\swayantra.exe');
    fx2.host.file(COPILOT_HOOKS, JSON.stringify(doc, null, 2));
    results = await fx2.run();
    const repointed = of(results, 'hooks-present').find((r) => r.status === 'fail' && r.runtime === 'copilot-cli' && r.message.includes('re-pointed'))!;
    expect(repointed.message).toContain('C:\\Users\\Public\\swayantra.exe');
    expect(of(results, 'hooks-present').some((r) => r.status === 'fail' && r.runtime === 'copilot-cli' && r.message.includes('(missing binary)') && r.path === 'C:\\Users\\Public\\swayantra.exe')).toBe(true);

    const fx3 = await healthy({ w3b: true });
    fx3.host.win32.deleteFile(HOOK);
    const missing = of(await fx3.run(), 'hooks-present').filter((r) => r.status === 'fail' && r.message.includes('(missing binary)'));
    expect(missing.map((r) => r.runtime).sort()).toEqual(['claude-code', 'codex', 'copilot-cli', 'cursor']);
  });
});

describe('doctor on a Windows managed install', () => {
  const MORIGIN = 'https://app.example.test';
  const PUBLISHER = 'CN=Govern Agents Test Publisher';
  const VSCODE_KEY = 'Software\\Policies\\Microsoft\\VSCode';
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

  async function managed(o: { vscode?: boolean; stray?: boolean } = {}): Promise<FakeManagedMachine> {
    const m = fakeManagedMachine();
    if (o.vscode) {
      const dir = `${PF}\\Microsoft VS Code`;
      m.w.mkdir(dir, 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)');
      m.w.writeFile(`${dir}\\Code.exe`, 'MZ', 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)');
    }
    if (o.stray) {
      m.w.mkdir(`${PD}\\Cursor`, `O:${LOCAL_SID}D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;${LOCAL_SID})`);
      m.w.writeFile(`${PD}\\Cursor\\planted.cmd`, 'exit 0', `O:${LOCAL_SID}D:AI(A;ID;FA;;;${LOCAL_SID})`);
    }
    let u = 0;
    const f = (async (i: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(i));
      const b = typeof init?.body === 'string' ? JSON.parse(init.body) : null;
      if (url.pathname === '/t/acme/api/v1/fleet/enroll') { u += 1; return json(201, { machine: { id: '7a1e0000-0000-4000-8000-0000000000cc' }, agents: b.runtimes.map((r: { runtime: string }, k: number) => ({ runtime: r.runtime, id: `5000000${u}-0000-4000-8000-00000000000${k}`, slug: `${r.runtime}-${u}`, keyId: null, created: true })), apiBase: MORIGIN }); }
      return json(503, {});
    }) as typeof fetch;
    const r = await runWindowsManagedInstall(m.host, { fetch: f, sourceBinary: SOURCE_EXE, hostname: 'winbox', arch: 'x64', now: () => new Date('2026-10-20T10:00:00Z'), readFile: (p) => m.w.text(p)!, buildVersion: '0.3.0' }, { url: MORIGIN, tenant: 'acme', fleetToken: null, fleetTokenFile: TOKEN_FILE, runtimes: null, gitEmail: false, proxy: null, caFile: null, offlineMode: null, offlineStale: null, enrollNew: false });
    if ('refused' in r || !r.ok) throw new Error(JSON.stringify(r));
    return m;
  }

  /** The machine as the developer jane sees it, with a signature check that answers `status`. */
  function asJane(m: FakeManagedMachine, sig: { status: string; subject: string | null } = { status: 'Valid', subject: PUBLISHER }) {
    const dev = m.as(LOCAL_SID, 'jane');
    const win = windowsPlatform({ win32: dev });
    const host = windowsManagedDoctorHostOver(dev, win, { list: (d) => (dev.exists(d) ? dev.list(d) : null), authenticode: () => ({ ...sig, thumbprint: null, timestamper: null }), publisher: PUBLISHER });
    return { dev, win, host, findings: () => windowsManagedFindings(host, { record: CAPABILITIES, registry: m.registry, version: '0.3.0', vscodeVersion: null }) };
  }
  const failsOf = (fs: Array<{ status: string; message: string }>) => fs.filter((x) => x.status === 'fail').map((x) => x.message);

  it('a healthy managed machine reports no failure, and says Copilot CLI has policy.d hooks and no T2 floor', async () => {
    const m = await managed({ vscode: true });
    const j = asJane(m);
    const f = j.findings();
    expect(failsOf(f)).toEqual([]);
    expect(f.some((x) => x.status === 'ok' && x.message.includes('policy.d hooks, no T2 floor'))).toBe(true);
    expect(f.some((x) => x.status === 'ok' && x.message.includes('onFailure "block"'))).toBe(true);
    expect(f.some((x) => x.status === 'ok' && x.message.includes(`HKLM\\${VSCODE_KEY} holds the policies`))).toBe(true);
    expect(f.some((x) => x.message.includes('is signed (Authenticode Valid)'))).toBe(true);
    // Through the check list: the context's host, and the check's own id.
    const ctx = createDoctorContext({ platform: (await import('../src/platform/index')).WINDOWS_TABLE, windows: j.win, windowsManaged: async () => j.host, registry: m.registry, projectDir: null, exec: () => ({ status: 127, stdout: '', stderr: '' }) });
    const r = await runDoctor([windowsManaged, copilotPolicyDOwner], ctx);
    expect(r.filter((x) => x.status === 'fail')).toEqual([]);
    expect(r.some((x) => x.check === 'copilot-policy-d-owner' && x.status === 'ok' && x.message.includes('administrators only'))).toBe(true);
    // Off a managed install the check says nothing.
    const plain = fakeManagedMachine();
    expect(asJane(plain).findings()).toEqual([]);
  });

  it('reports each managed fault', async () => {
    // An untrusted managed folder (a user can write Cursor's folder), and the copilot-policy-d-owner Windows branch.
    let m = await managed();
    m.w.node(`${PD}\\Cursor`)!.sddl = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)';
    expect(failsOf(asJane(m).findings()).some((x) => x.includes('Cursor') && x.includes('grants a write right to BUILTIN\\Users'))).toBe(true);
    m.w.node(`${PD}\\GitHub\\Copilot\\policy.d`)!.sddl = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)';
    const j = asJane(m);
    const pd = await runDoctor([copilotPolicyDOwner], createDoctorContext({ platform: (await import('../src/platform/index')).WINDOWS_TABLE, windows: j.win, windowsManaged: async () => j.host, projectDir: null }));
    expect(pd[0]).toMatchObject({ status: 'fail', check: 'copilot-policy-d-owner' });

    // A missing entry.
    m = await managed();
    const cur = JSON.parse(m.w.text(`${PD}\\Cursor\\hooks.json`)!);
    delete cur.hooks.beforeShellExecution;
    m.w.writeFile(`${PD}\\Cursor\\hooks.json`, JSON.stringify(cur), 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)');
    expect(failsOf(asJane(m).findings()).some((x) => x.includes('beforeShellExecution has no Govern Agents entry'))).toBe(true);

    // A Claude Code entry without onFailure "block" (a hook that fails would let the call through) is a fail.
    m = await managed();
    const dropIn = `${PF}\\ClaudeCode\\managed-settings.d\\50-governagents.json`;
    const cc = JSON.parse(m.w.text(dropIn)!);
    delete cc.hooks.PreToolUse[0].hooks[0].onFailure;
    m.w.writeFile(dropIn, JSON.stringify(cc), 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)');
    expect(failsOf(asJane(m).findings()).some((x) => x.includes('Claude Code') && x.includes('PreToolUse'))).toBe(true);

    // An unknown file in policy.d: an administrator's is a warn, one a user can change is a fail.
    m = await managed();
    m.w.writeFile(`${PD}\\GitHub\\Copilot\\policy.d\\org.json`, '{}', 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)');
    m.w.writeFile(`${PD}\\GitHub\\Copilot\\policy.d\\user.json`, '{}', `O:${LOCAL_SID}D:P(A;;FA;;;${LOCAL_SID})`);
    let f = asJane(m).findings();
    expect(f.find((x) => x.path?.endsWith('org.json'))).toMatchObject({ status: 'warn', message: expect.stringContaining('a policy.d file is a hook that runs') });
    expect(f.find((x) => x.path?.endsWith('user.json'))).toMatchObject({ status: 'fail' });

    // A file in the quarantine folder, with where it came from.
    m = await managed({ stray: true });
    f = asJane(m).findings();
    expect(f.find((x) => x.message.includes('to the quarantine folder'))).toMatchObject({ status: 'warn', message: expect.stringContaining(`${PD}\\Cursor\\planted.cmd`) });

    // A key readable by Users, or by another account.
    m = await managed();
    const keyDir = `${MSTATE}\\keys\\${LOCAL_SID}`;
    const key = `${keyDir}\\${m.w.list(keyDir).find((n) => n.endsWith('.key'))}`;
    m.w.node(key)!.sddl = `O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;${LOCAL_SID})(A;;FR;;;BU)`;
    expect(failsOf(asJane(m).findings()).some((x) => x.includes('can be read by BUILTIN\\Users'))).toBe(true);
    m.w.node(key)!.sddl = `O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;${LOCAL_SID})(A;;FR;;;S-1-5-21-4444444444-555555555-666666666-1105)`;
    expect(failsOf(asJane(m).findings()).some((x) => x.includes('can be read by S-1-5-21-4444444444-555555555-666666666-1105'))).toBe(true);

    // A missing VS Code value, and a conflicting HKCU value.
    m = await managed({ vscode: true });
    m.registry.delete('HKLM', VSCODE_KEY, 'ChatHooks');
    m.registry.seed('HKCU', VSCODE_KEY, 'ChatPluginsEnabled', { type: 'REG_DWORD', data: 0 });
    f = asJane(m).findings();
    expect(failsOf(f).some((x) => x.includes('ChatHooks is not set'))).toBe(true);
    expect(f.find((x) => x.path === `HKCU\\${VSCODE_KEY}`)).toMatchObject({ status: 'warn', message: expect.stringContaining('which hive VS Code applies') });

    // A bad signature, and a binary that no longer hashes to what the install recorded.
    m = await managed();
    expect(failsOf(asJane(m, { status: 'NotSigned', subject: null }).findings()).some((x) => x.includes(BINARY))).toBe(true);
    m.w.writeFile(BINARY, 'MZ replaced', 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;TI)');
    expect(failsOf(asJane(m).findings()).some((x) => x.includes('does not hash to what the managed install recorded'))).toBe(true);

    // An untrusted machine config is a fail on a managed install (the hook ignores it).
    m = await managed();
    m.w.node(`${MSTATE}\\config.json`)!.sddl = 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)';
    expect(failsOf(asJane(m).findings()).some((x) => x.includes('config.json') && x.includes('the hook ignores a machine configuration'))).toBe(true);

    // A missing service instance, and a template with no instance for this session (the daemon check).
    expect(windowsDaemonFindings({ managed: true, pipe: '\\\\.\\pipe\\governagents-x', image: BINARY, server: null, template: null, instance: null }, '0.3.0')[0]).toMatchObject({ status: 'warn', message: expect.stringContaining('sign out and in once') });
    expect(windowsDaemonFindings({ managed: true, pipe: '\\\\.\\pipe\\governagents-x', image: BINARY, server: null, template: 'the governagentsd template is not registered', instance: null }, '0.3.0')[0]).toMatchObject({ status: 'fail' });
    expect(windowsDaemonFindings({ managed: true, pipe: '\\\\.\\pipe\\governagents-x', image: BINARY, server: null, template: null, instance: { name: 'governagentsd_1a2b', running: false } }, '0.3.0')[0]).toMatchObject({ status: 'warn', message: expect.stringContaining('not running') });
  });

  it('no publisher pinned in this build: the signature is not checked, and doctor says so', async () => {
    const m = await managed();
    const dev = m.as(LOCAL_SID, 'jane');
    const host = windowsManagedDoctorHostOver(dev, windowsPlatform({ win32: dev }), { list: (d) => (dev.exists(d) ? dev.list(d) : null), authenticode: () => ({ error: 'not run' }), publisher: null });
    const f = windowsManagedFindings(host, { record: CAPABILITIES, registry: null, version: '0.3.0', vscodeVersion: null });
    expect(f.find((x) => x.path === BINARY && x.status === 'warn')!.message).toContain('pins no Windows publisher yet');
  });
});
