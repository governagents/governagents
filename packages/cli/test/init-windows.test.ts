/**
 * `governagents init` on Windows ("`init` on Windows"), against a fake control
 * plane and a fake Windows machine (`helpers/fake-windows-host.ts`), with `windowsInitDeps` (the dependencies a
 * Windows machine gets) over the platform and a fake Credential Manager. The same nine steps run in the same order:
 *
 *   - the device login, with the CLI token stored in Credential Manager (a generic credential named by the API base and
 *     the user), never in a file;
 *   - the agent keys and the machine id written with the protected user-and-SYSTEM DACL, and the hook configuration
 *     too, readable by the Windows hook's own loader;
 *   - the Claude Code and Cursor user hooks naming the real `swayantra.exe`;
 *   - the summary: T5 on Windows too, the Windows ways around it, the Windows managed install;
 *   - no decoy planted on Windows; an administrator-only machine config is a managed machine, where init binds the owner
 *     (with the install the installer lays down), an untrusted one is ignored, as the hook ignores it. Nothing
 *     asks for elevation;
 *   - The Windows job's end-to-end run (init against the stub server, a hook call, uninstall, a byte compare, on a real
 * Windows host) is live.
 */
import { existsSync } from 'node:fs';
import { describe, expect, it } from 'bun:test';
import { generateAgentKeypair } from '@governagents/agent-identity';
import { defaultBrokerSideDoors } from '@governagents/broker';
import clientFixture from './fixtures/broker-client-config.json';
import { initMain, WINDOWS_DAEMON_NOTE, windowsInitDeps, type InitDeps } from '../src/commands/init';
import { loadHookConfigWindows } from '../src/hook/config';
import type { InitPrompt } from '../src/init/prompt';
import { WINDOWS_MANAGED_INSTALL_POINTER, WINDOWS_USER_INSTALL_NOTE } from '../src/init/summary';
import { CREDMAN_TARGET_PREFIX, type CredManApi, type CredManCredential } from '../src/platform/credman-windows';
import { ADMIN_ONLY_DIR_SDDL, privateDaclSddl } from '../src/platform/windows-acl';
import type { ExecFn } from '../src/writers/index';
import { windowsPowerShellHookLine } from '../src/writers/common';
import { ADMIN_FILE_SDDL, FakeWin32, USER_SID } from './helpers/fake-win32';
import { FakeRegistry } from './helpers/fake-registry';
import { mintSwyToken } from '@governagents/agent-identity/token-family';
import { runWindowsManagedInstall, type WindowsManagedHost } from '../src/managed/windows-install';
import { SID } from '../src/platform/windows-acl';
import { windowsPlatform } from '../src/platform/windows';
import { FakeScm } from './helpers/fake-daemon-windows';
import { FakeWindowsHost, PROFILE } from './helpers/fake-windows-host';

const ORIGIN = 'https://app.example.test';
const T = '/t/acme/api/v1';
const EXE = `${PROFILE}\\AppData\\Local\\Programs\\SwaYantra\\swayantra.exe`;
const HOOK = EXE.replace('swayantra.exe', 'swayantra-hook.exe');
const STATE = `${PROFILE}\\.governagents`;
const BUNDLE_KEY = `kid-test-1:${generateAgentKeypair().publicKey}`;

class FakeCredMan implements CredManApi {
  readonly items = new Map<string, CredManCredential>();
  write(c: CredManCredential) { this.items.set(c.target, { ...c, blob: new Uint8Array(c.blob) }); }
  read(t: string) { const c = this.items.get(t); return c ? { ...c, blob: new Uint8Array(c.blob) } : null; }
  list(prefix: string) { return [...this.items.keys()].filter((k) => k.startsWith(prefix)); }
  delete(t: string) { return this.items.delete(t); }
}

function fakeServer(clientConfig: unknown = clientFixture): { calls: string[]; fetch: typeof fetch } {
  const calls: string[] = [];
  let n = 0;
  const agents: Array<{ id: string; runtime: string }> = [];
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    const method = (init?.method ?? 'GET').toUpperCase();
    const p = url.pathname;
    calls.push(`${method} ${p}`);
    const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
    const body = typeof init?.body === 'string' ? init.body : '';
    if (p === '/api/v1/cli/device/code') return json(200, { device_code: 'dc-test', user_code: 'BCDF-GHJK', verification_uri: `${ORIGIN}/device`, expires_in: 600, interval: 5 });
    if (p === '/api/v1/cli/device/token') return json(200, { access_token: 'swyc_access_test_1', refresh_token: 'swyc_refresh_test_1', token_type: 'Bearer', expires_in: 3600, tenant: { slug: 'acme', name: 'Acme' }, user: { email: 'jane@example.test' }, apiBase: ORIGIN });
    if (p === `${T}/cli/me`) return json(200, { user: { id: 'usr-1', email: 'jane@example.test', role: 'developer' }, tenant: { slug: 'acme', name: 'Acme' }, apiBase: ORIGIN, mfaEnrolled: true, login: { id: 'cli-1' }, limits: { cli: { httpReplyMaxBytes: 16 * 1024 * 1024 } }, agents: agents.map((a) => ({ ...a, slug: `${a.runtime}-win`, status: 'active', installSource: 'cli', machine: { id: 'mch-1', hostname: 'winbox' }, lastHeartbeatAt: null, lastSeenAt: null })) });
    if (p === `${T}/cli/self-test`) { const runtime = (JSON.parse(body) as { runtime: string }).runtime; return json(200, { outcome: 'denied', mode: 'enforce', wouldDeny: true, decisionId: `dec-${runtime}`, reason: 'policy', policies: ['coding-agent-critical'], riskIds: ['fs.delete-recursive'], runtime, command: 'rm -rf ~' }); }
    if (p === `${T}/cli/agents`) {
      const b = JSON.parse(body) as { runtime: string; machine: { hostname: string } };
      n += 1;
      const id = `00000000-0000-4000-8000-00000000000${n}`;
      agents.push({ id, runtime: b.runtime });
      return json(201, { agent: { id, slug: `${b.runtime}-win`, runtime: b.runtime, status: 'active' }, key: { id: `10000000-0000-4000-8000-00000000000${n}`, fingerprint: `fp-${n}` }, machine: { id: 'mch-1', hostname: b.machine.hostname }, created: true, keyAdded: true, seat: null, tenant: { slug: 'acme' }, apiBase: ORIGIN });
    }
    if (p === '/t/acme/agent/bundle') return new Headers(init?.headers).get('x-swayantra-signature') ? json(200, { bundle: 'syb1.x', seq: 1, signingKey: { kid: 'kid-test-1', publicKey: BUNDLE_KEY.split(':')[1], entry: BUNDLE_KEY } }) : json(401, { error: 'unsigned' });
    if (p === '/t/acme/agent/local-profile') return json(404, { error: 'not-found' });
    // The broker's signed reads init makes for the native provider configuration (7.3.2) and the side doors (7.5.1).
    if (p === '/t/acme/broker/side-doors') return new Headers(init?.headers).get('x-swayantra-signature') ? json(200, { sideDoors: { ...defaultBrokerSideDoors(), enabled: true }, nonceMaxSeconds: 600 }) : json(401, { error: 'unsigned' });
    if (p === '/t/acme/broker/client-config') return new Headers(init?.headers).get('x-swayantra-signature') ? json(200, clientConfig) : json(401, { error: 'unsigned' });
    return json(404, { error: 'not-found', path: p });
  }) as typeof fetch;
  return { calls, fetch: fetchImpl };
}

/** Npm's Codex and Copilot CLI shims, on Path. */
const NPM = `${PROFILE}\\AppData\\Roaming\\npm`;

function machine(opts: { w3b?: boolean; clientConfig?: unknown } = {}) {
  const host = new FakeWindowsHost();
  host.file(EXE, 'MZ swayantra');
  host.file(`${PROFILE}\\.local\\bin\\claude.exe`, 'MZ claude');
  host.dir(`${PROFILE}\\.cursor`);
  if (opts.w3b) { host.file(`${NPM}\\codex.cmd`, '@ECHO off\r\n'); host.file(`${NPM}\\copilot.cmd`, '@ECHO off\r\n'); }
  const credMan = new FakeCredMan();
  const server = fakeServer(opts.clientConfig);
  const out: string[] = [];
  const exec: ExecFn = (file) => (/claude\.exe$/i.test(file) ? { status: 0, stdout: '2.1.299 (Claude Code)\n', stderr: '' }
    : /codex\.cmd$/i.test(file) ? { status: 0, stdout: 'codex-cli 0.162.1\n', stderr: '' }
    : /copilot\.cmd$/i.test(file) ? { status: 0, stdout: '1.0.97\n', stderr: '' }
    : { status: 127, stdout: '', stderr: 'not found' });
  const prompt: InitPrompt = { confirm: async () => true, enter: () => Promise.resolve('enter'), close: () => {} };
  const deps = (over: Partial<InitDeps> = {}): Partial<InitDeps> => {
    const win = windowsInitDeps(host.platform, {
      readFile: (f) => host.doctorFs.readFile(f),
      rename: (a, b) => host.win32.moveReplace(a, b),
      unlink: (f) => host.win32.deleteFile(f),
      env: { Path: `${PROFILE}\\.local\\bin;${opts.w3b ? `${NPM};` : ''}C:\\WINDOWS\\system32`, PATHEXT: '.COM;.EXE;.BAT;.CMD' },
      io: host.io,
      exec,
      credMan,
    });
    const writerEnv = win.writerEnv!;
    return {
      ...win,
      writerEnv: (mode, projectDir) => ({ ...writerEnv(mode, projectDir), binary: EXE }),
      out: (l) => out.push(l),
      err: () => {},
      prompt,
      openUrl: () => true,
      deviceLogin: undefined,
      fetch: server.fetch,
      brokerFetch: async (url, init) => server.fetch(url, { method: init.method, headers: init.headers, body: init.body, signal: init.signal }),
      sleep: async () => {},
      now: () => Date.parse('2026-10-20T10:00:00Z'),
      cwd: PROFILE,
      device: { hostname: 'winbox', os: 'win32', arch: 'x64', clientVersion: '0.2.0' },
      lock: { withLock: (fn) => fn() },
      readManagedConfig: () => ({ ok: false, reason: 'no managed file' }),
      writeSkills: () => [],
      pollMs: 1,
      copilotCloud: { plan: () => ({ state: 'skipped', reason: 'not-github', detail: 'test' }), apply: () => { throw new Error('not planned'); } },
      ...over,
    };
  };
  const run = (args: string[], over: Partial<InitDeps> = {}) => {
    const d = deps(over);
    // initDeps fills what is undefined; the device login is the real one against the fake server.
    if (d.deviceLogin === undefined) delete d.deviceLogin;
    return initMain(args, d);
  };
  return { host, credMan, server, out, run, events: () => out.map((l) => JSON.parse(l) as Record<string, unknown>) };
}

describe('governagents init on Windows', () => {
  it('signs in to Credential Manager, writes the keys and config with the private DACL and the .exe hooks, and says T5', async () => {
    const m = machine();
    expect(await m.run(['--url', ORIGIN, '--non-interactive'])).toBe(0);
    // The CLI login: one generic credential, named by the API base and the user; no credentials file.
    expect([...m.credMan.items.keys()]).toEqual([`${CREDMAN_TARGET_PREFIX}${ORIGIN}:jane@example.test`]);
    expect(m.host.exists(`${STATE}\\credentials.json`)).toBe(false);
    // The keys, the machine id and the config: the private DACL (the current user and SYSTEM).
    const fileDacl = `O:${USER_SID}${privateDaclSddl(USER_SID, { dir: false })}`;
    const keys = m.host.win32.list(`${STATE}\\keys`).filter((n) => n.endsWith('.pem'));
    expect(keys.length).toBe(2);
    for (const k of keys) expect(m.host.win32.sddlOf(`${STATE}\\keys\\${k}`)).toBe(fileDacl);
    expect(m.host.win32.sddlOf(`${STATE}\\machine-id`)).toBe(fileDacl);
    expect(m.host.win32.sddlOf(`${STATE}\\config.json`)).toBe(fileDacl);
    expect(m.host.win32.sddlOf(STATE)).toBe(`O:${USER_SID}${privateDaclSddl(USER_SID, { dir: true })}`);
    // The helpers' sizes from /cli/me, kept in the profile's state directory with the same private DACL, and
    // never in the working directory (a Windows profile path is not a path on the machine running this test).
    expect(JSON.parse(m.host.text(`${STATE}\\limits.json`)!)).toMatchObject({ v: 1, cli: { httpReplyMaxBytes: 16 * 1024 * 1024, httpRequestMaxBytes: 5 * 1024 * 1024 } });
    expect(m.host.win32.sddlOf(`${STATE}\\limits.json`)).toBe(fileDacl);
    expect(existsSync(`${STATE}\\limits.json`)).toBe(false);
    // The hook reads the config as written.
    const cfg = loadHookConfigWindows(m.host.platform, { overrides: null, readFile: (f) => m.host.doctorFs.readFile(f) });
    expect(cfg.ok).toBe(true);
    if (cfg.ok) expect(cfg.config.keyPath.toLowerCase()).toBe(`${STATE}\\keys\\00000000-0000-4000-8000-000000000001.pem`.toLowerCase());
    // The hooks: Claude Code's exec form and Cursor's quoted line, both naming swayantra.exe.
    const claude = JSON.parse(m.host.text(`${PROFILE}\\.claude\\settings.json`)!);
    expect(claude.hooks.PreToolUse[0].hooks[0]).toEqual({ type: 'command', command: HOOK, args: ['hook', 'claude-code', '--timeout', '600'], timeout: 600, onFailure: 'block' });
    const cursor = JSON.parse(m.host.text(`${PROFILE}\\.cursor\\hooks.json`)!);
    expect(cursor.hooks.preToolUse[0].command).toBe(`"${HOOK}" hook cursor --timeout ${cursor.hooks.preToolUse[0].timeout}`);
    // Only Claude Code and Cursor are installed on this machine, so only they are registered (the run is below).
    expect(m.server.calls.filter((c) => c === `POST ${T}/cli/agents`).length).toBe(2);
    const summary = m.events().find((e) => e.event === 'summary') as { ok: boolean; text: string[] };
    expect(summary.ok).toBe(true);
    expect(summary.text).toContain(WINDOWS_USER_INSTALL_NOTE);
    expect(summary.text).toContain(WINDOWS_MANAGED_INSTALL_POINTER);
    expect(summary.text.some((l) => l.includes('HKCU\\SOFTWARE\\Policies\\ClaudeCode'))).toBe(true);
    expect(summary.text.some((l) => l.includes('tier T5'))).toBe(true);
    // No decoy is planted on Windows.
    expect(m.server.calls.some((c) => c.includes('/decoys') || c.includes('local-profile'))).toBe(false);
    // The GitHub helper (7.3.1), the binary written with forward slashes for Git's sh, and its ownership manifest.
    const git = m.host.text(`${PROFILE}\\.gitconfig`)!;
    const exeSlashes = EXE.replace(/\\/g, '/');
    expect(git).toContain('[credential "https://github.com"]\n\thelper =\n');
    expect(git).toContain(`\thelper = "!'${exeSlashes}' git-credential"\n\tuseHttpPath = true\n`);
    expect(m.host.exists(`${STATE}\\git-credential.json`)).toBe(true);
    // The AWS profile (7.3.2) runs the helper by its forward-slash path; the kubeconfig user runs it by its Windows path.
    expect(m.host.text(`${PROFILE}\\.aws\\config`)).toContain(`[profile swayantra-team-aws]\ncredential_process = "${exeSlashes}" aws-credentials --source "team-aws"\n`);
    expect(m.host.text(`${PROFILE}\\.kube\\config`)).toContain('kube-credentials');
    expect(m.server.calls.filter((c) => c === 'GET /t/acme/broker/client-config').length).toBe(2);
    // No side-door restrictions on Windows (no documented Windows form), even with the tenant opt-in on.
    expect(m.host.exists(`${STATE}\\side-doors.json`)).toBe(false);
    // No daemon unit and no Run entry: the summary says the daemon starts on demand.
    expect(summary.text.some((l) => l.includes(WINDOWS_DAEMON_NOTE))).toBe(true);
  });

  it('--local: the hooks and a private config the Windows hook reads as local mode; no sign in, no key and no request', async () => {
    const m = machine();
    expect(await m.run(['--local', '--non-interactive'])).toBe(0);
    expect(m.server.calls).toEqual([]);
    expect([...m.credMan.items.keys()]).toEqual([]);
    expect(m.host.exists(`${STATE}\\keys`)).toBe(false);
    expect(JSON.parse(m.host.text(`${STATE}\\config.json`)!)).toEqual({ version: 1, mode: 'local', whenItCannotAsk: 'allow' });
    expect(m.host.win32.sddlOf(`${STATE}\\config.json`)).toBe(`O:${USER_SID}${privateDaclSddl(USER_SID, { dir: false })}`);
    const cfg = loadHookConfigWindows(m.host.platform, { overrides: null, readFile: (f) => m.host.doctorFs.readFile(f) });
    expect(cfg.ok ? null : cfg.local).toEqual({ path: `${STATE}\\config.json`, stateDir: STATE, whenItCannotAsk: 'allow' });
    const claude = JSON.parse(m.host.text(`${PROFILE}\\.claude\\settings.json`)!);
    expect(claude.hooks.PreToolUse[0].hooks[0]).toEqual({ type: 'command', command: HOOK, args: ['hook', 'claude-code', '--timeout', '600'], timeout: 600, onFailure: 'block' });
    const summary = m.events().find((e) => e.event === 'summary') as { ok: boolean; mode: string; text: string[] };
    expect([summary.ok, summary.mode]).toEqual([true, 'local']);
    expect(summary.text.some((l) => l.includes(`${STATE}\\local\\decisions.ndjson`))).toBe(true);
  });

  it('on Windows: the proxied GitHub, AWS and Kubernetes configuration names the proxy; no Docker helper is written', async () => {
    const PROXY = 'https://proxy.example.test';
    const targets = { hosts: [] as string[], repoOwner: null, awsProfile: null, awsRegion: null, kubeContexts: [] as string[], server: null, caPem: null, namespace: null };
    const [aws, kube] = clientFixture.sources;
    const m = machine({ clientConfig: { sources: [
      { name: 'team-git', provider: 'github-app', delivery: 'proxied', targets: { ...targets, hosts: ['github.com'], repoOwner: 'acme' }, proxyEndpoint: PROXY },
      { ...aws, delivery: 'proxied', proxyEndpoint: PROXY },
      { ...kube, delivery: 'proxied', proxyEndpoint: PROXY },
      { name: 'team-registry', provider: 'ghcr', delivery: 'proxied', targets: { ...targets, hosts: ['ghcr.io'] }, proxyEndpoint: PROXY },
    ] } });
    expect(await m.run(['--url', ORIGIN, '--non-interactive'])).toBe(0);
    const exeSlashes = EXE.replace(/\\/g, '/');
    // The GitHub helper block keeps the direct helper and adds the proxy origin's helper with the same forward-slash binary.
    const git = m.host.text(`${PROFILE}\\.gitconfig`)!;
    expect(git).toContain(`\thelper = "!'${exeSlashes}' git-credential"\n\tuseHttpPath = true\n`);
    expect(git).toContain(`[credential "${PROXY}"]\n\thelper =\n\thelper = "!'${exeSlashes}' git-credential --proxy ${PROXY}"\n`);
    expect(git).toContain(`[url "${PROXY}/github.com/acme/"]\n\tinsteadOf = https://github.com/acme/\n`);
    // AWS: the forward-slash credential_process with --proxy, and the proxy path for the source; no keys in the file.
    const awsConfig = m.host.text(`${PROFILE}\\.aws\\config`)!;
    expect(awsConfig).toContain(`credential_process = "${exeSlashes}" aws-credentials --source "team-aws" --proxy "${PROXY}"\nendpoint_url = ${PROXY}/aws/team-aws\n`);
    expect(awsConfig).not.toContain('aws_access_key_id');
    // Kubernetes: the cluster is the proxy path for the source and the exec plugin passes --proxy.
    const kubeConfig = m.host.text(`${PROFILE}\\.kube\\config`)!;
    expect(kubeConfig).toContain(`${PROXY}/kubernetes/team-kube`);
    expect(kubeConfig).toContain('--proxy');
    // The Docker helper is POSIX only: nothing is written on Windows.
    expect(m.host.exists(`${PROFILE}\\.docker\\config.json`)).toBe(false);
    expect(m.host.exists(`${STATE}\\docker-credential.json`)).toBe(false);
  });

  it('With Codex and Copilot CLI installed, writes their user hooks, features.hooks = true, the rules file and timeoutSec: 600, and prints the /hooks step', async () => {
    const m = machine({ w3b: true });
    expect(await m.run(['--url', ORIGIN, '--non-interactive'])).toBe(0);
    // All four runtimes are detected and registered.
    expect(m.server.calls.filter((c) => c === `POST ${T}/cli/agents`).length).toBe(4);
    const codex = JSON.parse(m.host.text(`${PROFILE}\\.codex\\hooks.json`)!);
    expect(codex.hooks.PreToolUse).toEqual([{ matcher: '', hooks: [{ type: 'command', command: `"${HOOK}" hook codex --timeout 600`, timeout: 600 }] }]);
    expect(m.host.text(`${PROFILE}\\.codex\\config.toml`)).toBe('[features]\nhooks = true\n');
    expect(m.host.text(`${PROFILE}\\.codex\\rules\\governagents.rules`)!.length).toBeGreaterThan(0);
    const copilot = JSON.parse(m.host.text(`${PROFILE}\\.copilot\\hooks\\governagents.json`)!);
    expect(copilot.hooks.PreToolUse).toEqual([{ type: 'command', powershell: windowsPowerShellHookLine(HOOK, ['hook', 'copilot-cli', '--timeout', '600']), timeoutSec: 600 }]);
    // The one-time /hooks trust step, in the plan and in the summary.
    const plan = m.events().find((e) => e.event === 'plan' && e.runtime === 'codex') as { userSteps: string[] };
    expect(plan.userSteps.some((s) => s.includes('/hooks'))).toBe(true);
    const summary = m.events().find((e) => e.event === 'summary') as { ok: boolean; text: string[] };
    expect(summary.ok).toBe(true);
    expect(summary.text.some((l) => l.includes('next:') && l.includes('/hooks'))).toBe(true);
    // The Windows ways around it for Codex and Copilot CLI.
    expect(summary.text.some((l) => l.startsWith('- ChatGPT (Codex):') && l.includes('COMSPEC'))).toBe(true);
    expect(summary.text.some((l) => l.startsWith('- Copilot CLI:') && l.includes('PowerShell'))).toBe(true);
    // Four agent keys, each with the private DACL.
    const keys = m.host.win32.list(`${STATE}\\keys`).filter((n) => n.endsWith('.pem'));
    expect(keys.length).toBe(4);
  });

  it('an administrator-only machine config that cannot be used for this account stops before writing anything', async () => {
    const m = machine();
    m.host.win32.mkdir('C:\\ProgramData\\GovernAgents', ADMIN_ONLY_DIR_SDDL);
    m.host.win32.writeFile('C:\\ProgramData\\GovernAgents\\config.json', '{}', ADMIN_FILE_SDDL);
    expect(await m.run(['--url', ORIGIN, '--non-interactive'], { readManagedConfig: windowsInitDeps(m.host.platform, { readFile: (f) => m.host.doctorFs.readFile(f) }).readManagedConfig! })).toBe(1);
    const stop = m.events().find((e) => e.event === 'stopped')!;
    expect(stop).toMatchObject({ step: 'preflight', wroteNothing: true });
    expect(String(stop.message)).toContain('C:\\ProgramData\\GovernAgents\\config.json');
    expect(String(stop.message)).toContain('sign-in task enrolls it at your next sign-in');
    expect(m.host.exists(`${PROFILE}\\.claude\\settings.json`)).toBe(false);
    expect(m.credMan.items.size).toBe(0);
  });

  it('On a Windows managed install, init binds the owner with this account\'s managed key and writes no user config', async () => {
    const m = machine();
    // The managed install, laid down by the installer running as SYSTEM on the same machine.
    const system = new FakeWin32(m.host.win32);
    system.sid = SID.SYSTEM;
    system.name = 'SYSTEM';
    system.mkdir('C:\\Program Files', `O:${SID.TRUSTED_INSTALLER}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;${SID.TRUSTED_INSTALLER})(A;OICI;0x1200a9;;;BU)`);
    system.mkdir('C:\\pkg', 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)');
    system.writeFile('C:\\pkg\\swayantra-hook.exe', 'MZ native launcher', 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)');
    system.writeFile('C:\\pkg\\governagents-windows-x64.exe', 'MZ managed', 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)');
    const enrolled: string[] = [];
    const enrollFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const u = new URL(String(input));
      const b = typeof init?.body === 'string' ? JSON.parse(init.body) as { osUser: string; runtimes: Array<{ runtime: string }> } : null;
      if (u.pathname !== '/t/acme/api/v1/fleet/enroll' || !b) return new Response('{}', { status: 503 });
      enrolled.push(b.osUser);
      return new Response(JSON.stringify({ machine: { id: '7a1e0000-0000-4000-8000-0000000000dd' }, agents: b.runtimes.map((r, i) => ({ runtime: r.runtime, id: `5000000${i}-0000-4000-8000-000000000001`, slug: `${r.runtime}-jane`, keyId: `6000000${i}-0000-4000-8000-000000000001`, created: true })), apiBase: ORIGIN }), { status: 201, headers: { 'content-type': 'application/json' } });
    }) as typeof fetch;
    const host: WindowsManagedHost = {
      win32: system, platform: windowsPlatform({ win32: system }),
      authenticateReleaseFile: () => null,
      api: { removeDirectory: (p) => system.removeDirectory(p), finalPath: (h) => system.finalPathOf(h), deleteAtReboot: (p) => system.deleteAtReboot(p), list: (d) => (system.exists(d) ? system.list(d) : null), takeOwnership: (p) => system.setOwner(p, SID.ADMINISTRATORS) },
      token: () => ({ elevated: true, system: true, administrators: true }),
      profiles: () => [{ sid: USER_SID, profilePath: PROFILE }],
      lookupSid: () => ({ name: 'Jane Doe', domain: 'WINBOX' }),
      scm: new FakeScm(), tasks: { register: () => ({ ok: true }), remove: () => ({ ok: true, removed: false }), query: () => null },
      registry: new FakeRegistry(),
    };
    const installed = await runWindowsManagedInstall(host, { fetch: enrollFetch, sourceBinary: 'C:\\pkg\\governagents-windows-x64.exe', hostname: 'winbox', arch: 'x64', now: () => new Date('2026-10-20T09:00:00Z'), readFile: () => mintSwyToken('fleet') }, { url: ORIGIN, tenant: 'acme', fleetToken: null, fleetTokenFile: 'C:\\pkg\\fleet-token', runtimes: null, gitEmail: false, proxy: null, caFile: null, offlineMode: null, offlineStale: null, enrollNew: false });
    expect(installed).toMatchObject({ ok: true });
    expect(enrolled).toEqual(['WINBOX\\Jane Doe']);
    // init, as Jane: the managed file is read as the hook reads it, and the claim is signed with Jane's managed key.
    const claims: Array<{ path: string; body: Record<string, unknown> }> = [];
    const serverFetch = m.server.fetch;
    const fetchWithClaim = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const u = new URL(String(input));
      if (/^\/t\/acme\/api\/v1\/cli\/machines\/[^/]+\/claim$/.test(u.pathname)) {
        claims.push({ path: u.pathname, body: JSON.parse(String(init?.body)) as Record<string, unknown> });
        return new Response(JSON.stringify({ agents: [{ id: '50000000-0000-4000-8000-000000000001', slug: 'claude-code-jane', runtime: 'claude-code' }], bound: ['50000000-0000-4000-8000-000000000001'], machineUser: 'WINBOX\\Jane Doe', machine: { hostname: 'winbox' } }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return serverFetch(input, init);
    }) as typeof fetch;
    const code = await m.run(['--non-interactive'], { fetch: fetchWithClaim, readManagedConfig: windowsInitDeps(m.host.platform, { readFile: (f) => m.host.doctorFs.readFile(f) }).readManagedConfig! });
    expect(code).toBe(0);
    expect(claims).toHaveLength(1);
    expect(claims[0]!.path).toBe('/t/acme/api/v1/cli/machines/7a1e0000-0000-4000-8000-0000000000dd/claim');
    const summary = m.events().find((e) => e.event === 'summary') as { summary: { mode: string; configPath: string } };
    expect(summary.summary).toMatchObject({ mode: 'managed', configPath: 'C:\\ProgramData\\GovernAgents\\config.json' });
    // No user config, no user hooks, no agent registered as a user install.
    expect(m.host.exists(`${STATE}\\config.json`)).toBe(false);
    expect(m.host.exists(`${PROFILE}\\.claude\\settings.json`)).toBe(false);
    expect(m.server.calls.some((c) => c.endsWith('/cli/agents'))).toBe(false);
  });

  it('With no machine-wide Codex location, init on a Windows managed install writes this account\'s Codex user hooks', async () => {
    const m = machine();
    // The managed install, laid down by the installer running as SYSTEM on the same machine.
    const system = new FakeWin32(m.host.win32);
    system.sid = SID.SYSTEM;
    system.name = 'SYSTEM';
    system.mkdir('C:\\Program Files', `O:${SID.TRUSTED_INSTALLER}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;${SID.TRUSTED_INSTALLER})(A;OICI;0x1200a9;;;BU)`);
    system.mkdir('C:\\pkg', 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)');
    system.writeFile('C:\\pkg\\swayantra-hook.exe', 'MZ native launcher', 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)');
    system.writeFile('C:\\pkg\\governagents-windows-x64.exe', 'MZ managed', 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)');
    const enrolled: string[] = [];
    const enrollFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const u = new URL(String(input));
      const b = typeof init?.body === 'string' ? JSON.parse(init.body) as { osUser: string; runtimes: Array<{ runtime: string }> } : null;
      if (u.pathname !== '/t/acme/api/v1/fleet/enroll' || !b) return new Response('{}', { status: 503 });
      enrolled.push(b.osUser);
      return new Response(JSON.stringify({ machine: { id: '7a1e0000-0000-4000-8000-0000000000dd' }, agents: b.runtimes.map((r, i) => ({ runtime: r.runtime, id: `5000000${i}-0000-4000-8000-000000000001`, slug: `${r.runtime}-jane`, keyId: `6000000${i}-0000-4000-8000-000000000001`, created: true })), apiBase: ORIGIN }), { status: 201, headers: { 'content-type': 'application/json' } });
    }) as typeof fetch;
    const host: WindowsManagedHost = {
      win32: system, platform: windowsPlatform({ win32: system }),
      authenticateReleaseFile: () => null,
      api: { removeDirectory: (p) => system.removeDirectory(p), finalPath: (h) => system.finalPathOf(h), deleteAtReboot: (p) => system.deleteAtReboot(p), list: (d) => (system.exists(d) ? system.list(d) : null), takeOwnership: (p) => system.setOwner(p, SID.ADMINISTRATORS) },
      token: () => ({ elevated: true, system: true, administrators: true }),
      profiles: () => [{ sid: USER_SID, profilePath: PROFILE }],
      lookupSid: () => ({ name: 'Jane Doe', domain: 'WINBOX' }),
      scm: new FakeScm(), tasks: { register: () => ({ ok: true }), remove: () => ({ ok: true, removed: false }), query: () => null },
      registry: new FakeRegistry(),
    };
    const installed = await runWindowsManagedInstall(host, { fetch: enrollFetch, sourceBinary: 'C:\\pkg\\governagents-windows-x64.exe', hostname: 'winbox', arch: 'x64', now: () => new Date('2026-10-20T09:00:00Z'), readFile: () => mintSwyToken('fleet') }, { url: ORIGIN, tenant: 'acme', fleetToken: null, fleetTokenFile: 'C:\\pkg\\fleet-token', runtimes: null, gitEmail: false, proxy: null, caFile: null, offlineMode: null, offlineStale: null, enrollNew: false });
    expect(installed).toMatchObject({ ok: true });
    expect(enrolled).toEqual(['WINBOX\\Jane Doe']);
    // init, as Jane: the managed file is read as the hook reads it, and the claim is signed with Jane's managed key.
    const claims: Array<{ path: string; body: Record<string, unknown> }> = [];
    const serverFetch = m.server.fetch;
    const fetchWithClaim = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const u = new URL(String(input));
      if (/^\/t\/acme\/api\/v1\/cli\/machines\/[^/]+\/claim$/.test(u.pathname)) {
        claims.push({ path: u.pathname, body: JSON.parse(String(init?.body)) as Record<string, unknown> });
        return new Response(JSON.stringify({ agents: [{ id: '50000000-0000-4000-8000-000000000001', slug: 'claude-code-jane', runtime: 'claude-code' }, { id: '50000002-0000-4000-8000-000000000001', slug: 'codex-jane', runtime: 'codex' }], bound: ['50000000-0000-4000-8000-000000000001', '50000002-0000-4000-8000-000000000001'], machineUser: 'WINBOX\\Jane Doe', machine: { hostname: 'winbox' } }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return serverFetch(input, init);
    }) as typeof fetch;
    const base = windowsInitDeps(m.host.platform, { readFile: (f) => m.host.doctorFs.readFile(f) });
    const code = await m.run(['--non-interactive'], { fetch: fetchWithClaim, readManagedConfig: base.readManagedConfig!, windows: { ...base.windows!, codexMachineWide: () => false } });
    expect(code).toBe(0);
    expect(claims).toHaveLength(1);
    expect(claims[0]!.path).toBe('/t/acme/api/v1/cli/machines/7a1e0000-0000-4000-8000-0000000000dd/claim');
    const summary = m.events().find((e) => e.event === 'summary') as { summary: { mode: string; configPath: string } };
    expect(summary.summary).toMatchObject({ mode: 'managed', configPath: 'C:\\ProgramData\\GovernAgents\\config.json' });
    // The Codex user hooks, features.hooks = true and the rules file, in this account's profile; nothing else.
    const codex = JSON.parse(m.host.text(`${PROFILE}\\.codex\\hooks.json`)!);
    expect(codex.hooks.PreToolUse[0].hooks[0].command).toBe(`"${HOOK}" hook codex --timeout 600`);
    expect(m.host.text(`${PROFILE}\\.codex\\config.toml`)).toBe('[features]\nhooks = true\n');
    expect(m.host.text(`${PROFILE}\\.codex\\rules\\governagents.rules`)!.length).toBeGreaterThan(0);
    expect(m.host.exists(`${STATE}\\config.json`)).toBe(false);
    expect(m.host.exists(`${PROFILE}\\.claude\\settings.json`)).toBe(false);
    expect(m.server.calls.some((c) => c.endsWith('/cli/agents'))).toBe(false);
    const s = m.events().find((e) => e.event === 'summary') as { summary: { notes: string[]; codexUserHooks?: boolean }; text: string[] };
    expect(s.summary.codexUserHooks).toBe(true);
    expect(s.summary.notes.some((n) => n.startsWith('ChatGPT (Codex): user install (T5); hooks are written by governagents init'))).toBe(true);
    expect(s.summary.notes.some((n) => n.startsWith('ChatGPT (Codex):') && n.includes('/hooks'))).toBe(true);
    expect(s.text.some((l) => l.includes('the user hooks of ChatGPT (Codex) are, above'))).toBe(true);
  });

  it('a machine config in a user-created ProgramData folder is ignored, as the hook ignores it: init goes on', async () => {
    const m = machine();
    m.host.win32.mkdir('C:\\ProgramData\\GovernAgents', `O:${USER_SID}D:AI(A;OICIID;FA;;;${USER_SID})`);
    m.host.win32.writeFile('C:\\ProgramData\\GovernAgents\\config.json', '{}', `O:${USER_SID}D:AI(A;ID;FA;;;${USER_SID})`);
    expect(await m.run(['--url', ORIGIN, '--non-interactive'])).toBe(0);
    expect(m.host.exists(`${PROFILE}\\.claude\\settings.json`)).toBe(true);
    // The broker's helpers are planned and written on Windows too.
    expect(m.events().some((e) => e.event === 'plan' && String((e as { what?: unknown }).what ?? '').includes('GitHub helper'))).toBe(true);
    expect(m.host.exists(`${PROFILE}\\.gitconfig`)).toBe(true);
  });
});
