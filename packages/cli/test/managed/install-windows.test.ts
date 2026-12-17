/**
 * `governagents install --managed` and `uninstall --managed` on Windows, on macOS and Linux against a
 * fake Windows machine (`../helpers/fake-windows-managed.ts`: the fake `Win32` tree as SYSTEM, the profile list,
 * the service control manager and the task scheduler) and a stub control plane:
 *
 *   - the install refuses without elevation, and as an elevated process that is neither SYSTEM nor an administrator;
 *   - the binary, config, key and token paths come from the known folders, never the environment;
 *   - every DACL is exactly as listed, and passes or fails `isAdminOnly` as intended;
 *   - a user-created `<ProgramData>\GovernAgents` is renamed aside, replaced with a fresh folder and reported, its contents
 *     kept; a junction there to a decoy folder is removed as a link, the decoy's contents and DACL untouched;
 *   - the config is 1.4's managed format keyed by SID, which the Windows hook loads as each account; a key file is
 *     readable but not writable by its account, and not readable by any other user or group;
 *   - the fleet token never appears in argv, stdout, stderr or a log;
 *   - accounts by SID class (local, Active Directory and Entra ID enrolled; the service and system SIDs skipped), with
 *     exactly 5.7.1's fields in each `POST /fleet/enroll` body and no SID, in the first run and in `--enroll-new`;
 *   - a second run with no new account sends nothing; a new profile gets exactly one call;
 *   - the service is registered with the quoted machine-wide image, the sign-in task runs as SYSTEM;
 *   - `--daemon-user`, `--sandbox`, `--exec-wrapper` and `--user` refuse on Windows;
 *   - an upgrade renames a running binary aside and schedules it for the restart;
 *   - `uninstall --managed` removes everything it wrote, keeps the
 *     quarantine and renamed-aside folders, and refuses a standard user.
 *
 * The Windows job's elevated run (a real junction, a test-signed build, a standard local user's writes refused) and the
 * clean VMs (Group Policy, Intune) are live.
 */
import { describe, expect, it } from 'bun:test';
import { publicKeyFromPem } from '../../src/agent/keys';
import { installMain, type InstallDeps } from '../../src/commands/install';
import { uninstallMain } from '../../src/commands/uninstall';
import { hookConfig } from '../../src/doctor/checks/hook-config';
import { loadHookConfigWindows, parseHookConfig } from '../../src/hook/config';
import { ENROLL_TASK_NAME, accountKeySddl, BINARY_DIR_SDDL, BINARY_FILE_SDDL, enrollableSid, KEYS_DIR_SDDL, osUserName, PUBLIC_FILE_SDDL, SECRET_FILE_SDDL, sidClass, STATE_DIR_SDDL } from '../../src/managed/windows-layout';
import { parseEnrollStatus, runWindowsManagedInstall, WINDOWS_INSTALL_CLOSING_NOTES, type WindowsInstallSummary } from '../../src/managed/windows-install';
import { runWindowsManagedUninstall, type WindowsUninstallSummary } from '../../src/managed/windows-uninstall';
import { sameDacl, dosPath } from '../../src/managed/windows-elevated';
import { DAEMON_SERVICE_NAME, SERVICE_USER_OWN_PROCESS } from '../../src/platform/service-windows';
import { adminOnlyProblem, parseSddl, SID } from '../../src/platform/windows-acl';
import { windowsPlatform } from '../../src/platform/windows';
import { AD_SID, BINARY, ENTRA_SID, fakeManagedMachine, LATER_SID, LOCAL_SID, PD, PF, SERVICE_SIDS, SOURCE_EXE, STATE, TOKEN_FILE, type FakeManagedMachine } from '../helpers/fake-windows-managed';

const ORIGIN = 'https://app.example.test';
const MACHINE_ID = '7a1e0000-0000-4000-8000-0000000000cc';
const RUNTIME_INDEX: Record<string, number> = { 'claude-code': 0, cursor: 1, codex: 2, 'copilot-cli': 3 };
const BASE = ['--managed', '--url', ORIGIN, '--tenant', 'acme', '--fleet-token-file', TOKEN_FILE];

interface Call { path: string; headers: Record<string, string>; body: any }

function stubServer() {
  const calls: Call[] = [];
  const users: string[] = [];
  let refuse: { status: number; body: unknown } | null = null;
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    const body = typeof init?.body === 'string' ? JSON.parse(init.body) : null;
    calls.push({ path: url.pathname, headers: (init?.headers ?? {}) as Record<string, string>, body });
    if (url.pathname === '/t/acme/api/v1/fleet/enroll') {
      if (refuse) return json(refuse.status, refuse.body);
      if (!users.includes(body.osUser)) users.push(body.osUser);
      const u = users.indexOf(body.osUser);
      return json(201, {
        machine: { id: MACHINE_ID, hostname: 'winbox', installMode: 'managed', created: true },
        agents: body.runtimes.map((r: { runtime: string }) => { const i = RUNTIME_INDEX[r.runtime]; return { runtime: r.runtime, id: `5000000${u}-0000-4000-8000-00000000000${i}`, slug: `${r.runtime}-${u}`, keyId: `6000000${u}-0000-4000-8000-00000000000${i}`, created: true }; }),
        apiBase: ORIGIN,
        fleetToken: { id: 'ft-1', usesLeft: 9 },
      });
    }
    if (url.pathname === '/t/acme/agent/bundle') return json(503, { error: 'no-bundle-key' });
    return json(404, {});
  }) as typeof fetch;
  return { calls, fetch: fetchImpl, enrolls: () => calls.filter((c) => c.path === '/t/acme/api/v1/fleet/enroll'), refuse: (status: number, body: unknown) => { refuse = { status, body }; } };
}

interface Run { code: number | 'usage'; out: string[]; err: string[] }

function setup(o: { accounts?: boolean } = {}) {
  const m = fakeManagedMachine(o);
  const server = stubServer();
  const deps = (over: Partial<InstallDeps> = {}): { d: Partial<InstallDeps>; out: string[]; err: string[] } => {
    const out: string[] = [];
    const err: string[] = [];
    return {
      out, err,
      d: {
        out: (l) => out.push(l), err: (l) => err.push(l), platform: 'win32', euid: null,
        windowsHost: async () => m.host,
        readFile: (f) => { const t = m.w.text(f); if (t === null) throw Object.assign(new Error(`ENOENT: ${f}`), { code: 'ENOENT' }); return t; },
        fetch: server.fetch, sourceBinary: SOURCE_EXE, hostname: 'winbox', arch: 'x64', now: () => new Date('2026-10-20T10:00:00.000Z'),
        ...over,
      },
    };
  };
  const install = async (args: string[] = [...BASE, '--json'], over: Partial<InstallDeps> = {}): Promise<Run & { summary: WindowsInstallSummary }> => {
    const x = deps(over);
    const code = await installMain(args, x.d);
    let summary = {} as WindowsInstallSummary;
    try { summary = JSON.parse(x.out.at(-1) ?? '{}') as WindowsInstallSummary; } catch { /* text output */ }
    return { code, out: x.out, err: x.err, summary };
  };
  const uninstall = async (): Promise<Run & { summary: WindowsUninstallSummary }> => {
    const out: string[] = [];
    const err: string[] = [];
    const code = await uninstallMain(['--managed', '--json'], { out: (l) => out.push(l), err: (l) => err.push(l), platform: 'win32', windowsManagedHost: async () => m.host });
    let summary = {} as WindowsUninstallSummary;
    try { summary = JSON.parse(out.at(-1) ?? '{}') as WindowsUninstallSummary; } catch { /* refused */ }
    return { code, out, err, summary };
  };
  return { m, server, install, uninstall };
}

const config = (m: FakeManagedMachine) => JSON.parse(m.w.text(`${STATE}\\config.json`)!) as { agents: Record<string, { agentId: string; keyPath: string; runtimeAgents: Record<string, { agentId: string; keyPath: string }> }>; machineId: string; tenant: string; url: string; pinnedHost: string };
const keyOf = (sid: string, runtime: string) => `${STATE}\\keys\\${sid}\\${runtime}.key`;

describe('install --managed on Windows: refusals', () => {
  it('refuses without elevation, and as an elevated process that is neither SYSTEM nor an administrator; writes nothing', async () => {
    const { m, server, install } = setup();
    m.token.elevated = false;
    let r = await install();
    expect(r.code).toBe(1);
    expect(r.err.at(-1)).toContain('must run elevated');
    m.token.elevated = true;
    m.token.system = false;
    m.token.administrators = false;
    r = await install();
    expect(r.code).toBe(1);
    expect(r.err.at(-1)).toContain('SYSTEM or as a member of BUILTIN\\Administrators');
    expect(m.w.exists(STATE)).toBe(false);
    expect(m.w.exists(`${PF}\\GovernAgents`)).toBe(false);
    expect(server.calls).toHaveLength(0);
  });

  it('--daemon-user, --sandbox, --exec-wrapper and --user refuse on Windows with the reason; --enroll-new refuses on POSIX', async () => {
    const { m, install } = setup();
    const r1 = await install([...BASE, '--daemon-user', 'svc']);
    expect(r1.err.at(-1)).toContain('--daemon-user is not supported on Windows');
    const r2 = await install([...BASE, '--sandbox', '--egress-host', 'acme.egress.example.test']);
    expect(r2.err.at(-1)).toContain('not offered on Windows');
    expect(r2.err.at(-1)).toContain('are not offered on Windows');
    const r3 = await install([...BASE, '--exec-wrapper']);
    expect(r3.code).toBe(1);
    expect(r3.err.at(-1)).toContain('not offered on Windows');
    const r4 = await install([...BASE, '--user', 'jane']);
    expect(r4.err.at(-1)).toContain('every account with a user profile is enrolled');
    expect(m.w.exists(STATE)).toBe(false);
    const posix = await install(['--managed', '--enroll-new'], { platform: 'linux' });
    expect(posix.err.at(-1)).toContain('--enroll-new is the Windows sign-in task');
  });

  it('a platform layer that does not load is said, and nothing is written', async () => {
    const { install } = setup();
    const r = await install(BASE, { windowsHost: () => Promise.reject(new Error('governagents hook: bun:ffi did not load')) });
    expect(r.code).toBe(1);
    expect(r.err.at(-1)).toContain('the Windows platform layer did not load (bun:ffi did not load)');
  });
});

describe('install --managed on Windows: a managed machine', () => {
  it('lays down the binary, the machine config, the keys and the token from the known folders, never the environment', async () => {
    const { m, install } = setup();
    // A different drive for both known folders, and an environment pointing elsewhere: only the known folders count.
    m.w.mkdir('D:\\', 'O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)');
    m.w.mkdir('D:\\Apps', 'O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)');
    m.w.mkdir('D:\\Data', 'O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;CI;DCLCRPCR;;;BU)');
    m.w.folders.ProgramFiles = 'D:\\Apps';
    m.w.folders.ProgramData = 'D:\\Data';
    const saved = { pf: process.env.ProgramFiles, pd: process.env.ProgramData };
    process.env.ProgramFiles = 'C:\\Evil Files';
    process.env.ProgramData = 'C:\\EvilData';
    try {
      const r = await install();
      expect(r.code).toBe(0);
      expect(r.summary.binary.path).toBe('D:\\Apps\\GovernAgents\\governagents.exe');
      expect(r.summary.config.path).toBe('D:\\Data\\GovernAgents\\config.json');
    } finally {
      process.env.ProgramFiles = saved.pf;
      process.env.ProgramData = saved.pd;
    }
    expect(m.w.text('D:\\Apps\\GovernAgents\\governagents.exe')).toBe('MZ swayantra v1');
    expect(m.w.exists('D:\\Data\\GovernAgents\\fleet-token')).toBe(true);
    expect(m.w.exists(`D:\\Data\\GovernAgents\\keys\\${LOCAL_SID}\\claude-code.key`)).toBe(true);
    expect(m.w.calls.some((c) => c.op === 'knownFolder' && c.path === 'ProgramFiles')).toBe(true);
    expect(m.w.calls.some((c) => c.op === 'knownFolder' && c.path === 'ProgramData')).toBe(true);
    expect(m.w.calls.filter((c) => c.path && /evil/i.test(c.path))).toEqual([]);
  });

  it('every DACL is exactly as listed, and passes or fails isAdminOnly as intended', async () => {
    const { m, install } = setup();
    expect((await install()).code).toBe(0);
    const exact: Array<[string, string]> = [
      [`${PF}\\GovernAgents`, BINARY_DIR_SDDL], [BINARY, BINARY_FILE_SDDL], [STATE, STATE_DIR_SDDL], [`${STATE}\\config.json`, PUBLIC_FILE_SDDL],
      [`${STATE}\\fleet-token`, SECRET_FILE_SDDL], [`${STATE}\\machine-id`, SECRET_FILE_SDDL], [`${STATE}\\keys`, KEYS_DIR_SDDL], [`${STATE}\\enroll-status.json`, PUBLIC_FILE_SDDL],
      [keyOf(LOCAL_SID, 'claude-code'), accountKeySddl(LOCAL_SID)], [keyOf(ENTRA_SID, 'copilot-cli'), accountKeySddl(ENTRA_SID)],
    ];
    for (const [p, sddl] of exact) {
      expect(sameDacl(m.w.sddlOf(p)!, sddl)).toBe(true);
      expect(parseSddl(m.w.sddlOf(p)!)!.owner).toBe(SID.ADMINISTRATORS);
      expect(adminOnlyProblem(parseSddl(m.w.sddlOf(p)!), p, { requireProtected: true })).toBeNull();
    }
    // The binary folder: full control for SYSTEM, Administrators and TrustedInstaller, read and execute for Users, nothing else.
    expect(parseSddl(m.w.sddlOf(`${PF}\\GovernAgents`)!)!.dacl!.aces.map((a) => [a.sid, a.mask.toString(16)])).toEqual([[SID.SYSTEM, '1f01ff'], [SID.ADMINISTRATORS, '1f01ff'], [SID.TRUSTED_INSTALLER, '1f01ff'], [SID.USERS, '1200a9']]);
    // The own rule over them: the config and the binary are trusted.
    const p = windowsPlatform({ win32: m.as(LOCAL_SID, 'jane') });
    expect(p.isAdminOnly(`${STATE}\\config.json`)).toEqual({ ok: true });
    expect(p.isAdminOnly(BINARY)).toEqual({ ok: true });
    // A write right for Users on the folder makes it untrusted, as the hook would see it.
    m.w.mkdir(`${PD}\\Other`, 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)');
    m.w.writeFile(`${PD}\\Other\\config.json`, '{}', PUBLIC_FILE_SDDL);
    expect(p.isAdminOnly(`${PD}\\Other\\config.json`).ok).toBe(false);
  });

  it('a key file is readable but not writable by its account, and not readable by any other user or group', async () => {
    const { m, install } = setup();
    expect((await install()).code).toBe(0);
    for (const sid of [LOCAL_SID, AD_SID, ENTRA_SID]) {
      for (const runtime of ['claude-code', 'cursor', 'codex', 'copilot-cli']) {
        const sd = parseSddl(m.w.sddlOf(keyOf(sid, runtime))!)!;
        expect(sd.dacl!.protected).toBe(true);
        const grants = sd.dacl!.aces.map((a) => [a.sid, a.mask]);
        expect(grants).toEqual([[SID.SYSTEM, 0x1f01ff], [SID.ADMINISTRATORS, 0x1f01ff], [sid, 0x120089]]);
        // FILE_GENERIC_READ only: no write-type right for the account.
        expect(adminOnlyProblem(sd, 'key')).toBeNull();
        expect(publicKeyFromPem(m.w.text(keyOf(sid, runtime))!)).toBeTruthy();
      }
    }
    // The fleet token and the machine id: SYSTEM and Administrators only.
    for (const f of ['fleet-token', 'machine-id']) expect(parseSddl(m.w.sddlOf(`${STATE}\\${f}`)!)!.dacl!.aces.map((a) => a.sid)).toEqual([SID.SYSTEM, SID.ADMINISTRATORS]);
  });

  it('the config is 1.4\'s managed format keyed by SID, and the Windows hook loads it as each account, with its own key', async () => {
    const { m, install } = setup();
    const r = await install();
    expect(r.summary).toMatchObject({ ok: true, exitCode: 0, machineId: MACHINE_ID, binary: { status: 'installed' }, config: { status: 'written' } });
    const doc = config(m);
    expect(Object.keys(doc.agents).sort()).toEqual([AD_SID, ENTRA_SID, LOCAL_SID].sort());
    expect(doc).toMatchObject({ tenant: 'acme', url: ORIGIN, pinnedHost: 'app.example.test', machineId: MACHINE_ID });
    expect(doc.agents[LOCAL_SID]!.runtimeAgents['cursor']!.keyPath).toBe(keyOf(LOCAL_SID, 'cursor'));
    for (const [sid, name] of [[LOCAL_SID, 'jane'], [AD_SID, 'raj'], [ENTRA_SID, 'sam']] as const) {
      const as = windowsPlatform({ win32: m.as(sid, name) });
      const loaded = loadHookConfigWindows(as, { overrides: null, readFile: (f) => m.w.text(f)! });
      expect(loaded.ok).toBe(true);
      if (!loaded.ok) continue;
      expect(loaded.config.source).toBe('managed');
      expect(loaded.config.agentId).toBe(doc.agents[sid]!.agentId);
      expect(loaded.config.keyPath).toBe(keyOf(sid, 'claude-code'));
      expect(parseHookConfig(m.w.text(`${STATE}\\config.json`)!, { source: 'managed', account: { name, uid: -1, home: `C:\\Users\\${name}`, sid: LATER_SID }, path: 'x' }).ok).toBe(false);
    }
    expect(r.summary.notes).toEqual(expect.arrayContaining([...WINDOWS_INSTALL_CLOSING_NOTES]));
  });

  it('the fleet token never appears in argv, stdout, stderr, a log or any file but its own', async () => {
    const { m, server, install } = setup();
    for (const json of [true, false]) {
      const args = json ? [...BASE, '--json'] : BASE;
      const r = await install(args);
      expect(r.code).toBe(0);
      expect(args.join(' ')).not.toContain(m.fleetToken);
      expect([...r.out, ...r.err].join('\n')).not.toContain(m.fleetToken);
    }
    // Only in the Authorization header of POST /fleet/enroll, and in the token file.
    expect(server.enrolls().every((c) => c.headers.authorization === `Bearer ${m.fleetToken}`)).toBe(true);
    expect(server.calls.filter((c) => c.path !== '/t/acme/api/v1/fleet/enroll').every((c) => !JSON.stringify(c.headers).includes(m.fleetToken))).toBe(true);
    const files = m.w.keysUnder(STATE).filter((k) => !k.endsWith('\\fleet-token') && m.w.node(k)?.kind === 'file');
    for (const f of files) expect(m.w.text(f)).not.toContain(m.fleetToken);
    expect(m.w.text(`${STATE}\\fleet-token`)!.trim()).toBe(m.fleetToken);
    expect([...m.tasks.calls.flat(), ...m.tasks.tasks.values(), m.scm.config(DAEMON_SERVICE_NAME)!.binaryPath].join('\n')).not.toContain(m.fleetToken);
  });

  it('accounts by SID class: local, Active Directory and Entra ID users enrolled; service and system profiles skipped', async () => {
    const { server, install } = setup();
    const r = await install();
    expect(r.summary.skippedProfiles).toBe(SERVICE_SIDS.length);
    expect(server.enrolls().map((c) => c.body.osUser)).toEqual(['WINBOX\\jane', 'CORP\\raj', 'AzureAD\\sam']);
    expect(r.summary.accounts.map((a) => [a.osUser, a.status])).toEqual([['WINBOX\\jane', 'enrolled'], ['CORP\\raj', 'enrolled'], ['AzureAD\\sam', 'enrolled']]);
    for (const sid of SERVICE_SIDS) expect(enrollableSid(sid)).toBe(false);
    expect([sidClass(LOCAL_SID), sidClass(AD_SID), sidClass(ENTRA_SID), sidClass('S-1-5-21-1-2-3-500.bak')]).toEqual(['local-or-ad', 'local-or-ad', 'entra', 'other']);
    expect(osUserName({ name: 'jane', domain: 'WINBOX' })).toBe('WINBOX\\jane');
    expect(osUserName({ name: 'x'.repeat(70), domain: 'D' })).toBeNull();
  });

  it('each POST /fleet/enroll body holds exactly 5.7.1\'s fields and no SID, in the first run and in --enroll-new', async () => {
    const { m, server, install } = setup();
    expect((await install()).code).toBe(0);
    m.addProfile(LATER_SID, 'lee', 'WINBOX', { gitEmail: 'lee@example.test' });
    expect((await install(['--managed', '--enroll-new', '--json'])).code).toBe(0);
    const bodies = server.enrolls().map((c) => c.body);
    expect(bodies).toHaveLength(4);
    for (const b of bodies) {
      expect(Object.keys(b).sort()).toEqual(b.gitEmail ? ['gitEmail', 'machine', 'osUser', 'runtimes'] : ['machine', 'osUser', 'runtimes']);
      expect(Object.keys(b.machine).sort()).toEqual(['arch', 'hostname', 'machineKeyHash', 'os']);
      expect(b.machine).toMatchObject({ os: 'win32', arch: 'x64', hostname: 'winbox' });
      expect(b.runtimes.map((x: Record<string, unknown>) => Object.keys(x).sort().join(','))).toEqual(['publicKey,runtime', 'publicKey,runtime', 'publicKey,runtime', 'publicKey,runtime']);
      const text = JSON.stringify(b);
      for (const sid of [LOCAL_SID, AD_SID, ENTRA_SID, LATER_SID]) expect(text).not.toContain(sid);
      expect(text).not.toMatch(/S-1-(5|12)-/);
    }
    expect(bodies[0]!.gitEmail).toBe('jane@example.test');
    expect(bodies[1]!.gitEmail).toBeUndefined();
    expect(bodies[3]).toMatchObject({ osUser: 'WINBOX\\lee', gitEmail: 'lee@example.test' });
  });

  it('a second run with no new account calls POST /fleet/enroll zero times; a new profile gets exactly one call', async () => {
    const { m, server, install } = setup();
    expect((await install()).code).toBe(0);
    expect(server.enrolls()).toHaveLength(3);
    const again = await install();
    expect(again.code).toBe(0);
    expect(server.enrolls()).toHaveLength(3);
    expect(again.summary.accounts.every((a) => a.status === 'already-enrolled')).toBe(true);
    expect(again.summary.config.status).toBe('unchanged');
    // The sign-in task's run with nothing new: no call, nothing rewritten.
    const quiet = await install(['--managed', '--enroll-new', '--json']);
    expect(quiet.code).toBe(0);
    expect(server.enrolls()).toHaveLength(3);
    // A new account signs in: one call, from the task's run, with the stored token.
    m.addProfile(LATER_SID, 'lee', 'WINBOX');
    const later = await install(['--managed', '--enroll-new', '--json']);
    expect(later.code).toBe(0);
    expect(server.enrolls()).toHaveLength(4);
    expect(server.enrolls()[3]!.headers.authorization).toBe(`Bearer ${m.fleetToken}`);
    expect(later.summary.accounts.map((a) => a.osUser)).toEqual(['WINBOX\\lee']);
    expect(Object.keys(config(m).agents)).toContain(LATER_SID);
    expect(parseEnrollStatus(m.w.text(`${STATE}\\enroll-status.json`))!.accounts[LATER_SID]).toMatchObject({ status: 'enrolled' });
    // And a normal run after it sends nothing for lee either.
    await install();
    expect(server.enrolls()).toHaveLength(4);
    // The sign-in task's run touches neither the binary nor the service nor the task.
    expect(later.summary.binary.status).toBe('not-touched');
    expect(later.summary.service.status).toBe('not-touched');
  });

  it('a revoked or expired token: the sign-in task enrolls nothing, records why, and doctor on that account says it', async () => {
    const { m, server, install } = setup();
    expect((await install()).code).toBe(0);
    m.addProfile(LATER_SID, 'lee', 'WINBOX');
    server.refuse(401, { error: 'fleet-token-expired', detail: 'The fleet token has expired.' });
    const r = await install(['--managed', '--enroll-new', '--json']);
    expect(r.code).toBe(1);
    const st = parseEnrollStatus(m.w.text(`${STATE}\\enroll-status.json`))!;
    expect(st.accounts[LATER_SID]).toMatchObject({ status: 'failed' });
    expect(st.accounts[LATER_SID]!.detail).toContain('the fleet token was refused');
    expect(Object.keys(config(m).agents)).not.toContain(LATER_SID);
    // doctor as lee: the hook denies (no entry), and the finding says what the task's last run said.
    const lee = windowsPlatform({ win32: m.as(LATER_SID, 'lee') });
    const path = await import('node:path');
    const ctx = {
      platform: { os: 'win32' }, windows: lee, path: path.win32, paths: { home: 'C:\\Users\\lee' }, writerRuntimes: [],
      fs: { readFile: (f: string) => { const t = m.w.text(f); if (t === null) throw new Error('ENOENT'); return t; } },
      hookConfig: () => ({ result: loadHookConfigWindows(lee, { overrides: null, readFile: (f) => m.w.text(f)! }), managedPath: `${STATE}\\config.json`, userPath: 'C:\\Users\\lee\\.governagents\\config.json', account: { name: 'lee', uid: -1, home: 'C:\\Users\\lee', sid: LATER_SID }, machineTrust: lee.isAdminOnly(`${STATE}\\config.json`) }),
    } as never;
    const findings = await hookConfig.run(ctx);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ status: 'fail' });
    expect(findings[0]!.message).toContain('sign-in task');
    expect(findings[0]!.message).toContain('the fleet token was refused');
  });

  it('the service is registered with the quoted machine-wide image, and the sign-in task runs as SYSTEM at any sign-in', async () => {
    const { m, install } = setup();
    const r = await install();
    expect(r.summary.service).toMatchObject({ status: 'registered', commandLine: `"${BINARY}" daemon --service` });
    const svc = m.scm.services.get(DAEMON_SERVICE_NAME)!;
    expect(svc.config).toMatchObject({ type: SERVICE_USER_OWN_PROCESS, binaryPath: `"${BINARY}" daemon --service` });
    expect(svc.onNonCrash).toBe(true);
    expect(r.summary.signInTask).toEqual({ name: ENROLL_TASK_NAME, status: 'registered' });
    const xml = m.tasks.query(ENROLL_TASK_NAME)!;
    expect(xml).toContain('<UserId>S-1-5-18</UserId>');
    expect(xml).toContain('<RunLevel>HighestAvailable</RunLevel>');
    expect(xml).toMatch(/<LogonTrigger>\s*<Enabled>true<\/Enabled>\s*<\/LogonTrigger>/);
    expect(xml).not.toContain('<UserId>S-1-5-21');
    expect(xml).toContain(`<Command>&quot;${BINARY}&quot;</Command>`);
    expect(xml).toContain('<Arguments>install --managed --enroll-new</Arguments>');
    expect(m.tasks.calls[0]).toEqual(['/Create', '/TN', ENROLL_TASK_NAME, '/XML', `${STATE}\\enroll-task.xml`, '/RU', 'SYSTEM', '/F']);
    // The task file is gone once registered.
    expect(m.w.exists(`${STATE}\\enroll-task.xml`)).toBe(false);
    // A repeat run updates the template rather than failing on it.
    expect((await install()).summary.service.status).toBe('updated');
  });
});

describe('install --managed on Windows: what it finds under ProgramData', () => {
  it('a user-created <ProgramData>\\GovernAgents is renamed aside, replaced with a fresh folder and reported; its contents are not deleted', async () => {
    const { m, install } = setup();
    const USER = LOCAL_SID;
    m.w.mkdir(STATE, `O:${USER}D:AI(A;OICIID;FA;;;${USER})(A;OICIID;FA;;;SY)`);
    m.w.writeFile(`${STATE}\\config.json`, '{"planted":true}', `O:${USER}D:AI(A;ID;FA;;;${USER})`);
    m.w.writeFile(`${STATE}\\policy.txt`, 'mine', `O:${USER}D:AI(A;ID;FA;;;${USER})`);
    const r = await install();
    expect(r.code).toBe(0);
    expect(r.summary.found.renamedAside).toHaveLength(1);
    const aside = r.summary.found.renamedAside[0]!;
    expect(aside.from).toBe(STATE);
    expect(aside.to).toMatch(/^C:\\ProgramData\\GovernAgents\.untrusted-[0-9a-f]{12}$/);
    expect(m.w.text(`${aside.to}\\config.json`)).toBe('{"planted":true}');
    expect(m.w.text(`${aside.to}\\policy.txt`)).toBe('mine');
    expect(sameDacl(m.w.sddlOf(STATE)!, STATE_DIR_SDDL)).toBe(true);
    expect(config(m).tenant).toBe('acme');
    expect(m.w.exists(`${STATE}\\policy.txt`)).toBe(false);
    const text = await install(BASE);
    expect(text.out.join('\n')).not.toContain('untrusted');
    expect(r.summary.found.removedLinks).toEqual([]);
  });

  it('a junction at <ProgramData>\\GovernAgents to a decoy folder is removed as a link; the decoy\'s contents and DACL are unchanged', async () => {
    const { m, install } = setup();
    const DECOY = 'C:\\Decoy';
    const DECOY_SDDL = `O:${LOCAL_SID}D:P(A;OICI;FA;;;${LOCAL_SID})(A;OICI;FA;;;SY)`;
    m.w.mkdir(DECOY, DECOY_SDDL);
    m.w.writeFile(`${DECOY}\\keep.txt`, 'decoy', `O:${LOCAL_SID}D:P(A;;FA;;;${LOCAL_SID})`);
    m.w.mkdir(STATE, `O:${LOCAL_SID}D:P(A;;FA;;;${LOCAL_SID})`, { target: DECOY });
    const before = m.w.keysUnder(DECOY).map((k) => [k, m.w.sddlOf(k), m.w.text(k)]);
    const r = await install();
    expect(r.code).toBe(0);
    expect(r.summary.found.removedLinks).toEqual([STATE]);
    expect(m.w.keysUnder(DECOY).map((k) => [k, m.w.sddlOf(k), m.w.text(k)])).toEqual(before);
    expect(m.w.sddlOf(DECOY)).toBe(DECOY_SDDL);
    expect(m.w.node(STATE)!.reparse).toBe(false);
    expect(sameDacl(m.w.sddlOf(STATE)!, STATE_DIR_SDDL)).toBe(true);
    expect(config(m).tenant).toBe('acme');
    expect(r.out.join('\n')).not.toContain('Decoy');
  });

  it('a junction one level down (keys) is removed too, and nothing is written through a link on the way', async () => {
    const { m, install } = setup();
    expect((await install()).code).toBe(0);
    // Somebody with admin rights replaced keys\ with a junction (a standard user cannot: the folder is admin-only).
    const DECOY = 'C:\\Decoy2';
    m.w.mkdir(DECOY, `O:${LOCAL_SID}D:P(A;OICI;FA;;;${LOCAL_SID})`);
    for (const k of m.w.keysUnder(`${STATE}\\keys`).reverse()) m.w.tree.nodes.delete(k);
    m.w.mkdir(`${STATE}\\keys`, `O:${LOCAL_SID}D:P(A;;FA;;;${LOCAL_SID})`, { target: DECOY });
    m.addProfile(LATER_SID, 'lee', 'WINBOX');
    const r = await install();
    expect(r.summary.found.removedLinks).toEqual([`${STATE}\\keys`]);
    expect(m.w.keysUnder(DECOY)).toEqual([DECOY.toLowerCase()]);
  });

  it('GetFinalPathNameByHandleW guards each write: a handle that resolves elsewhere is refused', () => {
    expect(dosPath('\\\\?\\C:\\ProgramData\\GovernAgents')).toBe('C:\\ProgramData\\GovernAgents');
    expect(dosPath('\\\\?\\UNC\\server\\share\\x')).toBe('\\\\server\\share\\x');
    const m = fakeManagedMachine();
    m.host.api.finalPath = () => '\\\\?\\C:\\Elsewhere';
    return runWindowsManagedInstall(m.host, { fetch: stubServer().fetch, sourceBinary: SOURCE_EXE, hostname: 'winbox', arch: 'x64', now: () => new Date(), readFile: (f) => m.w.text(f)! }, { url: ORIGIN, tenant: 'acme', fleetToken: null, fleetTokenFile: TOKEN_FILE, runtimes: null, gitEmail: true, proxy: null, caFile: null, offlineMode: null, offlineStale: null, enrollNew: false }).then((s) => {
      expect('refused' in s).toBe(false);
      expect((s as WindowsInstallSummary).ok).toBe(false);
      expect((s as WindowsInstallSummary).config.detail).toContain('resolves to C:\\Elsewhere');
      expect(m.w.exists(`${STATE}\\config.json`)).toBe(false);
    });
  });
});

describe('install --managed on Windows: upgrades', () => {
  it('a running binary is renamed aside and scheduled for deletion at the next restart; the new one is in place', async () => {
    const { m, install } = setup();
    expect((await install()).code).toBe(0);
    m.w.runImage(BINARY);
    m.setSource('MZ swayantra v2');
    const r = await install();
    expect(r.summary.binary).toMatchObject({ status: 'installed' });
    expect(m.w.text(BINARY)).toBe('MZ swayantra v2');
    const old = r.summary.binary.aside!;
    expect(old).toMatch(/^C:\\Program Files\\GovernAgents\\governagents\.exe\.old-managed/);
    expect(m.w.pendingDeletes).toContain(old.toLowerCase());
    expect(r.summary.found.scheduled).toContain(old);
    expect(sameDacl(m.w.sddlOf(BINARY)!, BINARY_FILE_SDDL)).toBe(true);
    m.w.reboot();
    expect(m.w.exists(old)).toBe(false);
    // The same binary again: nothing is copied.
    expect((await install()).summary.binary.status).toBe('unchanged');
  });
});

describe('uninstall --managed on Windows', () => {
  it('removes everything the install wrote; leaves only files scheduled for the restart and the folders it keeps', async () => {
    const { m, install, uninstall } = setup();
    const before = new Set(m.w.keysUnder('C:\\'));
    expect((await install()).code).toBe(0);
    // The uninstall runs from the managed binary, so that file is in use.
    m.w.runImage(BINARY);
    const r = await uninstall();
    expect(r.code).toBe(0);
    expect(r.summary).toMatchObject({ ok: true, service: { status: 'removed' }, signInTask: { status: 'removed' } });
    // The runtimes' managed files the install wrote are taken out (each was created by it, so each goes).
    expect(r.summary.runtimes.map((x: { runtime: string }) => x.runtime)).toEqual(['copilot-vscode', 'claude-code', 'cursor', 'codex', 'copilot-cli']);
    expect(r.summary.runtimes.flatMap((x: { deleted: string[] }) => x.deleted)).toEqual(expect.arrayContaining([`${PF}\\ClaudeCode\\managed-settings.d\\50-governagents.json`, `${PD}\\Cursor\\hooks.json`, `${PD}\\OpenAI\\Codex\\requirements.toml`, `${PD}\\GitHub\\Copilot\\policy.d\\governagents.json`]));
    expect(m.scm.config(DAEMON_SERVICE_NAME)).toBeNull();
    expect(m.tasks.query(ENROLL_TASK_NAME)).toBeNull();
    expect(m.w.exists(STATE)).toBe(false);
    expect(r.summary.scheduled).toEqual(expect.arrayContaining([BINARY, `${PF}\\GovernAgents`]));
    m.w.reboot();
    // Everything the install added is gone: the tree is as it was.
    expect(m.w.keysUnder('C:\\').filter((k) => !before.has(k))).toEqual([]);
  });

  it('keeps the quarantine folder and a renamed-aside folder, says where, and deletes nothing in a folder that fails the check', async () => {
    const { m, install, uninstall } = setup();
    m.w.mkdir(STATE, `O:${LOCAL_SID}D:AI(A;OICIID;FA;;;${LOCAL_SID})`);
    expect((await install()).code).toBe(0);
    m.w.mkdir(`${STATE}\\quarantine`, 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)');
    m.w.writeFile(`${STATE}\\quarantine\\stray.json`, '{}', 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)');
    m.w.writeFile(`${STATE}\\unknown.txt`, 'x', PUBLIC_FILE_SDDL);
    const r = await uninstall();
    expect(r.code).toBe(0);
    const kept = r.summary.kept.map((k) => k.path.toLowerCase());
    expect(kept).toEqual(expect.arrayContaining([`${STATE}\\quarantine`.toLowerCase(), `${STATE}\\unknown.txt`.toLowerCase()]));
    expect(kept.some((k) => /governagents\.untrusted-/.test(k))).toBe(true);
    expect(m.w.text(`${STATE}\\quarantine\\stray.json`)).toBe('{}');
    expect(m.w.exists(`${STATE}\\config.json`)).toBe(false);
    expect(m.w.exists(`${STATE}\\fleet-token`)).toBe(false);
    expect(m.w.exists(`${STATE}\\keys`)).toBe(false);
    expect(r.out.join('\n')).toContain('quarantine');
    // A state folder an ordinary user re-created after the install is left alone entirely.
    const { m: m2, uninstall: un2 } = setup();
    m2.w.mkdir(STATE, `O:${LOCAL_SID}D:AI(A;OICIID;FA;;;${LOCAL_SID})`);
    m2.w.writeFile(`${STATE}\\config.json`, '{"theirs":1}', `O:${LOCAL_SID}D:AI(A;ID;FA;;;${LOCAL_SID})`);
    const r2 = await un2();
    expect(r2.summary.kept[0]!.why).toContain('fails the administrator-only check');
    expect(m2.w.text(`${STATE}\\config.json`)).toBe('{"theirs":1}');
  });

  it('a standard user is refused; on macOS and Linux --managed refuses (MDM removes it there)', async () => {
    const { m, install, uninstall } = setup();
    expect((await install()).code).toBe(0);
    m.token.elevated = false;
    const r = await uninstall();
    expect(r.code).toBe(1);
    expect(r.err.at(-1)).toContain('uninstall --managed must run elevated');
    expect(m.w.exists(`${STATE}\\config.json`)).toBe(true);
    const err: string[] = [];
    expect(await uninstallMain(['--managed'], { out: () => {}, err: (l) => err.push(l), platform: 'linux' })).toBe(1);
    expect(err.at(-1)).toContain('on macOS and Linux your MDM removes a managed install');
    expect(await uninstallMain(['--managed', '--repo'], { out: () => {}, err: () => {}, platform: 'win32' })).toBe('usage');
    expect(await runWindowsManagedUninstall({ ...m.host, token: () => ({ elevated: true, system: false, administrators: false }) })).toMatchObject({ refused: expect.stringContaining('SYSTEM or as a member') });
  });
});

describe('install --managed on Windows: what goes wrong', () => {
  it('the options it needs and the files it reads: url, tenant, proxy, CA file, token file, a token that is not a fleet token, --runtime', async () => {
    const { m, server, install } = setup();
    const fails = async (args: string[], text: string) => {
      const r = await install(args);
      expect(r.code).toBe(1);
      expect(`${r.summary.config?.detail ?? ''} ${r.err.join(' ')}`).toContain(text);
    };
    await fails(['--managed', '--tenant', 'acme', '--fleet-token-file', TOKEN_FILE, '--json'], 'pass --url');
    await fails(['--managed', '--url', ORIGIN, '--fleet-token-file', TOKEN_FILE, '--json'], 'pass --tenant');
    await fails([...BASE, '--proxy', 'http://user:pw@proxy:8080', '--json'], '--proxy must be');
    await fails([...BASE, '--ca-file', 'relative.pem', '--json'], '--ca-file must be an absolute path');
    m.w.writeFile('C:\\pkg\\ca.pem', 'not a certificate', 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)');
    await fails([...BASE, '--ca-file', 'C:\\pkg\\ca.pem', '--json'], 'holds no PEM certificate');
    await fails([...BASE, '--ca-file', 'C:\\pkg\\missing.pem', '--json'], 'cannot read C:\\pkg\\missing.pem');
    await fails(['--managed', '--url', ORIGIN, '--tenant', 'acme', '--fleet-token-file', 'C:\\pkg\\nope', '--json'], 'cannot read the fleet token file');
    await fails(['--managed', '--url', ORIGIN, '--tenant', 'acme', '--fleet-token', 'swyf_notatoken', '--json'], 'not a Govern Agents fleet token');
    await fails(['--managed', '--url', ORIGIN, '--tenant', 'acme', '--json'], 'pass --fleet-token-file');
    // VS Code is a Windows managed runtime now, enrolled only where VS Code is installed (this machine has none).
    await fails([...BASE, '--runtime', 'copilot-vscode', '--json'], 'VS Code is not installed on this machine');
    expect(server.enrolls()).toHaveLength(0);
    // The sign-in task's run on a machine with no managed install yet.
    const none = await install(['--managed', '--enroll-new', '--json']);
    expect(none.code).toBe(1);
    expect(none.summary.config.detail).toContain('no managed install on this machine');
  });

  it('a CA file is used for the requests and kept in the config; the stored token is used when none is passed', async () => {
    const { m, server, install } = setup();
    const pem = '-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----';
    m.w.writeFile('C:\\pkg\\ca.pem', `${pem}\n`, 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)');
    expect((await install([...BASE, '--ca-file', 'C:\\pkg\\ca.pem', '--proxy', 'http://proxy.example.test:3128', '--offline-mode', 'fail-closed', '--json'])).code).toBe(0);
    expect(config(m)).toMatchObject({ caFile: 'C:\\pkg\\ca.pem', proxy: 'http://proxy.example.test:3128', offline: { mode: 'fail-closed' } });
    m.addProfile(LATER_SID, 'lee', 'WINBOX');
    const r = await install(['--managed', '--url', ORIGIN, '--tenant', 'acme', '--json']);
    expect(r.code).toBe(0);
    expect(server.enrolls().at(-1)!.headers.authorization).toBe(`Bearer ${m.fleetToken}`);
    // The kept options survive a run that does not name them.
    expect(config(m)).toMatchObject({ caFile: 'C:\\pkg\\ca.pem', offline: { mode: 'fail-closed' } });
  });

  it('a plan refusal fails that account and keeps its earlier agents; an account whose name cannot be read is not enrolled', async () => {
    const { m, server, install } = setup();
    expect((await install()).code).toBe(0);
    m.addProfile(LATER_SID, 'lee', 'WINBOX');
    server.refuse(402, { reason: 'seats', detail: 'The plan has no seat left.', upgradeUrl: 'https://app.example.test/billing' });
    // An existing account loses a key, so it is sent again and refused: its earlier agents stay in the config.
    m.w.deleteFile(keyOf(LOCAL_SID, 'cursor'));
    const r = await install();
    expect(r.code).toBe(1);
    const jane = r.summary.accounts.find((a) => a.osUser === 'WINBOX\\jane')!;
    expect(jane).toMatchObject({ status: 'failed', upgradeUrl: 'https://app.example.test/billing' });
    expect(jane.detail).toContain('the plan refused it (seats)');
    expect(Object.keys(config(m).agents)).toContain(LOCAL_SID);
    expect(m.w.list(`${STATE}\\keys\\${LOCAL_SID}`).filter((n) => n.startsWith('.pending'))).toEqual([]);
    // No name: the account fails, with the reason, and nothing is sent for it.
    const { m: m2, server: s2, install: i2 } = setup();
    delete m2.names[AD_SID];
    const r2 = await i2();
    expect(r2.code).toBe(1);
    expect(r2.summary.accounts.find((a) => a.status === 'failed')!.detail).toContain('cannot be read');
    expect(s2.enrolls()).toHaveLength(2);
    expect(Object.keys(config(m2).agents)).not.toContain(AD_SID);
  });

  it('with no account enrolled no config is written; a missing source binary fails before anything is enrolled', async () => {
    const { install, server } = setup({ accounts: false });
    const r = await install();
    expect(r.code).toBe(1);
    expect(r.summary.config).toMatchObject({ status: 'not-written' });
    const { install: i2, server: s2 } = setup();
    const r2 = await i2(undefined, { sourceBinary: null });
    expect(r2.code).toBe(1);
    expect(r2.summary.binary.detail).toContain('released governagents.exe');
    expect(s2.enrolls()).toHaveLength(0);
    expect(server.enrolls()).toHaveLength(0);
    const r3 = await i2(undefined, { sourceBinary: 'C:\\pkg\\gone.exe' });
    expect(r3.summary.binary.status).toBe('failed');
  });

  it('the service or the task refused: the run fails and says which', async () => {
    const { m, install } = setup();
    m.scm.elevated = false;
    m.tasks.failRegister = 'Access is denied.';
    const r = await install(BASE);
    expect(r.code).toBe(1);
    const text = r.out.join('\n');
    expect(text).toContain('did not finish');
    expect(text).toContain('governagentsd per-user service: failed');
    expect(text).toContain('sign-in task \\GovernAgents\\EnrollNewAccounts: failed: Access is denied.');
  });

  it('uninstall --managed in text, and what it reports when a removal fails', async () => {
    const { m, install } = setup();
    expect((await install()).code).toBe(0);
    m.w.runImage(BINARY);
    const out: string[] = [];
    expect(await uninstallMain(['--managed'], { out: (l) => out.push(l), err: () => {}, platform: 'win32', windowsManagedHost: async () => m.host })).toBe(0);
    const text = out.join('\n');
    expect(text).toContain('the Windows managed install is removed');
    expect(text).toContain('governagentsd service template: removed');
    expect(text).toContain('deleted at the next restart');
    // A second run: nothing registered, nothing left.
    const again: string[] = [];
    expect(await uninstallMain(['--managed'], { out: (l) => again.push(l), err: () => {}, platform: 'win32', windowsManagedHost: async () => m.host })).toBe(0);
    expect(again.join('\n')).toContain('service template: not-registered');
    // A platform layer that does not load.
    const err: string[] = [];
    expect(await uninstallMain(['--managed'], { out: () => {}, err: (l) => err.push(l), platform: 'win32', windowsManagedHost: () => Promise.reject(new Error('no ffi')) })).toBe(1);
    expect(err.at(-1)).toContain('the Windows platform layer did not load (no ffi)');
    // A key that cannot be deleted is reported as failed, and its folder is kept.
    const { m: m2, install: i2 } = setup();
    expect((await i2()).code).toBe(0);
    m2.w.deleteFile = () => { throw new Error('the disk is write-protected'); };
    const r = await runWindowsManagedUninstall(m2.host) as WindowsUninstallSummary;
    expect(r.ok).toBe(false);
    expect(r.failed.length).toBeGreaterThan(0);
    expect(r.failed[0]!.detail).toContain('write-protected');
  });
});

describe('the real file reads the installer and the package build use', () => {
  it('readBoundedBytes refuses a folder and a file over the bound; realWindowsPrintDeps pins nothing', async () => {
    const { mkdtempSync, writeFileSync, statSync, readFileSync, rmSync } = await import('node:fs');
    const os = await import('node:os');
    const path = await import('node:path');
    const { readBoundedBytes, readBoundedFile, realWindowsPrintDeps } = await import('../../src/commands/install');
    const dir = mkdtempSync(path.join(os.tmpdir(), 'swy-w5a-'));
    try {
      writeFileSync(path.join(dir, 'a.txt'), 'hello');
      expect(readBoundedFile(path.join(dir, 'a.txt'), 10)).toBe('hello');
      expect(() => readBoundedBytes(path.join(dir, 'a.txt'), 3)).toThrow('larger than 3 bytes');
      expect(() => readBoundedBytes(dir, 10)).toThrow('not a regular file');
      const deps = realWindowsPrintDeps();
      expect(deps.publisher).toBeNull();
      expect(deps.selfBinary).toBeNull();
      const pkg = path.join(dir, 'pkg');
      expect(deps.emptyOrMissing(pkg)).toBe(true);
      deps.writePackage(pkg, [{ name: 'README.md', bytes: new Uint8Array(Buffer.from('x')) }, { name: 'fleet-token', bytes: new Uint8Array(Buffer.from('t')), secret: true }]);
      expect(deps.emptyOrMissing(pkg)).toBe(false);
      expect(readFileSync(path.join(pkg, 'README.md'), 'utf8')).toBe('x');
      if (process.platform === 'win32') {
        const { loadHostPlatform } = await import('../../src/platform/host');
        const host = await loadHostPlatform();
        if (!host.ok || !host.platform) throw new Error('the Windows platform layer did not load');
        expect(host.platform.isPrivateToCurrentUser(path.join(pkg, 'fleet-token'), { secret: true })).toEqual({ ok: true });
      } else expect(statSync(path.join(pkg, 'fleet-token')).mode & 0o777).toBe(0o600);
      expect(() => deps.writePackage(pkg, [{ name: 'README.md', bytes: new Uint8Array() }])).toThrow();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('init on a Windows managed install: reading the managed file', () => {
  it('readManagedMachineConfigWindows: the hook\'s reason, an untrusted file, an unreadable one, no machineId', async () => {
    const { readManagedMachineConfigWindows } = await import('../../src/init/managed');
    const p = 'C:\\ProgramData\\GovernAgents\\config.json';
    const cfg = { source: 'managed', origin: ORIGIN, pinnedHost: 'app.example.test', tenant: 'acme', agentId: 'a', keyPath: 'k' } as never;
    expect(readManagedMachineConfigWindows(() => ({ ok: false, reason: 'governagents hook: no agent for the OS account jane' }), p, () => '')).toEqual({ ok: false, reason: 'no agent for the OS account jane' });
    expect(readManagedMachineConfigWindows(() => ({ ok: true, config: { ...(cfg as object), source: 'user' } as never }), p, () => '')).toMatchObject({ ok: false, reason: expect.stringContaining('is not trusted') });
    expect(readManagedMachineConfigWindows(() => ({ ok: true, config: cfg }), p, () => { throw new Error('EACCES'); })).toEqual({ ok: false, reason: `cannot read ${p}` });
    expect(readManagedMachineConfigWindows(() => ({ ok: true, config: cfg }), p, () => '{}')).toMatchObject({ ok: false, reason: expect.stringContaining('names no machineId') });
    expect(readManagedMachineConfigWindows(() => ({ ok: true, config: cfg }), p, () => `\uFEFF{"machineId":"${MACHINE_ID}"}`)).toMatchObject({ ok: true, config: { machineId: MACHINE_ID, path: p } });
  });
});
