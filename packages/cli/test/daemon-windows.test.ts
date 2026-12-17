/**
 * `governagentsd` on Windows ("Tests"), on macOS and Linux against a fake Windows
 * machine (`helpers/fake-daemon-windows.ts`: the pipe namespace, the process table, the service control manager and
 * the dispatcher). 7.2.2's daemon logic (`DaemonService`) runs unchanged behind the Windows transport:
 *
 *   - the ancestry walk accepts the recorded runtime and rejects a reused pid (a parent created after its child);
 *   - two open leases in one session refuse the helper; no lease gives a deny with a reason; generic signing is refused;
 *   - the pipe: the user-only DACL, `FILE_FLAG_FIRST_PIPE_INSTANCE` on the first instance, a squatter detected (the
 *     daemon refuses to start, the client refuses the server), an `.old-*` image accepted after an update;
 *   - `registerDaemonService` and its refusals, `unregisterDaemonService`;
 *   - a missing pipe: the service control manager on a managed install (never a spawn), "sign out and in once" with no
 *     instance, an on-demand detached start on a user install (no Run entry), the hook's call within its deadline;
 *   - a daemon renamed aside exits only when it holds no lease, and as a service reports a non-zero exit code;
 *   - the service entry point's status sequence;
 *   - the Windows legs of 7.3.1–7.3.3's helpers and 7.5.2's broker-refusals row, through the pipe client;
 *   - the broker lease's Windows forms, the command-line parser, the parent-argv readers and doctor's findings.
 *
 * The Windows job runs the real `bun:ffi` legs behind the guard (`daemon-windows-ffi.test.ts`).
 */
import { describe, expect, it } from 'bun:test';
import { mintProxyCredential, mintSwyToken, proxyAwsAccessKeyId } from '@governagents/agent-identity/token-family';
import { stripLeaseAssignments } from '@governagents/connectors/hooks';
import { SessionRegistry } from '../src/daemon/ancestry';
import type { DaemonApi } from '../src/daemon/control-plane';
import { DaemonError, NO_LEASE, type DaemonCredential, type DaemonRequest } from '../src/daemon/protocol';
import { DaemonService } from '../src/daemon/service';
import { daemonMain } from '../src/commands/daemon';
import { accountNamesOf, daemonSpawnEnv, SIGN_OUT_AND_IN, startThrottle, userInstallImage, windowsDaemonRequest, windowsHelperRequest, windowsRecordSession, windowsScanOutput, type WindowsDaemonHost } from '../src/daemon/windows-client';
import { DAEMON_RENAMED_EXIT, ERROR_SERVICE_SPECIFIC_ERROR, imageRenamedAside, runDaemonService, SERVICE_ACCEPT, SERVICE_CONTROL, SERVICE_STATE, startWindowsDaemon } from '../src/daemon/windows-daemon';
import { windowsDaemonFindings, windowsDaemonReport } from '../src/daemon/windows-doctor';
import { windowsDaemonMain, windowsDaemonStartProblem, type WindowsDaemonRuntime } from '../src/daemon/windows-main';
import { DAEMON_OLD_IMAGE_RE, daemonPipeName, daemonPipeSddl, isDaemonImage, windowsPipeExchange } from '../src/daemon/windows-pipe';
import { parseWindowsCommandLine, windowsParentCommandArgv, windowsParentGitArgv, windowsProcessTable, windowsRuntimeAncestor } from '../src/daemon/windows-process';
import { execSourceMain, resolveSourceProgramWindows, windowsRunChild } from '../src/exec/source';
import { awsCredentialsMain } from '../src/helpers/aws-credential-process';
import { checkGitRepository, gitCredentialMain } from '../src/helpers/git-credential';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as nodePath from 'node:path';
import { kubeCredentialsMain } from '../src/helpers/kube-credential';
import { windowsBrokerLeaseRewrite } from '../src/hook/exec-lease-windows';
import { daemonServiceCommandLine, daemonTemplateProblem, DAEMON_FAILURE_ACTIONS, registerDaemonService, SC_ACTION_RESTART, SERVICE_AUTO_START, SERVICE_USER_OWN_PROCESS, unregisterDaemonService } from '../src/platform/service-windows';
import { OLD_BINARY_RE, windowsInstallPaths } from '../src/release/update-windows';
import { fakeHost, FakeDispatcher, FakePipes, FakeScm, LOCAL, MANAGED_IMAGE, OTHER, SID, USER_IMAGE } from './helpers/fake-daemon-windows';

const VERSION = '0.4.0';
const LEASE = '00000000-0000-4000-8000-0000000000a1';
const PIPE = daemonPipeName(SID);

/** The processes: Claude Code (100) runs the hook (200) and Git Bash (300) → git (301) → git-remote-https (302) → sh (303) → the helper (304). */
function machine(): FakePipes {
  return new FakePipes()
    .process({ pid: 50, parent: 4, exe: 'explorer.exe', created: 100n, sid: SID, image: 'C:\\WINDOWS\\explorer.exe' })
    .process({ pid: 100, parent: 50, exe: 'claude.exe', created: 1_000n, sid: SID, image: 'C:\\Users\\Jane Doe\\.local\\bin\\claude.exe' })
    .process({ pid: 200, parent: 100, exe: 'swayantra.exe', created: 2_000n, sid: SID, image: USER_IMAGE })
    .process({ pid: 300, parent: 100, exe: 'bash.exe', created: 3_000n, sid: SID, image: 'C:\\Program Files\\Git\\usr\\bin\\bash.exe' })
    .process({ pid: 301, parent: 300, exe: 'git.exe', created: 3_100n, sid: SID, image: 'C:\\Program Files\\Git\\mingw64\\bin\\git.exe', cmdline: '"C:\\Program Files\\Git\\mingw64\\bin\\git.exe" push origin main' })
    .process({ pid: 302, parent: 301, exe: 'git-remote-https.exe', created: 3_200n, sid: SID, image: 'C:\\Program Files\\Git\\mingw64\\libexec\\git-core\\git-remote-https.exe', cmdline: 'git-remote-https origin https://github.com/acme/app.git' })
    .process({ pid: 303, parent: 302, exe: 'sh.exe', created: 3_300n, sid: SID, image: 'C:\\Program Files\\Git\\usr\\bin\\sh.exe', cmdline: 'sh -c "\'C:/Users/Jane Doe/AppData/Local/Programs/SwaYantra/swayantra.exe\' git-credential get"' })
    .process({ pid: 304, parent: 303, exe: 'swayantra.exe', created: 3_400n, sid: SID, image: USER_IMAGE, cmdline: '"C:\\Users\\Jane Doe\\AppData\\Local\\Programs\\SwaYantra\\swayantra.exe" git-credential get' })
    .process({ pid: 900, parent: 50, exe: 'swayantra.exe', created: 900n, sid: SID, image: USER_IMAGE });
}

const credentialFor = (provider: string, secret: string): DaemonCredential => ({ leaseId: LEASE, provider, secret, expiresAt: new Date(Date.now() + 15 * 60_000).toISOString(), scope: {} });

/** The control plane behind the daemon (7.2.2's signed routes), as a stub. */
function controlPlane(o: { provider?: string; secret?: string; refuse?: string } = {}) {
  const calls: Array<{ method: string; suffix: string; body?: Record<string, unknown> }> = [];
  const api: DaemonApi = {
    async request(_runtime, method, suffix, body) {
      calls.push({ method, suffix, ...(body ? { body } : {}) });
      if (method === 'GET') return { status: 'issued', killSwitch: false, agentStatus: 'active', sessionOpen: false };
      if (o.refuse) throw new DaemonError(o.refuse, o.refuse === 'lease-ambiguous' ? 'more than one Govern Agents lease is open in this session; the helper is refused' : NO_LEASE);
      const c = credentialFor(o.provider ?? 'github-app', o.secret ?? 'ghs_fixture_token_value');
      return { kind: 'issued', ...c, leaseExpiresAt: new Date(Date.now() + 10 * 60_000).toISOString() };
    },
  };
  return { api, calls };
}

/** The daemon (pid 900) over the fake pipe, with 7.2.2's service behind it. */
function daemon(pipes: FakePipes, o: { api?: DaemonApi; pid?: number; image?: string; identity?: { dev: bigint; ino: bigint } | null } = {}) {
  const service = new DaemonService(o.api ?? controlPlane().api, VERSION, new SessionRegistry(windowsProcessTable(pipes.processApi())));
  let identity = o.identity === undefined ? { dev: 1n, ino: 7n } : o.identity;
  const d = startWindowsDaemon({ sid: SID, version: VERSION, pipe: pipes.serverApi(o.pid ?? 900), service, image: o.image ?? USER_IMAGE, fileIdentity: () => identity, onError: () => {}, intervalMs: 0, imageCheckMs: 0 });
  pipes.servers.add(d.server);
  return { d, service, setIdentity: (v: { dev: bigint; ino: bigint } | null) => { identity = v; } };
}

const asHelper = (pipes: FakePipes, pid: number) => { pipes.clientPid = pid; };
const fetchVia = (host: WindowsDaemonHost) => async (request: Extract<DaemonRequest, { op: 'fetch' }>): Promise<DaemonCredential> => {
  const reply = await windowsHelperRequest(host, request, 2_000);
  if (!('ok' in reply) || !reply.ok || !reply.credential) throw new Error('ok' in reply && !reply.ok ? reply.message : NO_LEASE);
  return reply.credential;
};

describe('the Windows transport (7.2.2 over a named pipe)', () => {
  it('names the pipe by the account SID and grants only that SID; the first instance alone has FILE_FLAG_FIRST_PIPE_INSTANCE', async () => {
    const pipes = machine();
    daemon(pipes);
    expect(PIPE).toBe(`\\\\.\\pipe\\governagents-${SID}`);
    expect(daemonPipeSddl(SID)).toBe(`D:P(A;;GA;;;${SID})`);
    expect(() => daemonPipeName('not-a-sid')).toThrow('not a SID');
    const host = fakeHost(pipes);
    asHelper(pipes, 200);
    expect(await windowsPipeExchange({ api: host.pipe, ids: host.ids, sid: SID, installDirs: [`${LOCAL}\\Programs\\SwaYantra`] })).toEqual({ version: VERSION });
    // The listening instance is replaced after each connection, never with the first-instance flag again.
    expect(pipes.creates.map((c) => c.first)).toEqual([true, false]);
    expect(pipes.creates.every((c) => c.sddl === daemonPipeSddl(SID) && c.name === PIPE)).toBe(true);
  });

  it('a squatter is detected, not prevented: the daemon refuses to start and the client refuses that server', async () => {
    const pipes = machine().process({ pid: 777, parent: 50, exe: 'evil.exe', created: 777n, sid: OTHER, image: 'C:\\Users\\Mallory\\evil.exe' });
    pipes.squat(PIPE, 777);
    expect(() => daemon(pipes)).toThrow(/already exists: another process holds that pipe name/);
    const host = fakeHost(pipes);
    asHelper(pipes, 304);
    await expect(windowsHelperRequest(host, { op: 'fetch', source: { git: { host: 'github.com', repo: 'acme/app' } }, argv: ['git', 'push'] }, 500)).rejects.toThrow(/runs as another account .*squatting.*nothing was sent/);
  });

  it('the client refuses a server of this account started from a binary outside the install folder, and accepts an .old-* image after an update', async () => {
    const pipes = machine().process({ pid: 901, parent: 50, exe: 'swayantra.exe', created: 901n, sid: SID, image: 'C:\\Users\\Jane Doe\\Downloads\\swayantra.exe' });
    daemon(pipes, { pid: 901 });
    const host = fakeHost(pipes);
    asHelper(pipes, 200);
    await expect(windowsPipeExchange(host_(host))).rejects.toThrow(/runs C:\\Users\\Jane Doe\\Downloads\\swayantra.exe, not governagents.exe or swayantra.exe from/);
    // An update renamed the running image aside: the old daemon still serves, from its `.old-*` file.
    expect(isDaemonImage(`${LOCAL}\\Programs\\SwaYantra\\swayantra.exe.old-0.3.0`, [`${LOCAL}\\programs\\swayantra`])).toBe(true);
    expect(isDaemonImage(`${LOCAL}\\Programs\\SwaYantra\\swayantra-evil.exe`, [`${LOCAL}\\Programs\\SwaYantra`])).toBe(false);
    expect(isDaemonImage(`${LOCAL}\\Programs\\SwaYantra\\sub\\swayantra.exe`, [`${LOCAL}\\Programs\\SwaYantra`])).toBe(false);
    const aside = machine();
    aside.procs.get(900)!.image = `${USER_IMAGE}.old-0.3.0`;
    daemon(aside);
    asHelper(aside, 200);
    expect(await windowsPipeExchange(host_(fakeHost(aside)))).toEqual({ version: VERSION });
    // The rename-aside names and this check's agree.
    expect(OLD_BINARY_RE.test('swayantra.exe.old-0.3.0')).toBe(true);
    expect(DAEMON_OLD_IMAGE_RE.test('swayantra-hook.exe.old-0.3.0')).toBe(false);
    expect(userInstallImage(LOCAL)).toBe(windowsInstallPaths('C:\\Users\\Jane Doe', LOCAL).binary);
  });

  it('refuses generic signing: only record-session, the lease-bound fetch and the local scan exist', async () => {
    const pipes = machine();
    daemon(pipes);
    asHelper(pipes, 304);
    const reply = await windowsPipeExchange(host_(fakeHost(pipes)), { op: 'sign', body: 'arbitrary' } as never);
    expect(reply).toMatchObject({ ok: false, code: 'invalid-request', message: expect.stringContaining('no signing operation exists') });
  });
});

/** The pure client host from a daemon host. */
function host_(h: WindowsDaemonHost) { return { api: h.pipe, ids: h.ids, sid: h.sid, installDirs: [h.image.slice(0, h.image.lastIndexOf('\\'))] }; }

describe('fallback correlation on Windows (7.2)', () => {
  it('the ancestry walk accepts the recorded runtime and rejects a reused pid (a parent created after its child)', async () => {
    const pipes = machine();
    const { service } = daemon(pipes);
    const table = windowsProcessTable(pipes.processApi());
    // The hook (200) records Claude Code (100); the git helper (304) is under it through Git Bash.
    expect(windowsRuntimeAncestor(table, 200)).toBe(100);
    const host = fakeHost(pipes);
    asHelper(pipes, 200);
    await windowsRecordSession(host, windowsRuntimeAncestor(table, 200), 'session-1', 'claude-code');
    asHelper(pipes, 304);
    expect(await windowsHelperRequest(host, { op: 'fetch', source: { git: { host: 'github.com', repo: 'acme/app' } }, argv: ['git', 'push', 'origin', 'main'] }, 2_000)).toMatchObject({ ok: true, credential: { leaseId: LEASE } });
    // Bash (300) exits and its pid is reused by a process started later: git's recorded parent is no longer its parent.
    pipes.procs.get(300)!.created = 9_000n;
    asHelper(pipes, 304);
    service.cache.clear();
    expect(await windowsHelperRequest(host, { op: 'fetch', source: { git: { host: 'github.com', repo: 'acme/app' } }, argv: ['git', 'push', 'origin', 'main'] }, 2_000)).toMatchObject({ ok: false, code: 'no-lease', message: NO_LEASE });
    // The runtime ancestor skips the shells and launchers between it and the hook (Cursor runs the hook under cmd.exe).
    pipes.process({ pid: 400, parent: 100, exe: 'cmd.exe', created: 4_000n, sid: SID, image: 'C:\\WINDOWS\\system32\\cmd.exe' })
      .process({ pid: 401, parent: 400, exe: 'swayantra.exe', created: 4_100n, sid: SID, image: USER_IMAGE });
    expect(windowsRuntimeAncestor(table, 401)).toBe(100);
  });

  it('two open leases in one session refuse the helper; no lease gives a deny with the reason (the broker-refusals Windows row)', async () => {
    for (const [refuse, code, message] of [['lease-ambiguous', 'lease-ambiguous', 'more than one Govern Agents lease'], ['no-lease', 'no-lease', NO_LEASE]] as const) {
      const pipes = machine();
      daemon(pipes, { api: controlPlane({ refuse }).api });
      const host = fakeHost(pipes);
      asHelper(pipes, 200);
      await windowsRecordSession(host, 100, 'session-1', 'claude-code');
      asHelper(pipes, 304);
      expect(await windowsHelperRequest(host, { op: 'fetch', source: 'team-aws', argv: ['aws', 's3', 'ls'] }, 2_000)).toMatchObject({ ok: false, code, message: expect.stringContaining(message) });
    }
    // A helper outside any recorded session: the daemon itself refuses, before any control-plane call.
    const pipes = machine();
    const cp = controlPlane();
    daemon(pipes, { api: cp.api });
    asHelper(pipes, 304);
    expect(await windowsHelperRequest(fakeHost(pipes), { op: 'fetch', source: 'team-aws', argv: ['aws', 's3', 'ls'] }, 2_000)).toMatchObject({ ok: false, code: 'no-lease', message: NO_LEASE });
    expect(cp.calls).toEqual([]);
  });
});

describe('when the pipe is missing', () => {
  it('a managed install asks the service control manager to start this user\'s instance and never spawns a daemon', async () => {
    const pipes = machine();
    pipes.procs.get(900)!.image = MANAGED_IMAGE;
    const scm = new FakeScm();
    registerDaemonService(MANAGED_IMAGE, { scm, programFiles: 'C:\\Program Files', isAdminOnly: () => ({ ok: true }) });
    scm.signIn('1a2b3c', 'WINBOX\\Jane Doe');
    scm.onStart = () => { daemon(pipes, { image: MANAGED_IMAGE }); };
    const host = fakeHost(pipes, { managed: true, scm });
    asHelper(pipes, 304);
    expect(await windowsDaemonRequest(host, undefined, { timeoutMs: 2_000, start: 'wait' })).toEqual({ version: VERSION });
    expect(scm.calls).toContain('start governagentsd_1a2b3c');
    expect(host.spawned).toEqual([]);
    // The start is refused (a standard user without SERVICE_START, recorded on the VM): refused, naming doctor.
    const refused = new FakeScm();
    registerDaemonService(MANAGED_IMAGE, { scm: refused, programFiles: 'C:\\Program Files', isAdminOnly: () => ({ ok: true }) });
    refused.signIn('1a2b3c', 'WINBOX\\Jane Doe');
    refused.refuseStart = 5;
    await expect(windowsDaemonRequest(fakeHost(machine(), { managed: true, scm: refused }), undefined, { timeoutMs: 500, start: 'wait' })).rejects.toThrow(/did not start governagentsd_1a2b3c \(5\); run governagents doctor/);
    // No template: refused, naming doctor; the hook never starts anything on a managed install.
    await expect(windowsDaemonRequest(fakeHost(machine(), { managed: true, scm: new FakeScm() }), undefined, { timeoutMs: 500, start: 'wait' })).rejects.toThrow(/not registered.*governagents doctor/);
    await expect(windowsDaemonRequest(fakeHost(machine(), { managed: true, scm }), undefined, { timeoutMs: 500, start: 'detached' })).rejects.toThrow(/the hook never starts it/);
  });

  it('a managed install where the template exists but this session has no instance: "sign out and in once to start governagentsd"', async () => {
    const scm = new FakeScm();
    registerDaemonService(MANAGED_IMAGE, { scm, programFiles: 'C:\\Program Files', isAdminOnly: () => ({ ok: true }) });
    // Another user's instance is not this session's.
    scm.signIn('9f9f9f', 'WINBOX\\Bob');
    const host = fakeHost(machine(), { managed: true, scm });
    await expect(windowsDaemonRequest(host, { op: 'fetch', source: 'team-aws', argv: ['aws', 's3', 'ls'] }, { timeoutMs: 500, start: 'wait' })).rejects.toThrow(SIGN_OUT_AND_IN);
    expect(scm.calls.some((c) => c.startsWith('start'))).toBe(false);
  });

  it('a user install spawns the daemon from the install folder, detached, with SystemRoot only, and writes no Run entry', async () => {
    const pipes = machine();
    const host = fakeHost(pipes, { onSpawn: () => { daemon(pipes); } });
    asHelper(pipes, 304);
    expect(await windowsDaemonRequest(host, undefined, { timeoutMs: 2_000, start: 'wait' })).toEqual({ version: VERSION });
    expect(host.spawned).toEqual([{ image: USER_IMAGE, args: ['daemon'], env: { SystemRoot: 'C:\\WINDOWS', windir: 'C:\\WINDOWS' } }]);
    expect(daemonSpawnEnv(null)).toEqual({});
    // Not installed: refused, naming the installer; nothing is spawned.
    const bare = fakeHost(machine(), { files: new Set() });
    await expect(windowsDaemonRequest(bare, undefined, { timeoutMs: 500, start: 'wait' })).rejects.toThrow(/not installed at .*swayantra.exe/);
    expect(bare.spawned).toEqual([]);
  });

  it('retries a held start after the other starter exited and its throttle expires', async () => {
    const pipes = machine();
    let stamp: string | null = '1000000';
    let clock = 1_000_000;
    const throttle = startThrottle(() => stamp, (text) => { stamp = text; return true; }, () => clock);
    const host = { ...fakeHost(pipes, { onSpawn: () => { daemon(pipes); } }), mayStart: throttle, now: () => clock, sleep: async (ms: number) => { clock += ms; } };
    asHelper(pipes, 304);
    expect(await windowsDaemonRequest(host, undefined, { timeoutMs: 4_000, start: 'wait' })).toEqual({ version: VERSION });
    expect(host.spawned).toHaveLength(1);
    expect(clock - 1_000_000).toBeGreaterThanOrEqual(3_000);
  });

  it('the hook with the pipe missing starts the daemon detached and returns within its deadline; a helper in that session is then refused by the fallback', async () => {
    const pipes = machine();
    let sleeps = 0;
    const host = { ...fakeHost(pipes), sleep: async () => { sleeps += 1; } };
    asHelper(pipes, 200);
    const started = Date.now();
    await expect(windowsRecordSession(host, 100, 'session-lost', 'claude-code')).rejects.toThrow(/has been started; this call's session record is lost/);
    expect(Date.now() - started).toBeLessThan(1_000);
    expect(sleeps).toBe(0);
    expect(host.spawned.map((s) => s.args)).toEqual([['daemon']]);
    // The daemon is up now, but this session's record was lost: a helper without a lease nonce is refused, with the reason.
    daemon(pipes);
    asHelper(pipes, 304);
    expect(await windowsHelperRequest(fakeHost(pipes), { op: 'fetch', source: 'team-aws', argv: ['aws', 's3', 'ls'] }, 2_000)).toMatchObject({ ok: false, code: 'no-lease', message: NO_LEASE });
    // Parallel hook calls do not each start one: a start in the last few seconds holds the next off.
    const again = machine();
    let stamp: string | null = null;
    let clock = 1_000_000;
    const throttle = startThrottle(() => stamp, (t) => { stamp = t; return true; }, () => clock);
    const first = { ...fakeHost(again), mayStart: throttle };
    const second = { ...fakeHost(again), mayStart: throttle };
    await expect(windowsRecordSession(first, 100, 's1', 'claude-code')).rejects.toThrow('has been started');
    await expect(windowsRecordSession(second, 100, 's2', 'claude-code')).rejects.toThrow('is being started');
    expect([first.spawned.length, second.spawned.length]).toEqual([1, 0]);
    clock += 3_000;
    expect(throttle()).toBe(true);
    // A helper held off waits for the other process's daemon instead of starting a second.
    const held = { ...fakeHost(again), mayStart: () => false };
    queueMicrotask(() => daemon(again));
    asHelper(again, 304);
    expect(await windowsDaemonRequest(held, undefined, { timeoutMs: 2_000, start: 'wait' })).toEqual({ version: VERSION });
    expect(held.spawned).toEqual([]);
    // On a managed install the hook never starts the daemon.
    const managed = fakeHost(machine(), { managed: true });
    await expect(windowsRecordSession(managed, 100, 's', 'claude-code')).rejects.toThrow(/not running/);
    expect(managed.spawned).toEqual([]);
    // The local leak scan (7.2.3): no daemon means nothing is cached, so nothing leaked.
    expect(await windowsScanOutput(fakeHost(machine()), 'output')).toEqual([]);
  });
});

describe('after an update', () => {
  it('a daemon whose image was renamed aside exits only when it holds no lease', async () => {
    const pipes = machine();
    const { d, service, setIdentity } = daemon(pipes);
    const host = fakeHost(pipes);
    asHelper(pipes, 200);
    await windowsRecordSession(host, 100, 'session-1', 'claude-code');
    asHelper(pipes, 304);
    expect(await windowsHelperRequest(host, { op: 'fetch', source: { git: { host: 'github.com', repo: 'acme/app' } }, argv: ['git', 'push'] }, 2_000)).toMatchObject({ ok: true });
    // `update` moves the new binary into place: the path names another file now.
    setIdentity({ dev: 1n, ino: 8n });
    expect(d.checkImage()).toBe(false);
    service.cache.clear();
    // The helper's connection is closed by the next pass of the server (it waits for the client to close its end).
    pipes.drive();
    expect(d.server.clients()).toBe(0);
    expect(d.checkImage()).toBe(true);
    expect(await d.exited).toBe(DAEMON_RENAMED_EXIT);
    // Its pipe is gone, so the next helper call starts the new binary on demand.
    expect(pipes.names.has(PIPE.toLowerCase())).toBe(false);
    expect(imageRenamedAside(`${USER_IMAGE}.old-0.3.0`, null, () => null)).toBe(true);
    expect(imageRenamedAside(USER_IMAGE, { dev: 1n, ino: 7n }, () => ({ dev: 1n, ino: 7n }))).toBe(false);
    expect(imageRenamedAside(USER_IMAGE, { dev: 1n, ino: 7n }, () => null)).toBe(true);
  });

  it('as a service it reports SERVICE_STOPPED with a non-zero exit code, so the failure actions restart it', async () => {
    const pipes = machine();
    pipes.procs.get(900)!.image = MANAGED_IMAGE;
    const dispatcher = new FakeDispatcher();
    let running: ReturnType<typeof daemon> | null = null;
    const done = runDaemonService(dispatcher, async () => { running = daemon(pipes, { image: MANAGED_IMAGE }); return running.d; });
    for (let i = 0; i < 20 && !running; i += 1) await Bun.sleep(1);
    running!.setIdentity({ dev: 1n, ino: 9n });
    expect(running!.d.checkImage()).toBe(true);
    expect(await done).toBe(DAEMON_RENAMED_EXIT);
    expect(dispatcher.statuses.map((s) => s.state)).toEqual([SERVICE_STATE.START_PENDING, SERVICE_STATE.RUNNING, SERVICE_STATE.STOPPED]);
    expect(dispatcher.statuses.at(-1)).toMatchObject({ win32ExitCode: ERROR_SERVICE_SPECIFIC_ERROR, serviceExitCode: DAEMON_RENAMED_EXIT });
  });
});

describe('the per-user service (registered)', () => {
  const programFiles = 'C:\\Program Files';
  const ok = () => ({ ok: true as const });

  it('registers the template: SERVICE_USER_OWN_PROCESS, automatic start, the quoted image, restart actions with FailureActionsOnNonCrashFailures on', () => {
    const scm = new FakeScm();
    expect(registerDaemonService(MANAGED_IMAGE, { scm, programFiles, isAdminOnly: ok })).toEqual({ ok: true, created: true, commandLine: `"${MANAGED_IMAGE}" daemon --service` });
    const svc = scm.services.get('governagentsd')!;
    expect(svc.config).toEqual({ type: SERVICE_USER_OWN_PROCESS, start: SERVICE_AUTO_START, errorControl: 1, binaryPath: '"C:\\Program Files\\GovernAgents\\governagents.exe" daemon --service', display: 'Govern Agents credential daemon' });
    expect(SERVICE_USER_OWN_PROCESS).toBe(0x50);
    expect(svc.actions).toEqual(DAEMON_FAILURE_ACTIONS);
    expect(svc.actions!.actions.every((a) => a.type === SC_ACTION_RESTART)).toBe(true);
    expect(svc.onNonCrash).toBe(true);
    expect(daemonTemplateProblem(svc.config, programFiles)).toBeNull();
    // A repeat run brings the template up to date instead of failing.
    expect(registerDaemonService(MANAGED_IMAGE, { scm, programFiles, isAdminOnly: ok })).toMatchObject({ ok: true, created: false });
    expect(scm.calls.filter((c) => c === 'change governagentsd')).toHaveLength(1);
    expect(() => daemonServiceCommandLine('C:\\Program Files\\Swa"Yantra\\swayantra.exe')).toThrow('without quotes');
  });

  it('refuses when not elevated, when the image is outside <ProgramFiles>\\GovernAgents\\, and when that folder fails isAdminOnly', () => {
    const scm = new FakeScm();
    scm.elevated = false;
    expect(registerDaemonService(MANAGED_IMAGE, { scm, programFiles, isAdminOnly: ok })).toEqual({ ok: false, reason: expect.stringContaining('elevated') });
    scm.elevated = true;
    for (const image of [USER_IMAGE, 'C:\\Program Files\\GovernAgents\\bin\\governagents.exe', 'C:\\Program Files\\GovernAgents\\other.exe', 'C:\\ProgramData\\GovernAgents\\governagents.exe']) {
      expect(registerDaemonService(image, { scm, programFiles, isAdminOnly: ok })).toEqual({ ok: false, reason: expect.stringContaining('a template pointing at a folder a user can write') });
    }
    expect(registerDaemonService(MANAGED_IMAGE, { scm, programFiles, isAdminOnly: () => ({ ok: false, missing: false, reason: 'BUILTIN\\Users can write it' }) })).toEqual({ ok: false, reason: expect.stringContaining('is not administrator-only') });
    expect(scm.services.size).toBe(0);
    // The template check doctor runs: another image, an unquoted path, not a per-user service.
    expect(daemonTemplateProblem(null, programFiles)).toContain('not registered');
    expect(daemonTemplateProblem({ type: 0x10, start: 2, errorControl: 1, binaryPath: `"${MANAGED_IMAGE}" daemon --service`, display: '' }, programFiles)).toContain('not a per-user service');
    expect(daemonTemplateProblem({ type: 0x50, start: 2, errorControl: 1, binaryPath: `${MANAGED_IMAGE} daemon --service`, display: '' }, programFiles)).toContain('image path is not the quoted');
  });

  it('unregisters: stops the per-user instances and the template, then deletes the template', () => {
    const scm = new FakeScm();
    registerDaemonService(MANAGED_IMAGE, { scm, programFiles, isAdminOnly: ok });
    scm.signIn('1a2b3c', 'WINBOX\\Jane Doe', true);
    scm.signIn('4d5e6f', 'WINBOX\\Bob', false);
    expect(unregisterDaemonService({ scm })).toEqual({ ok: true, stopped: ['governagentsd_1a2b3c'], deleted: true });
    expect(scm.calls.slice(-3)).toEqual(['stop governagentsd_1a2b3c', 'stop governagentsd', 'delete governagentsd']);
    expect(unregisterDaemonService({ scm })).toMatchObject({ ok: true, deleted: false });
    scm.elevated = false;
    expect(unregisterDaemonService({ scm })).toEqual({ ok: false, reason: expect.stringContaining('elevated') });
  });

  it('the service entry point reports start pending, running (accepting stop and shutdown), stop pending and stopped', async () => {
    const pipes = machine();
    pipes.procs.get(900)!.image = MANAGED_IMAGE;
    const dispatcher = new FakeDispatcher();
    const done = runDaemonService(dispatcher, async () => daemon(pipes, { image: MANAGED_IMAGE }).d);
    for (let i = 0; i < 20 && dispatcher.statuses.length < 2; i += 1) await Bun.sleep(1);
    expect(dispatcher.statuses[1]).toMatchObject({ state: SERVICE_STATE.RUNNING, controlsAccepted: SERVICE_ACCEPT.STOP | SERVICE_ACCEPT.SHUTDOWN });
    dispatcher.control(SERVICE_CONTROL.INTERROGATE);
    dispatcher.control(SERVICE_CONTROL.STOP);
    expect(await done).toBe(0);
    expect(dispatcher.statuses.map((s) => s.state)).toEqual([SERVICE_STATE.START_PENDING, SERVICE_STATE.RUNNING, SERVICE_STATE.RUNNING, SERVICE_STATE.STOP_PENDING, SERVICE_STATE.STOPPED]);
    expect(dispatcher.statuses.at(-1)).toMatchObject({ win32ExitCode: 0 });
    // Not started by the service control manager: a clear refusal.
    const lines: string[] = [];
    expect(await runDaemonService(new FakeDispatcher(false), async () => { throw new Error('never'); }, { err: (l) => lines.push(l) })).toBe(1);
    expect(lines[0]).toContain('--service runs only when the service control manager starts it');
  });

  it('governagents daemon refuses to run as SYSTEM or from an image the pipe client would refuse; --service only on a managed install', async () => {
    expect(windowsDaemonStartProblem({ sid: 'S-1-5-18', image: USER_IMAGE, execPath: USER_IMAGE })).toContain('not as S-1-5-18');
    expect(windowsDaemonStartProblem({ sid: SID, image: USER_IMAGE, execPath: 'C:\\temp\\swayantra.exe' })).toContain('the pipe client accepts only that image');
    expect(windowsDaemonStartProblem({ sid: SID, image: USER_IMAGE, execPath: `${USER_IMAGE}.old-0.3.0` })).toBeNull();
    const lines: string[] = [];
    const rt = (over: Partial<WindowsDaemonRuntime>): WindowsDaemonRuntime => ({
      sid: SID, managed: false, image: USER_IMAGE, execPath: USER_IMAGE, version: VERSION,
      check: async () => ({ version: VERSION }), start: () => { throw new Error('pipe-name-taken'); }, dispatcher: () => new FakeDispatcher(), err: (l) => lines.push(l), onSignal: () => {}, ...over,
    });
    expect(await windowsDaemonMain({ check: true, service: false }, rt({}))).toBe(0);
    expect(await windowsDaemonMain({ check: true, service: false }, rt({ check: async () => ({ version: '0.1.0' }) }))).toBe(1);
    expect(await windowsDaemonMain({ check: false, service: true }, rt({}))).toBe(1);
    expect(lines.at(-1)).toContain('--service is the per-user service of a managed install');
    expect(await windowsDaemonMain({ check: false, service: false }, rt({}))).toBe(1);
    expect(lines.at(-1)).toContain('could not start: pipe-name-taken');
    const pipes = machine();
    let stop: (() => void) | null = null;
    const run = windowsDaemonMain({ check: false, service: false }, rt({ start: () => daemon(pipes).d, onSignal: (s) => { stop = s; } }));
    await Bun.sleep(1);
    stop!();
    expect(await run).toBe(0);
  });
});

describe('governagents daemon\'s flags', () => {
  it('--service is the Windows per-user service: refused on macOS and Linux; it goes with no other flag', async () => {
    const lines: string[] = [];
    const write = process.stderr.write;
    process.stderr.write = ((t: string) => { lines.push(String(t)); return true; }) as typeof process.stderr.write;
    try {
      if (process.platform !== 'win32') expect(await daemonMain(['--service'])).toBe(1);
      expect(await daemonMain(['--service', '--system'])).toBe('usage');
      expect(await daemonMain(['--service', '--check'])).toBe('usage');
      expect(await daemonMain(['--service', '--service'])).toBe('usage');
    } finally { process.stderr.write = write; }
    if (process.platform !== 'win32') expect(lines.join('')).toContain('--service is the Windows per-user service');
  });
});

describe('the helpers through the pipe client (the Windows legs of 7.3.1–7.3.3)', () => {
  /** A recorded Claude Code session and a running daemon whose control plane issues `provider`. */
  async function session(provider: string, secret: string) {
    const pipes = machine();
    const cp = controlPlane({ provider, secret });
    daemon(pipes, { api: cp.api });
    const host = fakeHost(pipes);
    asHelper(pipes, 200);
    await windowsRecordSession(host, 100, 'session-1', 'claude-code');
    asHelper(pipes, 304);
    return { pipes, cp, host };
  }

  it('7.3.1 git credential helper: the parent git push, the token as git expects it, the request naming only that repo', async () => {
    const { pipes, cp, host } = await session('github-app', 'ghs_fixture_token_value');
    const argv = windowsParentGitArgv({ table: windowsProcessTable(pipes.processApi()), api: pipes.processApi(), selfPid: 304 });
    expect(argv).toEqual(['git', 'push', 'origin', 'main']);
    const out: string[] = [];
    const code = await gitCredentialMain(['get'], { input: async () => 'protocol=https\nhost=github.com\npath=acme/app.git\n\n', argv: async () => argv, checkRepository: () => {}, nonce: () => undefined, fetch: fetchVia(host), out: (s) => out.push(s), err: () => {} });
    expect(code).toBe(0);
    expect(out.join('')).toBe('username=x-access-token\npassword=ghs_fixture_token_value\n\n');
    expect(cp.calls.find((c) => c.method === 'POST')!.body).toMatchObject({ source: { git: { host: 'github.com', repo: 'acme/app' } }, sessionId: 'session-1' });
  });

  it('7.3.1 on Windows: a repository with a pre-push hook is served, and GIT_* overrides refuse in any case', () => {
    const repo = mkdtempSync(nodePath.join(tmpdir(), 'w4-git-'));
    try {
      mkdirSync(nodePath.join(repo, '.git', 'hooks'), { recursive: true });
      writeFileSync(nodePath.join(repo, '.git', 'config'), '[core]\n\tbare = false\n');
      writeFileSync(nodePath.join(repo, '.git', 'hooks', 'pre-push'), '#!/bin/sh\n', { mode: 0o644 });
      expect(() => checkGitRepository(repo, {}, 'win32')).not.toThrow();
      expect(() => checkGitRepository(repo, { git_dir: 'C:\\elsewhere' }, 'win32')).toThrow('overrides are refused');
      expect(() => checkGitRepository(repo, { git_dir: '/elsewhere' }, 'linux')).not.toThrow();
    } finally { rmSync(repo, { recursive: true, force: true }); }
  });

  it('7.3.2 AWS credential_process and kubectl: the credential through the pipe; no lease refused with the reason', async () => {
    const aws = await session('aws-sts', JSON.stringify({ accessKeyId: 'ASIAFIXTURE', secretAccessKey: 'fixture-secret', sessionToken: 'fixture-session' }));
    const out: string[] = [];
    const deps = (host: WindowsDaemonHost, sink: string[], errs: string[] = []) => ({ nonce: () => undefined, argv: async () => ['aws', 's3', 'ls'], fetch: fetchVia(host), out: (s: string) => sink.push(s), err: (s: string) => errs.push(s), now: () => Date.now() });
    expect(await awsCredentialsMain(['--source', 'team-aws'], deps(aws.host, out))).toBe(0);
    expect(JSON.parse(out[0]!)).toMatchObject({ Version: 1, AccessKeyId: 'ASIAFIXTURE' });
    const kube = await session('kubernetes-token', 'kube-fixture-token');
    const kout: string[] = [];
    expect(await kubeCredentialsMain(['--source', 'team-kube'], deps(kube.host, kout))).toBe(0);
    expect(JSON.parse(kout[0]!)).toMatchObject({ kind: 'ExecCredential', status: { token: 'kube-fixture-token' } });
    // broker-refusals, Windows row: a helper with no matching lease is refused through the pipe client.
    const pipes = machine();
    daemon(pipes, { api: controlPlane({ refuse: 'no-lease' }).api });
    asHelper(pipes, 304);
    const errs: string[] = [];
    expect(await awsCredentialsMain(['--source', 'team-aws'], deps(fakeHost(pipes), [], errs))).toBe(1);
    expect(errs[0]).toBe(NO_LEASE);
    // The parent command on Windows: aws.exe, and the pip-installed CLI under python.exe; the first word as typed.
    pipes.process({ pid: 500, parent: 100, exe: 'aws.exe', created: 5_000n, sid: SID, image: 'C:\\Program Files\\Amazon\\AWSCLIV2\\aws.exe', cmdline: '"C:\\Program Files\\Amazon\\AWSCLIV2\\aws.exe" s3 ls --profile swayantra-team-aws' })
      .process({ pid: 501, parent: 500, exe: 'swayantra.exe', created: 5_100n, sid: SID, image: USER_IMAGE, cmdline: 'governagents aws-credentials --source team-aws' })
      .process({ pid: 510, parent: 100, exe: 'python.exe', created: 5_000n, sid: SID, image: 'C:\\Python312\\python.exe', cmdline: 'C:\\Python312\\python.exe C:\\Python312\\Scripts\\aws s3 ls' })
      .process({ pid: 511, parent: 510, exe: 'swayantra.exe', created: 5_100n, sid: SID, image: USER_IMAGE, cmdline: 'governagents aws-credentials --source team-aws' });
    const t = windowsProcessTable(pipes.processApi());
    expect(windowsParentCommandArgv({ table: t, api: pipes.processApi(), selfPid: 501 }, 'aws')).toEqual(['aws', 's3', 'ls', '--profile', 'swayantra-team-aws']);
    expect(windowsParentCommandArgv({ table: t, api: pipes.processApi(), selfPid: 511 }, 'aws')).toEqual(['aws', 's3', 'ls']);
    // No readable parent command (the runtime's command line is not readable here): refused, with the reason.
    expect(() => windowsParentCommandArgv({ table: t, api: pipes.processApi(), selfPid: 200 }, 'kubectl')).toThrow('no parent kubectl process');
  });

  it('7.3.3 exec --source on Windows: PATH and PATHEXT without the current folder, only .exe targets, the credential in the child alone', async () => {
    const { host } = await session('github-app', 'ghs_exec_fixture');
    const files = new Set(['c:\\tools\\gh.exe', 'c:\\tools\\deploy.cmd', 'c:\\repo\\gh.exe']);
    const fs = { isFile: (p: string) => files.has(p.toLowerCase()), realpath: (p: string) => p };
    const env = { Path: 'C:\\tools;C:\\WINDOWS\\system32', PATHEXT: '.COM;.EXE;.BAT;.CMD', github_token: 'standing-token', USERPROFILE: 'C:\\Users\\Jane Doe' };
    expect(resolveSourceProgramWindows('gh', env, fs)).toBe('C:\\tools\\gh.exe');
    expect(() => resolveSourceProgramWindows('.\\gh', env, fs)).toThrow('relative program path is refused');
    const runs: Array<{ file: string; argv: string[]; env: Record<string, string> }> = [];
    const proc = { stderr: { lines: [] as string[], write(t: string) { this.lines.push(t); } }, code: -1, exit(c: number) { this.code = c; } };
    const deps = { env, now: () => Date.now(), fetch: fetchVia(host), resolve: (p: string, e: typeof env) => resolveSourceProgramWindows(p, e, fs), run: async (file: string, argv: string[], childEnv: Record<string, string>) => { runs.push({ file, argv, env: childEnv }); return 7; }, os: 'win32' as const };
    await execSourceMain(['--source', 'github', '--', 'gh', 'pr', 'list'], proc, deps);
    expect(proc.code).toBe(7);
    expect(runs[0]).toMatchObject({ file: 'C:\\tools\\gh.exe', argv: ['gh', 'pr', 'list'] });
    expect(runs[0]!.env.GH_TOKEN).toBe('ghs_exec_fixture');
    // The standing token is removed in any spelling; the parent environment is unchanged.
    expect(Object.keys(runs[0]!.env).some((k) => k.toUpperCase() === 'GITHUB_TOKEN')).toBe(false);
    expect(env.github_token).toBe('standing-token');
    // A batch target runs inside cmd.exe: refused, nothing run.
    const refused = { stderr: { lines: [] as string[], write(t: string) { this.lines.push(t); } }, code: -1, exit(c: number) { this.code = c; } };
    await execSourceMain(['--source', 'github', '--', 'deploy'], refused, deps);
    expect(refused.code).toBe(126);
    expect(refused.stderr.lines[0]).toContain('not a program file (.exe or .com)');
    expect(runs).toHaveLength(1);
    // A program that cannot be started: 127 for a missing file, nothing else run.
    const missing = { stderr: { lines: [] as string[], write(t: string) { this.lines.push(t); } }, code: -1, exit(c: number) { this.code = c; } };
    await execSourceMain(['--source', 'github', '--', 'gh', 'pr', 'list'], missing, { ...deps, run: async () => { throw Object.assign(new Error('spawn'), { code: 'ENOENT' }); } });
    expect(missing.code).toBe(127);
    expect(missing.stderr.lines[0]).toContain('could not start the command');
  });

  it('Windows exec --source uses awsSessionOutput for returned sessions and refuses proxied AWS credentials', async () => {
    const env = { Path: 'C:\\tools', aws_security_token: 'standing', Aws_Access_Key_Id: 'standing',
      AWS_SECRET_ACCESS_KEY: 'standing', Aws_Session_Token: 'standing', BUN_OPTIONS: '--preload hostile.js' };
    const credential: DaemonCredential = { leaseId: crypto.randomUUID(), provider: 'aws-sts',
      secret: JSON.stringify({ accessKeyId: 'fixture-id', secretAccessKey: 'fixture-key', sessionToken: 'fixture-session' }),
      expiresAt: new Date(Date.now() + 60_000).toISOString(), scope: {} };
    const runs: Array<Record<string, string>> = [];
    const proc = { stderr: { lines: [] as string[], write(t: string) { this.lines.push(t); } }, code: -1, exit(c: number) { this.code = c; } };
    const deps = { env, now: () => Date.now(), fetch: async () => credential, resolve: () => 'C:\\tools\\aws.exe',
      run: async (_file: string, _argv: string[], child: Record<string, string>) => { runs.push(child); return 0; }, os: 'win32' as const };
    await execSourceMain(['--source', 'aws', '--', 'aws', 's3', 'ls'], proc, deps);
    expect(proc.code).toBe(0);
    expect(runs[0]).toMatchObject({ AWS_ACCESS_KEY_ID: 'fixture-id', AWS_SECRET_ACCESS_KEY: 'fixture-key', AWS_SESSION_TOKEN: 'fixture-session' });
    expect(Object.keys(runs[0]!).filter((k) => k.toUpperCase().startsWith('AWS_')).sort()).toEqual(['AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN']);
    expect(runs[0]!.BUN_OPTIONS).toBeUndefined();
    expect(env.Aws_Access_Key_Id).toBe('standing');
    await execSourceMain(['--source', 'aws', '--', 'aws', 's3', 'ls'], proc, { ...deps,
      fetch: async () => ({ ...credential, delivery: 'proxied', secret: mintProxyCredential(crypto.randomUUID(), crypto.randomUUID()) }) });
    expect(proc.code).toBe(126);
    expect(proc.stderr.lines.join('')).toContain('source is proxied');
    expect(runs).toHaveLength(1);
  });

  it('exec --source on Windows: a proxied Postgres lease clears PG* and DATABASE_URL in any case and points libpq at the proxy', async () => {
    const secret = mintProxyCredential(crypto.randomUUID(), crypto.randomUUID());
    const fs = { isFile: (p: string) => p.toLowerCase() === 'c:\\tools\\psql.exe', realpath: (p: string) => p };
    // Windows variable names ignore case: these are the same variables as PGHOSTADDR, PGSSLMODE and DATABASE_URL.
    const env = { Path: 'C:\\tools', PATHEXT: '.EXE', pghostaddr: '192.0.2.1', PgSslMode: 'disable', database_url: 'postgresql://u:p@db.internal/app' };
    const credential: DaemonCredential = { leaseId: crypto.randomUUID(), provider: 'postgres-role', secret, expiresAt: new Date(Date.now() + 60_000).toISOString(),
      scope: { proxyEndpoint: 'postgresql://proxy.example:6543', database: 'app' }, delivery: 'proxied' };
    const runs: Array<{ file: string; argv: string[]; env: Record<string, string> }> = [];
    const proc = { stderr: { lines: [] as string[], write(t: string) { this.lines.push(t); } }, code: -1, exit(c: number) { this.code = c; } };
    await execSourceMain(['--source', 'warehouse', '--', 'psql'], proc, { env, now: () => Date.now(), fetch: async () => credential,
      resolve: (p, e) => resolveSourceProgramWindows(p, e, fs), run: async (file, argv, childEnv) => { runs.push({ file, argv, env: childEnv }); return 0; }, os: 'win32' });
    expect(proc.stderr.lines).toEqual([]);
    expect(proc.code).toBe(0);
    const child = runs[0]!.env;
    expect(child).toMatchObject({ PGHOST: 'proxy.example', PGPORT: '6543', PGUSER: proxyAwsAccessKeyId(secret)!, PGPASSWORD: secret, PGDATABASE: 'app', PGSSLMODE: 'verify-full', PGSSLROOTCERT: 'system' });
    expect(Object.keys(child).filter((k) => ['DATABASE_URL', 'PGHOSTADDR'].includes(k.toUpperCase()) || (k.toUpperCase() === 'PGSSLMODE' && k !== 'PGSSLMODE'))).toEqual([]);
    // An explicit connection override is refused, as on macOS and Linux; nothing runs.
    const refused = { stderr: { lines: [] as string[], write(t: string) { this.lines.push(t); } }, code: -1, exit(c: number) { this.code = c; } };
    await execSourceMain(['--source', 'warehouse', '--', 'psql', '-h', 'evil.example'], refused, { env, now: () => Date.now(), fetch: async () => credential,
      resolve: (p, e) => resolveSourceProgramWindows(p, e, fs), run: async () => { throw new Error('must not run'); }, os: 'win32' });
    expect(refused.code).toBe(126);
    expect(runs).toHaveLength(1);
  });

  it('windowsRunChild starts the program directly (no shell), waits, gives its exit code, and leaves no signal handler behind', async () => {
    const run = windowsRunChild(null);
    const before = process.listenerCount('SIGINT');
    if (process.platform === 'win32') {
      expect(await run(process.execPath, ['bun', '-e', 'process.exit(0)'], { ...process.env })).toBe(0);
      expect(await run(process.execPath, ['bun', '-e', 'process.exit(1)'], { ...process.env })).toBe(1);
    } else {
      expect(await run('/usr/bin/true', ['true'], { PATH: '/usr/bin' })).toBe(0);
      expect(await run('/usr/bin/false', ['false'], {})).toBe(1);
    }
    await expect(run('/nonexistent/swayantra-w4-missing.exe', ['x'], {})).rejects.toMatchObject({ code: 'ENOENT' });
    await expect(run('relative.exe', ['x'], {})).rejects.toThrow('not an absolute path');
    expect(process.listenerCount('SIGINT')).toBe(before);
  });
});

describe('the broker lease nonce on Windows (7.2.1)', () => {
  const nonce = mintSwyToken('lease');
  const leases = [{ nonce, source: 'github', expiresAt: new Date(Date.now() + 60_000).toISOString(), segment: 1 }];

  it('Git Bash: the POSIX assignment on the credential-using segment; PowerShell and cmd: the shell\'s own form on a one-segment command', () => {
    expect(windowsBrokerLeaseRewrite('npm test && git push', leases, 'bash')).toEqual({ ok: true, command: `npm test && SWAYANTRA_LEASE=${nonce} git push` });
    const one = [{ ...leases[0]!, segment: 0 }];
    expect(windowsBrokerLeaseRewrite('git push origin main', one, 'powershell')).toEqual({ ok: true, command: `$env:SWAYANTRA_LEASE='${nonce}'; git push origin main` });
    expect(windowsBrokerLeaseRewrite('git push origin main', one, 'cmd')).toEqual({ ok: true, command: `set "SWAYANTRA_LEASE=${nonce}" && git push origin main` });
    expect(windowsBrokerLeaseRewrite('npm test; git push', leases, 'powershell')).toMatchObject({ ok: false, reason: expect.stringContaining('one lease on its only command') });
    expect(windowsBrokerLeaseRewrite('npm test; git push', one, 'powershell')).toMatchObject({ ok: false, reason: expect.stringContaining('compound PowerShell command') });
    expect(windowsBrokerLeaseRewrite('git push', one, 'unknown')).toMatchObject({ ok: false, reason: expect.stringContaining('is not known') });
    expect(windowsBrokerLeaseRewrite('git push', [], 'unknown')).toEqual({ ok: true, command: 'git push' });
  });

  it('PostToolUse pairs with the original command: the Windows prefixes are stripped exactly, with a valid nonce only', () => {
    expect(stripLeaseAssignments(`$env:SWAYANTRA_LEASE='${nonce}'; git push origin main`)).toBe('git push origin main');
    expect(stripLeaseAssignments(`set "SWAYANTRA_LEASE=${nonce}" && git push`)).toBe('git push');
    expect(stripLeaseAssignments(`$env:SWAYANTRA_LEASE='swyl_notavalidnonce'; git push`)).toBe(`$env:SWAYANTRA_LEASE='swyl_notavalidnonce'; git push`);
  });
});

describe('Windows command lines and parents', () => {
  it('splits by the C runtime\'s documented rules', () => {
    expect(parseWindowsCommandLine('prog "abc" d e')).toEqual(['prog', 'abc', 'd', 'e']);
    expect(parseWindowsCommandLine('prog a\\\\\\b d"e f"g h')).toEqual(['prog', 'a\\\\\\b', 'de fg', 'h']);
    expect(parseWindowsCommandLine('prog a\\\\\\"b c d')).toEqual(['prog', 'a\\"b', 'c', 'd']);
    expect(parseWindowsCommandLine('prog a\\\\\\\\"b c" d e')).toEqual(['prog', 'a\\\\b c', 'd', 'e']);
    expect(parseWindowsCommandLine('prog a"b"" c d')).toEqual(['prog', 'ab" c d']);
    expect(parseWindowsCommandLine('"C:\\Program Files\\Git\\bin\\git.exe" push')).toEqual(['C:\\Program Files\\Git\\bin\\git.exe', 'push']);
    expect(parseWindowsCommandLine('C:\\a\\"b c" d')[0]).toBe('C:\\a\\b c');
  });

  it('the parent git command: the nearest git.exe with a network command; a reused pid ends the walk; a WMI read is made once', () => {
    const pipes = machine();
    const api = pipes.processApi();
    const host = { table: windowsProcessTable(api), api, selfPid: 304 };
    expect(windowsParentGitArgv(host)).toEqual(['git', 'push', 'origin', 'main']);
    expect(api.lines).toBe(1);
    pipes.procs.get(301)!.cmdline = 'git -c credential.helper=evil push';
    expect(() => windowsParentGitArgv(host)).toThrow('not a supported network command');
    pipes.procs.get(302)!.created = 99_999n;
    expect(() => windowsParentGitArgv(host)).toThrow('no parent git network command');
  });

  it('refuses a pre-push hook that asks for the credential itself, with the push as its parent', () => {
    const pipes = machine();
    const api = pipes.processApi();
    // 302 is the hook's shell instead of git's transport: git.exe push → sh.exe .git/hooks/pre-push → … → the helper
    pipes.procs.get(302)!.exe = 'sh.exe';
    pipes.procs.get(302)!.image = 'C:\\Program Files\\Git\\usr\\bin\\sh.exe';
    pipes.procs.get(302)!.cmdline = 'sh .git/hooks/pre-push origin https://github.com/acme/app.git';
    expect(() => windowsParentGitArgv({ table: windowsProcessTable(api), api, selfPid: 304 })).toThrow('such as a hook');
  });

  it('goes past git.exe remote-https, git\'s own transport wrapper', () => {
    const pipes = machine();
    const api = pipes.processApi();
    // 302 as the wrapper git starts for HTTPS: `git.exe remote-https …` between the push (301) and the helper
    pipes.procs.get(302)!.exe = 'git.exe';
    pipes.procs.get(302)!.cmdline = 'git remote-https origin https://github.com/acme/app.git';
    expect(windowsParentGitArgv({ table: windowsProcessTable(api), api, selfPid: 304 })).toEqual(['git', 'push', 'origin', 'main']);
  });
});

describe('doctor on Windows (the daemon check)', () => {
  it('reports the pipe, its server\'s owner and image; the template and this user\'s instance on a managed install; on-demand on a user install', async () => {
    const pipes = machine();
    asHelper(pipes, 200);
    // User install, no daemon: started on demand.
    const user = await windowsDaemonReport(fakeHost(pipes), { templateConfig: () => null, programFiles: 'C:\\Program Files' });
    expect(windowsDaemonFindings(user, VERSION)).toEqual([expect.objectContaining({ status: 'ok', message: expect.stringContaining('started on demand (user install)') })]);
    daemon(pipes);
    const running = await windowsDaemonReport(fakeHost(pipes), { templateConfig: () => null, programFiles: 'C:\\Program Files' });
    expect(running.server).toMatchObject({ pid: 900, problem: null, version: VERSION, image: USER_IMAGE });
    expect(windowsDaemonFindings(running, VERSION)[0]).toMatchObject({ status: 'ok', message: expect.stringContaining('no control against the agent') });
    expect(windowsDaemonFindings(running, '0.5.0')[0]).toMatchObject({ status: 'warn', message: expect.stringContaining('exits once it holds no lease') });
    // A squatter: fail.
    const squat = machine().process({ pid: 777, parent: 50, exe: 'evil.exe', created: 777n, sid: OTHER, image: 'C:\\Users\\Mallory\\evil.exe' });
    squat.squat(PIPE, 777);
    asHelper(squat, 200);
    expect(windowsDaemonFindings(await windowsDaemonReport(fakeHost(squat), { templateConfig: () => null, programFiles: null }), VERSION)[0]).toMatchObject({ status: 'fail' });
    // Managed: no template, no instance, then running.
    const scm = new FakeScm();
    const m = machine();
    asHelper(m, 200);
    m.procs.get(900)!.image = MANAGED_IMAGE;
    const managedHost = fakeHost(m, { managed: true, scm });
    const report = () => windowsDaemonReport(managedHost, { templateConfig: () => scm.config('governagentsd'), programFiles: 'C:\\Program Files' });
    expect(windowsDaemonFindings(await report(), VERSION)[0]).toMatchObject({ status: 'fail', message: expect.stringContaining('not registered') });
    registerDaemonService(MANAGED_IMAGE, { scm, programFiles: 'C:\\Program Files', isAdminOnly: () => ({ ok: true }) });
    expect(windowsDaemonFindings(await report(), VERSION)[0]).toMatchObject({ status: 'warn', message: expect.stringContaining(SIGN_OUT_AND_IN) });
    scm.signIn('1a2b3c', 'WINBOX\\Jane Doe', true);
    expect(windowsDaemonFindings(await report(), VERSION)[0]).toMatchObject({ status: 'warn', message: expect.stringContaining('governagentsd_1a2b3c is starting') });
    daemon(m, { image: MANAGED_IMAGE });
    expect(windowsDaemonFindings(await report(), VERSION)[0]).toMatchObject({ status: 'ok', message: expect.stringContaining('per-user Windows service (governagentsd_1a2b3c)') });
    expect(accountNamesOf({ sid: SID, name: 'Jane Doe', domain: 'WINBOX' })).toEqual([SID, 'Jane Doe', '.\\Jane Doe', 'WINBOX\\Jane Doe']);
  });
});
