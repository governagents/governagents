/**
 * `governagentsd` on a real Windows host ("Windows job, behind the guard"). Skipped
 * on macOS and Linux (`windowsTestsEnabled`; `EXPECT_WINDOWS_SUITES=1` makes a non-Windows run fail instead), and each
 * suite writes its marker for the `windows` job's count. The daemon under test is `helpers/daemon-stub-windows.ts`:
 * the real daemon, pipe and process table over `bun:ffi`, with a stub control plane, run from a copy of Bun named
 * `swayantra.exe` so the pipe client's image check sees the daemon's name. Each test uses a pipe name of its own.
 *
 * The service suite changes the machine (a template under `C:\Program Files\GovernAgents\`, a temporary own-process
 * service), so it runs only where the job sets `SWAYANTRA_WINDOWS_SERVICE_TESTS=1` (the elevated GitHub runner); the
 * job's marker list expects it, so a job that forgets the variable fails.
 *
 * Every module with `bun:ffi` is imported inside the tests, so a non-Windows run never evaluates it.
 */
import { afterAll, describe, expect, it, setDefaultTimeout } from 'bun:test';
import { spawn, type ChildProcess } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, realpathSync, renameSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { describeWindows, windowsTestsEnabled } from './windows-guard';

const W = path.win32;
// Starting copied executables, SCM calls and named-pipe image verification can
// exceed Bun's 5 s default on a busy hosted Windows runner. The operations
// themselves retain their tighter internal timeouts below.
setDefaultTimeout(30_000);
const STUB = path.join(import.meta.dir, 'helpers', 'daemon-stub-windows.ts');
const root = windowsTestsEnabled() ? realpathSync.native(mkdtempSync(path.join(tmpdir(), 'sway-w4-'))) : '';
const children: ChildProcess[] = [];
afterAll(async () => {
  for (const c of children) { try { c.kill(); } catch { /* gone */ } }
  // `kill()` is asynchronous on Windows. Wait for copied Bun executables and
  // named-pipe handles to close before removing their parent directory; Defender
  // may briefly retain a freshly copied executable too.
  for (let i = 0; i < 100 && children.some((c) => c.exitCode === null && c.signalCode === null); i += 1) await Bun.sleep(50);
  if (!root) return;
  for (let i = 0; ; i += 1) {
    try { rmSync(root, { recursive: true, force: true }); break; }
    catch (e) { if (i >= 200) throw e; await Bun.sleep(50); }
  }
});

let n = 0;
const pipeName = () => `\\\\.\\pipe\\governagents-w4-test-${process.pid}-${(n += 1)}`;
/** A folder with a copy of Bun named `swayantra.exe`. */
function installDir(name: string): string {
  const dir = W.join(root, name);
  mkdirSync(dir, { recursive: true });
  copyFileSync(process.execPath, W.join(dir, 'swayantra.exe'));
  return dir;
}
/** Starts the stub daemon from `dir\swayantra.exe` and resolves once it printed `ready` (or rejects with its stderr). */
function startStub(dir: string, pipe: string, extra: string[] = []): Promise<{ child: ChildProcess; out: string[]; exit: Promise<number> }> {
  const child = spawn(W.join(dir, 'swayantra.exe'), [STUB, '--pipe', pipe, ...extra], { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
  children.push(child);
  const out: string[] = [];
  let err = '';
  const exit = new Promise<number>((r) => child.once('exit', (code) => r(code ?? 1)));
  return new Promise((resolve, reject) => {
    child.stdout!.on('data', (b: Buffer) => { for (const l of b.toString().split(/\r?\n/)) if (l) out.push(l); if (out.includes('ready')) resolve({ child, out, exit }); });
    child.stderr!.on('data', (b: Buffer) => { err += b.toString(); });
    void exit.then((code) => reject(new Error(`stub exited ${code}: ${err}`)));
  });
}

async function host() {
  const [{ loadHostPlatform }, ffi] = await Promise.all([import('../src/platform/host'), import('../src/daemon/windows-ffi')]);
  const h = await loadHostPlatform('win32');
  if (!h.ok || !h.platform) throw new Error('the Windows platform layer did not load');
  const win = h.platform as import('../src/platform/windows').WindowsPlatform;
  return { win, ffi, sid: win.userSid() };
}

/**
 * `renameSync`, retried as `update` retries its moves (`moveRetrying`: `DEFAULT_MOVE_ATTEMPTS` tries, `MOVE_RETRY_SLEEP_MS`
 * apart) while Windows says the file is in use. Without it, a scanner holding the just-started image made the rename fail
 * with EBUSY on a hosted runner, although the update itself would have retried.
 */
async function renameWhileInUse(from: string, to: string): Promise<void> {
  const { DEFAULT_MOVE_ATTEMPTS, MOVE_RETRY_SLEEP_MS } = await import('../src/release/update-windows');
  for (let i = 1; ; i += 1) {
    try { renameSync(from, to); return; }
    catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (i >= DEFAULT_MOVE_ATTEMPTS || !(code === 'EBUSY' || code === 'EPERM' || code === 'EACCES')) throw e;
      await Bun.sleep(MOVE_RETRY_SLEEP_MS);
    }
  }
}

describeWindows('daemon-windows: the pipe and the helpers on Windows', () => {
  it('a second server on the same pipe name fails (FILE_FLAG_FIRST_PIPE_INSTANCE)', async () => {
    const { ffi, sid } = await host();
    const { daemonPipeSddl } = await import('../src/daemon/windows-pipe');
    const api = ffi.loadPipeServerApi();
    const name = pipeName();
    const first = api.create(name, daemonPipeSddl(sid), true);
    try {
      expect(() => api.create(name, daemonPipeSddl(sid), true)).toThrow(expect.objectContaining({ code: 5 }));
    } finally { first.close(); }
  });

  it('a pipe pre-created by a different process makes the daemon exit with a clear error, and the pipe client refuses that server', async () => {
    const { ffi, sid } = await host();
    const { daemonPipeSddl, windowsPipeExchange } = await import('../src/daemon/windows-pipe');
    const name = pipeName();
    const squat = ffi.loadPipeServerApi().create(name, daemonPipeSddl(sid), true);
    try {
      await expect(startStub(installDir('squatted'), name)).rejects.toThrow(/already exists: another process holds that pipe name/);
      // This test process (bun.exe, not swayantra.exe) holds the name: the client refuses it before sending anything.
      squat.pollConnect();
      await expect(windowsPipeExchange({ api: ffi.loadPipeClientApi(), ids: ffi.loadProcessIdentity(), sid, installDirs: [W.join(root, 'squatted')], pipeName: name }, undefined, 2_000)).rejects.toThrow(/not governagents.exe or swayantra.exe from/);
    } finally { squat.close(); }
  });

  it('the pipe client refuses a server started from a binary outside the install folders', async () => {
    const { ffi, sid } = await host();
    const { windowsPipeExchange } = await import('../src/daemon/windows-pipe');
    const name = pipeName();
    const stub = await startStub(installDir('elsewhere'), name);
    await expect(windowsPipeExchange({ api: ffi.loadPipeClientApi(), ids: ffi.loadProcessIdentity(), sid, installDirs: [W.join(root, 'install-a')], pipeName: name }, undefined, 2_000)).rejects.toThrow(/not governagents.exe or swayantra.exe from/);
    stub.child.kill();
  });

  it('a lease-bound fetch round trip works against the stub server, and the credential is cached for the lease\'s life; no lease is refused (broker-refusals, Windows row)', async () => {
    const { ffi, sid } = await host();
    const { windowsPipeExchange } = await import('../src/daemon/windows-pipe');
    const { NO_LEASE } = await import('../src/daemon/protocol');
    const dir = installDir('install-b');
    const name = pipeName();
    const stub = await startStub(dir, name);
    const client = { api: ffi.loadPipeClientApi(), ids: ffi.loadProcessIdentity(), sid, installDirs: [dir], pipeName: name };
    const fetch = { op: 'fetch' as const, source: 'team-aws', argv: ['aws', 's3', 'ls'] };
    // No session recorded for this process: refused with the reason, no control-plane call.
    expect(await windowsPipeExchange(client, fetch, 5_000)).toMatchObject({ ok: false, code: 'no-lease', message: NO_LEASE });
    // This process records its parent as the runtime (the hook's record-session), then fetches twice.
    expect(await windowsPipeExchange(client, { op: 'record-session', sessionId: 'w4-session', runtimePid: process.ppid, runtime: 'claude-code' }, 5_000)).toMatchObject({ ok: true });
    const a = await windowsPipeExchange(client, fetch, 5_000);
    const b = await windowsPipeExchange(client, fetch, 5_000);
    expect(a).toMatchObject({ ok: true, credential: { provider: 'aws-sts' } });
    expect(b).toMatchObject({ ok: true, credential: { leaseId: (a as { credential: { leaseId: string } }).credential.leaseId } });
    // Pipe exchanges are synchronous FFI calls: let the child stdout event reach the parent before asserting it.
    if (!stub.out.some((l) => l.startsWith('fetch '))) await new Promise<void>((resolve) => stub.child.stdout!.once('data', () => resolve()));
    expect(stub.out.filter((l) => l.startsWith('fetch '))).toEqual(['fetch 1']);
    stub.child.kill();
  });

  it('on-demand start works when the pipe is missing (user install); after an update the old daemon still serves, and once it exits the next start runs the new binary', async () => {
    const { ffi, sid } = await host();
    const { windowsDaemonRequest } = await import('../src/daemon/windows-client');
    const dir = installDir('install-c');
    const image = W.join(dir, 'swayantra.exe');
    const name = pipeName();
    let started = 0;
    let daemonExit: Promise<number> | undefined;
    const daemonHost = {
      ...ffi.windowsDaemonHost((await host()).win), image, managed: false, pipeName: name,
      // Each test owns a distinct pipe and image: no shared real-account start stamp.
      mayStart: () => true,
      // The client starts `image daemon`; here the stub at that image (its environment is the client's: SystemRoot only).
      spawnDetached: (img: string, _args: readonly string[], env: Record<string, string>) => {
        started += 1;
        const c = spawn(img, [STUB, '--pipe', name, '--image-check-ms', '200'], { detached: true, stdio: 'ignore', windowsHide: true, env: { ...env, TEMP: tmpdir() } });
        daemonExit = new Promise((resolve) => c.once('exit', (code) => resolve(code ?? 1)));
        children.push(c);
        c.unref();
      },
    };
    expect(await windowsDaemonRequest(daemonHost, undefined, { timeoutMs: 15_000, start: 'wait' })).toEqual({ version: 'stub' });
    expect(started).toBe(1);
    // `update` renames the running image aside and moves a new one in (the order), retrying while Windows reports the
    // file in use (Defender may still be reading the image the stub just started): `moveRetrying` in update-windows.ts.
    await renameWhileInUse(image, `${image}.old-w4test`);
    copyFileSync(process.execPath, image);
    const ids = ffi.loadProcessIdentity();
    const { windowsPipeExchange } = await import('../src/daemon/windows-pipe');
    // The old daemon still answers (its `.old-*` image is accepted) until it exits, idle, within the image check.
    let answered = 0;
    try { await windowsPipeExchange({ api: daemonHost.pipe, ids, sid, installDirs: [dir], pipeName: name }, undefined, 2_000); answered += 1; } catch { /* it may have exited already */ }
    // Observe the daemon's exit, rather than repeatedly opening and abandoning
    // pipe handshakes. Those probes keep the daemon non-idle and race its listener.
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const exited = await Promise.race([daemonExit!, new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error('the renamed daemon did not exit within 5000 ms')), 5_000); })]);
      expect(exited).toBe(3);
    } finally { clearTimeout(timer); }
    expect(await windowsDaemonRequest(daemonHost, undefined, { timeoutMs: 15_000, start: 'wait' })).toEqual({ version: 'stub' });
    expect(started).toBe(2);
    expect(answered).toBeLessThanOrEqual(1);
    const end = ffi.loadPipeClientApi().open(name, 2_000)!;
    expect(ids.imagePath(end.serverPid())!.toLowerCase()).toBe(image.toLowerCase());
    end.close();
  });

  it('the helpers reach the daemon through the pipe client: an AWS helper with no lease is refused, with the reason', async () => {
    const { ffi, sid } = await host();
    const { windowsHelperRequest } = await import('../src/daemon/windows-client');
    const { awsCredentialsMain } = await import('../src/helpers/aws-credential-process');
    const { NO_LEASE } = await import('../src/daemon/protocol');
    const dir = installDir('install-d');
    const name = pipeName();
    const stub = await startStub(dir, name);
    const daemonHost = { ...ffi.windowsDaemonHost((await host()).win), image: W.join(dir, 'swayantra.exe'), managed: false, pipeName: name, sid };
    const errs: string[] = [];
    const code = await awsCredentialsMain(['--source', 'team-aws'], {
      nonce: () => undefined, argv: async () => ['aws', 's3', 'ls'], now: () => Date.now(), out: () => {}, err: (s) => errs.push(s),
      fetch: async (request) => { const r = await windowsHelperRequest(daemonHost, request, 5_000); if (!('ok' in r) || !r.ok || !r.credential) throw new Error('ok' in r && !r.ok ? r.message : NO_LEASE); return r.credential; },
    });
    expect(code).toBe(1);
    expect(errs[0]).toBe(NO_LEASE);
    stub.child.kill();
  });
});

const serviceSuite = process.env.SWAYANTRA_WINDOWS_SERVICE_TESTS === '1' ? describeWindows : (name: string, fn: () => void) => describe.skip(name, fn);

serviceSuite('daemon-windows: the per-user service on an elevated runner', () => {
  it('registers and unregisters the template with the quoted image path', async () => {
    const { ffi, win } = await host();
    const { registerDaemonService, unregisterDaemonService, daemonTemplateProblem, SERVICE_USER_OWN_PROCESS } = await import('../src/platform/service-windows');
    const { ADMIN_ONLY_DIR_SDDL } = await import('../src/platform/windows-acl');
    const programFiles = win.programFilesDir();
    const folder = W.join(programFiles, 'GovernAgents');
    const scm = ffi.loadScmApi();
    if (scm.config('governagentsd') !== null) throw new Error('a governagentsd service is already registered on this machine; this suite runs on a clean runner');
    const { loadWin32 } = await import('../src/platform/win32-ffi');
    expect(loadWin32().createDirectory(folder, ADMIN_ONLY_DIR_SDDL)).toBe(true);
    try {
      copyFileSync(process.execPath, W.join(folder, 'governagents.exe'));
      // A copied file belongs to the copying user; the managed installer takes ownership too.
      (await import('../src/managed/windows-managed-ffi')).loadElevatedApi().takeOwnership(W.join(folder, 'governagents.exe'));
      const r = registerDaemonService(W.join(folder, 'governagents.exe'), { scm, programFiles, isAdminOnly: (p) => win.isAdminOnly(p) });
      expect(r).toMatchObject({ ok: true, created: true, commandLine: `"${W.join(folder, 'governagents.exe')}" daemon --service` });
      const config = scm.config('governagentsd')!;
      expect(config.type & SERVICE_USER_OWN_PROCESS).toBe(SERVICE_USER_OWN_PROCESS);
      expect(daemonTemplateProblem(config, programFiles)).toBeNull();
      expect(scm.failure('governagentsd')).toMatchObject({ onNonCrash: true });
      expect(unregisterDaemonService({ scm })).toMatchObject({ ok: true, deleted: true });
      expect(scm.config('governagentsd')).toBeNull();
    } finally { rmSync(folder, { recursive: true, force: true }); }
  });

  it('the service entry point starts, reports running and stops through the service control manager (a temporary own-process service; the bun:ffi callback check)', async () => {
    const { ffi } = await host();
    const dir = installDir('service-entry');
    const scm = ffi.loadScmApi();
    const name = `swayantra-w4-entry-${process.pid}`;
    scm.create(name, { type: 0x10, start: 0x3, errorControl: 0x1, binaryPath: `"${W.join(dir, 'swayantra.exe')}" "${STUB}" --mode service-entry`, display: 'Govern Agents entry-point test' });
    try {
      scm.start(name);
      let running = false;
      for (let i = 0; i < 100 && !running; i += 1) { running = scm.list(name).some((s) => s.name === name && s.running); if (!running) await Bun.sleep(100); }
      expect(running).toBe(true);
      scm.stop(name);
      let stopped = false;
      for (let i = 0; i < 100 && !stopped; i += 1) { stopped = !scm.list(name).some((s) => s.name === name && s.running); if (!stopped) await Bun.sleep(100); }
      expect(stopped).toBe(true);
    } finally { scm.remove(name); }
  });
});
