/**
 * The Windows managed install on a real Windows host (the `windows` CI job, behind the guard):
 *
 *   - the calls the installer adds, over `bun:ffi`: the token's elevation and Administrators membership, the profile
 *     list and `LookupAccountSidW`, `RemoveDirectoryW` on a real junction (the link goes, its target stays) and
 *     `GetFinalPathNameByHandleW` through one;
 *   - on the elevated runner (`SWAYANTRA_WINDOWS_SERVICE_TESTS=1`), a real managed install of the compiled build
 *     (`SWAYANTRA_SPAWN_TEST_RELEASE_BINARY`) into `C:\Program Files\GovernAgents` against a stub control plane, with a
 *     real junction at `C:\ProgramData\GovernAgents` pointing at a decoy folder first: the decoy's contents and DACL are
 *     unchanged afterwards and the junction is gone; then, as a standard local user the test creates, writes to the
 *     binary folder, the machine config, another account's key and the fleet token fail, and reading the fleet token
 *     fails; `uninstall --managed` leaves nothing behind but files scheduled for the restart.
 *   Skipped on macOS and Linux (`describeWindows`), and fails there when `EXPECT_WINDOWS_SUITES=1` promises it ran.
 * Not run yet: this file is written for the Windows job, which is live.
 */
import { afterAll, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { mintSwyToken } from '@governagents/agent-identity/token-family';
import { describeWindows, windowsTestsEnabled } from '../windows-guard';

const W = path.win32;
const SERVICE_TESTS = process.env.SWAYANTRA_WINDOWS_SERVICE_TESTS === '1';
const RELEASE_BINARY = process.env.SWAYANTRA_SPAWN_TEST_RELEASE_BINARY ?? '';
const RELEASE_SCRIPTS = path.resolve(import.meta.dir, '../../../../scripts/release');

const run = (file: string, args: string[]) => spawnSync(file, args, { encoding: 'utf8', windowsHide: true, timeout: 60_000 });
const ps = (script: string) => run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script]);

describeWindows('install-windows-ffi: the managed installer\'s calls on Windows', () => {
  const tmp = windowsTestsEnabled() ? realpathSync.native(mkdtempSync(W.join(os.tmpdir(), 'swy-w5a-'))) : '';
  afterAll(() => { try { if (tmp) rmSync(tmp, { recursive: true, force: true }); } catch { /* the runner is discarded */ } });

  it('the token, the profile list and LookupAccountSidW', async () => {
    const { windowsManagedHost } = await import('../../src/managed/windows-managed-ffi');
    const host = await windowsManagedHost();
    const t = host.token();
    expect(typeof t.elevated).toBe('boolean');
    const me = host.platform.userSid();
    const profiles = host.profiles();
    expect(profiles.some((p) => p.sid.toUpperCase() === me.toUpperCase() && p.profilePath !== null)).toBe(true);
    expect(profiles.some((p) => p.sid === 'S-1-5-18')).toBe(true);
    expect(host.lookupSid(me)?.name.toLowerCase()).toBe(os.userInfo().username.toLowerCase());
    expect(host.tasks.query('\\GovernAgents\\NoSuchTask')).toBeNull();
  });

  it('The registry over bun:ffi reads a value, lists a key, and reads a key\'s security descriptor', async () => {
    const { loadRegistryApi } = await import('../../src/platform/registry-ffi');
    const r = loadRegistryApi();
    const key = 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion';
    expect(r.get('HKLM', key, 'ProductName')).toMatchObject({ type: 'REG_SZ' });
    expect(r.get('HKLM', key, 'GovernAgentsNoSuchValue')).toBeNull();
    expect(r.names('HKLM', key)).toEqual(expect.arrayContaining(['ProductName']));
    expect(r.names('HKLM', 'SOFTWARE\\GovernAgentsNoSuchKey')).toBeNull();
    expect(r.keySddl('HKLM', 'SOFTWARE\\Policies')).toMatch(/^O:/);
  });

  it('RemoveDirectoryW removes a junction, never its target; GetFinalPathNameByHandleW follows it', async () => {
    const { loadElevatedApi } = await import('../../src/managed/windows-managed-ffi');
    const { loadWin32 } = await import('../../src/platform/win32-ffi');
    const api = loadElevatedApi();
    const w = loadWin32();
    const target = W.join(tmp, 'target');
    const link = W.join(tmp, 'link');
    mkdirSync(target);
    writeFileSync(W.join(target, 'keep.txt'), 'kept');
    expect(run('cmd.exe', ['/d', '/c', 'mklink', '/J', link, target]).status).toBe(0);
    const h = w.open(W.join(link, 'keep.txt'), 'query');
    expect(h).not.toBeNull();
    try { expect(api.finalPath(h!).toLowerCase()).toBe(`\\\\?\\${W.join(target, 'keep.txt')}`.toLowerCase()); } finally { w.close(h!); }
    api.removeDirectory(link);
    expect(existsSync(link)).toBe(false);
    expect(readFileSync(W.join(target, 'keep.txt'), 'utf8')).toBe('kept');
  });

  it('a missing file is missing every time, however often it is asked', async () => {
    const { dlopen, FFIType } = await import('bun:ffi');
    const { loadWin32 } = await import('../../src/platform/win32-ffi');
    const missing = W.join(tmp, 'no-such-file');
    // First the plain pair of calls, to show in the log how often the reason is lost on this host; it asserts nothing.
    const { symbols: k, close } = dlopen('kernel32.dll', {
      CreateFileW: { args: [FFIType.ptr, FFIType.u32, FFIType.u32, FFIType.ptr, FFIType.u32, FFIType.u32, FFIType.u64], returns: FFIType.u64 },
      GetLastError: { args: [], returns: FFIType.u32 },
    });
    const codes = new Map<number, number>();
    let asked = 0;
    for (const until = Date.now() + 10_000; asked < 50_000 && Date.now() < until; asked += 1) {
      k.CreateFileW(Buffer.from(`${missing}\0`, 'utf16le'), 0x80, 7, null, 3, 0x02000000, 0n);
      const code = k.GetLastError();
      codes.set(code, (codes.get(code) ?? 0) + 1);
    }
    close();
    console.log(`last-error: ${asked} missing files asked for; codes read: ${JSON.stringify(Object.fromEntries(codes))}`);
    const w = loadWin32();
    let found = 0;
    for (let i = 0, until = Date.now() + 10_000; i < 50_000 && Date.now() < until; i += 1) if (w.open(missing, 'query') !== null) found += 1;
    expect(found).toBe(0);
  }, 60_000);
});

describeWindows('install-windows-ffi: a real managed install on an elevated runner', () => {
  const programData = W.join(process.env.SystemDrive ?? 'C:', '\\ProgramData');
  const state = W.join(programData, 'GovernAgents');
  const decoy = W.join(programData, 'GovernAgentsDecoy');
  const user = `swyw5a${process.pid}`;
  let certificate = '';
  let signedDir = '';
  const releaseScript = (name: string, args: string[]) => run('pwsh', ['-NoProfile', '-NonInteractive', '-File', path.join(RELEASE_SCRIPTS, name), ...args]);
  const password = `Sw-${mintSwyToken('fleet').slice(-20)}aA1!`;
  afterAll(() => {
    ps(`Remove-LocalUser -Name '${user}' -ErrorAction SilentlyContinue`);
    if (certificate) releaseScript('test-certificate-windows.ps1', ['-Remove', certificate]);
    if (signedDir) rmSync(signedDir, { recursive: true, force: true });
    try { rmSync(decoy, { recursive: true, force: true }); } catch { /* the runner is discarded */ }
  });

  it.skipIf(!SERVICE_TESTS || !RELEASE_BINARY)('installs through a junction it removes, a standard user cannot change any of it, and uninstall leaves nothing', async () => {
    // The decoy, and a junction at <ProgramData>\GovernAgents pointing at it, made as a standard user could make it.
    mkdirSync(decoy, { recursive: true });
    writeFileSync(W.join(decoy, 'keep.txt'), 'decoy');
    const decoyAcl = ps(`(Get-Acl -LiteralPath '${decoy}').Sddl`).stdout.trim();
    if (existsSync(state)) throw new Error(`${state} exists on the runner before the test`);
    expect(run('cmd.exe', ['/d', '/c', 'mklink', '/J', state, decoy]).status).toBe(0);
    // A stub control plane on loopback.
    const token = mintSwyToken('fleet');
    const tokenFile = W.join(os.tmpdir(), `swy-w5a-token-${process.pid}`);
    writeFileSync(tokenFile, `${token}\n`);
    let n = 0;
    const server = Bun.serve({
      hostname: '127.0.0.1', port: 0,
      fetch: async (req) => {
        const u = new URL(req.url);
        if (u.pathname === '/t/acme/api/v1/fleet/enroll') {
          const b = await req.json() as { runtimes: Array<{ runtime: string }> };
          n += 1;
          return Response.json({ machine: { id: '7a1e0000-0000-4000-8000-0000000000ee' }, agents: b.runtimes.map((r, i) => ({ runtime: r.runtime, id: `5${String(n).padStart(7, '0')}-0000-4000-8000-00000000000${i}`, slug: `${r.runtime}-${n}`, keyId: `6${String(n).padStart(7, '0')}-0000-4000-8000-00000000000${i}`, created: true })) }, { status: 201 });
        }
        return Response.json({ error: 'no-bundle-key' }, { status: 503 });
      },
    });
    try {
      const { windowsManagedHost } = await import('../../src/managed/windows-managed-ffi');
      const { runWindowsManagedInstall } = await import('../../src/managed/windows-install');
      const host = await windowsManagedHost();
      // Production correctly refuses this unsigned build with no publisher pin. This
      // native ACL/install test uses a real, runner-local test signature and exact pin.
      const cert = releaseScript('test-certificate-windows.ps1', ['-TrustRoot']);
      expect({ status: cert.status, stderr: cert.stderr }).toEqual({ status: 0, stderr: '' });
      const values = Object.fromEntries(cert.stdout.split(/\r?\n/).filter((l) => l.startsWith('AUTHENTICODE_')).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
      certificate = values.AUTHENTICODE_CERT_SHA1!;
      const publisher = values.AUTHENTICODE_PUBLISHER_SUBJECT!;
      expect(certificate).toMatch(/^[0-9A-F]{40}$/i);
      expect(publisher).toContain('Govern Agents Authenticode TEST');
      signedDir = realpathSync.native(mkdtempSync(W.join(os.tmpdir(), 'swy-managed-signed-')));
      const signedBinary = W.join(signedDir, 'governagents.exe');
      copyFileSync(RELEASE_BINARY, signedBinary);
      const sign = (file: string) => {
        const r = ps(`$ErrorActionPreference = 'Stop'; $s = Set-AuthenticodeSignature -LiteralPath '${file.replace(/'/g, "''")}' -Certificate (Get-Item 'Cert:\\CurrentUser\\My\\${certificate}') -HashAlgorithm SHA256; if ($s.Status -ne 'Valid') { throw $s.StatusMessage }`);
        expect({ status: r.status, stderr: r.stderr }).toEqual({ status: 0, stderr: '' });
      };
      sign(signedBinary);
      const launcher = releaseScript('build-windows-launcher.ps1', ['-OutDir', signedDir]);
      expect({ status: launcher.status, stderr: launcher.stderr }).toEqual({ status: 0, stderr: '' });
      sign(W.join(signedDir, 'governagents-hook.exe'));
      const { authenticodeProblem, powershellAuthenticode } = await import('../../src/release/update-windows');
      const { spawnNoShell } = await import('../../src/release/update-windows-host');
      const authenticate = powershellAuthenticode({ systemDir: host.platform.systemDir(), home: host.platform.homeDir(), localAppData: host.platform.localAppDataDir(), spawn: spawnNoShell });
      const signedHost = { ...host, authenticateReleaseFile: (file: string) => authenticodeProblem(authenticate(file), publisher) };
      expect(signedHost.authenticateReleaseFile(signedBinary)).toBeNull();
      const s = await runWindowsManagedInstall(signedHost, { fetch, sourceBinary: signedBinary, hostname: os.hostname(), arch: 'x64', now: () => new Date(), readFile: (f) => readFileSync(f, 'utf8') }, { url: `http://127.0.0.1:${server.port}`, tenant: 'acme', fleetToken: null, fleetTokenFile: tokenFile, runtimes: null, gitEmail: false, proxy: null, caFile: null, offlineMode: null, offlineStale: null, enrollNew: false });
      expect('refused' in s).toBe(false);
      if ('refused' in s) return;
      expect(s.found.removedLinks.map((p) => p.toLowerCase())).toContain(state.toLowerCase());
      // The whole summary when it is not ok: which step failed is in it, and the Windows job is the only place this runs.
      expect(s.ok ? null : s).toBeNull();
      // The decoy is as it was.
      expect(readdirSync(decoy)).toEqual(['keep.txt']);
      expect(ps(`(Get-Acl -LiteralPath '${decoy}').Sddl`).stdout.trim()).toBe(decoyAcl);
      expect(ps(`(Get-Item -LiteralPath '${state}' -Force).Attributes.ToString()`).stdout).not.toContain('ReparsePoint');

      // The runtimes' managed settings are in place.
      const pf = process.env.ProgramW6432 ?? 'C:\\Program Files';
      const pd = process.env.ProgramData ?? 'C:\\ProgramData';
      const managedFiles = [W.join(pf, 'ClaudeCode', 'managed-settings.d', '50-governagents.json'), W.join(pd, 'Cursor', 'hooks.json'), W.join(pd, 'OpenAI', 'Codex', 'requirements.toml'), W.join(pd, 'GitHub', 'Copilot', 'policy.d', 'governagents.json')];
      const managedDirs = managedFiles.map((f) => W.dirname(f));
      for (const f of managedFiles) expect(existsSync(f)).toBe(true);
      for (const r of s.runtimes.filter((x) => x.runtime !== 'copilot-vscode')) expect(['written', 'unchanged', 'admin-step']).toContain(r.status);

      // A standard local user: every write fails, and so does reading the fleet token.
      expect(ps(`New-LocalUser -Name '${user}' -Password (ConvertTo-SecureString '${password}' -AsPlainText -Force) -ErrorAction Stop | Out-Null`).status).toBe(0);
      const binaryDir = W.join(process.env.ProgramW6432 ?? 'C:\\Program Files', 'GovernAgents');
      const probe = [
        `try { Set-Content -LiteralPath '${W.join(binaryDir, 'planted.txt')}' -Value x -ErrorAction Stop; exit 10 } catch {}`,
        `try { Add-Content -LiteralPath '${W.join(state, 'config.json')}' -Value x -ErrorAction Stop; exit 11 } catch {}`,
        `try { Set-Content -LiteralPath '${W.join(state, 'fleet-token')}' -Value x -ErrorAction Stop; exit 12 } catch {}`,
        `try { Get-Content -LiteralPath '${W.join(state, 'fleet-token')}' -ErrorAction Stop | Out-Null; exit 13 } catch {}`,
        `try { Get-ChildItem -LiteralPath '${W.join(state, 'keys')}' -ErrorAction Stop | ForEach-Object { Get-ChildItem -LiteralPath $_.FullName -ErrorAction Stop | Get-Content -ErrorAction Stop | Out-Null; exit 14 } } catch {}`,
        `try { Get-Content -LiteralPath '${W.join(state, 'config.json')}' -ErrorAction Stop | Out-Null } catch { exit 15 }`,
        // Every managed runtime location, and the VS Code policies key.
        ...managedFiles.map((f, i) => `try { Add-Content -LiteralPath '${f}' -Value x -ErrorAction Stop; exit ${30 + i} } catch {}`),
        ...managedDirs.map((d, i) => `try { New-Item -ItemType File -Path '${W.join(d, 'planted.json')}' -ErrorAction Stop | Out-Null; exit ${40 + i} } catch {}`),
        "try { New-ItemProperty -Path 'HKLM:\\Software\\Policies\\Microsoft\\VSCode' -Name GovernAgentsPlanted -Value 1 -PropertyType DWord -Force -ErrorAction Stop | Out-Null; exit 50 } catch {}",
        'exit 0',
      ].join('; ');
      const as = ps([
        `$cred = New-Object System.Management.Automation.PSCredential('.\\${user}', (ConvertTo-SecureString '${password}' -AsPlainText -Force))`,
        `$p = Start-Process -FilePath powershell.exe -Credential $cred -LoadUserProfile -WindowStyle Hidden -Wait -PassThru -ArgumentList '-NoProfile','-NonInteractive','-EncodedCommand','${Buffer.from(probe, 'utf16le').toString('base64')}'`,
        'exit $p.ExitCode',
      ].join('; '));
      expect(as.status).toBe(0);

      // uninstall --managed: nothing left but what is scheduled for the restart.
      const { runWindowsManagedUninstall } = await import('../../src/managed/windows-uninstall');
      const u = await runWindowsManagedUninstall(host);
      expect('refused' in u).toBe(false);
      if ('refused' in u) return;
      expect(u.ok).toBe(true);
      expect(existsSync(W.join(state, 'config.json'))).toBe(false);
      expect(existsSync(W.join(state, 'fleet-token'))).toBe(false);
      // The runtimes' managed files the install created are gone again.
      for (const f of managedFiles) expect(existsSync(f)).toBe(false);
      expect(host.scm.config('governagentsd')).toBeNull();
      expect(host.tasks.query('\\GovernAgents\\EnrollNewAccounts')).toBeNull();
      for (const p of [binaryDir, state]) if (existsSync(p)) expect(u.scheduled.map((x) => x.toLowerCase())).toContain(p.toLowerCase());
    } finally {
      server.stop(true);
      try { rmSync(tokenFile, { force: true }); } catch { /* gone */ }
    }
  }, 120_000);
});
