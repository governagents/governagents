/**
 * `npx governagents init` on Windows (`src/release/npm-install-windows.ts`). Runs on macOS and Linux
 * against the fake Win32 layer (`helpers/fake-windows-host.ts`) under the real `win32InstallFs` and
 * `windowsPlatform`, with a throwaway release key:
 *
 *   - the writers name the user install (`<LOCALAPPDATA>\Programs\GovernAgents\governagents.exe`) for a binary that runs
 *     from the Windows npm package, never the npm path, and `apply` copies it there first;
 *   - the copy happens only when the npm binary matches the signed manifest of the wrapper beside it; an identical
 *     binary is kept, a newer verified release is never downgraded, a running copy is renamed aside (never
 *     overwritten), and the manifest is saved where `doctor` and `update` read it;
 *   - a refused manifest, a mismatched binary, a missing wrapper, a link for the install folder and a held update
 *     lock change nothing; without the host's install calls the npm route is refused, never done with POSIX code.
 *
 * Live: the same copy on a real Windows machine (the `windows` CI job's FFI layer, Q1's clean VM with
 * `npx governagents init`).
 */
import { describe, expect, it } from 'bun:test';
import { createHash } from 'node:crypto';
import { canonicalManifest, utcSeconds, type ReleaseManifest } from '../src/release/manifest';
import { installNpmBinaryWindows, NPM_WINDOWS_BINARY_RE, npmWrapperDirsWindows, windowsNpmBinaryInstaller } from '../src/release/npm-install-windows';
import { installedManifestFiles } from '../src/release/site';
import { sweepOldBinaries, win32InstallFs } from '../src/release/update-windows';
import { windowsHostWriterEnv } from '../src/windows-host';
import { stableHookBinaryWindows, WriterError, type NpmBinaryInstall } from '../src/writers/common';
import { writerFor, type ExecFn } from '../src/writers/index';
import { FakeWindowsHost, INHERITED_DIR_SDDL, PROFILE } from './helpers/fake-windows-host';
import { signManifestWith, testKey } from './helpers/release';

const LOCAL = `${PROFILE}\\AppData\\Local`;
const DIR = `${LOCAL}\\Programs\\GovernAgents`;
const EXE = `${DIR}\\governagents.exe`;
const NM = `${LOCAL}\\npm-cache\\_npx\\5f3c\\node_modules`;
const NPM_EXE = `${NM}\\@swayantra-example-test\\cli-windows-x64\\bin\\governagents.exe`;
const NOW = Date.parse('2026-11-02T10:00:00Z');
const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');
const NEW = Buffer.from('MZ fake signed governagents.exe 0.3.0');
const OLD = Buffer.from('MZ fake signed governagents.exe 0.2.0');
const LAUNCHER = Buffer.from('MZ fake non-Bun hook entry');

function manifest(version: string, bin: Buffer): ReleaseManifest {
  return {
    v: 'srm1', kid: 'srm-test-a', version, channel: 'beta', issuedAt: utcSeconds(NOW - 86_400_000), expiresAt: utcSeconds(NOW + 30 * 86_400_000),
    artifacts: { 'windows-x64': { sha256: sha(bin), size: bin.length, url: `https://get.swayantra-example.invalid/v${version}/governagents-windows-x64.exe`, hookLauncher: { sha256: sha(LAUNCHER), size: LAUNCHER.length, url: `https://get.swayantra-example.invalid/v${version}/governagents-hook-windows-x64.exe` } } },
    installScriptSha256: 'a'.repeat(64),
  };
}
const fileText = (m: ReleaseManifest) => `${canonicalManifest(m)}\n`;

/** A machine where `npx governagents init` runs: the npm binary in the npx cache, and the wrapper with its signed manifest beside it. */
function machine(o: { installed?: Buffer; running?: boolean; savedVersion?: string; wrapperManifest?: ReleaseManifest } = {}) {
  const host = new FakeWindowsHost();
  const key = testKey();
  host.file(NPM_EXE, NEW);
  host.file(NPM_EXE.replace(/governagents.exe$/, 'governagents-hook.exe'), LAUNCHER);
  const m = o.wrapperManifest ?? manifest('0.3.0', NEW);
  host.file(`${NM}\\governagents\\manifest.json`, fileText(m));
  host.file(`${NM}\\governagents\\manifest.json.sig`, signManifestWith(key.privateKey, m));
  const saved = installedManifestFiles(PROFILE);
  if (o.installed) {
    host.file(EXE, o.installed);
    host.file(`${DIR}\\governagents-hook.exe`, LAUNCHER);
    if (o.running) host.win32.runImage(EXE);
    if (o.savedVersion) {
      const sm = manifest(o.savedVersion, o.installed);
      host.file(saved.manifest, fileText(sm));
      host.file(saved.signature, signManifestWith(key.privateKey, sm));
    }
  }
  const fs = win32InstallFs({ win32: host.win32, platform: host.platform, listDir: (d) => host.win32.list(d) });
  let n = 0;
  const opts = { random: () => (n += 1).toString(16).padStart(6, '0'), pid: 4242, moveAttempts: 3, lockWaitMs: 20 };
  const inst: NpmBinaryInstall = { from: NPM_EXE, to: EXE, target: 'windows-x64', nodeModules: NM };
  const ensured: string[] = [];
  const ensureDir = (d: string) => { ensured.push(d); host.dir(d); };
  const run = (over: Partial<NpmBinaryInstall> = {}) => installNpmBinaryWindows({ ...inst, ...over }, { home: PROFILE, keys: key.keys, ensureDir, fs, ...opts });
  return { host, key, fs, opts, inst, saved, ensured, run, wrapper: m };
}

const code = (f: () => unknown) => { try { f(); return 'no error'; } catch (e) { return e instanceof WriterError ? `${e.code}: ${e.message}` : `other: ${(e as Error).message}`; } };

describe('which npm binary the writers map to the user install', () => {
  it('a Windows npm package binary is named by the user install path, any case and either separator', () => {
    expect(stableHookBinaryWindows(NPM_EXE, { userInstallPath: EXE })).toEqual({ kind: 'npm', binary: EXE, from: NPM_EXE, target: 'windows-x64', nodeModules: NM });
    const global = `${PROFILE}\\AppData\\Roaming\\npm\\node_modules\\swayantra\\node_modules\\@swayantra\\CLI-WINDOWS-X64\\BIN\\SWAYANTRA.EXE`;
    expect(stableHookBinaryWindows(global, { userInstallPath: EXE })).toMatchObject({ kind: 'npm', target: 'windows-x64', nodeModules: `${PROFILE}\\AppData\\Roaming\\npm\\node_modules\\swayantra\\node_modules` });
    expect(NPM_WINDOWS_BINARY_RE.test('C:/x/node_modules/@s/cli-windows-x64/bin/swayantra.exe')).toBe(true);
    // anything else under node_modules is refused (npm can clear it); a plain path is named as it is
    expect(code(() => stableHookBinaryWindows(`${NM}\\swayantra\\bin\\swayantra.exe`, { userInstallPath: EXE }))).toMatch(/^no-binary: .*not the governagents\.exe of a @<scope>\/cli-windows-x64 package/);
    expect(stableHookBinaryWindows(EXE, { userInstallPath: EXE })).toEqual({ kind: 'as-is', binary: EXE });
  });

  it('the wrapper is looked for flat (npx, a local install) and in the package\'s parent (a global install)', () => {
    expect(npmWrapperDirsWindows(NM)).toEqual([`${NM}\\governagents`, `${NM}\\swayantra`]);
    expect(npmWrapperDirsWindows('C:\\npm\\node_modules\\governagents\\node_modules')).toEqual(['C:\\npm\\node_modules\\governagents\\node_modules\\governagents', 'C:\\npm\\node_modules\\governagents\\node_modules\\swayantra', 'C:\\npm\\node_modules\\governagents']);
    // the wrapper under its earlier name
    expect(npmWrapperDirsWindows('C:\\npm\\node_modules\\swayantra\\node_modules')).toEqual(['C:\\npm\\node_modules\\swayantra\\node_modules\\governagents', 'C:\\npm\\node_modules\\swayantra\\node_modules\\swayantra', 'C:\\npm\\node_modules\\swayantra']);
  });
});

describe('the copy to the user install', () => {
  it('copies a binary that matches the wrapper\'s signed manifest, creates the folder, and saves the manifest', () => {
    const m = machine();
    expect(m.run()).toEqual({ copied: true, version: '0.3.0' });
    expect(m.host.bytes(EXE)).toEqual(NEW);
    expect(m.ensured).toEqual([DIR]);
    expect(m.host.text(m.saved.manifest)).toBe(fileText(m.wrapper));
    expect(m.host.text(m.saved.signature)).toBe(m.host.text(`${NM}\\governagents\\manifest.json.sig`));
    expect(m.host.win32.list(DIR).sort()).toEqual(['governagents-hook.exe', 'governagents.exe']);
    // again: the same binary is kept, nothing is written
    expect(m.run()).toEqual({ copied: false, version: '0.3.0' });
  });

  it('renames a running copy aside (never overwrites or deletes it) and moves the new one in; the old file stays until it is free', () => {
    const m = machine({ installed: OLD, running: true, savedVersion: '0.2.0' });
    expect(m.run()).toEqual({ copied: true, version: '0.3.0' });
    expect(m.host.bytes(EXE)).toEqual(NEW);
    expect(m.host.bytes(`${DIR}\\governagents.exe.old-0.2.0`)).toEqual(OLD);
    expect(m.host.win32.list(DIR).sort()).toEqual(['governagents-hook.exe', 'governagents.exe', 'governagents.exe.old-0.2.0']);
    // the same binary again is kept; the old one goes once nothing runs from it (the dispatcher's sweep)
    expect(m.run()).toEqual({ copied: false, version: '0.3.0' });
    expect(sweepOldBinaries(m.fs, DIR)).toEqual({ deleted: [], inUse: [`${DIR}\\governagents.exe.old-0.2.0`], failed: [] });
    m.host.win32.stopImage(`${DIR}\\governagents.exe.old-0.2.0`);
    expect(sweepOldBinaries(m.fs, DIR)).toEqual({ deleted: [`${DIR}\\governagents.exe.old-0.2.0`], inUse: [], failed: [] });
  });

  it('never downgrades a newer verified release installed there', () => {
    const newer = Buffer.from('MZ fake signed governagents.exe 0.4.0');
    const m = machine({ installed: newer, savedVersion: '0.4.0' });
    expect(m.run()).toEqual({ copied: false, version: '0.4.0' });
    expect(m.host.bytes(EXE)).toEqual(newer);
  });

  it('refuses, changing nothing: a mismatched binary, a refused manifest, no wrapper, another target, a link for the folder or the exe, a held lock', () => {
    const before = (m: ReturnType<typeof machine>) => ({ exe: m.host.bytes(EXE), list: m.host.exists(DIR) ? m.host.win32.list(DIR).sort() : null, saved: m.host.text(m.saved.manifest) });
    const tampered = machine({ installed: OLD, savedVersion: '0.2.0' });
    tampered.host.file(NPM_EXE, Buffer.from('MZ something else'));
    let b = before(tampered);
    expect(code(() => tampered.run())).toMatch(/^no-binary: .* does not match the npm package's signed manifest \(hash-mismatch/);
    expect(before(tampered)).toEqual(b);

    const forged = machine();
    forged.host.file(`${NM}\\governagents\\manifest.json.sig`, signManifestWith(testKey().privateKey, forged.wrapper));
    expect(code(() => forged.run())).toMatch(/^no-binary: the npm package's release manifest .* is refused \(bad-signature/);
    expect(forged.host.exists(EXE)).toBe(false);

    const lonely = machine();
    lonely.host.win32.deleteFile(`${NM}\\governagents\\manifest.json`);
    expect(code(() => lonely.run())).toMatch(/^no-binary: .* no governagents wrapper with a signed manifest was found beside it/);
    expect(code(() => lonely.run({ target: 'linux-x64' }))).toMatch(/^no-binary: .* not windows-x64's/);

    const junction = machine();
    junction.host.dir(`${LOCAL}\\Programs`);
    junction.host.win32.mkdir(DIR, INHERITED_DIR_SDDL, { reparse: true });
    expect(code(() => junction.run())).toMatch(/^not-regular: .* is a link \(a junction, symbolic link or mount point\)/);
    const linkedExe = machine();
    linkedExe.host.dir(DIR);
    linkedExe.host.win32.writeFile(EXE, OLD, 'O:SYD:', { reparse: true });
    b = before(linkedExe);
    expect(code(() => linkedExe.run())).toMatch(/^not-regular: .* is a link, not the user install's governagents\.exe/);
    expect(before(linkedExe)).toEqual(b);

    // another process (a running update) holds update's lock
    const busy = machine({ installed: OLD, savedVersion: '0.2.0' });
    busy.host.dir(`${PROFILE}\\.governagents\\locks`);
    const other = new FakeWindowsHost({ share: busy.host });
    const h = other.win32.open(`${PROFILE}\\.governagents\\locks\\update.lock`, 'lock')!;
    expect(other.win32.tryLock(h)).toBe(true);
    b = before(busy);
    expect(code(() => busy.run())).toMatch(/^locked: .*a governagents update is running/);
    expect(before(busy)).toEqual(b);
    other.win32.die();
    expect(busy.run()).toEqual({ copied: true, version: '0.3.0' });
  });
});

describe('the writers on Windows, through npx', () => {
  const noExec: ExecFn = () => ({ status: 1, stdout: '', stderr: 'not run in this test' });

  it('plan names the user install path; apply copies the npm binary there first, then writes the entries naming it', async () => {
    const m = machine();
    const env = { ...windowsHostWriterEnv(m.host.platform, 'user', undefined, { io: m.host.io, exec: noExec, env: { Path: 'C:\\WINDOWS\\system32' }, npmInstall: windowsNpmBinaryInstaller(m.fs, m.opts) }), binary: undefined, execPath: NPM_EXE, releaseKeys: m.key.keys };
    const w = writerFor('claude-code', env);
    const plan = await w.plan();
    expect(plan.binary).toBe(EXE);
    expect(plan.binaryInstall).toEqual({ from: NPM_EXE, to: EXE, target: 'windows-x64', nodeModules: NM });
    expect(JSON.stringify(plan.files.map((f) => f.after))).not.toContain('node_modules');
    await w.apply(plan);
    expect(m.host.bytes(EXE)).toEqual(NEW);
    const settings = JSON.parse(m.host.text(`${PROFILE}\\.claude\\settings.json`)!);
    expect(JSON.stringify(settings)).toContain(JSON.stringify(EXE.replace(/governagents.exe$/, 'governagents-hook.exe')).slice(1, -1));
    expect(JSON.stringify(settings)).not.toContain('node_modules');
  });

  it('an install from before the rename (Programs\\SwaYantra\\swayantra.exe) is the one updated, with swayantra-hook.exe beside it', async () => {
    const m = machine();
    const legacyDir = `${LOCAL}\\Programs\\SwaYantra`;
    const legacyExe = `${legacyDir}\\swayantra.exe`;
    m.host.file(legacyExe, OLD);
    m.host.file(`${legacyDir}\\swayantra-hook.exe`, Buffer.from('MZ an older hook entry'));
    const env = { ...windowsHostWriterEnv(m.host.platform, 'user', undefined, { io: m.host.io, exec: noExec, env: { Path: 'C:\\WINDOWS\\system32' }, npmInstall: windowsNpmBinaryInstaller(m.fs, m.opts) }), binary: undefined, execPath: NPM_EXE, releaseKeys: m.key.keys };
    const w = writerFor('claude-code', env);
    const plan = await w.plan();
    expect(plan.binary).toBe(legacyExe);
    expect(plan.binaryInstall).toEqual({ from: NPM_EXE, to: legacyExe, target: 'windows-x64', nodeModules: NM });
    await w.apply(plan);
    expect(m.host.bytes(legacyExe)).toEqual(NEW);
    expect(m.host.bytes(`${legacyDir}\\swayantra-hook.exe`)).toEqual(LAUNCHER);
    expect(m.host.win32.list(DIR)).toEqual([]);
    const settings = JSON.stringify(JSON.parse(m.host.text(`${PROFILE}\\.claude\\settings.json`)!));
    expect(settings).toContain(JSON.stringify(`${legacyDir}\\swayantra-hook.exe`).slice(1, -1));
  });

  it('without the host\'s install calls the npm route is refused at apply, and nothing is written', async () => {
    const m = machine();
    const env = { ...windowsHostWriterEnv(m.host.platform, 'user', undefined, { io: m.host.io, exec: noExec, env: { Path: 'C:\\WINDOWS\\system32' } }), binary: undefined, execPath: NPM_EXE, releaseKeys: m.key.keys };
    const w = writerFor('cursor', env);
    const plan = await w.plan();
    let err: unknown = null;
    try { await w.apply(plan); } catch (e) { err = e; }
    expect(err).toBeInstanceOf(WriterError);
    expect((err as WriterError).message).toContain('this run cannot copy it');
    expect(m.host.exists(EXE)).toBe(false);
    expect(m.host.exists(`${PROFILE}\\.cursor\\hooks.json`)).toBe(false);
  });
});
