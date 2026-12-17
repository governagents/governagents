/**
 * `npx governagents init` on Windows. This publishes the Windows npm package
 * (`@<scope>/cli-windows-x64`, the Authenticode-signed exe vouched for, as `bin/governagents.exe`), and npm keeps it
 * where npm can clear it (the `_npx` cache, a project's `node_modules`). So, as `installNpmBinary` does on macOS and
 * Linux, the hook entries never name that file: they name the Windows user install,
 * `<LOCALAPPDATA>\Programs\GovernAgents\governagents.exe`, or an existing `Programs\SwaYantra\swayantra.exe` (the paths
 * `install.ps1` uses), and `apply` first copies the
 * npm binary there:
 *
 *   1. the npm wrapper beside the package (`node_modules\governagents\` or `node_modules\swayantra\`, or the package's own parent for a global
 *      install) carries the release's `manifest.json` and `manifest.json.sig`; the signature must verify with the
 *      release keys this build trusts, and the npm binary must match its windows-x64 entry (sha256 and size): the same
 *      trust root the npm launcher used before it ran this binary (`./npm-launcher.ts`);
 *   2. under `update`'s lock (`<profile>\.governagents\locks\update.lock`, the `LockFileEx`), so it never races
 *      `governagents update`: an identical binary already there is kept, and so is a newer verified release (no
 *      downgrade); otherwise the bytes go to a new temporary file in the install folder (`CREATE_NEW`), are hashed
 *      again on disk, a running `governagents.exe` is renamed aside (`governagents.exe.old-<version>`, never overwritten or
 *      deleted), and the new one is moved in without replace, as `update` does, with the same rollback;
 *   3. the verified manifest is saved to `<profile>\.governagents\release\` (the state folder: `../platform/state-dir.ts`), where `doctor` and `update` read it.
 *
 * A missing install folder is created private to the account (the writers' `ensurePrivateDir`); an existing one is
 * used as it is, unless it is a link (a junction or symbolic link), which is refused, as `update` refuses it. The
 * Authenticode check is not repeated here: the npm path's trust root is the signed manifest, as on POSIX, and the
 * release key signs only after the job found the signature Valid by the pinned publisher.
 *
 * Pure apart from `WindowsInstallFs` (`./update-windows.ts`): the Windows host wires it over the `bun:ffi` layer
 * (`./update-windows-host.ts`), and the tests over the fake Win32 layer. Open source (`packages/cli`).
 */
import { randomBytes } from 'node:crypto';
import * as nodePath from 'node:path';
import { LockTimeoutError } from '../platform/host';
import { locksDir, WINDOWS_TABLE } from '../platform/index';
import { WriterError, type NpmBinaryInstall } from '../writers/common';
import type { WindowsNpmBinaryInstaller } from '../writers/types';
import { checkArtifact, compareVersions, verifyManifest } from './manifest';
import { installedManifestFiles, MANIFEST_FILE, SIGNATURE_FILE } from './site';
import { describeError, MAX_MANIFEST_BYTES, UPDATE_LOCK } from './update';
import { DEFAULT_MOVE_ATTEMPTS, MAX_BINARY_BYTES, moveRetrying, renameAside, sweepOldBinaries, UPDATE_LOCK_WAIT_MS, type WindowsInstallFs } from './update-windows';
import { launcherMatches, placeWindowsHookLauncher, windowsHookLauncherPath } from './windows-hook-launcher';
import { migrateWindowsHookFiles } from './windows-hook-migration';

const W = nodePath.win32;
const utf8 = (b: Uint8Array): string => Buffer.from(b).toString('utf8');

/** The Windows target the npm package carries. */
export const NPM_WINDOWS_TARGET = 'windows-x64';

/**
 * A `governagents.exe` (or `swayantra.exe`, the earlier name) inside an npm platform package:
 * `<…\node_modules>\@<scope>\cli-<target>\bin\governagents.exe`, in any case and with either separator (NTFS compares
 * names case-insensitively).
 */
export const NPM_WINDOWS_BINARY_RE = /^(.+[\\/]node_modules)[\\/]@[^\\/]+[\\/]cli-([a-z0-9]+-[a-z0-9]+)[\\/]bin[\\/](?:governagents|swayantra)\.exe$/i;

/** Where the npm wrapper (`governagents`, or `swayantra`, the earlier name) sits beside a platform package: flat (`npx`, a local install) or its own parent (a global install). */
export function npmWrapperDirsWindows(nodeModules: string): string[] {
  const names = ['governagents', 'swayantra'];
  const out = names.map((name) => W.join(nodeModules, name));
  if (names.includes(W.basename(W.dirname(nodeModules)).toLowerCase())) out.push(W.dirname(nodeModules));
  return out;
}

export interface WindowsNpmInstallOptions {
  random?: () => string;
  pid?: number;
  moveAttempts?: number;
  lockWaitMs?: number;
}

/** The installer the writers call on Windows (`WriterEnv.windowsNpmInstall`), over these file calls. */
export function windowsNpmBinaryInstaller(fs: WindowsInstallFs, o: WindowsNpmInstallOptions = {}): WindowsNpmBinaryInstaller {
  return (inst, ctx) => installNpmBinaryWindows(inst, { ...ctx, fs, ...o });
}

const refuse = (detail: string): WriterError => new WriterError('no-binary', detail);
const REINSTALL = 'install with the Windows installer (irm https://<install domain>/install.ps1 | iex), then run governagents init';

/** Step 1 to 3 above. Returns whether the binary was copied, and the release now at the user install path. */
export function installNpmBinaryWindows(inst: NpmBinaryInstall, d: { home: string; keys: Parameters<typeof verifyManifest>[2]; ensureDir: (dir: string) => void; fs: WindowsInstallFs; runtime?: string } & WindowsNpmInstallOptions): { copied: boolean; version: string } {
  const { fs } = d;
  if (inst.target !== NPM_WINDOWS_TARGET) throw refuse(`${inst.from} is the binary of the ${inst.target} npm package, not ${NPM_WINDOWS_TARGET}'s; nothing was copied`);
  if (!/\.exe$/i.test(inst.to)) throw refuse(`the user install path must be governagents.exe, not ${inst.to}`);

  // 1. The wrapper's signed manifest, and the npm binary against it.
  let wrapper: { manifest: string; signature: string; dir: string } | null = null;
  for (const dir of npmWrapperDirsWindows(inst.nodeModules)) {
    try {
      const m = fs.read(W.join(dir, MANIFEST_FILE), MAX_MANIFEST_BYTES);
      const s = fs.read(W.join(dir, SIGNATURE_FILE), MAX_MANIFEST_BYTES);
      if (m && s) { wrapper = { manifest: utf8(m), signature: utf8(s), dir }; break; }
    } catch { /* the next layout */ }
  }
  if (!wrapper) throw refuse(`${inst.from} runs from an npm package, but no governagents wrapper with a signed manifest was found beside it (${npmWrapperDirsWindows(inst.nodeModules).join(', ')}); ${REINSTALL}`);
  const v = verifyManifest(wrapper.manifest, wrapper.signature, d.keys);
  if (!v.ok) throw refuse(`the npm package's release manifest (${wrapper.dir}) is refused (${v.reason}: ${v.detail}); nothing was copied`);
  let from: { sha256: string; size: number } | null;
  try { from = fs.hash(inst.from); } catch { from = null; }
  if (!from) throw refuse(`${inst.from} cannot be read; nothing was copied`);
  const a = checkArtifact(v.manifest, NPM_WINDOWS_TARGET, from);
  if (!a.ok) throw refuse(`${inst.from} does not match the npm package's signed manifest (${a.reason}: ${a.detail}); nothing was copied`);
  const launcherArtifact = a.artifact.hookLauncher;
  const launcherBytes = fs.read(windowsHookLauncherPath(inst.from), MAX_BINARY_BYTES);
  if (!launcherArtifact || !launcherBytes || !launcherMatches(launcherArtifact, fs.hash(windowsHookLauncherPath(inst.from)))) throw refuse('the npm package has no native hook launcher matching its signed manifest; nothing was copied');

  const dir = W.dirname(inst.to);
  const saved = installedManifestFiles(d.home);
  const lock = W.join(locksDir(WINDOWS_TABLE, { home: d.home, env: {} }), UPDATE_LOCK);
  const random = d.random ?? (() => randomBytes(6).toString('hex'));
  const pid = d.pid ?? process.pid;
  const attempts = d.moveAttempts ?? DEFAULT_MOVE_ATTEMPTS;
  const saveManifest = () => {
    fs.replace(saved.manifest, wrapper!.manifest);
    fs.replace(saved.signature, wrapper!.signature);
  };

  // 2. Under update's lock: keep, or copy in by renaming aside.
  const work = (): { copied: boolean; version: string } => {
    const dk = fs.kind(dir);
    if (dk === 'link') throw new WriterError('not-regular', `${dir} is a link (a junction, symbolic link or mount point); the user install is a plain folder. ${REINSTALL}`);
    if (dk === 'file') throw new WriterError('not-regular', `${dir} is a file, not the user install folder`);
    if (dk === null) d.ensureDir(dir);
    const k = fs.kind(inst.to);
    if (k === 'link' || k === 'dir') throw new WriterError('not-regular', `${inst.to} is ${k === 'link' ? 'a link' : 'a folder'}, not the user install's governagents.exe; nothing was copied`);
    let current: { sha256: string; size: number } | null = null;
    if (k === 'file') { try { current = fs.hash(inst.to); } catch { current = null; } }
    if (current && current.sha256 === from!.sha256 && current.size === from!.size && launcherMatches(launcherArtifact, fs.hash(windowsHookLauncherPath(inst.to)))) {
      migrateWindowsHookFiles(fs, d.home, inst.to, d.runtime);
      if (!fs.read(saved.manifest, MAX_MANIFEST_BYTES)) saveManifest();
      return { copied: false, version: v.manifest.version };
    }
    let label = 'previous';
    if (current) {
      // A newer release already installed there (install.ps1, update) stays: init from an older npm package never downgrades it.
      try {
        const sm = fs.read(saved.manifest, MAX_MANIFEST_BYTES);
        const ss = fs.read(saved.signature, MAX_MANIFEST_BYTES);
        if (sm && ss) {
          const have = verifyManifest(utf8(sm), utf8(ss), d.keys);
          if (have.ok && checkArtifact(have.manifest, NPM_WINDOWS_TARGET, current).ok) {
            label = have.manifest.version;
            if (compareVersions(have.manifest.version, v.manifest.version) > 0) {
              if (!launcherMatches(have.manifest.artifacts[NPM_WINDOWS_TARGET]?.hookLauncher, fs.hash(windowsHookLauncherPath(inst.to)))) throw refuse('the newer installed release has no matching native hook launcher; run governagents update to repair it');
              migrateWindowsHookFiles(fs, d.home, inst.to, d.runtime);
              return { copied: false, version: have.manifest.version };
            }
          }
        }
      } catch (e) { if (e instanceof WriterError) throw e; /* no saved manifest: replace it */ }
    }
    // Leftovers of a killed update or copy, and old binaries nothing runs from any more.
    sweepOldBinaries(fs, dir, { temps: true });
    const bytes = fs.read(inst.from, MAX_BINARY_BYTES);
    if (!bytes) throw refuse(`${inst.from} cannot be read; nothing was copied`);
    const temp = W.join(dir, `.governagents-update-${pid}-${random()}.exe`);
    try { fs.createNew(temp, bytes); } catch (e) {
      try { fs.deleteFile(temp); } catch { /* not created */ }
      throw refuse(`could not write ${temp} (${describeError(e)}); nothing was copied`);
    }
    let placed = false;
    let launcher: ReturnType<typeof placeWindowsHookLauncher> | undefined;
    let migrated: ReturnType<typeof migrateWindowsHookFiles> | undefined;
    try {
      let onDisk: { sha256: string; size: number } | null;
      try { onDisk = fs.hash(temp); } catch { onDisk = null; }
      if (!onDisk || !checkArtifact(v.manifest, NPM_WINDOWS_TARGET, onDisk).ok) throw refuse(`the copy written for ${inst.to} does not match the npm package's signed manifest; nothing was copied`);
      launcher = placeWindowsHookLauncher(fs, inst.to, launcherArtifact, launcherBytes, { random });
      migrated = migrateWindowsHookFiles(fs, d.home, inst.to, d.runtime);
      let aside: string | null = null;
      if (k === 'file') {
        const r = renameAside(fs, inst.to, label, random, attempts);
        if (!r.ok) throw refuse(`could not rename ${inst.to} aside (${r.detail}); it is unchanged. Close what holds ${inst.to} open (or wait for the antivirus scan), then run governagents init again`);
        aside = r.path;
      }
      try {
        moveRetrying(fs, temp, inst.to, attempts);
        placed = true;
      } catch (e) {
        if (aside) {
          try { moveRetrying(fs, aside, inst.to, attempts); } catch (e2) {
            throw refuse(`could not move the npm binary into place (${describeError(e)}) nor the previous one back (${describeError(e2)}): there is no binary at ${inst.to} now, and the previous one is ${aside}; rename it back to swayantra.exe (Rename-Item), or ${REINSTALL}`);
          }
        }
        throw refuse(`could not move the npm binary into place at ${inst.to} (${describeError(e)})${aside ? '; the previous binary is back, unchanged' : ''}`);
      }
      // 3. The manifest the copy was checked against, where doctor and update read it.
      try { saveManifest(); } catch (e) {
        throw refuse(`${inst.to} is now the ${v.manifest.version} release, but its manifest could not be saved to ${saved.manifest} (${describeError(e)}); run governagents init again`);
      }
      sweepOldBinaries(fs, dir);
      return { copied: true, version: v.manifest.version };
    } finally {
      if (placed) launcher?.finish(); else { try { migrated?.rollback(); } finally { launcher?.rollback(); } }
      if (!placed) { try { fs.deleteFile(temp); } catch { /* gone, or in use: the next update removes it */ } }
    }
  };

  try {
    return fs.withLock(lock, work, d.lockWaitMs ?? UPDATE_LOCK_WAIT_MS);
  } catch (e) {
    if (e instanceof LockTimeoutError) throw new WriterError('locked', `${lock}.lock is held: a governagents update is running; run governagents init again when it has finished`);
    throw e;
  }
}
