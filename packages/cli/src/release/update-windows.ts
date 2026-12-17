/**
 * `governagents update` on Windows. The POSIX update is `./update.ts`; this is
 * its Windows form, with the same refusals, the same signed-manifest checks and the same outcomes.
 *
 * A running `.exe` cannot be overwritten or deleted, but it can be renamed. So, under
 * `<profile>\.governagents\locks\update.lock` (the `LockFileEx`), `update`:
 *
 *   1. downloads the binary of the channel's newer release into a new temporary file in the install folder
 *      (`<LOCALAPPDATA>\Programs\GovernAgents\.governagents-update-<pid>-<random>.exe`, created with `CREATE_NEW`);
 *   2. checks it: the manifest's Ed25519 signature, its time window, its channel and a version above the
 *      installed one were checked before the download (`checkUpdate`); the bytes on disk must then hash to
 *      the manifest's SHA-256 and size, and `Get-AuthenticodeSignature` must report `Valid` with the signer
 *      subject exactly the publisher this build pins (`./windows-publisher.ts`, null for now, which
 *      refuses every update);
 *   3. renames the current `governagents.exe` aside to `governagents.exe.old-<old version>` (`MoveFileExW` without
 *      `MOVEFILE_REPLACE_EXISTING`), with a random suffix when that name is still taken;
 *   4. moves the new file into place the same way, and on failure renames the old one back.
 *
 * Between the two renames there is, for a very short moment, no file at the install path. A hook spawned then
 * fails to start, and the runtime's §3 row decides what happens (blocks on Claude Code v2.1.295+ with
 * `onFailure: "block"`, on Cursor with `failClosed` and on Copilot CLI; proceeds on Codex, the VS Code Local
 * harness and Claude Code before v2.1.295). A hook that does start finds the old or the new binary, never a
 * partial one, and the path the writers wrote stays valid. A sharing violation (an antivirus scanner holding the
 * file) is retried for about two seconds.
 *
 * A `.old-*` file cannot be deleted while any hook (or this process) still runs from it. `update` tries right
 * away, and every later `governagents` command except `hook` and `exec` tries again (`sweepOldBinaries`, from the
 * dispatcher through `./update-windows-host.ts`), leaving a file in use alone without an error. It refuses where another tool owns the binary: the managed install, `<ProgramFiles>\GovernAgents\`, which a
 * standard user cannot write ("updates come from the deployment"); a run from source; a user install that is a
 * link or missing; a missing or refused saved manifest (`install.ps1` saves it in `<profile>\.governagents\release\`).
 *
 * Pure apart from what is injected: the file calls (`WindowsInstallFs`; `win32InstallFs` builds them over the `Win32` and `WindowsPlatform`), the Authenticode check (`powershellAuthenticode`, over an injected spawn), the
 * site fetch and the clock. `./update-windows-host.ts` wires the real ones on a Windows host; the tests use fakes.
 * Open source (`packages/cli`): no tenant or database code.
 */
import { createHash, randomBytes } from 'node:crypto';
import * as nodePath from 'node:path';
import { locksDir, userInstallPath, WINDOWS_TABLE } from '../platform/index';
import { LockTimeoutError } from '../platform/host';
import { POWERSHELL_UNDER_SYSTEM } from '../platform/notify-windows';
import { FILE_ATTRIBUTE, Win32Error, WIN32_ERROR, type Win32, type WindowsPlatform } from '../platform/windows';
import { isUnderWindowsPath, sameWindowsPath } from '../platform/windows-paths';
import { checkArtifact, checkUpdate, compareVersions, SEMVER_RE, verifyManifest, type ReleaseArtifact, type ReleaseKeys } from './manifest';
import { isNpmArtifact } from './npm-source';
import { installedManifestFiles } from './site';
import { describeError, fetchBinaries, fetchNewestManifest, isNpmInstall, MAX_MANIFEST_BYTES, NPM_UPDATE, npmCommandNote, releaseSource, UPDATE_LOCK, type UpdateFetch, type UpdateOutcome, type UpdateRefusalReason } from './update';
import type { BuildInfo } from '../version';
import { launcherMatches, placeWindowsHookLauncher, windowsHookLauncherPath } from './windows-hook-launcher';
import { migrateWindowsHookFiles } from './windows-hook-migration';

const W = nodePath.win32;

/** The binary's file name in the install folder. */
export const WINDOWS_EXE = 'governagents.exe';
/** Its name in an install from before the rename (`Programs\SwaYantra\`, updated in place), and the other name's copy in a new one. */
export const LEGACY_WINDOWS_EXE = 'swayantra.exe';
/** `governagents.exe.old-<version>` (plus `-<random>` when taken): what `update` renames the previous binary to. */
export const OLD_BINARY_PREFIX = `${WINDOWS_EXE}.old-`;
/** The names the sweep deletes (either name). 2.2's `agent.self-tamper` / `agent.config-tamper` sets cover them (`hook-binary`). */
export const OLD_BINARY_RE = /^(?:governagents|swayantra)(?:-hook)?\.exe\.old-[0-9A-Za-z][0-9A-Za-z.-]{0,79}$/i;
/**
 * `update`'s temporary download in the install folder, and `install.ps1`'s copy (`.governagents-install-<guid>.exe`;
 * `.swayantra-` before the rename): removed by whoever made it, or, after a kill, by the next `update` under its lock.
 */
export const UPDATE_TEMP_RE = /^\.(?:governagents|swayantra)-(?:update-\d{1,10}-[0-9a-f]{1,32}|install-[0-9a-f]{32}|hook-[0-9a-f]{1,32})\.exe$/i;
/** The managed install's folder under `FOLDERID_ProgramFiles`. */
export const MANAGED_INSTALL_FOLDER = 'GovernAgents';
/** A move that meets a sharing violation is retried this many times, `MOVE_RETRY_SLEEP_MS` apart (about 2 s). */
export const DEFAULT_MOVE_ATTEMPTS = 40;
export const MOVE_RETRY_SLEEP_MS = 50;
/** How long `update` waits for another update's lock. */
export const UPDATE_LOCK_WAIT_MS = 2_000;
/** The largest file `hash` reads (a release binary is tens of megabytes). */
export const MAX_BINARY_BYTES = 1024 * 1024 * 1024;
/** What to tell a user whose install `update` cannot use. (Since then, the install guide's "On Windows" has the one-liner too; the dev page has the details.) */
export const WINDOWS_REINSTALL = 'reinstall with the Windows installer, install.ps1 (docs/dev/windows.md, "The installer and update")';

/** In use: a handle without delete sharing (an antivirus scanner), a running image, a pending delete. */
const IN_USE: ReadonlySet<number> = new Set([WIN32_ERROR.SHARING_VIOLATION, WIN32_ERROR.ACCESS_DENIED, WIN32_ERROR.LOCK_VIOLATION]);
/** The name is taken (`MoveFileExW` without replace answers `ERROR_ALREADY_EXISTS`; `ERROR_FILE_EXISTS` is accepted too). */
const TAKEN: ReadonlySet<number> = new Set([WIN32_ERROR.ALREADY_EXISTS, WIN32_ERROR.FILE_EXISTS]);
const GONE: ReadonlySet<number> = new Set([WIN32_ERROR.FILE_NOT_FOUND, WIN32_ERROR.PATH_NOT_FOUND]);
const codeOf = (e: unknown): number | null => (e instanceof Win32Error ? e.code : null);
const utf8 = (b: Uint8Array): string => Buffer.from(b).toString('utf8');
const sha = (b: Uint8Array): string => createHash('sha256').update(b).digest('hex');

export type InstallKind = 'file' | 'dir' | 'link' | null;

/** The file calls `update` and the sweep make. Every path is a Windows path; every failure of a Win32 call is a `Win32Error`. */
export interface WindowsInstallFs {
  /** The names in a folder; null when it does not exist (or cannot be listed). */
  list(dir: string): string[] | null;
  /** What `p` is, without following a link (a junction, symbolic link or mount point is `link`); null when missing. */
  kind(p: string): InstallKind;
  /** At most `maxBytes` of a file; null when it does not exist. */
  read(p: string, maxBytes: number): Uint8Array | null;
  /** The SHA-256 and size of a file; null when it does not exist. */
  hash(p: string): { sha256: string; size: number } | null;
  /** Create `p` (never over an existing file), write `bytes`, flush, close. */
  createNew(p: string, bytes: Uint8Array): void;
  /** `MoveFileExW` without replace: fails when `to` exists. */
  moveNoReplace(from: string, to: string): void;
  deleteFile(p: string): void;
  /** Replace a small file whole, atomically (the saved manifest): the `atomicReplace`. */
  replace(p: string, text: string): void;
  /** Run `fn` holding the lock on `<file>.lock`; throws `LockTimeoutError` when another holds it past `waitMs`. */
  withLock<T>(file: string, fn: () => T, waitMs: number): T;
  sleep(ms: number): void;
}

/** What `Get-AuthenticodeSignature` reported. */
export interface AuthenticodeResult {
  /** `SignatureStatus`: `Valid`, `UnknownError`, `NotSigned`, `HashMismatch`, `NotTrusted`, `NotSupportedFileFormat`, `Incompatible`. */
  status: string;
  /** `SignerCertificate.Subject`. */
  subject: string | null;
  thumbprint: string | null;
  /** `TimeStamperCertificate.Subject`. */
  timestamper: string | null;
}

export type AuthenticodeCheck = (file: string) => AuthenticodeResult | { error: string };

export interface WindowsUpdateDeps {
  /** The profile (`FOLDERID_Profile`), for `.governagents\release\` and `.governagents\locks\` (or an existing `.swayantra`). */
  home: string;
  /** `FOLDERID_LocalAppData`: the user install is `<it>\Programs\GovernAgents\governagents.exe` (or an existing `Programs\SwaYantra\swayantra.exe`). */
  localAppData: string;
  /** `FOLDERID_ProgramFiles`: the managed install is `<it>\GovernAgents\`. Null when it cannot be read. */
  programFiles: string | null;
  build: BuildInfo;
  /** `process.execPath`: the binary this process runs as. */
  execPath: string;
  keys: ReleaseKeys;
  now: () => number;
  fetch: UpdateFetch;
  fs: WindowsInstallFs;
  authenticode: AuthenticodeCheck;
  /** The pinned publisher subject (`WINDOWS_PUBLISHER_SUBJECT`); null refuses every update. */
  publisher: string | null;
  random?: () => string;
  pid?: number;
  lockWaitMs?: number;
  moveAttempts?: number;
}

const refuse = (reason: UpdateRefusalReason, detail: string, fix?: string): UpdateOutcome => ({ ok: false, reason, detail, ...(fix ? { fix } : {}) });

/**
 * Where the Windows user install, its lock and its saved manifest are: `Programs\GovernAgents\governagents.exe`, or the
 * install from before the rename (`Programs\SwaYantra\swayantra.exe`) while it exists; the state folder by the rule
 * in `../platform/state-dir.ts`. `exists` is the test seam (default: the file system).
 */
export function windowsInstallPaths(home: string, localAppData: string, exists?: (p: string) => boolean): { binary: string; dir: string; lock: string; saved: { manifest: string; signature: string } } {
  const ctx = { home, env: {}, knownFolders: { localAppData }, ...(exists ? { exists } : {}) };
  const binary = userInstallPath(WINDOWS_TABLE, ctx);
  return { binary, dir: W.dirname(binary), lock: W.join(locksDir(WINDOWS_TABLE, ctx), UPDATE_LOCK), saved: installedManifestFiles(home, exists) };
}

/** The binary's other name in its folder (`swayantra.exe` beside `governagents.exe`, and the reverse). */
export const otherWindowsExe = (binary: string): string => W.join(W.dirname(binary), W.basename(binary).toLowerCase() === LEGACY_WINDOWS_EXE ? WINDOWS_EXE : LEGACY_WINDOWS_EXE);

/** The managed install's folder, `<ProgramFiles>\GovernAgents`. */
export const windowsManagedDir = (programFiles: string): string => W.join(programFiles, MANAGED_INSTALL_FOLDER);

export interface SweepResult {
  deleted: string[];
  /** Still in use (a hook or this process runs from it, or a scanner holds it): left for a later run. */
  inUse: string[];
  /** Could not be deleted for another reason (a folder of that name, a permission): left alone. */
  failed: string[];
}

/**
 * Delete the `.old-*` binaries in the install folder (and, with `temps`, `update`'s leftover temporary
 * downloads, which only a caller holding the update lock may remove). Never throws.
 */
export function sweepOldBinaries(fs: Pick<WindowsInstallFs, 'list' | 'kind' | 'deleteFile'>, dir: string, opts: { temps?: boolean } = {}): SweepResult {
  const out: SweepResult = { deleted: [], inUse: [], failed: [] };
  let names: string[] | null;
  try { names = fs.list(dir); } catch { names = null; }
  for (const name of names ?? []) {
    if (!OLD_BINARY_RE.test(name) && !(opts.temps && UPDATE_TEMP_RE.test(name))) continue;
    const p = W.join(dir, name);
    let kind: InstallKind;
    try { kind = fs.kind(p); } catch { out.failed.push(p); continue; }
    if (kind === null) continue;
    if (kind === 'dir') { out.failed.push(p); continue; }
    try {
      fs.deleteFile(p);
      out.deleted.push(p);
    } catch (e) {
      const c = codeOf(e);
      if (c !== null && GONE.has(c)) continue;
      if (c !== null && IN_USE.has(c)) out.inUse.push(p);
      else out.failed.push(p);
    }
  }
  return out;
}

/** `moveNoReplace`, retried while the file is in use. A taken name is never retried. (also the npm copy, `./npm-install-windows.ts`.) */
export function moveRetrying(fs: Pick<WindowsInstallFs, 'moveNoReplace' | 'sleep'>, from: string, to: string, attempts: number): void {
  for (let i = 1; ; i += 1) {
    try {
      fs.moveNoReplace(from, to);
      return;
    } catch (e) {
      const c = codeOf(e);
      if (i >= attempts || c === null || !IN_USE.has(c)) throw e;
      fs.sleep(MOVE_RETRY_SLEEP_MS);
    }
  }
}

/** A version label that is safe in a file name (and matches `OLD_BINARY_RE`). */
const asideLabel = (v: string): string => (/^[0-9A-Za-z][0-9A-Za-z.-]{0,40}$/.test(v) ? v : 'unknown');

/** Rename `binary` aside to `<name>.exe.old-<label>`, or `…-<random>` when that is taken. */
export function renameAside(fs: Pick<WindowsInstallFs, 'moveNoReplace' | 'sleep'>, binary: string, label: string, random: () => string, attempts: number = DEFAULT_MOVE_ATTEMPTS): { ok: true; path: string } | { ok: false; detail: string } {
  const base = `${binary}.old-${asideLabel(label)}`;
  for (let i = 0; i < 8; i += 1) {
    const candidate = i === 0 ? base : `${base}-${random()}`;
    try {
      moveRetrying(fs, binary, candidate, attempts);
      return { ok: true, path: candidate };
    } catch (e) {
      const c = codeOf(e);
      if (c !== null && TAKEN.has(c)) continue;
      return { ok: false, detail: describeError(e) };
    }
  }
  return { ok: false, detail: `every ${W.basename(base)} name tried is taken` };
}

/**
 * Replace the copy under the binary's other name (`otherWindowsExe`) with `bytes`, when there is one: a new file moved
 * in after the old one is renamed aside (a running copy cannot be overwritten). Never throws; returns the warnings.
 */
export function refreshOtherExe(fs: WindowsInstallFs, binary: string, bytes: Uint8Array, random: () => string, attempts: number = DEFAULT_MOVE_ATTEMPTS): string[] {
  const other = otherWindowsExe(binary);
  let kind: InstallKind;
  try { kind = fs.kind(other); } catch (e) { return [`could not check ${other} (${describeError(e)})`]; }
  if (kind === null) return [];
  if (kind !== 'file') return [`${other} is not a plain file, so it was left as it is`];
  const temp = W.join(W.dirname(binary), `.governagents-update-${process.pid}-${random()}.exe`);
  try { fs.createNew(temp, bytes); } catch (e) {
    try { fs.deleteFile(temp); } catch { /* gone */ }
    return [`could not write the new ${W.basename(other)} (${describeError(e)}); it still runs the previous release`];
  }
  const aside = renameAside(fs, other, 'alias', random, attempts);
  if (!aside.ok) {
    try { fs.deleteFile(temp); } catch { /* the next update removes it */ }
    return [`could not rename ${other} aside (${aside.detail}); it still runs the previous release`];
  }
  try { moveRetrying(fs, temp, other, attempts); } catch (e) {
    try { moveRetrying(fs, aside.path, other, attempts); } catch { /* the sweep leaves the .old-* file; reinstall puts the name back */ }
    try { fs.deleteFile(temp); } catch { /* the next update removes it */ }
    return [`could not move the new ${W.basename(other)} into place (${describeError(e)}); it still runs the previous release`];
  }
  return [];
}

/** Why a signature does not let `update` install the file; null when it does. */
export function authenticodeProblem(r: AuthenticodeResult | { error: string }, pinned: string): string | null {
  if ('error' in r) return `its Authenticode signature could not be checked (${r.error})`;
  if (r.status !== 'Valid') return `its Authenticode signature is ${r.status}, not Valid`;
  if (r.subject !== pinned) return `it is signed by ${JSON.stringify(r.subject ?? '(no signer)')}, not by the pinned publisher ${JSON.stringify(pinned)}`;
  return null;
}

const kindOf = (fs: WindowsInstallFs, p: string): InstallKind | 'unreadable' => {
  try { return fs.kind(p); } catch { return 'unreadable'; }
};

/**
 * Checks for, and with `check: false` installs, the newest release of the channel the Windows user install came
 * from. Never throws for a refusal: every outcome is a value.
 */
export async function runWindowsUpdate(deps: WindowsUpdateDeps, opts: { check: boolean }): Promise<UpdateOutcome> {
  let paths: ReturnType<typeof windowsInstallPaths>;
  try { paths = windowsInstallPaths(deps.home, deps.localAppData, (p) => { const k = kindOf(deps.fs, p); return k !== null && k !== 'unreadable'; }); } catch (e) {
    return refuse('platform', `cannot tell where the user install is (${describeError(e)})`);
  }
  const userBin = paths.binary;
  const dir = paths.dir;
  if (!deps.build.compiled) return refuse('not-compiled', `this is a run from source (${deps.execPath}), which no release manifest lists`, `run ${userBin} update`);
  if (deps.programFiles) {
    const managed = windowsManagedDir(deps.programFiles);
    if (isUnderWindowsPath(deps.execPath, managed)) {
      return refuse('managed', `${deps.execPath} is the managed install (${managed}), which a standard user cannot write: updates come from the deployment (Intune or Group Policy) that installed it`, 'ask whoever manages this machine to roll out the new release');
    }
  }

  const dk = kindOf(deps.fs, dir);
  if (dk === 'link') return refuse('not-regular', `${dir} is a link (a junction, symbolic link or mount point); update replaces only the folder install.ps1 makes`, WINDOWS_REINSTALL);
  if (dk === 'file' || dk === 'unreadable') return refuse('not-regular', `${dir} is not a folder update can use`, WINDOWS_REINSTALL);
  const k = dk === 'dir' ? kindOf(deps.fs, userBin) : null;
  if (k === null) return refuse('no-install', `there is no user install at ${userBin}`, isNpmInstall(deps.execPath) ? NPM_UPDATE : WINDOWS_REINSTALL);
  if (k !== 'file') return refuse('not-regular', `${userBin} is ${k === 'link' ? 'a link' : 'not a regular file'}; update replaces only the file install.ps1 installs`, WINDOWS_REINSTALL);

  // Where the install came from: the saved, signed manifest.
  let savedText: string;
  let savedSig: string;
  try {
    const m = deps.fs.read(paths.saved.manifest, MAX_MANIFEST_BYTES);
    const s = deps.fs.read(paths.saved.signature, MAX_MANIFEST_BYTES);
    if (!m || !s) throw new Error('missing');
    savedText = utf8(m);
    savedSig = utf8(s);
  } catch {
    return refuse('no-saved-manifest', `no saved release manifest at ${paths.saved.manifest}, so update cannot tell which install site and channel this install came from`, `${WINDOWS_REINSTALL}; it saves the manifest`);
  }
  const sv = verifyManifest(savedText, savedSig, deps.keys);
  if (!sv.ok) return refuse('saved-manifest-refused', `the saved release manifest ${paths.saved.manifest} is refused (${sv.reason}: ${sv.detail})`, WINDOWS_REINSTALL);
  const target = deps.build.target;
  const origin = releaseSource(sv.manifest, target);
  if (!origin.ok) return refuse('unknown-site', origin.detail, WINDOWS_REINSTALL);

  // The floor: never below the release saved here, nor below this binary when it is the user install.
  const runningIsUser = sameWindowsPath(deps.execPath, userBin);
  let floor = sv.manifest.version;
  if (runningIsUser && SEMVER_RE.test(deps.build.version) && compareVersions(deps.build.version, floor) > 0) floor = deps.build.version;
  let installed: { sha256: string; size: number } | null;
  try { installed = deps.fs.hash(userBin); } catch { installed = null; }
  const installedVersion = installed && checkArtifact(sv.manifest, target, installed).ok ? sv.manifest.version : runningIsUser ? deps.build.version : null;

  const newest = await fetchNewestManifest(deps, origin.source, sv.manifest.channel);
  if (!newest.ok) return newest.outcome;
  const { url: mUrl, manifest: manifestText, signature: signatureText } = newest;
  const u = checkUpdate(floor, { manifest: manifestText, signature: signatureText }, deps.now(), { publicKeys: deps.keys, channel: newest.channel });
  if (!u.ok) {
    const fix = u.reason === 'downgrade' ? 'nothing to do: the installed release is newer than the channel offers' : u.reason === 'not-yet-valid' ? 'check this machine\'s clock' : 'run governagents update again later; if it keeps failing, report it (the install site is not serving a release this build trusts)';
    return refuse(u.reason, `${mUrl}: ${u.detail}`, fix);
  }
  const channel = u.manifest.channel;
  const next = (u.manifest.artifacts as Record<string, ReleaseArtifact | undefined>)[target];
  if (!next) return refuse('no-artifact', `the ${u.manifest.version} manifest has no ${target} binary`);
  if (!next.hookLauncher) return refuse('no-artifact', `the ${u.manifest.version} manifest has no authenticated native Windows hook launcher; nothing was installed`);
  let installedLauncher: { sha256: string; size: number } | null;
  try { installedLauncher = deps.fs.hash(windowsHookLauncherPath(userBin)); } catch { installedLauncher = null; }
  const matchesNext = installed !== null && checkArtifact(u.manifest, target, installed).ok && launcherMatches(next.hookLauncher, installedLauncher);
  if (u.action === 'current' && matchesNext) {
    if (!opts.check) {
      try { deps.fs.withLock(paths.lock, () => migrateWindowsHookFiles(deps.fs, deps.home, userBin), deps.lockWaitMs ?? UPDATE_LOCK_WAIT_MS); }
      catch (e) { return refuse('write-failed', `the native hook entry migration failed (${describeError(e)}); run governagents init before using hooks`); }
    }
    return { ok: true, action: 'current', version: u.manifest.version, channel, binary: userBin };
  }
  const repair = u.action === 'current';
  const from = installedVersion ?? 'unknown';
  if (opts.check) return { ok: true, action: 'available', from, to: u.manifest.version, channel, binary: userBin, repair };

  // An npm release's trust root is the signed manifest, as when `init` copies the npm binary (`./npm-install-windows.ts`):
  // with no publisher pinned it is the only check. Once one is pinned, the Authenticode check applies here too.
  const publisher = deps.publisher;
  const fromNpm = isNpmArtifact(next, target, u.manifest.version);
  if (!publisher && !fromNpm) {
    return refuse('authenticode', 'this build pins no Windows publisher (WINDOWS_PUBLISHER_SUBJECT, packages/cli/src/release/windows-publisher.ts), so it cannot check a new binary\'s Authenticode signature; nothing was downloaded or installed', `${WINDOWS_REINSTALL}, from a release that pins its publisher`);
  }
  const b = await fetchBinaries(deps, u.manifest, target);
  if (!b.ok) return b.outcome;
  const got = checkArtifact(u.manifest, target, { sha256: sha(b.binary), size: b.binary.length });
  if (!got.ok) return refuse(got.reason, `${next.url}: ${got.detail}; nothing was installed`, 'run governagents update again; if it keeps failing, report it');
  const hook = b.hookLauncher;
  if (!hook || !launcherMatches(next.hookLauncher, { sha256: sha(hook), size: hook.length })) return refuse('hash-mismatch', 'the native hook launcher does not match the signed release manifest; nothing was installed');

  const random = deps.random ?? (() => randomBytes(6).toString('hex'));
  const pid = deps.pid ?? process.pid;
  const attempts = deps.moveAttempts ?? DEFAULT_MOVE_ATTEMPTS;
  const removeQuietly = (p: string) => { try { deps.fs.deleteFile(p); } catch { /* gone, or in use: the next update removes it */ } };

  const work = (): UpdateOutcome => {
    // Leftovers of an update that was killed, and old binaries nothing runs from any more.
    sweepOldBinaries(deps.fs, dir, { temps: true });
    const temp = W.join(dir, `.governagents-update-${pid}-${random()}.exe`);
    try { deps.fs.createNew(temp, b.binary); } catch (e) {
      removeQuietly(temp);
      return refuse('write-failed', `could not write ${temp} (${describeError(e)}); nothing was installed`, 'run governagents update again');
    }
    let placed = false;
    let launcher: ReturnType<typeof placeWindowsHookLauncher> | undefined;
    let migrated: ReturnType<typeof migrateWindowsHookFiles> | undefined;
    try {
      // What is moved into place is exactly the release: the bytes on disk, not the buffer, are checked.
      let onDisk: { sha256: string; size: number } | null;
      try { onDisk = deps.fs.hash(temp); } catch { onDisk = null; }
      const c = onDisk ? checkArtifact(u.manifest, target, onDisk) : null;
      if (!c || !c.ok) return refuse('hash-mismatch', `the file written for ${userBin} does not match the release (${c && !c.ok ? c.detail : 'it cannot be read back'}); nothing was installed`, 'run governagents update again; if it keeps failing, report it');
      const problem = publisher ? authenticodeProblem(deps.authenticode(temp), publisher) : null;
      if (problem) return refuse('authenticode', `${next.url}: ${problem}; nothing was installed`, 'run governagents update again; if it keeps failing, report it');
      launcher = placeWindowsHookLauncher(deps.fs, userBin, next.hookLauncher, hook, { random, ...(publisher ? { authenticate: (file: string) => authenticodeProblem(deps.authenticode(file), publisher) } : {}) });
      migrated = migrateWindowsHookFiles(deps.fs, deps.home, userBin);
      const aside = renameAside(deps.fs, userBin, from, random, attempts);
      if (!aside.ok) return refuse('write-failed', `could not rename ${userBin} aside (${aside.detail}); the installed binary is unchanged`, `close what holds ${nodePath.win32.basename(userBin)} open (or wait for the antivirus scan), then run governagents update again`);
      try {
        moveRetrying(deps.fs, temp, userBin, attempts);
        placed = true;
      } catch (e) {
        try { moveRetrying(deps.fs, aside.path, userBin, attempts); } catch (e2) {
          return refuse('write-failed', `could not move the new binary into place (${describeError(e)}) nor the previous one back (${describeError(e2)}): there is no binary at ${userBin} now, and the previous one is ${aside.path}`, `rename ${aside.path} back to ${W.basename(userBin)} (Rename-Item), or reinstall with install.ps1`);
        }
        return refuse('write-failed', `could not move the new binary into place (${describeError(e)}); the previous binary is back at ${userBin}, unchanged`, 'run governagents update again');
      }
      try {
        deps.fs.replace(paths.saved.manifest, manifestText);
        deps.fs.replace(paths.saved.signature, signatureText);
      } catch (e) {
        return refuse('write-failed', `${userBin} is now the ${u.manifest.version} release, but the saved manifest could not be written (${describeError(e)})`, 'run governagents update again; it rewrites the saved manifest');
      }
      // The binary's other name, where the installer put one (`swayantra.exe` beside `governagents.exe`): the same
      // release, so `swayantra` keeps running what `governagents` runs. Best effort: a failure is a warning.
      const warnings = refreshOtherExe(deps.fs, userBin, b.binary, random, attempts);
      if (isNpmInstall(deps.execPath)) warnings.push(npmCommandNote(deps.build.version));
      // The previous binary is deleted now when nothing runs from it; otherwise a later run deletes it.
      const swept = sweepOldBinaries(deps.fs, dir);
      const kept = [...swept.inUse, ...swept.failed];
      return { ok: true, action: repair ? 'repaired' : 'updated', from, to: u.manifest.version, channel, binary: userBin, sha256: got.artifact.sha256, alias: null, aside: aside.path, kept, ...(warnings.length ? { warnings } : {}) };
    } finally {
      if (placed) launcher?.finish(); else { try { migrated?.rollback(); } finally { launcher?.rollback(); } }
      if (!placed) removeQuietly(temp);
    }
  };

  try {
    return deps.fs.withLock(paths.lock, work, deps.lockWaitMs ?? UPDATE_LOCK_WAIT_MS);
  } catch (e) {
    if (e instanceof LockTimeoutError) return refuse('locked', `${paths.lock}: another governagents update is running`, 'wait for the other governagents update to finish, then run it again');
    return refuse('write-failed', `could not replace ${userBin}: ${describeError(e)}`, 'run governagents update again; the installed binary is either the old release or the new one, never a partial file');
  }
}

// ---------------------------------------------------------------------------
// The file calls over the Win32 layer
// ---------------------------------------------------------------------------

/**
 * `WindowsInstallFs` over the `Win32` and `WindowsPlatform`: a path is opened with
 * `FILE_FLAG_OPEN_REPARSE_POINT`, so a link is seen as a link, never followed; the temporary download is created
 * with `CREATE_NEW` and inherits the install folder's DACL; moves are `MoveFileExW` without replace; the saved
 * manifest is the `atomicReplace` and the lock its `LockFileEx`. `listDir` is `readdirSync` on a Windows host.
 */
export function win32InstallFs(o: { win32: Win32; platform: Pick<WindowsPlatform, 'atomicReplace' | 'withFileLock'>; listDir: (dir: string) => string[] }): WindowsInstallFs {
  const w = o.win32;
  return {
    list(dir) {
      try { return o.listDir(dir); } catch { return null; }
    },
    kind(p) {
      const h = w.open(p, 'query');
      if (h === null) return null;
      try {
        const i = w.info(h);
        if (i.attributes & FILE_ATTRIBUTE.REPARSE_POINT) return 'link';
        return i.attributes & FILE_ATTRIBUTE.DIRECTORY ? 'dir' : 'file';
      } finally {
        w.close(h);
      }
    },
    read: (p, maxBytes) => w.readFile(p, maxBytes, false),
    hash(p) {
      const bytes = w.readFile(p, MAX_BINARY_BYTES, false);
      return bytes === null ? null : { sha256: sha(bytes), size: bytes.length };
    },
    createNew(p, bytes) {
      // No DACL is given: the file inherits the install folder's (the user's own folder under LocalAppData).
      const h = w.open(p, 'create-new');
      if (h === null) throw new Error(`${p} could not be created`);
      let written = false;
      try {
        w.write(h, bytes);
        w.flush(h);
        written = true;
      } finally {
        w.close(h);
        if (!written) { try { w.deleteFile(p); } catch { /* nothing to remove */ } }
      }
    },
    moveNoReplace: (from, to) => w.moveNoReplace(from, to),
    deleteFile: (p) => w.deleteFile(p),
    replace: (p, text) => o.platform.atomicReplace(p, text),
    withLock: (file, fn, waitMs) => o.platform.withFileLock(file, fn, { waitMs }),
    sleep: (ms) => w.sleep(ms),
  };
}

// ---------------------------------------------------------------------------
// The Authenticode check, through Windows PowerShell
// ---------------------------------------------------------------------------

/** The environment variable that carries the file to check (no quoting of a path in the command). */
export const AUTHENTICODE_FILE_ENV = 'SWAYANTRA_AUTHENTICODE_FILE';

/**
 * The script: `Get-AuthenticodeSignature` (Microsoft.PowerShell.Security, module-qualified so no function or alias
 * of that name runs), its `Status`, and the signer's and the timestamper's certificate, one `name=value` line each.
 * It uses no type outside the cmdlet's own output.
 */
export const AUTHENTICODE_SCRIPT = [
  "$ErrorActionPreference = 'Stop'",
  // Module loading would otherwise write its progress to stderr as CLIXML when the output is redirected.
  "$ProgressPreference = 'SilentlyContinue'",
  `$s = Microsoft.PowerShell.Security\\Get-AuthenticodeSignature -LiteralPath $env:${AUTHENTICODE_FILE_ENV}`,
  '"status=$($s.Status)"',
  'if ($null -ne $s.SignerCertificate) { "subject=$($s.SignerCertificate.Subject)"; "thumbprint=$($s.SignerCertificate.Thumbprint)" }',
  'if ($null -ne $s.TimeStamperCertificate) { "timestamper=$($s.TimeStamperCertificate.Subject)" }',
].join('\n');

/** The arguments before the encoded command (about_PowerShell_exe: `-EncodedCommand` takes Base64 of UTF-16LE). */
export const AUTHENTICODE_ARGS = Object.freeze(['-NoProfile', '-NonInteractive', '-EncodedCommand'] as const);
export const AUTHENTICODE_TIMEOUT_MS = 60_000;

/**
 * How to run the check on `file`: Windows PowerShell 5.1 by its absolute path under `FOLDERID_System` (never
 * through `PATH`, as starts it), in the system folder, with an environment derived from the known folders
 * only (no `PSModulePath`, so PowerShell loads the module from its own folder).
 */
export function authenticodeCommand(o: { systemDir: string; home: string; localAppData: string; file: string }): { program: string; args: string[]; env: Record<string, string>; cwd: string } {
  const windir = W.dirname(o.systemDir);
  const temp = W.join(o.localAppData, 'Temp');
  return {
    program: W.join(o.systemDir, ...POWERSHELL_UNDER_SYSTEM),
    args: [...AUTHENTICODE_ARGS, Buffer.from(AUTHENTICODE_SCRIPT, 'utf16le').toString('base64')],
    env: { SystemRoot: windir, WINDIR: windir, USERPROFILE: o.home, LOCALAPPDATA: o.localAppData, TEMP: temp, TMP: temp, [AUTHENTICODE_FILE_ENV]: o.file },
    cwd: o.systemDir,
  };
}

/** The script's output as a result; null when it is not exactly the script's lines. */
export function parseAuthenticodeOutput(stdout: string): AuthenticodeResult | null {
  const fields = new Map<string, string>();
  for (const line of stdout.split(/\r?\n/)) {
    if (line === '') continue;
    const at = line.indexOf('=');
    if (at <= 0) return null;
    const name = line.slice(0, at);
    if (!['status', 'subject', 'thumbprint', 'timestamper'].includes(name) || fields.has(name)) return null;
    fields.set(name, line.slice(at + 1));
  }
  const status = fields.get('status');
  if (!status || !/^[A-Za-z]{1,40}$/.test(status)) return null;
  const opt = (v: string | undefined) => (v === undefined || v === '' ? null : v);
  return { status, subject: opt(fields.get('subject')), thumbprint: opt(fields.get('thumbprint')), timestamper: opt(fields.get('timestamper')) };
}

export type SpawnFn = (program: string, args: readonly string[], opts: { env: Record<string, string>; cwd: string; timeoutMs: number }) => { status: number | null; stdout: string; stderr: string };

/** The Authenticode check through Windows PowerShell's `Get-AuthenticodeSignature` (`spawn` is `spawnSync` on Windows). */
export function powershellAuthenticode(o: { systemDir: string; home: string; localAppData: string; spawn: SpawnFn }): AuthenticodeCheck {
  return (file) => {
    const cmd = authenticodeCommand({ systemDir: o.systemDir, home: o.home, localAppData: o.localAppData, file });
    let r: ReturnType<SpawnFn>;
    try { r = o.spawn(cmd.program, cmd.args, { env: cmd.env, cwd: cmd.cwd, timeoutMs: AUTHENTICODE_TIMEOUT_MS }); } catch (e) {
      return { error: `Windows PowerShell did not start (${describeError(e)})` };
    }
    if (r.status !== 0) return { error: `Windows PowerShell exited ${r.status ?? 'without an exit code'}${r.stderr.trim() ? `: ${r.stderr.trim().slice(0, 200)}` : ''}` };
    return parseAuthenticodeOutput(r.stdout) ?? { error: 'Windows PowerShell printed something other than the signature fields' };
  };
}
