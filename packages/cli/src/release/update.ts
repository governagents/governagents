/**
 * What `governagents update` does (and 5.1 "`update` rejects lower versions and expired manifests").
 *
 * It replaces the user install, `~/.swayantra/bin/swayantra` (the binary `install.sh` installs and
 * the hook entries name), with the newest release of the channel it was installed from:
 *
 *   1. It refuses where another tool owns the binary: a managed install (the running binary, or the
 *      user install, in a root-owned path such as `MANAGED_BINARY`: MDM updates it, 5.7.2), a
 *      Homebrew keg (`brew upgrade governagents`), a run from source (Bun, which no manifest lists),
 *      and `sudo` into a home that is not root's (the new file would be root's).
 *   2. Where to look and which channel come from the manifest `install.sh` (or the npm copy)
 *      saved in `~/.swayantra/release/`, once its signature verifies with the keys compiled into
 *      this build: the install site is the origin of its binary url for this target, which must be
 *      the site layout (`sitePaths.binary`), and the channel is its `channel`. Both are signed, so
 *      nothing on this machine that is not a release can point `update` anywhere else.
 *   3. It fetches `<site>/<channel>/manifest.json` and `.sig` and runs `checkUpdate` against
 *      the higher of the saved manifest's version and, when this process is the user install, the
 *      version it was built as: an unverifiable signature or key, an expired or not-yet-valid
 *      manifest, another channel and a lower version are refused before anything is downloaded.
 *   4. The same version is "up to date" when the user install hashes to its entry; when it does not
 *      (replaced, wrapped or damaged), `update` reinstalls the released binary (`repaired`).
 *   5. It downloads the binary for this target from the url the manifest names (at most the size it
 *      states), writes it to a temporary file beside the user install, and renames it into place
 *      only after the bytes on disk hash to the manifest's sha256 and size (`atomicWriteFile`'s
 *      check before the rename). A refusal at any point leaves the installed binary as it was.
 *   6. It then re-links `swayantra-hook` to the new file (a hard link, as `install.sh` makes it) and
 *      saves the new manifest and signature for `doctor`, each by rename. All of step 5 and 6 runs
 *      under `~/.swayantra/locks/update.lock`.
 *
 * A release published on npm only has no install site: its saved manifest names npm tarballs, and steps 3 and 5 read
 * the signed manifest and the binary from the npm packages instead (`./npm-source.ts`), with the same checks.
 *
 * Transport: Bun's `fetch` (the system's proxy variables apply, which a corporate network needs);
 * integrity never rests on it: the manifest is checked by signature and the binary by its signed
 * hash. Only https urls are fetched, and a redirect that leaves https is refused.
 *
 * Open source (`packages/cli`): local files and the install site; no tenant or database code.
 */
import { lstatSync, linkSync, readFileSync, realpathSync, renameSync, statSync, unlinkSync } from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import * as path from 'node:path';
import { MANAGED_BINARY } from '@governagents/connectors';
import { locksDir as tableLocksDir, userInstallPath as tableUserInstallPath, type PlatformTable } from '../platform/index';
import { HOOK_ALIAS_NAME, USER_BIN_NAMES } from '../platform/state-dir';
import { atomicWriteFile, refuseRootIntoUserHome, stableHookBinary, withFileLock, WriterError, type LockOptions } from '../writers/common';
import { checkArtifact, checkUpdate, compareVersions, SEMVER_RE, verifyManifest, type ReleaseArtifact, type ReleaseKeys, type ReleaseManifest, type UpdateRefusal } from './manifest';
import { isNpmArtifact, npmBinaries, npmLatestManifest, type NpmGet } from './npm-source';
import { hashFileSync } from './self-hash';
import { installedManifestFiles, sitePaths, siteUrl } from './site';
import type { BuildInfo } from '../version';

/** The largest manifest or signature read from the site. */
export const MAX_MANIFEST_BYTES = 64 * 1024;
export const MANIFEST_TIMEOUT_MS = 30_000;
/** A release binary is tens of megabytes; a slow link gets ten minutes. */
export const BINARY_TIMEOUT_MS = 10 * 60_000;
/** The lock `update` holds while it replaces the binary (`~/.swayantra/locks/update.lock`). */
export const UPDATE_LOCK = 'update';
/** The alias `install.sh` makes next to the binary (`bin/governagents.ts` `ALIASES`). */
export const HOOK_ALIAS = HOOK_ALIAS_NAME;

/** One GET: the status, and the body when it is 200 (empty otherwise). Throws on a transport failure or a body over `maxBytes`. */
export type UpdateFetch = (url: string, opts: { maxBytes: number; timeoutMs: number }) => Promise<{ status: number; body: Buffer }>;

export class BodyTooLargeError extends Error {
  constructor(readonly url: string, readonly maxBytes: number) {
    super(`${url} sent more than ${maxBytes} bytes`);
    this.name = 'BodyTooLargeError';
  }
}

/** Bun's `fetch`, https only, the body read up to `maxBytes` (one byte more is refused). */
export const defaultUpdateFetch: UpdateFetch = async (url, opts) => getCapped(url, opts, {});

/**
 * The same fetch through the hook configuration's HTTP CONNECT proxy (`proxy`), for the
 * daemon's automatic update: launchd and systemd start it with an empty environment (`env -i`), so the system's proxy
 * variables that `governagents update` run by hand picks up are not there. No proxy: `defaultUpdateFetch`.
 */
export function updateFetchVia(proxy: string | null | undefined): UpdateFetch {
  if (!proxy) return defaultUpdateFetch;
  return (url, opts) => getCapped(url, opts, { proxy });
}

async function getCapped(url: string, opts: { maxBytes: number; timeoutMs: number }, extra: { proxy?: string }): Promise<{ status: number; body: Buffer }> {
  if (!url.startsWith('https://')) throw new Error(`${url} is not an https url`);
  // Bun's `proxy` request option (as `../managed/enroll.ts` sends it); not in the DOM `RequestInit` type.
  const init: Record<string, unknown> = { method: 'GET', redirect: 'follow', headers: { accept: '*/*', 'user-agent': 'swayantra-update/1' }, signal: AbortSignal.timeout(opts.timeoutMs), ...(extra.proxy ? { proxy: extra.proxy } : {}) };
  const res = await fetch(url, init as RequestInit);
  if (res.url && !res.url.startsWith('https://')) { await res.body?.cancel().catch(() => {}); throw new Error(`${url} redirected to ${res.url}, which is not https`); }
  if (res.status !== 200) { await res.body?.cancel().catch(() => {}); return { status: res.status, body: Buffer.alloc(0) }; }
  const declared = Number(res.headers.get('content-length') ?? NaN);
  if (Number.isFinite(declared) && declared > opts.maxBytes) { await res.body?.cancel().catch(() => {}); throw new BodyTooLargeError(url, opts.maxBytes); }
  const chunks: Buffer[] = [];
  let total = 0;
  const reader = res.body?.getReader();
  if (reader) {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > opts.maxBytes) { await reader.cancel().catch(() => {}); throw new BodyTooLargeError(url, opts.maxBytes); }
      chunks.push(Buffer.from(value));
    }
  }
  return { status: 200, body: Buffer.concat(chunks) };
}

export interface UpdateDeps {
  home: string;
  platform: PlatformTable;
  build: BuildInfo;
  /** `process.execPath`: the binary this process runs as. */
  execPath: string;
  keys: ReleaseKeys;
  now: () => number;
  fetch: UpdateFetch;
  /** The effective uid (0 refuses an update into a home that is not root's); null where the OS has none. */
  euid: number | null;
  /** This process's uid: a binary owned by root while this is not root is a managed install. */
  uid: number | null;
  /** The owner uid of a path (symbolic links followed). Test seam: a test cannot make a root-owned file. */
  ownerOf?: (p: string) => number;
  /** Test seam: the managed binary path (default `MANAGED_BINARY`, 5.7.2's root-owned path). */
  managedBinary?: string;
  lock?: LockOptions;
}

export type UpdateRefusalReason =
  | UpdateRefusal
  | 'not-compiled' | 'root' | 'managed' | 'homebrew' | 'no-install' | 'not-regular'
  | 'no-saved-manifest' | 'saved-manifest-refused' | 'unknown-site'
  | 'unreachable' | 'no-artifact' | 'hash-mismatch' | 'size-mismatch' | 'too-large' | 'locked' | 'write-failed'
  // The new binary's Authenticode signature is not Valid by the pinned publisher
  // (or this build pins none); the Windows platform layer did not load.
  | 'authenticode' | 'platform';

export type UpdateOutcome =
  /** The user install is the channel's current release. */
  | { ok: true; action: 'current'; version: string; channel: string; binary: string }
  /** `--check`: what `update` would do. */
  | { ok: true; action: 'available'; from: string; to: string; channel: string; binary: string; repair: boolean }
  /**
   * Replaced: a newer release (`updated`), or the same release over a binary that did not match it (`repaired`).
   * 
   */
  | { ok: true; action: 'updated' | 'repaired'; from: string; to: string; channel: string; binary: string; sha256: string; alias: string | null; aside?: string | null; kept?: string[]; warnings?: string[] }
  | { ok: false; reason: UpdateRefusalReason; detail: string; fix?: string };

const refuse = (reason: UpdateRefusalReason, detail: string, fix?: string): UpdateOutcome => ({ ok: false, reason, detail, ...(fix ? { fix } : {}) });
const REINSTALL = 'reinstall with the install line (docs/oss/quickstart.md)';
/** For an npm package run with no user install (`init` makes one), and for the npm command itself. */
export const NPM_UPDATE = 'update it with npm: npm install -g governagents@latest';
/** The same for an npm package installed with sudo: its files are root's, so npm needs sudo again. */
export const SUDO_NPM_UPDATE = 'update it with npm: sudo npm install -g governagents@latest';
export const isNpmInstall = (file: string): boolean => realOr(file).split(/[\\/]/).includes('node_modules');

const hashOf = (bytes: Buffer): string => createHash('sha256').update(bytes).digest('hex');
const realOr = (p: string) => { try { return realpathSync(p); } catch { return p; } };

/** The file is root's and this process is not root: this account cannot replace it. */
function ownedByRoot(file: string, deps: Pick<UpdateDeps, 'uid' | 'ownerOf'>): boolean {
  if (deps.uid === 0) return false;
  try { return (deps.ownerOf ?? ((p: string) => statSync(p).uid))(realOr(file)) === 0; } catch { return false; }
}

/** Why `update` must leave the binary this process runs as, or the user install, to another tool; null when it may replace it. */
export function ownedElsewhere(file: string, deps: Pick<UpdateDeps, 'home' | 'platform' | 'uid' | 'ownerOf' | 'managedBinary'>): UpdateOutcome | null {
  const managed = deps.managedBinary ?? MANAGED_BINARY;
  const real = realOr(file);
  if (real === managed || real.startsWith(`${path.dirname(managed)}${path.sep}`)) {
    return refuse('managed', `${real} is the managed install (${path.dirname(managed)}), which your device management (MDM) installs and updates`, 'ask whoever manages this machine to roll out the new release');
  }
  if (ownedByRoot(real, deps)) {
    if (isNpmInstall(real)) return refuse('managed', `${real} is an npm install owned by root (installed with sudo), which update does not replace`, SUDO_NPM_UPDATE);
    return refuse('managed', `${real} is owned by root, so it is a managed install (or one installed with sudo), which update does not replace`, 'your device management (MDM), or whoever installed it there, updates it');
  }
  let kind: string;
  try { kind = stableHookBinary(real, { userInstallPath: tableUserInstallPath(deps.platform, { home: deps.home, env: {} }), isExecutable: () => true }).kind; } catch { kind = 'as-is'; }
  if (kind === 'homebrew') return refuse('homebrew', `${real} is a Homebrew install`, `run brew upgrade ${/\/Cellar\/swayantra\//.test(real) ? 'swayantra' : 'governagents'}`);
  return null;
}

/** The install site a verified manifest came from: the origin of its binary url for `target`, if that url is the site layout. */
export function siteOf(m: ReleaseManifest, target: string): { ok: true; base: string; artifact: ReleaseArtifact } | { ok: false; detail: string } {
  const artifact = (m.artifacts as Record<string, ReleaseArtifact | undefined>)[target];
  if (!artifact) return { ok: false, detail: `the saved ${m.version} manifest has no ${target} binary` };
  let origin: string;
  try { origin = new URL(artifact.url).origin; } catch { return { ok: false, detail: `the saved manifest's ${target} url is not a url` }; }
  const t = target as Parameters<typeof sitePaths.binary>[1];
  const expected = siteUrl(origin, sitePaths.binary(m.version, t));
  // A manifest saved by a build from before the rename names `swayantra-<target>`: the same site layout under the earlier name.
  if (artifact.url !== expected && artifact.url !== siteUrl(origin, sitePaths.legacyBinary(m.version, t))) return { ok: false, detail: `the saved manifest's ${target} url (${artifact.url}) is not the install site's layout (${expected})` };
  return { ok: true, base: origin, artifact };
}

export function describeError(e: unknown): string {
  if (e instanceof Error) {
    const code = (e as NodeJS.ErrnoException).code;
    return code && !e.message.includes(code) ? `${e.message} (${code})` : e.message;
  }
  return String(e);
}

/** One download from the install site, capped at `maxBytes`; a failure is the outcome to return (the Windows update uses it too). */
export async function fetchFromSite(deps: Pick<UpdateDeps, 'fetch'>, url: string, maxBytes: number, timeoutMs: number): Promise<{ ok: true; body: Buffer } | { ok: false; outcome: UpdateOutcome }> {
  let r: { status: number; body: Buffer };
  try { r = await deps.fetch(url, { maxBytes, timeoutMs }); } catch (e) {
    if (e instanceof BodyTooLargeError) return { ok: false, outcome: refuse('too-large', `${url} is larger than the ${maxBytes} bytes expected; nothing was installed`) };
    return { ok: false, outcome: refuse('unreachable', `could not download ${url}: ${describeError(e)}`, 'check the network (update uses the system proxy settings), then run governagents update again') };
  }
  if (r.status !== 200) return { ok: false, outcome: refuse('unreachable', `${url} answered ${r.status}`, 'run governagents update again later') };
  if (r.body.length > maxBytes) return { ok: false, outcome: refuse('too-large', `${url} is larger than the ${maxBytes} bytes expected; nothing was installed`) };
  return { ok: true, body: r.body };
}

/** Where the install's releases are published: its install site, or npm. */
export type ReleaseSource = { kind: 'site'; base: string } | { kind: 'npm' };
export function releaseSource(m: ReleaseManifest, target: string): { ok: true; source: ReleaseSource } | { ok: false; detail: string } {
  if (isNpmArtifact((m.artifacts as Record<string, ReleaseArtifact | undefined>)[target], target, m.version)) return { ok: true, source: { kind: 'npm' } };
  const site = siteOf(m, target);
  return site.ok ? { ok: true, source: { kind: 'site', base: site.base } } : site;
}

const npmGet = (deps: Pick<UpdateDeps, 'fetch'>): NpmGet<UpdateOutcome> => (url, maxBytes, kind) => fetchFromSite(deps, url, maxBytes, kind === 'binary' ? BINARY_TIMEOUT_MS : MANIFEST_TIMEOUT_MS);
const npmProblem = (problem: string): UpdateOutcome => refuse('unreachable', problem, 'run governagents update again later; if it keeps failing, report it');

/** The newest signed manifest the source offers, unverified (`checkUpdate` is the caller's). `channel` is undefined where the source has none. */
export async function fetchNewestManifest(deps: Pick<UpdateDeps, 'fetch'>, source: ReleaseSource, channel: string): Promise<{ ok: true; url: string; manifest: string; signature: string; channel: string | undefined } | { ok: false; outcome: UpdateOutcome }> {
  if (source.kind === 'npm') {
    const r = await npmLatestManifest(npmGet(deps));
    if (r.ok) return { ...r, channel: undefined };
    return { ok: false, outcome: 'problem' in r ? npmProblem(r.problem) : r.outcome };
  }
  const url = siteUrl(source.base, sitePaths.channelManifest(channel));
  const m = await fetchFromSite(deps, url, MAX_MANIFEST_BYTES, MANIFEST_TIMEOUT_MS);
  if (!m.ok) return m;
  const s = await fetchFromSite(deps, siteUrl(source.base, sitePaths.channelSignature(channel)), MAX_MANIFEST_BYTES, MANIFEST_TIMEOUT_MS);
  if (!s.ok) return s;
  return { ok: true, url, manifest: m.body.toString('utf8'), signature: s.body.toString('utf8'), channel };
}

/** The binary of `target` (and its Windows hook launcher) that a verified manifest names, unhashed: the caller checks them. */
export async function fetchBinaries(deps: Pick<UpdateDeps, 'fetch'>, m: ReleaseManifest, target: string): Promise<{ ok: true; binary: Buffer; hookLauncher: Buffer | null } | { ok: false; outcome: UpdateOutcome }> {
  const artifact = (m.artifacts as Record<string, ReleaseArtifact | undefined>)[target]!;
  if (isNpmArtifact(artifact, target, m.version)) {
    const r = await npmBinaries(npmGet(deps), m, target);
    if (r.ok) return r;
    return { ok: false, outcome: 'problem' in r ? npmProblem(r.problem) : r.outcome };
  }
  const b = await fetchFromSite(deps, artifact.url, artifact.size, BINARY_TIMEOUT_MS);
  if (!b.ok) return b;
  if (!artifact.hookLauncher) return { ok: true, binary: b.body, hookLauncher: null };
  const h = await fetchFromSite(deps, artifact.hookLauncher.url, artifact.hookLauncher.size, BINARY_TIMEOUT_MS);
  return h.ok ? { ok: true, binary: b.body, hookLauncher: h.body } : h;
}

/** The npm command is its own copy: an update of the user install leaves it at its version. */
export const npmCommandNote = (version: string, sudo = false): string => `the npm command that ran this is still ${version}; ${sudo ? 'sudo ' : ''}npm install -g governagents@latest brings it level (the hooks already run the new release)`;

/** A hard link `alias` → `file`, replaced by rename (a running alias keeps its old file). */
function relinkAlias(file: string, alias: string): void {
  const tmp = path.join(path.dirname(alias), `.${path.basename(alias)}.swayantra-${process.pid}-${randomBytes(6).toString('hex')}.tmp`);
  linkSync(file, tmp);
  try { renameSync(tmp, alias); } catch (e) { try { unlinkSync(tmp); } catch { /* gone */ } throw e; }
}

/**
 * Checks for, and with `check: false` installs, the newest release of the channel the user install
 * came from. Never throws for a refusal: every outcome is a value.
 */
export async function runUpdate(deps: UpdateDeps, opts: { check: boolean }): Promise<UpdateOutcome> {
  const where = { home: deps.home, env: {} };
  // `~/.governagents/bin/governagents`, or the install from before the rename (`../platform/state-dir.ts`).
  const userBin = tableUserInstallPath(deps.platform, where);
  if (!deps.build.compiled) return refuse('not-compiled', `this is a run from source (${deps.execPath}), which no release manifest lists`, `run ${userBin} update`);
  try { refuseRootIntoUserHome({ paths: { home: deps.home, env: {} }, euid: deps.euid }); } catch (e) {
    return refuse('root', e instanceof WriterError ? e.message : describeError(e), 'run governagents update without sudo');
  }
  // An npm command installed with sudo is root's, but it is not what update replaces: that is the account's own copy
  // below, which `init` made and the hooks run.
  const npmByRoot = isNpmInstall(deps.execPath) && ownedByRoot(deps.execPath, deps);
  const elsewhere = npmByRoot ? null : ownedElsewhere(deps.execPath, deps);
  if (elsewhere) return elsewhere;

  let st: ReturnType<typeof lstatSync>;
  try { st = lstatSync(userBin); } catch {
    // An npm install (the binary runs from node_modules) has no user install: npm updates it.
    if (isNpmInstall(deps.execPath)) return refuse('no-install', `there is no user install at ${userBin}; this governagents is an npm install (${realOr(deps.execPath)})`, npmByRoot ? SUDO_NPM_UPDATE : NPM_UPDATE);
    return refuse('no-install', `there is no user install at ${userBin}`, REINSTALL);
  }
  if (st.isSymbolicLink()) {
    const owner = ownedElsewhere(userBin, deps);
    if (owner) return owner;
    return refuse('not-regular', `${userBin} is a symbolic link (to ${realOr(userBin)}); update replaces only the file install.sh installs`, REINSTALL);
  }
  if (!st.isFile()) return refuse('not-regular', `${userBin} is not a regular file`, REINSTALL);
  const userOwner = ownedElsewhere(userBin, deps);
  if (userOwner) return userOwner;

  // Where the install came from: the saved, signed manifest.
  const saved = installedManifestFiles(deps.home);
  let savedText: string;
  let savedSig: string;
  try { savedText = readFileSync(saved.manifest, 'utf8'); savedSig = readFileSync(saved.signature, 'utf8'); } catch {
    return refuse('no-saved-manifest', `no saved release manifest at ${saved.manifest}, so update cannot tell which install site and channel this install came from`, `${REINSTALL}; it saves the manifest`);
  }
  const sv = verifyManifest(savedText, savedSig, deps.keys);
  if (!sv.ok) return refuse('saved-manifest-refused', `the saved release manifest ${saved.manifest} is refused (${sv.reason}: ${sv.detail})`, REINSTALL);
  const target = deps.build.target;
  const origin = releaseSource(sv.manifest, target);
  if (!origin.ok) return refuse('unknown-site', origin.detail, REINSTALL);
  // The floor: never below the release saved here, nor below this binary when it is the user install.
  const runningIsUser = realOr(deps.execPath) === realOr(userBin);
  let floor = sv.manifest.version;
  if (runningIsUser && SEMVER_RE.test(deps.build.version) && compareVersions(deps.build.version, floor) > 0) floor = deps.build.version;
  let installed: { sha256: string; size: number } | null;
  try { installed = hashFileSync(userBin); } catch { installed = null; }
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
  const next = u.manifest.artifacts[target as keyof typeof u.manifest.artifacts];
  if (!next) return refuse('no-artifact', `the ${u.manifest.version} manifest has no ${target} binary`);
  const matchesNext = installed !== null && checkArtifact(u.manifest, target, installed).ok;
  if (u.action === 'current' && matchesNext) return { ok: true, action: 'current', version: u.manifest.version, channel, binary: userBin };
  const repair = u.action === 'current';
  const from = installedVersion ?? 'unknown';
  if (opts.check) return { ok: true, action: 'available', from, to: u.manifest.version, channel, binary: userBin, repair };

  const b = await fetchBinaries(deps, u.manifest, target);
  if (!b.ok) return b.outcome;
  const got = checkArtifact(u.manifest, target, { sha256: hashOf(b.binary), size: b.binary.length });
  if (!got.ok) return refuse(got.reason, `${next.url}: ${got.detail}; nothing was installed`, 'run governagents update again; if it keeps failing, report it');

  const alias = path.join(path.dirname(userBin), HOOK_ALIAS);
  try {
    return await withFileLock(tableLocksDir(deps.platform, where), UPDATE_LOCK, () => {
      atomicWriteFile(userBin, b.binary, {
        mode: 0o755,
        // What is renamed into place is exactly the release: the bytes on disk, not the buffer, are checked.
        beforeRename: (_file, tmp) => {
          const onDisk = hashFileSync(tmp);
          const c = checkArtifact(u.manifest, target, onDisk);
          if (!c.ok) throw new WriterError('conflict', `the file written for ${userBin} does not match the release (${c.detail})`);
        },
      });
      relinkAlias(userBin, alias);
      // The binary's other names (`swayantra`, `swayantra-hook` or `governagents`): hard links to the file just
      // replaced, so a hook entry written under either name runs the new release. A name that cannot be linked is a
      // warning: the update itself is done.
      const warnings: string[] = [];
      for (const name of USER_BIN_NAMES) {
        const other = path.join(path.dirname(userBin), name);
        if (other === userBin || other === alias) continue;
        try { relinkAlias(userBin, other); } catch (e) { warnings.push(`could not link ${other} to ${userBin} (${describeError(e)}); it still runs the previous release`); }
      }
      if (isNpmInstall(deps.execPath)) warnings.push(npmCommandNote(deps.build.version, npmByRoot));
      atomicWriteFile(saved.manifest, manifestText, { mode: 0o644 });
      atomicWriteFile(saved.signature, signatureText, { mode: 0o644 });
      return { ok: true as const, action: repair ? 'repaired' as const : 'updated' as const, from, to: u.manifest.version, channel, binary: userBin, sha256: got.artifact.sha256, alias, ...(warnings.length ? { warnings } : {}) };
    }, deps.lock);
  } catch (e) {
    if (e instanceof WriterError && e.code === 'locked') return refuse('locked', e.message, 'wait for the other governagents update to finish, then run it again');
    return refuse('write-failed', `could not replace ${userBin}: ${describeError(e)}`, 'run governagents update again; the installed binary is either the old release or the new one, never a partial file');
  }
}

