/**
 * A binary on this machine against the signed release manifest `install.sh` saved
 * (`~/.swayantra/release/manifest.json` and `.sig`), for `doctor`.
 *
 * The `binary` check hashes the user install (`~/.swayantra/bin/swayantra`) and the binary doctor
 * runs as; `hooks-present` hashes every binary the hook entries name, so entries re-pointed at
 * another executable, or a replaced or wrapped user-install binary, are a `fail` whichever binary
 * doctor itself runs as. Both read the manifest once and hash each file once per doctor run
 * (memoised on the context).
 *
 * The manifest's signature is checked with the keys compiled into this build (`verifyManifest`), and
 * the file's sha256 and size against the manifest's entry for this machine's target
 * (`checkArtifact`). The version the binary prints is not read: running it is what this check must
 * not trust. Expiry is the `binary` check's (`checkFreshness`); an expired manifest still names the
 * bytes that were released.
 */
import { checkArtifact, verifyManifest, type ReleaseManifest } from '../release/manifest';
import { hashFile, type FileHash } from '../release/self-hash';
import { installedManifestFiles } from '../release/site';
import type { DoctorContext } from './context';

/** The saved manifest: verified, absent (a Homebrew or npm install, a run from source), or refused. */
export type SavedManifest =
  | { state: 'verified'; manifest: ReleaseManifest; path: string }
  | { state: 'absent'; path: string }
  | { state: 'refused'; path: string; reason: string; detail: string };

/** One file against the saved manifest. */
export type ReleaseVerdict =
  | { state: 'released'; file: FileHash; manifest: ReleaseManifest }
  | { state: 'not-released'; file: FileHash; manifest: ReleaseManifest; reason: string; detail: string }
  | { state: 'no-manifest'; file: FileHash | null; manifestPath: string }
  | { state: 'manifest-refused'; file: FileHash | null; manifestPath: string; reason: string; detail: string }
  | { state: 'unreadable'; path: string; detail: string };

interface Memo {
  manifest?: SavedManifest;
  hashes: Map<string, Promise<FileHash>>;
}

const memos = new WeakMap<DoctorContext, Memo>();

function memoOf(ctx: DoctorContext): Memo {
  let m = memos.get(ctx);
  if (!m) { m = { hashes: new Map() }; memos.set(ctx, m); }
  return m;
}

/** The manifest `install.sh` saved, read and verified once per doctor run. */
export function savedManifest(ctx: DoctorContext): SavedManifest {
  const memo = memoOf(ctx);
  if (memo.manifest) return memo.manifest;
  const files = installedManifestFiles(ctx.paths.home);
  let manifest: string;
  let signature: string;
  try {
    manifest = ctx.fs.readFile(files.manifest);
    signature = ctx.fs.readFile(files.signature);
  } catch {
    memo.manifest = { state: 'absent', path: files.manifest };
    return memo.manifest;
  }
  const v = verifyManifest(manifest, signature, ctx.releaseKeys);
  memo.manifest = v.ok ? { state: 'verified', manifest: v.manifest, path: files.manifest } : { state: 'refused', path: files.manifest, reason: v.reason, detail: v.detail };
  return memo.manifest;
}

/** sha256 and size of a file, hashed once per doctor run (a release binary is tens of megabytes). */
export function hashOnce(ctx: DoctorContext, file: string): Promise<FileHash> {
  const memo = memoOf(ctx);
  let h = memo.hashes.get(file);
  if (!h) { h = ctx.fs.hashFile ? ctx.fs.hashFile(file) : hashFile(file); memo.hashes.set(file, h); }
  return h;
}

/** `file` (a path; symbolic links are followed) against the saved manifest's entry for this machine's target. */
export async function checkAgainstRelease(ctx: DoctorContext, file: string): Promise<ReleaseVerdict> {
  const saved = savedManifest(ctx);
  let hash: FileHash;
  try { hash = await hashOnce(ctx, file); } catch (e) {
    return { state: 'unreadable', path: file, detail: (e as NodeJS.ErrnoException).code ?? (e as Error).message };
  }
  if (saved.state === 'absent') return { state: 'no-manifest', file: hash, manifestPath: saved.path };
  if (saved.state === 'refused') return { state: 'manifest-refused', file: hash, manifestPath: saved.path, reason: saved.reason, detail: saved.detail };
  if (ctx.build.target === 'windows-x64' && /(?:^|[\\/])(?:governagents|swayantra)-hook\.exe$/i.test(file)) {
    const expected = saved.manifest.artifacts['windows-x64']?.hookLauncher;
    const matches = expected && hash.sha256 === expected.sha256 && hash.size === expected.size;
    return matches ? { state: 'released', file: hash, manifest: saved.manifest } : { state: 'not-released', file: hash, manifest: saved.manifest, reason: 'hash-mismatch', detail: 'the native hook launcher differs from the signed release manifest' };
  }
  const a = checkArtifact(saved.manifest, ctx.build.target, { sha256: hash.sha256, size: hash.size });
  return a.ok ? { state: 'released', file: hash, manifest: saved.manifest } : { state: 'not-released', file: hash, manifest: saved.manifest, reason: a.reason, detail: a.detail };
}
