/**
 * Where `governagents update` finds a release that is published on npm only (no install site).
 *
 * The saved manifest of such a release names npm tarballs, not site files. The npm package
 * `governagents` carries each release's signed `manifest.json` and `.sig`, so `update` reads the
 * package's `latest` tag, takes the manifest out of that version's tarball, and then treats it
 * exactly as it treats a site's: the signature, the time window and the version floor are checked
 * before the binary is downloaded, and the binary must hash to the signed entry. Nothing npm says is
 * trusted: a wrong tag or tarball can only be refused.
 *
 * npm has one `latest` for every channel, so the channel is not compared here (`npm install
 * governagents@latest` does not either).
 *
 * Only the named files are read out of a tarball, in memory; nothing is unpacked to disk and no npm
 * script runs. Open source (`packages/cli`).
 */
import { SEMVER_RE, type ReleaseArtifact, type ReleaseManifest } from './manifest';
import { MANIFEST_FILE, SIGNATURE_FILE } from './site';

export const NPM_REGISTRY_ORIGIN = 'https://registry.npmjs.org';
/** The npm package that carries the signed manifest (`scripts/release/build-npm.mjs`). */
export const NPM_WRAPPER_PACKAGE = 'governagents';
export const NPM_DIST_TAGS_URL = `${NPM_REGISTRY_ORIGIN}/-/package/${NPM_WRAPPER_PACKAGE}/dist-tags`;
export const npmWrapperTarballUrl = (version: string): string => `${NPM_REGISTRY_ORIGIN}/${NPM_WRAPPER_PACKAGE}/-/${NPM_WRAPPER_PACKAGE}-${version}.tgz`;

const MAX_TAGS_BYTES = 64 * 1024;
const MAX_WRAPPER_BYTES = 4 * 1024 * 1024;
/** What a platform package holds beside its binaries (package.json, README, tar padding). */
const PACKAGE_OVERHEAD_BYTES = 4 * 1024 * 1024;

/** Is this artifact the npm platform package of `target` at `version`, `@<scope>/cli-<target>`? */
export function isNpmArtifact(artifact: ReleaseArtifact | undefined, target: string, version: string): boolean {
  if (!artifact || !artifact.url.startsWith(`${NPM_REGISTRY_ORIGIN}/`)) return false;
  const m = /^@[a-z0-9][a-z0-9._-]*\/([a-z0-9-]+)\/-\/(.+)\.tgz$/.exec(artifact.url.slice(NPM_REGISTRY_ORIGIN.length + 1));
  return m !== null && m[1] === `cli-${target}` && m[2] === `cli-${target}-${version}`;
}

/** The regular files named in `wanted`, out of a gzipped tar. Throws when it is not one, or unpacks to more than `maxBytes`. */
export async function filesFromTarball(tgz: Uint8Array, wanted: readonly string[], maxBytes: number): Promise<Map<string, Buffer>> {
  // Loaded here, not at the top: the hook's bundle holds this module, and must not pay for zlib at start-up.
  const { gunzipSync } = await import('node:zlib');
  const tar = gunzipSync(tgz, { maxOutputLength: maxBytes });
  const text = (from: number, length: number) => { const s = tar.toString('utf8', from, from + length); const end = s.indexOf('\0'); return end < 0 ? s : s.slice(0, end); };
  const out = new Map<string, Buffer>();
  for (let at = 0; at + 512 <= tar.length;) {
    if (tar[at] === 0) break; // the end-of-archive block
    const octal = text(at + 124, 12).trim();
    if (!/^[0-7]+$/.test(octal)) throw new Error('the package is not a readable tar archive');
    const size = parseInt(octal, 8);
    const start = at + 512;
    if (start + size > tar.length) throw new Error('the package archive is cut short');
    const prefix = text(at + 257, 5) === 'ustar' ? text(at + 345, 155) : '';
    const name = prefix ? `${prefix}/${text(at, 100)}` : text(at, 100);
    const type = tar[at + 156];
    if ((type === 0x30 || type === 0) && wanted.includes(name)) {
      if (out.has(name)) throw new Error(`the package holds ${name} twice`);
      out.set(name, tar.subarray(start, start + size));
    }
    at = start + Math.ceil(size / 512) * 512;
  }
  return out;
}

type Got<F> = { ok: true; body: Buffer } | { ok: false; outcome: F };
/** One capped download (`fetchFromSite` with the caller's fetch). */
export type NpmGet<F> = (url: string, maxBytes: number, kind: 'manifest' | 'binary') => Promise<Got<F>>;
export type NpmProblem = { ok: false; problem: string };

/** The signed manifest npm's `latest` carries, unverified: the caller checks it. */
export async function npmLatestManifest<F>(get: NpmGet<F>): Promise<{ ok: true; url: string; manifest: string; signature: string } | { ok: false; outcome: F } | NpmProblem> {
  const tags = await get(NPM_DIST_TAGS_URL, MAX_TAGS_BYTES, 'manifest');
  if (!tags.ok) return tags;
  let latest: unknown;
  try { latest = (JSON.parse(tags.body.toString('utf8')) as { latest?: unknown } | null)?.latest; } catch { latest = undefined; }
  if (typeof latest !== 'string' || !SEMVER_RE.test(latest)) return { ok: false, problem: `${NPM_DIST_TAGS_URL} names no latest version` };
  const url = npmWrapperTarballUrl(latest);
  const pkg = await get(url, MAX_WRAPPER_BYTES, 'manifest');
  if (!pkg.ok) return pkg;
  let files: Map<string, Buffer>;
  try { files = await filesFromTarball(pkg.body, [`package/${MANIFEST_FILE}`, `package/${SIGNATURE_FILE}`], MAX_WRAPPER_BYTES); } catch (e) {
    return { ok: false, problem: `${url} cannot be read (${e instanceof Error ? e.message : 'error'})` };
  }
  const manifest = files.get(`package/${MANIFEST_FILE}`);
  const signature = files.get(`package/${SIGNATURE_FILE}`);
  if (!manifest || !signature) return { ok: false, problem: `${url} carries no signed release manifest` };
  return { ok: true, url, manifest: manifest.toString('utf8'), signature: signature.toString('utf8') };
}

/** The binary (and on Windows the hook launcher) out of the npm platform package, unverified: the caller hashes them. */
export async function npmBinaries<F>(get: NpmGet<F>, m: ReleaseManifest, target: string): Promise<{ ok: true; binary: Buffer; hookLauncher: Buffer | null } | { ok: false; outcome: F } | NpmProblem> {
  const artifact = (m.artifacts as Record<string, ReleaseArtifact | undefined>)[target]!;
  const exe = target.startsWith('windows-') ? '.exe' : '';
  const names = { binary: `package/bin/governagents${exe}`, hook: `package/bin/governagents-hook${exe}` };
  const max = artifact.size + (artifact.hookLauncher?.size ?? 0) + PACKAGE_OVERHEAD_BYTES;
  const pkg = await get(artifact.url, max, 'binary');
  if (!pkg.ok) return pkg;
  let files: Map<string, Buffer>;
  try { files = await filesFromTarball(pkg.body, [names.binary, names.hook], max); } catch (e) {
    return { ok: false, problem: `${artifact.url} cannot be read (${e instanceof Error ? e.message : 'error'}); nothing was installed` };
  }
  const binary = files.get(names.binary);
  if (!binary) return { ok: false, problem: `${artifact.url} holds no ${names.binary}; nothing was installed` };
  return { ok: true, binary, hookLauncher: files.get(names.hook) ?? null };
}
