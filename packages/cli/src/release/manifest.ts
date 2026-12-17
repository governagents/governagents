/**
 * The signed release manifest.
 *
 * Every release publishes `manifest.json`, the canonical JSON of a `ReleaseManifest` (`srm1`), and
 * `manifest.json.sig`, an Ed25519 signature over `srm1.<base64url(canonical JSON)>` (the signing
 * input, in the same canonical-claims style as `canonicalClaims` and `syl1.<claims>` in
 * `packages/license/src/index.ts`). The key that signs it is held offline or in an HSM/KMS and never
 * reaches CI (`scripts/release/sign-manifest.mjs`, `docs/dev/release.md`); the public keys are
 * compiled into the binary by key id (`./keys.ts`), so a key can rotate.
 *
 * Who reads it:
 *   - `governagents release verify` (`src/commands/release.ts`), which `install.sh` runs on the
 *     downloaded binary before installing it, and `checkInstalled` for `doctor`;
 *   - `checkUpdate` for `governagents update`: it refuses a manifest whose signature or key it
 *     cannot verify, an expired or not-yet-valid manifest, another channel, and a lower version;
 *   - the npm wrapper's launcher (`./npm-launcher.ts`), which checks the platform package's binary
 *     against the manifest bundled in the wrapper before it runs it.
 *
 * The manifest file must be exactly its canonical form (one trailing newline allowed), so an extra
 * key, a reordered key or whitespace is refused rather than ignored, and the bytes verified are the
 * bytes signed. Only `node:crypto`: the launcher bundles this module for Node.
 */
import * as crypto from 'node:crypto';

/** The format tag, and the prefix of the signing input. */
export const MANIFEST_VERSION = 'srm1';
export const RELEASE_CHANNELS = ['beta', 'stable'] as const;
export type ReleaseChannel = (typeof RELEASE_CHANNELS)[number];
/** The five build targets, in the order the canonical form lists them (`--version` prints the same names). */
export const RELEASE_TARGETS = ['darwin-arm64', 'darwin-x64', 'linux-x64', 'linux-arm64', 'windows-x64'] as const;
export type ReleaseTarget = (typeof RELEASE_TARGETS)[number];
/** The macOS and Linux targets: the ones `install.sh` and the Homebrew formula offer, and the ones an unsigned dry run stages. */
export const POSIX_TARGETS: readonly ReleaseTarget[] = ['darwin-arm64', 'darwin-x64', 'linux-x64', 'linux-arm64'];
/**
 * The targets every release carries, in its manifest and on the install site, and the npm wrapper offers
 * (`npm-launcher.ts`). Turned Windows on: windows-x64 is one of them, always as the
 * Authenticode-signed exe that the signing job vouched for (`scripts/release/stage.mjs` and
 * `check-windows-unpublished.mjs`; rule: no unsigned Windows artefact is ever published), offered by
 * `install.ps1` and the Windows npm package. A dry run, whose Windows build carries only the test
 * certificate's signature, stages `POSIX_TARGETS` and leaves Windows out.
 */
export const PUBLISHED_TARGETS: readonly ReleaseTarget[] = [...POSIX_TARGETS, 'windows-x64'];

export interface ReleaseFile {
  /** Lower-case hex sha256 of the binary. */
  sha256: string;
  /** Bytes. */
  size: number;
  /** Where the binary is published (https). The hash, not the url, is what is trusted. */
  url: string;
}

export interface ReleaseArtifact extends ReleaseFile {
  /** Windows only: the independently signed, non-Bun pre-entry sanitizer. */
  hookLauncher?: ReleaseFile;
}

export interface ReleaseManifest {
  v: typeof MANIFEST_VERSION;
  /** The id of the key that signed it (`RELEASE_MANIFEST_KEYS`). */
  kid: string;
  /** Semver, the version the binaries print (`governagents --version`). */
  version: string;
  channel: ReleaseChannel;
  /** UTC, `YYYY-MM-DDTHH:MM:SSZ`. */
  issuedAt: string;
  /** UTC, `YYYY-MM-DDTHH:MM:SSZ`; after it, `update` and `release verify` refuse the manifest. */
  expiresAt: string;
  artifacts: Partial<Record<ReleaseTarget, ReleaseArtifact>>;
  /** The sha256 of this release's `install.sh`, published next to it as `install.sh.sha256`. */
  installScriptSha256: string;
}

/** Key id → the Ed25519 public key as base64url of its 32 raw bytes (a JWK `x`, as `@governagents/agent-identity` stores agent keys). */
export type ReleaseKeys = Readonly<Record<string, string>>;

/** A manifest and its signature, as published (`manifest.json`, `manifest.json.sig`). */
export interface SignedManifest {
  /** The file's text, or the manifest itself. */
  manifest: string | ReleaseManifest;
  /** base64url (or base64) of the 64-byte Ed25519 signature. */
  signature: string;
}

/** Semver 2.0.0 with an optional pre-release; no build metadata (the same rule as `RELEASE_VERSION_RE` in `scripts/build-bin.ts`). */
export const SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;
export const KID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
/** How far a manifest's `issuedAt` may be ahead of this machine's clock (the signed-request skew, `DEFAULT_MAX_SKEW_MS`). */
export const ISSUED_AT_SKEW_MS = 5 * 60_000;

const own = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);
const b64url = (b: Uint8Array) => Buffer.from(b).toString('base64url');

/** `Date` → `YYYY-MM-DDTHH:MM:SSZ` (whole seconds). */
export function utcSeconds(ms: number): string {
  return new Date(Math.floor(ms / 1000) * 1000).toISOString().replace('.000Z', 'Z');
}

function utcMs(value: unknown): number | null {
  if (typeof value !== 'string' || !UTC_RE.test(value)) return null;
  const ms = Date.parse(value);
  return Number.isFinite(ms) && utcSeconds(ms) === value ? ms : null;
}

/** Why a value is not a manifest, or null when it is one. Unknown keys are refused, so nothing in the file goes unsigned. */
export function manifestProblem(value: unknown): string | null {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return 'not an object';
  const m = value as Record<string, unknown>;
  const keys = ['v', 'kid', 'version', 'channel', 'issuedAt', 'expiresAt', 'artifacts', 'installScriptSha256'];
  for (const k of Object.keys(m)) if (!keys.includes(k)) return `unknown key ${JSON.stringify(k)}`;
  if (m.v !== MANIFEST_VERSION) return `v is not ${MANIFEST_VERSION}`;
  if (typeof m.kid !== 'string' || !KID_RE.test(m.kid)) return 'kid is not a key id';
  if (typeof m.version !== 'string' || !SEMVER_RE.test(m.version)) return 'version is not semver';
  if (typeof m.channel !== 'string' || !(RELEASE_CHANNELS as readonly string[]).includes(m.channel)) return `channel is not one of ${RELEASE_CHANNELS.join(', ')}`;
  const issued = utcMs(m.issuedAt);
  const expires = utcMs(m.expiresAt);
  if (issued === null) return 'issuedAt is not YYYY-MM-DDTHH:MM:SSZ';
  if (expires === null) return 'expiresAt is not YYYY-MM-DDTHH:MM:SSZ';
  if (expires <= issued) return 'expiresAt is not after issuedAt';
  if (typeof m.installScriptSha256 !== 'string' || !SHA256_RE.test(m.installScriptSha256)) return 'installScriptSha256 is not a sha256';
  const artifacts = m.artifacts;
  if (artifacts === null || typeof artifacts !== 'object' || Array.isArray(artifacts)) return 'artifacts is not an object';
  const targets = Object.keys(artifacts);
  if (targets.length === 0) return 'artifacts is empty';
  for (const t of targets) {
    if (!(RELEASE_TARGETS as readonly string[]).includes(t)) return `unknown target ${JSON.stringify(t)}`;
    const a = (artifacts as Record<string, unknown>)[t];
    if (a === null || typeof a !== 'object' || Array.isArray(a)) return `${t} is not an object`;
    const art = a as Record<string, unknown>;
    for (const k of Object.keys(art)) if (!['sha256', 'size', 'url', ...(t === 'windows-x64' ? ['hookLauncher'] : [])].includes(k)) return `${t}: unknown key ${JSON.stringify(k)}`;
    if (typeof art.sha256 !== 'string' || !SHA256_RE.test(art.sha256)) return `${t}: sha256 is not a sha256`;
    if (typeof art.size !== 'number' || !Number.isSafeInteger(art.size) || art.size <= 0) return `${t}: size is not a positive integer`;
    if (typeof art.url !== 'string') return `${t}: url is not a string`;
    let url: URL;
    try { url = new URL(art.url); } catch { return `${t}: url is not a URL`; }
    if (url.protocol !== 'https:' || url.username || url.password || url.hash) return `${t}: url is not a plain https URL`;
    if (art.hookLauncher !== undefined) {
      const launcher = art.hookLauncher as ReleaseFile;
      if (!launcher || typeof launcher !== 'object' || Array.isArray(launcher) ||
          Object.keys(launcher).some((k) => !['sha256', 'size', 'url'].includes(k)) ||
          typeof launcher.sha256 !== 'string' || !SHA256_RE.test(launcher.sha256) || !Number.isSafeInteger(launcher.size) || launcher.size <= 0 ||
          typeof launcher.url !== 'string') return `${t}: hookLauncher is not a release file`;
      let launcherUrl: URL;
      try { launcherUrl = new URL(launcher.url); } catch { return `${t}: hookLauncher url is not a URL`; }
      if (launcherUrl.protocol !== 'https:' || launcherUrl.username || launcherUrl.password || launcherUrl.hash) return `${t}: hookLauncher url is not a plain https URL`;
    }
  }
  return null;
}

/** The canonical JSON: fixed key order, targets in `RELEASE_TARGETS` order, no whitespace. Throws on a value that is not a manifest. */
export function canonicalManifest(m: ReleaseManifest): string {
  const problem = manifestProblem(m);
  if (problem) throw new Error(`release manifest: ${problem}`);
  const artifacts: Record<string, ReleaseArtifact> = {};
  for (const t of RELEASE_TARGETS) {
    const a = m.artifacts[t];
    if (a) artifacts[t] = { sha256: a.sha256, size: a.size, url: a.url, ...(a.hookLauncher ? { hookLauncher: { sha256: a.hookLauncher.sha256, size: a.hookLauncher.size, url: a.hookLauncher.url } } : {}) };
  }
  return JSON.stringify({ v: m.v, kid: m.kid, version: m.version, channel: m.channel, issuedAt: m.issuedAt, expiresAt: m.expiresAt, artifacts, installScriptSha256: m.installScriptSha256 });
}

/** The bytes the release key signs: `srm1.<base64url(canonical JSON)>`. */
export function manifestSigningInput(m: ReleaseManifest | string): string {
  const canonical = typeof m === 'string' ? m : canonicalManifest(m);
  return `${MANIFEST_VERSION}.${b64url(Buffer.from(canonical, 'utf8'))}`;
}

/** The manifest a signing input carries (for review before signing), or null. */
export function manifestFromSigningInput(input: string): ReleaseManifest | null {
  const text = input.trim();
  if (!text.startsWith(`${MANIFEST_VERSION}.`)) return null;
  const parsed = parseManifest(Buffer.from(text.slice(MANIFEST_VERSION.length + 1), 'base64url').toString('utf8'));
  return parsed.ok && manifestSigningInput(parsed.manifest) === text ? parsed.manifest : null;
}

export type ParseManifestResult = { ok: true; manifest: ReleaseManifest; canonical: string } | { ok: false; detail: string };

/** A manifest file: JSON that is a manifest and is byte for byte its canonical form (one trailing newline allowed). */
export function parseManifest(text: string): ParseManifestResult {
  const body = text.endsWith('\n') ? text.slice(0, -1) : text;
  let value: unknown;
  try { value = JSON.parse(body); } catch { return { ok: false, detail: 'not JSON' }; }
  const problem = manifestProblem(value);
  if (problem) return { ok: false, detail: problem };
  const manifest = value as ReleaseManifest;
  const canonical = canonicalManifest(manifest);
  if (canonical !== body) return { ok: false, detail: 'not in canonical form' };
  return { ok: true, manifest, canonical };
}

/** A signature as published: base64url or base64 of exactly 64 bytes, or null. */
export function decodeSignature(signature: string): Buffer | null {
  const text = typeof signature === 'string' ? signature.trim() : '';
  if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(text)) return null;
  const bytes = Buffer.from(text.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''), 'base64url');
  return bytes.length === 64 ? bytes : null;
}

/** The public key object for a base64url raw Ed25519 key, or null. */
export function releasePublicKey(raw: string): crypto.KeyObject | null {
  try {
    if (Buffer.from(raw, 'base64url').length !== 32) return null;
    return crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: raw }, format: 'jwk' });
  } catch {
    return null;
  }
}

export type ManifestRefusal = 'malformed' | 'unknown-key' | 'bad-signature';
export type VerifyManifestResult = { ok: true; manifest: ReleaseManifest } | { ok: false; reason: ManifestRefusal; detail: string };

/**
 * Check the signature: the manifest is well formed (canonical, for a file), its `kid` is one of
 * `publicKeys`, and the signature over its signing input verifies with that key. Says nothing about
 * time, channel or version (`checkUpdate`, `checkInstalled`).
 */
export function verifyManifest(manifest: string | ReleaseManifest, signature: string, publicKeys: ReleaseKeys): VerifyManifestResult {
  let m: ReleaseManifest;
  let canonical: string;
  if (typeof manifest === 'string') {
    const parsed = parseManifest(manifest);
    if (!parsed.ok) return { ok: false, reason: 'malformed', detail: parsed.detail };
    m = parsed.manifest;
    canonical = parsed.canonical;
  } else {
    const problem = manifestProblem(manifest);
    if (problem) return { ok: false, reason: 'malformed', detail: problem };
    m = manifest;
    canonical = canonicalManifest(manifest);
  }
  if (!own(publicKeys, m.kid)) return { ok: false, reason: 'unknown-key', detail: `key ${JSON.stringify(m.kid)} is not one this build trusts` };
  const key = releasePublicKey(publicKeys[m.kid]!);
  if (!key) return { ok: false, reason: 'unknown-key', detail: `key ${JSON.stringify(m.kid)} is not an Ed25519 public key` };
  const sig = decodeSignature(signature);
  if (!sig) return { ok: false, reason: 'bad-signature', detail: 'the signature is not 64 bytes of base64url' };
  let good = false;
  try { good = crypto.verify(null, Buffer.from(manifestSigningInput(canonical), 'utf8'), key, sig); } catch { good = false; }
  if (!good) return { ok: false, reason: 'bad-signature', detail: `the signature does not verify with key ${JSON.stringify(m.kid)}` };
  return { ok: true, manifest: m };
}

export type FreshnessResult = { ok: true } | { ok: false; reason: 'expired' | 'not-yet-valid'; detail: string };

/** `expired` once `now` is past `expiresAt`; `not-yet-valid` when `issuedAt` is more than `ISSUED_AT_SKEW_MS` ahead. */
export function checkFreshness(m: ReleaseManifest, now: number): FreshnessResult {
  const expires = utcMs(m.expiresAt)!;
  const issued = utcMs(m.issuedAt)!;
  if (now > expires) return { ok: false, reason: 'expired', detail: `the manifest expired at ${m.expiresAt}` };
  if (issued > now + ISSUED_AT_SKEW_MS) return { ok: false, reason: 'not-yet-valid', detail: `the manifest is issued at ${m.issuedAt}, in the future (check this machine's clock)` };
  return { ok: true };
}

/** Semver 2.0.0 precedence (§11): -1, 0 or 1. Throws on a version that is not semver. */
export function compareVersions(a: string, b: string): -1 | 0 | 1 {
  const pa = SEMVER_RE.exec(a);
  const pb = SEMVER_RE.exec(b);
  if (!pa) throw new Error(`not a semver version: ${JSON.stringify(a)}`);
  if (!pb) throw new Error(`not a semver version: ${JSON.stringify(b)}`);
  for (let i = 1; i <= 3; i++) {
    const x = BigInt(pa[i]!);
    const y = BigInt(pb[i]!);
    if (x !== y) return x < y ? -1 : 1;
  }
  const ra = pa[4];
  const rb = pb[4];
  if (ra === undefined || rb === undefined) return ra === rb ? 0 : ra === undefined ? 1 : -1;
  const ia = ra.split('.');
  const ib = rb.split('.');
  for (let i = 0; i < Math.max(ia.length, ib.length); i++) {
    const x = ia[i];
    const y = ib[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const nx = /^\d+$/.test(x);
    const ny = /^\d+$/.test(y);
    if (nx && ny) { const bx = BigInt(x); const by = BigInt(y); if (bx !== by) return bx < by ? -1 : 1; continue; }
    if (nx !== ny) return nx ? -1 : 1;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

export type ArtifactCheck = { ok: true; artifact: ReleaseArtifact } | { ok: false; reason: 'no-artifact' | 'hash-mismatch' | 'size-mismatch'; detail: string };

/** A binary (its sha256, and its size when known) against the manifest's entry for its target. */
export function checkArtifact(m: ReleaseManifest, target: string, observed: { sha256: string; size?: number }): ArtifactCheck {
  const artifact = (RELEASE_TARGETS as readonly string[]).includes(target) ? m.artifacts[target as ReleaseTarget] : undefined;
  if (!artifact) return { ok: false, reason: 'no-artifact', detail: `the ${m.version} manifest has no ${target} binary` };
  if (observed.sha256.toLowerCase() !== artifact.sha256) return { ok: false, reason: 'hash-mismatch', detail: `the ${target} binary's sha256 is ${observed.sha256}, the manifest says ${artifact.sha256}` };
  if (observed.size !== undefined && observed.size !== artifact.size) return { ok: false, reason: 'size-mismatch', detail: `the ${target} binary is ${observed.size} bytes, the manifest says ${artifact.size}` };
  return { ok: true, artifact };
}

export type UpdateRefusal = ManifestRefusal | 'expired' | 'not-yet-valid' | 'wrong-channel' | 'downgrade';
export type UpdateCheck =
  | { ok: true; action: 'update' | 'current'; manifest: ReleaseManifest; from: string; to: string }
  | { ok: false; reason: UpdateRefusal; detail: string };

export interface ReleaseCheckOptions {
  /** The trusted keys; the ones compiled into the binary (`RELEASE_MANIFEST_KEYS`) are the callers' default. */
  publicKeys: ReleaseKeys;
  /** When given, a manifest for another channel is refused (`wrong-channel`). */
  channel?: string;
}

/**
 * What `governagents update` may do with a published manifest: refuse it (`malformed`,
 * `unknown-key`, `bad-signature`, `expired`, `not-yet-valid`, `wrong-channel`, or `downgrade` for a
 * version lower than `currentVersion`), stay (`current`, the same version), or update to it. The
 * signature is checked before anything the manifest says is believed.
 */
export function checkUpdate(currentVersion: string, signed: SignedManifest, now: number, opts: ReleaseCheckOptions): UpdateCheck {
  if (!SEMVER_RE.test(currentVersion)) return { ok: false, reason: 'malformed', detail: `the current version ${JSON.stringify(currentVersion)} is not semver` };
  const v = verifyManifest(signed.manifest, signed.signature, opts.publicKeys);
  if (!v.ok) return v;
  const fresh = checkFreshness(v.manifest, now);
  if (!fresh.ok) return fresh;
  if (opts.channel !== undefined && v.manifest.channel !== opts.channel) return { ok: false, reason: 'wrong-channel', detail: `the manifest is for the ${v.manifest.channel} channel, not ${opts.channel}` };
  const order = compareVersions(v.manifest.version, currentVersion);
  if (order < 0) return { ok: false, reason: 'downgrade', detail: `the manifest offers ${v.manifest.version}, lower than the installed ${currentVersion}` };
  return { ok: true, action: order === 0 ? 'current' : 'update', manifest: v.manifest, from: currentVersion, to: v.manifest.version };
}

export type InstalledRefusal = ManifestRefusal | 'expired' | 'not-yet-valid' | 'version-mismatch' | 'no-artifact' | 'hash-mismatch' | 'size-mismatch';
export type InstalledCheck = { ok: true; manifest: ReleaseManifest; artifact: ReleaseArtifact } | { ok: false; reason: InstalledRefusal; detail: string };

/**
 * A binary against the release it claims to be (`governagents release verify`, and `doctor`):
 * the signature, the time window, the version it prints, and its sha256 and size for its target.
 */
export function checkInstalled(signed: SignedManifest, binary: { version: string; target: string; sha256: string; size?: number }, now: number, opts: ReleaseCheckOptions): InstalledCheck {
  const v = verifyManifest(signed.manifest, signed.signature, opts.publicKeys);
  if (!v.ok) return v;
  const fresh = checkFreshness(v.manifest, now);
  if (!fresh.ok) return fresh;
  if (v.manifest.version !== binary.version) return { ok: false, reason: 'version-mismatch', detail: `the binary is ${binary.version}, the manifest is for ${v.manifest.version}` };
  const a = checkArtifact(v.manifest, binary.target, binary);
  if (!a.ok) return a;
  return { ok: true, manifest: v.manifest, artifact: a.artifact };
}
