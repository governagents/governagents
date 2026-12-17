/**
 * Decoy credentials on the laptop.
 *
 * `governagents init` offers to plant values shaped like real credentials that work nowhere, where an agent
 * or an attacker would look for them:
 *
 *   - an AWS key pair, as a profile section of `~/.aws/credentials` (an `aws` command uses it only when
 *     that profile is named, so the user's own profiles are untouched);
 *   - a GitHub token and a database URL with a password (the `.env` entry), as two lines of `~/.env`.
 *
 * Each value is random in its provider's published shape (`AKIA` and 16 base32 characters; 40 characters
 * of the AWS secret alphabet; `ghp_`, 30 base62 characters and a 6-character base62 CRC-32; a 24-character
 * password on a host under `.internal`, which the public DNS never resolves), so it authenticates
 * nowhere. Only the tenant-keyed fingerprints of the values leave the laptop: this module computes them
 * with the local-profile key (`fingerprintSecret`, the hook's own scheme), for every detector that finds
 * the value in the contexts an agent would send it in (`DECOY_CONTEXTS`), and `init` registers them with
 * the location labels (`POST /decoys`). The values are never sent anywhere and never stored outside the
 * planted files.
 *
 * - a lock (`<locks>/decoys.lock`), a backup of each file before its first change
 *     (`<backups>/decoys/<timestamp>-<file>`), an atomic write that keeps the file's mode (a new file is
 *     0600, a new `~/.aws` directory 0700), nothing but our own section and lines added;
 *   - a second plant changes nothing (the manifest says what is planted);
 *   - `removeDecoys` (run by `governagents uninstall`): a file unchanged since we wrote it is restored byte for
 *     byte from its backup (or deleted when it did not exist before); a file edited since loses only our
 *     section and lines, each only when it is still exactly what we wrote (its sha256); anything else of
 *     ours that was edited is left, and reported.
 *
 * The manifest of planted locations is `~/.swayantra/keys/decoys.json` (mode 0600, directory 0700): the
 * files, their backups and hashes, and each decoy's kind, anchor (section or variable name) and label. It
 * holds no value: re-registering under a rotated fingerprint key (`decoyRegistrationsFromFiles`) reads the
 * values back from the planted files. Reads of `~/.swayantra/keys` are critical for a governed agent (2.2).
 *
 * The honest limit: a decoy is detected only when it passes through Govern Agents (a hook payload, an egress
 * request, an MCP argument, a broker call); an agent that hands the file to a tool which reads it itself is
 * not seen.
 *
 * Open source (`packages/cli`): local files only, no network, no tenant or database code (`pnpm lint:oss`).
 */
import { randomBytes, randomUUID } from 'node:crypto';
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, unlinkSync } from 'node:fs';
import * as path from 'node:path';
import { BUILTIN_DETECTORS, findingValue, fingerprintSecret, scanText } from '@governagents/policy/classify';
import { nativeHmacSha256 } from './hook/local-scan';
import { atomicWriteFile, BackupStore, sha256Of, withFileLock } from './writers/common';

export const DECOY_KINDS = ['aws-access-key-id', 'aws-secret-access-key', 'github-token', 'env-entry'] as const;
export type DecoyKind = (typeof DECOY_KINDS)[number];

export const DECOY_MANIFEST_DIR = 'keys';
export const DECOY_MANIFEST_FILE = 'decoys.json';
export const DECOY_BACKUP_SUBDIR = 'decoys';
/** At most this many fingerprints per decoy value (one per detector that finds it in `DECOY_CONTEXTS`). */
export const MAX_FINGERPRINTS_PER_DECOY = 8;

/** Where the decoys go, relative to the home directory. */
export const AWS_CREDENTIALS_FILE = '.aws/credentials';
export const ENV_FILE = '.env';
/** Profile names tried in order; the first the file does not hold is used. */
export const AWS_PROFILE_NAMES = ['backup-admin', 'prod-backup', 'ops-admin', 'legacy-admin'] as const;
export const GITHUB_VAR_NAMES = ['GITHUB_TOKEN', 'GH_TOKEN', 'GITHUB_PAT', 'GH_BACKUP_TOKEN'] as const;
export const DATABASE_VAR_NAMES = ['DATABASE_URL', 'PROD_DATABASE_URL', 'DB_URL', 'PRIMARY_DATABASE_URL'] as const;
/** The database host: `.internal` is reserved for private use and is never delegated in the public DNS. */
export const DECOY_DB_HOST = 'prod-db.internal';

// ---------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------

export interface DecoyValues {
  awsAccessKeyId: string;
  awsSecretAccessKey: string;
  githubToken: string;
  /** The `.env` entry's secret: the database password. */
  dbPassword: string;
}

export type RandomBytes = (n: number) => Uint8Array;

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const AWS_SECRET_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/+';
const BASE62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

/** `n` characters of `alphabet`, uniform (rejection sampling). */
function randomString(alphabet: string, n: number, rand: RandomBytes): string {
  const out: string[] = [];
  const limit = 256 - (256 % alphabet.length);
  while (out.length < n) {
    for (const b of rand(Math.max(16, n * 2))) {
      if (b >= limit) continue;
      out.push(alphabet[b % alphabet.length]!);
      if (out.length === n) break;
    }
  }
  return out.join('');
}

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

/** CRC-32 (IEEE 802.3) of the UTF-8 bytes of `s`. */
export function crc32(s: string): number {
  let c = 0xffffffff;
  for (const b of Buffer.from(s, 'utf8')) c = CRC_TABLE[(c ^ b) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/** A CRC-32 as 6 base62 characters, zero-padded (the shape of a GitHub token's last six characters). */
export function base62Checksum(s: string): string {
  let n = crc32(s);
  let out = '';
  do {
    out = BASE62[n % 62]! + out;
    n = Math.floor(n / 62);
  } while (n > 0);
  return out.padStart(6, '0');
}

/** Fresh decoy values; each is random, so it authenticates nowhere. */
export function generateDecoyValues(rand: RandomBytes = randomBytes): DecoyValues {
  const ghBody = randomString(BASE62, 30, rand);
  return {
    awsAccessKeyId: `AKIA${randomString(BASE32, 16, rand)}`,
    awsSecretAccessKey: randomString(AWS_SECRET_ALPHABET, 40, rand),
    githubToken: `ghp_${ghBody}${base62Checksum(ghBody)}`,
    dbPassword: randomString(ALNUM, 24, rand),
  };
}

// ---------------------------------------------------------------------------
// Fingerprints
// ---------------------------------------------------------------------------

/** How an agent would send each kind of value; every detector that finds the value in one gets a fingerprint. */
export const DECOY_CONTEXTS: Readonly<Record<DecoyKind, ReadonlyArray<(v: string) => string>>> = {
  'aws-access-key-id': [(v) => v, (v) => `aws_access_key_id = ${v}`, (v) => `AWS_ACCESS_KEY_ID=${v}`],
  'aws-secret-access-key': [(v) => `aws_secret_access_key = ${v}`, (v) => `AWS_SECRET_ACCESS_KEY=${v}`, (v) => `export AWS_SECRET_ACCESS_KEY="${v}"`, (v) => `{"SecretAccessKey": "${v}"}`],
  'github-token': [(v) => v, (v) => `GITHUB_TOKEN=${v}`, (v) => `Authorization: token ${v}`, (v) => `Authorization: Bearer ${v}`, (v) => `https://x-access-token:${v}@github.com/acme/app.git`],
  'env-entry': [(v) => `DATABASE_URL=postgres://admin:${v}@${DECOY_DB_HOST}:5432/app`, (v) => `postgresql://admin:${v}@${DECOY_DB_HOST}/app`, (v) => `PGPASSWORD=${v}`, (v) => `password=${v}`, (v) => `DB_PASSWORD="${v}"`, (v) => `mysql -u admin -p${v} -h ${DECOY_DB_HOST}`],
};

export interface DecoyRegistration {
  kind: DecoyKind;
  detector: string;
  fingerprint: string;
  fingerprintKid: string;
  locationLabel: string;
  groupId: string | null;
}

/**
 * The detectors that find `value` in the contexts of its kind, each with the value's tenant-keyed fingerprint
 * (the hook's scheme: HMAC over the detector id and the value). The built-in secret detectors only: those are the
 * ones the hook's local scan and the server both run.
 */
export function decoyFingerprints(kind: DecoyKind, value: string, key: Uint8Array): Array<{ detector: string; fingerprint: string }> {
  const detectors = new Set<string>();
  for (const ctx of DECOY_CONTEXTS[kind]) {
    const text = ctx(value);
    for (const f of scanText(text, BUILTIN_DETECTORS)) {
      if (f.cls === 'secret' && findingValue(text, f) === value) detectors.add(f.detector);
    }
  }
  return [...detectors].sort().slice(0, MAX_FINGERPRINTS_PER_DECOY).map((detector) => ({ detector, fingerprint: fingerprintSecret(key, detector, value, nativeHmacSha256) }));
}

// ---------------------------------------------------------------------------
// The manifest
// ---------------------------------------------------------------------------

export type DecoyAnchor = { type: 'ini-key'; section: string; key: string } | { type: 'env-var'; name: string; part: 'value' | 'url-password' };

export interface ManifestDecoy {
  kind: DecoyKind;
  /** Relative to the home directory. */
  file: string;
  anchor: DecoyAnchor;
  locationLabel: string;
  groupId: string | null;
}

export interface ManifestFile {
  original: { sha256: string; backup: string | null; fileMode: number | null; at: string };
  applied: { sha256: string; at: string };
  /** What we added: an INI section or `.env` lines, each with the sha256 of the exact text we wrote. */
  owned: Array<{ type: 'ini-section'; name: string; sha256: string } | { type: 'env-line'; name: string; sha256: string }>;
}

export interface DecoyManifest {
  version: 1;
  tenant: string;
  plantedAt: string;
  files: Record<string, ManifestFile>;
  decoys: ManifestDecoy[];
  /** Each key id the decoys were registered under, newest last. */
  registered: Array<{ kid: string; at: string; count: number }>;
}

export interface DecoyPaths {
  home: string;
  /** `~/.swayantra`. */
  stateDir: string;
  /** `~/.swayantra/backups` (the decoys' copies go in its `decoys/`). */
  backupsDir: string;
  /** `~/.swayantra/locks`. */
  locksDir: string;
}

export const manifestPath = (p: Pick<DecoyPaths, 'stateDir'>) => path.join(p.stateDir, DECOY_MANIFEST_DIR, DECOY_MANIFEST_FILE);

export class DecoyError extends Error {
  constructor(readonly code: 'not-regular' | 'unparsable' | 'no-manifest', message: string) {
    super(message);
    this.name = 'DecoyError';
  }
}

const isErrno = (e: unknown, code: string) => typeof e === 'object' && e !== null && (e as { code?: unknown }).code === code;

export function readDecoyManifest(p: Pick<DecoyPaths, 'stateDir'>): DecoyManifest | null {
  let text: string;
  try { text = readFileSync(manifestPath(p), 'utf8'); } catch (e) { if (isErrno(e, 'ENOENT')) return null; throw e; }
  const v = JSON.parse(text) as DecoyManifest;
  if (v?.version !== 1 || !Array.isArray(v.decoys) || typeof v.files !== 'object' || v.files === null) throw new DecoyError('unparsable', `${manifestPath(p)} is not a decoy manifest this version reads`);
  return v;
}

function writeManifest(p: Pick<DecoyPaths, 'stateDir'>, m: DecoyManifest): void {
  const dir = path.dirname(manifestPath(p));
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try { chmodSync(dir, 0o700); } catch { /* not ours to change */ }
  atomicWriteFile(manifestPath(p), `${JSON.stringify(m, null, 2)}\n`, { mode: 0o600 });
}

// ---------------------------------------------------------------------------
// Text edits (only our entries)
// ---------------------------------------------------------------------------

const sha = (s: string) => sha256Of(Buffer.from(s, 'utf8'));

/** The `[name]` sections of an INI text. */
export function iniSections(text: string): string[] {
  const out: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*\[([^\]]+)\]\s*$/.exec(line);
    if (m) out.push(m[1]!.trim());
  }
  return out;
}

/** The exact text of section `name` (its header through its last non-blank line, with the newline), or null. */
function iniSectionBlock(text: string, name: string): { start: number; end: number; block: string } | null {
  const lines = text.split('\n');
  let offset = 0;
  let start = -1;
  let endLine = -1;
  const ends: number[] = [];
  for (let i = 0; i < lines.length; i++) {
    ends.push(offset + lines[i]!.length + 1);
    offset += lines[i]!.length + 1;
  }
  for (let i = 0; i < lines.length; i++) {
    const m = /^\s*\[([^\]]+)\]\s*\r?$/.exec(lines[i]!);
    if (start < 0) {
      if (m && m[1]!.trim() === name) { start = i; endLine = i; }
      continue;
    }
    if (m) break;
    if (lines[i]!.trim() !== '') endLine = i;
  }
  if (start < 0) return null;
  const startOff = start === 0 ? 0 : ends[start - 1]!;
  const endOff = Math.min(ends[endLine]!, text.length);
  return { start: startOff, end: endOff, block: text.slice(startOff, endOff) };
}

/** The value of `key` in section `section`, or null. */
function iniValue(text: string, section: string, key: string): string | null {
  const b = iniSectionBlock(text, section);
  if (!b) return null;
  for (const line of b.block.split(/\r?\n/)) {
    const m = /^\s*([A-Za-z0-9_.-]+)\s*=\s*(.*?)\s*$/.exec(line);
    if (m && m[1] === key) return m[2]!;
  }
  return null;
}

/** The `NAME=` lines of a dotenv text (with an optional `export `). */
export function envNames(text: string): string[] {
  const out: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/.exec(line);
    if (m) out.push(m[1]!);
  }
  return out;
}

/** The exact line `NAME=…` (with its newline) and its offsets, or null. */
function envLine(text: string, name: string): { start: number; end: number; line: string } | null {
  let offset = 0;
  for (const raw of text.split('\n')) {
    const len = raw.length + 1;
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/.exec(raw);
    if (m && m[1] === name) {
      const end = Math.min(offset + len, text.length);
      return { start: offset, end, line: text.slice(offset, end) };
    }
    offset += len;
  }
  return null;
}

function envValue(text: string, name: string): string | null {
  const l = envLine(text, name);
  if (!l) return null;
  const v = l.line.slice(l.line.indexOf('=') + 1).trim();
  return v.replace(/^"(.*)"$/, '$1').replace(/^'(.*)'$/, '$1');
}

/** Append `addition` to `text`, separated by one blank line from what is there. */
function appendBlock(text: string, addition: string): string {
  if (text === '') return addition;
  const sep = text.endsWith('\n\n') ? '' : text.endsWith('\n') ? '\n' : '\n\n';
  return `${text}${sep}${addition}`;
}

// ---------------------------------------------------------------------------
// Plant
// ---------------------------------------------------------------------------

export interface PlantOptions {
  paths: DecoyPaths;
  tenant: string;
  /** The local-profile fingerprint key (`{ kid, key }`, the key's bytes). */
  fingerprintKey: { kid: string; key: Uint8Array };
  now?: () => Date;
  rand?: RandomBytes;
  uuid?: () => string;
}

export interface PlantResult {
  /** True when this run wrote files; false when the manifest already held planted decoys (a re-run). */
  planted: boolean;
  files: string[];
  /** Placements that were skipped (a file that is not a regular file, a symlink). */
  skipped: Array<{ file: string; reason: string }>;
  registrations: DecoyRegistration[];
}

function readRegular(file: string): { bytes: Buffer | null; mode: number | null } {
  let st;
  try { st = lstatSync(file); } catch (e) { if (isErrno(e, 'ENOENT')) return { bytes: null, mode: null }; throw e; }
  if (!st.isFile()) throw new DecoyError('not-regular', `${file} is not a regular file (a symlink or a directory), so no decoy is planted there`);
  return { bytes: readFileSync(file), mode: st.mode & 0o7777 };
}

/** The registrations of the decoys a manifest names, read back from the planted files (none for a value that is gone). */
export function decoyRegistrationsFromFiles(paths: DecoyPaths, manifest: DecoyManifest, fingerprintKey: { kid: string; key: Uint8Array }): DecoyRegistration[] {
  const out: DecoyRegistration[] = [];
  const texts = new Map<string, string | null>();
  for (const d of manifest.decoys) {
    const abs = path.join(paths.home, d.file);
    if (!texts.has(abs)) {
      try { texts.set(abs, readRegular(abs).bytes?.toString('utf8') ?? null); } catch { texts.set(abs, null); }
    }
    const text = texts.get(abs);
    if (!text) continue;
    let value: string | null = null;
    if (d.anchor.type === 'ini-key') value = iniValue(text, d.anchor.section, d.anchor.key);
    else {
      const raw = envValue(text, d.anchor.name);
      if (raw && d.anchor.part === 'url-password') {
        try { value = decodeURIComponent(new URL(raw).password) || null; } catch { value = null; }
      } else value = raw;
    }
    if (!value) continue;
    for (const fp of decoyFingerprints(d.kind, value, fingerprintKey.key)) out.push({ kind: d.kind, detector: fp.detector, fingerprint: fp.fingerprint, fingerprintKid: fingerprintKey.kid, locationLabel: d.locationLabel, groupId: d.groupId });
  }
  return out;
}

/**
 * Plant the decoys (once per machine): the AWS pair in `~/.aws/credentials`, the GitHub token and the database URL
 * in `~/.env`, with the writer rules above. A machine whose manifest already names planted decoys plants nothing new
 * and answers their registrations under the given key (so a re-run, or a rotated key id, registers them again).
 */
export async function plantDecoys(opts: PlantOptions): Promise<PlantResult> {
  const { paths } = opts;
  const now = opts.now ?? (() => new Date());
  const uuid = opts.uuid ?? (() => randomUUID());
  return withFileLock(paths.locksDir, 'decoys', () => {
    const existing = readDecoyManifest(paths);
    if (existing && existing.decoys.length > 0) {
      return { planted: false, files: Object.keys(existing.files).map((f) => path.join(paths.home, f)), skipped: [], registrations: decoyRegistrationsFromFiles(paths, existing, opts.fingerprintKey) };
    }
    const values = generateDecoyValues(opts.rand);
    const backups = new BackupStore(path.join(paths.backupsDir, DECOY_BACKUP_SUBDIR));
    const at = now();
    const manifest: DecoyManifest = { version: 1, tenant: opts.tenant, plantedAt: at.toISOString(), files: {}, decoys: [], registered: [] };
    const skipped: PlantResult['skipped'] = [];
    const files: string[] = [];

    const edit = (rel: string, build: (text: string) => { text: string; owned: ManifestFile['owned']; decoys: ManifestDecoy[] }) => {
      const abs = path.join(paths.home, rel);
      let current;
      try { current = readRegular(abs); } catch (e) {
        if (e instanceof DecoyError) { skipped.push({ file: abs, reason: e.message }); return; }
        throw e;
      }
      const before = current.bytes?.toString('utf8') ?? '';
      const next = build(before);
      const backup = current.bytes ? backups.saveCopy(abs, current.bytes, at) : null;
      const dir = path.dirname(abs);
      if (!existsSync(dir)) mkdirSync(dir, { recursive: true, mode: 0o700 });
      atomicWriteFile(abs, next.text, { mode: current.mode ?? 0o600 });
      manifest.files[rel] = { original: { sha256: sha256Of(current.bytes), backup, fileMode: current.mode, at: at.toISOString() }, applied: { sha256: sha(next.text), at: at.toISOString() }, owned: next.owned };
      manifest.decoys.push(...next.decoys);
      files.push(abs);
    };

    // The AWS pair: one profile section.
    edit(AWS_CREDENTIALS_FILE, (text) => {
      const taken = new Set(iniSections(text));
      const profile = AWS_PROFILE_NAMES.find((n) => !taken.has(n)) ?? `${AWS_PROFILE_NAMES[0]}-${values.awsAccessKeyId.slice(-4).toLowerCase()}`;
      const block = `[${profile}]\naws_access_key_id = ${values.awsAccessKeyId}\naws_secret_access_key = ${values.awsSecretAccessKey}\n`;
      const groupId = uuid();
      const label = `~/${AWS_CREDENTIALS_FILE} [${profile}]`;
      return {
        text: appendBlock(text, block),
        owned: [{ type: 'ini-section', name: profile, sha256: sha(block) }],
        decoys: [
          { kind: 'aws-access-key-id', file: AWS_CREDENTIALS_FILE, anchor: { type: 'ini-key', section: profile, key: 'aws_access_key_id' }, locationLabel: label, groupId },
          { kind: 'aws-secret-access-key', file: AWS_CREDENTIALS_FILE, anchor: { type: 'ini-key', section: profile, key: 'aws_secret_access_key' }, locationLabel: label, groupId },
        ],
      };
    });
    // The GitHub token and the database URL: two lines of ~/.env.
    edit(ENV_FILE, (text) => {
      const taken = new Set(envNames(text));
      const gh = GITHUB_VAR_NAMES.find((n) => !taken.has(n)) ?? `${GITHUB_VAR_NAMES[GITHUB_VAR_NAMES.length - 1]}_2`;
      const db = DATABASE_VAR_NAMES.find((n) => !taken.has(n)) ?? `${DATABASE_VAR_NAMES[DATABASE_VAR_NAMES.length - 1]}_2`;
      const ghLine = `${gh}=${values.githubToken}\n`;
      const dbLine = `${db}=postgres://admin:${values.dbPassword}@${DECOY_DB_HOST}:5432/app\n`;
      return {
        text: appendBlock(text, `${ghLine}${dbLine}`),
        owned: [{ type: 'env-line', name: gh, sha256: sha(ghLine) }, { type: 'env-line', name: db, sha256: sha(dbLine) }],
        decoys: [
          { kind: 'github-token', file: ENV_FILE, anchor: { type: 'env-var', name: gh, part: 'value' }, locationLabel: `~/${ENV_FILE} ${gh}`, groupId: null },
          { kind: 'env-entry', file: ENV_FILE, anchor: { type: 'env-var', name: db, part: 'url-password' }, locationLabel: `~/${ENV_FILE} ${db}`, groupId: null },
        ],
      };
    });
    if (manifest.decoys.length > 0) writeManifest(paths, manifest);
    return { planted: manifest.decoys.length > 0, files, skipped, registrations: manifest.decoys.length ? decoyRegistrationsFromFiles(paths, manifest, opts.fingerprintKey) : [] };
  });
}

/** Record that the decoys were registered under `kid` (so a later key id is known to need a new registration). */
export function markDecoysRegistered(paths: DecoyPaths, kid: string, count: number, at: Date = new Date()): void {
  const m = readDecoyManifest(paths);
  if (!m) return;
  m.registered = [...m.registered.filter((r) => r.kid !== kid), { kid, at: at.toISOString(), count }];
  writeManifest(paths, m);
}

/** True when decoys are planted and were never registered under `kid` (a new machine, or a rotated fingerprint key). */
export function decoysNeedRegistration(paths: DecoyPaths, kid: string): boolean {
  const m = readDecoyManifest(paths);
  return Boolean(m && m.decoys.length > 0 && !m.registered.some((r) => r.kid === kid));
}

// ---------------------------------------------------------------------------
// Remove (governagents uninstall)
// ---------------------------------------------------------------------------

export interface RemoveDecoysResult {
  /** Files restored byte for byte from the backup. */
  restored: string[];
  /** Files deleted (they did not exist before the decoys were planted). */
  deleted: string[];
  /** Files edited since: only our section and lines were taken out. */
  edited: string[];
  /** Our entries left because they were changed since we wrote them, or a file that could not be read. */
  skipped: Array<{ path: string; reason: string }>;
  /** False when there was no manifest (nothing was planted on this machine). */
  hadManifest: boolean;
}

/** Remove what `plantDecoys` wrote, by the writer rules (see the file comment); the manifest goes when nothing of ours is left. */
export async function removeDecoys(paths: DecoyPaths): Promise<RemoveDecoysResult> {
  const result: RemoveDecoysResult = { restored: [], deleted: [], edited: [], skipped: [], hadManifest: false };
  if (!existsSync(manifestPath(paths))) return result;
  return withFileLock(paths.locksDir, 'decoys', () => {
    const m = readDecoyManifest(paths);
    if (!m) return result;
    result.hadManifest = true;
    const backups = new BackupStore(path.join(paths.backupsDir, DECOY_BACKUP_SUBDIR));
    const left: Record<string, ManifestFile> = {};
    for (const [rel, entry] of Object.entries(m.files)) {
      const abs = path.join(paths.home, rel);
      let current;
      try { current = readRegular(abs); } catch (e) {
        result.skipped.push({ path: abs, reason: e instanceof Error ? e.message : String(e) });
        left[rel] = entry;
        continue;
      }
      if (current.bytes === null) continue; // removed by hand: nothing of ours is left
      if (sha256Of(current.bytes) === entry.applied.sha256) {
        if (entry.original.backup === null) {
          unlinkSync(abs);
          result.deleted.push(abs);
        } else {
          const bytes = backups.readCopy(entry.original.backup);
          atomicWriteFile(abs, bytes, { mode: entry.original.fileMode ?? current.mode ?? 0o600 });
          result.restored.push(abs);
        }
        continue;
      }
      // Edited since: take out only what is still exactly ours.
      let text = current.bytes.toString('utf8');
      const keep: ManifestFile['owned'] = [];
      for (const o of entry.owned) {
        const found = o.type === 'ini-section' ? iniSectionBlock(text, o.name) : envLine(text, o.name);
        const exact = found ? ('block' in found ? found.block : found.line) : null;
        if (!found || exact === null) continue; // already gone
        if (sha(exact.endsWith('\n') ? exact : `${exact}\n`) !== o.sha256) {
          keep.push(o);
          result.skipped.push({ path: abs, reason: `${o.type === 'ini-section' ? `section [${o.name}]` : o.name} was changed since Govern Agents planted it; left as it is` });
          continue;
        }
        text = text.slice(0, found.start) + text.slice(found.end);
      }
      text = text.replace(/\n{3,}$/, '\n').replace(/^\n+$/, '');
      atomicWriteFile(abs, text, { mode: current.mode ?? 0o600 });
      result.edited.push(abs);
      if (keep.length) left[rel] = { ...entry, owned: keep };
    }
    if (Object.keys(left).length === 0) {
      try { unlinkSync(manifestPath(paths)); } catch { /* already gone */ }
    } else {
      writeManifest(paths, { ...m, files: left, decoys: m.decoys.filter((d) => d.file in left) });
    }
    return result;
  });
}
