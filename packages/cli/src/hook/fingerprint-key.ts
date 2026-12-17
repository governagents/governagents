/**
 * The agent's fingerprint key ("The
 * fingerprint key is generated at enrollment and never leaves the laptop,
 * so the server can compare fingerprints but cannot guess values").
 *
 * `~/.swayantra/keys/<agentId>.fpkey`, mode 0600 in a 0700 `keys`
 * directory owned by the account: 32 random bytes, written as
 * `swfp1:<base64url>` and a newline. The execution-context digest
 * (`./ecd.ts`) keys every part hash with it, so an environment value, a
 * `.env` file or a kube context reaches the server only as an HMAC it cannot
 * reverse or guess. It is never sent and is not the tenant's secret
 * fingerprint key (the local profile's), which the server issues.
 *
 * `ensureFingerprintKey` reads it, and creates it when it does not exist.
 * Plan generates it together with the agent key at enrollment.
 * Until then nothing in the repository creates agent keys (an operator or
 * the harness writes them), so the hook calls it on first use: the effect is
 * the same, a key made on the laptop and never sent. Creation is exclusive
 * (`link` of a fully written temporary file), so two hooks starting at once
 * end with the same key.
 *
 * A key file that is a symbolic link, not owned by the account, readable by
 * the group or others, or not in the format is refused, never repaired: the
 * caller then keys the digest with an ephemeral key and says so in
 * `unresolved`, which makes every later digest differ (an approval then asks
 * again, it never matches more). Every function is total.
 *
 * Import rule: part of the hook graph (`scripts/lint-hook-imports.mjs`); Node
 * built-ins only.
 */
import { randomBytes } from 'node:crypto';
import { chmodSync, closeSync, fsyncSync, linkSync, lstatSync, mkdirSync, openSync, readFileSync, unlinkSync, writeSync } from 'node:fs';
import * as path from 'node:path';
import type { PrivateFiles } from '../platform/host';

export const FINGERPRINT_KEY_BYTES = 32;
export const FINGERPRINT_KEY_DIR = 'keys';
export const FINGERPRINT_KEY_SUFFIX = '.fpkey';
const PREFIX = 'swfp1:';
/** An agent id safe as a file name (a UUID today). */
const AGENT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;

export type FingerprintKeyResult = { ok: true; key: Uint8Array; created: boolean; file: string } | { ok: false; reason: string };

export interface FingerprintKeyOptions {
  /** The account's uid: the directory and the file must be owned by it. Undefined skips the owner check (tests, non-POSIX). */
  uid?: number;
  /** Where the 32 bytes come from (tests pass a fixed source). */
  random?: (n: number) => Uint8Array;
  /**
   * Windows: the platform's state-file primitives. The key is a secret (no other principal may read it),
   * and creation is serialised by the `LockFileEx` lock instead of an exclusive link.
   */
  files?: PrivateFiles;
}

/** `<stateDir>/keys/<agentId>.fpkey`, or null when the agent id is not a safe file name. `p`: the path rules (`path.win32` for Windows files). */
export function fingerprintKeyPath(stateDir: string, agentId: string, p: Pick<typeof path, 'join'> = path): string | null {
  if (!AGENT_ID_RE.test(agentId)) return null;
  return p.join(stateDir, FINGERPRINT_KEY_DIR, `${agentId}${FINGERPRINT_KEY_SUFFIX}`);
}

const privateMode = (mode: number) => (mode & 0o077) === 0;

function decode(text: string): Uint8Array | null {
  const m = /^swfp1:([A-Za-z0-9_-]{43})\n?$/.exec(text);
  if (!m) return null;
  const bytes = Buffer.from(m[1]!, 'base64url');
  return bytes.length === FINGERPRINT_KEY_BYTES ? new Uint8Array(bytes) : null;
}

/** The key file's contents for `key`. */
export function encodeFingerprintKey(key: Uint8Array): string {
  return `${PREFIX}${Buffer.from(key).toString('base64url')}\n`;
}

/** The directory is ours: a real directory, owned by `uid` when given, with no group or other bits. */
function trustedDir(dir: string, uid: number | undefined): boolean {
  try {
    const s = lstatSync(dir);
    return s.isDirectory() && !s.isSymbolicLink() && (uid === undefined || s.uid === uid) && privateMode(s.mode);
  } catch {
    return false;
  }
}

function ensureDir(dir: string, uid: number | undefined): boolean {
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const s = lstatSync(dir);
    if (!s.isDirectory() || s.isSymbolicLink() || (uid !== undefined && s.uid !== uid)) return false;
    if (!privateMode(s.mode)) chmodSync(dir, 0o700);
    return trustedDir(dir, uid);
  } catch {
    return false;
  }
}

/** Read the key file; `missing` when it does not exist, a reason when it exists but is not usable. */
function readKeyFile(file: string, uid: number | undefined): { key: Uint8Array } | { missing: true } | { reason: string } {
  let s;
  try {
    s = lstatSync(file);
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'ENOENT' ? { missing: true } : { reason: `cannot read ${file}` };
  }
  if (s.isSymbolicLink() || !s.isFile()) return { reason: `${file} is not a regular file` };
  if (uid !== undefined && s.uid !== uid) return { reason: `${file} is not owned by this account` };
  if (!privateMode(s.mode)) return { reason: `${file} is readable by others (it must be mode 0600)` };
  if (s.size > 256) return { reason: `${file} is not a fingerprint key` };
  try {
    const key = decode(readFileSync(file, 'utf8'));
    return key ? { key } : { reason: `${file} is not a fingerprint key` };
  } catch {
    return { reason: `cannot read ${file}` };
  }
}

/** The Windows key file read: `missing`, a reason, or the key. */
function readKeyFileWindows(files: PrivateFiles, file: string): { key: Uint8Array } | { missing: true } | { reason: string } {
  const c = files.checkFile(file, { secret: true });
  if (!c.ok) return c.missing ? { missing: true } : { reason: c.reason };
  if (c.size > 256) return { reason: `${file} is not a fingerprint key` };
  const text = files.readText(file, { maxBytes: 256, secret: true });
  const key = text === null ? null : decode(text);
  return key ? { key } : { reason: `${file} is not a fingerprint key` };
}

/** `ensureFingerprintKey` on Windows: the same rules through the platform's primitives. */
function ensureFingerprintKeyWindows(files: PrivateFiles, file: string, opts: FingerprintKeyOptions): FingerprintKeyResult {
  const dir = files.path.dirname(file);
  const problem = files.ensureDir(dir);
  if (problem) return { ok: false, reason: `${dir} could not be created private to this account (${problem})` };
  const first = readKeyFileWindows(files, file);
  if ('key' in first) return { ok: true, key: first.key, created: false, file };
  if ('reason' in first) return { ok: false, reason: first.reason };
  const key = (opts.random ?? ((n) => new Uint8Array(randomBytes(n))))(FINGERPRINT_KEY_BYTES);
  if (key.length !== FINGERPRINT_KEY_BYTES) return { ok: false, reason: 'the random source gave the wrong number of bytes' };
  // Two hooks starting together: the lock serialises them and the second finds the first one's key.
  const made = files.withLock(file, () => {
    const again = readKeyFileWindows(files, file);
    if (!('missing' in again)) return false;
    return files.atomicReplace(file, encodeFingerprintKey(key));
  });
  if (made === null) return { ok: false, reason: `${file} is locked by another hook` };
  const after = readKeyFileWindows(files, file);
  if ('key' in after) return { ok: true, key: after.key, created: made, file };
  return { ok: false, reason: 'reason' in after ? after.reason : `${file} could not be written` };
}

/** The agent's fingerprint key, read only. */
export function readFingerprintKey(stateDir: string, agentId: string, opts: FingerprintKeyOptions = {}): FingerprintKeyResult {
  const file = fingerprintKeyPath(stateDir, agentId, opts.files?.path);
  if (!file) return { ok: false, reason: 'the agent id is not a safe file name' };
  if (opts.files) {
    const dirProblem = opts.files.checkDir(opts.files.path.dirname(file), { secret: true });
    if (dirProblem) return { ok: false, reason: `${opts.files.path.dirname(file)} is missing or not private to this account` };
    const r = readKeyFileWindows(opts.files, file);
    if ('key' in r) return { ok: true, key: r.key, created: false, file };
    return { ok: false, reason: 'missing' in r ? `${file} does not exist` : r.reason };
  }
  if (!trustedDir(path.dirname(file), opts.uid)) return { ok: false, reason: `${path.dirname(file)} is missing or not private to this account` };
  const r = readKeyFile(file, opts.uid);
  if ('key' in r) return { ok: true, key: r.key, created: false, file };
  return { ok: false, reason: 'missing' in r ? `${file} does not exist` : r.reason };
}

/**
 * The agent's fingerprint key: read, or created (32 random bytes, mode 0600)
 * when the file does not exist. A file that exists but is not usable is a
 * reason, never overwritten.
 */
export function ensureFingerprintKey(stateDir: string, agentId: string, opts: FingerprintKeyOptions = {}): FingerprintKeyResult {
  const file = fingerprintKeyPath(stateDir, agentId, opts.files?.path);
  if (!file) return { ok: false, reason: 'the agent id is not a safe file name' };
  if (opts.files) return ensureFingerprintKeyWindows(opts.files, file, opts);
  const dir = path.dirname(file);
  if (!ensureDir(dir, opts.uid)) return { ok: false, reason: `${dir} could not be created private to this account` };
  const first = readKeyFile(file, opts.uid);
  if ('key' in first) return { ok: true, key: first.key, created: false, file };
  if ('reason' in first) return { ok: false, reason: first.reason };
  // Create it: the whole file under a temporary name, then an exclusive link, so a reader never sees half a key
  // and two hooks starting together keep the first one's key.
  const key = (opts.random ?? ((n) => new Uint8Array(randomBytes(n))))(FINGERPRINT_KEY_BYTES);
  if (key.length !== FINGERPRINT_KEY_BYTES) return { ok: false, reason: 'the random source gave the wrong number of bytes' };
  const tmp = path.join(dir, `.${path.basename(file)}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`);
  let fd: number | null = null;
  let created = false;
  try {
    fd = openSync(tmp, 'wx', 0o600);
    writeSync(fd, encodeFingerprintKey(key));
    fsyncSync(fd);
    closeSync(fd);
    fd = null;
    chmodSync(tmp, 0o600);
    try {
      linkSync(tmp, file);
      created = true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') return { ok: false, reason: `${file} could not be written` };
    }
  } catch {
    return { ok: false, reason: `${file} could not be written` };
  } finally {
    if (fd !== null) { try { closeSync(fd); } catch { /* already closed */ } }
    try { unlinkSync(tmp); } catch { /* nothing to remove */ }
  }
  const after = readKeyFile(file, opts.uid);
  if ('key' in after) return { ok: true, key: after.key, created, file };
  return { ok: false, reason: 'reason' in after ? after.reason : `${file} does not exist` };
}
