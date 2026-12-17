/**
 * The agent's keys on this machine.
 *
 *   - `~/.swayantra/machine-id`: 32 random bytes (hex), created once, mode 0600 in the 0700
 *     `~/.swayantra`. It never leaves the machine: `POST /cli/agents` carries only its sha256
 *     (`machineKeyHash`), which the server keeps in `agent_machines.machine_key_hash`.
 *   - `~/.swayantra/keys/<agentId>.pem`: the agent's PKCS#8 Ed25519 private key, mode 0600 in the
 *     0700 `keys` directory. It is generated before `POST /cli/agents`, which carries only the public
 *     key, so it is first written under a pending name (`pending-<random>.pem`) and renamed to the
 *     agent id the server answers with (`installAgentKey`). A crash in between leaves a pending file,
 *     never a key the server holds and the machine lost.
 *   - `~/.swayantra/keys/<agentId>.fpkey`: the fingerprint key, created right after the agent
 *     key in the format (`ensureFingerprintKey`). It never leaves the machine either.
 *
 * A key rotation (`rotateAgentKey` in `./register.ts`) installs the new key over `<agentId>.pem`
 * and keeps the old one as `<agentId>.pem.previous` until the server confirms, so the machine can
 * go back to the old key, which the server keeps valid until then.
 *
 * Every file is created exclusively (`wx`) or renamed into place (atomic on one file system), and a
 * key file that is a symbolic link, not owned by this account, or readable by the group or others is
 * refused, never repaired. Open source (`packages/cli`): no tenant or database code. Not part of the
 * hook graph (`governagents hook` reads the key file the config names; it never generates one).
 *
 * With `windows` set, the same files under `<profile>\.swayantra\` are
 * written with the primitives (`PrivateFiles`): the directories get the protected DACL that grants the current
 * user and SYSTEM only, every file is created with it before a byte is written, and a file is accepted on read only
 * when no other principal can read it (`checkFile(…, { secret: true })`). That DACL is the Windows form of 0600; it
 * gives no protection from the same user (a user install is T5).
 */
import { createHash, createPrivateKey, createPublicKey, randomBytes } from 'node:crypto';
import { chmodSync, closeSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeSync } from 'node:fs';
import * as path from 'node:path';
import { generateAgentKeypair } from '@governagents/agent-identity';
import { ensureFingerprintKey, FINGERPRINT_KEY_DIR, type FingerprintKeyResult } from '../hook/fingerprint-key';
import type { PrivateFiles } from '../platform/host';

export const MACHINE_ID_FILE = 'machine-id';
export const AGENT_KEY_DIR = FINGERPRINT_KEY_DIR;
export const AGENT_KEY_SUFFIX = '.pem';
export const PREVIOUS_KEY_SUFFIX = '.pem.previous';
const MACHINE_ID_RE = /^[0-9a-f]{64}\n?$/;
/** An agent id safe as a file name (a UUID today), as `fingerprintKeyPath` accepts. */
const AGENT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const MAX_KEY_FILE_BYTES = 4096;

/** The Windows file calls the key files are written with (the `PrivateFiles`, and a rename and a delete). */
export interface WindowsKeyFiles {
  files: PrivateFiles;
  /** `MoveFileExW` with replace (`node:fs` `renameSync` on Windows). */
  rename(from: string, to: string): void;
  unlink(file: string): void;
}

export interface KeyFileOptions {
  /** The account's uid: directories and files must be owned by it. Undefined skips the owner check (tests, non-POSIX). */
  uid?: number;
  /** Random bytes (tests pass a fixed source). */
  random?: (n: number) => Uint8Array;
  /** On Windows, the private-file primitives (the protected user-and-SYSTEM DACL), instead of modes. */
  windows?: WindowsKeyFiles;
}

export type Failure = { ok: false; reason: string };

const privateMode = (mode: number) => (mode & 0o077) === 0;
const rand = (opts: KeyFileOptions, n: number) => (opts.random ?? ((k: number) => new Uint8Array(randomBytes(k))))(n);

/** A real directory, owned by `uid` when given, with no group or other bits (made so when we create it). */
function ensurePrivateDir(dir: string, uid: number | undefined, win?: WindowsKeyFiles): boolean {
  if (win) return win.files.ensureDir(dir) === null;
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const s = lstatSync(dir);
    if (!s.isDirectory() || s.isSymbolicLink() || (uid !== undefined && s.uid !== uid)) return false;
    if (!privateMode(s.mode)) chmodSync(dir, 0o700);
    return privateMode(lstatSync(dir).mode);
  } catch {
    return false;
  }
}

/** Read a private file: a regular file, owned by `uid`, mode 0600 or tighter, at most `max` bytes. */
function readPrivateFile(file: string, uid: number | undefined, max: number, win?: WindowsKeyFiles): { text: string } | { missing: true } | { reason: string } {
  if (win) {
    // A regular file of this account that no other principal can read (the Windows form of 0600).
    const c = win.files.checkFile(file, { secret: true });
    if (!c.ok) return c.missing ? { missing: true } : { reason: c.reason };
    if (c.size > max) return { reason: `${file} is too large` };
    const text = win.files.readText(file, { secret: true, maxBytes: max });
    return text === null ? { reason: `cannot read ${file}` } : { text };
  }
  let s;
  try {
    s = lstatSync(file);
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'ENOENT' ? { missing: true } : { reason: `cannot read ${file}` };
  }
  if (s.isSymbolicLink() || !s.isFile()) return { reason: `${file} is not a regular file` };
  if (uid !== undefined && s.uid !== uid) return { reason: `${file} is not owned by this account` };
  if (!privateMode(s.mode)) return { reason: `${file} is readable by others (it must be mode 0600)` };
  if (s.size > max) return { reason: `${file} is too large` };
  try {
    return { text: readFileSync(file, 'utf8') };
  } catch {
    return { reason: `cannot read ${file}` };
  }
}

/** Write `contents` to a new file (exclusive create, 0600, fsync). False when it exists or cannot be written. */
function writeNewPrivateFile(file: string, contents: string, win?: WindowsKeyFiles): boolean {
  if (win) {
    // Created with the private DACL before any byte is written; under the lock, so a second process sees the first's file.
    return win.files.withLock(file, () => {
      const c = win.files.checkFile(file);
      if (c.ok || !c.missing) return false;
      return win.files.atomicReplace(file, contents);
    }) === true;
  }
  let fd: number | null = null;
  try {
    fd = openSync(file, 'wx', 0o600);
    writeSync(fd, contents);
    fsyncSync(fd);
    closeSync(fd);
    fd = null;
    chmodSync(file, 0o600);
    return true;
  } catch {
    return false;
  } finally {
    if (fd !== null) { try { closeSync(fd); } catch { /* already closed */ } }
  }
}

// ---------------------------------------------------------------------------
// The machine id
// ---------------------------------------------------------------------------

/** The sha256 (hex) the server is told: never the id itself. */
export function machineKeyHash(machineId: string): string {
  return createHash('sha256').update(machineId.trim(), 'utf8').digest('hex');
}

export type MachineIdResult = { ok: true; machineKeyHash: string; created: boolean; file: string } | Failure;

/**
 * `<stateDir>/machine-id`: read, or created once (32 random bytes, hex, 0600). Returns only its
 * hash. A file that exists but is not ours or not in the format is a reason, never overwritten.
 */
export function ensureMachineId(stateDir: string, opts: KeyFileOptions = {}): MachineIdResult {
  if (!ensurePrivateDir(stateDir, opts.uid, opts.windows)) return { ok: false, reason: `${stateDir} could not be created private to this account` };
  const file = pathFor(opts).join(stateDir, MACHINE_ID_FILE);
  const read = (): MachineIdResult | null => {
    const r = readPrivateFile(file, opts.uid, 256, opts.windows);
    if ('missing' in r) return null;
    if ('reason' in r) return { ok: false, reason: r.reason };
    if (!MACHINE_ID_RE.test(r.text)) return { ok: false, reason: `${file} is not a Govern Agents machine id` };
    return { ok: true, machineKeyHash: machineKeyHash(r.text), created: false, file };
  };
  const first = read();
  if (first) return first;
  const id = Buffer.from(rand(opts, 32)).toString('hex');
  if (id.length !== 64) return { ok: false, reason: 'the random source gave the wrong number of bytes' };
  const created = writeNewPrivateFile(file, `${id}\n`, opts.windows);
  // Two `swayantra` processes at once: the second create fails, and both read the first one's id.
  const after = read();
  if (!after) return { ok: false, reason: `${file} could not be written` };
  return after.ok ? { ...after, created } : after;
}

// ---------------------------------------------------------------------------
// The agent key
// ---------------------------------------------------------------------------

/** The path rules of the key files: `path.win32` on Windows. */
const pathFor = (opts: Pick<KeyFileOptions, 'windows'>): Pick<typeof path, 'join' | 'dirname'> => opts.windows?.files.path ?? path;

/** `<stateDir>/keys/<agentId>.pem`, or null when the agent id is not a safe file name. */
export function agentKeyPath(stateDir: string, agentId: string, opts: Pick<KeyFileOptions, 'windows'> = {}): string | null {
  if (!AGENT_ID_RE.test(agentId)) return null;
  return pathFor(opts).join(stateDir, AGENT_KEY_DIR, `${agentId}${AGENT_KEY_SUFFIX}`);
}

/** The raw Ed25519 public key (base64url) of a PKCS#8 private key PEM, as `POST /cli/agents` takes it. */
export function publicKeyFromPem(privateKeyPem: string): string {
  const jwk = createPublicKey(createPrivateKey({ key: privateKeyPem, format: 'pem' })).export({ format: 'jwk' }) as { x?: string; crv?: string };
  if (jwk.crv !== 'Ed25519' || !jwk.x) throw new Error('not an Ed25519 private key');
  return jwk.x;
}

/** A key generated on this machine and written under a pending name, not yet tied to an agent id. */
export interface PendingAgentKey {
  /** The raw public key, base64url: the only part that is sent. */
  publicKey: string;
  /** The pending file holding the private key (0600). */
  file: string;
  stateDir: string;
}

export type PendingKeyResult = { ok: true; key: PendingAgentKey } | Failure;

/** Generate an Ed25519 keypair (`@governagents/agent-identity`) and write the private key to `keys/pending-<random>.pem` (0600). */
export function generatePendingAgentKey(stateDir: string, opts: KeyFileOptions = {}): PendingKeyResult {
  const dir = pathFor(opts).join(stateDir, AGENT_KEY_DIR);
  if (!ensurePrivateDir(stateDir, opts.uid, opts.windows) || !ensurePrivateDir(dir, opts.uid, opts.windows)) return { ok: false, reason: `${dir} could not be created private to this account` };
  const kp = generateAgentKeypair();
  const file = pathFor(opts).join(dir, `pending-${Buffer.from(rand(opts, 9)).toString('hex')}${AGENT_KEY_SUFFIX}`);
  if (!writeNewPrivateFile(file, kp.privateKeyPem, opts.windows)) return { ok: false, reason: `${file} could not be written` };
  return { ok: true, key: { publicKey: kp.publicKey, file, stateDir } };
}

/** Delete a pending key the server refused (or a rotation the user declined). */
export function discardPendingAgentKey(key: Pick<PendingAgentKey, 'file'>, opts: Pick<KeyFileOptions, 'windows'> = {}): void {
  try { (opts.windows?.unlink ?? unlinkSync)(key.file); } catch { /* already gone */ }
}

export type LoadedAgentKey = { ok: true; publicKey: string; privateKeyPem: string; file: string } | Failure;

/** The agent's installed key, read with the same checks as the hook: regular file, ours, 0600. */
export function loadAgentKey(stateDir: string, agentId: string, opts: KeyFileOptions = {}): LoadedAgentKey {
  const file = agentKeyPath(stateDir, agentId, opts);
  if (!file) return { ok: false, reason: 'the agent id is not a safe file name' };
  const r = readPrivateFile(file, opts.uid, MAX_KEY_FILE_BYTES, opts.windows);
  if ('missing' in r) return { ok: false, reason: `${file} does not exist` };
  if ('reason' in r) return { ok: false, reason: r.reason };
  try {
    return { ok: true, publicKey: publicKeyFromPem(r.text), privateKeyPem: r.text, file };
  } catch {
    return { ok: false, reason: `${file} is not an Ed25519 private key` };
  }
}

export type InstalledAgentKey = { ok: true; keyPath: string; previousPath: string | null; fingerprintKey: FingerprintKeyResult } | Failure;

/**
 * Move a pending key into place as `keys/<agentId>.pem` (a rename, atomic on one file system) and
 * create the agent's fingerprint key when it has none. With `keepPrevious` (a rotation), an
 * installed key is first renamed to `<agentId>.pem.previous`, so `restorePreviousAgentKey` can
 * bring it back until the rotation is confirmed; without it, an installed key is never replaced.
 */
export function installAgentKey(pending: PendingAgentKey, agentId: string, opts: KeyFileOptions & { keepPrevious?: boolean } = {}): InstalledAgentKey {
  const keyPath = agentKeyPath(pending.stateDir, agentId, opts);
  if (!keyPath) return { ok: false, reason: 'the agent id is not a safe file name' };
  const P = pathFor(opts);
  const rename = opts.windows?.rename ?? renameSync;
  if (!ensurePrivateDir(P.dirname(keyPath), opts.uid, opts.windows)) return { ok: false, reason: `${P.dirname(keyPath)} is not private to this account` };
  const pendingCheck = readPrivateFile(pending.file, opts.uid, MAX_KEY_FILE_BYTES, opts.windows);
  if (!('text' in pendingCheck)) return { ok: false, reason: 'missing' in pendingCheck ? `${pending.file} does not exist` : pendingCheck.reason };
  let previousPath: string | null = null;
  const current = readPrivateFile(keyPath, opts.uid, MAX_KEY_FILE_BYTES, opts.windows);
  if (!('missing' in current)) {
    if (!opts.keepPrevious) return { ok: false, reason: `${keyPath} already exists; a new key for this agent is a rotation (governagents init --rotate-key)` };
    if ('reason' in current) return { ok: false, reason: current.reason };
    previousPath = `${keyPath.slice(0, -AGENT_KEY_SUFFIX.length)}${PREVIOUS_KEY_SUFFIX}`;
    try { rename(keyPath, previousPath); } catch { return { ok: false, reason: `${keyPath} could not be kept as ${previousPath}` }; }
  }
  try {
    // A rename keeps the file's DACL: the pending file was created private inside the private keys folder.
    rename(pending.file, keyPath);
  } catch {
    if (previousPath) { try { rename(previousPath, keyPath); } catch { /* left as .previous */ } }
    return { ok: false, reason: `${keyPath} could not be written` };
  }
  return { ok: true, keyPath, previousPath, fingerprintKey: ensureFingerprintKey(pending.stateDir, agentId, { uid: opts.uid, ...(opts.windows ? { files: opts.windows.files } : {}) }) };
}

/** A declined or failed rotation: put the old key back as `<agentId>.pem` (the new one is deleted). */
export function restorePreviousAgentKey(stateDir: string, agentId: string, opts: Pick<KeyFileOptions, 'windows'> = {}): boolean {
  const keyPath = agentKeyPath(stateDir, agentId, opts);
  if (!keyPath) return false;
  const previousPath = `${keyPath.slice(0, -AGENT_KEY_SUFFIX.length)}${PREVIOUS_KEY_SUFFIX}`;
  try {
    (opts.windows?.rename ?? renameSync)(previousPath, keyPath);
    return true;
  } catch {
    return false;
  }
}

/** A confirmed rotation: the old key is revoked on the server, so its file goes. */
export function removePreviousAgentKey(stateDir: string, agentId: string, opts: Pick<KeyFileOptions, 'windows'> = {}): void {
  const keyPath = agentKeyPath(stateDir, agentId, opts);
  if (!keyPath) return;
  try { (opts.windows?.unlink ?? unlinkSync)(`${keyPath.slice(0, -AGENT_KEY_SUFFIX.length)}${PREVIOUS_KEY_SUFFIX}`); } catch { /* already gone */ }
}
