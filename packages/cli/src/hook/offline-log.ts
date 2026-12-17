/**
 * The offline log of `governagents hook` ("The
 * offline log").
 *
 * Every decision the hook makes in offline mode (`./offline.ts`: the control
 * plane was unreachable at the transport level) is appended to
 * `~/.swayantra/logs/hook.ndjson`, mode 0600, before the hook answers:
 *
 *   - in the audit chain's entry format, the same as the OSS proxy's
 *     `EvidenceLog` (`apps/proxy/src/evidence.ts`): `seq`, `ts`, `tenant_id`
 *     (the tenant slug), `actor` (`agent:<agentId>`), `action`
 *     (`decision.allowed` or `decision.denied`; `event.recorded` for a post
 *     event, where the tool already ran and nothing was decided), `resource`
 *     (`coding-agent/<family>`), `request_id`, `status`, `before_hash`,
 *     `after_hash`, `prev_hash`, `line_hash` (`lineHashFor` from
 *     `@governagents/anchoring`) and `after`;
 *   - DLP-redacted: the arguments and the reason go through the built-in
 *     detectors (`redactValue` from `@governagents/policy/classify`, cedar-free)
 *     before they are written, strings are capped at 2,000 characters, and an
 *     entry whose `after` is still over 16 KiB keeps only the data classes of
 *     its arguments (the local redactor replaces the detectors);
 *   - minimised as what is sent: `./main.ts` logs the event as
 *     it was sent (the field allowlist), or, with no local profile, the
 *     same cut without the tenant key (`minimiseWithoutProfile`: contents as
 *     hash and size only), with the home directory as `~` in `cwd` and every
 *     argument string, since the log is uploaded on the next successful call;
 *   - hash-chained: each entry's `prev_hash` is the previous entry's
 *     `line_hash`, from the zero hash at a new log's first entry. A log is
 *     named by a random id (`log_<32 hex>`) carried in every entry's
 *     `after.log`, so two logs (a reinstall, a second machine on the same
 *     agent) never collide on the server.
 *
 * On the next successful call (`uploadPending`, started by `./main.ts` right
 * after the first POST answers) the entries not yet uploaded are sent to
 * `POST /t/{tenant}/agent/offline-log` in batches of 200, as an
 * `audit-chain-bundle` whose self-attested anchor (Merkle root and head
 * hash) is signed by the agent key. The server verifies the chain and that
 * the anchor's key is one of this agent's active keys, and imports the
 * decisions with `source = 'import'`; a second upload of the same entries is a
 * no-op. The upload cursor and the log id are kept in `hook.ndjson.state`.
 *
 * What it holds to:
 *   - one writer at a time: every append and every cursor change runs under
 *     an exclusive lock file (`hook.ndjson.lock`, created with O_EXCL; one
 *     older than 10 s is taken as left by a crashed hook and removed), so
 *     parallel tool calls still produce one chain;
 *   - files are opened with O_NOFOLLOW and used only when they are regular
 *     files owned by the account and not writable by group or others; the
 *     `logs` directory is created with mode 0700;
 *   - a log that does not verify (a torn last line after a crash, an edit) is
 *     moved aside (`hook.ndjson.broken-<ms>`) and a new log starts with a
 *     `log.reset` entry that names the old one; a log the server refuses
 *     outright (409 conflict or fork, 422) is moved aside as
 *     `hook.ndjson.refused-<ms>` the same way;
 *   - a log that cannot be written (full at 16 MiB, a refused file, a lock
 *     that never frees) makes `./main.ts` deny an offline call it would have
 *     allowed: an offline allow is never unrecorded. Before this feature every
 *     offline call is a deny anyway;
 *   - an upload never changes the online answer, never runs past the hook's
 *     deadline, and after a failure waits 60 s before the next try; a fully
 *     uploaded log over 1 MiB is rotated to `hook.ndjson.1`, the chain
 *     continuing from its head.
 *
 * Windows (`files`): the same log through the platform's
 * `PrivateFiles`: the lock is `LockFileEx` on `hook.ndjson.lock` (released by
 * the OS when a hook dies, so a hook killed with `TerminateProcess` leaves no
 * stale lock, and the file is never deleted), each entry is appended through a
 * handle opened with `FILE_APPEND_DATA` only, never by replacing the file, and
 * every file is created with the protected user-and-SYSTEM DACL.
 *
 * What it cannot do: a same-user agent holds the agent key and can rewrite or
 * delete the log before it is uploaded (T5). The signature proves
 * which key produced what the server imports, not that nothing was removed.
 *
 * Import rule: part of the hook graph (`scripts/lint-hook-imports.mjs`).
 */
import { anchorSigningKeyFromPem, canonicalJsonV2, lineHashFor, merkleRoot, selfAttest, ZERO_HASH, type BundleEntry, type EvidenceBundle } from '@governagents/anchoring';
import { agentKeyFingerprintFromPrivateKey } from '@governagents/agent-identity';
import type { HookEventV2 } from '@governagents/connectors/hooks';
import { redactText, redactValue } from '@governagents/policy/classify';
import { codingAgentResourceId } from '@governagents/policy/contract';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readSync, renameSync, unlinkSync, writeSync } from 'node:fs';
import * as path from 'node:path';
import type { PrivateFiles } from '../platform/host';
import type { HeldBundle, OfflineVerdict } from './offline';
import type { OfflineLogUploadResult } from './transport';

export const OFFLINE_LOG_DIR_NAME = 'logs';
export const OFFLINE_LOG_FILE_NAME = 'hook.ndjson';
/** Past this size nothing more is appended (an offline allow then becomes a deny). */
export const MAX_OFFLINE_LOG_BYTES = 16 * 1024 * 1024;
/** A fully uploaded log larger than this is rotated to `hook.ndjson.1`. */
export const ROTATE_OFFLINE_LOG_BYTES = 1024 * 1024;
/** Entries per upload (the server takes at most 500). */
export const UPLOAD_BATCH_ENTRIES = 200;
/** After a failed upload, the next try waits this long. */
export const UPLOAD_RETRY_AFTER_MS = 60_000;
/** How long the hook waits for a running upload after its answer is ready (never past its deadline). */
export const UPLOAD_SETTLE_MS = 2_000;
/** How long an append or a cursor change waits for the lock. */
export const LOCK_WAIT_MS = 500;
/** A lock file older than this was left by a crashed hook. */
export const LOCK_STALE_MS = 10_000;
/** An entry's `after` larger than this (JSON) keeps only the classes of its arguments. */
export const MAX_ENTRY_AFTER_BYTES = 16 * 1024;
const MAX_PREVIEW_STRING = 2_000;
const MAX_PREVIEW_ITEMS = 50;
const MAX_PREVIEW_DEPTH = 6;
/** How much of the log's end is read to find its head (an entry is at most ~20 KiB). */
const TAIL_BYTES = 64 * 1024;
const LOG_ID_RE = /^log_[0-9a-f]{32}$/;

const sha256 = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex');
const NULL_HASH = sha256('null');
const isObject = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const writableByOthers = (mode: number) => (mode & 0o022) !== 0;
const errCode = (err: unknown): string => (err && typeof err === 'object' && 'code' in err ? String((err as { code: unknown }).code) : '');

export function newLogId(): string {
  return `log_${randomBytes(16).toString('hex')}`;
}

// ---------------------------------------------------------------------------
// Entries
// ---------------------------------------------------------------------------

/** A copy of `value` bounded for evidence: strings capped, lists and objects cut, depth limited. */
export function boundedPreview(value: unknown, depth = 0): unknown {
  if (value === null || value === undefined) return null;
  if (typeof value === 'string') return value.length > MAX_PREVIEW_STRING ? `${value.slice(0, MAX_PREVIEW_STRING)}…[truncated]` : value;
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (depth >= MAX_PREVIEW_DEPTH) return '[truncated]';
  if (Array.isArray(value)) return value.slice(0, MAX_PREVIEW_ITEMS).map((v) => boundedPreview(v, depth + 1));
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>).slice(0, MAX_PREVIEW_ITEMS)) out[k.slice(0, 200)] = boundedPreview(v, depth + 1);
    return out;
  }
  return String(value).slice(0, MAX_PREVIEW_STRING);
}

/** What one offline decision records. */
export interface OfflineDecisionRecord {
  event: HookEventV2;
  verdict: OfflineVerdict;
  held: HeldBundle;
  /** The transport failure that sent the hook offline (`./transport.ts`). */
  transportReason: string;
  /**
   * `recorded` for a post event (the tool already ran): an `event.recorded`
   * entry, which the server imports as an observe-mode allow, as it records
   * the same event online. A decision otherwise.
   */
  kind?: 'decision' | 'recorded';
  /** The record's number (`./sequence.ts`), so the server sees it arrived through the offline log. */
  sequence?: { epoch: string; seq: number } | null;
}

/** The entry action of a post event the hook recorded offline. */
export const OFFLINE_EVENT_RECORDED_ACTION = 'event.recorded';
export const OFFLINE_RECORDED_REASON = 'the tool already ran; recorded while the control plane was unreachable';

function bundleSummary(held: HeldBundle): Record<string, unknown> {
  switch (held.state) {
    case 'valid':
    case 'stale':
      return { state: held.state, seq: held.claims.seq, kid: held.claims.kid, exp: new Date(held.claims.exp).toISOString(), mode: held.claims.mode };
    case 'missing':
      return { state: 'missing' };
    case 'unverifiable':
      return { state: 'unverifiable', reason: held.reason };
  }
}

/** The `after` of a decision entry: redacted and bounded. */
export function decisionAfter(logId: string, r: OfflineDecisionRecord): Record<string, unknown> {
  const args = redactValue(boundedPreview(r.event.args));
  const after: Record<string, unknown> = {
    log: logId,
    runtime: r.event.runtime,
    event: r.event.eventName,
    phase: r.event.phase,
    toolName: r.event.toolName.slice(0, 200),
    family: r.event.family,
    known: r.event.known,
    sessionId: r.event.sessionId.slice(0, 200),
    toolUseId: r.event.toolUseId ? r.event.toolUseId.slice(0, 200) : null,
    cwd: redactText(r.event.cwd.slice(0, 1_000)).text,
    outcome: r.kind === 'recorded' ? 'recorded' : r.verdict.allow ? 'allow' : 'deny',
    reason: redactText(r.verdict.reason.slice(0, 1_000)).text,
    bundle: bundleSummary(r.held),
    transport: r.transportReason.slice(0, 300),
    arguments: args.value,
    dataClasses: args.classes,
  };
  if (r.sequence) after.sequence = { epoch: r.sequence.epoch, seq: r.sequence.seq };
  if (JSON.stringify(after).length > MAX_ENTRY_AFTER_BYTES) after.arguments = { truncated: true, classes: args.classes };
  return after;
}

/** One chained entry, in the evidence-log format. */
export function chainEntry(fields: { seq: number; prevHash: string; tenant: string; agentId: string; action: string; resource: string; status: number; after: Record<string, unknown>; ts: string; requestId?: string }): BundleEntry {
  const e: BundleEntry = {
    seq: fields.seq,
    ts: fields.ts,
    tenant_id: fields.tenant,
    actor: `agent:${fields.agentId.toLowerCase()}`,
    role: 'operator',
    action: fields.action,
    resource: fields.resource,
    request_id: fields.requestId ?? randomUUID(),
    status: fields.status,
    before_hash: NULL_HASH,
    after_hash: sha256(canonicalJsonV2(fields.after)),
    prev_hash: fields.prevHash,
    line_hash: '',
    hash_version: 2,
    after: fields.after,
  };
  e.line_hash = lineHashFor(e);
  return e;
}

/** Whether `entries` chain from `priorHash`, contiguous from `entries[0].seq`; the first bad seq otherwise. */
export function checkChain(entries: readonly BundleEntry[], priorHash: string): { ok: true } | { ok: false; seq: number; reason: string } {
  let prev = priorHash;
  let expected = entries[0]?.seq ?? 1;
  for (const e of entries) {
    if (e.seq !== expected) return { ok: false, seq: expected, reason: `sequence gap: expected ${expected}, found ${e.seq}` };
    if (e.prev_hash !== prev) return { ok: false, seq: e.seq, reason: 'prev_hash is not the previous line_hash' };
    if (lineHashFor(e) !== e.line_hash) return { ok: false, seq: e.seq, reason: 'line_hash does not match the entry' };
    prev = e.line_hash;
    expected += 1;
  }
  return { ok: true };
}

/** The upload body for `entries` (contiguous, chained from `priorHash`), anchored and signed with the agent key. */
export function buildUpload(opts: { logId: string; tenant: string; entries: readonly BundleEntry[]; priorHash: string; privateKeyPem: string; nowIso: string }): { body: string; bundle: EvidenceBundle } {
  const entries = [...opts.entries];
  const fromSeq = entries[0]!.seq;
  const toSeq = entries[entries.length - 1]!.seq;
  const headHash = entries[entries.length - 1]!.line_hash;
  const root = merkleRoot(entries.map((e) => e.line_hash));
  const key = anchorSigningKeyFromPem(opts.privateKeyPem, agentKeyFingerprintFromPrivateKey(opts.privateKeyPem) ?? 'agent');
  const statement = { tenantId: opts.tenant, fromSeq, toSeq, headHash, merkleRoot: root };
  const bundle: EvidenceBundle = {
    version: 1,
    kind: 'audit-chain-bundle',
    tenantId: opts.tenant,
    tenantSlug: opts.tenant,
    generatedAt: opts.nowIso,
    range: { fromSeq, toSeq },
    priorHash: opts.priorHash,
    entries,
    anchors: [{ fromSeq, toSeq, leafCount: entries.length, headHash, merkleRoot: root, method: 'self', receipt: selfAttest(key, statement, opts.nowIso), anchoredAt: opts.nowIso }],
  };
  return { body: JSON.stringify({ logId: opts.logId, bundle }), bundle };
}

// ---------------------------------------------------------------------------
// The files
// ---------------------------------------------------------------------------

interface LogState {
  logId: string | null;
  /** The highest sequence of `logId` the server acknowledged, and its line hash. */
  uploadedSeq: number;
  uploadedHash: string;
  /** The head of a rotated log, when the current file is empty. */
  rotatedSeq: number;
  rotatedHash: string;
  /** Wall ms before which no upload is tried. */
  retryAfter: number;
}

const EMPTY_STATE: LogState = { logId: null, uploadedSeq: 0, uploadedHash: ZERO_HASH, rotatedSeq: 0, rotatedHash: ZERO_HASH, retryAfter: 0 };

export type AppendResult = { ok: true; entry: BundleEntry; logId: string } | { ok: false; reason: string };
export type UploadOutcome =
  | { status: 'nothing' }
  | { status: 'later'; until: number }
  | { status: 'uploaded'; fromSeq: number; toSeq: number; accepted: number; duplicates: number; more: boolean }
  | { status: 'failed'; reason: string }
  | { status: 'reset'; reason: string };

export interface OfflineLog {
  /** Record one offline decision. Never throws. */
  append(record: OfflineDecisionRecord): Promise<AppendResult>;
  /** Upload the next batch of entries the server has not acknowledged. Never throws. */
  uploadPending(opts: { upload: (body: string) => Promise<OfflineLogUploadResult>; privateKeyPem: string }): Promise<UploadOutcome>;
  /** Every entry of the current file (tests and `governagents doctor`); null when it cannot be read. */
  entries(): BundleEntry[] | null;
}

export interface OfflineLogOptions {
  /** `~/.swayantra/logs/hook.ndjson`. */
  file: string;
  tenant: string;
  agentId: string;
  /** The account's uid: files owned by anyone else are not used. */
  uid?: number;
  /** Wall-clock Unix ms. */
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  /** Windows: the platform's state-file primitives, used instead of the POSIX ones. */
  files?: PrivateFiles;
}

function regularOwnFile(file: string, uid: number | undefined): { ok: true; size: number } | { ok: false; missing: boolean; reason: string } {
  try {
    const s = lstatSync(file);
    if (s.isSymbolicLink() || !s.isFile()) return { ok: false, missing: false, reason: `${file} is not a regular file` };
    if (uid !== undefined && s.uid !== uid) return { ok: false, missing: false, reason: `${file} is owned by another account` };
    if (writableByOthers(s.mode)) return { ok: false, missing: false, reason: `${file} is writable by group or others` };
    return { ok: true, size: s.size };
  } catch (err) {
    return { ok: false, missing: errCode(err) === 'ENOENT', reason: `${file} cannot be read` };
  }
}

/** Read a small text file that must be our own regular file, without following a symlink; null when absent or refused. */
function readOwnText(file: string, uid: number | undefined, maxBytes: number, fromEnd = false): string | null {
  let fd: number | null = null;
  try {
    fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW);
    const s = fstatSync(fd);
    if (!s.isFile() || (uid !== undefined && s.uid !== uid) || writableByOthers(s.mode)) return null;
    const length = Math.min(s.size, maxBytes);
    const buf = Buffer.alloc(length);
    let read = 0;
    const start = fromEnd ? s.size - length : 0;
    while (read < length) {
      const n = readSync(fd, buf, read, length - read, start + read);
      if (n <= 0) break;
      read += n;
    }
    return buf.subarray(0, read).toString('utf8');
  } catch {
    return null;
  } finally {
    if (fd !== null) { try { closeSync(fd); } catch { /* closed */ } }
  }
}

/** Write `text` atomically with mode 0600 (temporary file, fsync, rename). */
function writeAtomically(file: string, text: string): boolean {
  const tmp = path.join(path.dirname(file), `.${path.basename(file)}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`);
  let fd: number | null = null;
  try {
    fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    writeSync(fd, text);
    fsyncSync(fd);
    closeSync(fd);
    fd = null;
    renameSync(tmp, file);
    return true;
  } catch {
    if (fd !== null) { try { closeSync(fd); } catch { /* closed */ } }
    try { unlinkSync(tmp); } catch { /* nothing to remove */ }
    return false;
  }
}

/** Append one line with O_APPEND and O_NOFOLLOW, mode 0600 for a new file, then fsync. */
function appendLine(file: string, line: string, uid: number | undefined): boolean {
  let fd: number | null = null;
  try {
    fd = openSync(file, constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | constants.O_NOFOLLOW, 0o600);
    const s = fstatSync(fd);
    if (!s.isFile() || (uid !== undefined && s.uid !== uid) || writableByOthers(s.mode)) return false;
    const buf = Buffer.from(line, 'utf8');
    let written = 0;
    while (written < buf.length) written += writeSync(fd, buf, written, buf.length - written);
    fsyncSync(fd);
    return true;
  } catch {
    return false;
  } finally {
    if (fd !== null) { try { closeSync(fd); } catch { /* closed */ } }
  }
}

function parseEntry(line: string): BundleEntry | null {
  try {
    const e = JSON.parse(line) as BundleEntry;
    return isObject(e) && typeof e.seq === 'number' && typeof e.line_hash === 'string' ? e : null;
  } catch {
    return null;
  }
}

/** The file-backed offline log. */
export function fileOfflineLog(opts: OfflineLogOptions): OfflineLog {
  const file = opts.file;
  const dir = (opts.files?.path ?? path).dirname(file);
  const stateFile = `${file}.state`;
  const lockFile = `${file}.lock`;
  const now = opts.now ?? (() => Date.now());
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const files = opts.files;
  // The file primitives: the POSIX ones above, or the platform's on Windows.
  const ownFile = (f: string) => (files ? files.checkFile(f) : regularOwnFile(f, opts.uid));
  const ownText = (f: string, maxBytes: number, fromEnd = false) => {
    if (!files) return readOwnText(f, opts.uid, maxBytes, fromEnd);
    return files.readText(f, { maxBytes, fromEnd });
  };
  const replaceFile = (f: string, text: string) => (files ? files.atomicReplace(f, text) : writeAtomically(f, text));
  const addLine = (f: string, line: string) => (files ? files.appendLine(f, line) : appendLine(f, line, opts.uid));

  /** The `logs` directory, mode 0700: created if missing; refused when it is a symlink, someone else's, or writable by others. */
  function ensureDir(): string | null {
    if (files) return files.ensureDir(dir);
    try {
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      const s = lstatSync(dir);
      if (s.isSymbolicLink() || !s.isDirectory()) return `${dir} is not a directory`;
      if (opts.uid !== undefined && s.uid !== opts.uid) return `${dir} is owned by another account`;
      if (writableByOthers(s.mode)) return `${dir} is writable by group or others`;
      return null;
    } catch {
      return `${dir} cannot be created`;
    }
  }

  async function withLock<T>(fn: () => T | Promise<T>): Promise<{ ok: true; value: T } | { ok: false; reason: string }> {
    const dirProblem = ensureDir();
    if (dirProblem) return { ok: false, reason: dirProblem };
    if (files) {
      // Windows: a kernel lock held for the synchronous body (every caller's body is synchronous).
      let value: T | Promise<T> | undefined;
      const held = files.withLock(file, () => { value = fn(); return true; }, LOCK_WAIT_MS);
      if (held === null) return { ok: false, reason: 'the offline log is locked by another hook' };
      return { ok: true, value: await (value as T | Promise<T>) };
    }
    const until = now() + LOCK_WAIT_MS;
    for (;;) {
      try {
        const fd = openSync(lockFile, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
        try { writeSync(fd, `${process.pid}\n`); } finally { closeSync(fd); }
        break;
      } catch (err) {
        if (errCode(err) !== 'EEXIST') return { ok: false, reason: 'the offline log lock cannot be created' };
        try {
          if (Date.now() - lstatSync(lockFile).mtimeMs > LOCK_STALE_MS) { unlinkSync(lockFile); continue; }
        } catch { continue; }
        if (now() >= until) return { ok: false, reason: 'the offline log is locked by another hook' };
        await sleep(5 + Math.floor(Math.random() * 10));
      }
    }
    try {
      return { ok: true, value: await fn() };
    } finally {
      try { unlinkSync(lockFile); } catch { /* already gone */ }
    }
  }

  function readState(): LogState {
    const text = ownText(stateFile, 4096);
    if (!text) return { ...EMPTY_STATE };
    try {
      const j = JSON.parse(text) as Record<string, unknown>;
      const num = (v: unknown) => (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : 0);
      const hash = (v: unknown) => (typeof v === 'string' && /^[0-9a-f]{64}$/.test(v) ? v : ZERO_HASH);
      return { logId: typeof j.logId === 'string' && LOG_ID_RE.test(j.logId) ? j.logId : null, uploadedSeq: num(j.uploadedSeq), uploadedHash: hash(j.uploadedHash), rotatedSeq: num(j.rotatedSeq), rotatedHash: hash(j.rotatedHash), retryAfter: num(j.retryAfter) };
    } catch {
      return { ...EMPTY_STATE };
    }
  }

  const writeState = (s: LogState) => replaceFile(stateFile, `${JSON.stringify({ v: 1, ...s })}\n`);

  type Tail = { kind: 'empty' } | { kind: 'ok'; entry: BundleEntry; size: number } | { kind: 'broken'; reason: string } | { kind: 'refused'; reason: string };

  /** The log's last entry, checked; `broken` for a torn or edited last line. */
  function readTail(): Tail {
    const f = ownFile(file);
    if (!f.ok) return f.missing ? { kind: 'empty' } : { kind: 'refused', reason: f.reason };
    if (f.size === 0) return { kind: 'empty' };
    const text = ownText(file, TAIL_BYTES, true);
    if (text === null) return { kind: 'refused', reason: `${file} cannot be read` };
    if (!text.endsWith('\n')) return { kind: 'broken', reason: 'the last line is incomplete' };
    const lines = text.split('\n').filter((l) => l.trim() !== '');
    const e = parseEntry(lines[lines.length - 1] ?? '');
    if (!e || lineHashFor(e) !== e.line_hash) return { kind: 'broken', reason: 'the last entry does not verify' };
    return { kind: 'ok', entry: e, size: f.size };
  }

  function readAll(): { ok: true; entries: BundleEntry[]; size: number } | { ok: false; broken: boolean; reason: string } {
    const f = ownFile(file);
    if (!f.ok) return f.missing ? { ok: true, entries: [], size: 0 } : { ok: false, broken: false, reason: f.reason };
    const text = ownText(file, MAX_OFFLINE_LOG_BYTES + TAIL_BYTES);
    if (text === null) return { ok: false, broken: false, reason: `${file} cannot be read` };
    if (text !== '' && !text.endsWith('\n')) return { ok: false, broken: true, reason: 'the last line is incomplete' };
    const entries: BundleEntry[] = [];
    for (const line of text.split('\n')) {
      if (line.trim() === '') continue;
      const e = parseEntry(line);
      if (!e) return { ok: false, broken: true, reason: 'a line is not an entry' };
      entries.push(e);
    }
    return { ok: true, entries, size: f.size };
  }

  /**
   * Move the current log aside and start a new one whose first entry is a
   * `log.reset` naming the old log and why. Runs under the lock.
   */
  function resetLog(oldLogId: string | null, why: string, label: 'broken' | 'refused'): { ok: true; state: LogState; head: BundleEntry } | { ok: false; reason: string } {
    const aside = `${file}.${label}-${now()}`;
    try { renameSync(file, aside); } catch (err) { if (errCode(err) !== 'ENOENT') return { ok: false, reason: 'the broken offline log cannot be moved aside' }; }
    const logId = newLogId();
    const reset = chainEntry({ seq: 1, prevHash: ZERO_HASH, tenant: opts.tenant, agentId: opts.agentId, action: 'log.reset', resource: 'offline-log', status: 200, ts: new Date(now()).toISOString(), after: { log: logId, previousLog: oldLogId, reason: why.slice(0, 300), movedTo: path.basename(aside) } });
    if (!addLine(file, `${JSON.stringify(reset)}\n`)) return { ok: false, reason: 'the offline log cannot be written' };
    const state: LogState = { ...EMPTY_STATE, logId };
    writeState(state);
    return { ok: true, state, head: reset };
  }

  return {
    async append(record) {
      try {
        const r = await withLock((): AppendResult => {
          let state = readState();
          const tail = readTail();
          if (tail.kind === 'refused') return { ok: false, reason: tail.reason };
          let head: { seq: number; hash: string; size: number };
          let logId: string;
          if (tail.kind === 'broken') {
            const fresh = resetLog(state.logId, tail.reason, 'broken');
            if (!fresh.ok) return fresh;
            state = fresh.state;
            logId = fresh.state.logId!;
            head = { seq: fresh.head.seq, hash: fresh.head.line_hash, size: 0 };
          } else if (tail.kind === 'ok') {
            const fileLog = isObject(tail.entry.after) && typeof tail.entry.after.log === 'string' && LOG_ID_RE.test(tail.entry.after.log) ? tail.entry.after.log : null;
            if (!fileLog) {
              const fresh = resetLog(state.logId, 'the last entry names no log', 'broken');
              if (!fresh.ok) return fresh;
              state = fresh.state;
              logId = fresh.state.logId!;
              head = { seq: fresh.head.seq, hash: fresh.head.line_hash, size: 0 };
            } else {
              logId = fileLog;
              head = { seq: tail.entry.seq, hash: tail.entry.line_hash, size: tail.size };
              if (state.logId !== logId) { state = { ...EMPTY_STATE, logId }; writeState(state); }
            }
          } else {
            // An empty or missing file: a rotated log continues from its head, else a new log starts.
            if (state.logId && state.rotatedSeq > 0) { logId = state.logId; head = { seq: state.rotatedSeq, hash: state.rotatedHash, size: 0 }; }
            else { logId = newLogId(); state = { ...EMPTY_STATE, logId }; writeState(state); head = { seq: 0, hash: ZERO_HASH, size: 0 }; }
          }
          if (head.size >= MAX_OFFLINE_LOG_BYTES) return { ok: false, reason: `the offline log is full (${MAX_OFFLINE_LOG_BYTES} bytes not yet uploaded)` };
          const after = decisionAfter(logId, record);
          const entry = chainEntry({
            seq: head.seq + 1,
            prevHash: head.hash,
            tenant: opts.tenant,
            agentId: opts.agentId,
            action: record.kind === 'recorded' ? OFFLINE_EVENT_RECORDED_ACTION : record.verdict.allow ? 'decision.allowed' : 'decision.denied',
            resource: codingAgentResourceId(record.event.family),
            status: record.kind === 'recorded' || record.verdict.allow ? 200 : 403,
            ts: new Date(now()).toISOString(),
            after,
          });
          if (!addLine(file, `${JSON.stringify(entry)}\n`)) return { ok: false, reason: 'the offline log cannot be written' };
          return { ok: true, entry, logId };
        });
        return r.ok ? r.value : { ok: false, reason: r.reason };
      } catch {
        return { ok: false, reason: 'the offline log cannot be written' };
      }
    },

    async uploadPending({ upload, privateKeyPem }) {
      try {
        // The common case, a hook that was never offline (or whose log was rotated away): no lock, no write.
        const present = ownFile(file);
        if (!present.ok && present.missing) return { status: 'nothing' };
        const prepared = await withLock((): { kind: 'outcome'; outcome: UploadOutcome } | { kind: 'send'; logId: string; batch: BundleEntry[]; priorHash: string; more: boolean } => {
          let state = readState();
          if (state.retryAfter > now()) return { kind: 'outcome', outcome: { status: 'later', until: state.retryAfter } };
          const all = readAll();
          if (!all.ok) {
            if (!all.broken) return { kind: 'outcome', outcome: { status: 'failed', reason: all.reason } };
            const fresh = resetLog(state.logId, all.reason, 'broken');
            return { kind: 'outcome', outcome: fresh.ok ? { status: 'reset', reason: all.reason } : { status: 'failed', reason: fresh.reason } };
          }
          const entries = all.entries;
          if (entries.length === 0) return { kind: 'outcome', outcome: { status: 'nothing' } };
          const logId = isObject(entries[0]!.after) && typeof entries[0]!.after.log === 'string' ? entries[0]!.after.log : null;
          if (!logId || !LOG_ID_RE.test(logId) || entries.some((e) => !isObject(e.after) || e.after.log !== logId)) {
            const fresh = resetLog(state.logId, 'the entries name more than one log', 'broken');
            return { kind: 'outcome', outcome: fresh.ok ? { status: 'reset', reason: 'the entries name more than one log' } : { status: 'failed', reason: fresh.reason } };
          }
          // The file is what is uploaded: a state that names no log or another one (lost, or left by a reset) restarts its cursor for this log.
          if (state.logId !== logId) { state = { ...EMPTY_STATE, logId }; writeState(state); }
          const fileStartsAt = entries[0]!.seq;
          // A rotated file starts after the head its state recorded; when the state does not know it, the
          // server checks the link against the entry it imported before (offline-log-fork).
          const knownPrior = fileStartsAt === 1 ? ZERO_HASH : state.rotatedSeq === fileStartsAt - 1 ? state.rotatedHash : state.uploadedSeq === fileStartsAt - 1 ? state.uploadedHash : null;
          const chain = checkChain(entries, knownPrior ?? entries[0]!.prev_hash);
          const behind = state.uploadedSeq > entries[entries.length - 1]!.seq;
          if (!chain.ok || behind) {
            const why = chain.ok ? 'the log is behind its upload cursor' : `entry ${chain.seq}: ${chain.reason}`;
            const fresh = resetLog(state.logId, why, 'broken');
            return { kind: 'outcome', outcome: fresh.ok ? { status: 'reset', reason: why } : { status: 'failed', reason: fresh.reason } };
          }
          const pending = entries.filter((e) => e.seq > state.uploadedSeq);
          if (pending.length === 0) return { kind: 'outcome', outcome: { status: 'nothing' } };
          const batch = pending.slice(0, UPLOAD_BATCH_ENTRIES);
          return { kind: 'send', logId, batch, priorHash: batch[0]!.prev_hash, more: pending.length > batch.length };
        });
        if (!prepared.ok) return { status: 'failed', reason: prepared.reason };
        const p = prepared.value;
        if (p.kind === 'outcome') return p.outcome;
        const { body } = buildUpload({ logId: p.logId, tenant: opts.tenant, entries: p.batch, priorHash: p.priorHash, privateKeyPem, nowIso: new Date(now()).toISOString() });
        // No lock is held across the network: a parallel append only adds entries after this batch.
        const sent = await upload(body);
        const head = p.batch[p.batch.length - 1]!;
        const after = await withLock((): UploadOutcome => {
          const state = readState();
          if (sent.ok && sent.ack.logId === p.logId && sent.ack.toSeq === head.seq) {
            const next: LogState = state.logId === p.logId && state.uploadedSeq < head.seq ? { ...state, uploadedSeq: head.seq, uploadedHash: head.line_hash, retryAfter: 0 } : { ...state, retryAfter: 0 };
            // A fully uploaded log past the rotation size starts a new file; the chain continues from its head.
            const tail = readTail();
            if (!p.more && tail.kind === 'ok' && tail.entry.seq === next.uploadedSeq && tail.size > ROTATE_OFFLINE_LOG_BYTES) {
              try { renameSync(file, `${file}.1`); next.rotatedSeq = tail.entry.seq; next.rotatedHash = tail.entry.line_hash; } catch { /* keep the file */ }
            }
            writeState(next);
            return { status: 'uploaded', fromSeq: sent.ack.fromSeq, toSeq: sent.ack.toSeq, accepted: sent.ack.accepted, duplicates: sent.ack.duplicates, more: p.more };
          }
          if (!sent.ok && sent.failure.class === 'http' && (sent.failure.status === 409 || sent.failure.status === 422)) {
            // The server will never take this log as it is: keep it aside, start a new one.
            const fresh = resetLog(state.logId, sent.failure.reason, 'refused');
            return fresh.ok ? { status: 'reset', reason: sent.failure.reason } : { status: 'failed', reason: fresh.reason };
          }
          writeState({ ...state, retryAfter: now() + UPLOAD_RETRY_AFTER_MS });
          return { status: 'failed', reason: sent.ok ? 'the acknowledgement does not match the upload' : sent.failure.reason };
        });
        return after.ok ? after.value : { status: 'failed', reason: after.reason };
      } catch {
        return { status: 'failed', reason: 'the offline log upload failed' };
      }
    },

    entries() {
      const all = readAll();
      return all.ok ? all.entries : null;
    },
  };
}

/** `~/.swayantra/logs/hook.ndjson` under the account's state directory. */
export function offlineLogPath(stateDir: string): string {
  return path.join(stateDir, OFFLINE_LOG_DIR_NAME, OFFLINE_LOG_FILE_NAME);
}

/**
 * The verdict the hook prints after recording it: an offline allow that could
 * not be recorded is a deny (an offline allow is never unrecorded); a deny is
 * printed whether or not it was recorded.
 */
/** Record a post event (the tool already ran) offline as `event.recorded`. Never throws; the answer does not depend on it. */
export async function recordOfflineEvent(log: OfflineLog | null, record: Omit<OfflineDecisionRecord, 'verdict' | 'kind'>): Promise<AppendResult> {
  if (!log) return { ok: false, reason: 'this hook keeps no offline log here' };
  return log.append({ ...record, verdict: { allow: true, reason: OFFLINE_RECORDED_REASON }, kind: 'recorded' });
}

export async function recordOfflineDecision(log: OfflineLog | null, record: OfflineDecisionRecord): Promise<OfflineVerdict> {
  if (!log) return record.verdict.allow ? { allow: false, reason: 'this hook keeps no offline log here, and an offline allow must be recorded' } : record.verdict;
  const r = await log.append(record);
  if (r.ok || !record.verdict.allow) return record.verdict;
  return { allow: false, reason: `the offline log cannot record it (${r.reason}), and an offline allow must be recorded` };
}
