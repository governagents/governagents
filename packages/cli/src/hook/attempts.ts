/**
 * The attempt store ("Recovery from a lost
 * reply").
 *
 * If the control plane consumes an approval but the allow reply never reaches
 * the hook (the connection drops after the server committed), a legitimate
 * retry must not need a second human tap, and the approval must still run at
 * most once. The hook keeps one attempt per approval in
 * `~/.swayantra/attempts.json` (mode 0600, in the 0700 state directory):
 *
 *   - It creates an `attempt_id` for an approval it waits on and stores it
 *     before it sends the approved re-POST, which carries it as
 *     `swayantra_attempt_id` inside the signed body. The server records the
 *     exact reply with that attempt when the re-POST consumes the approval.
 *   - Transport retries of that re-POST reuse it (same body, `./transport.ts`).
 *   - A model re-run of the same command (the runtime starts a new hook
 *     invocation, with a new `tool_use_id`) reuses it only when it never
 *     printed allow for it: the first POST then names the approval and the
 *     attempt, and the server replays the recorded reply if the approval was
 *     consumed by this attempt within 120 seconds, fewer than 3 times, and no
 *     post event was seen for the call.
 *   - When it prints allow, it marks the attempt used in the same file first,
 *     so a later run of the same command is a new attempt and is gated again.
 *     A used attempt remembers the tool use it printed allow for, so that call's
 *     post event names it and the server pairs the post with the consumed
 *     decision, which closes the replay window.
 *   - A final answer from the server other than that allow (a deny, a local
 *     ask, a wait on another approval) retires the attempt: its approval can no
 *     longer run this command. A transport failure, a reply that is not a
 *     decision or the hook's own deadline keeps it, because the server may have
 *     consumed the approval.
 *
 * "The same command" is `attemptKey`: the runtime, the session, the tool, the
 * raw input (without the model-written `description`), `timeout`,
 * `run_in_background` and `cwd`, scoped to the configured tenant and agent.
 * The server still compares the request hash and the execution-context digest;
 * a key that matches more than the server's hash only makes a replay refused.
 *
 * Concurrency: an invocation that takes an attempt claims it (its invocation
 * id, process id and the end of its own deadline), so two concurrent runs of
 * the same command never replay one consumption twice; a claim is stale once
 * its deadline passed or its process is gone. Every read-modify-write holds
 * `attempts.json.lock` (created exclusively, stale after a few seconds).
 *
 * Fail-safe: a store that cannot be read is empty; one that cannot be written
 * gives no attempt (the call then runs without lost-reply recovery, as before this feature), and an attempt that cannot be marked used is never printed as
 * allowed (`./main.ts`). Nothing here can make an allow.
 *
 * Windows: the same store through the platform's `PrivateFiles`
 * (`files`): a `LockFileEx` lock on `attempts.json.lock`, which the OS
 * releases when a hook dies, and a write through a temporary file created
 * with the protected user-and-SYSTEM DACL, then renamed over the old one.
 *
 * Import rule: node built-ins only (`scripts/lint-hook-imports.mjs`), and the
 * platform layer's types.
 */
import { createHash, randomUUID } from 'node:crypto';
import { chmodSync, closeSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeSync } from 'node:fs';
import * as path from 'node:path';
import type { PrivateFiles } from '../platform/host';

export const ATTEMPTS_FILE_NAME = 'attempts.json';
/** The store keeps at most this many attempts (the oldest go first). */
export const MAX_ATTEMPTS = 64;
/** An attempt is dropped this long after it was created, whatever its approval's expiry. */
export const ATTEMPT_TTL_MS = 24 * 60 * 60_000;
/** A used attempt is kept this long (its post event names it), then dropped. */
export const USED_RETENTION_MS = 60 * 60_000;
/** The server's replay window: an attempt whose approval expired more than this ago is dropped. */
export const REPLAY_WINDOW_MS = 120_000;
/** A lock file older than this is a crashed writer's and is removed. */
export const LOCK_STALE_MS = 5_000;
/** How long one operation waits for the lock before it gives up (fail-safe). */
export const LOCK_WAIT_MS = 250;
const MAX_FILE_BYTES = 256 * 1024;
const ATTEMPT_ID_RE = /^att_[0-9a-f]{32}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export interface HookAttempt {
  /** `att_` and 32 hex characters (the server reads `^[A-Za-z0-9_-]{8,128}$`). */
  id: string;
  /** `attemptKey` of the command. */
  key: string;
  /** The approval this attempt may consume (lower-case uuid). */
  approvalId: string;
  createdAt: number;
  /** The approval's expiry (wall-clock ms), when the server gave one. */
  expiresAt: number | null;
  /** When the hook printed allow for it; null while unused. */
  usedAt: number | null;
  /** The tool use the allow was printed for (its post event names this attempt). */
  usedFor: string | null;
  /** The invocation holding it, until `claimUntil` or until its process `claimPid` is gone. */
  claimedBy: string | null;
  claimPid: number | null;
  claimUntil: number | null;
}

/** Who holds an attempt while a hook invocation works with it. */
export interface AttemptClaim {
  by: string;
  pid: number;
  /** Wall-clock ms: the end of the invocation's own deadline. */
  until: number;
}

export interface AttemptStore {
  /**
   * An unused, unexpired attempt for `key` that nobody live holds, claimed for this invocation;
   * null when there is none or the store cannot be written. The first POST then names its approval.
   */
  reuse(key: string, claim: AttemptClaim, now: number): HookAttempt | null;
  /**
   * The attempt for (`key`, `approvalId`) this invocation will send with the approved re-POST: an
   * unused one nobody live holds (or this invocation holds), else a new one, stored and claimed before
   * it is returned. Null when it cannot be stored.
   */
  forApproval(key: string, approvalId: string, claim: AttemptClaim, now: number, expiresAt: number | null): HookAttempt | null;
  /** Marks the attempt used (for `usedFor`, the tool use the allow is printed for) before the allow is printed; false when that could not be written. */
  markUsed(id: string, now: number, usedFor: string | null): boolean;
  /** Releases this invocation's claim; `retire` drops the attempt. Never throws. */
  release(id: string, by: string, opts: { retire: boolean }, now: number): void;
  /** The used attempt that printed allow for `toolUseId`, for that call's post event. */
  usedFor(toolUseId: string, now: number): HookAttempt | null;
}

/** A fresh attempt id: `att_` and 32 hex characters. */
export function newAttemptId(): string {
  return `att_${randomUUID().replace(/-/g, '')}`;
}

const isObject = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);

/** Sorted keys all the way down, so the key never depends on the order a runtime wrote fields in. */
function canonical(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(canonical);
  if (isObject(v)) return Object.fromEntries(Object.keys(v).sort().map((k) => [k, canonical(v[k])]));
  return v === undefined ? null : v;
}

/** What `attemptKey` reads from the event (a `HookEventV2`). */
export interface AttemptKeyEvent {
  runtime: string;
  family: string;
  toolName: string;
  mcpServer?: string | null;
  mcpTool?: string | null;
  rawInput: unknown;
  args?: Record<string, unknown> | null;
  cwd: string;
  sessionId: string;
}

/**
 * The command an attempt belongs to: SHA-256 (hex) of the canonical JSON of the runtime, family,
 * tool, raw input (without `description` when it is an object), `timeout`, `run_in_background`,
 * `cwd` and session, scoped to the tenant and agent.
 */
export function attemptKey(event: AttemptKeyEvent, scope: { tenant: string; agentId: string }): string {
  const raw = isObject(event.rawInput) ? Object.fromEntries(Object.entries(event.rawInput).filter(([k]) => k !== 'description')) : event.rawInput ?? null;
  const tool = event.family === 'mcp' ? `${event.mcpServer ?? ''}/${event.mcpTool ?? event.toolName}` : event.toolName;
  const descriptor = {
    v: 'hak1',
    tenant: scope.tenant,
    agent: scope.agentId,
    runtime: event.runtime,
    family: event.family,
    tool,
    raw,
    timeout: event.args?.timeout ?? null,
    background: event.args?.run_in_background ?? null,
    cwd: event.cwd,
    session: event.sessionId,
  };
  return createHash('sha256').update(JSON.stringify(canonical(descriptor))).digest('hex');
}

function parseAttempt(v: unknown): HookAttempt | null {
  if (!isObject(v)) return null;
  const num = (x: unknown): x is number => typeof x === 'number' && Number.isSafeInteger(x) && x >= 0;
  const numOrNull = (x: unknown) => x === null || num(x);
  const strOrNull = (x: unknown) => x === null || (typeof x === 'string' && x.length <= 512);
  if (typeof v.id !== 'string' || !ATTEMPT_ID_RE.test(v.id)) return null;
  if (typeof v.key !== 'string' || !/^[0-9a-f]{64}$/.test(v.key)) return null;
  if (typeof v.approvalId !== 'string' || !UUID_RE.test(v.approvalId)) return null;
  if (!num(v.createdAt) || !numOrNull(v.expiresAt) || !numOrNull(v.usedAt) || !strOrNull(v.usedFor) || !strOrNull(v.claimedBy) || !numOrNull(v.claimPid) || !numOrNull(v.claimUntil)) return null;
  return {
    id: v.id,
    key: v.key,
    approvalId: v.approvalId,
    createdAt: v.createdAt,
    expiresAt: (v.expiresAt as number | null) ?? null,
    usedAt: (v.usedAt as number | null) ?? null,
    usedFor: (v.usedFor as string | null) ?? null,
    claimedBy: (v.claimedBy as string | null) ?? null,
    claimPid: (v.claimPid as number | null) ?? null,
    claimUntil: (v.claimUntil as number | null) ?? null,
  };
}

/** The attempts in a file's text; anything unreadable is no attempts (never an error). */
export function parseAttemptsFile(text: string | null): HookAttempt[] {
  if (!text) return [];
  try {
    const doc: unknown = JSON.parse(text);
    if (!isObject(doc) || doc.v !== 1 || !Array.isArray(doc.attempts)) return [];
    return doc.attempts.map(parseAttempt).filter((a): a is HookAttempt => a !== null);
  } catch {
    return [];
  }
}

/** Whether the process is still running (signal 0 checks without sending anything). */
function processAlive(pid: number): boolean {
  if (pid === process.pid) return true;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    // EPERM: it exists but belongs to someone else, so it is alive.
    return (err as { code?: unknown })?.code === 'EPERM';
  }
}

/** Held by a live invocation other than `by`. */
function heldByOther(a: HookAttempt, by: string, now: number, alive: (pid: number) => boolean): boolean {
  if (!a.claimedBy || a.claimedBy === by) return false;
  if (a.claimUntil === null || a.claimUntil <= now) return false;
  return a.claimPid === null || alive(a.claimPid);
}

/** The attempts still worth keeping at `now`, newest last, at most `MAX_ATTEMPTS`. */
export function pruneAttempts(attempts: readonly HookAttempt[], now: number): HookAttempt[] {
  const kept = attempts.filter((a) => {
    if (now - a.createdAt >= ATTEMPT_TTL_MS || a.createdAt > now + ATTEMPT_TTL_MS) return false;
    if (a.usedAt !== null) return now - a.usedAt < USED_RETENTION_MS;
    if (a.expiresAt !== null && now - a.expiresAt >= REPLAY_WINDOW_MS) return false;
    return true;
  });
  kept.sort((x, y) => x.createdAt - y.createdAt);
  return kept.slice(-MAX_ATTEMPTS);
}

function writableByOthers(mode: number): boolean {
  return (mode & 0o022) !== 0;
}

/** The file's text when it is a regular file of `uid`, not writable by others and not too large; null otherwise. Shared with `./sequence.ts`. */
export function readOwnFile(file: string, uid: number | undefined, maxBytes: number = MAX_FILE_BYTES): string | null {
  try {
    const s = lstatSync(file);
    if (!s.isFile() || s.size > maxBytes || writableByOthers(s.mode)) return null;
    if (uid !== undefined && s.uid !== uid) return null;
    return readFileSync(file, 'utf8');
  } catch {
    return null;
  }
}

/** Write `text` with mode 0600: a temporary file in the same directory, synced, then renamed over the old one. Shared with `./sequence.ts`. */
export function writeAtomically(file: string, text: string): boolean {
  const dir = path.dirname(file);
  const tmp = path.join(dir, `.${path.basename(file)}.${process.pid}.${Math.random().toString(36).slice(2)}.tmp`);
  let fd: number | null = null;
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    fd = openSync(tmp, 'wx', 0o600);
    writeSync(fd, text);
    fsyncSync(fd);
    closeSync(fd);
    fd = null;
    chmodSync(tmp, 0o600);
    renameSync(tmp, file);
    return true;
  } catch {
    if (fd !== null) { try { closeSync(fd); } catch { /* already closed */ } }
    try { unlinkSync(tmp); } catch { /* nothing to remove */ }
    return false;
  }
}

const SLEEP_CELL = typeof SharedArrayBuffer === 'function' ? new Int32Array(new SharedArrayBuffer(4)) : null;
function pause(ms: number): void {
  if (SLEEP_CELL) { try { Atomics.wait(SLEEP_CELL, 0, 0, ms); return; } catch { /* fall through */ } }
  const until = Date.now() + ms;
  while (Date.now() < until) { /* spin */ }
}

/** Run `fn` holding `<file>.lock`; null when the lock cannot be taken in `waitMs` (`LOCK_WAIT_MS`). Shared with `./sequence.ts`. */
export function withLock<T>(file: string, fn: () => T, waitMs: number = LOCK_WAIT_MS): T | null {
  const lock = `${file}.lock`;
  const started = Date.now();
  for (;;) {
    let fd: number | null = null;
    try {
      mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
      fd = openSync(lock, 'wx', 0o600);
    } catch (err) {
      if ((err as { code?: unknown })?.code !== 'EEXIST') return null;
      try {
        if (Date.now() - statSync(lock).mtimeMs > LOCK_STALE_MS) { unlinkSync(lock); continue; }
      } catch { continue; /* gone meanwhile: try again */ }
      if (Date.now() - started >= waitMs) return null;
      pause(5);
      continue;
    }
    try {
      try { writeSync(fd, `${process.pid}\n`); } catch { /* the pid is informational */ }
      return fn();
    } finally {
      try { closeSync(fd); } catch { /* already closed */ }
      try { unlinkSync(lock); } catch { /* removed as stale by another writer */ }
    }
  }
}

export interface FileAttemptStoreOptions {
  /** The owner the file must have (the hook's OS account). */
  uid?: number;
  /** Whether a claiming process is alive; `process.kill(pid, 0)` by default. Tests pass a fake. */
  alive?: (pid: number) => boolean;
  /** Windows: the platform's state-file primitives, used instead of the POSIX ones. */
  files?: PrivateFiles;
}

/** The store at `<stateDir>/attempts.json`. */
export function fileAttemptStore(stateDir: string, opts: FileAttemptStoreOptions = {}): AttemptStore {
  const files = opts.files;
  const file = (files?.path ?? path).join(stateDir, ATTEMPTS_FILE_NAME);
  const alive = opts.alive ?? processAlive;
  const read = (): string | null => {
    if (!files) return readOwnFile(file, opts.uid);
    const c = files.checkFile(file);
    return c.ok && c.size <= MAX_FILE_BYTES ? files.readText(file, { maxBytes: MAX_FILE_BYTES }) : null;
  };
  const load = (now: number) => pruneAttempts(parseAttemptsFile(read()), now);
  const save = (attempts: HookAttempt[]) => {
    const text = `${JSON.stringify({ v: 1, attempts })}\n`;
    return files ? files.atomicReplace(file, text) : writeAtomically(file, text);
  };
  const locked = <T>(fn: () => T): T | null => (files ? files.withLock(file, fn, LOCK_WAIT_MS) : withLock(file, fn));
  /** Read, change and write under the lock; the change returns the result and whether to write. */
  const update = <T>(now: number, change: (attempts: HookAttempt[]) => { result: T; write: boolean }, failed: T): T => {
    const out = locked(() => {
      const attempts = load(now);
      const { result, write } = change(attempts);
      if (write && !save(attempts)) return { ok: false as const };
      return { ok: true as const, result };
    });
    return out && out.ok ? out.result : failed;
  };
  const claimed = (a: HookAttempt, claim: AttemptClaim): HookAttempt => Object.assign(a, { claimedBy: claim.by, claimPid: claim.pid, claimUntil: Math.ceil(claim.until) });
  const usable = (a: HookAttempt, now: number) => a.usedAt === null && (a.expiresAt === null || a.expiresAt > now);
  return {
    reuse(key, claim, now) {
      // Writes replace the file atomically. A read with no candidate needs no
      // lock. Re-read under the lock before claiming any candidate we saw.
      if (!parseAttemptsFile(read()).some((a) => a.key === key && usable(a, now))) return null;
      return update<HookAttempt | null>(now, (attempts) => {
        const found = [...attempts].reverse().find((a) => a.key === key && usable(a, now) && !heldByOther(a, claim.by, now, alive));
        if (!found) return { result: null, write: false };
        return { result: { ...claimed(found, claim) }, write: true };
      }, null);
    },
    forApproval(key, approvalId, claim, now, expiresAt) {
      const id = approvalId.toLowerCase();
      if (!UUID_RE.test(id)) return null;
      return update<HookAttempt | null>(now, (attempts) => {
        const found = [...attempts].reverse().find((a) => a.key === key && a.approvalId === id && a.usedAt === null && !heldByOther(a, claim.by, now, alive));
        if (found) {
          if (expiresAt !== null) found.expiresAt = Math.floor(expiresAt);
          return { result: { ...claimed(found, claim) }, write: true };
        }
        const fresh: HookAttempt = { id: newAttemptId(), key, approvalId: id, createdAt: Math.floor(now), expiresAt: expiresAt === null ? null : Math.floor(expiresAt), usedAt: null, usedFor: null, claimedBy: claim.by, claimPid: claim.pid, claimUntil: Math.ceil(claim.until) };
        attempts.push(fresh);
        if (attempts.length > MAX_ATTEMPTS) attempts.splice(0, attempts.length - MAX_ATTEMPTS);
        return { result: { ...fresh }, write: true };
      }, null);
    },
    markUsed(id, now, usedFor) {
      return update(now, (attempts) => {
        const found = attempts.find((a) => a.id === id);
        if (!found) return { result: false, write: false };
        Object.assign(found, { usedAt: Math.floor(now), usedFor: usedFor && usedFor.length <= 512 ? usedFor : null, claimedBy: null, claimPid: null, claimUntil: null });
        return { result: true, write: true };
      }, false);
    },
    release(id, by, { retire }, now) {
      try {
        update(now, (attempts) => {
          const i = attempts.findIndex((a) => a.id === id);
          if (i < 0) return { result: undefined, write: false };
          const a = attempts[i]!;
          if (retire) attempts.splice(i, 1);
          else if (a.claimedBy === by) Object.assign(a, { claimedBy: null, claimPid: null, claimUntil: null });
          else return { result: undefined, write: false };
          return { result: undefined, write: true };
        }, undefined);
      } catch { /* a release never changes the answer */ }
    },
    usedFor(toolUseId, now) {
      if (!toolUseId) return null;
      const found = [...load(now)].reverse().find((a) => a.usedAt !== null && a.usedFor === toolUseId);
      return found ?? null;
    },
  };
}
