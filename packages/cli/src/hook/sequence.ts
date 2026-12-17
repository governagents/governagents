/**
 * The hook's record numbers.
 *
 * Every record the hook sends for its agent (a governed event to `/hooks/{runtime}`, or the same event written to the
 * offline log when the control plane cannot be reached) carries the next number of the agent's stream:
 * `swayantra_seq`, with the stream's epoch `swayantra_seq_epoch`, inside the signed body. The server turns numbers
 * that never arrive into gaps ("unseen agent activity"): a record lost in transit, an offline log removed before its
 * upload, a hook stopped before it sent. A transport retry and the approved re-POST of the same invocation reuse the
 * invocation's number, so they are never counted twice.
 *
 * The store is `~/.swayantra/sequence.json` (`sequence.<runtime>.json` for a runtime's own agent), mode 0600 in the
 * 0700 state directory, read and written under the same exclusive lock file as the attempt store (`./attempts.ts`):
 * `{ v: 1, agentId, epoch, next }`. A missing or unreadable file, or one for another agent, starts a new epoch at 1;
 * the server records that as "the numbering started again", never as an error.
 *
 * Fail-safe: a store that cannot be locked or written gives no number, and the record goes without one (the server
 * then says "not reported" for it, as for an older hook). Nothing here can change a decision.
 *
 * Windows: the same store through the platform's `PrivateFiles` (`files`).
 *
 * Import rule: node built-ins only (`scripts/lint-hook-imports.mjs`), and the platform layer's types.
 */
import { randomUUID } from 'node:crypto';
import * as path from 'node:path';
import type { PrivateFiles } from '../platform/host';
import { readOwnFile, withLock, writeAtomically } from './attempts';

export const SEQUENCE_FILE_NAME = 'sequence.json';
/** How long a number waits for the lock before the record goes without one. */
export const SEQUENCE_LOCK_WAIT_MS = 150;
const MAX_FILE_BYTES = 4 * 1024;
const EPOCH_RE = /^sq_[0-9a-f]{32}$/;

/** One record's number: the stream's epoch and the record's place in it. */
export interface HookSequence { epoch: string; seq: number }

export interface SequenceStore {
  /** The next number for this agent's stream, stored before it is returned; null when it cannot be stored. */
  take(): HookSequence | null;
}

/** A fresh epoch: `sq_` and 32 hex characters (the server reads `^[A-Za-z0-9_-]{8,128}$`). */
export function newSequenceEpoch(): string {
  return `sq_${randomUUID().replace(/-/g, '')}`;
}

interface SequenceFile { v: 1; agentId: string; epoch: string; next: number }

/** The stored state, or null when it is missing, unreadable or for another agent (a new epoch then starts). Pure. */
export function parseSequenceFile(text: string | null, agentId: string): SequenceFile | null {
  if (!text) return null;
  try {
    const v = JSON.parse(text) as Partial<SequenceFile>;
    if (v.v !== 1 || v.agentId !== agentId || typeof v.epoch !== 'string' || !EPOCH_RE.test(v.epoch)) return null;
    if (typeof v.next !== 'number' || !Number.isSafeInteger(v.next) || v.next < 1) return null;
    return { v: 1, agentId, epoch: v.epoch, next: v.next };
  } catch {
    return null;
  }
}

/** The number to hand out and the state to store after it. Pure. */
export function nextSequence(current: SequenceFile | null, agentId: string, epoch: () => string = newSequenceEpoch): { taken: HookSequence; store: SequenceFile } {
  const base = current ?? { v: 1 as const, agentId, epoch: epoch(), next: 1 };
  return { taken: { epoch: base.epoch, seq: base.next }, store: { ...base, next: base.next + 1 } };
}

export interface FileSequenceStoreOptions {
  /** The owner the file must have (the hook's OS account). */
  uid?: number;
  /** Windows: the platform's state-file primitives, used instead of the POSIX ones. */
  files?: PrivateFiles;
  /** `sequence.json` by default; a runtime's own agent keeps its own. */
  fileName?: string;
}

/** The store at `<stateDir>/sequence.json` for `agentId`. */
export function fileSequenceStore(stateDir: string, agentId: string, opts: FileSequenceStoreOptions = {}): SequenceStore {
  const files = opts.files;
  const file = (files?.path ?? path).join(stateDir, opts.fileName ?? SEQUENCE_FILE_NAME);
  const read = (): string | null => {
    if (!files) return readOwnFile(file, opts.uid, MAX_FILE_BYTES);
    const c = files.checkFile(file);
    return c.ok && c.size <= MAX_FILE_BYTES ? files.readText(file, { maxBytes: MAX_FILE_BYTES }) : null;
  };
  const save = (state: SequenceFile) => {
    const text = `${JSON.stringify(state)}\n`;
    return files ? files.atomicReplace(file, text) : writeAtomically(file, text);
  };
  return {
    take() {
      try {
        const run = () => {
          const { taken, store } = nextSequence(parseSequenceFile(read(), agentId), agentId);
          return save(store) ? taken : null;
        };
        return (files ? files.withLock(file, run, SEQUENCE_LOCK_WAIT_MS) : withLock(file, run, SEQUENCE_LOCK_WAIT_MS)) ?? null;
      } catch {
        return null;
      }
    },
  };
}
