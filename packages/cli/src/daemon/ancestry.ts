import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { DaemonError, NO_LEASE } from './protocol';

/**
 * A process as the ancestry walk sees it. `started` names its incarnation (compared as text). `created` is the creation time (`GetProcessTimes`, 100 ns units since 1601) and `exe` the image name from the
 * Toolhelp snapshot; with `created` on both, a parent created after its child is a reused pid and ends the walk.
 */
export interface ProcessIdentity { pid: number; parent: number; started: string; created?: bigint; exe?: string }
export type ProcessLookup = (pid: number) => ProcessIdentity | null;
/**
 * A process table read as one snapshot per walk (Windows' Toolhelp snapshot), so a walk and the sweep that
 * follows it see one consistent table instead of one snapshot per process.
 */
export interface ProcessTable { snapshot(): ProcessLookup }
export interface RecordedSession { sessionId: string; runtime: string; process: ProcessIdentity; uid?: number }

export const lookupProcess: ProcessLookup = (pid) => {
  if (!Number.isSafeInteger(pid) || pid < 1) return null;
  // Windows reads its process table through `./windows-process.ts` (a Toolhelp snapshot), never `ps`.
  if (process.platform === 'win32') throw new DaemonError('process-lookup-failed', 'the Windows process table is read through the Windows daemon layer');
  if (process.platform === 'linux') {
    try {
      const text = readFileSync(`/proc/${pid}/stat`, 'utf8');
      const fields = text.slice(text.lastIndexOf(')') + 2).split(' ');
      const parent = Number(fields[1]), started = fields[19];
      return Number.isSafeInteger(parent) && started ? { pid, parent, started } : null;
    } catch (e) {
      if (e && typeof e === 'object' && 'code' in e && (e.code === 'ENOENT' || e.code === 'ESRCH')) return null;
      throw new DaemonError('process-lookup-failed');
    }
  }
  const out = spawnSync('/bin/ps', ['-p', String(pid), '-o', 'ppid=', '-o', 'lstart='], { encoding: 'utf8', timeout: 1000, env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' } });
  if (out.error) throw new DaemonError('process-lookup-failed');
  if (out.status === 1 && !out.stdout.trim()) return null;
  const match = /^\s*(\d+)\s+(.+?)\s*$/.exec(out.stdout);
  if (out.status !== 0 || !match) throw new DaemonError('process-lookup-failed');
  return { pid, parent: Number(match[1]), started: match[2]! };
};

/**
 * Sessions by runtime process. The system daemon (`governagentsd --system`, a separate daemon user) serves
 * several accounts, so it passes the peer's kernel uid and a session is found only by the account that recorded it; the
 * user daemon serves one account and passes none (unchanged).
 */
export class SessionRegistry {
  private readonly sessions = new Map<string, RecordedSession>();
  constructor(private readonly lookup: ProcessLookup | ProcessTable = lookupProcess) {}

  private static key(pid: number, uid: number | undefined): string { return uid === undefined ? String(pid) : `${uid}:${pid}`; }

  /** The lookup for one operation: the function itself, or a fresh snapshot of the table. */
  private view(): ProcessLookup { return typeof this.lookup === 'function' ? this.lookup : this.lookup.snapshot(); }

  /**
   * The chain from `pid` up. A parent whose creation time is later than its child's means the child's
   * recorded parent pid now names another process (Windows does not re-parent an orphan), so the walk stops there and
   * nothing above it counts.
   */
  ancestors(pid: number, lookup: ProcessLookup = this.view()): ProcessIdentity[] {
    return [...this.walk(pid, lookup)];
  }

  /**
   * `ancestors`, one process at a time: each is looked up only when the caller asks for the next one, so a caller that
   * stops at the first match (the hook's `runtimeAncestor`) does not read the rest of the chain up to pid 1. On macOS
   * every lookup is a `ps` process, so the hook's walk was most of its start-up time there.
   */
  *walk(pid: number, lookup: ProcessLookup = this.view()): Generator<ProcessIdentity, void, undefined> {
    const seen = new Set<number>();
    let child: ProcessIdentity | null = null;
    while (pid > 1 && seen.size < 128 && !seen.has(pid)) {
      seen.add(pid);
      const proc = lookup(pid);
      if (!proc) return;
      if (child?.created !== undefined && proc.created !== undefined && proc.created > child.created) return;
      yield proc;
      child = proc;
      pid = proc.parent;
    }
  }

  record(peerPid: number, runtimePid: number, sessionId: string, runtime: string, uid?: number): void {
    const lookup = this.view();
    const proc = this.ancestors(peerPid, lookup).find((p) => p.pid === runtimePid);
    if (!proc) throw new DaemonError('runtime-not-ancestor');
    for (const [key, entry] of this.sessions) if (lookup(entry.process.pid)?.started !== entry.process.started) this.sessions.delete(key);
    const key = SessionRegistry.key(runtimePid, uid);
    if (this.sessions.size >= 1024 && !this.sessions.has(key)) throw new DaemonError('session-capacity');
    this.sessions.set(key, { process: proc, sessionId, runtime, ...(uid === undefined ? {} : { uid }) });
  }

  resolve(peerPid: number, uid?: number): RecordedSession {
    for (const proc of this.ancestors(peerPid, this.view())) {
      const key = SessionRegistry.key(proc.pid, uid);
      const entry = this.sessions.get(key);
      if (entry && entry.process.started === proc.started) return entry;
      if (entry) this.sessions.delete(key);
    }
    throw new DaemonError('no-lease', NO_LEASE);
  }
}
