export const MAX_DAEMON_SCAN_BYTES = 1024 * 1024;
export const MAX_DAEMON_BYTES = 6 * MAX_DAEMON_SCAN_BYTES + 64 * 1024;
export const NO_LEASE = 'no Govern Agents lease for this command; run it through your coding agent so it can be checked, or ask an admin';

export type LeaseSource = string | { git: { host: string; repo: string } };

export function isLeaseSource(value: unknown): value is LeaseSource {
  if (typeof value === 'string') return value.length > 0 && value.length <= 128;
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).join() !== 'git') return false;
  const git = (value as { git: unknown }).git;
  return !!git && typeof git === 'object' && !Array.isArray(git) && Object.keys(git).sort().join() === 'host,repo'
    && 'host' in git && git.host === 'github.com' && 'repo' in git && typeof git.repo === 'string'
    && /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(git.repo) && git.repo.length <= 256 && !git.repo.split('/').some((s) => s === '.' || s === '..');
}

export type DaemonRequest =
  | { op: 'record-session'; sessionId: string; runtimePid: number; runtime: string }
  | { op: 'fetch'; source: LeaseSource; argv: string[]; nonce?: string }
  | { op: 'scan'; output: string };

export class DaemonError extends Error {
  constructor(readonly code: string, message: string = code) { super(message); }
}

export interface DaemonCredential {
  leaseId: string;
  provider: string;
  secret: string;
  expiresAt: string | null;
  scope: Record<string, unknown>;
  delivery?: 'returned' | 'proxied';
}

export type DaemonReply =
  | { ok: true; version: string; credential?: DaemonCredential; leakedLeaseIds?: string[] }
  | { ok: false; code: string; message: string };

export function parseDaemonRequest(value: unknown): DaemonRequest {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new DaemonError('invalid-request');
  const v = value as Record<string, unknown>;
  if (v.op === 'scan' && Object.keys(v).every((k) => ['op', 'output'].includes(k))
    && typeof v.output === 'string' && Buffer.byteLength(v.output) <= MAX_DAEMON_SCAN_BYTES) return { op: 'scan', output: v.output };
  if (v.op === 'record-session' && Object.keys(v).every((k) => ['op', 'sessionId', 'runtimePid', 'runtime'].includes(k))
    && typeof v.sessionId === 'string' && v.sessionId.length > 0 && v.sessionId.length <= 256
    && Number.isSafeInteger(v.runtimePid) && Number(v.runtimePid) > 1
    && typeof v.runtime === 'string' && ['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode', 'copilot-cloud-agent'].includes(v.runtime)) {
    return { op: 'record-session', sessionId: v.sessionId, runtimePid: Number(v.runtimePid), runtime: v.runtime };
  }
  if (v.op === 'fetch' && Object.keys(v).every((k) => ['op', 'source', 'argv', 'nonce'].includes(k))
    && isLeaseSource(v.source)
    && Array.isArray(v.argv) && v.argv.length > 0 && v.argv.length <= 1024 && v.argv.every((a) => typeof a === 'string' && a.length <= 8192)
    && (v.nonce === undefined || (typeof v.nonce === 'string' && v.nonce.length <= 256))) {
    return { op: 'fetch', source: v.source, argv: v.argv, ...(typeof v.nonce === 'string' ? { nonce: v.nonce } : {}) };
  }
  throw new DaemonError('invalid-request', 'only record-session, lease-bound fetch and local scan are supported; no signing operation exists');
}
