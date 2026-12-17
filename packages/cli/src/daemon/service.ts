import { createHash } from 'node:crypto';
import { canonicalLeaseArgv } from '@governagents/policy/commands';
import { SessionRegistry } from './ancestry';
import { CredentialCache, type LeaseStatus } from './cache';
import { type DaemonApi } from './control-plane';
import { DaemonError, type DaemonCredential, type DaemonReply, type DaemonRequest } from './protocol';

export class DaemonService {
  private readonly inflight = new Map<string, Promise<DaemonCredential>>();
  constructor(
    readonly api: DaemonApi,
    readonly version: string,
    readonly sessions = new SessionRegistry(),
    readonly cache = new CredentialCache(),
  ) {}

  /**
   * Whether the daemon holds no open lease and serves no fetch now; only then may a daemon whose image was
   * renamed aside by an update exit (`./windows-daemon.ts`).
   */
  idle(): boolean { return this.inflight.size === 0 && this.cache.size() === 0; }

  /**
   * One request from a peer. `peerUid` is the kernel's uid of the peer, which only the system daemon
   * passes: its sessions, cache entries and control-plane calls are then that account's own. The user daemon passes none.
   */
  async handle(request: DaemonRequest, peerPid: number, peerUid?: number): Promise<DaemonReply> {
    if (request.op === 'record-session') {
      this.sessions.record(peerPid, request.runtimePid, request.sessionId, request.runtime, peerUid);
      return { ok: true, version: this.version };
    }
    const session = this.sessions.resolve(peerPid, peerUid);
    const account = peerUid === undefined ? [] : [peerUid];
    const sessionKey = JSON.stringify([...account, session.runtime, session.sessionId]);
    if (request.op === 'scan') {
      return { ok: true, version: this.version, leakedLeaseIds: this.cache.scan(sessionKey, request.output) };
    }
    // The lease step hashes the same spelling (`leaseArgvOf`): `git` by its name alone, whichever path ran it.
    const argvHash = createHash('sha256').update(JSON.stringify(canonicalLeaseArgv(request.argv))).digest('hex');
    const binding = createHash('sha256').update(JSON.stringify([...account, session.runtime, session.sessionId, request.source, argvHash, request.nonce ?? null])).digest('hex');
    const check = async (id: string): Promise<LeaseStatus> => {
      const out = await this.api.request(session.runtime, 'GET', `/leases/${id}/status`, undefined, peerUid);
      if (typeof out.status !== 'string' || typeof out.killSwitch !== 'boolean' || typeof out.agentStatus !== 'string') throw new DaemonError('invalid-status');
      if (!request.nonce && typeof out.sessionOpen !== 'boolean') throw new DaemonError('invalid-status');
      return { status: out.status, killSwitch: out.killSwitch, agentStatus: out.agentStatus, refreshFallback: !request.nonce && out.sessionOpen === true };
    };
    // Serialise by binding: two concurrent helper calls cannot mint twice or bypass a status read.
    const prior = this.inflight.get(binding);
    if (prior) await prior;
    const run = (async () => {
      const cached = await this.cache.get(binding, check);
      if (cached) return cached;
      const out = await this.api.request(session.runtime, 'POST', '/leases/fetch', {
        ...(request.nonce ? { nonce: request.nonce } : { sessionId: session.sessionId }),
        source: request.source, argvHash,
      }, peerUid);
      if (out.kind !== 'issued') {
        throw new DaemonError(out.kind === 'entitlement' ? 'broker-not-included' : typeof out.error === 'string' ? out.error : 'credential-not-issued');
      }
      if (typeof out.leaseId !== 'string' || !/^[a-f0-9-]{36}$/i.test(out.leaseId) || typeof out.secret !== 'string' || typeof out.provider !== 'string'
        || (out.expiresAt !== null && typeof out.expiresAt !== 'string') || typeof out.leaseExpiresAt !== 'string'
        || !out.scope || typeof out.scope !== 'object' || Array.isArray(out.scope)) throw new DaemonError('invalid-credential');
      if (out.delivery !== undefined && out.delivery !== 'returned' && out.delivery !== 'proxied') throw new DaemonError('invalid-credential');
      const credential: DaemonCredential = { leaseId: out.leaseId, provider: out.provider, secret: out.secret, expiresAt: out.expiresAt, scope: out.scope as Record<string, unknown>,
        ...(out.delivery === 'proxied' ? { delivery: out.delivery } : {}) };
      const expires = Math.min(Date.parse(out.leaseExpiresAt), out.expiresAt === null ? Infinity : Date.parse(out.expiresAt));
      this.cache.put(binding, credential, expires, sessionKey);
      return credential;
    })();
    this.inflight.set(binding, run);
    try { return { ok: true, version: this.version, credential: await run }; }
    finally { if (this.inflight.get(binding) === run) this.inflight.delete(binding); }
  }
}
