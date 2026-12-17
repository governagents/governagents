import { DaemonError, type DaemonCredential } from './protocol';
import { credentialLeakParts } from '@governagents/broker';

export interface LeaseStatus { status: string; killSwitch: boolean; agentStatus: string; refreshFallback?: boolean }

export class CredentialCache {
  private readonly entries = new Map<string, { credential: DaemonCredential; expires: number; binding: string; session: string | null }>();
  private readonly bindings = new Map<string, string>();
  constructor(private readonly now: () => number = Date.now) {}

  drop(id: string): void {
    const entry = this.entries.get(id);
    if (entry) this.bindings.delete(entry.binding);
    this.entries.delete(id);
  }

  put(binding: string, credential: DaemonCredential, expires: number, session: string | null = null): void {
    if (!Number.isFinite(expires) || expires <= this.now()) throw new DaemonError('lease-expired');
    this.sweep();
    if (this.entries.size >= 1024) throw new DaemonError('cache-capacity');
    this.entries.set(credential.leaseId, { credential, expires, binding, session });
    this.bindings.set(binding, credential.leaseId);
  }

  sweep(): void {
    for (const [id, entry] of this.entries) if (entry.expires <= this.now()) this.drop(id);
  }

  async get(binding: string, check: (id: string) => Promise<LeaseStatus>): Promise<DaemonCredential | null> {
    const id = this.bindings.get(binding);
    if (!id) return null;
    const entry = this.entries.get(id)!;
    if (entry.expires <= this.now()) { this.drop(id); throw new DaemonError('lease-released'); }
    let status: LeaseStatus;
    try { status = await check(id); } catch { this.drop(id); throw new DaemonError('status-unavailable', 'lease status could not be verified; credential withheld'); }
    if (entry.expires <= this.now() || status.status !== 'issued' || status.killSwitch || status.agentStatus !== 'active') {
      this.drop(id);
      throw new DaemonError('lease-released');
    }
    if (status.refreshFallback) { this.drop(id); return null; }
    return entry.credential;
  }

  clear(): void { this.entries.clear(); this.bindings.clear(); }

  /** How many leases this cache holds a credential for (after dropping expired ones); 0 means no open lease. */
  size(): number { this.sweep(); return this.entries.size; }

  scan(session: string, output: string): string[] {
    this.sweep();
    const ids: string[] = [];
    for (const [id, entry] of this.entries) {
      if (entry.session !== session) continue;
      const values = [entry.credential.secret, ...credentialLeakParts(entry.credential.provider, entry.credential.secret).map((p) => p.value)];
      if (!values.some((value) => value.length > 0 && output.includes(value))) continue;
      ids.push(id);
      this.drop(id);
    }
    return ids;
  }
}
