/**
 * Hybrid gateway: the OSS proxy runs inside the customer's
 * network and keeps only two links to the control plane, both signed with
 * the proxy's agent key:
 *
 *   pull  GET  /t/{slug}/hybrid/bundle    — the policies bound to this agent (Cedar + modes),
 *                                            as a signed `syb1` bundle
 *   push  POST /t/{slug}/hybrid/evidence  — the evidence log since the last push, as an
 *                                            audit-chain-bundle; the control plane records
 *                                            each decision with source 'hybrid'
 *
 * The signed bundle (`verifyHybridBundle` in
 * `@governagents/agent-identity`). Before any policy is applied the proxy checks:
 *   - the signature, against the keys the config pins
 *     (`controlPlane.bundlePublicKeys`, `<kid>:<key>`; never a key the answer
 *     names), and the canonical form;
 *   - that it names this tenant, this agent and this agent's key;
 *   - the expiry: an expired bundle (or one issued in the future) is not
 *     applied;
 *   - the sequence: one lower than the highest this proxy has seen is not
 *     applied (`rolled-back`), so an old policy set cannot be replayed in. The
 *     high-water mark, the applied hash and the token are kept in a state file
 *     next to the evidence log (mode 0600), so a restart keeps them.
 * A refused bundle changes nothing: the proxy keeps enforcing what it holds
 * and reports the reason in `status.lastError` and `status.lastRefusal`.
 *
 * Size: the reply is read only up to `controlPlane.maxBundleBytes`
 * (default 8 MiB, `MAX_HYBRID_BUNDLE_BYTES`) plus a small allowance for the
 * JSON around the token (`HYBRID_REPLY_ENVELOPE_BYTES`). A longer reply, or a
 * token over the limit, is refused as `too-large` before anything is parsed;
 * a reply that is not JSON is refused as `malformed`. Every refusal is timed
 * (`status.lastRefusalAt`) and names the bundle the proxy keeps
 * (`status.bundleSeq`); `/healthz` shows that status (`publicStatus()`),
 * never the error text.
 *
 * Tool traffic, arguments and responses never leave the network; the control
 * plane sees redacted argument previews and hashes, exactly what the local
 * evidence log holds. If the control plane is unreachable the proxy keeps
 * enforcing the last bundle it applied, past its expiry too
 * (`status.bundleStale` then says so; expiry decides what a pull may apply, not
 * what is enforced), and buffers evidence on disk.
 *
 * On start it re-applies
 * the bundle it saved, also when that bundle has expired while the proxy was
 * down: the signature, tenant, agent, key and sequence still have to verify;
 * only the time window is not required. An expired one stays in force marked
 * stale (`status.bundleStale`, `/healthz`, a warning line) until the control
 * plane answers with a fresh one. Before this, a restart with an expired saved
 * bundle fell back to the configuration file's policies, which could deny calls
 * the signed bundle allowed. The file's policies apply only when no bundle was
 * saved, or when the saved one does not verify (a changed pinned key, a damaged
 * state file); then `status.restoreRefusal` and a warning line say why, never
 * silently. `status.policySource` says which set is in force.
 */
import { chmodSync, existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { agentKeyFingerprintFromPrivateKey, bundleSizeLimit, MAX_HYBRID_BUNDLE_BYTES, signedHeaders, verifyHybridBundle, type HybridBundleClaims, type OfflineBundleKey } from '@governagents/agent-identity';
import type { ProxyPolicy } from './config';
import type { EvidenceLog } from './evidence';

/** What the bundle reply may carry beyond the token itself (`seq`, `hash`, the two times and the JSON around them). */
export const HYBRID_REPLY_ENVELOPE_BYTES = 64 * 1024;

/**
 * The reply body as UTF-8 text, or null when it is longer than `maxBytes`: a declared `content-length` over the limit
 * is not read at all, and a body is read only until it passes the limit. 
 */
export async function readCappedText(res: Response, maxBytes: number): Promise<string | null> {
  const declared = Number(res.headers.get('content-length') ?? NaN);
  if (Number.isFinite(declared) && declared > maxBytes) {
    try { await res.body?.cancel(); } catch { /* nothing to release */ }
    return null;
  }
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      try { await reader.cancel(); } catch { /* nothing to release */ }
      return null;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

export interface HybridConfig {
  url: string;
  tenantSlug: string;
  agentId: string;
  privateKeyPem: string;
  pullIntervalMs: number;
  pushIntervalMs: number;
  /** Max entries per push. */
  batchSize: number;
  /** The control plane's bundle-signing keys; a bundle that verifies against none is not applied. */
  bundlePublicKeys: OfflineBundleKey[];
  /** The largest token read and verified; default `MAX_HYBRID_BUNDLE_BYTES` (8 MiB). */
  maxBundleBytes?: number;
}

/** What the bundle route answers: the policies travel only inside the signed `bundle`. */
export interface HybridBundleResponse { bundle: string; seq?: number; hash?: string; issuedAt?: string; expiresAt?: string }

export interface HybridDeps {
  fetchImpl?: typeof fetch;
  evidence: EvidenceLog;
  applyPolicies: (policies: ProxyPolicy[]) => void;
  log?: (line: string) => void;
  cursorFile: string;
  /** Where the bundle's high-water mark, applied hash and token are kept; default `<cursorFile>.bundle`. */
  bundleStateFile?: string;
  now?: () => number;
}

interface BundleState { seq: number; hash: string | null; token: string | null }

export class HybridLink {
  private lastHash: string | null = null;
  private appliedSeq = 0;
  /** The highest bundle sequence this proxy has accepted, ever (persisted). */
  private highWater = 0;
  private storedToken: string | null = null;
  private lastPushedSeq = 0;
  private timers: ReturnType<typeof setInterval>[] = [];
  private readonly agentKey: string;
  private readonly stateFile: string;
  readonly status = {
    lastPullAt: null as string | null,
    lastPushAt: null as string | null,
    lastError: null as string | null,
    /** Why the last pulled bundle was not applied (`signature`, `expired`, `rolled-back`, `too-large`, …), or null. */
    lastRefusal: null as string | null,
    /** When that refusal happened; `bundleSeq` is then the bundle the proxy kept. */
    lastRefusalAt: null as string | null,
    policies: 0,
    pushed: 0,
    bundleSeq: null as number | null,
    bundleExpiresAt: null as string | null,
    /** The applied bundle is past its expiry (the control plane has not answered with a newer one). */
    bundleStale: false,
    /** The policies in force: the configuration file's, or a signed bundle's. */
    policySource: 'configuration-file' as 'configuration-file' | 'signed-bundle',
    /** Why the bundle saved by an earlier run was not re-applied on start (`signature`, `unknown-key`, …), or null. */
    restoreRefusal: null as string | null,
  };

  constructor(private readonly cfg: HybridConfig, private readonly deps: HybridDeps) {
    if (existsSync(deps.cursorFile)) {
      try { this.lastPushedSeq = Number(JSON.parse(readFileSync(deps.cursorFile, 'utf8')).lastPushedSeq) || 0; } catch { this.lastPushedSeq = 0; }
    }
    const agentKey = agentKeyFingerprintFromPrivateKey(cfg.privateKeyPem);
    if (!agentKey) throw new Error('hybrid mode: the agent key is not a PKCS#8 Ed25519 private key');
    if (!cfg.bundlePublicKeys?.length) throw new Error('hybrid mode: controlPlane.bundlePublicKeys is required to verify the signed policy bundle');
    this.agentKey = agentKey;
    this.stateFile = deps.bundleStateFile ?? `${deps.cursorFile}.bundle`;
    const state = this.readState();
    this.highWater = state.seq;
    this.storedToken = state.token;
  }

  private now(): number { return (this.deps.now ?? Date.now)(); }

  private readState(): BundleState {
    try {
      const j = JSON.parse(readFileSync(this.stateFile, 'utf8')) as Record<string, unknown>;
      const seq = typeof j.seq === 'number' && Number.isSafeInteger(j.seq) && j.seq >= 0 ? j.seq : 0;
      return { seq, hash: typeof j.hash === 'string' ? j.hash : null, token: typeof j.token === 'string' ? j.token : null };
    } catch {
      return { seq: 0, hash: null, token: null };
    }
  }

  /** Persist the high-water mark (and the applied bundle) atomically, mode 0600. */
  private writeState(state: BundleState): void {
    const tmp = `${this.stateFile}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify({ ...state, at: new Date(this.now()).toISOString() }), { mode: 0o600 });
    chmodSync(tmp, 0o600);
    renameSync(tmp, this.stateFile);
  }

  /** The token size limit: the config's `maxBundleBytes`, else 8 MiB. */
  private maxBundleBytes(): number { return bundleSizeLimit(this.cfg.maxBundleBytes, MAX_HYBRID_BUNDLE_BYTES); }

  private verify(token: string) {
    return verifyHybridBundle(token, this.cfg.bundlePublicKeys, { now: this.now(), minSeq: this.highWater, tenantSlug: this.cfg.tenantSlug, agentId: this.cfg.agentId, agentKey: this.agentKey, maxBytes: this.maxBundleBytes() });
  }

  /** What the proxy keeps when it refuses a bundle, for the refusal's message. */
  private keeping(): string {
    if (this.appliedSeq === 0) return 'the proxy keeps the policies it holds';
    const stale = this.status.bundleExpiresAt !== null && this.now() >= Date.parse(this.status.bundleExpiresAt);
    return `the proxy keeps the policies of bundle ${this.appliedSeq}${stale ? ' (past its expiry)' : ''}`;
  }

  /** Record a refused bundle (reason and time) and throw: nothing is applied, and the message names what is kept. */
  private refuse(reason: string, detail: string | null = null): never {
    this.status.lastRefusal = reason;
    this.status.lastRefusalAt = new Date(this.now()).toISOString();
    throw new Error(`bundle refused (${reason})${detail ? `: ${detail}` : ''}; nothing applied, ${this.keeping()}`);
  }

  /** The status `/healthz` shows: the bundle kept and the last refusal, never the error text. */
  publicStatus(): Record<string, unknown> {
    const s = this.status;
    return { policySource: s.policySource, bundleSeq: s.bundleSeq, bundleExpiresAt: s.bundleExpiresAt, bundleStale: s.bundleStale, policies: s.policies, lastPullAt: s.lastPullAt, lastPushAt: s.lastPushAt, lastRefusal: s.lastRefusal, lastRefusalAt: s.lastRefusalAt, restoreRefusal: s.restoreRefusal, failing: s.lastError !== null };
  }

  private apply(claims: HybridBundleClaims): void {
    // The control plane holds approvals; a policy bound in approve mode is enforced here and the decision says so.
    this.deps.applyPolicies(claims.policies.map((p) => ({ slug: p.slug, mode: p.mode === 'approve' ? 'enforce' : p.mode, cedar: p.cedar })));
    this.lastHash = claims.hash;
    this.status.policies = claims.policies.length;
    this.status.policySource = 'signed-bundle';
  }

  private noteApplied(claims: HybridBundleClaims, token: string): void {
    this.appliedSeq = claims.seq;
    this.status.bundleSeq = claims.seq;
    this.status.bundleExpiresAt = new Date(claims.exp).toISOString();
    this.status.bundleStale = this.now() >= claims.exp;
    if (claims.seq > this.highWater || this.storedToken !== token) {
      this.highWater = Math.max(this.highWater, claims.seq);
      this.storedToken = token;
      this.writeState({ seq: this.highWater, hash: claims.hash, token });
    }
  }

  private async signedRequest(method: 'GET' | 'POST', path: string, body: string | null): Promise<Response> {
    const url = `${this.cfg.url.replace(/\/$/, '')}${path}`;
    const headers: Record<string, string> = { ...signedHeaders({ agentId: this.cfg.agentId, method, path, body, privateKeyPem: this.cfg.privateKeyPem, nowMs: this.now() }), accept: 'application/json' };
    if (body !== null) headers['content-type'] = 'application/json';
    return (this.deps.fetchImpl ?? fetch)(url, { method, headers, body });
  }

  /**
   * Re-apply the bundle stored by an earlier run, so a restart while the
   * control plane is unreachable keeps the policies it last applied. A bundle
   * that verifies in every way but its time window (it expired while the proxy
   * was down, or the clock moved back) is re-applied too, marked stale, with a
   * warning: it was signed for this proxy, and it stays in force until a fresh
   * one arrives. One that does not verify is not applied and
   * the configuration file's policies stay, said in `status.restoreRefusal` and
   * a warning. Returns whether it applied one.
   */
  restore(): boolean {
    if (!this.storedToken) return false;
    const log = this.deps.log ?? ((l: string) => console.log(l));
    const r = this.verify(this.storedToken);
    // `claims` comes back only when the signature, tenant, agent, key and sequence verified.
    const claims = r.ok ? r.claims : (r.reason === 'expired' || r.reason === 'not-yet-valid') && r.claims ? r.claims : null;
    if (!claims) {
      const reason = r.ok ? 'unknown' : r.reason;
      this.status.restoreRefusal = reason;
      log(`[governagents-proxy] hybrid: WARNING the saved policy bundle does not verify (${reason}) and is not applied; the configuration file's policies are in force until the control plane answers with a signed bundle`);
      return false;
    }
    this.status.restoreRefusal = null;
    this.apply(claims);
    this.noteApplied(claims, this.storedToken);
    if (!r.ok) {
      const when = r.reason === 'expired' ? `expired at ${new Date(claims.exp).toISOString()}` : `is not valid until ${new Date(claims.iat).toISOString()} by this machine's clock`;
      log(`[governagents-proxy] hybrid: WARNING the saved policy bundle ${claims.seq} ${when}; its policies stay in force, marked stale, until the control plane answers with a fresh bundle`);
    }
    return true;
  }

  /** Pull the signed bundle; apply it only when it verifies and its policy hash changed. */
  async pull(): Promise<{ changed: boolean; policies: number; seq: number }> {
    const res = await this.signedRequest('GET', `/t/${this.cfg.tenantSlug}/hybrid/bundle`, null);
    if (!res.ok) throw new Error(`bundle pull failed: HTTP ${res.status} ${((await readCappedText(res, 4096)) ?? '').slice(0, 200)}`);
    // Read no more than the limit allows, before any parsing.
    const limit = this.maxBundleBytes();
    const text = await readCappedText(res, limit + HYBRID_REPLY_ENVELOPE_BYTES);
    if (text === null) this.refuse('too-large', `the reply is larger than the ${limit}-byte bundle limit (controlPlane.maxBundleBytes)`);
    let body: Partial<HybridBundleResponse>;
    try { body = JSON.parse(text) as Partial<HybridBundleResponse>; } catch { this.refuse('malformed', 'the reply is not JSON'); }
    if (!body || typeof body !== 'object' || typeof body.bundle !== 'string') this.refuse('unsigned', 'the control plane answered no signed bundle');
    const r = this.verify(body.bundle);
    if (!r.ok) this.refuse(r.reason, r.reason === 'too-large' ? `the token is larger than the ${limit}-byte bundle limit (controlPlane.maxBundleBytes)` : null);
    const claims = r.claims;
    // The server bumps the sequence whenever the set changes: the same sequence with other policies is never applied.
    if (this.appliedSeq > 0 && claims.seq === this.appliedSeq && claims.hash !== this.lastHash) this.refuse('sequence-reused', 'a different policy set under the sequence already applied');
    this.status.lastRefusal = null;
    this.status.lastRefusalAt = null;
    this.status.lastPullAt = new Date(this.now()).toISOString();
    const changed = claims.hash !== this.lastHash;
    if (changed) this.apply(claims);
    this.noteApplied(claims, body.bundle);
    return { changed, policies: claims.policies.length, seq: claims.seq };
  }

  /** Push every evidence entry after the last acknowledged sequence. */
  async push(): Promise<{ pushed: number; toSeq: number }> {
    const from = this.lastPushedSeq + 1;
    if (this.deps.evidence.length < from) return { pushed: 0, toSeq: this.lastPushedSeq };
    const bundle = this.deps.evidence.bundle({ fromSeq: from, toSeq: from + this.cfg.batchSize - 1 });
    if (!bundle.entries.length) return { pushed: 0, toSeq: this.lastPushedSeq };
    const body = JSON.stringify({ bundle, signer: { keyId: this.deps.evidence.keyId, publicKey: this.deps.evidence.publicKey } });
    const res = await this.signedRequest('POST', `/t/${this.cfg.tenantSlug}/hybrid/evidence`, body);
    if (!res.ok) throw new Error(`evidence push failed: HTTP ${res.status} ${(await res.text()).slice(0, 200)}`);
    const ack = (await res.json()) as { accepted: number; toSeq: number };
    this.lastPushedSeq = ack.toSeq ?? bundle.range.toSeq;
    writeFileSync(this.deps.cursorFile, JSON.stringify({ lastPushedSeq: this.lastPushedSeq, at: new Date().toISOString() }));
    this.status.lastPushAt = new Date().toISOString();
    this.status.pushed += bundle.entries.length;
    return { pushed: bundle.entries.length, toSeq: this.lastPushedSeq };
  }

  /** Re-apply a stored bundle, pull once now, then keep both loops running; failures are logged and retried next tick. */
  async start(): Promise<void> {
    const log = this.deps.log ?? ((l: string) => console.log(l));
    const guard = (name: string, fn: () => Promise<unknown>) => async () => {
      try { await fn(); this.status.lastError = null; } catch (err) { this.status.lastError = `${name}: ${(err as Error).message}`; log(`[governagents-proxy] hybrid ${this.status.lastError}`); }
      const wasStale = this.status.bundleStale;
      this.status.bundleStale = this.status.bundleExpiresAt !== null && this.now() >= Date.parse(this.status.bundleExpiresAt);
      if (this.status.bundleStale && !wasStale) log(`[governagents-proxy] hybrid: WARNING policy bundle ${this.status.bundleSeq} expired at ${this.status.bundleExpiresAt}; its policies stay in force, marked stale, until the control plane answers with a fresh bundle`);
    };
    this.restore();
    await guard('pull', () => this.pull())();
    this.timers.push(setInterval(guard('pull', () => this.pull()), this.cfg.pullIntervalMs));
    this.timers.push(setInterval(guard('push', () => this.push()), this.cfg.pushIntervalMs));
    for (const t of this.timers) if (typeof (t as { unref?: () => void }).unref === 'function') (t as { unref: () => void }).unref();
  }

  stop(): void {
    for (const t of this.timers) clearInterval(t);
    this.timers = [];
  }
}
