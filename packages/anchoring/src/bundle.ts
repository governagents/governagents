/**
 * Exported evidence bundles and their offline verification. The bundle is
 * what `GET /evidence/chain-bundle` produces and what `swayantra-verify`
 * reads: a contiguous slice of one tenant's audit chain plus the anchors that
 * cover it. Verification recomputes every line hash, every Merkle root, and
 * checks every receipt, with nothing but the file.
 */
import * as crypto from 'node:crypto';
import { merkleRoot } from './merkle';
import { verifyRfc3161Receipt, type Rfc3161Receipt } from './rfc3161';
import { verifySelfAttested, type SelfAttestedReceipt } from './self-attest';
import { verifyRekorReceipt, type RekorReceipt } from './rekor';
import { canonicalJsonV2 } from './canonical-json';

export const ZERO_HASH = '0'.repeat(64);

export interface BundleEntry {
  hash_version?: 1 | 2;
  seq: number;
  ts: string;
  tenant_id: string;
  actor: string;
  role: string;
  action: string;
  resource: string;
  request_id: string;
  status: number;
  before_hash: string;
  after_hash: string;
  prev_hash: string;
  line_hash: string;
  ip?: string | null;
  user_agent?: string | null;
  detail?: string | null;
  before?: unknown;
  after?: unknown;
}

export type AnchorReceipt = SelfAttestedReceipt | Rfc3161Receipt | RekorReceipt;

export interface BundleAnchor {
  id?: string;
  fromSeq: number;
  toSeq: number;
  leafCount: number;
  headHash: string;
  merkleRoot: string;
  method: AnchorReceipt['method'];
  receipt: AnchorReceipt;
  /** Second witness, when both a TSA and Rekor were configured. */
  witnesses?: AnchorReceipt[];
  anchoredAt: string;
}

export interface EvidenceBundle {
  version: 1;
  kind: 'audit-chain-bundle';
  tenantId: string;
  tenantSlug?: string;
  generatedAt: string;
  range: { fromSeq: number; toSeq: number };
  /** line_hash of the entry before `fromSeq`, or the zero hash. */
  priorHash: string;
  entries: BundleEntry[];
  anchors: BundleAnchor[];
}

/** Same canonical form as packages/tenant/src/audit.ts — the chain's definition. */
export function canonicalEntry(e: BundleEntry): string {
  const canonical: Record<string, unknown> = {
    seq: e.seq,
    ts: e.ts,
    tenant_id: e.tenant_id,
    actor: e.actor,
    role: e.role,
    action: e.action,
    resource: e.resource,
    request_id: e.request_id,
    status: e.status,
    before_hash: e.before_hash,
    after_hash: e.after_hash,
    prev_hash: e.prev_hash,
  };
  if (e.ip) canonical.ip = e.ip;
  if (e.user_agent) canonical.user_agent = e.user_agent;
  if (e.detail) canonical.detail = e.detail;
  if (e.before !== undefined && e.before !== null) canonical.before = e.before;
  if (e.after !== undefined && e.after !== null) canonical.after = e.after;
  const version = e.hash_version ?? 1;
  if (version !== 1 && version !== 2) throw new Error(`unsupported audit hash version ${version}`);
  if (version === 2) canonical.hash_version = 2;
  return version === 2 ? canonicalJsonV2(canonical) : JSON.stringify(canonical);
}

export function lineHashFor(e: BundleEntry): string {
  return crypto.createHash('sha256').update(canonicalEntry(e) + '|' + e.prev_hash, 'utf8').digest('hex');
}

export interface AnchorVerification {
  fromSeq: number;
  toSeq: number;
  method: string;
  ok: boolean;
  reason?: string;
  genTime?: string;
  witnesses?: Array<{ method: string; ok: boolean; reason?: string }>;
  /** A valid signature over a receipt's attached key is not itself signer identity. */
  signerTrust?: 'not-applicable' | 'attached-key-untrusted' | 'pinned' | 'mismatch' | 'tsa-signature-unverified' | 'rekor-inclusion-unverified';
}

export interface BundleVerification {
  ok: boolean;
  chain: { ok: boolean; entries: number; firstBadSeq: number | null; reason: string | null; headHash: string };
  anchors: AnchorVerification[];
  /** Entries in the range not covered by any anchor (still chained, just not externally witnessed yet). */
  unanchoredSeqs: { from: number; to: number } | null;
  /** A valid bundle is only a prefix/subrange unless an independent expected boundary was supplied. */
  completeness: {
    scope: 'prefix' | 'subrange' | 'complete' | 'unknown';
    ok: boolean | null;
    reason: string | null;
  };
}

export function verifyReceipt(receipt: AnchorReceipt, statement: { tenantId: string; fromSeq: number; toSeq: number; headHash: string; merkleRoot: string }): { ok: boolean; reason?: string; genTime?: string } {
  switch (receipt.method) {
    case 'self':
      return verifySelfAttested(receipt, statement);
    case 'rfc3161':
      return verifyRfc3161Receipt(receipt, statement.merkleRoot);
    case 'rekor':
      return verifyRekorReceipt(receipt, statement.merkleRoot);
    default:
      return { ok: false, reason: `unknown receipt method ${(receipt as { method: string }).method}` };
  }
}

export interface ExpectedEvidenceRange {
  fromSeq: number;
  toSeq: number;
  /** Independently known chain head at `toSeq`; when present, it must match the verified entry. */
  headHash?: string;
}

export interface EvidenceVerificationOptions {
  /** Pin signer keys from an independently trusted source; a key embedded in a receipt is not a trust root. */
  trustedSelfAttestationKeys?: readonly { keyId: string; publicKey: string }[];
  /** Expected range supplied independently of the bundle, for a bounded completeness check. */
  expectedRange?: ExpectedEvidenceRange;
}

function malformedBundleReason(bundle: unknown): string | null {
  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) return 'bundle is not an object';
  const b = bundle as Partial<EvidenceBundle>;
  if (b.kind !== 'audit-chain-bundle' || b.version !== 1) return 'unsupported evidence bundle kind or version';
  if (typeof b.tenantId !== 'string' || !b.tenantId) return 'tenantId is missing or invalid';
  if (!b.range || !Number.isSafeInteger(b.range.fromSeq) || !Number.isSafeInteger(b.range.toSeq) || b.range.fromSeq < 0 || b.range.toSeq < b.range.fromSeq) return 'bundle range is malformed';
  if (!Array.isArray(b.entries)) return 'entries are not an array';
  if (!Array.isArray(b.anchors)) return 'anchors are not an array';
  if (b.priorHash !== undefined && (typeof b.priorHash !== 'string' || !/^[a-f0-9]{64}$/.test(b.priorHash))) return 'priorHash is malformed';
  return null;
}

export function verifyEvidenceBundle(bundle: EvidenceBundle, options: EvidenceVerificationOptions = {}): BundleVerification {
  const invalid = malformedBundleReason(bundle);
  if (invalid) {
    return {
      ok: false,
      chain: { ok: false, entries: 0, firstBadSeq: null, reason: invalid, headHash: ZERO_HASH },
      anchors: [],
      unanchoredSeqs: null,
      completeness: { scope: 'unknown', ok: null, reason: 'bundle boundaries could not be verified' },
    };
  }
  const entries = bundle.entries;
  let prev = bundle.priorHash ?? ZERO_HASH;
  let expected = bundle.range.fromSeq;
  let firstBadSeq: number | null = null;
  let reason: string | null = null;
  const bySeq = new Map<number, BundleEntry>();
  if (bundle.range.fromSeq === 0 && prev !== ZERO_HASH) {
    firstBadSeq = 0;
    reason = 'genesis entry must start from the zero hash';
  }
  for (let index = 0; firstBadSeq === null && index < entries.length; index += 1) {
    const e = entries[index]!;
    if (!e || typeof e !== 'object' || !Number.isSafeInteger(e.seq)) { firstBadSeq = expected; reason = 'entry is malformed'; break; }
    if (e.hash_version !== undefined && e.hash_version !== 1 && e.hash_version !== 2) { firstBadSeq = e.seq; reason = `unsupported audit hash version ${e.hash_version}`; break; }
    if (e.seq !== expected) {
      firstBadSeq = expected;
      const expectedAppearsLater = entries.slice(index + 1).some((later) => later?.seq === expected);
      reason = e.seq < expected || expectedAppearsLater
        ? `entry order mismatch: expected seq ${expected}, found ${e.seq}`
        : `seq gap: expected ${expected}, found ${e.seq}`;
      break;
    }
    if (e.prev_hash !== prev) { firstBadSeq = e.seq; reason = 'prev_hash does not match the previous line_hash'; break; }
    try {
      if (lineHashFor(e) !== e.line_hash) { firstBadSeq = e.seq; reason = 'line_hash mismatch (content modified)'; break; }
    } catch (err) {
      firstBadSeq = e.seq;
      reason = err instanceof Error ? err.message : 'entry hash could not be computed';
      break;
    }
    bySeq.set(e.seq, e);
    prev = e.line_hash;
    expected += 1;
  }
  const chainOk = firstBadSeq === null && entries.length === bundle.range.toSeq - bundle.range.fromSeq + 1 && (entries.at(-1)?.seq === bundle.range.toSeq);
  if (chainOk === false && reason === null) reason = `expected ${bundle.range.toSeq - bundle.range.fromSeq + 1} entries, found ${entries.length}`;

  const anchors: AnchorVerification[] = [];
  let covered = bundle.range.fromSeq - 1;
  const orderedAnchors = [...bundle.anchors].sort((left, right) => {
    const l = left && Number.isSafeInteger(left.fromSeq) ? left.fromSeq : Number.MAX_SAFE_INTEGER;
    const r = right && Number.isSafeInteger(right.fromSeq) ? right.fromSeq : Number.MAX_SAFE_INTEGER;
    return l - r;
  });
  for (const a of orderedAnchors) {
    if (!a || typeof a !== 'object' || !Number.isSafeInteger(a.fromSeq) || !Number.isSafeInteger(a.toSeq) || a.fromSeq < bundle.range.fromSeq || a.toSeq > bundle.range.toSeq || a.toSeq < a.fromSeq) {
      anchors.push({ fromSeq: Number.isSafeInteger(a?.fromSeq) ? a.fromSeq : -1, toSeq: Number.isSafeInteger(a?.toSeq) ? a.toSeq : -1, method: 'unknown', ok: false, reason: 'anchor range is malformed or outside the bundle range' });
      continue;
    }
    if (!Number.isSafeInteger(a.leafCount) || a.leafCount !== a.toSeq - a.fromSeq + 1 || a.toSeq - a.fromSeq + 1 > entries.length) {
      anchors.push({ fromSeq: a.fromSeq, toSeq: a.toSeq, method: String(a.method), ok: false, reason: 'anchor leafCount does not match its range' });
      continue;
    }
    if (!a.receipt || a.method !== a.receipt.method) {
      anchors.push({ fromSeq: a.fromSeq, toSeq: a.toSeq, method: String(a.method), ok: false, reason: 'anchor method does not match its receipt' });
      continue;
    }
    if (a.witnesses !== undefined && !Array.isArray(a.witnesses)) {
      anchors.push({ fromSeq: a.fromSeq, toSeq: a.toSeq, method: String(a.method), ok: false, reason: 'anchor witnesses are malformed' });
      continue;
    }
    const leaves: string[] = [];
    let missing: number | null = null;
    for (let s = a.fromSeq; s <= a.toSeq; s += 1) {
      const e = bySeq.get(s);
      if (!e) { missing = s; break; }
      leaves.push(e.line_hash);
    }
    if (missing !== null) { anchors.push({ fromSeq: a.fromSeq, toSeq: a.toSeq, method: a.method, ok: false, reason: `entry ${missing} is not in the bundle` }); continue; }
    const root = merkleRoot(leaves);
    if (root !== a.merkleRoot) { anchors.push({ fromSeq: a.fromSeq, toSeq: a.toSeq, method: a.method, ok: false, reason: 'Merkle root does not match the entries' }); continue; }
    if (leaves[leaves.length - 1] !== a.headHash) { anchors.push({ fromSeq: a.fromSeq, toSeq: a.toSeq, method: a.method, ok: false, reason: 'head hash does not match the last entry' }); continue; }
    const statement = { tenantId: bundle.tenantId, fromSeq: a.fromSeq, toSeq: a.toSeq, headHash: a.headHash, merkleRoot: a.merkleRoot };
    let r: { ok: boolean; reason?: string; genTime?: string };
    try { r = verifyReceipt(a.receipt, statement); } catch (err) { r = { ok: false, reason: err instanceof Error ? err.message : 'receipt is malformed' }; }
    const witnesses = (Array.isArray(a.witnesses) ? a.witnesses : []).map((w) => {
      try { return { method: w?.method ?? 'unknown', ...verifyReceipt(w, statement) }; }
      catch (err) { return { method: w?.method ?? 'unknown', ok: false, reason: err instanceof Error ? err.message : 'witness is malformed' }; }
    });
    const selfReceipt = a.receipt?.method === 'self' ? a.receipt : null;
    const pin = selfReceipt && options.trustedSelfAttestationKeys?.find((key) => key.keyId === selfReceipt.keyId);
    const signerTrust: AnchorVerification['signerTrust'] = selfReceipt
      ? pin ? (pin.publicKey === selfReceipt.publicKey ? 'pinned' : 'mismatch') : 'attached-key-untrusted'
      : a.method === 'rfc3161'
        ? 'tsa-signature-unverified'
        : a.method === 'rekor'
          ? 'rekor-inclusion-unverified'
          : 'not-applicable';
    const trustReason = signerTrust === 'mismatch' ? 'receipt key does not match the independently pinned key' : undefined;
    anchors.push({ fromSeq: a.fromSeq, toSeq: a.toSeq, method: a.method, ok: r.ok && witnesses.every((w) => w.ok) && signerTrust !== 'mismatch', reason: r.reason ?? witnesses.find((w) => !w.ok)?.reason ?? trustReason, genTime: r.genTime, witnesses: witnesses.length ? witnesses : undefined, signerTrust });
    if (r.ok && witnesses.every((w) => w.ok) && signerTrust !== 'mismatch' && a.fromSeq === covered + 1) covered = a.toSeq;
  }
  const unanchoredSeqs = covered < bundle.range.toSeq ? { from: covered + 1, to: bundle.range.toSeq } : null;
  const expectedRange = options.expectedRange;
  let completeness: BundleVerification['completeness'];
  if (expectedRange) {
    const validExpected = Number.isSafeInteger(expectedRange.fromSeq) && Number.isSafeInteger(expectedRange.toSeq) && expectedRange.fromSeq >= 0 && expectedRange.toSeq >= expectedRange.fromSeq;
    const rangeMatches = validExpected && bundle.range.fromSeq === expectedRange.fromSeq && bundle.range.toSeq === expectedRange.toSeq;
    const headMatches = expectedRange.headHash === undefined || expectedRange.headHash === (entries.at(-1)?.line_hash ?? null);
    const complete = Boolean(chainOk && rangeMatches && headMatches);
    completeness = { scope: complete ? 'complete' : (bundle.range.fromSeq === 0 ? 'prefix' : 'subrange'), ok: complete, reason: complete ? null : !validExpected ? 'independent expected range is malformed' : !rangeMatches ? 'bundle range does not match the independently expected range' : !headMatches ? 'bundle head does not match the independently expected head' : 'bundle chain is not valid through the expected range' };
  } else {
    completeness = { scope: bundle.range.fromSeq === 0 ? 'prefix' : 'subrange', ok: null, reason: 'no independent expected range or head was supplied; global completeness is unknown' };
  }
  return {
    ok: chainOk && anchors.every((a) => a.ok),
    chain: { ok: chainOk, entries: entries.length, firstBadSeq, reason, headHash: prev },
    anchors,
    unanchoredSeqs,
    completeness,
  };
}
