/**
 * Proof certificates: the exported certificate file and the proof that its
 * issuance is in the tenant's anchored audit chain. No runtime dependencies.
 *
 * Issuing a certificate appends one verbose entry to the tenant's audit chain (`proof_certificate.issued`, the
 * entry's `after` naming the certificate id and the sha256 of the signed payload). The anchor worker later
 * commits that entry's segment to a Merkle root with a receipt (self-attested, RFC 3161 or Rekor). The exported
 * file carries the signed envelope, the signer's public key and, once the segment is anchored, the entry, its
 * Merkle path and the anchor. `verifyAnchoredEntry` checks the entry's own hash, the path to the root and the
 * receipt, with nothing but the file. The signature itself is checked with `@governagents/agent-identity`
 * (`verifyAiChangeEnvelope`), which `swayantra-verify` does.
 */
import { lineHashFor, verifyReceipt, type BundleAnchor, type BundleEntry, type EvidenceBundle } from './bundle';
import { merkleProof, verifyMerkleProof, type MerkleProofStep } from './merkle';

export const AI_CHANGE_CERTIFICATE_KIND = 'ai-change-certificate';
/** The audit action of a certificate's issuance entry. */
export const CERTIFICATE_ISSUED_ACTION = 'proof_certificate.issued';

/** An audit entry, the Merkle path from its line hash to an anchor's root, and that anchor. */
export interface AnchoredEntryProof {
  entry: BundleEntry;
  proof: MerkleProofStep[];
  anchor: BundleAnchor;
}

export interface AiChangeCertificateFile {
  kind: typeof AI_CHANGE_CERTIFICATE_KIND;
  version: 1;
  certificateId: string;
  tenantId: string;
  tenantSlug: string;
  issuedAt: string;
  /** The DSSE envelope (see `@governagents/agent-identity`, provenance.ts). */
  envelope: { payloadType: string; payload: string; signatures: Array<{ keyid: string; sig: string }> };
  /** The key that signed it: attached for convenience; pin it independently (`--trust-cert-key`). */
  signer: { keyId: string; alg: 'ed25519'; publicKey: string };
  /** `anchored`: `anchor` proves the issuance entry; `pending`: the segment is not anchored yet (the worker anchors every 10 minutes). */
  anchorStatus: 'anchored' | 'pending';
  anchor: AnchoredEntryProof | null;
  /** When the file was assembled. */
  exportedAt: string;
}

/** The Merkle proof of one entry of a bundle (for an anchor that covers it), or null when no anchor covers it. */
export function anchoredEntryFromBundle(bundle: EvidenceBundle, seq: number): AnchoredEntryProof | null {
  const anchor = bundle.anchors.find((a) => a.fromSeq <= seq && seq <= a.toSeq);
  if (!anchor) return null;
  const leaves: string[] = [];
  let entry: BundleEntry | null = null;
  for (let s = anchor.fromSeq; s <= anchor.toSeq; s += 1) {
    const e = bundle.entries.find((x) => x.seq === s);
    if (!e) return null;
    leaves.push(e.line_hash);
    if (s === seq) entry = e;
  }
  if (!entry) return null;
  return { entry, proof: merkleProof(leaves, seq - anchor.fromSeq), anchor };
}

export interface AnchoredEntryVerification {
  ok: boolean;
  reason?: string;
  method?: string;
  genTime?: string;
  signerTrust?: 'pinned' | 'mismatch' | 'attached-key-untrusted' | 'tsa-signature-unverified' | 'rekor-inclusion-unverified' | 'not-applicable';
}

/**
 * Verify an entry is in an anchored segment of `tenantId`'s chain: the entry re-hashes to its line hash, the path
 * leads from that hash to the anchor's root, the entry's position is inside the anchor's range (and is the head
 * when it is the last), and the receipt (with any witnesses) verifies over the anchor statement.
 */
export function verifyAnchoredEntry(tenantId: string, p: AnchoredEntryProof, opts: { trustedSelfAttestationKeys?: readonly { keyId: string; publicKey: string }[] } = {}): AnchoredEntryVerification {
  const { entry, proof, anchor } = p ?? ({} as AnchoredEntryProof);
  if (!entry || !anchor || !Array.isArray(proof)) return { ok: false, reason: 'anchor proof is malformed' };
  if (entry.tenant_id !== tenantId) return { ok: false, reason: 'the chain entry belongs to another tenant' };
  try {
    if (lineHashFor(entry) !== entry.line_hash) return { ok: false, reason: 'chain entry line_hash mismatch (content modified)' };
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : 'chain entry could not be hashed' };
  }
  if (!Number.isSafeInteger(anchor.fromSeq) || !Number.isSafeInteger(anchor.toSeq) || entry.seq < anchor.fromSeq || entry.seq > anchor.toSeq) return { ok: false, reason: 'chain entry is outside the anchor range' };
  if (anchor.leafCount !== anchor.toSeq - anchor.fromSeq + 1) return { ok: false, reason: 'anchor leafCount does not match its range' };
  // A binary tree over leafCount leaves has ceil(log2(leafCount)) levels; a path of any other length is not this tree's.
  const levels = anchor.leafCount <= 1 ? 0 : Math.ceil(Math.log2(anchor.leafCount));
  if (proof.length !== levels) return { ok: false, reason: 'Merkle path length does not match the anchor size' };
  if (!verifyMerkleProof(entry.line_hash, proof, anchor.merkleRoot)) return { ok: false, reason: 'Merkle path does not lead to the anchor root' };
  if (entry.seq === anchor.toSeq && entry.line_hash !== anchor.headHash) return { ok: false, reason: 'head hash does not match the last entry' };
  if (!anchor.receipt || anchor.receipt.method !== anchor.method) return { ok: false, reason: 'anchor method does not match its receipt' };
  const statement = { tenantId, fromSeq: anchor.fromSeq, toSeq: anchor.toSeq, headHash: anchor.headHash, merkleRoot: anchor.merkleRoot };
  let r: { ok: boolean; reason?: string; genTime?: string };
  try { r = verifyReceipt(anchor.receipt, statement); } catch (err) { r = { ok: false, reason: err instanceof Error ? err.message : 'receipt is malformed' }; }
  if (!r.ok) return { ok: false, method: anchor.method, reason: r.reason ?? 'receipt does not verify' };
  for (const w of Array.isArray(anchor.witnesses) ? anchor.witnesses : []) {
    let wr: { ok: boolean; reason?: string };
    try { wr = verifyReceipt(w, statement); } catch (err) { wr = { ok: false, reason: err instanceof Error ? err.message : 'witness is malformed' }; }
    if (!wr.ok) return { ok: false, method: anchor.method, reason: `witness ${w?.method ?? 'unknown'}: ${wr.reason ?? 'does not verify'}` };
  }
  const self = anchor.receipt.method === 'self' ? anchor.receipt : null;
  const pin = self && opts.trustedSelfAttestationKeys?.find((k) => k.keyId === self.keyId);
  const signerTrust: AnchoredEntryVerification['signerTrust'] = self
    ? pin ? (pin.publicKey === self.publicKey ? 'pinned' : 'mismatch') : 'attached-key-untrusted'
    : anchor.method === 'rfc3161' ? 'tsa-signature-unverified' : anchor.method === 'rekor' ? 'rekor-inclusion-unverified' : 'not-applicable';
  if (signerTrust === 'mismatch') return { ok: false, method: anchor.method, signerTrust, reason: 'anchor receipt key does not match the independently pinned key' };
  return { ok: true, method: anchor.method, genTime: r.genTime, signerTrust };
}

/**
 * The issuance entry names this certificate: the action, the certificate id and the signed payload's digest.
 * Returns a problem or null.
 */
export function certificateEntryProblem(entry: BundleEntry, certificateId: string, payloadDigest: string): string | null {
  if (entry.action !== CERTIFICATE_ISSUED_ACTION) return `chain entry is ${entry.action}, not ${CERTIFICATE_ISSUED_ACTION}`;
  const after = entry.after && typeof entry.after === 'object' && !Array.isArray(entry.after) ? (entry.after as Record<string, unknown>) : null;
  if (!after) return 'chain entry carries no certificate record';
  if (after.certificateId !== certificateId) return 'chain entry names another certificate';
  if (after.payloadDigest !== payloadDigest) return 'chain entry records another payload digest (the certificate was changed after issuance)';
  return null;
}
