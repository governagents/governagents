/**
 * Proof certificates, the anchoring side: `anchoredEntryFromBundle`,
 * `verifyAnchoredEntry` and `certificateEntryProblem`, with nothing but the exported proof.
 *
 * The verifier package (`swayantra-verify`) exercises these through whole certificate files; this file checks each
 * rule here, where the code lives: the Merkle path for every position, each way a proof can be malformed or altered,
 * each receipt kind (self-attested, RFC 3161, Rekor) and its signer-trust label, witnesses, and the issuance entry's
 * certificate record. Pure: no database, no network.
 */
import { describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import {
  AI_CHANGE_CERTIFICATE_KIND,
  CERTIFICATE_ISSUED_ACTION,
  anchorSigningKeyFromPem,
  anchoredEntryFromBundle,
  buildUnsignedTimeStampResp,
  certificateEntryProblem,
  generateAnchorSigningKey,
  lineHashFor,
  merkleRoot,
  parseTimeStampResp,
  selfAttest,
  verifyAnchoredEntry,
  verifyMerkleProof,
  verifySelfAttested,
  ZERO_HASH,
  type AnchoredEntryProof,
  type AnchorReceipt,
  type BundleAnchor,
  type BundleEntry,
  type EvidenceBundle,
} from '../src/index';

const TENANT = 'tenant-cert';
const CERT_ID = 'cert-0001';
const DIGEST = 'd'.repeat(64);
const anchorKey = generateAnchorSigningKey('tenant-anchor');

/** A hash-version-2 chain of `n` entries; entry `issued` is the certificate's issuance entry. */
function chain(n: number, issued: number): BundleEntry[] {
  const out: BundleEntry[] = [];
  let prev = ZERO_HASH;
  for (let seq = 0; seq < n; seq += 1) {
    const e: BundleEntry = {
      hash_version: 2, seq, ts: new Date(1_790_000_000_000 + seq * 1000).toISOString(), tenant_id: TENANT, actor: 'user:u-1', role: 'admin',
      action: seq === issued ? CERTIFICATE_ISSUED_ACTION : `other.action.${seq}`, resource: seq === issued ? `proof_certificate:${CERT_ID}` : 'r',
      request_id: `req-${seq}`, status: 201, before_hash: ZERO_HASH, after_hash: ZERO_HASH, prev_hash: prev, line_hash: '',
      ...(seq === issued ? { after: { certificateId: CERT_ID, payloadDigest: DIGEST, keyId: 'sycert-1' } } : {}),
    };
    e.line_hash = lineHashFor(e);
    out.push(e);
    prev = e.line_hash;
  }
  return out;
}

type Kind = 'self' | 'rfc3161' | 'rekor';

function receiptFor(kind: Kind, st: { tenantId: string; fromSeq: number; toSeq: number; headHash: string; merkleRoot: string }): AnchorReceipt {
  if (kind === 'self') return selfAttest(anchorKey, st);
  if (kind === 'rfc3161') {
    // A large nonce makes the token longer than 127 bytes, so its lengths take the long DER form.
    const parsed = parseTimeStampResp(buildUnsignedTimeStampResp(st.merkleRoot, { nonce: 2n ** 1100n + 7n }));
    return { method: 'rfc3161', tsaUrl: 'https://tsa.example', tokenBase64: parsed.token!.toString('base64'), genTime: parsed.tstInfo!.genTime, serialNumber: parsed.tstInfo!.serialNumber, policyOid: parsed.tstInfo!.policyOid, messageImprintHex: parsed.tstInfo!.messageImprintHex };
  }
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  return { method: 'rekor', rekorUrl: 'https://rekor.example', uuid: 'uuid-1', logIndex: 1, logId: null, integratedTime: 1_790_000_000, signature: crypto.sign(null, Buffer.from(st.merkleRoot, 'hex'), privateKey).toString('base64'), publicKeyPem: publicKey.export({ format: 'pem', type: 'spki' }).toString(), hashHex: st.merkleRoot };
}

function anchorOver(entries: BundleEntry[], from: number, to: number, kind: Kind = 'self', witnesses: Kind[] = []): BundleAnchor {
  const leaves = entries.slice(from, to + 1).map((e) => e.line_hash);
  const st = { tenantId: TENANT, fromSeq: from, toSeq: to, headHash: leaves[leaves.length - 1]!, merkleRoot: merkleRoot(leaves) };
  const receipt = receiptFor(kind, st);
  return { ...st, leafCount: leaves.length, method: receipt.method, receipt, anchoredAt: new Date(1_790_000_100_000).toISOString(), ...(witnesses.length ? { witnesses: witnesses.map((w) => receiptFor(w, st)) } : {}) };
}

function bundleOf(entries: BundleEntry[], anchors: BundleAnchor[]): EvidenceBundle {
  return { version: 1, kind: 'audit-chain-bundle', tenantId: TENANT, generatedAt: new Date().toISOString(), range: { fromSeq: entries[0]!.seq, toSeq: entries[entries.length - 1]!.seq }, priorHash: ZERO_HASH, entries, anchors };
}

/** The proof of the issuance entry (seq 2) in a five-entry chain anchored as one segment. */
function proofFor(kind: Kind = 'self', witnesses: Kind[] = []): AnchoredEntryProof {
  const entries = chain(5, 2);
  return anchoredEntryFromBundle(bundleOf(entries, [anchorOver(entries, 0, 4, kind, witnesses)]), 2)!;
}

const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

describe('anchoredEntryFromBundle', () => {
  it('gives every anchored position a full-length path to its anchor root, and the proof verifies', () => {
    const entries = chain(7, 3);
    const bundle = bundleOf(entries, [anchorOver(entries, 0, 4), anchorOver(entries, 5, 6)]);
    for (let seq = 0; seq < 7; seq += 1) {
      const p = anchoredEntryFromBundle(bundle, seq)!;
      expect(p.entry.seq).toBe(seq);
      expect(p.anchor.fromSeq).toBe(seq <= 4 ? 0 : 5);
      expect(p.proof).toHaveLength(seq <= 4 ? 3 : 1);
      expect(verifyMerkleProof(p.entry.line_hash, p.proof, p.anchor.merkleRoot)).toBe(true);
      expect(verifyAnchoredEntry(TENANT, p)).toMatchObject({ ok: true, method: 'self' });
    }
  });

  it('is null for an entry no anchor covers, and for an anchor whose range misses an entry', () => {
    const entries = chain(5, 2);
    expect(anchoredEntryFromBundle(bundleOf(entries, [anchorOver(entries, 0, 2)]), 4)).toBeNull();
    expect(anchoredEntryFromBundle(bundleOf(entries, []), 0)).toBeNull();
    const gap = bundleOf(entries.filter((e) => e.seq !== 1), [anchorOver(entries, 0, 4)]);
    expect(anchoredEntryFromBundle(gap, 3)).toBeNull();
  });

  it('a one-entry anchor has an empty path', () => {
    const entries = chain(1, 0);
    const p = anchoredEntryFromBundle(bundleOf(entries, [anchorOver(entries, 0, 0)]), 0)!;
    expect(p.proof).toEqual([]);
    expect(verifyAnchoredEntry(TENANT, p)).toMatchObject({ ok: true });
  });
});

describe('verifyAnchoredEntry: receipt kinds and signer trust', () => {
  it('a self-attested anchor verifies; its signer is untrusted unless pinned, and a conflicting pin fails', () => {
    const p = proofFor('self');
    expect(verifyAnchoredEntry(TENANT, p)).toEqual({ ok: true, method: 'self', genTime: undefined, signerTrust: 'attached-key-untrusted' });
    expect(verifyAnchoredEntry(TENANT, p, { trustedSelfAttestationKeys: [{ keyId: 'someone-else', publicKey: anchorKey.publicKey }] }).signerTrust).toBe('attached-key-untrusted');
    expect(verifyAnchoredEntry(TENANT, p, { trustedSelfAttestationKeys: [{ keyId: anchorKey.keyId, publicKey: anchorKey.publicKey }] })).toMatchObject({ ok: true, signerTrust: 'pinned' });
    const other = generateAnchorSigningKey('tenant-anchor');
    expect(verifyAnchoredEntry(TENANT, p, { trustedSelfAttestationKeys: [{ keyId: anchorKey.keyId, publicKey: other.publicKey }] })).toEqual({ ok: false, method: 'self', signerTrust: 'mismatch', reason: 'anchor receipt key does not match the independently pinned key' });
  });

  it('an RFC 3161 token that commits to the root verifies offline, labelled as TSA signature unverified, with its genTime', () => {
    const p = proofFor('rfc3161');
    const r = verifyAnchoredEntry(TENANT, p);
    expect(r).toMatchObject({ ok: true, method: 'rfc3161', signerTrust: 'tsa-signature-unverified' });
    expect(r.genTime).toBe((p.anchor.receipt as { genTime: string }).genTime);
  });

  it('a Rekor receipt verifies against its own key only, labelled as inclusion unverified', () => {
    expect(verifyAnchoredEntry(TENANT, proofFor('rekor'))).toMatchObject({ ok: true, method: 'rekor', signerTrust: 'rekor-inclusion-unverified' });
  });

  it('a receipt that does not verify fails with its reason, for each kind', () => {
    const self = proofFor('self');
    (self.anchor.receipt as { signedAt: string }).signedAt = '2000-01-01T00:00:00.000Z';
    expect(verifyAnchoredEntry(TENANT, self)).toEqual({ ok: false, method: 'self', reason: 'signature does not verify against the receipt public key' });
    const badKey = proofFor('self');
    (badKey.anchor.receipt as { publicKey: string }).publicKey = 'not-a-key';
    expect(verifyAnchoredEntry(TENANT, badKey)).toMatchObject({ ok: false, method: 'self' });
    const tsa = proofFor('rfc3161');
    (tsa.anchor.receipt as { tokenBase64: string }).tokenBase64 = Buffer.from('not a token').toString('base64');
    expect(verifyAnchoredEntry(TENANT, tsa).reason).toMatch(/^token unparseable: /);
    const tsaTime = proofFor('rfc3161');
    (tsaTime.anchor.receipt as { genTime: string }).genTime = '2000-01-01T00:00:00Z';
    expect(verifyAnchoredEntry(TENANT, tsaTime)).toMatchObject({ ok: false, method: 'rfc3161', reason: 'receipt genTime differs from the token' });
    const rekor = proofFor('rekor');
    (rekor.anchor.receipt as { publicKeyPem: string }).publicKeyPem = 'not a pem';
    expect(verifyAnchoredEntry(TENANT, rekor)).toMatchObject({ ok: false, method: 'rekor' });
    const rekorSig = proofFor('rekor');
    (rekorSig.anchor.receipt as { signature: string }).signature = Buffer.alloc(64).toString('base64');
    expect(verifyAnchoredEntry(TENANT, rekorSig)).toEqual({ ok: false, method: 'rekor', reason: 'signature does not verify against the submitted public key' });
  });

  it('a receipt of an unknown method fails', () => {
    const p = proofFor('self');
    (p.anchor as { method: string }).method = 'carrier-pigeon';
    (p.anchor.receipt as { method: string }).method = 'carrier-pigeon';
    expect(verifyAnchoredEntry(TENANT, p)).toEqual({ ok: false, method: 'carrier-pigeon', reason: 'unknown receipt method carrier-pigeon' });
  });

  it('witnesses: valid ones pass, and any witness that does not verify fails the anchor', () => {
    expect(verifyAnchoredEntry(TENANT, proofFor('self', ['rfc3161', 'rekor']))).toMatchObject({ ok: true, method: 'self' });
    const p = proofFor('self', ['rfc3161']);
    (p.anchor.witnesses![0] as { genTime: string }).genTime = '2000-01-01T00:00:00Z';
    expect(verifyAnchoredEntry(TENANT, p)).toEqual({ ok: false, method: 'self', reason: 'witness rfc3161: receipt genTime differs from the token' });
    const odd = proofFor('self', ['self']);
    (odd.anchor.witnesses![0] as { method: string }).method = 'smoke-signal';
    expect(verifyAnchoredEntry(TENANT, odd).reason).toBe('witness smoke-signal: unknown receipt method smoke-signal');
  });
});

describe('verifyAnchoredEntry: malformed and altered proofs', () => {
  it('a missing or partial proof is malformed', () => {
    expect(verifyAnchoredEntry(TENANT, null as unknown as AnchoredEntryProof)).toEqual({ ok: false, reason: 'anchor proof is malformed' });
    const p = proofFor();
    expect(verifyAnchoredEntry(TENANT, { ...p, proof: undefined as unknown as AnchoredEntryProof['proof'] }).reason).toBe('anchor proof is malformed');
    expect(verifyAnchoredEntry(TENANT, { ...p, anchor: undefined as unknown as BundleAnchor }).reason).toBe('anchor proof is malformed');
  });

  it('an entry of another tenant, a changed entry, or one that cannot be hashed fails', () => {
    expect(verifyAnchoredEntry('another-tenant', proofFor()).reason).toBe('the chain entry belongs to another tenant');
    const changed = clone(proofFor());
    (changed.entry.after as { payloadDigest: string }).payloadDigest = 'e'.repeat(64);
    expect(verifyAnchoredEntry(TENANT, changed).reason).toBe('chain entry line_hash mismatch (content modified)');
    const future = clone(proofFor());
    (future.entry as { hash_version: number }).hash_version = 3;
    expect(verifyAnchoredEntry(TENANT, future).reason).toBe('unsupported audit hash version 3');
  });

  it('an entry outside the anchor range, a non-integer range, or a leafCount that disagrees with the range fails', () => {
    const outside = clone(proofFor());
    outside.anchor.toSeq = 1;
    expect(verifyAnchoredEntry(TENANT, outside).reason).toBe('chain entry is outside the anchor range');
    const before = clone(proofFor());
    before.anchor.fromSeq = 3;
    expect(verifyAnchoredEntry(TENANT, before).reason).toBe('chain entry is outside the anchor range');
    const fractional = clone(proofFor());
    fractional.anchor.fromSeq = 0.5;
    expect(verifyAnchoredEntry(TENANT, fractional).reason).toBe('chain entry is outside the anchor range');
    const count = clone(proofFor());
    count.anchor.leafCount = 4;
    expect(verifyAnchoredEntry(TENANT, count).reason).toBe('anchor leafCount does not match its range');
  });

  it('a path of the wrong length, or one that does not lead to the root, fails', () => {
    const short = clone(proofFor());
    short.proof.pop();
    expect(verifyAnchoredEntry(TENANT, short).reason).toBe('Merkle path length does not match the anchor size');
    const long = clone(proofFor());
    long.proof.push({ hash: 'f'.repeat(64), position: 'right' });
    expect(verifyAnchoredEntry(TENANT, long).reason).toBe('Merkle path length does not match the anchor size');
    const wrong = clone(proofFor());
    wrong.proof[0]!.hash = 'f'.repeat(64);
    expect(verifyAnchoredEntry(TENANT, wrong).reason).toBe('Merkle path does not lead to the anchor root');
    const swapped = clone(proofFor());
    swapped.proof[0]!.position = swapped.proof[0]!.position === 'left' ? 'right' : 'left';
    expect(verifyAnchoredEntry(TENANT, swapped).reason).toBe('Merkle path does not lead to the anchor root');
  });

  it('the last entry must be the anchor head', () => {
    const entries = chain(5, 4);
    const p = clone(anchoredEntryFromBundle(bundleOf(entries, [anchorOver(entries, 0, 4)]), 4)!);
    expect(verifyAnchoredEntry(TENANT, p)).toMatchObject({ ok: true });
    p.anchor.headHash = entries[3]!.line_hash;
    expect(verifyAnchoredEntry(TENANT, p).reason).toBe('head hash does not match the last entry');
  });

  it('a receipt that is missing, or of another method than the anchor names, fails', () => {
    const missing = clone(proofFor());
    delete (missing.anchor as { receipt?: unknown }).receipt;
    expect(verifyAnchoredEntry(TENANT, missing).reason).toBe('anchor method does not match its receipt');
    const named = clone(proofFor('self'));
    named.anchor.method = 'rfc3161';
    expect(verifyAnchoredEntry(TENANT, named).reason).toBe('anchor method does not match its receipt');
  });

  it('a receipt signed over another statement fails: the anchor fields are bound by the receipt', () => {
    const p = clone(proofFor('self'));
    // Re-sign for another tenant: the path and entry still agree, the receipt does not.
    p.anchor.receipt = selfAttest(anchorKey, { tenantId: 'another-tenant', fromSeq: p.anchor.fromSeq, toSeq: p.anchor.toSeq, headHash: p.anchor.headHash, merkleRoot: p.anchor.merkleRoot });
    expect(verifyAnchoredEntry(TENANT, p)).toMatchObject({ ok: false, method: 'self', reason: 'signature does not verify against the receipt public key' });
  });
});

describe('certificateEntryProblem', () => {
  const entry = () => clone(proofFor().entry);

  it('is null when the issuance entry names this certificate and these signed bytes', () => {
    expect(certificateEntryProblem(entry(), CERT_ID, DIGEST)).toBeNull();
  });

  it('names what is wrong otherwise', () => {
    const other = { ...entry(), action: 'proof_certificate.revoked' };
    expect(certificateEntryProblem(other, CERT_ID, DIGEST)).toBe(`chain entry is proof_certificate.revoked, not ${CERTIFICATE_ISSUED_ACTION}`);
    for (const after of [undefined, null, 'cert-0001', ['cert-0001']]) {
      expect(certificateEntryProblem({ ...entry(), after }, CERT_ID, DIGEST)).toBe('chain entry carries no certificate record');
    }
    expect(certificateEntryProblem(entry(), 'cert-0002', DIGEST)).toBe('chain entry names another certificate');
    expect(certificateEntryProblem(entry(), CERT_ID, 'e'.repeat(64))).toBe('chain entry records another payload digest (the certificate was changed after issuance)');
  });

  it('the file kind and the issuance action are the documented constants', () => {
    expect(AI_CHANGE_CERTIFICATE_KIND).toBe('ai-change-certificate');
    expect(CERTIFICATE_ISSUED_ACTION).toBe('proof_certificate.issued');
  });
});

describe('self-attested keys from a PEM', () => {
  it('anchorSigningKeyFromPem derives the same public key, and its receipts verify', () => {
    const k = anchorSigningKeyFromPem(anchorKey.privateKeyPem, 'from-pem');
    expect(k).toEqual({ keyId: 'from-pem', privateKeyPem: anchorKey.privateKeyPem, publicKey: anchorKey.publicKey });
    const st = { tenantId: TENANT, fromSeq: 0, toSeq: 0, headHash: 'a'.repeat(64), merkleRoot: 'a'.repeat(64) };
    const receipt = selfAttest(k, st, '2026-11-21T00:00:00.000Z');
    expect(receipt).toMatchObject({ method: 'self', keyId: 'from-pem', publicKey: anchorKey.publicKey, signedAt: '2026-11-21T00:00:00.000Z' });
    expect(verifySelfAttested(receipt, st)).toEqual({ ok: true });
    expect(verifySelfAttested(receipt, { ...st, toSeq: 1 })).toEqual({ ok: false, reason: 'signature does not verify against the receipt public key' });
  });

  it('a receipt whose key or signature cannot be decoded does not verify, with the decoder\'s reason', () => {
    const st = { tenantId: TENANT, fromSeq: 0, toSeq: 0, headHash: 'a'.repeat(64), merkleRoot: 'a'.repeat(64) };
    const receipt = selfAttest(anchorKey, st);
    const r = verifySelfAttested({ ...receipt, publicKey: 'x' }, st);
    expect(r.ok).toBe(false);
    expect(typeof r.reason).toBe('string');
    expect(r.reason).not.toBe('signature does not verify against the receipt public key');
  });
});
