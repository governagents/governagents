/**
 * Shared test fixture: a certificate signed by a chosen key, its issuance anchored self-attested or with an unsigned
 * RFC 3161 token, and the tenant's and a forger's keys. Used by the forgery and expectation tests.
 */
import * as crypto from 'node:crypto';
import {
  AI_CHANGE_CERTIFICATE_KIND,
  CERTIFICATE_ISSUED_ACTION,
  anchoredEntryFromBundle,
  buildUnsignedTimeStampResp,
  generateAnchorSigningKey,
  lineHashFor,
  merkleRoot,
  parseTimeStampResp,
  selfAttest,
  ZERO_HASH,
  type AiChangeCertificateFile,
  type AnchorReceipt,
  type AnchorSigningKey,
  type BundleEntry,
  type EvidenceBundle,
} from '@governagents/anchoring';
import { AI_CHANGE_PREDICATE_TYPE, IN_TOTO_STATEMENT_TYPE, certificateKeyId, commitSubject, envelopePayloadDigest, generateCertificateKey, signAiChangeStatement, type AiChangeStatement } from '@governagents/agent-identity';
import { parseExpectedSubject, type CertificateVerifyOptions } from '../src/index';

export const TENANT = '0b6a1f2e-6c1d-4a4b-9a7e-2f3c4d5e6f70';
export const CERT = '5f0e2a3b-1c4d-4e5f-8a9b-0c1d2e3f4a5b';
export const SHA = 'a'.repeat(40);

export type Key = { keyId: string; publicKey: string; privateKeyPem: string };
export const certKey = (): Key => { const k = generateCertificateKey(); return { keyId: certificateKeyId(k.publicKey), ...k }; };

export function statement(keyId: string, over: (s: AiChangeStatement) => void = () => {}): AiChangeStatement {
  const s: AiChangeStatement = {
    _type: IN_TOTO_STATEMENT_TYPE,
    subject: [commitSubject('acme/web', SHA)],
    predicateType: AI_CHANGE_PREDICATE_TYPE,
    predicate: {
      certificateId: CERT,
      issuer: { service: 'SwaYantra', tenantId: TENANT, tenantSlug: 'acme', keyId },
      issuedAt: '2026-11-20T10:00:00.000Z',
      subject: { kind: 'commit', repository: 'acme/web', commitSha: SHA, releaseTag: null },
      selection: { decisionIds: [], sessionIds: ['s-1'], agentId: null, since: null, until: null },
      agents: [], policies: [], policySnapshotHashes: [],
      approvals: [{ approvalId: 'ap-1', status: 'approved', decidedAt: null, requiredApprovals: 1, emergencyAccess: false, approvers: [{ approverId: 'apr-0123456789abcdef0123', role: 'admin', vote: 'approve', factor: 'webauthn', at: '2026-11-20T09:59:00.000Z' }] }],
      scans: [], scanSource: 'not-recorded',
      decisions: { ids: ['d-1'], count: 1, outcomes: { allowed: 1 }, firstAt: null, lastAt: null, truncated: false },
    },
  };
  over(s);
  return s;
}

/** How the fixture anchors the issuance: self-attested with a key, an unsigned RFC 3161 token, or a "Rekor" receipt signed by a key. */
export type FixtureAnchor = AnchorSigningKey | 'rfc3161-unsigned' | { rekor: AnchorSigningKey };

function receiptFor(anchor: FixtureAnchor, st: { tenantId: string; fromSeq: number; toSeq: number; headHash: string; merkleRoot: string }): AnchorReceipt {
  if (anchor === 'rfc3161-unsigned') {
    const parsed = parseTimeStampResp(buildUnsignedTimeStampResp(st.merkleRoot));
    return { method: 'rfc3161', tsaUrl: 'https://tsa.forger.example', tokenBase64: parsed.token!.toString('base64'), genTime: parsed.tstInfo!.genTime, serialNumber: parsed.tstInfo!.serialNumber, policyOid: parsed.tstInfo!.policyOid, messageImprintHex: parsed.tstInfo!.messageImprintHex } as AnchorReceipt;
  }
  if ('rekor' in anchor) {
    // A receipt anyone can make: a signature over the root with a key of their own, attached to the receipt.
    const priv = crypto.createPrivateKey({ key: anchor.rekor.privateKeyPem, format: 'pem' });
    return { method: 'rekor', rekorUrl: 'https://rekor.forger.example', uuid: 'forged-uuid', logIndex: 1, logId: null, integratedTime: 1_790_000_000, signature: crypto.sign(null, Buffer.from(st.merkleRoot, 'hex'), priv).toString('base64'), publicKeyPem: crypto.createPublicKey(priv).export({ format: 'pem', type: 'spki' }).toString(), hashHex: st.merkleRoot } as AnchorReceipt;
  }
  return selfAttest(anchor, st);
}

/** A certificate signed with `signer`, its issuance anchored by `anchor`, optionally with witnesses over the same root. */
export function build(signer: Key, anchor: FixtureAnchor, over?: (s: AiChangeStatement) => void, opts: { witnesses?: FixtureAnchor[] } = {}): AiChangeCertificateFile {
  const envelope = signAiChangeStatement(statement(signer.keyId, over), { keyId: signer.keyId, privateKeyPem: signer.privateKeyPem });
  const e: BundleEntry = { hash_version: 2, seq: 0, ts: new Date(1_790_000_000_000).toISOString(), tenant_id: TENANT, actor: 'user:u-1', role: 'admin', action: CERTIFICATE_ISSUED_ACTION, resource: `proof_certificate:${CERT}`, request_id: 'r0', status: 201, before_hash: ZERO_HASH, after_hash: ZERO_HASH, prev_hash: ZERO_HASH, line_hash: '', after: { certificateId: CERT, payloadDigest: envelopePayloadDigest(envelope), keyId: signer.keyId } };
  e.line_hash = lineHashFor(e);
  const root = merkleRoot([e.line_hash]);
  const st = { tenantId: TENANT, fromSeq: 0, toSeq: 0, headHash: e.line_hash, merkleRoot: root };
  const receipt = receiptFor(anchor, st);
  const witnesses = (opts.witnesses ?? []).map((w) => receiptFor(w, st));
  const bundle: EvidenceBundle = { version: 1, kind: 'audit-chain-bundle', tenantId: TENANT, generatedAt: new Date().toISOString(), range: { fromSeq: 0, toSeq: 0 }, priorHash: ZERO_HASH, entries: [e], anchors: [{ ...st, leafCount: 1, method: receipt.method, receipt, anchoredAt: new Date().toISOString(), ...(witnesses.length ? { witnesses } : {}) }] };
  const proof = anchoredEntryFromBundle(bundle, 0)!;
  return { kind: AI_CHANGE_CERTIFICATE_KIND, version: 1, certificateId: CERT, tenantId: TENANT, tenantSlug: 'acme', issuedAt: '2026-11-20T10:00:00.000Z', envelope, signer: { keyId: signer.keyId, alg: 'ed25519', publicKey: signer.publicKey }, anchorStatus: 'anchored', anchor: proof, exportedAt: new Date().toISOString() };
}

// The tenant's real keys, which the auditor obtained from the console and pins.
export const tenantCert = certKey();
export const tenantAnchor = generateAnchorSigningKey('tenant-anchor');
export const pins = (extra: Partial<CertificateVerifyOptions> = {}): CertificateVerifyOptions => ({
  trustedCertificateKeys: [{ keyId: tenantCert.keyId, publicKey: tenantCert.publicKey }],
  trustedSelfAttestationKeys: [{ keyId: tenantAnchor.keyId, publicKey: tenantAnchor.publicKey }],
  requireAnchor: true,
  // Trust needs the expected subject as well as the pinned key.
  expectSubject: parseExpectedSubject(`acme/web@${SHA}`),
  ...extra,
});

// The forger's own keys.
export const forgerCert = certKey();
export const forgerAnchor = generateAnchorSigningKey('forger-anchor');
