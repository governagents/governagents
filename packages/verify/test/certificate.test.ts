/**
 * A proof certificate verifies offline, and every tampered variant fails.
 *
 * The fixture is built the way the control plane builds one (packages/tenant/src/proof-certificates.ts): an
 * in-toto statement signed into a DSSE envelope with the tenant's Ed25519 key, one verbose audit-chain entry
 * (`proof_certificate.issued`) recording the certificate id and payload digest, a self-attested anchor over the
 * segment, and the entry's Merkle path. The CLI is run as a separate process for the exit codes.
 */
import { describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  AI_CHANGE_CERTIFICATE_KIND,
  CERTIFICATE_ISSUED_ACTION,
  anchoredEntryFromBundle,
  generateAnchorSigningKey,
  lineHashFor,
  merkleRoot,
  selfAttest,
  ZERO_HASH,
  type AiChangeCertificateFile,
  type BundleEntry,
  type EvidenceBundle,
} from '@governagents/anchoring';
import {
  AI_CHANGE_PREDICATE_TYPE,
  AI_CHANGE_PREDICATE_TYPE_V1,
  IN_TOTO_STATEMENT_TYPE,
  certificateKeyId,
  commitSubject,
  envelopePayloadDigest,
  generateCertificateKey,
  signAiChangeStatement,
  type AiChangeStatement,
} from '@governagents/agent-identity';
import { formatCertificateReport, parseExpectedSubject, verifyCertificate } from '../src/index';

/** Trust needs the pinned key plus the expected subject; the fixture is for acme/web at SHA. */
const expectSubject = () => parseExpectedSubject(`acme/web@${SHA}`);

const TENANT = '0b6a1f2e-6c1d-4a4b-9a7e-2f3c4d5e6f70';
const CERT = '5f0e2a3b-1c4d-4e5f-8a9b-0c1d2e3f4a5b';
const SHA = 'a'.repeat(40);

function statementFor(keyId: string, certificateId = CERT): AiChangeStatement {
  return {
    _type: IN_TOTO_STATEMENT_TYPE,
    subject: [commitSubject('acme/web', SHA)],
    predicateType: AI_CHANGE_PREDICATE_TYPE,
    predicate: {
      certificateId,
      issuer: { service: 'SwaYantra', tenantId: TENANT, tenantSlug: 'acme', keyId },
      issuedAt: '2026-11-20T10:00:00.000Z',
      subject: { kind: 'commit', repository: 'acme/web', commitSha: SHA, releaseTag: null },
      selection: { decisionIds: [], sessionIds: ['s-1'], agentId: null, since: null, until: null },
      agents: [{ agentId: 'ag-1', agentSlug: 'claude-laptop', runtimes: ['claude-code'], keyFingerprints: ['ed25519:0123456789abcdef'], decisions: 2 }],
      policies: [{ policyId: 'p-1', slug: 'coding-agent-floor', version: 3, modes: ['enforce'], decisions: 2 }],
      policySnapshotHashes: ['b'.repeat(64)],
      approvals: [{ approvalId: 'ap-1', status: 'approved', decidedAt: '2026-11-20T09:59:00.000Z', requiredApprovals: 1, emergencyAccess: false, approvers: [{ approverId: 'apr-0123456789abcdef0123', role: 'admin', vote: 'approve', factor: 'webauthn', at: '2026-11-20T09:59:00.000Z' }] }],
      scans: [{ scanner: 'secrets', kind: 'rule', status: 'passed', findings: 0, ref: null, at: '2026-11-20T09:58:00.000Z' }],
      scanSource: 'recorded',
      decisions: { ids: ['d-1', 'd-2'], count: 2, outcomes: { allowed: 1, gated: 1 }, firstAt: '2026-11-20T09:50:00.000Z', lastAt: '2026-11-20T09:59:30.000Z', truncated: false },
    },
  };
}

function chain(entriesAfter: Array<Record<string, unknown> | null>, action: (i: number) => string): BundleEntry[] {
  const out: BundleEntry[] = [];
  let prev = ZERO_HASH;
  entriesAfter.forEach((after, seq) => {
    const e: BundleEntry = { hash_version: 2, seq, ts: new Date(1_790_000_000_000 + seq).toISOString(), tenant_id: TENANT, actor: 'user:u-1', role: 'admin', action: action(seq), resource: `proof_certificate:${CERT}`, request_id: `r${seq}`, status: 201, before_hash: ZERO_HASH, after_hash: ZERO_HASH, prev_hash: prev, line_hash: '', ...(after ? { after } : {}) };
    e.line_hash = lineHashFor(e);
    out.push(e);
    prev = e.line_hash;
  });
  return out;
}

function fixture(opts: { anchored?: boolean } = {}) {
  const key = generateCertificateKey();
  const keyId = certificateKeyId(key.publicKey);
  const envelope = signAiChangeStatement(statementFor(keyId), { keyId, privateKeyPem: key.privateKeyPem });
  const digest = envelopePayloadDigest(envelope);
  // Five entries, the certificate's third, so the Merkle path has three levels.
  const entries = chain([null, { other: true }, { certificateId: CERT, payloadDigest: digest, keyId, subject: 'acme/web' }, null, { x: 1 }], (i) => (i === 2 ? CERTIFICATE_ISSUED_ACTION : 'policy.published'));
  const anchorKey = generateAnchorSigningKey('anchor-test');
  const leaves = entries.map((e) => e.line_hash);
  const statement = { tenantId: TENANT, fromSeq: 0, toSeq: 4, headHash: leaves[4]!, merkleRoot: merkleRoot(leaves) };
  const bundle: EvidenceBundle = { version: 1, kind: 'audit-chain-bundle', tenantId: TENANT, generatedAt: new Date().toISOString(), range: { fromSeq: 0, toSeq: 4 }, priorHash: ZERO_HASH, entries, anchors: [{ ...statement, leafCount: 5, method: 'self', receipt: selfAttest(anchorKey, statement), anchoredAt: new Date().toISOString() }] };
  const anchor = opts.anchored === false ? null : anchoredEntryFromBundle(bundle, 2);
  const file: AiChangeCertificateFile = {
    kind: AI_CHANGE_CERTIFICATE_KIND,
    version: 1,
    certificateId: CERT,
    tenantId: TENANT,
    tenantSlug: 'acme',
    issuedAt: '2026-11-20T10:00:00.000Z',
    envelope,
    signer: { keyId, alg: 'ed25519', publicKey: key.publicKey },
    anchorStatus: anchor ? 'anchored' : 'pending',
    anchor,
    exportedAt: new Date().toISOString(),
  };
  return { file, key, keyId, anchorKey };
}

const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

function reencode(file: AiChangeCertificateFile, change: (s: AiChangeStatement) => void): AiChangeCertificateFile {
  const out = clone(file);
  const s = JSON.parse(Buffer.from(out.envelope.payload, 'base64').toString('utf8')) as AiChangeStatement;
  change(s);
  out.envelope.payload = Buffer.from(JSON.stringify(s), 'utf8').toString('base64');
  return out;
}

describe('proof certificates: offline verification', () => {
  it('a certificate verifies with the tenant key pinned and the subject expected: integrity, signer, subject and anchor', () => {
    const { file, keyId, key, anchorKey } = fixture();
    // Without a pin a valid signature is only "not trusted", never "verified".
    expect(verifyCertificate(file, { expectSubject: expectSubject() })).toMatchObject({ ok: false, verdict: 'not-trusted', integrity: { status: 'pass' }, signerTrust: { status: 'not-pinned' } });
    expect(formatCertificateReport(verifyCertificate(file, { expectSubject: expectSubject() }))).toContain('RESULT: NOT TRUSTED');
    // R2-07: a self anchor counts as verified only with its key pinned; without the pin it is "unverified".
    expect(verifyCertificate(file, { trustedCertificateKeys: [{ keyId, publicKey: key.publicKey }], expectSubject: expectSubject() }).anchor).toMatchObject({ status: 'unverified', trust: 'attached-key-untrusted' });
    const r = verifyCertificate(file, { trustedCertificateKeys: [{ keyId, publicKey: key.publicKey }], trustedSelfAttestationKeys: [{ keyId: anchorKey.keyId, publicKey: anchorKey.publicKey }], expectSubject: expectSubject() });
    expect(r.ok).toBe(true);
    expect(r.integrity).toMatchObject({ status: 'pass', keyId });
    expect(r.signerTrust).toMatchObject({ status: 'pinned', keyId });
    expect(r.subject).toMatchObject({ status: 'match', signed: `acme/web@${SHA}` });
    expect(r.statement).toMatchObject({ decisions: 2, approvals: 1, scans: 1 });
    expect(r.anchor.status).toBe('verified');
    const text = formatCertificateReport(r);
    expect(text).toContain('INTEGRITY: PASS');
    expect(text).toContain('ANCHOR: PASS — verified via self');
    expect(text).toContain('RESULT: certificate verified');
  });

  it('pinning the tenant key: the right key is pinned, a different key under the same id is a mismatch', () => {
    const { file, keyId, key } = fixture();
    expect(verifyCertificate(file, { trustedCertificateKeys: [{ keyId, publicKey: key.publicKey }], expectSubject: expectSubject() })).toMatchObject({ ok: true, signerTrust: { status: 'pinned' } });
    const other = generateCertificateKey();
    const wrong = verifyCertificate(file, { trustedCertificateKeys: [{ keyId, publicKey: other.publicKey }], expectSubject: expectSubject() });
    expect(wrong.ok).toBe(false);
    expect(wrong.verdict).toBe('failed');
    expect(wrong.signerTrust.status).toBe('mismatch');
  });

  it('tampering with the signed statement fails: a changed approver, an added decision, another commit', () => {
    const { file } = fixture();
    for (const change of [
      (s: AiChangeStatement) => { s.predicate.approvals[0]!.approvers[0]!.approverId = 'apr-ffffffffffffffffffff'; },
      (s: AiChangeStatement) => { s.predicate.decisions.ids.push('d-forged'); s.predicate.decisions.count = 3; },
      (s: AiChangeStatement) => { s.subject[0]!.digest.gitCommit = 'b'.repeat(40); },
      (s: AiChangeStatement) => { s.predicate.scans[0]!.status = 'passed'; s.predicate.scans.push({ scanner: 'sast', kind: 'ai', status: 'passed', findings: 0, ref: null, at: null }); },
    ]) {
      const r = verifyCertificate(reencode(file, change));
      expect(r.ok).toBe(false);
      expect(r.integrity.status).toBe('fail');
      expect(r.integrity.reason).toContain('signature does not verify');
    }
  });

  it('a forged signature, a swapped signer key and a re-signed statement under another key fail', () => {
    const { file } = fixture();
    const badSig = clone(file);
    const sig = Buffer.from(badSig.envelope.signatures[0]!.sig, 'base64');
    sig[0] = sig[0]! ^ 0xff;
    badSig.envelope.signatures[0]!.sig = sig.toString('base64');
    expect(verifyCertificate(badSig).ok).toBe(false);

    // An attacker re-signs a changed statement with their own key and attaches it: the attached key verifies the
    // signature, but the payload digest no longer matches the anchored chain entry, and pinning names the real key.
    const attacker = generateCertificateKey();
    const attackerId = certificateKeyId(attacker.publicKey);
    const forged = clone(file);
    const s = statementFor(attackerId);
    s.predicate.approvals = [];
    forged.envelope = signAiChangeStatement(s, { keyId: attackerId, privateKeyPem: attacker.privateKeyPem });
    forged.signer = { keyId: attackerId, alg: 'ed25519', publicKey: attacker.publicKey };
    const r = verifyCertificate(forged);
    expect(r.ok).toBe(false);
    expect(r.anchor).toMatchObject({ status: 'failed' });
    expect(r.anchor.reason).toContain('another payload digest');
    const pinned = verifyCertificate(forged, { trustedCertificateKeys: [{ keyId: file.signer.keyId, publicKey: file.signer.publicKey }] });
    expect(pinned.signerTrust.status).toBe('untrusted');
    expect(pinned).toMatchObject({ ok: false, verdict: 'failed' });
  });

  it('tampering with the anchor proof fails: the chain entry, the Merkle path, the receipt, another certificate', () => {
    const { file } = fixture();
    const entry = clone(file);
    (entry.anchor!.entry.after as Record<string, unknown>).payloadDigest = 'c'.repeat(64);
    expect(verifyCertificate(entry)).toMatchObject({ ok: false, anchor: { status: 'failed', reason: 'chain entry line_hash mismatch (content modified)' } });

    const path0 = clone(file);
    path0.anchor!.proof[0]!.hash = 'd'.repeat(64);
    expect(verifyCertificate(path0).anchor.reason).toBe('Merkle path does not lead to the anchor root');

    const shortPath = clone(file);
    shortPath.anchor!.proof.pop();
    expect(verifyCertificate(shortPath).anchor.reason).toBe('Merkle path length does not match the anchor size');

    const receipt = clone(file);
    receipt.anchor!.anchor.merkleRoot = 'e'.repeat(64);
    expect(verifyCertificate(receipt).ok).toBe(false);

    const otherTenant = clone(file);
    otherTenant.tenantId = '11111111-2222-4333-8444-555555555555';
    expect(verifyCertificate(otherTenant).ok).toBe(false);

    // A real anchored entry, but for a different certificate (the entry before it in the chain).
    const { file: other } = fixture();
    const swapped = clone(file);
    swapped.anchor = other.anchor;
    expect(verifyCertificate(swapped).ok).toBe(false);
  });

  it('a v1 certificate (issued before pseudonymous approvers, approvers by user id and email) still verifies; an unknown predicate type does not', () => {
    const key = generateCertificateKey();
    const keyId = certificateKeyId(key.publicKey);
    const v1 = statementFor(keyId);
    v1.predicateType = AI_CHANGE_PREDICATE_TYPE_V1;
    v1.predicate.approvals[0]!.approvers = [{ userId: 'u-1', email: 'lead@acme.test', vote: 'approve', factor: 'webauthn', at: '2026-11-20T09:59:00.000Z' }];
    const { file } = fixture({ anchored: false });
    const signed = { ...file, envelope: signAiChangeStatement(v1, { keyId, privateKeyPem: key.privateKeyPem }), signer: { keyId, alg: 'ed25519' as const, publicKey: key.publicKey } };
    expect(verifyCertificate(signed, { trustedCertificateKeys: [{ keyId, publicKey: key.publicKey }], expectSubject: expectSubject() })).toMatchObject({ ok: true, integrity: { status: 'pass' }, statement: { approvals: 1 } });
    const unknown = statementFor(keyId);
    (unknown as { predicateType: string }).predicateType = 'https://swayantra.dev/attestations/ai-change/v9';
    const bad = { ...file, envelope: signAiChangeStatement(unknown, { keyId, privateKeyPem: key.privateKeyPem }), signer: { keyId, alg: 'ed25519' as const, publicKey: key.publicKey } };
    expect(verifyCertificate(bad)).toMatchObject({ ok: false });
  });

  it('a default (v2) certificate names approvers by a pseudonymous id and role, never by email, and verifies offline', () => {
    const { file } = fixture();
    const payload = Buffer.from(file.envelope.payload, 'base64').toString('utf8');
    expect(payload).toContain(AI_CHANGE_PREDICATE_TYPE);
    expect(payload).toContain('"approverId":"apr-0123456789abcdef0123"');
    expect(payload).not.toContain('@');
    expect(verifyCertificate(file, { trustedCertificateKeys: [{ keyId: file.signer.keyId, publicKey: file.signer.publicKey }], expectSubject: expectSubject() }).ok).toBe(true);
  });

  it('an unanchored certificate is pending: it passes (pinned) by default and fails with requireAnchor', () => {
    const { file, keyId, key } = fixture({ anchored: false });
    const pin = { trustedCertificateKeys: [{ keyId, publicKey: key.publicKey }], expectSubject: expectSubject() };
    expect(verifyCertificate(file, pin)).toMatchObject({ ok: true, anchor: { status: 'pending' } });
    expect(verifyCertificate(file, { ...pin, requireAnchor: true })).toMatchObject({ ok: false, anchor: { status: 'failed' } });
  });

  it('the CLI exits 0 for a good certificate and 1 for a tampered one, and pins with --trust-cert-key', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sy-cert-test-'));
    try {
      const { file, keyId, key } = fixture();
      const good = path.join(dir, 'good.json');
      fs.writeFileSync(good, JSON.stringify(file));
      const bad = path.join(dir, 'bad.json');
      fs.writeFileSync(bad, JSON.stringify(reencode(file, (s) => { s.predicate.policies = []; })));
      const bin = path.resolve(import.meta.dir, '..', 'bin', 'governagents-verify.ts');
      const run = (...args: string[]) => spawnSync(process.execPath, [bin, ...args], { encoding: 'utf8' });
      const ok = run(good, '--trust-cert-key', `${keyId}=${key.publicKey}`, '--expect-subject', `acme/web@${SHA}`);
      expect(ok.status).toBe(0);
      expect(ok.stdout).toContain('SIGNER TRUST: PASS');
      const failed = run(bad);
      expect(failed.status).toBe(1);
      expect(failed.stdout).toContain('RESULT: FAILED');
      const json = run(good, '--json', '--trust-cert-key', `${keyId}=${key.publicKey}`, '--expect-subject', `acme/web@${SHA}`);
      expect(JSON.parse(json.stdout)).toMatchObject({ ok: true, verdict: 'verified', certificateId: CERT });
      // Nothing pinned, or no expected subject: exit 2, not trusted.
      expect(run(good, '--expect-subject', `acme/web@${SHA}`).status).toBe(2);
      expect(run(good, '--trust-cert-key', `${keyId}=${key.publicKey}`).status).toBe(2);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
