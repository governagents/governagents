/** The DSSE encoding, signing and the statement checks. */
import { describe, expect, it } from 'bun:test';
import {
  AI_CHANGE_PREDICATE_TYPE,
  DSSE_PAYLOAD_TYPE,
  IN_TOTO_STATEMENT_TYPE,
  certificateKeyId,
  commitSubject,
  dssePae,
  envelopePayloadDigest,
  generateCertificateKey,
  releaseSubject,
  signAiChangeStatement,
  statementProblem,
  verifyAiChangeEnvelope,
  type AiChangeStatement,
} from '../src/index';

function statement(keyId: string): AiChangeStatement {
  return {
    _type: IN_TOTO_STATEMENT_TYPE,
    subject: [commitSubject('acme/web', 'A'.repeat(40))],
    predicateType: AI_CHANGE_PREDICATE_TYPE,
    predicate: {
      certificateId: 'c-1',
      issuer: { service: 'SwaYantra', tenantId: 't-1', tenantSlug: 'acme', keyId },
      issuedAt: '2026-11-20T00:00:00.000Z',
      subject: { kind: 'commit', repository: 'acme/web', commitSha: 'a'.repeat(40), releaseTag: null },
      selection: { decisionIds: ['d-1'], sessionIds: [], agentId: null, since: null, until: null },
      agents: [],
      policies: [],
      policySnapshotHashes: [],
      approvals: [],
      scans: [],
      scanSource: 'not-recorded',
      decisions: { ids: ['d-1'], count: 1, outcomes: { allowed: 1 }, firstAt: null, lastAt: null, truncated: false },
    },
  };
}

describe('provenance (DSSE, in-toto)', () => {
  it('PAE matches the DSSE specification vector', () => {
    expect(dssePae('http://example.com/HelloWorld', Buffer.from('hello world')).toString('utf8')).toBe('DSSEv1 29 http://example.com/HelloWorld 11 hello world');
  });

  it('signs and verifies; the subject digest is lower-cased; the key id is stable', () => {
    const key = generateCertificateKey();
    const keyId = certificateKeyId(key.publicKey);
    expect(keyId).toMatch(/^sycert-[0-9a-f]{16}$/);
    expect(certificateKeyId(key.publicKey)).toBe(keyId);
    const s = statement(keyId);
    expect(s.subject[0]!.digest.gitCommit).toBe('a'.repeat(40));
    const env = signAiChangeStatement(s, { keyId, privateKeyPem: key.privateKeyPem });
    expect(env.payloadType).toBe(DSSE_PAYLOAD_TYPE);
    const v = verifyAiChangeEnvelope(env, [{ keyId, publicKey: key.publicKey }]);
    expect(v.ok).toBe(true);
    if (v.ok) {
      expect(v.statement.predicate.certificateId).toBe('c-1');
      expect(v.payloadDigest).toBe(envelopePayloadDigest(env));
    }
  });

  it('refuses another key, an unknown key id, a changed payload, a wrong payload type and a non-canonical payload', () => {
    const key = generateCertificateKey();
    const keyId = certificateKeyId(key.publicKey);
    const env = signAiChangeStatement(statement(keyId), { keyId, privateKeyPem: key.privateKeyPem });
    const other = generateCertificateKey();
    expect(verifyAiChangeEnvelope(env, [{ keyId, publicKey: other.publicKey }])).toMatchObject({ ok: false });
    expect(verifyAiChangeEnvelope(env, [{ keyId: 'sycert-0000000000000000', publicKey: key.publicKey }])).toMatchObject({ ok: false, reason: 'no signature matches a known key id' });
    const changed = { ...env, payload: Buffer.from(Buffer.from(env.payload, 'base64').toString('utf8').replace('"c-1"', '"c-2"')).toString('base64') };
    expect(verifyAiChangeEnvelope(changed, [{ keyId, publicKey: key.publicKey }])).toMatchObject({ ok: false });
    expect(verifyAiChangeEnvelope({ ...env, payloadType: 'text/plain' }, [{ keyId, publicKey: key.publicKey }])).toMatchObject({ ok: false });
    expect(verifyAiChangeEnvelope({ ...env, payload: `${env.payload} ` }, [{ keyId, publicKey: key.publicKey }])).toMatchObject({ ok: false, reason: 'payload is not base64' });
  });

  it('an issuer key id that differs from the signing key is refused', () => {
    const key = generateCertificateKey();
    const keyId = certificateKeyId(key.publicKey);
    const env = signAiChangeStatement(statement('sycert-ffffffffffffffff'), { keyId, privateKeyPem: key.privateKeyPem });
    expect(verifyAiChangeEnvelope(env, [{ keyId, publicKey: key.publicKey }])).toMatchObject({ ok: false, reason: 'predicate issuer key id differs from the signing key' });
  });

  it('statement checks: type, predicate type, subjects and digests', () => {
    const s = statement('k');
    expect(statementProblem(s)).toBeNull();
    expect(statementProblem({ ...s, _type: 'x' })).toContain('_type');
    expect(statementProblem({ ...s, predicateType: 'x' })).toContain('predicateType');
    expect(statementProblem({ ...s, subject: [] })).toBe('statement has no subject');
    expect(statementProblem({ ...s, subject: [{ name: 'x', digest: { gitCommit: 'not-hex' } }] })).toContain('not a lower-case hex digest');
    expect(releaseSubject('acme/web', 'v1.0.0', null).digest.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(releaseSubject('acme/web', 'v1.0.0', 'B'.repeat(40)).digest).toEqual({ gitCommit: 'b'.repeat(40) });
  });
});
