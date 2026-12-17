/**
 * Forged certificates and the verifier's trust policy.
 *
 * A forger has neither the tenant's certificate key nor its anchor key. They make their own keys, sign any statement,
 * build a one-entry chain naming its digest and anchor it themselves (self-attested, or with an unsigned RFC 3161
 * token whose digest binds). Every forgery must fail when the auditor pins the tenant's keys, and nothing unpinned may
 * read "certificate verified":
 *
 *   - certificate key pinned, forgery signed by another key id               → failed (exit 1);
 *   - no certificate key pinned                                               → "NOT TRUSTED" (exit 2), never 0;
 *   - anchor key pinned, forgery anchored by another key                      → failed;
 *   - `--tsa-ca` given, an RFC 3161 anchor whose TSA signature does not verify → failed; `--tsa-ca` is honoured;
 *   - the genuine certificate, both keys pinned                               → verified (exit 0).
 *
 * The earlier tamper cases are repeated here with the keys pinned (certificate.test.ts keeps its own).
 */
import { describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import type { AiChangeCertificateFile } from '@governagents/anchoring';
import type { AiChangeStatement } from '@governagents/agent-identity';
import { verifyCertificate } from '../src/index';
import { SHA, build, forgerAnchor, forgerCert, pins, tenantAnchor, tenantCert } from './certificate-fixture';

describe('finding 1: forged certificates fail when the tenant keys are pinned', () => {
  it('the genuine certificate, both keys pinned: verified', () => {
    const r = verifyCertificate(build(tenantCert, tenantAnchor), pins());
    expect(r).toMatchObject({ ok: true, verdict: 'verified', integrity: { status: 'pass' }, signerTrust: { status: 'pinned' }, subject: { status: 'match' }, anchor: { status: 'verified' } });
  });

  it('a forgery signed and anchored with the forger\'s own keys fails with both tenant keys pinned', () => {
    const r = verifyCertificate(build(forgerCert, forgerAnchor), pins());
    expect(r.ok).toBe(false);
    expect(r.verdict).toBe('failed');
    expect(r.signerTrust.status).toBe('untrusted');
    expect(r.signerTrust.reason).toContain('not pinned');
  });

  it('a forgery fails with only the certificate key pinned', () => {
    const r = verifyCertificate(build(forgerCert, forgerAnchor), { trustedCertificateKeys: pins().trustedCertificateKeys });
    expect(r).toMatchObject({ ok: false, verdict: 'failed' });
  });

  it('a genuine signature anchored by a key that is not the pinned anchor key fails', () => {
    const r = verifyCertificate(build(tenantCert, forgerAnchor), pins());
    expect(r).toMatchObject({ ok: false, verdict: 'failed', anchor: { status: 'failed' } });
    expect(r.anchor.reason).toContain('not pinned');
  });

  it('nothing pinned: a valid signature is "not trusted", never "verified"', () => {
    for (const cert of [build(forgerCert, forgerAnchor), build(tenantCert, tenantAnchor)]) {
      const r = verifyCertificate(cert, {});
      expect(r.ok).toBe(false);
      expect(r.verdict).toBe('not-trusted');
      expect(r.signerTrust.status).toBe('not-pinned');
    }
  });

  it('--tsa-ca is honoured: an unsigned RFC 3161 anchor fails when the TSA signature does not verify, and passes only when it does', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sy-tsa-'));
    try {
      const ok = path.join(dir, 'openssl-ok');
      fs.writeFileSync(ok, '#!/bin/sh\necho "Verification: OK"\n', { mode: 0o755 });
      const bad = path.join(dir, 'openssl-bad');
      fs.writeFileSync(bad, '#!/bin/sh\necho "Verification: FAILED" >&2\nexit 1\n', { mode: 0o755 });
      const ca = path.join(dir, 'ca.pem');
      fs.writeFileSync(ca, 'not a real CA');
      const cert = build(tenantCert, 'rfc3161-unsigned');
      const pinnedCert = { trustedCertificateKeys: pins().trustedCertificateKeys, expectSubject: pins().expectSubject, requireAnchor: true };
      expect(verifyCertificate(cert, { ...pinnedCert, tsaCaFile: ca, opensslBin: bad })).toMatchObject({ ok: false, verdict: 'failed', anchor: { status: 'failed' } });
      expect(verifyCertificate(cert, { ...pinnedCert, tsaCaFile: ca, opensslBin: ok })).toMatchObject({ ok: true, verdict: 'verified', anchor: { status: 'verified', trust: 'tsa-verified' } });
      // Without --tsa-ca the TSA signature is not checked: R2-07, that is no trusted evidence, so a required anchor fails,
      // and without the requirement the anchor reads "unverified" (the certificate key is pinned).
      expect(verifyCertificate(cert, pinnedCert)).toMatchObject({ verdict: 'failed', anchor: { status: 'failed', trust: 'tsa-signature-unverified' } });
      expect(verifyCertificate(cert, { ...pinnedCert, requireAnchor: false })).toMatchObject({ verdict: 'verified', anchor: { status: 'unverified', trust: 'tsa-signature-unverified' } });
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('finding 1: the earlier tamper cases, with the tenant keys pinned', () => {
  const reencode = (file: AiChangeCertificateFile, change: (s: AiChangeStatement) => void): AiChangeCertificateFile => {
    const out = JSON.parse(JSON.stringify(file)) as AiChangeCertificateFile;
    const s = JSON.parse(Buffer.from(out.envelope.payload, 'base64').toString('utf8')) as AiChangeStatement;
    change(s);
    out.envelope.payload = Buffer.from(JSON.stringify(s), 'utf8').toString('base64');
    return out;
  };
  const good = build(tenantCert, tenantAnchor);

  it('a changed statement, a forged signature, a swapped signer, a changed chain entry and a broken Merkle path each fail', () => {
    const cases: AiChangeCertificateFile[] = [
      reencode(good, (s) => { s.predicate.approvals = []; }),
      reencode(good, (s) => { s.subject[0]!.digest.gitCommit = 'b'.repeat(40); }),
      (() => { const c = JSON.parse(JSON.stringify(good)) as AiChangeCertificateFile; const sig = Buffer.from(c.envelope.signatures[0]!.sig, 'base64'); sig[0] = sig[0]! ^ 0xff; c.envelope.signatures[0]!.sig = sig.toString('base64'); return c; })(),
      { ...good, signer: { keyId: forgerCert.keyId, alg: 'ed25519', publicKey: forgerCert.publicKey } },
      (() => { const c = JSON.parse(JSON.stringify(good)) as AiChangeCertificateFile; (c.anchor!.entry.after as Record<string, unknown>).payloadDigest = '0'.repeat(64); return c; })(),
      (() => { const c = JSON.parse(JSON.stringify(good)) as AiChangeCertificateFile; c.anchor!.anchor.merkleRoot = 'e'.repeat(64); return c; })(),
      { ...good, tenantId: '11111111-2222-4333-8444-555555555555' },
    ];
    for (const c of cases) expect(verifyCertificate(c, pins())).toMatchObject({ ok: false, verdict: 'failed' });
  });

  it('a pin for the certificate\'s key id with another key is a mismatch', () => {
    expect(verifyCertificate(good, pins({ trustedCertificateKeys: [{ keyId: tenantCert.keyId, publicKey: forgerCert.publicKey }] }))).toMatchObject({ ok: false, verdict: 'failed', signerTrust: { status: 'mismatch' } });
  });
});

describe('finding 1: the CLI exit codes', () => {
  it('0 verified with both keys pinned; 1 for a forgery with them pinned; 2 when nothing is pinned', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sy-forge-cli-'));
    try {
      const bin = path.resolve(import.meta.dir, '..', 'bin', 'governagents-verify.ts');
      const run = (cert: AiChangeCertificateFile, ...args: string[]) => {
        const f = path.join(dir, `${Math.random().toString(36).slice(2)}.json`);
        fs.writeFileSync(f, JSON.stringify(cert));
        return spawnSync(process.execPath, [bin, f, ...args], { encoding: 'utf8' });
      };
      const pinArgs = ['--trust-cert-key', `${tenantCert.keyId}=${tenantCert.publicKey}`, '--trust-self-key', `${tenantAnchor.keyId}=${tenantAnchor.publicKey}`, '--require-anchor', '--expect-subject', `acme/web@${SHA}`];
      const ok = run(build(tenantCert, tenantAnchor), ...pinArgs);
      expect(ok.status).toBe(0);
      expect(ok.stdout).toContain('RESULT: certificate verified');
      const forged = run(build(forgerCert, forgerAnchor), ...pinArgs);
      expect(forged.status).toBe(1);
      expect(forged.stdout).toContain('RESULT: FAILED');
      const unpinned = run(build(tenantCert, tenantAnchor), '--expect-subject', `acme/web@${SHA}`);
      expect(unpinned.status).toBe(2);
      expect(unpinned.stdout).toContain('RESULT: NOT TRUSTED');
      expect(unpinned.stdout).toContain('SIGNER TRUST: NOT VERIFIED');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
