/**
 * For certificate verification:
 *
 *   - trust comes from an independently pinned signer key plus the expected subject (repository and commit or release);
 *   - an attached key alone never produces a trusted result;
 *   - integrity, signer trust, subject match and anchor status are four distinct results.
 *
 * Covered: a missing pin, a mismatched pin, the wrong repository, the wrong commit, a missing expected subject, a
 * tampered payload, and a valid, trusted certificate with all four results green; the same through the CLI.
 */
import { describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { certificateExitCode, parseExpectedSubject, verifyCertificate, type CertificateReport } from '../src/index';
import { SHA, build, forgerCert, pins, tenantAnchor, tenantCert } from './certificate-fixture';

const good = build(tenantCert, tenantAnchor);
const statuses = (r: CertificateReport) => ({ integrity: r.integrity.status, signerTrust: r.signerTrust.status, subject: r.subject.status, anchor: r.anchor.status });

describe('certificate verification: four distinct results', () => {
  it('a valid, trusted certificate: all four green, verified, exit 0', () => {
    const r = verifyCertificate(good, pins());
    expect(statuses(r)).toEqual({ integrity: 'pass', signerTrust: 'pinned', subject: 'match', anchor: 'verified' });
    expect(r).toMatchObject({ verdict: 'verified', ok: true, subject: { signed: `acme/web@${SHA}`, expected: `acme/web@${SHA}` } });
    expect(certificateExitCode(r)).toBe(0);
  });

  it('a missing pin: the file is intact and the subject matches, but the attached key alone is never trusted (exit 2)', () => {
    const r = verifyCertificate(good, pins({ trustedCertificateKeys: [] }));
    expect(statuses(r)).toEqual({ integrity: 'pass', signerTrust: 'not-pinned', subject: 'match', anchor: 'verified' });
    expect(r.verdict).toBe('not-trusted');
    expect(certificateExitCode(r)).toBe(2);
    // The same holds for a forger's certificate: intact, never trusted.
    expect(verifyCertificate(build(forgerCert, tenantAnchor), pins({ trustedCertificateKeys: [] })).verdict).toBe('not-trusted');
  });

  it('a mismatched pin: integrity still reports the file intact; signer trust fails (exit 1)', () => {
    const r = verifyCertificate(good, pins({ trustedCertificateKeys: [{ keyId: tenantCert.keyId, publicKey: forgerCert.publicKey }] }));
    expect(statuses(r)).toEqual({ integrity: 'pass', signerTrust: 'mismatch', subject: 'match', anchor: 'verified' });
    expect(r.verdict).toBe('failed');
    expect(certificateExitCode(r)).toBe(1);
  });

  it('a signature by a key that is not among the pins: signer trust fails as untrusted', () => {
    const r = verifyCertificate(build(forgerCert, tenantAnchor), pins());
    expect(r.integrity.status).toBe('pass');
    expect(r.signerTrust.status).toBe('untrusted');
    expect(r.verdict).toBe('failed');
  });

  it('the wrong repository and the wrong commit: subject fails, everything else green (exit 1)', () => {
    for (const expected of [`acme/api@${SHA}`, `acme/web@${'b'.repeat(40)}`]) {
      const r = verifyCertificate(good, pins({ expectSubject: parseExpectedSubject(expected) }));
      expect(statuses(r)).toEqual({ integrity: 'pass', signerTrust: 'pinned', subject: 'mismatch', anchor: 'verified' });
      expect(r.subject.expected).toBe(expected);
      expect(r.verdict).toBe('failed');
      expect(certificateExitCode(r)).toBe(1);
    }
  });

  it('no expected subject: the subject is not checked, so a pinned certificate is still not trusted (exit 2)', () => {
    const r = verifyCertificate(good, pins({ expectSubject: null }));
    expect(statuses(r)).toEqual({ integrity: 'pass', signerTrust: 'pinned', subject: 'not-checked', anchor: 'verified' });
    expect(r.verdict).toBe('not-trusted');
    expect(certificateExitCode(r)).toBe(2);
  });

  it('a tampered payload: integrity fails; nothing about it is trusted (exit 1)', () => {
    const c = JSON.parse(JSON.stringify(good)) as typeof good;
    const payload = Buffer.from(c.envelope.payload, 'base64');
    const at = payload.indexOf(Buffer.from(SHA));
    payload[at] = 'e'.charCodeAt(0);
    c.envelope.payload = payload.toString('base64');
    const r = verifyCertificate(c, pins());
    expect(r.integrity.status).toBe('fail');
    expect(r.integrity.reason).toContain('signature does not verify');
    expect(r.signerTrust.status).not.toBe('pinned');
    expect(r.subject.status).toBe('not-checked');
    // The anchor recorded the original payload's digest, so it does not cover this one either.
    expect(r.anchor.status).toBe('failed');
    expect(r.verdict).toBe('failed');
  });

  it('the CLI prints the four results on their own lines and exits 0, 2 or 1', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sy-results-cli-'));
    try {
      const bin = path.resolve(import.meta.dir, '..', 'bin', 'governagents-verify.ts');
      const f = path.join(dir, 'certificate.json');
      fs.writeFileSync(f, JSON.stringify(good));
      const pinArgs = ['--trust-cert-key', `${tenantCert.keyId}=${tenantCert.publicKey}`, '--trust-self-key', `${tenantAnchor.keyId}=${tenantAnchor.publicKey}`, '--require-anchor'];
      const run = (...args: string[]) => spawnSync(process.execPath, [bin, f, ...args], { encoding: 'utf8' });
      const ok = run(...pinArgs, '--expect-subject', `acme/web@${SHA}`);
      expect(ok.status).toBe(0);
      for (const line of ['INTEGRITY: PASS', 'SIGNER TRUST: PASS', 'SUBJECT: PASS', 'ANCHOR: PASS', 'RESULT: certificate verified']) expect(ok.stdout).toContain(line);
      const noSubject = run(...pinArgs);
      expect(noSubject.status).toBe(2);
      expect(noSubject.stdout).toContain('SUBJECT: NOT CHECKED');
      expect(noSubject.stdout).toContain('RESULT: NOT TRUSTED');
      const noPin = run('--expect-subject', `acme/web@${SHA}`);
      expect(noPin.status).toBe(2);
      expect(noPin.stdout).toContain('SIGNER TRUST: NOT VERIFIED');
      const wrongRepo = run(...pinArgs, '--expect-subject', `acme/api@${SHA}`);
      expect(wrongRepo.status).toBe(1);
      expect(wrongRepo.stdout).toContain('SUBJECT: FAIL');
      expect(wrongRepo.stdout).toContain('INTEGRITY: PASS');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
