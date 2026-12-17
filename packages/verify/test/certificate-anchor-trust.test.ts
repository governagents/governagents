/**
 * Reviewer 2, R2-07 (medium): the anchor's trust must not depend on the method the certificate file names.
 *
 * Before: self pins were enforced only for a "self" anchor, the TSA was checked only for "rfc3161" with --tsa-ca, and a
 * "Rekor" receipt was checked against the key attached to it, without inclusion. So a legitimately signed certificate
 * with a fabricated issuance entry and root and a "Rekor" receipt signed by the attacker's own key read as an anchor
 * "verified", even with --require-anchor and self pins.
 *
 * Now evidence counts only when it is independently trusted: a self-attestation by a pinned key, or an RFC 3161 token
 * that `openssl ts -verify` accepts against --tsa-ca, on the receipt or a witness. Rekor receipts carry no inclusion
 * proof, so this verifier never counts one. Anything else is "unverified": it fails when an anchor is required or
 * anchor keys are pinned, and otherwise shows as its own status (integrity, signer trust and subject stay apart).
 */
import { describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { generateAnchorSigningKey, type AiChangeCertificateFile } from '@governagents/anchoring';
import { certificateExitCode, verifyCertificate, type CertificateReport, type CertificateVerifyOptions } from '../src/index';
import { SHA, build, forgerAnchor, pins, tenantAnchor, tenantCert } from './certificate-fixture';

const statuses = (r: CertificateReport) => ({ integrity: r.integrity.status, signerTrust: r.signerTrust.status, subject: r.subject.status, anchor: r.anchor.status });
const certAndSubject = () => ({ trustedCertificateKeys: pins().trustedCertificateKeys, expectSubject: pins().expectSubject });
const forgedRekor = { rekor: generateAnchorSigningKey('forger-rekor') };

function fakeOpenssl(dir: string, ok: boolean): string {
  const bin = path.join(dir, ok ? 'openssl-ok' : 'openssl-bad');
  fs.writeFileSync(bin, ok ? '#!/bin/sh\necho "Verification: OK"\n' : '#!/bin/sh\necho "Verification: FAILED" >&2\nexit 1\n', { mode: 0o755 });
  return bin;
}

describe('R2-07: a fabricated "Rekor" receipt on a trusted certificate', () => {
  const cert = build(tenantCert, forgedRekor);

  it('fails with --require-anchor and self pins (exit 1); integrity, signer and subject stay green', () => {
    const r = verifyCertificate(cert, pins());
    expect(statuses(r)).toEqual({ integrity: 'pass', signerTrust: 'pinned', subject: 'match', anchor: 'failed' });
    expect(r.anchor.trust).toBe('rekor-inclusion-unverified');
    expect(r.anchor.reason).toContain('no independently trusted evidence');
    expect(certificateExitCode(r)).toBe(1);
  });

  it('fails with --require-anchor alone, and with self pins alone', () => {
    expect(verifyCertificate(cert, { ...certAndSubject(), requireAnchor: true }).anchor.status).toBe('failed');
    expect(verifyCertificate(cert, { ...certAndSubject(), trustedSelfAttestationKeys: pins().trustedSelfAttestationKeys }).anchor.status).toBe('failed');
  });

  it('without an anchor requirement or pins it is "unverified", never "verified"', () => {
    const r = verifyCertificate(cert, certAndSubject());
    expect(r.anchor.status).toBe('unverified');
    // The certificate's own trust (pinned signer, expected subject) is a separate result.
    expect(r.verdict).toBe('verified');
  });
});

describe('R2-07: method substitution with self pins supplied', () => {
  it('a genuine certificate whose self anchor was swapped for another method fails while self pins are given', () => {
    for (const anchor of [forgedRekor, 'rfc3161-unsigned' as const]) {
      const r = verifyCertificate(build(tenantCert, anchor), { ...certAndSubject(), trustedSelfAttestationKeys: pins().trustedSelfAttestationKeys });
      expect(r.anchor.status).toBe('failed');
      expect(r.verdict).toBe('failed');
    }
  });
});

describe('R2-07: a self anchor whose key is attached but not pinned', () => {
  const cert = build(tenantCert, forgerAnchor);
  it('fails with --require-anchor; fails against the tenant pin; is "unverified" with neither', () => {
    expect(verifyCertificate(cert, { ...certAndSubject(), requireAnchor: true })).toMatchObject({ anchor: { status: 'failed', trust: 'attached-key-untrusted' }, verdict: 'failed' });
    expect(verifyCertificate(cert, pins()).anchor.status).toBe('failed');
    expect(verifyCertificate(cert, certAndSubject()).anchor).toMatchObject({ status: 'unverified', trust: 'attached-key-untrusted' });
  });
});

describe('R2-07: RFC 3161 receipts', () => {
  const cert = build(tenantCert, 'rfc3161-unsigned');
  it('an unsigned or untrusted token fails --require-anchor; only a token openssl accepts against --tsa-ca is trusted', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sy-anchor-tsa-'));
    try {
      const ca = path.join(dir, 'ca.pem');
      fs.writeFileSync(ca, 'not a real CA');
      const required = { ...certAndSubject(), requireAnchor: true };
      expect(verifyCertificate(cert, required).anchor).toMatchObject({ status: 'failed', trust: 'tsa-signature-unverified' });
      expect(verifyCertificate(cert, { ...required, tsaCaFile: ca, opensslBin: fakeOpenssl(dir, false) }).anchor.status).toBe('failed');
      const trusted = verifyCertificate(cert, { ...required, tsaCaFile: ca, opensslBin: fakeOpenssl(dir, true) });
      expect(statuses(trusted)).toEqual({ integrity: 'pass', signerTrust: 'pinned', subject: 'match', anchor: 'verified' });
      expect(trusted.anchor.trust).toBe('tsa-verified');
      expect(certificateExitCode(trusted)).toBe(0);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('R2-07: valid trusted anchors', () => {
  it('a self anchor by the pinned key verifies (exit 0)', () => {
    const r = verifyCertificate(build(tenantCert, tenantAnchor), pins());
    expect(statuses(r)).toEqual({ integrity: 'pass', signerTrust: 'pinned', subject: 'match', anchor: 'verified' });
    expect(r.anchor.trust).toBe('pinned');
    expect(certificateExitCode(r)).toBe(0);
  });

  it('a Rekor receipt with a witness self-attested by the pinned key verifies through the witness', () => {
    const r = verifyCertificate(build(tenantCert, forgedRekor, undefined, { witnesses: [tenantAnchor] }), pins());
    expect(r.anchor).toMatchObject({ status: 'verified', trust: 'pinned' });
  });
});

describe('R2-07: the CLI', () => {
  it('exit codes and the ANCHOR line follow the trust policy', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sy-anchor-cli-'));
    try {
      const bin = path.resolve(import.meta.dir, '..', 'bin', 'governagents-verify.ts');
      const run = (cert: ReturnType<typeof build>, ...args: string[]) => {
        const f = path.join(dir, `${Math.random().toString(36).slice(2)}.json`);
        fs.writeFileSync(f, JSON.stringify(cert));
        return spawnSync(process.execPath, [bin, f, '--trust-cert-key', `${tenantCert.keyId}=${tenantCert.publicKey}`, '--expect-subject', `acme/web@${SHA}`, ...args], { encoding: 'utf8' });
      };
      const selfPin = ['--trust-self-key', `${tenantAnchor.keyId}=${tenantAnchor.publicKey}`];
      const forged = run(build(tenantCert, forgedRekor), ...selfPin, '--require-anchor');
      expect(forged.status).toBe(1);
      expect(forged.stdout).toContain('ANCHOR: FAIL');
      const unpinned = run(build(tenantCert, tenantAnchor), '--require-anchor');
      expect(unpinned.status).toBe(1);
      const lenient = run(build(tenantCert, forgedRekor));
      expect(lenient.status).toBe(0);
      expect(lenient.stdout).toContain('ANCHOR: NOT VERIFIED');
      const trusted = run(build(tenantCert, tenantAnchor), ...selfPin, '--require-anchor');
      expect(trusted.status).toBe(0);
      expect(trusted.stdout).toContain('ANCHOR: PASS');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

/**
 * Reviewer 2, R2-10 (medium): the outer `anchor` is not signed, so anyone can delete it. The no-anchor branch used to
 * check only `requireAnchor`, while an anchor that was present was strict with `requireAnchor` or any anchor pin. So a
 * certificate whose anchor failed under the pins read "pending", verdict verified, exit 0 once the anchor was removed.
 *
 * Strictness is now worked out once, from the caller's options only (never `anchorStatus`, the method or an attached
 * key), and applies with or without an anchor. Under anchor pins alone a missing anchor stays "pending", because a
 * genuine certificate is unanchored until the next anchor run, but the verdict is "not-trusted" (exit 2), never
 * verified. `requireAnchor` keeps failing it (exit 1). With neither, a missing anchor is pending as before.
 */
describe('R2-10: removing the anchor does not escape anchor strictness', () => {
  // The certificate key, the expected subject and the anchor pin, without requireAnchor. pins() sets requireAnchor,
  // which would hide the condition, so it is turned off here explicitly.
  const pinOnly = (): CertificateVerifyOptions => ({ ...certAndSubject(), trustedSelfAttestationKeys: pins().trustedSelfAttestationKeys, requireAnchor: false });
  type Removal = { anchor: 'omitted' | 'null'; anchorStatus: string };
  const removals: Removal[] = [
    { anchor: 'omitted', anchorStatus: 'anchored' },
    { anchor: 'omitted', anchorStatus: 'pending' },
    { anchor: 'null', anchorStatus: 'anchored' },
    { anchor: 'null', anchorStatus: 'pending' },
    { anchor: 'null', anchorStatus: 'not-required' },
  ];
  const strip = (cert: AiChangeCertificateFile, how: Removal): AiChangeCertificateFile => {
    const { anchor: _removed, ...rest } = JSON.parse(JSON.stringify(cert)) as AiChangeCertificateFile;
    return { ...rest, ...(how.anchor === 'null' ? { anchor: null } : {}), anchorStatus: how.anchorStatus } as AiChangeCertificateFile;
  };

  it('a genuine certificate whose untrusted anchor fails under the pin is not verified once the anchor is removed (omitted or null, any anchorStatus)', () => {
    const cert = build(tenantCert, forgerAnchor);
    const present = verifyCertificate(cert, pinOnly());
    expect(statuses(present)).toEqual({ integrity: 'pass', signerTrust: 'pinned', subject: 'match', anchor: 'failed' });
    expect(certificateExitCode(present)).toBe(1);
    for (const how of removals) {
      const removed = strip(cert, how);
      // The signed bytes and the signature are exactly the original ones.
      expect(removed.envelope).toEqual(cert.envelope);
      const r = verifyCertificate(removed, pinOnly());
      expect({ how, ...statuses(r) }).toEqual({ how, integrity: 'pass', signerTrust: 'pinned', subject: 'match', anchor: 'pending' });
      expect({ how, verdict: r.verdict, ok: r.ok }).toEqual({ how, verdict: 'not-trusted', ok: false });
      expect(r.notTrusted.join('; ')).toContain('not anchored yet');
      expect(certificateExitCode(r)).toBe(2);
    }
  });

  it('the same holds for a certificate whose trusted anchor was removed: pending, not trusted, until it is anchored', () => {
    const cert = build(tenantCert, tenantAnchor);
    expect(verifyCertificate(cert, pinOnly())).toMatchObject({ anchor: { status: 'verified', trust: 'pinned' }, verdict: 'verified' });
    const r = verifyCertificate(strip(cert, removals[0]!), pinOnly());
    expect(r).toMatchObject({ anchor: { status: 'pending' }, verdict: 'not-trusted', ok: false });
    expect(certificateExitCode(r)).toBe(2);
  });

  it('requireAnchor still fails a missing anchor (exit 1), with or without anchor pins', () => {
    const removed = strip(build(tenantCert, tenantAnchor), removals[2]!);
    for (const opts of [{ ...pinOnly(), requireAnchor: true }, { ...certAndSubject(), requireAnchor: true }]) {
      const r = verifyCertificate(removed, opts);
      expect(r).toMatchObject({ anchor: { status: 'failed' }, verdict: 'failed' });
      expect(certificateExitCode(r)).toBe(1);
    }
  });

  it('without requireAnchor or anchor pins a missing anchor stays pending, as documented (verified, exit 0)', () => {
    for (const how of removals) {
      const r = verifyCertificate(strip(build(tenantCert, forgerAnchor), how), certAndSubject());
      expect({ how, ...statuses(r) }).toEqual({ how, integrity: 'pass', signerTrust: 'pinned', subject: 'match', anchor: 'pending' });
      expect(r.verdict).toBe('verified');
      expect(certificateExitCode(r)).toBe(0);
    }
  });

  it('the CLI with --trust-self-key and no --require-anchor: anchor removed is NOT TRUSTED (exit 2); present and untrusted is FAILED (exit 1)', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sy-anchor-absent-'));
    try {
      const bin = path.resolve(import.meta.dir, '..', 'bin', 'governagents-verify.ts');
      const run = (cert: AiChangeCertificateFile) => {
        const f = path.join(dir, `${Math.random().toString(36).slice(2)}.json`);
        fs.writeFileSync(f, JSON.stringify(cert));
        return spawnSync(process.execPath, [bin, f, '--trust-cert-key', `${tenantCert.keyId}=${tenantCert.publicKey}`, '--expect-subject', `acme/web@${SHA}`, '--trust-self-key', `${tenantAnchor.keyId}=${tenantAnchor.publicKey}`], { encoding: 'utf8' });
      };
      const cert = build(tenantCert, forgerAnchor);
      const present = run(cert);
      expect(present.status).toBe(1);
      expect(present.stdout).toContain('ANCHOR: FAIL');
      for (const how of [removals[0]!, removals[2]!]) {
        const removed = run(strip(cert, how));
        expect(removed.status).toBe(2);
        expect(removed.stdout).toContain('ANCHOR: PENDING');
        expect(removed.stdout).toContain('RESULT: NOT TRUSTED');
        expect(removed.stdout).not.toContain('certificate verified');
      }
      const trusted = run(build(tenantCert, tenantAnchor));
      expect(trusted.status).toBe(0);
      expect(trusted.stdout).toContain('RESULT: certificate verified');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
