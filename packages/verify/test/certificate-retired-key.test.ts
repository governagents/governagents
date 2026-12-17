/**
 * A retired certificate key. After a suspected compromise the tenant rotates; the
 * offline verifier must be able to refuse a statement signed with the old key after it was retired.
 *
 *   - a pin may carry the key's retirement time (`--trust-cert-key <keyId>=<public key>@<ISO time>`, as the console's
 *     key list shows it for a retired key);
 *   - a statement issued after that time fails signer trust (`retired`);
 *   - so does one whose issuedAt was backdated but whose anchored issuance entry is later (the anchor's time is the
 *     audit chain's, not the signer's);
 *   - a certificate issued before retirement still verifies.
 */
import { describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { parseCertificatePin, verifyCertificate } from '../src/index';
import { SHA, build, pins, tenantAnchor, tenantCert } from './certificate-fixture';

// The fixture signs issuedAt 2026-11-20T10:00:00.000Z; its anchored chain entry is at 2026-09-21T14:13:20.000Z.
const pinRetired = (retiredAt: string) => pins({ trustedCertificateKeys: [{ keyId: tenantCert.keyId, publicKey: tenantCert.publicKey, retiredAt }] });

describe('finding 11: a pin can carry the key\'s retirement time', () => {
  it('a certificate issued before the key was retired still verifies', () => {
    expect(verifyCertificate(build(tenantCert, tenantAnchor), pinRetired('2026-11-21T00:00:00.000Z'))).toMatchObject({ verdict: 'verified', signerTrust: { status: 'pinned' } });
  });

  it('a statement issued after the key was retired fails signer trust', () => {
    const r = verifyCertificate(build(tenantCert, tenantAnchor), pinRetired('2026-11-01T00:00:00.000Z'));
    expect(r.integrity.status).toBe('pass');
    expect(r.signerTrust.status).toBe('retired');
    expect(r.signerTrust.reason).toContain('retired at 2026-11-01T00:00:00.000Z');
    expect(r.verdict).toBe('failed');
  });

  it('a backdated issuedAt does not help when the anchored issuance entry is after the retirement', () => {
    const backdated = build(tenantCert, tenantAnchor, (s) => { s.predicate.issuedAt = '2026-01-01T00:00:00.000Z'; });
    const r = verifyCertificate(backdated, pinRetired('2026-06-01T00:00:00.000Z'));
    expect(r.signerTrust.status).toBe('retired');
    expect(r.signerTrust.reason).toContain('audit chain');
  });

  it('parses the pin with and without a retirement time; a bad time is refused', () => {
    expect(parseCertificatePin(`${tenantCert.keyId}=${tenantCert.publicKey}`)).toEqual({ keyId: tenantCert.keyId, publicKey: tenantCert.publicKey });
    expect(parseCertificatePin(`${tenantCert.keyId}=${tenantCert.publicKey}@2026-11-01T00:00:00.000Z`)).toEqual({ keyId: tenantCert.keyId, publicKey: tenantCert.publicKey, retiredAt: '2026-11-01T00:00:00.000Z' });
    for (const bad of [`${tenantCert.keyId}=${tenantCert.publicKey}@yesterday`, `${tenantCert.keyId}=${tenantCert.publicKey}@`, `=${tenantCert.publicKey}`, `${tenantCert.keyId}=short`]) expect(() => parseCertificatePin(bad)).toThrow();
  });

  it('the CLI: a retired pin exits 1 for a later statement and 0 for an earlier one', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sy-retired-cli-'));
    try {
      const bin = path.resolve(import.meta.dir, '..', 'bin', 'governagents-verify.ts');
      const f = path.join(dir, 'certificate.json');
      fs.writeFileSync(f, JSON.stringify(build(tenantCert, tenantAnchor)));
      const run = (retiredAt: string) => spawnSync(process.execPath, [bin, f, '--trust-cert-key', `${tenantCert.keyId}=${tenantCert.publicKey}@${retiredAt}`, '--expect-subject', `acme/web@${SHA}`], { encoding: 'utf8' });
      expect(run('2026-11-21T00:00:00.000Z').status).toBe(0);
      const later = run('2026-11-01T00:00:00.000Z');
      expect(later.status).toBe(1);
      expect(later.stdout).toContain('SIGNER TRUST: FAIL retired');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
