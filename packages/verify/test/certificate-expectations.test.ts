/**
 * The verifier must check what the certificate is for.
 *
 * A genuine, correctly pinned certificate for another repository, another commit, another release or another tenant
 * must fail when the caller says what it expects (`--expect-subject owner/repo@<sha>` or `owner/repo@refs/tags/<tag>`,
 * `--expect-tenant <tenant id>`). Without those flags nothing changes.
 */
import { describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { releaseSubject, type AiChangeStatement } from '@governagents/agent-identity';
import { parseExpectedSubject, verifyCertificate } from '../src/index';
import { SHA, TENANT, build, pins, tenantAnchor, tenantCert } from './certificate-fixture';

const OTHER_SHA = 'b'.repeat(40);
const asRelease = (tag: string, sha: string | null) => (s: AiChangeStatement) => {
  s.subject = [releaseSubject('acme/web', tag, sha)];
  s.predicate.subject = { kind: 'release', repository: 'acme/web', commitSha: sha, releaseTag: tag };
};

describe('finding 2: expected subject and tenant', () => {
  const commitCert = build(tenantCert, tenantAnchor);
  const releaseCert = build(tenantCert, tenantAnchor, asRelease('v1.2.0', SHA));

  it('parses owner/repo@sha and owner/repo@refs/tags/tag, and refuses anything else', () => {
    expect(parseExpectedSubject(`acme/web@${SHA.toUpperCase()}`)).toEqual({ repository: 'acme/web', commitSha: SHA, releaseTag: null });
    expect(parseExpectedSubject('acme/web@refs/tags/v1.2.0')).toEqual({ repository: 'acme/web', commitSha: null, releaseTag: 'v1.2.0' });
    for (const bad of ['acme/web', 'acme@' + SHA, 'acme/web@', 'acme/web@abc123', 'acme/web@refs/tags/', 'acme/web@v1.2.0']) expect(() => parseExpectedSubject(bad)).toThrow();
  });

  it('the matching commit, release or tenant verifies', () => {
    expect(verifyCertificate(commitCert, pins({ expectSubject: parseExpectedSubject(`acme/web@${SHA}`), expectTenantId: TENANT }))).toMatchObject({ ok: true, verdict: 'verified' });
    expect(verifyCertificate(releaseCert, pins({ expectSubject: parseExpectedSubject('acme/web@refs/tags/v1.2.0') }))).toMatchObject({ ok: true, verdict: 'verified' });
    // A release certificate whose tag names the expected commit covers that commit.
    expect(verifyCertificate(releaseCert, pins({ expectSubject: parseExpectedSubject(`acme/web@${SHA}`) }))).toMatchObject({ ok: true, verdict: 'verified' });
  });

  it('a genuine certificate for another repository, commit, release or tenant fails', () => {
    const cases: Array<[typeof commitCert, Parameters<typeof pins>[0]]> = [
      [commitCert, { expectSubject: parseExpectedSubject(`acme/api@${SHA}`) }],
      [commitCert, { expectSubject: parseExpectedSubject(`acme/web@${OTHER_SHA}`) }],
      [commitCert, { expectSubject: parseExpectedSubject('acme/web@refs/tags/v1.2.0') }],
      [releaseCert, { expectSubject: parseExpectedSubject('acme/web@refs/tags/v1.3.0') }],
      [build(tenantCert, tenantAnchor, asRelease('v1.2.0', null)), { expectSubject: parseExpectedSubject(`acme/web@${SHA}`) }],
      [commitCert, { expectTenantId: '11111111-2222-4333-8444-555555555555' }],
    ];
    for (const [cert, opts] of cases) {
      const r = verifyCertificate(cert, pins(opts));
      expect(r).toMatchObject({ ok: false, verdict: 'failed', integrity: { status: 'pass' }, signerTrust: { status: 'pinned' }, subject: { status: 'mismatch' } });
      expect(r.subject.reason).toMatch(/expected/);
    }
  });

  it('a mismatch fails even when nothing is pinned (it is not merely "signer not verified")', () => {
    expect(verifyCertificate(commitCert, { expectSubject: parseExpectedSubject(`acme/api@${SHA}`) })).toMatchObject({ verdict: 'failed' });
  });

  it('the CLI: --expect-subject and --expect-tenant exit 0 on a match and 1 on a mismatch', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sy-expect-cli-'));
    try {
      const bin = path.resolve(import.meta.dir, '..', 'bin', 'governagents-verify.ts');
      const f = path.join(dir, 'certificate.json');
      fs.writeFileSync(f, JSON.stringify(commitCert));
      const pinArgs = ['--trust-cert-key', `${tenantCert.keyId}=${tenantCert.publicKey}`, '--trust-self-key', `${tenantAnchor.keyId}=${tenantAnchor.publicKey}`, '--require-anchor'];
      const run = (...args: string[]) => spawnSync(process.execPath, [bin, f, ...pinArgs, ...args], { encoding: 'utf8' });
      expect(run('--expect-subject', `acme/web@${SHA}`, '--expect-tenant', TENANT).status).toBe(0);
      const wrongSubject = run('--expect-subject', `acme/api@${SHA}`);
      expect(wrongSubject.status).toBe(1);
      expect(wrongSubject.stdout).toContain('RESULT: FAILED');
      expect(run('--expect-tenant', '11111111-2222-4333-8444-555555555555').status).toBe(1);
      const malformed = run('--expect-subject', 'acme/web');
      expect(malformed.status).not.toBe(0);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
