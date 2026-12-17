import { describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { canonicalJsonV2 } from '../src/canonical-json';
import { createEvidenceExportManifest, hashEvidenceValue, redactEvidenceValue, safeEvidencePreview, stableEvidenceJson, verifyEvidenceExportManifest } from '../src/evidence';

describe('evidence helpers', () => {
  it('QA-D11: v2 bytes do not vary with the process locale, including nested arrays and numeric keys', () => {
    const value = { z: [{ 'ä': 1, Z: 2, 10: 3, 2: 4 }], Z: 3, '😀': 5, 'é': 6 };
    const expected = canonicalJsonV2(value);
    for (const locale of ['en_US.UTF-8', 'sv_SE.UTF-8', 'tr_TR.UTF-8']) {
      const child = spawnSync(process.execPath, ['-e', `import {canonicalJsonV2} from './src/canonical-json'; process.stdout.write(canonicalJsonV2(${JSON.stringify(value)}));`], {
        cwd: new URL('..', import.meta.url), env: { ...process.env, LANG: locale, LC_ALL: locale }, encoding: 'utf8',
      });
      expect(child.status).toBe(0);
      expect(child.stdout).toBe(expected);
    }
  });
  it('redacts secret-bearing keys recursively', () => {
    const value = redactEvidenceValue({
      request: {
        authorization: 'Bearer raw',
        nested: { refreshToken: 'refresh-raw', customer: 'ok' },
      },
      publicSummary: 'visible',
    });

    expect(value).toEqual({
      request: {
        authorization: '[redacted]',
        nested: { refreshToken: '[redacted]', customer: 'ok' },
      },
      publicSummary: 'visible',
    });
  });

  it('hashes object keys in stable order after redaction', () => {
    const left = hashEvidenceValue({ b: 2, a: { accessToken: 'one', name: 'demo' } });
    const right = hashEvidenceValue({ a: { name: 'demo', accessToken: 'two' }, b: 2 });

    expect(left).toBe(right);
    expect(stableEvidenceJson({ tokenHash: 'secret' })).toContain('[redacted]');
  });

  it('QA-D11: new manifests use locale-independent v2 while legacy v1 still verifies', () => {
    const body = { z: 1, Z: 2, 'ä': 3, a: { z: 1, Z: 2 } };
    expect(stableEvidenceJson(body)).toBe('{"Z":2,"a":{"Z":2,"z":1},"z":1,"ä":3}');
    const current = createEvidenceExportManifest({ kind: 'test', tenantId: 't', body });
    expect(current.version).toBe(2);
    const old = createEvidenceExportManifest({ kind: 'test', tenantId: 't', body, version: 1 });
    expect(old.version).toBe(1);
    expect(old.bodySha256).not.toBe(current.bodySha256);
    expect(verifyEvidenceExportManifest(old, body)).toBe(true);
    expect(verifyEvidenceExportManifest(current, body)).toBe(true);
    expect(verifyEvidenceExportManifest(JSON.parse(JSON.stringify({ ...current, version: 9 })), body)).toBe(false);
  });

  it('caps previews without exposing secret values', () => {
    const preview = safeEvidencePreview({ apiKey: 'secret', text: 'x'.repeat(50) }, 40);

    expect(preview.length).toBeLessThanOrEqual(40);
    expect(preview).not.toContain('secret');
  });

  it('creates and verifies signed export manifests', () => {
    const body = { runId: 'run-1', accessToken: 'raw-token', summary: 'ok' };
    const manifest = createEvidenceExportManifest({
      kind: 'run-evidence-bundle',
      tenantId: 'tenant-1',
      body,
      generatedAt: '2026-05-28T00:00:00.000Z',
      hmacKey: 'evidence-hmac-key-32-chars-long',
      keyId: 'test-key',
    });

    expect(manifest.bodySha256).toBe(hashEvidenceValue(body));
    expect(manifest.signature?.keyId).toBe('test-key');
    expect(verifyEvidenceExportManifest(manifest, body, 'evidence-hmac-key-32-chars-long')).toBe(true);
    expect(verifyEvidenceExportManifest(manifest, { ...body, summary: 'changed' }, 'evidence-hmac-key-32-chars-long')).toBe(false);
    expect(verifyEvidenceExportManifest(manifest, body, 'wrong-key')).toBe(false);
  });
});
