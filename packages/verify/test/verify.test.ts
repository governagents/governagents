import { describe, expect, it } from 'bun:test';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { generateAnchorSigningKey, lineHashFor, merkleRoot, selfAttest, type BundleEntry, type EvidenceBundle, ZERO_HASH } from '@governagents/anchoring';
import { formatReport, loadBundle, verifyEvidenceBundle, verifyFile } from '../src/index';

function fixture(): EvidenceBundle {
  const key = generateAnchorSigningKey('fixture');
  const entries: BundleEntry[] = [];
  let prev = ZERO_HASH;
  for (let seq = 0; seq < 4; seq += 1) {
    const e: BundleEntry = { seq, ts: new Date(1_700_000_000_000 + seq).toISOString(), tenant_id: 't', actor: 'a', role: 'admin', action: 'x', resource: 'r', request_id: `r${seq}`, status: 200, before_hash: ZERO_HASH, after_hash: ZERO_HASH, prev_hash: prev, line_hash: '', ...(seq > 1 ? { hash_version: 2 as const, after: { z: 1, Z: 2, 'ä': [3] } } : {}) };
    e.line_hash = lineHashFor(e);
    entries.push(e);
    prev = e.line_hash;
  }
  const leaves = entries.map((e) => e.line_hash);
  const statement = { tenantId: 't', fromSeq: 0, toSeq: 3, headHash: leaves[3]!, merkleRoot: merkleRoot(leaves) };
  return { version: 1, kind: 'audit-chain-bundle', tenantId: 't', generatedAt: new Date().toISOString(), range: { fromSeq: 0, toSeq: 3 }, priorHash: ZERO_HASH, entries, anchors: [{ ...statement, leafCount: 4, method: 'self', receipt: selfAttest(key, statement), anchoredAt: new Date().toISOString() }] };
}

describe('governagents-verify', () => {
  it('verifies a bundle file and renders a readable report; rejects a tampered one and a wrong kind', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sy-verify-test-'));
    const good = path.join(dir, 'good.json');
    fs.writeFileSync(good, JSON.stringify(fixture()));
    const report = verifyFile(good);
    expect(report.ok).toBe(true);
    const text = formatReport(report);
    expect(text).toContain('PASS chain: 4 entries');
    expect(text).toContain('PASS anchor 0..3 via self');
    expect(text).toContain('SIGNER TRUST: untrusted');
    expect(text).toContain('COMPLETENESS: prefix (not established)');
    expect(text).toContain('RESULT: integrity verified');

    const tampered = fixture();
    tampered.entries[1]!.status = 500;
    const bad = path.join(dir, 'bad.json');
    fs.writeFileSync(bad, JSON.stringify(tampered));
    const badReport = verifyFile(bad);
    expect(badReport.ok).toBe(false);
    expect(formatReport(badReport)).toContain('FAIL chain');

    const wrong = path.join(dir, 'wrong.json');
    fs.writeFileSync(wrong, JSON.stringify({ kind: 'something', version: 1 }));
    expect(() => loadBundle(wrong)).toThrow(/not a Govern Agents/);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('distinguishes content integrity, independently pinned signer identity, and range completeness', () => {
    const bundle = fixture();
    const self = bundle.anchors[0]!.receipt;
    if (self.method !== 'self') throw new Error('fixture requires a self-attested receipt');
    const unpinned = verifyEvidenceBundle(bundle);
    expect(unpinned.ok).toBe(true);
    expect(unpinned.anchors[0]!.signerTrust).toBe('attached-key-untrusted');
    expect(unpinned.completeness).toMatchObject({ scope: 'prefix', ok: null });

    const pinned = verifyEvidenceBundle(bundle, { trustedSelfAttestationKeys: [{ keyId: self.keyId, publicKey: self.publicKey }] });
    expect(pinned.ok).toBe(true);
    expect(pinned.anchors[0]!.signerTrust).toBe('pinned');

    const wrongPin = verifyEvidenceBundle(bundle, { trustedSelfAttestationKeys: [{ keyId: self.keyId, publicKey: 'A'.repeat(43) }] });
    expect(wrongPin.ok).toBe(false);
    expect(wrongPin.anchors[0]).toMatchObject({ signerTrust: 'mismatch', reason: 'receipt key does not match the independently pinned key' });

    const complete = verifyEvidenceBundle(bundle, {
      expectedRange: { fromSeq: 0, toSeq: 3, headHash: bundle.entries[3]!.line_hash },
    });
    expect(complete.completeness).toMatchObject({ scope: 'complete', ok: true, reason: null });
    const truncated = verifyEvidenceBundle(bundle, { expectedRange: { fromSeq: 0, toSeq: 4 } });
    expect(truncated.completeness).toMatchObject({ scope: 'prefix', ok: false });
    expect(truncated.completeness.reason).toContain('does not match');
  });

  it('reports mutation, reordering, gaps, unknown hash versions, and receipt tampering distinctly', () => {
    const changed = fixture();
    changed.entries[1]!.status = 500;
    expect(verifyEvidenceBundle(changed).chain.reason).toContain('line_hash mismatch');

    const reordered = fixture();
    [reordered.entries[1], reordered.entries[2]] = [reordered.entries[2]!, reordered.entries[1]!];
    expect(verifyEvidenceBundle(reordered).chain.reason).toContain('entry order mismatch');

    const gap = fixture();
    gap.entries.splice(1, 1);
    expect(verifyEvidenceBundle(gap).chain.reason).toContain('seq gap');

    const unknownVersion = fixture();
    Object.assign(unknownVersion.entries[2]!, { hash_version: 9 });
    expect(verifyEvidenceBundle(unknownVersion).chain.reason).toContain('unsupported audit hash version');

    const badReceipt = fixture();
    const receipt = badReceipt.anchors[0]!.receipt;
    if (receipt.method !== 'self') throw new Error('fixture requires a self-attested receipt');
    const signature = Buffer.from(receipt.signature, 'base64url');
    signature[0] = signature[0]! ^ 0x01;
    receipt.signature = signature.toString('base64url');
    expect(verifyEvidenceBundle(badReceipt).anchors[0]).toMatchObject({ ok: false, reason: 'signature does not verify against the receipt public key' });
  });

  it('accepts reordered snapshot keys and rejects a changed value', () => {
    const bundle = fixture();
    const entry = bundle.entries[2]!;
    entry.after = { 'ä': [3], Z: 2, z: 1 };
    expect(verifyEvidenceBundle(bundle).ok).toBe(true);

    entry.after = { 'ä': [4], Z: 2, z: 1 };
    expect(verifyEvidenceBundle(bundle).chain).toMatchObject({
      ok: false,
      firstBadSeq: entry.seq,
      reason: 'line_hash mismatch (content modified)',
    });
  });

  it('fails malformed bundle envelopes without throwing or claiming completeness', () => {
    const result = verifyEvidenceBundle({ kind: 'audit-chain-bundle', version: 1 } as never);
    expect(result.ok).toBe(false);
    expect(result.chain.reason).toBe('tenantId is missing or invalid');
    expect(result.completeness).toMatchObject({ scope: 'unknown', ok: null });
  });

  it('An OSS proxy log mixing lines without and with after.inspection verifies; editing a record breaks it', () => {
    const key = generateAnchorSigningKey('proxy');
    const entries: BundleEntry[] = [];
    let prev = ZERO_HASH;
    const afters: Array<Record<string, unknown>> = [
      { action: 'tool.call', dataClasses: [] }, // written before the field existed
      { responseHash: 'abc', redactions: 0 },
      { action: 'tool.call', dataClasses: [], inspection: { state: 'partially-inspected', reasons: ['dlp-request-scan-limit'] } },
      { responseHash: 'def', redactions: 0, inspection: { state: 'inspected', reasons: [] } },
    ];
    afters.forEach((after, i) => {
      const e: BundleEntry = { seq: i + 1, ts: new Date(1_700_000_000_000 + i).toISOString(), tenant_id: 'proxy', actor: 'token', role: 'operator', action: i % 2 === 0 ? 'decision.allowed' : 'tool.result', resource: 'mcp:github/get_issue', request_id: `r${i >> 1}`, status: 200, before_hash: ZERO_HASH, after_hash: ZERO_HASH, prev_hash: prev, line_hash: '', hash_version: 2, after };
      e.line_hash = lineHashFor(e);
      entries.push(e);
      prev = e.line_hash;
    });
    const leaves = entries.map((e) => e.line_hash);
    const statement = { tenantId: 'proxy', fromSeq: 1, toSeq: 4, headHash: leaves[3]!, merkleRoot: merkleRoot(leaves) };
    const bundle: EvidenceBundle = { version: 1, kind: 'audit-chain-bundle', tenantId: 'proxy', generatedAt: new Date().toISOString(), range: { fromSeq: 1, toSeq: 4 }, priorHash: ZERO_HASH, entries, anchors: [{ ...statement, leafCount: 4, method: 'self', receipt: selfAttest(key, statement), anchoredAt: new Date().toISOString() }] };
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sy-verify-inspection-'));
    try {
      const file = path.join(dir, 'proxy.json');
      fs.writeFileSync(file, JSON.stringify(bundle));
      expect(verifyFile(file).ok).toBe(true);
      // The record is inside the hashed payload: claiming "inspected" afterwards is a broken chain.
      const edited = JSON.parse(JSON.stringify(bundle)) as EvidenceBundle;
      (edited.entries[2]!.after as { inspection: unknown }).inspection = { state: 'inspected', reasons: [] };
      fs.writeFileSync(file, JSON.stringify(edited));
      const report = verifyFile(file);
      expect(report.ok).toBe(false);
      expect(report.verification.chain.firstBadSeq).toBe(3);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
