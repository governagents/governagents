import { describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import {
  buildTimeStampReq,
  buildUnsignedTimeStampResp,
  children,
  decodeOid,
  derOid,
  generateAnchorSigningKey,
  lineHashFor,
  merkleProof,
  merkleRoot,
  parseTimeStampResp,
  readTlv,
  requestTimestamp,
  selfAttest,
  submitHashedRekord,
  verifyEvidenceBundle,
  verifyMerkleProof,
  verifyRekorReceipt,
  verifyRfc3161Receipt,
  verifySelfAttested,
  type BundleEntry,
  type EvidenceBundle,
  ZERO_HASH,
} from '../src/index';

const h = (s: string) => crypto.createHash('sha256').update(s).digest('hex');

describe('merkle', () => {
  it('roots are deterministic, order-sensitive, and proofs verify', () => {
    const leaves = ['a', 'b', 'c', 'd', 'e'].map(h);
    const root = merkleRoot(leaves);
    expect(root).toHaveLength(64);
    expect(merkleRoot([...leaves])).toBe(root);
    expect(merkleRoot([...leaves].reverse())).not.toBe(root);
    expect(merkleRoot([leaves[0]!])).toBe(leaves[0]);
    for (let i = 0; i < leaves.length; i += 1) {
      const proof = merkleProof(leaves, i);
      expect(verifyMerkleProof(leaves[i]!, proof, root)).toBe(true);
      expect(verifyMerkleProof(h('x'), proof, root)).toBe(false);
    }
  });
});

describe('DER + RFC 3161', () => {
  it('encodes OIDs and a TimeStampReq that parses back', () => {
    expect(decodeOid(readTlv(derOid('2.16.840.1.101.3.4.2.1')).value)).toBe('2.16.840.1.101.3.4.2.1');
    const digest = h('root');
    const req = buildTimeStampReq(digest, 42n);
    const parts = children(readTlv(req).value);
    expect(parts.length).toBe(4); // version, imprint, nonce, certReq
    expect(children(parts[1]!.value)[1]!.value.toString('hex')).toBe(digest);
  });

  it('parses a TimeStampResp down to TSTInfo and checks the imprint', () => {
    const digest = h('segment');
    const der = buildUnsignedTimeStampResp(digest, { genTime: new Date('2026-09-14T10:00:00Z'), serial: 77n, nonce: 5n });
    const resp = parseTimeStampResp(der);
    expect(resp.status).toBe(0);
    expect(resp.tstInfo).toMatchObject({ messageImprintHex: digest, serialNumber: '77', genTime: '2026-09-14T10:00:00.000Z', nonce: '5' });
    const receipt = { method: 'rfc3161' as const, tsaUrl: 'stub', tokenBase64: resp.token!.toString('base64'), genTime: resp.tstInfo!.genTime, serialNumber: '77', policyOid: resp.tstInfo!.policyOid, messageImprintHex: digest };
    expect(verifyRfc3161Receipt(receipt, digest).ok).toBe(true);
    expect(verifyRfc3161Receipt(receipt, h('other')).ok).toBe(false);
    expect(parseTimeStampResp(buildUnsignedTimeStampResp(digest, { status: 2 })).token).toBeNull();
  });

  it('requestTimestamp posts the query, rejects a mismatched imprint, and returns a receipt', async () => {
    const digest = h('to-stamp');
    let received: Buffer | null = null;
    const good = (async (_url: string | URL | Request, init?: RequestInit) => {
      received = Buffer.from(init!.body as Uint8Array);
      const nonce = children(readTlv(received).value)[2]!;
      return new Response(new Uint8Array(buildUnsignedTimeStampResp(digest, { nonce: BigInt('0x' + Buffer.from(nonce.value).toString('hex')) })));
    }) as unknown as typeof fetch;
    const receipt = await requestTimestamp({ tsaUrl: 'https://tsa.test', hashHex: digest, fetchImpl: good });
    expect(receipt.method).toBe('rfc3161');
    expect(receipt.messageImprintHex).toBe(digest);
    expect(received).not.toBeNull();
    const wrong = (async () => new Response(new Uint8Array(buildUnsignedTimeStampResp(h('else'))))) as unknown as typeof fetch;
    await expect(requestTimestamp({ tsaUrl: 'https://tsa.test', hashHex: digest, fetchImpl: wrong })).rejects.toThrow(/imprint/);
    const down = (async () => new Response('nope', { status: 503 })) as unknown as typeof fetch;
    await expect(requestTimestamp({ tsaUrl: 'https://tsa.test', hashHex: digest, fetchImpl: down })).rejects.toThrow(/503/);
  });
});

describe('self-attested receipts + Rekor', () => {
  it('signs the anchor statement and rejects any change', () => {
    const key = generateAnchorSigningKey('k1');
    const statement = { tenantId: 't', fromSeq: 0, toSeq: 9, headHash: h('head'), merkleRoot: h('root') };
    const receipt = selfAttest(key, statement);
    expect(verifySelfAttested(receipt, statement).ok).toBe(true);
    expect(verifySelfAttested(receipt, { ...statement, toSeq: 10 }).ok).toBe(false);
    // Flip one bit of the decoded signature: replacing the last two base64url characters with 'AA' left the bytes
    // unchanged about once in 256 runs (the last character carries padding bits), so the test was flaky.
    const tampered = Buffer.from(receipt.signature, 'base64url');
    tampered[0] = tampered[0]! ^ 0x01;
    expect(verifySelfAttested({ ...receipt, signature: tampered.toString('base64url') }, statement).ok).toBe(false);
  });

  it('submits a hashedrekord and the receipt verifies offline', async () => {
    const key = generateAnchorSigningKey('k2');
    const digest = h('root');
    let posted: Record<string, unknown> | null = null;
    const fetchImpl = (async (_url: string | URL | Request, init?: RequestInit) => {
      posted = JSON.parse(String(init!.body)) as Record<string, unknown>;
      return new Response(JSON.stringify({ 'abc123': { logIndex: 5, logID: 'log', integratedTime: 1700000000 } }), { status: 201 });
    }) as unknown as typeof fetch;
    const receipt = await submitHashedRekord({ rekorUrl: 'https://rekor.test/', hashHex: digest, privateKeyPem: key.privateKeyPem, fetchImpl });
    expect(receipt).toMatchObject({ uuid: 'abc123', logIndex: 5, integratedTime: 1700000000 });
    expect((posted as unknown as { kind: string }).kind).toBe('hashedrekord');
    expect(verifyRekorReceipt(receipt, digest).ok).toBe(true);
    expect(verifyRekorReceipt(receipt, h('x')).ok).toBe(false);
  });
});

function chain(n: number, tenantId = 'tenant-1'): BundleEntry[] {
  const out: BundleEntry[] = [];
  let prev = ZERO_HASH;
  for (let seq = 0; seq < n; seq += 1) {
    const e: BundleEntry = { seq, ts: new Date(1_700_000_000_000 + seq * 1000).toISOString(), tenant_id: tenantId, actor: 'user:u', role: 'admin', action: `a${seq}`, resource: 'r', request_id: `req-${seq}`, status: 200, before_hash: ZERO_HASH, after_hash: ZERO_HASH, prev_hash: prev, line_hash: '' };
    e.line_hash = lineHashFor(e);
    out.push(e);
    prev = e.line_hash;
  }
  return out;
}

describe('evidence bundle verification', () => {
  const key = generateAnchorSigningKey('bundle-key');
  const entries = chain(12);
  const anchorFor = (from: number, to: number) => {
    const leaves = entries.slice(from, to + 1).map((e) => e.line_hash);
    const statement = { tenantId: 'tenant-1', fromSeq: from, toSeq: to, headHash: leaves[leaves.length - 1]!, merkleRoot: merkleRoot(leaves) };
    return { fromSeq: from, toSeq: to, leafCount: leaves.length, headHash: statement.headHash, merkleRoot: statement.merkleRoot, method: 'self' as const, receipt: selfAttest(key, statement), anchoredAt: new Date().toISOString() };
  };
  const bundle = (): EvidenceBundle => ({ version: 1, kind: 'audit-chain-bundle', tenantId: 'tenant-1', generatedAt: new Date().toISOString(), range: { fromSeq: 0, toSeq: 11 }, priorHash: ZERO_HASH, entries: entries.map((e) => ({ ...e })), anchors: [anchorFor(0, 4), anchorFor(5, 9)] });

  it('a clean bundle verifies and reports the unanchored tail', () => {
    const r = verifyEvidenceBundle(bundle());
    expect(r.ok).toBe(true);
    expect(r.chain).toMatchObject({ ok: true, entries: 12, firstBadSeq: null });
    expect(r.anchors.map((a) => a.ok)).toEqual([true, true]);
    expect(r.unanchoredSeqs).toEqual({ from: 10, to: 11 });
    expect(r.completeness).toMatchObject({ scope: 'prefix', ok: null });
  });

  it('one byte flipped in an entry breaks the chain and the covering anchor', () => {
    const b = bundle();
    b.entries[3]!.action = 'tampered';
    const r = verifyEvidenceBundle(b);
    expect(r.ok).toBe(false);
    expect(r.chain).toMatchObject({ ok: false, firstBadSeq: 3, reason: 'line_hash mismatch (content modified)' });
  });

  it('a rewritten history that keeps hashes consistent still fails the anchor', () => {
    // Rebuild entries 5..11 from scratch (consistent chain) — the receipt no longer matches.
    const b = bundle();
    const fresh = chain(12);
    fresh[7]!.action = 'rewritten';
    let prev = fresh[6]!.line_hash;
    for (let s = 7; s < 12; s += 1) { fresh[s]!.prev_hash = prev; fresh[s]!.line_hash = lineHashFor(fresh[s]!); prev = fresh[s]!.line_hash; }
    b.entries = fresh;
    const r = verifyEvidenceBundle(b);
    expect(r.chain.ok).toBe(true);
    expect(r.anchors[0]!.ok).toBe(true);
    expect(r.anchors[1]!.ok).toBe(false);
    expect(r.anchors[1]!.reason).toContain('Merkle root');
    expect(r.ok).toBe(false);
  });

  it('a bundle starting mid-chain verifies from priorHash', () => {
    const b = bundle();
    b.range = { fromSeq: 5, toSeq: 11 };
    b.priorHash = entries[4]!.line_hash;
    b.entries = entries.slice(5).map((e) => ({ ...e }));
    b.anchors = [anchorFor(5, 9)];
    expect(verifyEvidenceBundle(b).ok).toBe(true);
    expect(verifyEvidenceBundle({ ...b, priorHash: ZERO_HASH }).chain.ok).toBe(false);
    expect(verifyEvidenceBundle(b).completeness).toMatchObject({ scope: 'subrange', ok: null });
  });

  it('rejects reordered entries and only calls a bounded range complete against an independent expected head', () => {
    const reordered = bundle();
    [reordered.entries[2], reordered.entries[3]] = [reordered.entries[3]!, reordered.entries[2]!];
    expect(verifyEvidenceBundle(reordered).chain.reason).toContain('entry order mismatch');

    const valid = bundle();
    const headHash = valid.entries[valid.entries.length - 1]!.line_hash;
    expect(verifyEvidenceBundle(valid, { expectedRange: { fromSeq: 0, toSeq: 11, headHash } }).completeness).toMatchObject({ scope: 'complete', ok: true });
    expect(verifyEvidenceBundle(valid, { expectedRange: { fromSeq: 0, toSeq: 11, headHash: h('different-head') } }).completeness).toMatchObject({ scope: 'prefix', ok: false });
    const noTail = { ...valid, range: { fromSeq: 0, toSeq: 10 }, entries: valid.entries.slice(0, 11), anchors: [] };
    expect(verifyEvidenceBundle(noTail, { expectedRange: { fromSeq: 0, toSeq: 11, headHash } }).completeness).toMatchObject({ scope: 'prefix', ok: false });
  });

  it('fails closed on malformed envelopes, entries, and independently supplied boundaries', () => {
    const invalid = verifyEvidenceBundle(null as unknown as EvidenceBundle);
    expect(invalid).toMatchObject({ ok: false, chain: { ok: false, reason: 'bundle is not an object' }, completeness: { scope: 'unknown', ok: null } });
    expect(verifyEvidenceBundle([] as unknown as EvidenceBundle).chain.reason).toBe('bundle is not an object');
    const verifyUnknown = (value: unknown) => verifyEvidenceBundle(value as EvidenceBundle);
    expect(verifyUnknown({ kind: 'audit-chain-bundle', version: 1, tenantId: '', range: { fromSeq: 0, toSeq: 0 }, entries: [], anchors: [] }).chain.reason).toBe('tenantId is missing or invalid');
    expect(verifyUnknown({ kind: 'audit-chain-bundle', version: 1, tenantId: 't', range: { fromSeq: 0, toSeq: 0 }, entries: {}, anchors: [] }).chain.reason).toBe('entries are not an array');
    expect(verifyUnknown({ kind: 'audit-chain-bundle', version: 1, tenantId: 't', range: { fromSeq: 0, toSeq: 0 }, entries: [], anchors: {} }).chain.reason).toBe('anchors are not an array');

    const badRange = bundle();
    badRange.range = { fromSeq: -1, toSeq: 11 };
    expect(verifyEvidenceBundle(badRange).chain.reason).toBe('bundle range is malformed');
    const badPriorHash = bundle();
    badPriorHash.priorHash = 'not-a-hash';
    expect(verifyEvidenceBundle(badPriorHash).chain.reason).toBe('priorHash is malformed');

    const badGenesis = bundle();
    badGenesis.priorHash = h('not-genesis');
    expect(verifyEvidenceBundle(badGenesis).chain.reason).toBe('genesis entry must start from the zero hash');
    const malformedEntry = bundle();
    malformedEntry.entries[0] = null as unknown as BundleEntry;
    expect(verifyEvidenceBundle(malformedEntry).chain.reason).toBe('entry is malformed');
    const unknownVersion = bundle();
    Object.assign(unknownVersion.entries[0]!, { hash_version: 3 });
    expect(verifyEvidenceBundle(unknownVersion).chain.reason).toBe('unsupported audit hash version 3');
    const wrongPrevious = bundle();
    wrongPrevious.entries[1]!.prev_hash = h('wrong-previous');
    expect(verifyEvidenceBundle(wrongPrevious).chain.reason).toBe('prev_hash does not match the previous line_hash');
    const shortEntries = bundle();
    shortEntries.entries.pop();
    expect(verifyEvidenceBundle(shortEntries).chain.reason).toBe('expected 12 entries, found 11');
    const emptyEntries = { ...bundle(), entries: [], anchors: [] };
    expect(verifyEvidenceBundle(emptyEntries).chain.reason).toBe('expected 12 entries, found 0');

    const wrongHead = bundle();
    expect(verifyEvidenceBundle(wrongHead, { expectedRange: { fromSeq: 0, toSeq: 11, headHash: h('wrong-head') } }).completeness)
      .toMatchObject({ scope: 'prefix', ok: false, reason: 'bundle head does not match the independently expected head' });
    expect(verifyEvidenceBundle(bundle(), { expectedRange: { fromSeq: 1, toSeq: 11 } }).completeness)
      .toMatchObject({ scope: 'prefix', ok: false, reason: 'bundle range does not match the independently expected range' });
    expect(verifyEvidenceBundle(bundle(), { expectedRange: { fromSeq: -1, toSeq: 11 } }).completeness)
      .toMatchObject({ scope: 'prefix', ok: false, reason: 'independent expected range is malformed' });
  });

  it('rejects malformed or inconsistent anchors and distinguishes signer identity from an attached key', () => {
    const malformedRange = bundle();
    malformedRange.anchors = [{ ...anchorFor(0, 4), fromSeq: -1 }];
    expect(verifyEvidenceBundle(malformedRange).anchors[0]).toMatchObject({ ok: false, reason: 'anchor range is malformed or outside the bundle range' });

    const wrongLeafCount = bundle();
    wrongLeafCount.anchors = [{ ...anchorFor(0, 4), leafCount: 4 }];
    expect(verifyEvidenceBundle(wrongLeafCount).anchors[0]).toMatchObject({ ok: false, reason: 'anchor leafCount does not match its range' });

    const wrongMethod = bundle();
    wrongMethod.anchors = [{ ...anchorFor(0, 4), method: 'rekor' as const }];
    expect(verifyEvidenceBundle(wrongMethod).anchors[0]).toMatchObject({ ok: false, reason: 'anchor method does not match its receipt' });

    const malformedWitnesses = bundle();
    malformedWitnesses.anchors = [anchorFor(0, 4)];
    Object.assign(malformedWitnesses.anchors[0]!, { witnesses: {} });
    expect(verifyEvidenceBundle(malformedWitnesses).anchors[0]).toMatchObject({ ok: false, reason: 'anchor witnesses are malformed' });

    const missingEntry = bundle();
    missingEntry.entries = missingEntry.entries.slice(1);
    expect(verifyEvidenceBundle(missingEntry).anchors[0]).toMatchObject({ ok: false, reason: 'entry 0 is not in the bundle' });

    const wrongRoot = bundle();
    wrongRoot.anchors = [{ ...anchorFor(0, 4), merkleRoot: h('wrong-root') }];
    expect(verifyEvidenceBundle(wrongRoot).anchors[0]).toMatchObject({ ok: false, reason: 'Merkle root does not match the entries' });

    const wrongAnchorHead = bundle();
    wrongAnchorHead.anchors = [{ ...anchorFor(0, 4), headHash: h('wrong-anchor-head') }];
    expect(verifyEvidenceBundle(wrongAnchorHead).anchors[0]).toMatchObject({ ok: false, reason: 'head hash does not match the last entry' });

    const attachedKey = verifyEvidenceBundle(bundle()).anchors[0]!;
    expect(attachedKey).toMatchObject({ ok: true, signerTrust: 'attached-key-untrusted' });
    const pinned = verifyEvidenceBundle(bundle(), { trustedSelfAttestationKeys: [{ keyId: key.keyId, publicKey: key.publicKey }] }).anchors[0]!;
    expect(pinned).toMatchObject({ ok: true, signerTrust: 'pinned' });
    const mismatchedPin = verifyEvidenceBundle(bundle(), { trustedSelfAttestationKeys: [{ keyId: key.keyId, publicKey: h('not-a-public-key') }] }).anchors[0]!;
    expect(mismatchedPin).toMatchObject({ ok: false, signerTrust: 'mismatch', reason: 'receipt key does not match the independently pinned key' });

    const mismatchedReceipt = bundle();
    mismatchedReceipt.anchors = [{ ...anchorFor(0, 4), receipt: { ...anchorFor(0, 4).receipt, signature: 'invalid' } }];
    expect(verifyEvidenceBundle(mismatchedReceipt).anchors[0]).toMatchObject({ ok: false, reason: expect.any(String) });
    const badWitness = bundle();
    badWitness.anchors = [{ ...anchorFor(0, 4), witnesses: [{ ...anchorFor(0, 4).receipt, signature: 'invalid' }] }];
    expect(verifyEvidenceBundle(badWitness).anchors[0]).toMatchObject({
      ok: false,
      witnesses: [expect.objectContaining({ ok: false })],
    });
  });
});
