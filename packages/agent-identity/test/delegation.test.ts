import { describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import { generateAgentKeypair, privateKeyObject } from '../src/index';
import { parseSwyToken, swyChecksum, unwrapSwyToken } from '../src/token-family';
import { createDelegationToken, delegationChainHash, formatDelegationHeader, intersectScopes, parseDelegationHeader, parseDelegationToken, scopeAdmits, verifyDelegationChain, verifyDelegationToken } from '../src/delegation';

describe('delegation tokens', () => {
  const root = { id: 'root-agent', kp: generateAgentKeypair() };
  const a = { id: 'agent-a', kp: generateAgentKeypair() };
  const b = { id: 'agent-b', kp: generateAgentKeypair() };
  const keysFor = (id: string) => (id === root.id ? [root.kp.publicKey] : id === a.id ? [a.kp.publicKey] : id === b.id ? [b.kp.publicKey] : []);

  it('creates and verifies a token; expiry, wrong key, subject mismatch and tampering are refused', () => {
    const now = 1_800_000_000_000;
    const tok = createDelegationToken({ issuerAgentId: root.id, subjectAgentId: a.id, privateKeyPem: root.kp.privateKeyPem, ttlMs: 60_000, scope: { hosts: ['api.github.com'] }, purpose: 'triage', nowMs: now });
    
    expect(tok.startsWith('swyd_')).toBe(true);
    expect(parseSwyToken(tok)?.kind).toBe('delegation');
    const parsed = parseDelegationToken(tok);
    expect(parsed.ok && parsed.claims).toMatchObject({ v: 1, iss: root.id, sub: a.id, iat: now, exp: now + 60_000, scope: { hosts: ['api.github.com'] }, purpose: 'triage' });
    expect(verifyDelegationToken(tok, { publicKeys: [root.kp.publicKey], nowMs: now + 1 }).ok).toBe(true);
    expect(verifyDelegationToken(tok, { publicKeys: [root.kp.publicKey], nowMs: now + 60_001 })).toEqual({ ok: false, reason: 'expired' });
    expect(verifyDelegationToken(tok, { publicKeys: [a.kp.publicKey], nowMs: now })).toEqual({ ok: false, reason: 'bad-signature' });
    expect(verifyDelegationToken(tok, { publicKeys: [], nowMs: now })).toEqual({ ok: false, reason: 'no-keys' });
    expect(verifyDelegationToken(tok, { publicKeys: [root.kp.publicKey], nowMs: now, subjectAgentId: b.id })).toEqual({ ok: false, reason: 'subject-mismatch' });
    const [payload, sig] = unwrapSwyToken(tok, 'delegation')!.split('.');
    const forgedBody = `${Buffer.from(JSON.stringify({ ...(parsed.ok ? parsed.claims : {}), sub: b.id })).toString('base64url')}.${sig}`;
    // A valid checksum around a forged body: the signature is what refuses it.
    const tampered = `swyd_${forgedBody}${swyChecksum(forgedBody)}`;
    expect(verifyDelegationToken(tampered, { publicKeys: [root.kp.publicKey], nowMs: now })).toEqual({ ok: false, reason: 'bad-signature' });
    // A one-character change anywhere after the prefix breaks the checksum.
    for (let i = 5; i < tok.length; i += 11) expect(parseDelegationToken(tok.slice(0, i) + (tok[i] === 'A' ? 'B' : 'A') + tok.slice(i + 1)).ok).toBe(false);
    expect(parseDelegationToken(`swyd_${payload}${swyChecksum(payload!)}`).ok).toBe(false);
    expect(parseDelegationToken(`syd1.${payload}`).ok).toBe(false);
    expect(parseDelegationToken('nope').ok).toBe(false);
    expect(() => createDelegationToken({ issuerAgentId: a.id, subjectAgentId: a.id, privateKeyPem: a.kp.privateKeyPem })).toThrow();
  });

  it('verifies a two-hop chain root-first, intersects scopes, and refuses broken chains', async () => {
    const now = 1_800_000_000_000;
    const t1 = createDelegationToken({ issuerAgentId: root.id, subjectAgentId: a.id, privateKeyPem: root.kp.privateKeyPem, ttlMs: 120_000, scope: { tools: ['github/get_issue', 'github/create_issue'], hosts: ['api.github.com', 'api.openai.com'] }, nowMs: now });
    const t2 = createDelegationToken({ issuerAgentId: a.id, subjectAgentId: b.id, privateKeyPem: a.kp.privateKeyPem, ttlMs: 30_000, scope: { tools: ['github/get_issue'] }, nowMs: now });
    const header = formatDelegationHeader([t1, t2]);
    const tokens = parseDelegationHeader(header);
    const ok = await verifyDelegationChain(tokens, { requesterAgentId: b.id, keysFor, nowMs: now + 10 });
    expect(ok.ok).toBe(true);
    if (!ok.ok) return;
    expect(ok.chain).toMatchObject({ rootAgentId: root.id, leafAgentId: b.id, depth: 2, expiresAt: now + 30_000, scope: { tools: ['github/get_issue'], hosts: ['api.github.com', 'api.openai.com'] }, chainHash: delegationChainHash(tokens) });
    expect(scopeAdmits(ok.chain.scope, { action: 'tool.call', toolId: 'github/get_issue' }).ok).toBe(true);
    expect(scopeAdmits(ok.chain.scope, { action: 'tool.call', toolId: 'github/create_issue' }).ok).toBe(false);
    expect(scopeAdmits(ok.chain.scope, { action: 'http.request', host: 'api.openai.com' }).ok).toBe(true);
    expect(scopeAdmits(ok.chain.scope, { action: 'http.request', host: 'evil.example' }).ok).toBe(false);
    expect(scopeAdmits({}, { action: 'sampling.create' }).ok).toBe(true);
    expect(scopeAdmits({ actions: ['tool.call'] }, { action: 'sampling.create' }).ok).toBe(false);
    // wrong requester, wrong order, a cycle, and a hop signed by the wrong agent
    expect(await verifyDelegationChain([t1, t2], { requesterAgentId: a.id, keysFor, nowMs: now })).toMatchObject({ ok: false, reason: 'subject-mismatch', hop: 1 });
    expect(await verifyDelegationChain([t2, t1], { requesterAgentId: a.id, keysFor, nowMs: now })).toMatchObject({ ok: false, reason: 'issuer-mismatch', hop: 1 });
    const back = createDelegationToken({ issuerAgentId: b.id, subjectAgentId: root.id, privateKeyPem: b.kp.privateKeyPem, nowMs: now });
    expect(await verifyDelegationChain([t1, t2, back], { requesterAgentId: root.id, keysFor, nowMs: now })).toMatchObject({ ok: false, reason: 'cycle', hop: 2 });
    const forged = createDelegationToken({ issuerAgentId: a.id, subjectAgentId: b.id, privateKeyPem: b.kp.privateKeyPem, nowMs: now });
    expect(await verifyDelegationChain([t1, forged], { requesterAgentId: b.id, keysFor, nowMs: now })).toMatchObject({ ok: false, reason: 'bad-signature', hop: 1 });
    expect(await verifyDelegationChain([], { requesterAgentId: b.id, keysFor })).toMatchObject({ ok: false, reason: 'empty' });
    expect(intersectScopes([undefined, { hosts: ['a', 'b'] }, { hosts: ['b', 'c'], tools: [] }])).toEqual({ hosts: ['b'], tools: [] });
  });

  it('accepts a syd1 token minted before the family until its own expiry (no one-release sunset), with the same signature', () => {
    const now = 1_800_000_000_000;
    // Exactly what createDelegationToken produced before this feature.4b3.
    const claims = { v: 1, iss: root.id, sub: a.id, iat: now, exp: now + 60_000, jti: 'legacy-jti-0001' };
    const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
    const sig = crypto.sign(null, Buffer.from(`syd1.${payload}`, 'utf8'), privateKeyObject(root.kp.privateKeyPem)).toString('base64url');
    const legacy = `syd1.${payload}.${sig}`;
    expect(verifyDelegationToken(legacy, { publicKeys: [root.kp.publicKey], nowMs: now + 1, subjectAgentId: a.id })).toMatchObject({ ok: true, claims });
    expect(verifyDelegationToken(legacy, { publicKeys: [root.kp.publicKey], nowMs: now + 60_001 })).toEqual({ ok: false, reason: 'expired' });
    // The family envelope around the same signed body verifies the same way.
    const wrapped = `swyd_${payload}.${sig}${swyChecksum(`${payload}.${sig}`)}`;
    expect(verifyDelegationToken(wrapped, { publicKeys: [root.kp.publicKey], nowMs: now + 1, subjectAgentId: a.id })).toMatchObject({ ok: true, claims });
    // A chain may mix the two forms while old tokens live out their expiry.
    const t2 = createDelegationToken({ issuerAgentId: a.id, subjectAgentId: b.id, privateKeyPem: a.kp.privateKeyPem, ttlMs: 30_000, nowMs: now });
    return verifyDelegationChain([legacy, t2], { requesterAgentId: b.id, keysFor, nowMs: now + 10 }).then((r) => expect(r.ok).toBe(true));
  });
});

/**
 * Review R2-02: issuer keys with an id and an expiry. A key past its expiry never signs, each hop records the key that
 * signed it, and the chain expires no later than its keys. Bare public keys keep working as before.
 */
describe('delegation chains against issuer keys with ids and expiries (R2-02)', () => {
  const now = 1_800_000_000_000;
  const root = { id: 'root-agent', kp: generateAgentKeypair(), ci: generateAgentKeypair() };
  const mid = { id: 'agent-mid', kp: generateAgentKeypair() };
  const leaf = { id: 'agent-leaf' };
  const hour = 3_600_000;
  const t1 = (pem = root.kp.privateKeyPem) => createDelegationToken({ issuerAgentId: root.id, subjectAgentId: mid.id, privateKeyPem: pem, ttlMs: hour, nowMs: now });
  const t2 = () => createDelegationToken({ issuerAgentId: mid.id, subjectAgentId: leaf.id, privateKeyPem: mid.kp.privateKeyPem, ttlMs: hour, nowMs: now });

  it('records the signing key per hop and caps the chain at the earliest key expiry', async () => {
    const keys = { [root.id]: [{ id: 'k-root', publicKey: root.kp.publicKey, expiresAtMs: null }, { id: 'k-ci', publicKey: root.ci.publicKey, expiresAtMs: now + 60_000 }], [mid.id]: [{ id: 'k-mid', publicKey: mid.kp.publicKey }] } as Record<string, Array<{ id: string; publicKey: string; expiresAtMs?: number | null }>>;
    const v = await verifyDelegationChain([t1(root.ci.privateKeyPem), t2()], { requesterAgentId: leaf.id, nowMs: now, keysFor: (id) => keys[id] ?? [] });
    expect(v.ok).toBe(true);
    if (!v.ok) return;
    expect(v.chain.hops.map((h) => [h.kid, h.keyExpiresAt])).toEqual([['k-ci', now + 60_000], ['k-mid', undefined]]);
    expect(v.chain.expiresAt).toBe(now + 60_000);
    // signed by the key without an expiry: the tokens' own expiry
    const plain = await verifyDelegationChain([t1(), t2()], { requesterAgentId: leaf.id, nowMs: now, keysFor: (id) => keys[id] ?? [] });
    expect(plain.ok && plain.chain.hops[0]!.kid).toBe('k-root');
    expect(plain.ok && plain.chain.expiresAt).toBe(now + hour);
  });

  it('an expired key never signs, alone or beside another key; an expired intermediate issuer breaks the chain at its hop', async () => {
    const expiredCi = { id: 'k-ci', publicKey: root.ci.publicKey, expiresAtMs: now - 1 };
    expect(await verifyDelegationChain([t1(root.ci.privateKeyPem)], { requesterAgentId: mid.id, nowMs: now, keysFor: () => [expiredCi] })).toEqual({ ok: false, reason: 'no-keys', hop: 0 });
    expect(await verifyDelegationChain([t1(root.ci.privateKeyPem)], { requesterAgentId: mid.id, nowMs: now, keysFor: () => [expiredCi, { id: 'k-root', publicKey: root.kp.publicKey }] })).toEqual({ ok: false, reason: 'bad-signature', hop: 0 });
    const keysFor = (id: string) => (id === root.id ? [{ id: 'k-root', publicKey: root.kp.publicKey }] : id === mid.id ? [{ id: 'k-mid', publicKey: mid.kp.publicKey, expiresAtMs: now }] : []);
    expect(await verifyDelegationChain([t1(), t2()], { requesterAgentId: leaf.id, nowMs: now, keysFor })).toEqual({ ok: false, reason: 'no-keys', hop: 1 });
  });

  it('bare public keys still verify and record no key', async () => {
    const v = await verifyDelegationChain([t1(), t2()], { requesterAgentId: leaf.id, nowMs: now, keysFor: (id) => (id === root.id ? [root.kp.publicKey] : [mid.kp.publicKey]) });
    expect(v.ok && v.chain.hops.every((h) => h.kid === undefined && h.keyExpiresAt === undefined)).toBe(true);
    expect(v.ok && v.chain.expiresAt).toBe(now + hour);
  });
});
