import { describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import { base32Decode, base32Encode, consumeRecoveryCode, generateRecoveryCodes, generateTotpSecret, hashRecoveryCode, hotpCode, otpauthUri, totpCode, totpMatchingStep, verifyTotp } from '../src/mfa';
import { assertionOptions, decodeCbor, encodeCbor, registrationOptions, simulateAuthenticator, verifyAssertion, verifyRegistration } from '../src/webauthn';

describe('TOTP (RFC 6238)', () => {
  // RFC 6238 appendix B vectors for HMAC-SHA1 with the ASCII secret "12345678901234567890" (8-digit codes there; the 6-digit suffix is what we check).
  const secret = base32Encode(Buffer.from('12345678901234567890'));
  it('matches the RFC test vectors', () => {
    const vectors: Array<[number, string]> = [[59, '94287082'], [1111111109, '07081804'], [1111111111, '14050471'], [1234567890, '89005924'], [2000000000, '69279037'], [20000000000, '65353130']];
    for (const [t, code8] of vectors) expect(totpCode(secret, t * 1000)).toBe(code8.slice(-6));
    expect(hotpCode(secret, 1)).toBe('287082');
  });
  it('verifies within a one-step window, refuses stale and malformed codes, and round-trips base32', () => {
    const now = 1_700_000_000_000;
    const code = totpCode(secret, now);
    expect(verifyTotp(secret, code, { nowMs: now })).toBe(true);
    expect(verifyTotp(secret, code, { nowMs: now + 30_000 })).toBe(true);
    expect(verifyTotp(secret, code, { nowMs: now + 90_000 })).toBe(false);
    expect(verifyTotp(secret, '12 34 56', { nowMs: now })).toBe(false);
    expect(verifyTotp(secret, 'abcdef', { nowMs: now })).toBe(false);
    const s = generateTotpSecret();
    expect(s).toMatch(/^[A-Z2-7]{32}$/);
    expect(base32Encode(base32Decode(s))).toBe(s);
    expect(otpauthUri({ secretBase32: s, issuer: 'Govern Agents', account: 'jane@acme.com' })).toContain(`otpauth://totp/Govern%20Agents%3Ajane%40acme.com?secret=${s}&issuer=Govern%20Agents`);
  });
  it('totpMatchingStep returns the step the code matched, in the same window as verifyTotp, so a vote can record it', () => {
    const now = 1_700_000_000_000;
    const step = Math.floor(now / 30_000);
    const code = totpCode(secret, now);
    expect(totpMatchingStep(secret, code, { nowMs: now })).toBe(step);
    // Accepted one step later, but still recorded as the step the code belongs to.
    expect(totpMatchingStep(secret, code, { nowMs: now + 30_000 })).toBe(step);
    expect(totpMatchingStep(secret, totpCode(secret, now - 30_000), { nowMs: now })).toBe(step - 1);
    expect(totpMatchingStep(secret, code, { nowMs: now + 90_000 })).toBeNull();
    expect(totpMatchingStep(secret, 'abcdef', { nowMs: now })).toBeNull();
    expect(totpMatchingStep(secret, '', { nowMs: now })).toBeNull();
  });
  it('recovery codes are consumed once', () => {
    const codes = generateRecoveryCodes();
    expect(codes).toHaveLength(10);
    const hashes = codes.map(hashRecoveryCode);
    const left = consumeRecoveryCode(hashes, codes[3]!.toUpperCase());
    expect(left).toHaveLength(9);
    expect(consumeRecoveryCode(left!, codes[3]!)).toBeNull();
    expect(consumeRecoveryCode(hashes, 'nope-nope')).toBeNull();
  });
});

describe('WebAuthn', () => {
  const rpId = 'app.example.com';
  const origin = 'https://app.example.com';
  it('registers and asserts with a simulated P-256 authenticator; refuses tampering, wrong origin, cloned counters', () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const auth = simulateAuthenticator({ rpId, origin, key: publicKey, privateKey });
    const reg = registrationOptions({ rpId, rpName: 'Govern Agents', userId: 'u1', userName: 'jane@acme.com' });
    expect(reg.options).toMatchObject({ rp: { id: rpId }, attestation: 'none' });
    const registered = verifyRegistration(auth.register(reg.challenge), { challenge: reg.challenge, origin, rpId });
    expect(registered.ok).toBe(true);
    if (!registered.ok) return;
    expect(registered).toMatchObject({ credentialId: auth.credentialId, alg: -7, transports: ['internal'] });
    expect(verifyRegistration(auth.register('other'), { challenge: reg.challenge, origin, rpId })).toMatchObject({ ok: false, reason: 'challenge mismatch' });
    expect(verifyRegistration(auth.register(reg.challenge), { challenge: reg.challenge, origin: 'https://evil.example', rpId })).toMatchObject({ ok: false, reason: 'origin mismatch' });
    expect(verifyRegistration(auth.register(reg.challenge), { challenge: reg.challenge, origin, rpId: 'other.example' })).toMatchObject({ ok: false, reason: 'rpId mismatch' });
    const asrt = assertionOptions({ rpId, allowCredentialIds: [registered.credentialId] });
    const stored = { publicKeyCose: registered.publicKeyCose, counter: 0 };
    const ok = verifyAssertion(auth.assert(asrt.challenge, 1), stored, { challenge: asrt.challenge, origin, rpId });
    expect(ok).toEqual({ ok: true, counter: 1 });
    expect(verifyAssertion(auth.assert(asrt.challenge, 1), { ...stored, counter: 1 }, { challenge: asrt.challenge, origin, rpId })).toMatchObject({ ok: false, reason: expect.stringContaining('counter') });
    expect(verifyAssertion(auth.assert('wrong', 2), stored, { challenge: asrt.challenge, origin, rpId })).toMatchObject({ ok: false, reason: 'challenge mismatch' });
    expect(verifyAssertion(auth.assert(asrt.challenge, 2, { type: 'webauthn.create' }), stored, { challenge: asrt.challenge, origin, rpId })).toMatchObject({ ok: false, reason: 'wrong ceremony type' });
    expect(verifyAssertion(auth.assert(asrt.challenge, 2, { flags: 0x01 }), stored, { challenge: asrt.challenge, origin, rpId, requireUserVerification: true })).toMatchObject({ ok: false, reason: 'user verification required' });
    const other = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const forged = simulateAuthenticator({ rpId, origin, key: other.publicKey, privateKey: other.privateKey, credentialId: Buffer.from(auth.credentialId, 'base64url') });
    expect(verifyAssertion(forged.assert(asrt.challenge, 3), stored, { challenge: asrt.challenge, origin, rpId })).toMatchObject({ ok: false, reason: 'signature invalid' });
  });
  it('supports RSA keys and round-trips CBOR', () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const auth = simulateAuthenticator({ rpId, origin, key: publicKey, privateKey });
    const reg = registrationOptions({ rpId, rpName: 'x', userId: 'u', userName: 'u' });
    const registered = verifyRegistration(auth.register(reg.challenge), { challenge: reg.challenge, origin, rpId });
    expect(registered.ok && registered.alg).toBe(-257);
    if (!registered.ok) return;
    const asrt = assertionOptions({ rpId, allowCredentialIds: [registered.credentialId] });
    expect(verifyAssertion(auth.assert(asrt.challenge, 5), { publicKeyCose: registered.publicKeyCose, counter: 4 }, { challenge: asrt.challenge, origin, rpId })).toEqual({ ok: true, counter: 5 });
    const value = new Map<unknown, unknown>([[1, 'a'], ['b', [1, -2, true, null, new Uint8Array([9, 8])]], [3, 70000]]);
    const back = decodeCbor(encodeCbor(value)) as Map<unknown, unknown>;
    expect(back.get(1)).toBe('a');
    expect(back.get(3)).toBe(70000);
    expect((back.get('b') as unknown[])[1]).toBe(-2);
  });
});
