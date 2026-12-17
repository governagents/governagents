/**
 * The hook's fingerprints use `node:crypto`'s HMAC-SHA-256 (`nativeHmacSha256`
 * in `src/hook/local-scan.ts`, 2.7 bench work) instead of the policy package's
 * portable one, which runs a SHA-256 in JavaScript before the JIT has warmed up
 * in every hook process. The tokens must not change: the server, the evidence
 * and every exemption compare fingerprints made by the portable HMAC.
 */
import { describe, expect, it } from 'bun:test';
import { randomBytes } from 'node:crypto';
import { fingerprintSecret, fingerprintToken, portableHmacSha256 } from '@governagents/policy/classify';
import { nativeHmacSha256 } from '../src/hook/local-scan';

describe('nativeHmacSha256', () => {
  it('gives the portable HMAC\'s bytes for every key and message length around the block size', () => {
    for (const keyLength of [0, 1, 31, 32, 63, 64, 65, 200]) {
      for (const messageLength of [0, 1, 55, 56, 63, 64, 65, 1_000]) {
        const key = new Uint8Array(randomBytes(keyLength));
        const message = new Uint8Array(randomBytes(messageLength));
        expect(Buffer.from(nativeHmacSha256(key, message)).toString('hex')).toBe(Buffer.from(portableHmacSha256(key, message)).toString('hex'));
      }
    }
  });

  it('gives the same fingerprint token for a secret, outside ASCII included', () => {
    const key = new Uint8Array(randomBytes(32));
    for (const value of ['short', 'x'.repeat(500), 'pässwörd-✓-😀', '']) {
      for (const detector of ['secret.stripe-live-key', 'tenant.custom']) {
        expect(fingerprintToken(detector, fingerprintSecret(key, detector, value, nativeHmacSha256))).toBe(fingerprintToken(detector, fingerprintSecret(key, detector, value)));
      }
    }
  });
});
