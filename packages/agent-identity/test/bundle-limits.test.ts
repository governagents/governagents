/**
 * Both `syb1` kinds, the hook's offline bundle and the hybrid proxy's bundle, refuse a
 * token over the size limit as `too-large` before it is split, decoded or parsed; the limit is the caller's
 * (`maxBytes`) with a generous default; and tampered, older and expired tokens are refused with their own reasons.
 * Every key here is generated per run.
 */
import { describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import {
  bundleSizeLimit,
  generateAgentKeypair,
  hybridPolicyHash,
  keyFingerprint,
  MAX_HYBRID_BUNDLE_BYTES,
  MAX_OFFLINE_BUNDLE_BYTES,
  mintHybridBundle,
  mintOfflineBundle,
  offlineBundlePublicKey,
  parseHybridBundle,
  parseOfflineBundle,
  verifyHybridBundle,
  verifyOfflineBundle,
  type HybridBundleClaims,
  type OfflineBundleClaims,
} from '../src/index';

const HOUR = 3_600_000;
const NOW = 1_800_000_000_000;
const pem = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const pub = offlineBundlePublicKey(pem, 'k1');
const AGENT_KEY = keyFingerprint(generateAgentKeypair().publicKey);
const bind = { tenantSlug: 'acme', agentId: 'agent-1', agentKey: AGENT_KEY, now: NOW + HOUR };

const offline = (extra: Partial<OfflineBundleClaims> = {}): string => mintOfflineBundle(pem, {
  v: 2, kid: 'k1', tenant: '00000000-0000-4000-8000-000000000001', tenantSlug: 'acme', agent: 'agent-1', agentKey: AGENT_KEY,
  seq: 3, iat: NOW, exp: NOW + 8 * HOUR, classifierVersion: '', detectorCatalogVersion: '', tierMapHash: '', dlpProfileHash: 'a'.repeat(64),
  customPolicyFamilies: [], freezeWindows: [], killSwitch: false, mode: 'bounded', stale: 'reads', offlineSafe: [], agentDefinitions: 'block',
  ...extra,
}).token;
const POLICY = { slug: 'tools', version: 1, mode: 'enforce' as const, bindingId: 'b1', cedar: 'permit(principal, action == SwaYantra::Action::"tool.call", resource);' };
const LOOSE = { ...POLICY, cedar: 'permit(principal, action, resource);' };
const hybrid = (extra: Partial<HybridBundleClaims> = {}): string => {
  const policies = extra.policies ?? [POLICY];
  return mintHybridBundle(pem, { v: 1, typ: 'hybrid', kid: 'k1', tenant: '00000000-0000-4000-8000-000000000001', tenantSlug: 'acme', agent: 'agent-1', agentKey: AGENT_KEY, seq: 3, iat: NOW, exp: NOW + 8 * HOUR, hash: hybridPolicyHash(policies), policies, ...extra }).token;
};
/** The same token with one field of its claims changed and the signature kept. */
const tamper = (token: string, change: Record<string, unknown>): string => {
  const [v, payload, sig] = token.split('.') as [string, string, string];
  return `${v}.${Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')), ...change })).toString('base64url')}.${sig}`;
};

describe('bundleSizeLimit', () => {
  it('is the caller\'s positive whole number, else the default', () => {
    expect(bundleSizeLimit(undefined, 64)).toBe(64);
    expect(bundleSizeLimit(1_000_000, 64)).toBe(1_000_000);
    expect(bundleSizeLimit(1, 64)).toBe(1);
    for (const bad of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 60]) expect(bundleSizeLimit(bad, 64)).toBe(64);
  });
});

describe.each([
  ['offline', MAX_OFFLINE_BUNDLE_BYTES, offline, verifyOfflineBundle as typeof verifyHybridBundle, parseOfflineBundle as (t: string, m?: number) => unknown, { offlineSafe: ['build'] }],
  ['hybrid', MAX_HYBRID_BUNDLE_BYTES, hybrid, verifyHybridBundle, parseHybridBundle as (t: string, m?: number) => unknown, { policies: [LOOSE], hash: hybridPolicyHash([LOOSE]) }],
] as const)('the %s bundle', (_kind, defaultLimit, mint, verify, parse, loosen) => {
  const token = mint();

  it('verifies a good token under the default limit', () => {
    expect(token.length).toBeLessThan(defaultLimit);
    expect(verify(token, [pub], bind)).toMatchObject({ ok: true, claims: { seq: 3 } });
  });

  it('refuses a token over the limit as too-large before parsing it, whatever it holds', () => {
    // garbage over the limit: no split, no decode, no JSON
    expect(verify('x'.repeat(defaultLimit + 1), [pub], bind)).toEqual({ ok: false, reason: 'too-large' });
    expect(verify(`syb1.${'A'.repeat(defaultLimit)}.x`, [pub], bind)).toEqual({ ok: false, reason: 'too-large' });
    // a real, signed token over a lowered limit: refused, and no claims come back
    expect(verify(token, [pub], { ...bind, maxBytes: token.length - 1 })).toEqual({ ok: false, reason: 'too-large' });
    expect(verify(token, [pub], { ...bind, maxBytes: token.length }).ok).toBe(true);
    expect(parse(token, token.length - 1)).toBeNull();
    expect(parse(token, token.length)).not.toBeNull();
    // an unusable limit gives the default, never a refusal of every bundle
    for (const bad of [0, -1, 0.5]) expect(verify(token, [pub], { ...bind, maxBytes: bad }).ok).toBe(true);
  });

  it('refuses a tampered token (a loosened claim, a swapped signature) as signature', () => {
    expect(verify(tamper(token, loosen), [pub], bind)).toEqual({ ok: false, reason: 'signature' });
    const other = mint({ seq: 4 }).split('.')[2];
    const [v, payload] = token.split('.');
    expect(verify(`${v}.${payload}.${other}`, [pub], bind)).toEqual({ ok: false, reason: 'signature' });
  });

  it('refuses an older token than the one held as rolled-back, and an expired one as expired; both keep their verified claims', () => {
    expect(verify(token, [pub], { ...bind, minSeq: 4 })).toMatchObject({ ok: false, reason: 'rolled-back', claims: { seq: 3 } });
    expect(verify(token, [pub], { ...bind, minSeq: 3 }).ok).toBe(true);
    expect(verify(token, [pub], { ...bind, now: NOW + 8 * HOUR })).toMatchObject({ ok: false, reason: 'expired', claims: { seq: 3 } });
    expect(verify(token, [pub], { ...bind, now: NOW - HOUR })).toMatchObject({ ok: false, reason: 'not-yet-valid' });
  });
});
