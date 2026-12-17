/**
 * The signed hybrid gateway bundle (`syb1`, `typ:
 * "hybrid"`). Canonical encoding; verification with the right key; a wrong
 * key, tampered policies, an expired bundle and a lower sequence are
 * rejected; key rotation by kid; the binding to tenant, agent and agent key;
 * and a hybrid token is never an offline bundle, or the other way round.
 * Every key here is generated per run.
 */
import { describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import {
  canonicalHybridClaims,
  generateAgentKeypair,
  hybridClaimsProblem,
  hybridPolicyHash,
  keyFingerprint,
  mintHybridBundle,
  mintOfflineBundle,
  offlineBundlePublicKey,
  parseHybridBundle,
  verifyHybridBundle,
  verifyOfflineBundle,
  OFFLINE_BUNDLE_VERSION,
  type HybridBundleClaims,
  type HybridBundlePolicy,
  type OfflineBundleKey,
} from '../src/index';

const HOUR = 3_600_000;
const NOW = 1_800_000_000_000;

function signingKey(kid: string): { pem: string; pub: OfflineBundleKey } {
  const pem = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  return { pem, pub: offlineBundlePublicKey(pem, kid) };
}

const agent = generateAgentKeypair();
const AGENT_KEY = keyFingerprint(agent.publicKey);
const POLICIES: HybridBundlePolicy[] = [
  { slug: 'tools', version: 2, mode: 'enforce', bindingId: 'b-2', cedar: 'permit(principal, action == SwaYantra::Action::"tool.call", resource);' },
  { slug: 'no-deletes', version: 3, mode: 'approve', bindingId: 'b-1', cedar: 'forbid(principal, action == SwaYantra::Action::"tool.call", resource) when { resource.name like "delete_*" };' },
];

function claims(extra: Partial<HybridBundleClaims> = {}): HybridBundleClaims {
  const policies = extra.policies ?? POLICIES;
  return {
    v: 1, typ: 'hybrid', kid: 'k1', tenant: '00000000-0000-4000-8000-000000000001', tenantSlug: 'acme', agent: 'AGENT-1', agentKey: AGENT_KEY,
    seq: 4, iat: NOW, exp: NOW + 8 * HOUR, hash: hybridPolicyHash(policies), policies,
    ...extra,
  };
}

const k1 = signingKey('k1');
const k2 = signingKey('k2');
const bind = { tenantSlug: 'acme', agentId: 'agent-1', agentKey: AGENT_KEY, now: NOW + HOUR };

describe('hybrid bundle encoding', () => {
  it('is syb1.<payload>.<sig> over canonical claims: fixed key order, policies sorted', () => {
    const { token, claims: signed } = mintHybridBundle(k1.pem, claims());
    const [v, payload, sig] = token.split('.');
    expect(v).toBe(OFFLINE_BUNDLE_VERSION);
    expect(Buffer.from(sig!, 'base64url')).toHaveLength(64);
    const json = Buffer.from(payload!, 'base64url').toString('utf8');
    expect(json).toBe(canonicalHybridClaims(claims()));
    expect(Object.keys(JSON.parse(json))).toEqual(['v', 'typ', 'kid', 'tenant', 'tenantSlug', 'agent', 'agentKey', 'seq', 'iat', 'exp', 'hash', 'policies']);
    expect(signed.policies.map((p) => p.slug)).toEqual(['no-deletes', 'tools']);
    expect(Object.keys(signed.policies[0]!)).toEqual(['slug', 'version', 'mode', 'bindingId', 'cedar']);
    // the order the server listed them in does not change the token
    expect(mintHybridBundle(k1.pem, claims({ policies: [...POLICIES].reverse() })).token.split('.')[1]).toBe(payload);
    expect(parseHybridBundle(token)).toEqual(signed);
  });

  it('the hash covers every policy in a total order and must match the policies', () => {
    const hash = crypto.createHash('sha256').update(JSON.stringify([...POLICIES].sort((a, b) => (a.slug < b.slug ? -1 : 1)).map((p) => [p.slug, p.version, p.mode, p.cedar]))).digest('hex');
    expect(hybridPolicyHash(POLICIES)).toBe(hash);
    expect(hybridPolicyHash([...POLICIES].reverse())).toBe(hash);
    expect(hybridPolicyHash([{ ...POLICIES[0]!, mode: 'warn' }, POLICIES[1]!])).not.toBe(hash);
    expect(hybridClaimsProblem(claims({ hash: '0'.repeat(64) }))).toBe('hash does not match the policies');
    expect(() => mintHybridBundle(k1.pem, claims({ hash: '0'.repeat(64) }))).toThrow(/hash does not match/);
  });

  it('refuses claims it cannot sign', () => {
    expect(hybridClaimsProblem(claims({ seq: 0 }))).toMatch(/seq/);
    expect(hybridClaimsProblem(claims({ exp: NOW + 25 * HOUR }))).toMatch(/1 to 24 hours/);
    expect(hybridClaimsProblem(claims({ kid: 'a.b' }))).toMatch(/kid/);
    expect(hybridClaimsProblem(claims({ typ: 'offline' as 'hybrid' }))).toMatch(/typ/);
    expect(hybridClaimsProblem(claims({ policies: [{ ...POLICIES[0]!, mode: 'yolo' as 'enforce' }] }))).toMatch(/mode/);
    expect(hybridClaimsProblem(claims({ policies: [{ ...POLICIES[0]!, version: 0 }] }))).toMatch(/version/);
    const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    expect(() => mintHybridBundle(rsa, claims())).toThrow(/Ed25519/);
  });
});

describe('verifyHybridBundle', () => {
  const token = mintHybridBundle(k1.pem, claims()).token;

  it('verifies with the right key and binding', () => {
    const r = verifyHybridBundle(token, [k1.pub], bind);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.claims.seq).toBe(4);
  });

  it('refuses a wrong key, an unknown kid, tampered policies and a non-canonical payload', () => {
    expect(verifyHybridBundle(token, [{ kid: 'k1', publicKey: k2.pub.publicKey }], bind)).toEqual({ ok: false, reason: 'signature' });
    expect(verifyHybridBundle(token, [k2.pub], bind)).toEqual({ ok: false, reason: 'unknown-key' });
    const [v, payload, sig] = token.split('.');
    const forged = JSON.parse(Buffer.from(payload!, 'base64url').toString('utf8')) as HybridBundleClaims;
    forged.policies = forged.policies.filter((p) => p.slug !== 'no-deletes');
    forged.hash = hybridPolicyHash(forged.policies);
    const tampered = `${v}.${Buffer.from(JSON.stringify(forged)).toString('base64url')}.${sig}`;
    expect(verifyHybridBundle(tampered, [k1.pub], bind)).toEqual({ ok: false, reason: 'signature' });
    // the same claims, re-ordered keys: refused even though they parse
    const reordered = JSON.parse(Buffer.from(payload!, 'base64url').toString('utf8')) as Record<string, unknown>;
    const { v: _v, ...rest } = reordered;
    const loose = `${v}.${Buffer.from(JSON.stringify({ ...rest, v: _v })).toString('base64url')}.${sig}`;
    expect(verifyHybridBundle(loose, [k1.pub], bind)).toEqual({ ok: false, reason: 'signature' });
    expect(verifyHybridBundle('syb1.garbage.x', [k1.pub], bind)).toEqual({ ok: false, reason: 'malformed' });
    // Over the size limit is its own reason, decided before anything is parsed
    expect(verifyHybridBundle(`syb1.${'A'.repeat(9 * 1024 * 1024)}.x`, [k1.pub], bind)).toEqual({ ok: false, reason: 'too-large' });
  });

  it('refuses an expired bundle, one from the future, and a lower sequence', () => {
    expect(verifyHybridBundle(token, [k1.pub], { ...bind, now: NOW + 8 * HOUR })).toMatchObject({ ok: false, reason: 'expired' });
    expect(verifyHybridBundle(token, [k1.pub], { ...bind, now: NOW - HOUR })).toMatchObject({ ok: false, reason: 'not-yet-valid' });
    expect(verifyHybridBundle(token, [k1.pub], { ...bind, minSeq: 5 })).toMatchObject({ ok: false, reason: 'rolled-back' });
    expect(verifyHybridBundle(token, [k1.pub], { ...bind, minSeq: 4 }).ok).toBe(true);
  });

  it('is bound to the tenant, the agent and the agent key it was issued to', () => {
    expect(verifyHybridBundle(token, [k1.pub], { ...bind, tenantSlug: 'other' })).toMatchObject({ ok: false, reason: 'wrong-tenant' });
    expect(verifyHybridBundle(token, [k1.pub], { ...bind, agentId: 'agent-2' })).toMatchObject({ ok: false, reason: 'wrong-agent' });
    expect(verifyHybridBundle(token, [k1.pub], { ...bind, agentKey: 'ed25519:0000000000000000' })).toMatchObject({ ok: false, reason: 'wrong-agent-key' });
  });

  it('rotates by kid: a hook pinning both keys accepts either; dropping the old key refuses its bundles', () => {
    const next = mintHybridBundle(k2.pem, claims({ kid: 'k2', seq: 5 })).token;
    expect(verifyHybridBundle(token, [k1.pub, k2.pub], bind).ok).toBe(true);
    expect(verifyHybridBundle(next, [k1.pub, k2.pub], bind).ok).toBe(true);
    expect(verifyHybridBundle(token, [k2.pub], bind)).toEqual({ ok: false, reason: 'unknown-key' });
  });

  it('a hybrid token is never an offline bundle, and an offline bundle is never a hybrid one', () => {
    expect(verifyOfflineBundle(token, [k1.pub], bind)).toEqual({ ok: false, reason: 'malformed' });
    const offline = mintOfflineBundle(k1.pem, {
      v: 1, kid: 'k1', tenant: '00000000-0000-4000-8000-000000000001', tenantSlug: 'acme', agent: 'AGENT-1', agentKey: AGENT_KEY, seq: 4, iat: NOW, exp: NOW + 8 * HOUR,
      classifierVersion: '', detectorCatalogVersion: '', tierMapHash: '', dlpProfileHash: 'x', customPolicyFamilies: [], freezeWindows: [], killSwitch: false, mode: 'bounded', stale: 'reads', offlineSafe: [],
    }).token;
    expect(verifyOfflineBundle(offline, [k1.pub], bind).ok).toBe(true);
    expect(verifyHybridBundle(offline, [k1.pub], bind)).toEqual({ ok: false, reason: 'malformed' });
  });
});
