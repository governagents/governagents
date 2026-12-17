/**
 * The `syb1` signed offline bundle. Canonical encoding;
 * verification with the right key; a wrong key, tampered claims, an expired
 * bundle and a lower sequence are rejected; key rotation by kid; the binding
 * to tenant, agent and agent key. Claims v2 (the
 * `agentDefinitions` setting after `offlineSafe`), v1 still verifying and
 * reading as `block`, and a verifier from before this feature
 * (`fixtures/offline-bundle-before-2.14f.ts`) refusing v2. Every key here is
 * generated per run.
 */
import { describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import {
  agentKeyFingerprintFromPrivateKey,
  canonicalOfflineClaims,
  formatOfflineBundleKey,
  generateAgentKeypair,
  keyFingerprint,
  mintOfflineBundle,
  offlineBundlePublicKey,
  offlineClaimsProblem,
  parseOfflineBundle,
  parseOfflineBundleKey,
  verifyOfflineBundle,
  verifyHybridBundle,
  normalizeOfflineClaims,
  offlineBundleAgentDefinitions,
  OFFLINE_AGENT_DEFINITION_WRITES,
  OFFLINE_AGENT_DEFINITIONS_IN_V1,
  OFFLINE_BUNDLE_CLAIMS_VERSION,
  OFFLINE_BUNDLE_CLAIMS_VERSIONS,
  OFFLINE_BUNDLE_VERSION,
  type OfflineBundleClaims,
  type OfflineBundleKey,
} from '../src/index';
import * as before214f from './fixtures/offline-bundle-before-2.14f';

const HOUR = 3_600_000;
const NOW = 1_800_000_000_000;

function signingKey(kid: string): { pem: string; pub: OfflineBundleKey } {
  const pem = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  return { pem, pub: offlineBundlePublicKey(pem, kid) };
}

const agent = generateAgentKeypair();
const AGENT_KEY = keyFingerprint(agent.publicKey);

function claims(extra: Partial<OfflineBundleClaims> = {}): OfflineBundleClaims {
  return {
    v: 1, kid: 'k1', tenant: '00000000-0000-4000-8000-000000000001', tenantSlug: 'acme', agent: 'AGENT-1', agentKey: AGENT_KEY,
    seq: 3, iat: NOW, exp: NOW + 8 * HOUR,
    classifierVersion: '', detectorCatalogVersion: '', tierMapHash: '', dlpProfileHash: 'a'.repeat(64),
    customPolicyFamilies: ['shell', 'file.write'], freezeWindows: [{ id: 'fw-2', startsAt: NOW + 2 * HOUR, endsAt: NOW + 3 * HOUR }, { id: 'fw-1', startsAt: NOW + HOUR, endsAt: NOW + 2 * HOUR }],
    killSwitch: false, mode: 'bounded', stale: 'reads', offlineSafe: ['test', 'build', 'test'],
    ...extra,
  };
}

const k1 = signingKey('k1');

describe('canonical encoding', () => {
  it('has a fixed key order, sorted and de-duplicated sets and sorted windows, whatever order the input has', () => {
    const a = canonicalOfflineClaims(claims());
    const shuffled = claims({ customPolicyFamilies: ['file.write', 'shell', 'shell'], offlineSafe: ['build', 'test'], freezeWindows: [...claims().freezeWindows].reverse() });
    expect(canonicalOfflineClaims(shuffled)).toBe(a);
    const parsed = JSON.parse(a) as Record<string, unknown>;
    expect(Object.keys(parsed)).toEqual(['v', 'kid', 'tenant', 'tenantSlug', 'agent', 'agentKey', 'seq', 'iat', 'exp', 'classifierVersion', 'detectorCatalogVersion', 'tierMapHash', 'dlpProfileHash', 'customPolicyFamilies', 'freezeWindows', 'killSwitch', 'mode', 'stale', 'offlineSafe']);
    expect(parsed.customPolicyFamilies).toEqual(['file.write', 'shell']);
    expect(parsed.offlineSafe).toEqual(['build', 'test']);
    expect((parsed.freezeWindows as Array<{ id: string }>).map((w) => w.id)).toEqual(['fw-1', 'fw-2']);
  });

  it('is syb1.<base64url canonical claims>.<base64url signature>, and the minted claims are the canonical ones', () => {
    const { token, claims: minted } = mintOfflineBundle(k1.pem, claims());
    const [v, payload, sig] = token.split('.');
    expect(v).toBe(OFFLINE_BUNDLE_VERSION);
    expect(Buffer.from(payload!, 'base64url').toString('utf8')).toBe(canonicalOfflineClaims(claims()));
    expect(Buffer.from(sig!, 'base64url')).toHaveLength(64);
    expect(minted.offlineSafe).toEqual(['build', 'test']);
    expect(parseOfflineBundle(token)).toEqual(minted);
  });

  it('refuses to sign invalid claims: lifetime outside 1 to 24 hours, seq below 1, unknown mode, bad kid', () => {
    expect(offlineClaimsProblem(claims())).toBeNull();
    expect(() => mintOfflineBundle(k1.pem, claims({ exp: NOW + 30 * 60_000 }))).toThrow('1 to 24 hours');
    expect(() => mintOfflineBundle(k1.pem, claims({ exp: NOW + 25 * HOUR }))).toThrow('1 to 24 hours');
    expect(() => mintOfflineBundle(k1.pem, claims({ seq: 0 }))).toThrow('seq');
    expect(() => mintOfflineBundle(k1.pem, claims({ mode: 'open' as never }))).toThrow('mode');
    expect(() => mintOfflineBundle(k1.pem, claims({ kid: 'a:b' }))).toThrow('kid');
    const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    expect(() => mintOfflineBundle(rsa, claims())).toThrow('Ed25519');
  });
});

describe('verifyOfflineBundle', () => {
  const { token } = mintOfflineBundle(k1.pem, claims());
  const bind = { tenantSlug: 'acme', agentId: 'agent-1', agentKey: AGENT_KEY };

  it('verifies with the right key, inside its window, bound to its tenant, agent (any case) and agent key', () => {
    const r = verifyOfflineBundle(token, [k1.pub], { now: NOW + HOUR, minSeq: 3, ...bind });
    expect(r).toMatchObject({ ok: true, claims: { seq: 3, mode: 'bounded' } });
  });

  it('refuses a wrong key with the same kid, and a kid it does not hold', () => {
    const other = signingKey('k1');
    expect(verifyOfflineBundle(token, [other.pub], { now: NOW })).toEqual({ ok: false, reason: 'signature' });
    expect(verifyOfflineBundle(token, [signingKey('k9').pub], { now: NOW })).toEqual({ ok: false, reason: 'unknown-key' });
    expect(verifyOfflineBundle(token, [], { now: NOW })).toEqual({ ok: false, reason: 'unknown-key' });
  });

  it('refuses tampered claims: a changed field, a re-encoded payload, a swapped signature', () => {
    const [v, payload, sig] = token.split('.') as [string, string, string];
    const loosened = { ...JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')), customPolicyFamilies: [] };
    const tampered = `${v}.${Buffer.from(JSON.stringify(loosened)).toString('base64url')}.${sig}`;
    expect(verifyOfflineBundle(tampered, [k1.pub], { now: NOW })).toEqual({ ok: false, reason: 'signature' });
    // the same claims in a non-canonical form (extra whitespace) do not verify either
    const spaced = `${v}.${Buffer.from(JSON.stringify(JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')), null, 1)).toString('base64url')}.${sig}`;
    expect(verifyOfflineBundle(spaced, [k1.pub], { now: NOW }).ok).toBe(false);
    const other = mintOfflineBundle(k1.pem, claims({ seq: 4 })).token.split('.')[2];
    expect(verifyOfflineBundle(`${v}.${payload}.${other}`, [k1.pub], { now: NOW })).toEqual({ ok: false, reason: 'signature' });
    for (const bad of ['', 'syb1', 'syl1.x.y', `${v}.${payload}`, `syb2.${payload}.${sig}`, `${v}.!!!.${sig}`]) {
      expect(verifyOfflineBundle(bad, [k1.pub], { now: NOW })).toEqual({ ok: false, reason: 'malformed' });
    }
    // Over the size limit is its own reason, decided before anything is parsed
    expect(verifyOfflineBundle('x'.repeat(70_000), [k1.pub], { now: NOW })).toEqual({ ok: false, reason: 'too-large' });
  });

  it('an expired bundle is rejected but its verified claims come back (the stale rule is signed)', () => {
    const r = verifyOfflineBundle(token, [k1.pub], { now: NOW + 8 * HOUR, ...bind });
    expect(r).toMatchObject({ ok: false, reason: 'expired', claims: { stale: 'reads', seq: 3 } });
    expect(verifyOfflineBundle(token, [k1.pub], { now: NOW - 6 * 60_000 })).toMatchObject({ ok: false, reason: 'not-yet-valid' });
    expect(verifyOfflineBundle(token, [k1.pub], { now: NOW - 4 * 60_000 }).ok).toBe(true);
  });

  it('a lower sequence than the one held is rolled back', () => {
    expect(verifyOfflineBundle(token, [k1.pub], { now: NOW, minSeq: 4 })).toMatchObject({ ok: false, reason: 'rolled-back', claims: { seq: 3 } });
    expect(verifyOfflineBundle(token, [k1.pub], { now: NOW, minSeq: 3 }).ok).toBe(true);
  });

  it('a bundle for another tenant, agent or agent key is refused', () => {
    expect(verifyOfflineBundle(token, [k1.pub], { now: NOW, ...bind, tenantSlug: 'other' })).toMatchObject({ ok: false, reason: 'wrong-tenant' });
    expect(verifyOfflineBundle(token, [k1.pub], { now: NOW, ...bind, agentId: 'agent-2' })).toMatchObject({ ok: false, reason: 'wrong-agent' });
    expect(verifyOfflineBundle(token, [k1.pub], { now: NOW, ...bind, agentKey: keyFingerprint(generateAgentKeypair().publicKey) })).toMatchObject({ ok: false, reason: 'wrong-agent-key' });
  });

  it('rotation by kid: a hook holding the old and the new key verifies both; dropping the old key refuses old bundles', () => {
    const k2 = signingKey('k2');
    const old = mintOfflineBundle(k1.pem, claims()).token;
    const fresh = mintOfflineBundle(k2.pem, claims({ kid: 'k2', seq: 4 })).token;
    expect(verifyOfflineBundle(old, [k1.pub, k2.pub], { now: NOW }).ok).toBe(true);
    expect(verifyOfflineBundle(fresh, [k1.pub, k2.pub], { now: NOW }).ok).toBe(true);
    expect(verifyOfflineBundle(old, [k2.pub], { now: NOW })).toEqual({ ok: false, reason: 'unknown-key' });
    // a bundle naming k2 is never checked against k1, even if k1 is listed first
    const forged = mintOfflineBundle(k1.pem, claims({ kid: 'k2' })).token;
    expect(verifyOfflineBundle(forged, [k1.pub, k2.pub], { now: NOW })).toEqual({ ok: false, reason: 'signature' });
  });

  it('accepts an SPKI PEM public key as well as the raw key', () => {
    const spki = crypto.createPublicKey(crypto.createPrivateKey(k1.pem)).export({ type: 'spki', format: 'pem' }).toString();
    expect(verifyOfflineBundle(token, [{ kid: 'k1', publicKey: spki }], { now: NOW }).ok).toBe(true);
  });
});

describe('config key entries and the agent-key fingerprint', () => {
  it('round-trips <kid>:<key> and refuses anything else', () => {
    const entry = formatOfflineBundleKey(k1.pub);
    expect(entry).toBe(`k1:${k1.pub.publicKey}`);
    expect(parseOfflineBundleKey(entry)).toEqual(k1.pub);
    for (const bad of ['', 'k1', ':abc', `k1:${k1.pub.publicKey}x`, `a.b:${k1.pub.publicKey}`, 'k1:-----BEGIN PUBLIC KEY-----']) expect(parseOfflineBundleKey(bad)).toBeNull();
  });

  it('derives the agentKey claim from the agent private key', () => {
    expect(agentKeyFingerprintFromPrivateKey(agent.privateKeyPem)).toBe(AGENT_KEY);
    expect(agentKeyFingerprintFromPrivateKey('not a key')).toBeNull();
  });
});

describe('claims v2: the agent-definition writes setting', () => {
  const bind = { tenantSlug: 'acme', agentId: 'agent-1', agentKey: AGENT_KEY };
  const v2 = (extra: Partial<OfflineBundleClaims> = {}): OfflineBundleClaims => claims({ v: 2, agentDefinitions: 'require-approval', ...extra });
  const V1_KEYS = ['v', 'kid', 'tenant', 'tenantSlug', 'agent', 'agentKey', 'seq', 'iat', 'exp', 'classifierVersion', 'detectorCatalogVersion', 'tierMapHash', 'dlpProfileHash', 'customPolicyFamilies', 'freezeWindows', 'killSwitch', 'mode', 'stale', 'offlineSafe'];

  it('the server mints v2; the module verifies v1 and v2; the settings are the three', () => {
    expect(OFFLINE_BUNDLE_CLAIMS_VERSION).toBe(2);
    expect([...OFFLINE_BUNDLE_CLAIMS_VERSIONS]).toEqual([1, 2]);
    expect([...OFFLINE_AGENT_DEFINITION_WRITES]).toEqual(['allow', 'require-approval', 'block']);
    expect(OFFLINE_AGENT_DEFINITIONS_IN_V1).toBe('block');
  });

  it('the v2 canonical form puts agentDefinitions after offlineSafe; the v1 form is the form before this feature, byte for byte', () => {
    for (const mode of OFFLINE_AGENT_DEFINITION_WRITES) {
      const parsed = JSON.parse(canonicalOfflineClaims(v2({ agentDefinitions: mode }))) as Record<string, unknown>;
      expect(Object.keys(parsed)).toEqual([...V1_KEYS, 'agentDefinitions']);
      expect(parsed).toMatchObject({ v: 2, agentDefinitions: mode });
    }
    expect(Object.keys(JSON.parse(canonicalOfflineClaims(claims())))).toEqual(V1_KEYS);
    // the earlier module writes the same bytes for a v1 bundle, so both verify it
    expect(canonicalOfflineClaims(claims())).toBe(before214f.canonicalOfflineClaims(claims() as before214f.OfflineBundleClaims));
    const { token } = mintOfflineBundle(k1.pem, v2({ agentDefinitions: 'allow' }));
    expect(parseOfflineBundle(token)).toEqual(normalizeOfflineClaims(v2({ agentDefinitions: 'allow' })));
  });

  it('a v2 bundle needs the setting, exactly one of the three; a v1 bundle never carries it; any other version is refused', () => {
    expect(offlineClaimsProblem(v2())).toBeNull();
    for (const bad of [undefined, '', 'Allow', ' allow', 'deny', 'approve', ['allow'], 1, null]) {
      expect(offlineClaimsProblem(v2({ agentDefinitions: bad as never }))).toBe('agentDefinitions must be allow, require-approval, block in a v2 bundle');
      expect(() => mintOfflineBundle(k1.pem, v2({ agentDefinitions: bad as never }))).toThrow('agentDefinitions must be');
    }
    const { agentDefinitions: _drop, ...without } = v2();
    expect(offlineClaimsProblem(without as OfflineBundleClaims)).toContain('agentDefinitions must be');
    expect(offlineClaimsProblem(claims({ agentDefinitions: 'allow' }))).toBe('agentDefinitions is a v2 claim');
    expect(() => mintOfflineBundle(k1.pem, claims({ agentDefinitions: 'block' }))).toThrow('agentDefinitions is a v2 claim');
    for (const v of [0, 3, '2', null]) expect(offlineClaimsProblem(claims({ v: v as never }))).toBe('v must be 1 or 2');
  });

  it('a v2 bundle verifies with its setting, bound and sequenced as before; the setting is signed', () => {
    const { token } = mintOfflineBundle(k1.pem, v2({ agentDefinitions: 'block', seq: 7 }));
    expect(verifyOfflineBundle(token, [k1.pub], { now: NOW + HOUR, minSeq: 7, ...bind })).toMatchObject({ ok: true, claims: { v: 2, seq: 7, agentDefinitions: 'block' } });
    expect(verifyOfflineBundle(token, [k1.pub], { now: NOW, minSeq: 8, ...bind })).toMatchObject({ ok: false, reason: 'rolled-back', claims: { agentDefinitions: 'block' } });
    expect(verifyOfflineBundle(token, [k1.pub], { now: NOW + 8 * HOUR, ...bind })).toMatchObject({ ok: false, reason: 'expired', claims: { agentDefinitions: 'block' } });
    const [v, payload, sig] = token.split('.') as [string, string, string];
    const body = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as Record<string, unknown>;
    const reencode = (o: Record<string, unknown>) => `${v}.${Buffer.from(JSON.stringify(o)).toString('base64url')}.${sig}`;
    // loosening the signed setting, dropping it, or relabelling the bundle v1 never verifies
    expect(verifyOfflineBundle(reencode({ ...body, agentDefinitions: 'allow' }), [k1.pub], { now: NOW })).toEqual({ ok: false, reason: 'signature' });
    const { agentDefinitions: _x, ...dropped } = body;
    expect(verifyOfflineBundle(reencode(dropped), [k1.pub], { now: NOW })).toEqual({ ok: false, reason: 'malformed' });
    expect(verifyOfflineBundle(reencode({ ...dropped, v: 1 }), [k1.pub], { now: NOW })).toEqual({ ok: false, reason: 'signature' });
    expect(verifyOfflineBundle(reencode({ ...body, v: 1 }), [k1.pub], { now: NOW })).toEqual({ ok: false, reason: 'malformed' });
    // a v2 offline token is never a hybrid bundle
    expect(verifyHybridBundle(token, [k1.pub], { now: NOW })).toEqual({ ok: false, reason: 'malformed' });
  });

  it('v1 still verifies and reads as block (a label only); v2 reads as its claim', () => {
    const { token } = mintOfflineBundle(k1.pem, claims());
    const r = verifyOfflineBundle(token, [k1.pub], { now: NOW + HOUR, ...bind });
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.claims.v).toBe(1);
    expect('agentDefinitions' in r.claims).toBe(false);
    expect(offlineBundleAgentDefinitions(r.claims)).toBe('block');
    for (const mode of OFFLINE_AGENT_DEFINITION_WRITES) expect(offlineBundleAgentDefinitions(v2({ agentDefinitions: mode }))).toBe(mode);
    // a malformed claim (never signed: offlineClaimsProblem refuses it) reads as block too
    expect(offlineBundleAgentDefinitions({ v: 2, agentDefinitions: 'yes' as never })).toBe('block');
  });

  it('a verifier from before this feature refuses a v2 bundle as malformed and names no sequence, so an old hook stores nothing and keeps what it holds', () => {
    const { token } = mintOfflineBundle(k1.pem, v2({ seq: 9 }));
    // the old hook's acceptBundle: verify, and on a refusal note `parseOfflineBundle(token)?.seq` (here none)
    expect(before214f.verifyOfflineBundle(token, [k1.pub], { now: NOW + HOUR, ...bind })).toEqual({ ok: false, reason: 'malformed' });
    expect(before214f.parseOfflineBundle(token)).toBeNull();
    // whatever the setting
    for (const mode of OFFLINE_AGENT_DEFINITION_WRITES) expect(before214f.verifyOfflineBundle(mintOfflineBundle(k1.pem, v2({ agentDefinitions: mode })).token, [k1.pub], { now: NOW })).toEqual({ ok: false, reason: 'malformed' });
    // even with v forced back to 1 (the old claims check passes), the old canonical form drops the new claim: not signed
    const forged = mintOfflineBundle(k1.pem, v2()).token.split('.') as [string, string, string];
    const asV1 = { ...(JSON.parse(Buffer.from(forged[1], 'base64url').toString('utf8')) as Record<string, unknown>), v: 1 };
    expect(before214f.verifyOfflineBundle(`${forged[0]}.${Buffer.from(JSON.stringify(asV1)).toString('base64url')}.${forged[2]}`, [k1.pub], { now: NOW })).toEqual({ ok: false, reason: 'signature' });
    // the v1 bundle the old hook holds still verifies for it, as it did
    expect(before214f.verifyOfflineBundle(mintOfflineBundle(k1.pem, claims()).token, [k1.pub], { now: NOW + HOUR, ...bind })).toMatchObject({ ok: true, claims: { v: 1, seq: 3 } });
  });
});
