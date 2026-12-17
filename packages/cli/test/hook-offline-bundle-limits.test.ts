/**
 * Pure: the
 * store is a temporary directory, every key is generated per run, nothing reaches a network or a database.
 */
import { afterAll, describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { formatOfflineBundleKey, generateAgentKeypair, keyFingerprint, MAX_OFFLINE_BUNDLE_BYTES, mintOfflineBundle, offlineBundlePublicKey, type OfflineBundleClaims } from '@governagents/agent-identity';
import { acceptBundle, BUNDLE_FILE_NAME, bundleContext, fileBundleStore, heldBundleSummary, readHeldBundle, refusedBundleNote, type HeldBundle } from '../src/hook/offline';

const HOUR = 3_600_000;
const NOW = Date.now();
const TENANT = 'acme';
const AGENT_ID = 'agt_limits';
const signingPem = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const SIGNING = offlineBundlePublicKey(signingPem, 'limits-k1');
const agent = generateAgentKeypair();
const dirs: string[] = [];
afterAll(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });

function claims(extra: Partial<OfflineBundleClaims> = {}): OfflineBundleClaims {
  return {
    v: 2, kid: SIGNING.kid, tenant: '00000000-0000-4000-8000-0000000000dd', tenantSlug: TENANT, agent: AGENT_ID, agentKey: keyFingerprint(agent.publicKey),
    seq: 5, iat: NOW - HOUR, exp: NOW + 7 * HOUR,
    classifierVersion: '', detectorCatalogVersion: '', tierMapHash: '', dlpProfileHash: 'd'.repeat(64),
    customPolicyFamilies: [], freezeWindows: [], killSwitch: false, mode: 'bounded', stale: 'reads', offlineSafe: ['build'], agentDefinitions: 'require-approval',
    ...extra,
  };
}
const token = (extra: Partial<OfflineBundleClaims> = {}) => mintOfflineBundle(signingPem, claims(extra)).token;
const ctx = () => bundleContext({ bundlePublicKeys: [formatOfflineBundleKey(SIGNING)], tenant: TENANT, agentId: AGENT_ID }, agent.privateKeyPem);
const storeIn = () => { const d = mkdtempSync(path.join(tmpdir(), 'sy-bundle-limits-')); dirs.push(d); return fileBundleStore(path.join(d, BUNDLE_FILE_NAME)); };

describe('the hook keeps its last good offline bundle', () => {
  it('a too-large, tampered, older or expired refresh is never stored; the valid bundle it holds stays', () => {
    const store = storeIn();
    const good = token({ seq: 5 });
    expect(acceptBundle(store, good, ctx(), { state: 'missing' }, NOW)).toMatchObject({ stored: true, claims: { seq: 5 } });
    const held = readHeldBundle(store, ctx(), NOW);
    expect(held).toMatchObject({ state: 'valid', claims: { seq: 5 } });
    const [v, payload, sig] = token({ seq: 6 }).split('.') as [string, string, string];
    const loosened = { ...JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')), offlineSafe: ['build', 'test', 'install.lockfile'] };
    // 2,000 freeze windows: far more than the server ever signs (50), so the token passes the 64 KiB limit
    const windows = Array.from({ length: 2_000 }, (_, i) => ({ id: `fw-${i}`, startsAt: NOW + 10 * HOUR + i, endsAt: NOW + 11 * HOUR + i }));
    const oversized = token({ seq: 6, freezeWindows: windows });
    expect(oversized.length).toBeGreaterThan(MAX_OFFLINE_BUNDLE_BYTES);
    const cases: Array<[string, string, string]> = [
      ['too large', oversized, 'too-large'],
      ['tampered', `${v}.${Buffer.from(JSON.stringify(loosened)).toString('base64url')}.${sig}`, 'signature'],
      ['older', token({ seq: 4 }), 'rolled-back'],
      ['expired', token({ seq: 6, iat: NOW - 9 * HOUR, exp: NOW - HOUR }), 'expired'],
    ];
    for (const [name, refresh, reason] of cases) {
      expect({ name, r: acceptBundle(store, refresh, ctx(), held, NOW) }).toEqual({ name, r: { stored: false, reason, refused: true } });
      expect({ name, kept: store.read() }).toEqual({ name, kept: good });
      expect({ name, held: readHeldBundle(store, ctx(), NOW) }).toMatchObject({ name, held: { state: 'valid', claims: { seq: 5 } } });
      expect(store.highWater()).toBe(5);
    }
    // a too-large token names no sequence it could be refused by, so the hook keeps no refusal note for it
    const fresh = storeIn();
    expect(acceptBundle(fresh, oversized, ctx(), { state: 'missing' }, NOW)).toEqual({ stored: false, reason: 'too-large', refused: true });
    expect(fresh.refused()).toBeNull();
    expect(fresh.read()).toBeNull();
  });

  it('an expired bundle never replaces a valid one, even with a higher sequence; a valid newer one does', () => {
    const store = storeIn();
    acceptBundle(store, token({ seq: 5 }), ctx(), { state: 'missing' }, NOW);
    const held = readHeldBundle(store, ctx(), NOW);
    expect(acceptBundle(store, token({ seq: 50, iat: NOW - 25 * HOUR, exp: NOW - 2 * HOUR }), ctx(), held, NOW)).toMatchObject({ stored: false, reason: 'expired' });
    expect(readHeldBundle(store, ctx(), NOW)).toMatchObject({ state: 'valid', claims: { seq: 5 } });
    expect(acceptBundle(store, token({ seq: 6 }), ctx(), held, NOW)).toMatchObject({ stored: true, claims: { seq: 6 } });
    expect(store.highWater()).toBe(6);
  });

  it('the refusal note names the bundle kept, the fix only where this machine can make one, and the backoff only when it applies', () => {
    const exp = NOW + 7 * HOUR;
    const valid: HeldBundle = { state: 'valid', claims: claims({ seq: 5, exp }) };
    const stale: HeldBundle = { state: 'stale', claims: claims({ seq: 4, iat: NOW - 9 * HOUR, exp: NOW - HOUR }) };
    expect(heldBundleSummary(valid)).toBe(`sequence 5, valid until ${new Date(exp).toISOString()}`);
    expect(heldBundleSummary(stale)).toBe(`sequence 4, expired at ${new Date(NOW - HOUR).toISOString()}: informational calls only`);
    expect(heldBundleSummary({ state: 'missing' })).toBe('none: informational calls only');
    expect(heldBundleSummary({ state: 'unverifiable', reason: 'rolled-back' })).toBe('one that does not verify (rolled-back): informational calls only');
    const signature = refusedBundleNote('signature', valid, '/home/dev/.governagents/config.json');
    expect(signature).toContain('was refused (signature); check bundlePublicKeys in /home/dev/.governagents/config.json.');
    expect(signature).toContain(`Offline mode keeps the bundle it holds (sequence 5, valid until ${new Date(exp).toISOString()}), and the next hour of calls does not ask for another`);
    expect(refusedBundleNote('unknown-key', valid, 'c.json')).toContain('(unknown-key); check bundlePublicKeys in c.json');
    const expired = refusedBundleNote('expired', valid, 'c.json');
    expect(expired).not.toContain('bundlePublicKeys');
    expect(expired).toContain('and the next hour of calls does not ask for another');
    const large = refusedBundleNote('too-large', stale, 'c.json');
    expect(large).toBe(`governagents hook: the offline bundle the control plane sent was refused (too-large). Offline mode keeps the bundle it holds (sequence 4, expired at ${new Date(NOW - HOUR).toISOString()}: informational calls only)`);
  });
});
