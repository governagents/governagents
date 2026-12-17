/**
 * The managed-machine claim signature (`./src/fleet-claim.ts`).
 */
import { describe, expect, it } from 'bun:test';
import { fleetClaimBinding, fleetClaimPath, generateAgentKeypair, signFleetClaim, verifyFleetClaim, FLEET_CLAIM_PURPOSE, DEFAULT_MAX_SKEW_MS } from '../src/index';

const kp = generateAgentKeypair();
const other = generateAgentKeypair();
const base = { tenantSlug: 'acme', machineId: '11111111-1111-4111-8111-111111111111', userId: '22222222-2222-4222-8222-222222222222', agentId: '33333333-3333-4333-8333-333333333333' };
const NOW = Date.parse('2026-10-19T10:00:00Z');

describe('fleet claim signature (5.7.1)', () => {
  it('signs the claim path and the user binding, and verifies with the agent key', () => {
    expect(fleetClaimPath('acme', base.machineId)).toBe(`/t/acme/api/v1/cli/machines/${base.machineId}/claim`);
    expect(fleetClaimBinding(base.userId)).toBe(`${FLEET_CLAIM_PURPOSE}\n${base.userId}`);
    const claim = signFleetClaim({ ...base, privateKeyPem: kp.privateKeyPem, nowMs: NOW });
    expect(Object.keys(claim).sort()).toEqual(['agentId', 'nonce', 'signature', 'timestamp']);
    expect(claim).toMatchObject({ agentId: base.agentId, timestamp: NOW });
    expect(claim.signature.startsWith('sy1:')).toBe(true);
    expect(verifyFleetClaim({ ...base, claim, publicKey: kp.publicKey, nowMs: NOW })).toMatchObject({ ok: true, agentId: base.agentId, nonce: claim.nonce });
  });

  it('refuses another key, another user, another machine, another tenant, another agent id and a stale timestamp', () => {
    const claim = signFleetClaim({ ...base, privateKeyPem: kp.privateKeyPem, nowMs: NOW });
    expect(verifyFleetClaim({ ...base, claim, publicKey: other.publicKey, nowMs: NOW })).toMatchObject({ ok: false, reason: 'signature-mismatch' });
    expect(verifyFleetClaim({ ...base, userId: '44444444-4444-4444-8444-444444444444', claim, publicKey: kp.publicKey, nowMs: NOW })).toMatchObject({ ok: false, reason: 'signature-mismatch' });
    expect(verifyFleetClaim({ ...base, machineId: '55555555-5555-4555-8555-555555555555', claim, publicKey: kp.publicKey, nowMs: NOW })).toMatchObject({ ok: false, reason: 'signature-mismatch' });
    expect(verifyFleetClaim({ ...base, tenantSlug: 'other', claim, publicKey: kp.publicKey, nowMs: NOW })).toMatchObject({ ok: false, reason: 'signature-mismatch' });
    expect(verifyFleetClaim({ ...base, claim: { ...claim, agentId: '66666666-6666-4666-8666-666666666666' }, publicKey: kp.publicKey, nowMs: NOW })).toMatchObject({ ok: false, reason: 'signature-mismatch' });
    expect(verifyFleetClaim({ ...base, claim, publicKey: kp.publicKey, nowMs: NOW + DEFAULT_MAX_SKEW_MS + 1 })).toMatchObject({ ok: false, reason: 'stale-timestamp' });
    expect(verifyFleetClaim({ ...base, claim: { ...claim, signature: 'nope' }, publicKey: kp.publicKey, nowMs: NOW })).toMatchObject({ ok: false, reason: 'bad-signature-format' });
    expect(verifyFleetClaim({ ...base, claim, publicKey: 'not-a-key', nowMs: NOW })).toMatchObject({ ok: false });
  });
});
