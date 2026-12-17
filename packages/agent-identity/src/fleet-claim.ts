/**
 * The managed-machine claim signature.
 *
 * On a managed machine, `swayantra init` (run as the developer) signs in with the device flow and then
 * calls `POST /t/{slug}/api/v1/cli/machines/{id}/claim` with its CLI token and this signature, made
 * with the key of one of that OS account's fleet agents (the key the managed installer, 5.7.2, writes
 * readable by that account). The CLI token says which human; the signature says which OS account on
 * which machine, so a CLI token from another machine (or another account on this one) cannot claim
 * its agents. The body carries no OS user name: the server finds it from the signing agent.
 *
 * The signature is the ordinary `sy1` canonical request (`canonicalRequest` in `./index.ts`) over:
 *   - method `POST` and the claim's API path, `/t/{slug}/api/v1/cli/machines/{machineId}/claim`;
 *   - the signing agent id, the timestamp and a nonce (the server keeps the nonce in its replay
 *     cache, so a signature is used once, and refuses a timestamp outside `DEFAULT_MAX_SKEW_MS`);
 *   - as the body, `swayantra.fleet-claim.v1\n<user id>`: the CLI login's user (`GET /cli/me`), so a
 *     signature made for one person cannot be replayed with another person's CLI token.
 * It is sent in the JSON body (`FleetClaim`), never in the `x-swayantra-*` headers: the tenant API
 * never authenticates a signed agent, and this signature is a proof of possession beside the CLI
 * token, not a credential of its own.
 *
 * No runtime dependencies beyond `node:crypto` (through `./index.ts`), like the rest of the package.
 */
import { canonicalRequest, newNonce, signCanonical, verifySignedRequest, DEFAULT_MAX_SKEW_MS, HEADER_AGENT, HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIMESTAMP, type VerifyResult } from './index';

/** The purpose line the signed body starts with; a new shape is a new version. */
export const FLEET_CLAIM_PURPOSE = 'swayantra.fleet-claim.v1';

/** The claim as the CLI sends it (the whole JSON body of `POST /cli/machines/{id}/claim`). */
export interface FleetClaim {
  /** The signing fleet agent's id (one of this OS account's agents on the machine). */
  agentId: string;
  /** Milliseconds since the epoch, as signed. */
  timestamp: number;
  nonce: string;
  /** `sy1:<base64url Ed25519 signature>`. */
  signature: string;
}

/** The claim's API path below the control plane's origin. */
export function fleetClaimPath(tenantSlug: string, machineId: string): string {
  return `/t/${tenantSlug}/api/v1/cli/machines/${machineId}/claim`;
}

/** The body the signature covers (hashed into the canonical request). */
export function fleetClaimBinding(userId: string): string {
  return `${FLEET_CLAIM_PURPOSE}\n${userId}`;
}

export interface SignFleetClaimInput {
  tenantSlug: string;
  machineId: string;
  /** The CLI login's user id (`GET /cli/me` `user.id`). */
  userId: string;
  agentId: string;
  privateKeyPem: string;
  nowMs?: number;
  nonce?: string;
}

/** Sign a claim with the fleet agent's key (the CLI side). */
export function signFleetClaim(input: SignFleetClaimInput): FleetClaim {
  const timestamp = input.nowMs ?? Date.now();
  const nonce = input.nonce ?? newNonce();
  const signature = signCanonical(
    canonicalRequest({ agentId: input.agentId, method: 'POST', path: fleetClaimPath(input.tenantSlug, input.machineId), body: fleetClaimBinding(input.userId), timestampMs: timestamp, nonce }),
    input.privateKeyPem,
  );
  return { agentId: input.agentId, timestamp, nonce, signature };
}

export interface VerifyFleetClaimInput {
  tenantSlug: string;
  machineId: string;
  /** The user of the CLI token the request carried. */
  userId: string;
  claim: FleetClaim;
  /** The signing agent's public key (raw 32-byte Ed25519, base64url). */
  publicKey: string;
  nowMs?: number;
  maxSkewMs?: number;
}

/** Verify a claim against one public key (the server side). Total: never throws. */
export function verifyFleetClaim(input: VerifyFleetClaimInput): VerifyResult {
  const headers: Record<string, string> = {
    [HEADER_AGENT]: input.claim.agentId,
    [HEADER_TIMESTAMP]: String(input.claim.timestamp),
    [HEADER_NONCE]: input.claim.nonce,
    [HEADER_SIGNATURE]: input.claim.signature,
  };
  return verifySignedRequest({
    method: 'POST',
    path: fleetClaimPath(input.tenantSlug, input.machineId),
    body: fleetClaimBinding(input.userId),
    header: (name) => headers[name.toLowerCase()],
    publicKey: input.publicKey,
    nowMs: input.nowMs,
    maxSkewMs: input.maxSkewMs ?? DEFAULT_MAX_SKEW_MS,
  });
}
