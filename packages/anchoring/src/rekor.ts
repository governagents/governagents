/**
 * Optional second witness: a Sigstore Rekor `hashedrekord` entry for the
 * Merkle root, signed with the anchor key. The transparency log gives an
 * inclusion proof and an integrated time that does not depend on us.
 *
 * Kept deliberately thin: submission and the receipt fields the verifier
 * needs. Inclusion-proof verification against the log's checkpoint is left
 * to `rekor-cli verify`, which the receipt carries enough to drive.
 */
import * as crypto from 'node:crypto';

export interface RekorReceipt {
  method: 'rekor';
  rekorUrl: string;
  uuid: string;
  logIndex: number;
  logId: string | null;
  integratedTime: number | null;
  /** base64 Ed25519 signature over the raw 32-byte root. */
  signature: string;
  /** PEM public key as submitted. */
  publicKeyPem: string;
  hashHex: string;
}

export interface SubmitRekorInput {
  rekorUrl: string;
  hashHex: string;
  privateKeyPem: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

export async function submitHashedRekord(input: SubmitRekorInput): Promise<RekorReceipt> {
  const priv = crypto.createPrivateKey({ key: input.privateKeyPem, format: 'pem' });
  const publicKeyPem = crypto.createPublicKey(priv).export({ format: 'pem', type: 'spki' }).toString();
  const signature = crypto.sign(null, Buffer.from(input.hashHex, 'hex'), priv).toString('base64');
  const body = {
    apiVersion: '0.0.1',
    kind: 'hashedrekord',
    spec: {
      data: { hash: { algorithm: 'sha256', value: input.hashHex.toLowerCase() } },
      signature: { content: signature, publicKey: { content: Buffer.from(publicKeyPem).toString('base64') } },
    },
  };
  const res = await (input.fetchImpl ?? fetch)(`${input.rekorUrl.replace(/\/+$/, '')}/api/v1/log/entries`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(input.timeoutMs ?? 15_000),
  });
  if (!res.ok && res.status !== 409) throw new Error(`Rekor answered HTTP ${res.status}`);
  const json = (await res.json()) as Record<string, { logIndex?: number; logID?: string; integratedTime?: number }>;
  const [uuid, entry] = Object.entries(json)[0] ?? [];
  if (!uuid || !entry) throw new Error('Rekor response carried no entry');
  return {
    method: 'rekor',
    rekorUrl: input.rekorUrl,
    uuid,
    logIndex: entry.logIndex ?? -1,
    logId: entry.logID ?? null,
    integratedTime: entry.integratedTime ?? null,
    signature,
    publicKeyPem,
    hashHex: input.hashHex.toLowerCase(),
  };
}

/** Offline: the signature in the receipt is over the root we recomputed. */
export function verifyRekorReceipt(receipt: RekorReceipt, expectedHashHex: string): { ok: boolean; reason?: string } {
  if (receipt.hashHex !== expectedHashHex.toLowerCase()) return { ok: false, reason: 'receipt hash does not match the Merkle root' };
  try {
    const ok = crypto.verify(null, Buffer.from(expectedHashHex, 'hex'), crypto.createPublicKey(receipt.publicKeyPem), Buffer.from(receipt.signature, 'base64'));
    return ok ? { ok: true } : { ok: false, reason: 'signature does not verify against the submitted public key' };
  } catch (err) {
    return { ok: false, reason: (err as Error).message };
  }
}
