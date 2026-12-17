/**
 * Self-attested receipts: the control plane signs the segment head and Merkle
 * root with its own Ed25519 key. Weaker than a third-party timestamp (it
 * proves the operator committed to the value, not *when* an independent party
 * saw it) and used when no TSA is configured, in development and CI. The
 * receipt names the public key so the offline verifier needs nothing else.
 */
import * as crypto from 'node:crypto';

export const SELF_ATTEST_VERSION = 'sy-anchor-v1';

export interface SelfAttestedReceipt {
  method: 'self';
  alg: 'ed25519';
  keyId: string;
  /** Raw 32-byte Ed25519 public key, base64url. */
  publicKey: string;
  signedAt: string;
  signature: string;
}

export interface AnchorStatement {
  tenantId: string;
  fromSeq: number;
  toSeq: number;
  headHash: string;
  merkleRoot: string;
}

export function anchorCanonical(s: AnchorStatement, signedAt: string): string {
  return [SELF_ATTEST_VERSION, s.tenantId, String(s.fromSeq), String(s.toSeq), s.headHash, s.merkleRoot, signedAt].join('\n');
}

export interface AnchorSigningKey {
  keyId: string;
  privateKeyPem: string;
  publicKey: string;
}

export function generateAnchorSigningKey(keyId = 'ephemeral'): AnchorSigningKey {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' }) as { x?: string };
  return { keyId, privateKeyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }).toString(), publicKey: jwk.x! };
}

export function anchorSigningKeyFromPem(privateKeyPem: string, keyId: string): AnchorSigningKey {
  const priv = crypto.createPrivateKey({ key: privateKeyPem, format: 'pem' });
  const jwk = crypto.createPublicKey(priv).export({ format: 'jwk' }) as { x?: string };
  return { keyId, privateKeyPem, publicKey: jwk.x! };
}

export function selfAttest(key: AnchorSigningKey, statement: AnchorStatement, signedAt = new Date().toISOString()): SelfAttestedReceipt {
  const sig = crypto.sign(null, Buffer.from(anchorCanonical(statement, signedAt), 'utf8'), crypto.createPrivateKey({ key: key.privateKeyPem, format: 'pem' }));
  return { method: 'self', alg: 'ed25519', keyId: key.keyId, publicKey: key.publicKey, signedAt, signature: sig.toString('base64url') };
}

export function verifySelfAttested(receipt: SelfAttestedReceipt, statement: AnchorStatement): { ok: boolean; reason?: string } {
  try {
    const key = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: receipt.publicKey }, format: 'jwk' });
    const ok = crypto.verify(null, Buffer.from(anchorCanonical(statement, receipt.signedAt), 'utf8'), key, Buffer.from(receipt.signature, 'base64url'));
    return ok ? { ok: true } : { ok: false, reason: 'signature does not verify against the receipt public key' };
  } catch (err) {
    return { ok: false, reason: (err as Error).message };
  }
}
