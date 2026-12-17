/**
 * At-rest encryption for provider secrets — the same construction as
 * packages/integrations/src/crypto.ts (AES-256-GCM, scrypt of
 * SWAYANTRA_CRYPTO_KEY, `iv.tag.ct` base64) so one operator key covers
 * everything, kept here because the tenant package cannot import integrations.
 */
import * as crypto from 'node:crypto';

const ALGO = 'aes-256-gcm';
const SCRYPT_SALT = Buffer.from('swayantra-v1-at-rest', 'utf-8');
let cached: { raw: string; key: Buffer } | null = null;

function derivedKey(): Buffer {
  const raw = process.env.SWAYANTRA_CRYPTO_KEY;
  if (!raw || raw.length < 24) throw new Error('SWAYANTRA_CRYPTO_KEY not set (min 24 chars). Generate one with: `openssl rand -base64 48`');
  if (cached && cached.raw === raw) return cached.key;
  const key = crypto.scryptSync(raw, SCRYPT_SALT, 32, { N: 16384, r: 8, p: 1 });
  cached = { raw, key };
  return key;
}

export function encryptSecret(plaintext: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(ALGO, derivedKey(), iv);
  const ct = Buffer.concat([cipher.update(plaintext, 'utf-8'), cipher.final()]);
  return `${iv.toString('base64')}.${cipher.getAuthTag().toString('base64')}.${ct.toString('base64')}`;
}

export function decryptSecret(serialized: string): string {
  const [ivB64, tagB64, ctB64] = serialized.split('.');
  if (!ivB64 || !tagB64 || !ctB64) throw new Error('invalid ciphertext format');
  const decipher = crypto.createDecipheriv(ALGO, derivedKey(), Buffer.from(ivB64, 'base64'));
  decipher.setAuthTag(Buffer.from(tagB64, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(ctB64, 'base64')), decipher.final()]).toString('utf-8');
}

export function sha256Hex(data: string): string {
  return crypto.createHash('sha256').update(data, 'utf8').digest('hex');
}
