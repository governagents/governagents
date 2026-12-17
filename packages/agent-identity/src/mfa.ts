/**
 * TOTP (RFC 6238 over HMAC-SHA1, 30-second steps, 6 digits) and recovery
 * codes — no dependencies. Secrets are generated here and stored encrypted
 * by the tenant layer; this module never sees a database.
 */
import * as crypto from 'node:crypto';

export const TOTP_STEP_SECONDS = 30;
export const TOTP_DIGITS = 6;
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(text: string): Uint8Array {
  const clean = text.toUpperCase().replace(/[^A-Z2-7]/g, '');
  const out: number[] = [];
  let bits = 0;
  let value = 0;
  for (const ch of clean) {
    value = (value << 5) | B32.indexOf(ch);
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Uint8Array.from(out);
}

/** A fresh 160-bit secret, base32 (what authenticator apps expect). */
export function generateTotpSecret(): string {
  return base32Encode(crypto.randomBytes(20));
}

export function hotpCode(secretBase32: string, counter: number, digits = TOTP_DIGITS): string {
  const key = Buffer.from(base32Decode(secretBase32));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const mac = crypto.createHmac('sha1', key).update(msg).digest();
  const offset = mac[mac.length - 1]! & 0x0f;
  const bin = ((mac[offset]! & 0x7f) << 24) | ((mac[offset + 1]! & 0xff) << 16) | ((mac[offset + 2]! & 0xff) << 8) | (mac[offset + 3]! & 0xff);
  return String(bin % 10 ** digits).padStart(digits, '0');
}

export function totpCode(secretBase32: string, nowMs: number = Date.now(), stepSeconds = TOTP_STEP_SECONDS): string {
  return hotpCode(secretBase32, Math.floor(nowMs / 1000 / stepSeconds));
}

/** Accepts the current step and one on either side (clock skew). Constant-time comparison per candidate. */
export function verifyTotp(secretBase32: string, code: string, opts: { nowMs?: number; window?: number; stepSeconds?: number } = {}): boolean {
  return totpMatchingStep(secretBase32, code, opts) !== null;
}

/**
 * The time step (RFC 6238 counter) a code matches within the same window as
 * `verifyTotp`, or null. A per-vote factor records this step,
 * so one code never counts for two votes. Every candidate is compared, so the
 * time taken does not depend on which step matched.
 */
export function totpMatchingStep(secretBase32: string, code: string, opts: { nowMs?: number; window?: number; stepSeconds?: number } = {}): number | null {
  const digits = code.replace(/\s+/g, '');
  if (!/^\d{6}$/.test(digits)) return null;
  const now = opts.nowMs ?? Date.now();
  const step = opts.stepSeconds ?? TOTP_STEP_SECONDS;
  const counter = Math.floor(now / 1000 / step);
  const window = opts.window ?? 1;
  const given = Buffer.from(digits);
  let matched: number | null = null;
  for (let i = -window; i <= window; i += 1) {
    const expected = Buffer.from(hotpCode(secretBase32, counter + i));
    if (expected.length === given.length && crypto.timingSafeEqual(expected, given) && matched === null) matched = counter + i;
  }
  return matched;
}

export function otpauthUri(input: { secretBase32: string; issuer: string; account: string }): string {
  const label = encodeURIComponent(`${input.issuer}:${input.account}`);
  return `otpauth://totp/${label}?secret=${input.secretBase32}&issuer=${encodeURIComponent(input.issuer)}&algorithm=SHA1&digits=${TOTP_DIGITS}&period=${TOTP_STEP_SECONDS}`;
}

/** Ten one-time recovery codes; only their hashes are stored. */
export function generateRecoveryCodes(count = 10): string[] {
  return Array.from({ length: count }, () => {
    const raw = crypto.randomBytes(5).toString('hex');
    return `${raw.slice(0, 5)}-${raw.slice(5)}`;
  });
}

export function hashRecoveryCode(code: string): string {
  return crypto.createHash('sha256').update(code.trim().toLowerCase()).digest('hex');
}

/** The remaining hashes after consuming `code`, or null when it matches nothing. */
export function consumeRecoveryCode(hashes: readonly string[], code: string): string[] | null {
  const h = hashRecoveryCode(code);
  const idx = hashes.findIndex((x) => x.length === h.length && crypto.timingSafeEqual(Buffer.from(x), Buffer.from(h)));
  if (idx < 0) return null;
  return hashes.filter((_, i) => i !== idx);
}
