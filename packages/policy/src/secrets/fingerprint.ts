/**
 * Tenant-keyed secret fingerprints.
 *
 * A fingerprint is HMAC-SHA-256 over the detector id and the secret, keyed by
 * the tenant's fingerprint key (`tenantFingerprintKey` in
 * `packages/tenant/src/dlp-keys.ts`), truncated to 96 bits and written as 24
 * lowercase hex characters. The detector id is part of the message, so one
 * value found by two detectors has two fingerprints; exemptions name
 * the detector anyway.
 *
 * The HMAC sits behind a small adapter:
 *   - `portableHmacSha256` (the default) is a synchronous SHA-256 in plain
 *     TypeScript, so the compiled hook, the server and the 8.3 browser runner
 *     compute the same value with no `node:` import (this file imports
 *     nothing, so `@swayantra/policy/classify` stays dependency-free);
 *   - any synchronous `HmacSha256` can be passed instead (the server could
 *     pass `node:crypto`'s `createHmac`);
 *   - `webCryptoHmac(subtle)` and `fingerprintSecretAsync` use WebCrypto,
 *     which is asynchronous only, for a browser build that prefers it.
 *
 * Honest limit: a fingerprint of a low-entropy value (a short password) can be
 * dictionary-tested by anyone holding the tenant key. The key never leaves the
 * server except to that tenant's own hooks.
 */

/** The bytes of a tenant's fingerprint key. */
export type FingerprintKey = Uint8Array;

/** A synchronous HMAC-SHA-256: 32 bytes out. */
export type HmacSha256 = (key: Uint8Array, message: Uint8Array) => Uint8Array;
/** An asynchronous HMAC-SHA-256 (WebCrypto). */
export type AsyncHmacSha256 = (key: Uint8Array, message: Uint8Array) => Promise<Uint8Array>;

/** Hex characters in a fingerprint (96 bits). */
export const FINGERPRINT_HEX_LENGTH = 24;
/** Domain separation for the HMAC message; bump the version to change the scheme. */
const FINGERPRINT_DOMAIN = 'swayantra.secret-fingerprint.v1';

// ---------------------------------------------------------------------------
// Portable SHA-256 and HMAC (FIPS 180-4, RFC 2104)
// ---------------------------------------------------------------------------

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** SHA-256 of `data` (32 bytes). */
export function sha256(data: Uint8Array): Uint8Array {
  const bitLen = data.length * 8;
  const padded = new Uint8Array(((data.length + 9 + 63) >> 6) << 6);
  padded.set(data);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  // Messages here are far below 2^32 bits; the high word stays 0.
  view.setUint32(padded.length - 8, Math.floor(bitLen / 0x1_0000_0000));
  view.setUint32(padded.length - 4, bitLen >>> 0);
  const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const w = new Uint32Array(64);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const a = w[i - 15]!;
      const b = w[i - 2]!;
      const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
      const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }
    let a = h[0]!, b = h[1]!, c = h[2]!, d = h[3]!, e = h[4]!, f = h[5]!, g = h[6]!, hh = h[7]!;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K[i]! + w[i]!) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0]! + a) >>> 0; h[1] = (h[1]! + b) >>> 0; h[2] = (h[2]! + c) >>> 0; h[3] = (h[3]! + d) >>> 0;
    h[4] = (h[4]! + e) >>> 0; h[5] = (h[5]! + f) >>> 0; h[6] = (h[6]! + g) >>> 0; h[7] = (h[7]! + hh) >>> 0;
  }
  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) outView.setUint32(i * 4, h[i]!);
  return out;
}

/** HMAC-SHA-256 in plain TypeScript (RFC 2104): the default adapter. */
export const portableHmacSha256: HmacSha256 = (key, message) => {
  const block = new Uint8Array(64);
  block.set(key.length > 64 ? sha256(key) : key);
  const inner = new Uint8Array(64 + message.length);
  const outer = new Uint8Array(64 + 32);
  for (let i = 0; i < 64; i++) {
    inner[i] = block[i]! ^ 0x36;
    outer[i] = block[i]! ^ 0x5c;
  }
  inner.set(message, 64);
  outer.set(sha256(inner), 64);
  return sha256(outer);
};

/** A WebCrypto HMAC-SHA-256 (asynchronous), for a browser build that prefers it. */
export function webCryptoHmac(subtle: SubtleCrypto = globalThis.crypto.subtle): AsyncHmacSha256 {
  return async (key, message) => {
    const k = await subtle.importKey('raw', key as BufferSource, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return new Uint8Array(await subtle.sign('HMAC', k, message as BufferSource));
  };
}

// ---------------------------------------------------------------------------
// Fingerprints and tokens
// ---------------------------------------------------------------------------

const encoder = new TextEncoder();
const HEX = '0123456789abcdef';

/**
 * Detectors whose value is a key block: the fingerprint covers the block
 * without whitespace and `\n` / `\r` / `\t` escapes, so one key has one fingerprint as a PEM
 * file, as an escaped JSON string (a GCP service-account file) or re-wrapped, and two keys of one
 * type never share one. Every other detector's value is fingerprinted as it is.
 */
export const BLOCK_VALUE_DETECTORS: ReadonlySet<string> = new Set(['secret.private-key', 'secret.putty-private-key']);

/** The value a fingerprint covers (see `BLOCK_VALUE_DETECTORS`). */
export function fingerprintValue(detectorId: string, value: string): string {
  return BLOCK_VALUE_DETECTORS.has(detectorId) ? value.replace(/\\[nrt]|\s+/g, '') : value;
}

function message(detectorId: string, value: string): Uint8Array {
  return encoder.encode(`${FINGERPRINT_DOMAIN}\u0000${detectorId}\u0000${fingerprintValue(detectorId, value)}`);
}

function hexPrefix(bytes: Uint8Array, chars: number): string {
  let out = '';
  for (let i = 0; out.length < chars; i++) out += HEX[bytes[i]! >> 4]! + HEX[bytes[i]! & 15]!;
  return out.slice(0, chars);
}

/** The tenant-keyed fingerprint of one detected secret: 24 hex characters. */
export function fingerprintSecret(key: FingerprintKey, detectorId: string, value: string, hmac: HmacSha256 = portableHmacSha256): string {
  return hexPrefix(hmac(key, message(detectorId, value)), FINGERPRINT_HEX_LENGTH);
}

/** `fingerprintSecret` with an asynchronous HMAC (WebCrypto by default); the same value. */
export async function fingerprintSecretAsync(key: FingerprintKey, detectorId: string, value: string, hmac: AsyncHmacSha256 = webCryptoHmac()): Promise<string> {
  return hexPrefix(await hmac(key, message(detectorId, value)), FINGERPRINT_HEX_LENGTH);
}

/** Detector ids a token may carry: the catalog's `secret.<provider>-<kind>` shape and tenant slugs, nothing that could break out of the token. */
const TOKEN_DETECTOR = '[a-z0-9][a-z0-9._-]{0,99}';
const TOKEN_SOURCE = `⟦secret:(${TOKEN_DETECTOR}):([0-9a-f]{${FINGERPRINT_HEX_LENGTH}})⟧`;
/** The literal every token starts with: the engine's prefilter for tokens. */
export const FINGERPRINT_TOKEN_PREFIX = '⟦secret:';
/**
 * The detector id the engine records for a token naming a detector it does not know: the detector slot is text the sender chose, so a lower-case secret wrapped in token syntax
 * (`⟦secret:<secret>:<24 hex>⟧`) would otherwise be repeated as written by every mask, evidence
 * preview and deny message. The token's fingerprint is kept.
 */
export const UNKNOWN_TOKEN_DETECTOR = 'secret.unknown-token';

/** `⟦secret:<detector>:<fingerprint>⟧`. */
export function fingerprintToken(detectorId: string, fingerprint: string): string {
  return `⟦secret:${detectorId}:${fingerprint}⟧`;
}

/** A finding as `replaceWithFingerprints` needs it (the engine's `TextFinding` fits). */
export interface FingerprintableFinding {
  detector: string;
  cls: string;
  /** The span that is replaced. */
  start: number;
  end: number;
  /** Set when the finding is already a token. */
  fingerprint?: string;
  /** The detected value's span, when narrower than the replaced span; the fingerprint covers it. */
  valueStart?: number;
  valueEnd?: number;
}

/**
 * `text` with every secret finding replaced by its token (the fingerprint
 * covers the finding's value span). Findings must be non-overlapping (as
 * `scanText` returns them); findings of other classes are left in place,
 * because only secrets are fingerprinted before sending.
 */
export function replaceWithFingerprints(text: string, findings: readonly FingerprintableFinding[], key: FingerprintKey, hmac: HmacSha256 = portableHmacSha256): string {
  const secrets = findings.filter((f) => f.cls === 'secret').sort((a, b) => a.start - b.start);
  if (secrets.length === 0) return text;
  let out = '';
  let cursor = 0;
  for (const f of secrets) {
    if (f.start < cursor) continue;
    const fp = f.fingerprint ?? fingerprintSecret(key, f.detector, text.slice(f.valueStart ?? f.start, f.valueEnd ?? f.end), hmac);
    out += text.slice(cursor, f.start) + fingerprintToken(f.detector, fp);
    cursor = f.end;
  }
  return out + text.slice(cursor);
}

/** A token found in text: a secret the hook already replaced. */
export interface FingerprintTokenFinding {
  detector: string;
  fingerprint: string;
  start: number;
  end: number;
  /** False when the detector is not in `knownDetectors`. */
  known: boolean;
  /**
   * `high` for a token naming an unknown detector (a hook with a newer
   * catalog, or a hand-made token): it counts as a high-confidence secret.
   * `null` for a known detector, whose own confidence applies.
   */
  confidence: 'high' | null;
}

/**
 * Every `⟦secret:<detector>:<fingerprint>⟧` token in `text`, earliest first,
 * so the server treats what the hook replaced as a finding. Without
 * `knownDetectors` every token counts as unknown.
 */
export function parseFingerprintTokens(text: string, knownDetectors?: ReadonlySet<string>): FingerprintTokenFinding[] {
  if (!text.includes(FINGERPRINT_TOKEN_PREFIX)) return [];
  const re = new RegExp(TOKEN_SOURCE, 'g');
  const out: FingerprintTokenFinding[] = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const known = knownDetectors?.has(m[1]!) ?? false;
    out.push({ detector: m[1]!, fingerprint: m[2]!, start: m.index, end: m.index + m[0].length, known, confidence: known ? null : 'high' });
  }
  return out;
}
