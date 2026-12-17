/**
 * WebAuthn (passkeys, security keys) for MFA — registration and assertion
 * verification without a library: a small CBOR decoder for the attestation
 * object, COSE → JWK for EC2 P-256 and RSA keys, and the signature check
 * over authenticatorData || sha256(clientDataJSON).
 *
 * Attestation statements are not verified (fmt "none" is what platform
 * passkeys send; other formats are accepted as self-asserted). What this
 * gives you is possession of a hardware-bound key, which is the second
 * factor; attestation provenance is a certification concern.
 */
import * as crypto from 'node:crypto';

// ---- CBOR (the subset attestation objects use) ----

export function decodeCbor(bytes: Uint8Array): unknown {
  let pos = 0;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const readLen = (info: number): number => {
    if (info < 24) return info;
    if (info === 24) return bytes[pos++]!;
    if (info === 25) { const v = view.getUint16(pos); pos += 2; return v; }
    if (info === 26) { const v = view.getUint32(pos); pos += 4; return v; }
    if (info === 27) { const v = Number(view.getBigUint64(pos)); pos += 8; return v; }
    throw new Error('cbor: unsupported length');
  };
  const item = (): unknown => {
    const b = bytes[pos++]!;
    const major = b >> 5;
    const info = b & 31;
    switch (major) {
      case 0: return readLen(info);
      case 1: return -1 - readLen(info);
      case 2: { const n = readLen(info); const out = bytes.slice(pos, pos + n); pos += n; return out; }
      case 3: { const n = readLen(info); const out = new TextDecoder().decode(bytes.slice(pos, pos + n)); pos += n; return out; }
      case 4: { const n = readLen(info); const arr: unknown[] = []; for (let i = 0; i < n; i += 1) arr.push(item()); return arr; }
      case 5: { const n = readLen(info); const map = new Map<unknown, unknown>(); for (let i = 0; i < n; i += 1) { const k = item(); map.set(k, item()); } return map; }
      case 7: { if (info === 20) return false; if (info === 21) return true; if (info === 22) return null; throw new Error('cbor: unsupported simple value'); }
      default: throw new Error(`cbor: unsupported major type ${major}`);
    }
  };
  return item();
}

/** Minimal encoder for tests and for storing COSE keys. */
export function encodeCbor(value: unknown): Uint8Array {
  const out: number[] = [];
  const head = (major: number, n: number) => {
    if (n < 24) out.push((major << 5) | n);
    else if (n < 256) out.push((major << 5) | 24, n);
    else if (n < 65536) out.push((major << 5) | 25, n >> 8, n & 255);
    else out.push((major << 5) | 26, (n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
  };
  const enc = (v: unknown) => {
    if (typeof v === 'number') { if (v >= 0) head(0, v); else head(1, -1 - v); }
    else if (typeof v === 'string') { const b = new TextEncoder().encode(v); head(3, b.length); out.push(...b); }
    else if (v instanceof Uint8Array) { head(2, v.length); out.push(...v); }
    else if (Array.isArray(v)) { head(4, v.length); for (const x of v) enc(x); }
    else if (v instanceof Map) { head(5, v.size); for (const [k, x] of v) { enc(k); enc(x); } }
    else if (typeof v === 'boolean') out.push(v ? 0xf5 : 0xf4);
    else if (v === null || v === undefined) out.push(0xf6);
    else if (typeof v === 'object') { const entries = Object.entries(v as Record<string, unknown>); head(5, entries.length); for (const [k, x] of entries) { enc(k); enc(x); } }
    else throw new Error('cbor: unsupported value');
  };
  enc(value);
  return Uint8Array.from(out);
}

// ---- COSE keys ----

export interface CoseKeyInfo { kty: 'EC2' | 'RSA'; alg: number; key: crypto.KeyObject }

export function coseToKey(cose: Map<unknown, unknown>): CoseKeyInfo {
  const kty = cose.get(1);
  const alg = Number(cose.get(3));
  if (kty === 2) {
    const crv = cose.get(-1);
    if (crv !== 1) throw new Error('webauthn: only P-256 EC keys are supported');
    const x = cose.get(-2) as Uint8Array;
    const y = cose.get(-3) as Uint8Array;
    return { kty: 'EC2', alg, key: crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: Buffer.from(x).toString('base64url'), y: Buffer.from(y).toString('base64url') }, format: 'jwk' }) };
  }
  if (kty === 3) {
    const n = cose.get(-1) as Uint8Array;
    const e = cose.get(-2) as Uint8Array;
    return { kty: 'RSA', alg, key: crypto.createPublicKey({ key: { kty: 'RSA', n: Buffer.from(n).toString('base64url'), e: Buffer.from(e).toString('base64url') }, format: 'jwk' }) };
  }
  throw new Error(`webauthn: unsupported key type ${String(kty)}`);
}

/** Encode a Node public key as a COSE map (EC2 P-256 → alg -7, RSA → alg -257). */
export function keyToCose(key: crypto.KeyObject): Map<number, unknown> {
  const jwk = key.export({ format: 'jwk' }) as { kty: string; x?: string; y?: string; n?: string; e?: string };
  if (jwk.kty === 'EC') return new Map<number, unknown>([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x!, 'base64url')], [-3, Buffer.from(jwk.y!, 'base64url')]]);
  return new Map<number, unknown>([[1, 3], [3, -257], [-1, Buffer.from(jwk.n!, 'base64url')], [-2, Buffer.from(jwk.e!, 'base64url')]]);
}

// ---- authenticator data ----

export interface AuthenticatorData {
  rpIdHash: Uint8Array;
  flags: { up: boolean; uv: boolean; at: boolean; ed: boolean };
  counter: number;
  credentialId?: Uint8Array;
  cosePublicKey?: Map<unknown, unknown>;
}

export function parseAuthenticatorData(data: Uint8Array): AuthenticatorData {
  if (data.length < 37) throw new Error('webauthn: authenticator data too short');
  const flags = data[32]!;
  const out: AuthenticatorData = { rpIdHash: data.slice(0, 32), flags: { up: Boolean(flags & 1), uv: Boolean(flags & 4), at: Boolean(flags & 64), ed: Boolean(flags & 128) }, counter: new DataView(data.buffer, data.byteOffset + 33, 4).getUint32(0) };
  if (out.flags.at) {
    const credLen = (data[53]! << 8) | data[54]!;
    out.credentialId = data.slice(55, 55 + credLen);
    out.cosePublicKey = decodeCbor(data.slice(55 + credLen)) as Map<unknown, unknown>;
  }
  return out;
}

const sha256 = (b: Uint8Array | string) => crypto.createHash('sha256').update(b).digest();

export interface ClientData { type: string; challenge: string; origin: string }

function parseClientData(clientDataJSON: Uint8Array): ClientData {
  const json = JSON.parse(new TextDecoder().decode(clientDataJSON)) as ClientData;
  if (typeof json.type !== 'string' || typeof json.challenge !== 'string' || typeof json.origin !== 'string') throw new Error('webauthn: malformed clientDataJSON');
  return json;
}

export interface RegistrationOptionsInput { rpId: string; rpName: string; userId: string; userName: string; displayName?: string; excludeCredentialIds?: string[] }

export function registrationOptions(input: RegistrationOptionsInput): { challenge: string; options: Record<string, unknown> } {
  const challenge = crypto.randomBytes(32).toString('base64url');
  return {
    challenge,
    options: {
      rp: { id: input.rpId, name: input.rpName },
      user: { id: Buffer.from(input.userId).toString('base64url'), name: input.userName, displayName: input.displayName ?? input.userName },
      challenge,
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      timeout: 120_000,
      attestation: 'none',
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
      excludeCredentials: (input.excludeCredentialIds ?? []).map((id) => ({ type: 'public-key', id })),
    },
  };
}

export interface RegistrationResponse { id: string; rawId?: string; response: { clientDataJSON: string; attestationObject: string; transports?: string[] } }

export function verifyRegistration(res: RegistrationResponse, expect: { challenge: string; origin: string; rpId: string }): { ok: true; credentialId: string; publicKeyCose: string; counter: number; alg: number; transports: string[] } | { ok: false; reason: string } {
  try {
    const clientData = parseClientData(Buffer.from(res.response.clientDataJSON, 'base64url'));
    if (clientData.type !== 'webauthn.create') return { ok: false, reason: 'wrong ceremony type' };
    if (clientData.challenge !== expect.challenge) return { ok: false, reason: 'challenge mismatch' };
    if (clientData.origin !== expect.origin) return { ok: false, reason: 'origin mismatch' };
    const att = decodeCbor(Buffer.from(res.response.attestationObject, 'base64url')) as Map<string, unknown>;
    const authData = parseAuthenticatorData(att.get('authData') as Uint8Array);
    if (!Buffer.from(authData.rpIdHash).equals(sha256(expect.rpId))) return { ok: false, reason: 'rpId mismatch' };
    if (!authData.flags.up) return { ok: false, reason: 'user presence not asserted' };
    if (!authData.flags.at || !authData.credentialId || !authData.cosePublicKey) return { ok: false, reason: 'no attested credential' };
    const info = coseToKey(authData.cosePublicKey);
    const credentialId = Buffer.from(authData.credentialId).toString('base64url');
    if (res.id && res.id !== credentialId) return { ok: false, reason: 'credential id mismatch' };
    return { ok: true, credentialId, publicKeyCose: Buffer.from(encodeCbor(authData.cosePublicKey)).toString('base64url'), counter: authData.counter, alg: info.alg, transports: res.response.transports ?? [] };
  } catch (err) {
    return { ok: false, reason: (err as Error).message };
  }
}

export function assertionOptions(input: { rpId: string; allowCredentialIds: string[]; userVerification?: 'required' | 'preferred' }): { challenge: string; options: Record<string, unknown> } {
  const challenge = crypto.randomBytes(32).toString('base64url');
  return { challenge, options: { rpId: input.rpId, challenge, timeout: 120_000, userVerification: input.userVerification ?? 'preferred', allowCredentials: input.allowCredentialIds.map((id) => ({ type: 'public-key', id })) } };
}

export interface AssertionResponse { id: string; response: { clientDataJSON: string; authenticatorData: string; signature: string; userHandle?: string | null } }

export function verifyAssertion(res: AssertionResponse, stored: { publicKeyCose: string; counter: number }, expect: { challenge: string; origin: string; rpId: string; requireUserVerification?: boolean }): { ok: true; counter: number } | { ok: false; reason: string } {
  try {
    const clientDataJSON = Buffer.from(res.response.clientDataJSON, 'base64url');
    const clientData = parseClientData(clientDataJSON);
    if (clientData.type !== 'webauthn.get') return { ok: false, reason: 'wrong ceremony type' };
    if (clientData.challenge !== expect.challenge) return { ok: false, reason: 'challenge mismatch' };
    if (clientData.origin !== expect.origin) return { ok: false, reason: 'origin mismatch' };
    const authDataBytes = Buffer.from(res.response.authenticatorData, 'base64url');
    const authData = parseAuthenticatorData(authDataBytes);
    if (!Buffer.from(authData.rpIdHash).equals(sha256(expect.rpId))) return { ok: false, reason: 'rpId mismatch' };
    if (!authData.flags.up) return { ok: false, reason: 'user presence not asserted' };
    if (expect.requireUserVerification && !authData.flags.uv) return { ok: false, reason: 'user verification required' };
    if (stored.counter > 0 && authData.counter > 0 && authData.counter <= stored.counter) return { ok: false, reason: 'counter did not increase (cloned authenticator?)' };
    const info = coseToKey(decodeCbor(Buffer.from(stored.publicKeyCose, 'base64url')) as Map<unknown, unknown>);
    const signed = Buffer.concat([authDataBytes, sha256(clientDataJSON)]);
    const ok = crypto.verify('sha256', signed, info.kty === 'EC2' ? { key: info.key, dsaEncoding: 'der' } : info.key, Buffer.from(res.response.signature, 'base64url'));
    return ok ? { ok: true, counter: authData.counter } : { ok: false, reason: 'signature invalid' };
  } catch (err) {
    return { ok: false, reason: (err as Error).message };
  }
}

/** Build the authenticator side of a ceremony — for tests and the conformance harness. */
export function simulateAuthenticator(input: { rpId: string; origin: string; key: crypto.KeyObject; privateKey: crypto.KeyObject; credentialId?: Uint8Array; counter?: number }) {
  const credentialId = input.credentialId ?? crypto.randomBytes(16);
  const rpIdHash = sha256(input.rpId);
  const counterBytes = (n: number) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
  return {
    credentialId: Buffer.from(credentialId).toString('base64url'),
    register(challenge: string, opts: { flags?: number } = {}): RegistrationResponse {
      const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge, origin: input.origin }));
      const cose = encodeCbor(keyToCose(input.key));
      const authData = Buffer.concat([rpIdHash, Buffer.from([opts.flags ?? 0x45]), counterBytes(input.counter ?? 0), Buffer.alloc(16, 0), Buffer.from([credentialId.length >> 8, credentialId.length & 255]), Buffer.from(credentialId), Buffer.from(cose)]);
      const attestationObject = encodeCbor(new Map<string, unknown>([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]));
      return { id: Buffer.from(credentialId).toString('base64url'), response: { clientDataJSON: clientDataJSON.toString('base64url'), attestationObject: Buffer.from(attestationObject).toString('base64url'), transports: ['internal'] } };
    },
    assert(challenge: string, counter: number, opts: { flags?: number; type?: string; origin?: string } = {}): AssertionResponse {
      const clientDataJSON = Buffer.from(JSON.stringify({ type: opts.type ?? 'webauthn.get', challenge, origin: opts.origin ?? input.origin }));
      const authData = Buffer.concat([rpIdHash, Buffer.from([opts.flags ?? 0x05]), counterBytes(counter)]);
      const signature = crypto.sign('sha256', Buffer.concat([authData, sha256(clientDataJSON)]), input.privateKey.asymmetricKeyType === 'ec' ? { key: input.privateKey, dsaEncoding: 'der' } : input.privateKey);
      return { id: Buffer.from(credentialId).toString('base64url'), response: { clientDataJSON: clientDataJSON.toString('base64url'), authenticatorData: authData.toString('base64url'), signature: signature.toString('base64url') } };
    },
  };
}
