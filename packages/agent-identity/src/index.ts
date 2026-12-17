/**
 * Agent Identity Fabric — primitives.
 *
 * Every agent that talks to the control plane holds an Ed25519 keypair. The
 * private key never leaves the agent; Govern Agents stores only the public key.
 * Each request the agent makes is signed over a canonical string of
 * (method, path, agent id, timestamp, nonce, sha256(body)), so the audit row
 * can carry a signature that attributes the action to exactly one key.
 *
 * Wire format (headers):
 *   x-swayantra-agent:      <agent id>
 *   x-swayantra-timestamp:  <unix ms>
 *   x-swayantra-nonce:      <random, 16 bytes base64url>
 *   x-swayantra-signature:  sy1:<base64url(ed25519 signature)>
 *   x-swayantra-key-id:     <key id>   (optional, not signed: which key to try first)
 *
 * Verification rejects a timestamp outside ±5 minutes; the nonce is exposed
 * so the gateway can add replay caching without a wire
 * change. Enrollment tokens are one-time bearer secrets: only their SHA-256
 * is stored.
 */
import * as crypto from 'node:crypto';
import { acceptedTokenForm, mintSwyToken } from './token-family';

export const SIGNATURE_VERSION = 'sy1';
export const KEY_ALGORITHM = 'ed25519';
export const HEADER_AGENT = 'x-swayantra-agent';
export const HEADER_TIMESTAMP = 'x-swayantra-timestamp';
export const HEADER_NONCE = 'x-swayantra-nonce';
export const HEADER_SIGNATURE = 'x-swayantra-signature';
/**
 * Review fix: an optional, unsigned hint naming the key that signed the request (the
 * `agent_keys` id), so the server verifies that key first instead of every active key of the agent in
 * turn (a GitHub Actions trust's agent holds one live key per recent run). It is never trusted: the
 * signature still has to verify against an active key of the agent, and a wrong hint only costs the
 * one extra verification before the server tries the rest.
 */
export const HEADER_KEY_ID = 'x-swayantra-key-id';
export const DEFAULT_MAX_SKEW_MS = 5 * 60_000;

export const ENROLLMENT_TOKEN_PREFIX = 'swye_';
export const LEGACY_ENROLLMENT_TOKEN_PREFIX = 'syet_';

export interface AgentKeypair {
  /** Raw 32-byte Ed25519 public key, base64url (the JWK `x` value). Stored server-side. */
  publicKey: string;
  /** PKCS#8 PEM. Held by the agent only. */
  privateKeyPem: string;
}

export function generateAgentKeypair(): AgentKeypair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' }) as { x?: string };
  if (!jwk.x) throw new Error('ed25519 public key export failed');
  return { publicKey: jwk.x, privateKeyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }).toString() };
}

export function publicKeyObject(publicKeyB64url: string): crypto.KeyObject {
  return crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: publicKeyB64url }, format: 'jwk' });
}

export function privateKeyObject(privateKeyPem: string): crypto.KeyObject {
  return crypto.createPrivateKey({ key: privateKeyPem, format: 'pem' });
}

/** Stable fingerprint of a public key for display + audit: `ed25519:<first 16 hex of sha256>`. */
export function keyFingerprint(publicKeyB64url: string): string {
  return `${KEY_ALGORITHM}:${sha256Hex(Buffer.from(publicKeyB64url, 'base64url')).slice(0, 16)}`;
}

export function sha256Hex(data: string | Uint8Array): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function newNonce(): string {
  return crypto.randomBytes(16).toString('base64url');
}

export interface CanonicalRequestInput {
  agentId: string;
  method: string;
  /** Path + query exactly as sent, e.g. `/t/acme/mcp/github`. */
  path: string;
  body?: string | Uint8Array | null;
  timestampMs: number;
  nonce: string;
}

export function canonicalRequest(input: CanonicalRequestInput): string {
  return [
    SIGNATURE_VERSION,
    input.method.toUpperCase(),
    input.path,
    input.agentId,
    String(input.timestampMs),
    input.nonce,
    sha256Hex(input.body ?? ''),
  ].join('\n');
}

export function signCanonical(canonical: string, privateKeyPem: string): string {
  const sig = crypto.sign(null, Buffer.from(canonical, 'utf8'), privateKeyObject(privateKeyPem));
  return `${SIGNATURE_VERSION}:${sig.toString('base64url')}`;
}

export interface SignRequestInput {
  agentId: string;
  method: string;
  path: string;
  body?: string | Uint8Array | null;
  privateKeyPem: string;
  nowMs?: number;
  nonce?: string;
}

/** Headers an agent attaches to a request. */
export function signedHeaders(input: SignRequestInput): Record<string, string> {
  const timestampMs = input.nowMs ?? Date.now();
  const nonce = input.nonce ?? newNonce();
  const signature = signCanonical(
    canonicalRequest({ agentId: input.agentId, method: input.method, path: input.path, body: input.body ?? null, timestampMs, nonce }),
    input.privateKeyPem,
  );
  return {
    [HEADER_AGENT]: input.agentId,
    [HEADER_TIMESTAMP]: String(timestampMs),
    [HEADER_NONCE]: nonce,
    [HEADER_SIGNATURE]: signature,
  };
}

export type VerifyFailure =
  | 'missing-headers'
  | 'bad-signature-format'
  | 'stale-timestamp'
  | 'bad-public-key'
  | 'signature-mismatch';

export type VerifyResult =
  | { ok: true; agentId: string; timestampMs: number; nonce: string; signature: string }
  | { ok: false; reason: VerifyFailure; agentId?: string };

export interface VerifyRequestInput {
  method: string;
  path: string;
  body?: string | Uint8Array | null;
  /** Case-insensitive header lookup (Hono's `c.req.header`). */
  header: (name: string) => string | undefined;
  /** Resolved public key for the agent named in the headers. */
  publicKey: string;
  nowMs?: number;
  maxSkewMs?: number;
}

/** Parse the identity headers without verifying — used to look up the key first. */
export function readSignatureHeaders(header: (name: string) => string | undefined): { agentId: string; timestampMs: number; nonce: string; signature: string } | null {
  const agentId = header(HEADER_AGENT);
  const ts = header(HEADER_TIMESTAMP);
  const nonce = header(HEADER_NONCE);
  const signature = header(HEADER_SIGNATURE);
  if (!agentId || !ts || !nonce || !signature) return null;
  const timestampMs = Number(ts);
  if (!Number.isFinite(timestampMs)) return null;
  return { agentId, timestampMs, nonce, signature };
}

export function verifySignedRequest(input: VerifyRequestInput): VerifyResult {
  const h = readSignatureHeaders(input.header);
  if (!h) return { ok: false, reason: 'missing-headers' };
  const [version, sigB64] = h.signature.split(':');
  if (version !== SIGNATURE_VERSION || !sigB64) return { ok: false, reason: 'bad-signature-format', agentId: h.agentId };
  const now = input.nowMs ?? Date.now();
  if (Math.abs(now - h.timestampMs) > (input.maxSkewMs ?? DEFAULT_MAX_SKEW_MS)) {
    return { ok: false, reason: 'stale-timestamp', agentId: h.agentId };
  }
  let key: crypto.KeyObject;
  try {
    key = publicKeyObject(input.publicKey);
  } catch {
    return { ok: false, reason: 'bad-public-key', agentId: h.agentId };
  }
  const canonical = canonicalRequest({
    agentId: h.agentId,
    method: input.method,
    path: input.path,
    body: input.body ?? null,
    timestampMs: h.timestampMs,
    nonce: h.nonce,
  });
  let valid = false;
  try {
    valid = crypto.verify(null, Buffer.from(canonical, 'utf8'), key, Buffer.from(sigB64, 'base64url'));
  } catch {
    valid = false;
  }
  if (!valid) return { ok: false, reason: 'signature-mismatch', agentId: h.agentId };
  return { ok: true, agentId: h.agentId, timestampMs: h.timestampMs, nonce: h.nonce, signature: h.signature };
}

/**
 * The request paths a server verifies a signature against, the raw one first (RC1, matrix group C).
 *
 * A client signs the path as the URL carries it (`signedFetch` and the Python SDK sign `pathname`, which keeps
 * percent-escapes: `/registry/npm/%40scope%2Fname`), while a router such as Hono hands the handler the decoded path
 * (`c.req.path`). Verifying only the decoded form refused every signed request whose path carried an escape. The raw
 * path determines the decoded one, so a signature over it covers exactly the route served; the decoded form is still
 * accepted, as before, for a client that signs it. One path when they are the same.
 */
export function signedPathCandidates(requestUrl: string, routerPath: string): string[] {
  let raw: string | null = null;
  try {
    raw = new URL(requestUrl).pathname;
  } catch {
    raw = null;
  }
  return raw && raw !== routerPath ? [raw, routerPath] : [routerPath];
}

/** SPIFFE-compatible identity: the tenant slug is the trust domain. */
export function spiffeId(tenantSlug: string, agentId: string): string {
  return `spiffe://${tenantSlug}/agent/${agentId}`;
}

export interface EnrollmentToken {
  /** Give to the agent once. Never stored. */
  token: string;
  /** SHA-256 hex of the token — the only thing persisted. */
  tokenHash: string;
}

export function generateEnrollmentToken(): EnrollmentToken {
  const token = mintSwyToken('enrollment');
  return { token, tokenHash: hashEnrollmentToken(token) };
}

/** Anything else is refused before the lookup. */
export function isAcceptedEnrollmentToken(token: string): boolean {
  return acceptedTokenForm('enrollment', token) !== null;
}

export function hashEnrollmentToken(token: string): string {
  return sha256Hex(token);
}

/** Constant-time comparison for token hashes. */
export function hashesEqual(a: string, b: string): boolean {
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

/**
 * A `fetch` that signs every request with the agent's key. What an SDK or a
 * runtime hook uses to talk to the control plane:
 *
 *   const f = signedFetch({ agentId, privateKeyPem });
 *   await f(`${base}/t/acme/mcp`, { method: 'POST', body: JSON.stringify(rpc) });
 */
export type SignedFetch = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export function signedFetch(opts: { agentId: string; privateKeyPem: string; fetchImpl?: SignedFetch }): SignedFetch {
  const impl: SignedFetch = opts.fetchImpl ?? ((i, n) => fetch(i, n));
  return async (input, init) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url);
    const method = (init?.method ?? (typeof input !== 'string' && !(input instanceof URL) ? input.method : 'GET')).toUpperCase();
    const body = typeof init?.body === 'string' ? init.body : init?.body instanceof Uint8Array ? init.body : undefined;
    const headers = new Headers(init?.headers ?? (typeof input !== 'string' && !(input instanceof URL) ? input.headers : undefined));
    for (const [k, v] of Object.entries(signedHeaders({ agentId: opts.agentId, method, path: url.pathname, body: body ?? null, privateKeyPem: opts.privateKeyPem }))) headers.set(k, v);
    return impl(url.toString(), { ...init, method, headers, body: init?.body });
  };
}

// Delegation tokens (act-as chains).
export * from './delegation';

// Second factors (TOTP, recovery codes, WebAuthn) — pure primitives.
export * from './mfa';
export * from './webauthn';


export * from './token-family';

// The signed offline policy bundle (`syb1`).
export * from './offline-bundle';

// The signed hybrid gateway bundle (`syb1`, `typ: "hybrid"`).
export * from './hybrid-bundle';

// The managed-machine claim signature (`POST /cli/machines/{id}/claim`).
export * from './fleet-claim';

// Proof certificates for AI-written code (in-toto statement, DSSE, Ed25519).
export * from './provenance';
