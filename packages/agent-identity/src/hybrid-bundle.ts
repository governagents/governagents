/**
 * The signed hybrid gateway bundle ("The hybrid gateway bundle ... moves to the same signed format").
 * Open source, no dependencies beyond `node:crypto`.
 *
 * A swayantra-proxy in hybrid mode pulls the policies bound to
 * its agent from `GET /t/{slug}/hybrid/bundle`. Until this step that answer
 * had no signature, no expiry and no sequence, so anything that could answer
 * on the control plane's behalf (a proxy, a DNS or TLS failure the operator
 * accepted) could hand the gateway any policy set, or an old one. It now
 * answers a `syb1` token in the same form as the hook's offline bundle
 * (`./offline-bundle.ts`), signed by the same server key
 * (`SWAYANTRA_BUNDLE_SIGNING_KEY`, `SWAYANTRA_BUNDLE_SIGNING_KID`):
 *
 *   syb1.<base64url(canonical claims JSON)>.<base64url(Ed25519 signature)>
 *
 * The signature covers the ASCII bytes `syb1.<payload>`. The claims are JSON
 * with a fixed key order and the policies sorted, and the verifier
 * re-serialises the parsed claims and refuses a payload that is not exactly
 * that form.
 *
 * The two kinds cannot be confused. These claims carry `typ: "hybrid"` as
 * their second key and a `policies` list; the offline bundle's canonical
 * form has neither, so `verifyOfflineBundle` refuses a hybrid token
 * (`malformed`: it lacks the offline claims) and `verifyHybridBundle` refuses
 * an offline token (`malformed`: no `typ`). A test holds both directions.
 *
 * Claims:
 *   v, typ, kid             format version (1), "hybrid", and the signing-key id;
 *   tenant, tenantSlug      the tenant id and slug;
 *   agent, agentKey         the proxy's agent id and the fingerprint of the key that signed the pull;
 *   seq                     only increases: the server bumps it exactly when the policy set changes
 *                           (`agents.hybrid_bundle_seq`), so the proxy refuses an older bundle;
 *   iat, exp                issue time and expiry, Unix ms (8 hours apart; 1 to 24 accepted);
 *   hash                    sha256 of the policies (`hybridPolicyHash`), so a proxy re-compiles
 *                           only when it changes;
 *   policies                { slug, version, mode, bindingId, cedar } for every policy bound to the agent.
 */
import * as crypto from 'node:crypto';
import { bundleSizeLimit, OFFLINE_BUNDLE_MAX_EXPIRY_HOURS, OFFLINE_BUNDLE_MAX_SKEW_MS, OFFLINE_BUNDLE_MIN_EXPIRY_HOURS, OFFLINE_BUNDLE_VERSION, type OfflineBundleKey } from './offline-bundle';
import { publicKeyObject } from './index';

export const HYBRID_BUNDLE_TYPE = 'hybrid';
/** How long a hybrid bundle is valid (the default for signed bundles). */
export const HYBRID_BUNDLE_DEFAULT_EXPIRY_HOURS = 8;
/**
 * A hybrid token longer than this is refused unparsed, as `too-large` (Cedar sources make it larger than an offline
 * bundle). The proxy's `controlPlane.maxBundleBytes` raises or lowers it; this is the default.
 */
export const MAX_HYBRID_BUNDLE_BYTES = 8 * 1024 * 1024;
export const HYBRID_POLICY_MODES = ['observe', 'warn', 'approve', 'enforce'] as const;
export type HybridPolicyMode = (typeof HYBRID_POLICY_MODES)[number];

const KID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const HOUR_MS = 3_600_000;

export interface HybridBundlePolicy {
  slug: string;
  version: number;
  mode: HybridPolicyMode;
  bindingId: string;
  cedar: string;
}

export interface HybridBundleClaims {
  v: 1;
  typ: 'hybrid';
  kid: string;
  tenant: string;
  tenantSlug: string;
  agent: string;
  agentKey: string;
  seq: number;
  iat: number;
  exp: number;
  hash: string;
  policies: HybridBundlePolicy[];
}

const b64url = (b: Buffer | Uint8Array) => Buffer.from(b).toString('base64url');
const fromB64url = (s: string) => Buffer.from(s, 'base64url');
const isObject = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const isStr = (v: unknown): v is string => typeof v === 'string';
const isMs = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** The policies in canonical order (slug, then binding, then version) with a fixed key order. */
export function canonicalHybridPolicies(policies: readonly HybridBundlePolicy[]): HybridBundlePolicy[] {
  return [...policies]
    .map((p) => ({ slug: p.slug, version: p.version, mode: p.mode, bindingId: p.bindingId, cedar: p.cedar }))
    .sort((a, b) => cmp(a.slug, b.slug) || cmp(a.bindingId, b.bindingId) || a.version - b.version);
}

/**
 * sha256 of the policy set: `[slug, version, mode, cedar]` per policy, in a
 * total order (code-point order of slug, then version, mode and cedar), so the
 * same set always hashes the same whatever order it was listed in. What a
 * proxy compares to decide whether to re-compile.
 */
export function hybridPolicyHash(policies: readonly Pick<HybridBundlePolicy, 'slug' | 'version' | 'mode' | 'cedar'>[]): string {
  const rows = policies.map((p) => [p.slug, p.version, p.mode, p.cedar] as const);
  rows.sort((a, b) => cmp(a[0], b[0]) || a[1] - b[1] || cmp(a[2], b[2]) || cmp(a[3], b[3]));
  return crypto.createHash('sha256').update(JSON.stringify(rows)).digest('hex');
}

/** The claims as canonical JSON: fixed key order, policies sorted. */
export function canonicalHybridClaims(c: HybridBundleClaims): string {
  return JSON.stringify({
    v: c.v, typ: c.typ, kid: c.kid, tenant: c.tenant, tenantSlug: c.tenantSlug, agent: c.agent, agentKey: c.agentKey,
    seq: c.seq, iat: c.iat, exp: c.exp, hash: c.hash,
    policies: canonicalHybridPolicies(c.policies),
  });
}

function policyProblem(p: unknown): string | null {
  if (!isObject(p)) return 'every policy must be an object';
  if (!isStr(p.slug) || p.slug === '') return 'every policy needs a slug';
  if (!Number.isSafeInteger(p.version) || (p.version as number) < 1) return `policy ${p.slug}: version must be a positive integer`;
  if (!isStr(p.mode) || !(HYBRID_POLICY_MODES as readonly string[]).includes(p.mode)) return `policy ${p.slug}: mode must be ${HYBRID_POLICY_MODES.join(', ')}`;
  if (!isStr(p.bindingId)) return `policy ${p.slug}: bindingId must be a string`;
  if (!isStr(p.cedar)) return `policy ${p.slug}: cedar must be a string`;
  return null;
}

/** Why the claims cannot be signed or used, or null. */
export function hybridClaimsProblem(c: HybridBundleClaims): string | null {
  if (!isObject(c)) return 'claims must be an object';
  if (c.v !== 1) return 'v must be 1';
  if (c.typ !== HYBRID_BUNDLE_TYPE) return `typ must be ${HYBRID_BUNDLE_TYPE}`;
  if (!isStr(c.kid) || !KID_RE.test(c.kid)) return 'kid must be 1 to 64 letters, digits, _ or -';
  for (const k of ['tenant', 'tenantSlug', 'agent', 'agentKey'] as const) if (!isStr(c[k]) || c[k] === '') return `${k} is required`;
  if (!Number.isSafeInteger(c.seq) || c.seq < 1) return 'seq must be a positive integer';
  if (!isMs(c.iat) || !isMs(c.exp)) return 'iat and exp must be Unix milliseconds';
  const lifetime = c.exp - c.iat;
  if (lifetime < OFFLINE_BUNDLE_MIN_EXPIRY_HOURS * HOUR_MS || lifetime > OFFLINE_BUNDLE_MAX_EXPIRY_HOURS * HOUR_MS) return `exp must be ${OFFLINE_BUNDLE_MIN_EXPIRY_HOURS} to ${OFFLINE_BUNDLE_MAX_EXPIRY_HOURS} hours after iat`;
  if (!isStr(c.hash) || !/^[0-9a-f]{64}$/.test(c.hash)) return 'hash must be a sha256 hex digest';
  if (!Array.isArray(c.policies)) return 'policies must be a list';
  for (const p of c.policies) { const problem = policyProblem(p); if (problem) return problem; }
  if (hybridPolicyHash(c.policies) !== c.hash) return 'hash does not match the policies';
  return null;
}

/** Sign the claims with the server's bundle-signing key (PKCS#8 Ed25519 PEM). Throws on invalid claims or key. */
export function mintHybridBundle(privateKeyPem: string, claims: HybridBundleClaims): { token: string; claims: HybridBundleClaims } {
  const problem = hybridClaimsProblem(claims);
  if (problem) throw new Error(`hybrid bundle claims: ${problem}`);
  const key = crypto.createPrivateKey({ key: privateKeyPem, format: 'pem' });
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('the bundle-signing key must be an Ed25519 key');
  const canonical = canonicalHybridClaims(claims);
  const payload = b64url(Buffer.from(canonical, 'utf8'));
  const sig = crypto.sign(null, Buffer.from(`${OFFLINE_BUNDLE_VERSION}.${payload}`, 'ascii'), key);
  return { token: `${OFFLINE_BUNDLE_VERSION}.${payload}.${b64url(sig)}`, claims: JSON.parse(canonical) as HybridBundleClaims };
}

/** The claims of a well-formed hybrid token, unverified (never apply them without `verifyHybridBundle`), or null. */
export function parseHybridBundle(token: string, maxBytes?: number): HybridBundleClaims | null {
  if (typeof token !== 'string' || token.length > bundleSizeLimit(maxBytes, MAX_HYBRID_BUNDLE_BYTES)) return null;
  const parts = token.trim().split('.');
  if (parts.length !== 3 || parts[0] !== OFFLINE_BUNDLE_VERSION || !parts[1] || !parts[2]) return null;
  let raw: unknown;
  try { raw = JSON.parse(fromB64url(parts[1]).toString('utf8')); } catch { return null; }
  if (!isObject(raw)) return null;
  const c = raw as unknown as HybridBundleClaims;
  return hybridClaimsProblem(c) === null ? c : null;
}

/** `too-large`: longer than the size limit, refused before it is split, decoded or parsed. */
export type HybridBundleRejection = 'too-large' | 'malformed' | 'unknown-key' | 'signature' | 'wrong-tenant' | 'wrong-agent' | 'wrong-agent-key' | 'rolled-back' | 'not-yet-valid' | 'expired';

export type VerifyHybridBundleResult =
  | { ok: true; claims: HybridBundleClaims }
  /** `claims` is set only when the signature verified. */
  | { ok: false; reason: HybridBundleRejection; claims?: HybridBundleClaims };

export interface VerifyHybridBundleOptions {
  /** Unix ms; default `Date.now()`. */
  now?: number;
  /** A bundle with a lower sequence is `rolled-back` (the proxy passes the highest it has seen). */
  minSeq?: number;
  /** When set, the bundle must name this tenant slug, agent id (case-insensitive) and agent-key fingerprint. */
  tenantSlug?: string;
  agentId?: string;
  agentKey?: string;
  /** The size limit, in characters of the token (ASCII); default `MAX_HYBRID_BUNDLE_BYTES`. */
  maxBytes?: number;
}

function keyObject(publicKey: string): crypto.KeyObject | null {
  try {
    return publicKey.includes('BEGIN PUBLIC KEY') ? crypto.createPublicKey({ key: publicKey, format: 'pem' }) : publicKeyObject(publicKey);
  } catch {
    return null;
  }
}

/**
 * Verify a hybrid bundle: the size (before anything is parsed), the format,
 * the signature with a key of the bundle's kid, the canonical form, the
 * tenant, agent and agent key it was issued to, the sequence against
 * `minSeq`, and the time window. Never throws.
 */
export function verifyHybridBundle(token: string, publicKeys: readonly OfflineBundleKey[], opts: VerifyHybridBundleOptions = {}): VerifyHybridBundleResult {
  const limit = bundleSizeLimit(opts.maxBytes, MAX_HYBRID_BUNDLE_BYTES);
  if (typeof token === 'string' && token.length > limit) return { ok: false, reason: 'too-large' };
  const claims = parseHybridBundle(token, limit);
  if (!claims) return { ok: false, reason: 'malformed' };
  const parts = token.trim().split('.');
  const candidates = publicKeys.filter((k) => k.kid === claims.kid);
  if (candidates.length === 0) return { ok: false, reason: 'unknown-key' };
  const message = Buffer.from(`${OFFLINE_BUNDLE_VERSION}.${parts[1]}`, 'ascii');
  const signature = fromB64url(parts[2]!);
  let signed = false;
  for (const k of candidates) {
    const key = keyObject(k.publicKey);
    if (!key || key.asymmetricKeyType !== 'ed25519') continue;
    try { if (crypto.verify(null, message, key, signature)) { signed = true; break; } } catch { /* next key */ }
  }
  if (!signed) return { ok: false, reason: 'signature' };
  if (b64url(Buffer.from(canonicalHybridClaims(claims), 'utf8')) !== parts[1]) return { ok: false, reason: 'signature' };
  if (opts.tenantSlug !== undefined && claims.tenantSlug !== opts.tenantSlug) return { ok: false, reason: 'wrong-tenant', claims };
  if (opts.agentId !== undefined && claims.agent.toLowerCase() !== opts.agentId.toLowerCase()) return { ok: false, reason: 'wrong-agent', claims };
  if (opts.agentKey !== undefined && claims.agentKey !== opts.agentKey) return { ok: false, reason: 'wrong-agent-key', claims };
  if (opts.minSeq !== undefined && claims.seq < opts.minSeq) return { ok: false, reason: 'rolled-back', claims };
  const now = opts.now ?? Date.now();
  if (claims.iat > now + OFFLINE_BUNDLE_MAX_SKEW_MS) return { ok: false, reason: 'not-yet-valid', claims };
  if (now >= claims.exp) return { ok: false, reason: 'expired', claims };
  return { ok: true, claims };
}
