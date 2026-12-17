/**
 * The signed offline policy bundle, `syb1`. Open source, no dependencies beyond `node:crypto`.
 *
 * When the hook cannot reach the control plane at all (DNS, TCP, TLS or a
 * timeout, never an HTTP reply), it decides from this bundle: a bounded,
 * signed, expiring, sequenced contract, not an equivalent of online
 * enforcement. The server issues it (`packages/tenant/src/offline-bundles.ts`)
 * and refreshes it on every successful hook call; the hook stores it and
 * verifies it before using it (`packages/cli/src/hook/offline.ts`).
 *
 * Wire format, the same canonical-claims form as the offline license
 * (`packages/license`, `syl1`):
 *
 *   syb1.<base64url(canonical claims JSON)>.<base64url(Ed25519 signature)>
 *
 * The signature covers the ASCII bytes `syb1.<payload>`. The claims are JSON
 * with a fixed key order and sorted sets (`canonicalOfflineClaims`), and the
 * verifier re-serialises the parsed claims and refuses a payload that is not
 * exactly that form, so the bytes signed are the bytes verified.
 *
 * Keys and rotation. The server signs with one Ed25519 key, named by `kid`
 * (`SWAYANTRA_BUNDLE_SIGNING_KEY`, `SWAYANTRA_BUNDLE_SIGNING_KID`). The hook
 * holds a list of public keys, each with its kid (`bundlePublicKeys` in its
 * config, `<kid>:<base64url raw key>`), and verifies a bundle only against
 * the keys with the bundle's kid. Rotating is: add the new key to the hooks'
 * lists, switch the server to it, then drop the old one.
 *
 * Claims:
 *   v, kid                  format version and signing-key id;
 *   tenant, tenantSlug      the tenant id and slug;
 *   agent, agentKey         the agent id and the fingerprint of the agent key it was issued to;
 *   seq                     a sequence that only increases (the server bumps it when the content changes);
 *   iat, exp                issue time and expiry, Unix ms; 1 to 24 hours apart (8 by default);
 *   classifierVersion, detectorCatalogVersion, tierMapHash
 *                           what the local classifier, detector catalog and tier map must be;
 *   dlpProfileHash          sha256 of the tenant's DLP profile at issue time;
 *   customPolicyFamilies    the tool families whose online outcome depends on custom (non-starter) policy;
 *   freezeWindows           the scheduled freeze windows that overlap the bundle's lifetime;
 *   killSwitch              a kill switch covered the agent at issue time;
 *   mode                    `bounded` (the default) or `fail-closed` (deny everything offline);
 *   stale                   what an expired bundle allows: `reads` (the default) or `deny-all`;
 *   offlineSafe             the write operations the tenant marked offline-safe;
 *   agentDefinitions        (claims v2 only) the tenant's agent-definition writes setting at issue
 *                           time: `allow`, `require-approval` or `block`.
 * `stale` and `offlineSafe` are not in the plan's claim list; they carry the
 * two tenant settings the hook needs to apply the rules, so they are signed like everything else.
 *
 * Claims v2. The claims'
 * `v` is 2 and `agentDefinitions` follows `offlineSafe` in the canonical form;
 * the token's prefix stays `syb1`. The server mints v2 only, with no
 * negotiation. This module verifies v1 and v2: a v1 bundle (from a server
 * before this feature) names no setting, and `offlineBundleAgentDefinitions` reads it
 * as `block`, which is only ever a label (offline mode denies every agent
 * definition change whatever the claim says, `packages/cli/src/hook/offline.ts`).
 * A verifier from before this feature refuses a v2 bundle as `malformed` (its claims
 * check needs `v` to be 1, and its canonical form would drop the new claim),
 * so an old hook keeps the bundle it holds and, once that expires, allows
 * informational reads only; its classifier still labels an agent definition
 * write `agent.config-tamper` at critical, which it denies offline as before.
 * The setting list is kept here as a literal (`OFFLINE_AGENT_DEFINITION_WRITES`;
 * this package has no dependencies), tested equal to
 * `AGENT_DEFINITION_WRITE_SETTINGS` in `@governagents/policy/commands`.
 */
import * as crypto from 'node:crypto';
import { keyFingerprint, publicKeyObject } from './index';

export const OFFLINE_BUNDLE_VERSION = 'syb1';
export const OFFLINE_MODES = ['bounded', 'fail-closed'] as const;
export type OfflineMode = (typeof OFFLINE_MODES)[number];
export const OFFLINE_STALE_RULES = ['reads', 'deny-all'] as const;
export type OfflineStaleRule = (typeof OFFLINE_STALE_RULES)[number];
/** The claims versions this module verifies: 1, and 2 with `agentDefinitions`. */
export const OFFLINE_BUNDLE_CLAIMS_VERSIONS = [1, 2] as const;
export type OfflineBundleClaimsVersion = (typeof OFFLINE_BUNDLE_CLAIMS_VERSIONS)[number];
/** The claims version the server mints (always 2). */
export const OFFLINE_BUNDLE_CLAIMS_VERSION: OfflineBundleClaimsVersion = 2;
/**
 * The agent-definition writes settings, as a literal: this package has no dependencies. The same
 * list, in the same order, as `AGENT_DEFINITION_WRITE_SETTINGS` in `@governagents/policy/commands` (tested equal).
 */
export const OFFLINE_AGENT_DEFINITION_WRITES = ['allow', 'require-approval', 'block'] as const;
export type OfflineAgentDefinitionWrites = (typeof OFFLINE_AGENT_DEFINITION_WRITES)[number];
/** What a v1 bundle's missing `agentDefinitions` claim reads as (a label only: offline mode denies every agent definition change). */
export const OFFLINE_AGENT_DEFINITIONS_IN_V1: OfflineAgentDefinitionWrites = 'block';

export const OFFLINE_BUNDLE_MIN_EXPIRY_HOURS = 1;
export const OFFLINE_BUNDLE_MAX_EXPIRY_HOURS = 24;
export const OFFLINE_BUNDLE_DEFAULT_EXPIRY_HOURS = 8;
/** A bundle issued this far in the future (clock skew) is still accepted; beyond it, `not-yet-valid`. */
export const OFFLINE_BUNDLE_MAX_SKEW_MS = 5 * 60_000;
/**
 * A token longer than this is refused unparsed, as `too-large`. A caller may pass its own limit
 * (`maxBytes`); the server never mints an offline bundle near it (at most 50 freeze windows and the fixed lists).
 */
export const MAX_OFFLINE_BUNDLE_BYTES = 64 * 1024;

/**
 * The size limit a caller named (`maxBytes`), or `fallback` when it named none or a value that is not a positive whole
 * number. The limit is the caller's setting with a generous default, checked before any parsing.
 */
export function bundleSizeLimit(maxBytes: number | undefined, fallback: number): number {
  return typeof maxBytes === 'number' && Number.isSafeInteger(maxBytes) && maxBytes > 0 ? maxBytes : fallback;
}
/** Signing-key ids: short, printable, no `:` (the config separator) and no `.` (the token separator). */
const KID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const HOUR_MS = 3_600_000;

export interface OfflineFreezeWindow {
  id: string;
  /** Unix ms. */
  startsAt: number;
  endsAt: number;
}

export interface OfflineBundleClaims {
  /** 1, or 2 with `agentDefinitions`. */
  v: OfflineBundleClaimsVersion;
  kid: string;
  tenant: string;
  tenantSlug: string;
  agent: string;
  agentKey: string;
  seq: number;
  iat: number;
  exp: number;
  classifierVersion: string;
  detectorCatalogVersion: string;
  tierMapHash: string;
  dlpProfileHash: string;
  customPolicyFamilies: string[];
  freezeWindows: OfflineFreezeWindow[];
  killSwitch: boolean;
  mode: OfflineMode;
  stale: OfflineStaleRule;
  offlineSafe: string[];
  /**
   * Claims v2 only, and required there: the tenant's agent-definition writes setting at issue time. Absent
   * in a v1 bundle (`offlineBundleAgentDefinitions` reads that as `block`). The hook uses it for the wording of its
   * offline reasons and to refetch a local profile that names another setting; it never allows anything with it.
   */
  agentDefinitions?: OfflineAgentDefinitionWrites;
}

/** A public key the hook verifies bundles with. */
export interface OfflineBundleKey {
  kid: string;
  /** The raw 32-byte Ed25519 public key, base64url (the JWK `x`), or an SPKI PEM. */
  publicKey: string;
}

const b64url = (b: Buffer | Uint8Array) => Buffer.from(b).toString('base64url');
const fromB64url = (s: string) => Buffer.from(s, 'base64url');
const sortedUnique = (xs: readonly string[]) => [...new Set(xs)].sort();
const isObject = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const isStr = (v: unknown): v is string => typeof v === 'string';
const isStrList = (v: unknown): v is string[] => Array.isArray(v) && v.every(isStr);
const isMs = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
const isAgentDefinitionWrites = (v: unknown): v is OfflineAgentDefinitionWrites => typeof v === 'string' && (OFFLINE_AGENT_DEFINITION_WRITES as readonly string[]).includes(v);

function sortWindows(ws: readonly OfflineFreezeWindow[]): OfflineFreezeWindow[] {
  return [...ws]
    .map((w) => ({ id: w.id, startsAt: w.startsAt, endsAt: w.endsAt }))
    .sort((a, b) => a.startsAt - b.startsAt || a.endsAt - b.endsAt || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

/**
 * The claims as canonical JSON: fixed key order, sets sorted and de-duplicated, windows sorted. A v1 bundle's form is
 * exactly the form before this feature; a v2 bundle's adds `agentDefinitions` after `offlineSafe`.
 */
export function canonicalOfflineClaims(c: OfflineBundleClaims): string {
  const ordered = {
    v: c.v, kid: c.kid, tenant: c.tenant, tenantSlug: c.tenantSlug, agent: c.agent, agentKey: c.agentKey,
    seq: c.seq, iat: c.iat, exp: c.exp,
    classifierVersion: c.classifierVersion, detectorCatalogVersion: c.detectorCatalogVersion, tierMapHash: c.tierMapHash, dlpProfileHash: c.dlpProfileHash,
    customPolicyFamilies: sortedUnique(c.customPolicyFamilies),
    freezeWindows: sortWindows(c.freezeWindows),
    killSwitch: c.killSwitch, mode: c.mode, stale: c.stale,
    offlineSafe: sortedUnique(c.offlineSafe),
    ...(c.v === 2 ? { agentDefinitions: c.agentDefinitions } : {}),
  };
  return JSON.stringify(ordered);
}

/** The bundle's agent-definition writes setting: a v2 bundle's claim, `block` for a v1 bundle (a label only). */
export function offlineBundleAgentDefinitions(c: Pick<OfflineBundleClaims, 'v' | 'agentDefinitions'>): OfflineAgentDefinitionWrites {
  return c.v === 2 && isAgentDefinitionWrites(c.agentDefinitions) ? c.agentDefinitions : OFFLINE_AGENT_DEFINITIONS_IN_V1;
}

/** The claims normalised to their canonical values (sorted sets), as `canonicalOfflineClaims` writes them. */
export function normalizeOfflineClaims(c: OfflineBundleClaims): OfflineBundleClaims {
  return JSON.parse(canonicalOfflineClaims(c)) as OfflineBundleClaims;
}

/** Why the claims cannot be signed, or null. */
export function offlineClaimsProblem(c: OfflineBundleClaims): string | null {
  if (!(OFFLINE_BUNDLE_CLAIMS_VERSIONS as readonly unknown[]).includes(c.v)) return `v must be ${OFFLINE_BUNDLE_CLAIMS_VERSIONS.join(' or ')}`;
  // V2 needs the setting; v1 never carries it (its canonical form has no place for it, so it would not be signed).
  if (c.v === 2 && !isAgentDefinitionWrites(c.agentDefinitions)) return `agentDefinitions must be ${OFFLINE_AGENT_DEFINITION_WRITES.join(', ')} in a v2 bundle`;
  if (c.v === 1 && 'agentDefinitions' in c && c.agentDefinitions !== undefined) return 'agentDefinitions is a v2 claim';
  if (!KID_RE.test(c.kid)) return 'kid must be 1 to 64 letters, digits, _ or -';
  for (const k of ['tenant', 'tenantSlug', 'agent', 'agentKey'] as const) if (!isStr(c[k]) || c[k] === '') return `${k} is required`;
  if (!Number.isSafeInteger(c.seq) || c.seq < 1) return 'seq must be a positive integer';
  if (!isMs(c.iat) || !isMs(c.exp)) return 'iat and exp must be Unix milliseconds';
  const lifetime = c.exp - c.iat;
  if (lifetime < OFFLINE_BUNDLE_MIN_EXPIRY_HOURS * HOUR_MS || lifetime > OFFLINE_BUNDLE_MAX_EXPIRY_HOURS * HOUR_MS) return `exp must be ${OFFLINE_BUNDLE_MIN_EXPIRY_HOURS} to ${OFFLINE_BUNDLE_MAX_EXPIRY_HOURS} hours after iat`;
  for (const k of ['classifierVersion', 'detectorCatalogVersion', 'tierMapHash', 'dlpProfileHash'] as const) if (!isStr(c[k])) return `${k} must be a string`;
  if (!isStrList(c.customPolicyFamilies) || !isStrList(c.offlineSafe)) return 'customPolicyFamilies and offlineSafe must be lists of strings';
  if (!Array.isArray(c.freezeWindows) || !c.freezeWindows.every((w) => isObject(w) && isStr(w.id) && isMs(w.startsAt) && isMs(w.endsAt) && w.endsAt > w.startsAt)) return 'freezeWindows must be { id, startsAt, endsAt } with endsAt after startsAt';
  if (typeof c.killSwitch !== 'boolean') return 'killSwitch must be a boolean';
  if (!(OFFLINE_MODES as readonly string[]).includes(c.mode)) return `mode must be ${OFFLINE_MODES.join(' or ')}`;
  if (!(OFFLINE_STALE_RULES as readonly string[]).includes(c.stale)) return `stale must be ${OFFLINE_STALE_RULES.join(' or ')}`;
  return null;
}

/** Sign the claims with the server's bundle-signing key (PKCS#8 Ed25519 PEM). Throws on invalid claims or key. */
export function mintOfflineBundle(privateKeyPem: string, claims: OfflineBundleClaims): { token: string; claims: OfflineBundleClaims } {
  const problem = offlineClaimsProblem(claims);
  if (problem) throw new Error(`offline bundle claims: ${problem}`);
  const key = crypto.createPrivateKey({ key: privateKeyPem, format: 'pem' });
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('the bundle-signing key must be an Ed25519 key');
  const canonical = canonicalOfflineClaims(claims);
  const payload = b64url(Buffer.from(canonical, 'utf8'));
  const sig = crypto.sign(null, Buffer.from(`${OFFLINE_BUNDLE_VERSION}.${payload}`, 'ascii'), key);
  return { token: `${OFFLINE_BUNDLE_VERSION}.${payload}.${b64url(sig)}`, claims: JSON.parse(canonical) as OfflineBundleClaims };
}

/** The claims of a well-formed token, unverified (never trust them without `verifyOfflineBundle`), or null. */
export function parseOfflineBundle(token: string, maxBytes?: number): OfflineBundleClaims | null {
  if (typeof token !== 'string' || token.length > bundleSizeLimit(maxBytes, MAX_OFFLINE_BUNDLE_BYTES)) return null;
  const parts = token.trim().split('.');
  if (parts.length !== 3 || parts[0] !== OFFLINE_BUNDLE_VERSION || !parts[1] || !parts[2]) return null;
  let raw: unknown;
  try { raw = JSON.parse(fromB64url(parts[1]).toString('utf8')); } catch { return null; }
  if (!isObject(raw)) return null;
  const c = raw as unknown as OfflineBundleClaims;
  return offlineClaimsProblem(c) === null ? c : null;
}

export type OfflineBundleRejection =
  /** Longer than the size limit: refused before it is split, decoded or parsed. */
  | 'too-large'
  | 'malformed'
  | 'unknown-key'
  | 'signature'
  | 'wrong-tenant'
  | 'wrong-agent'
  | 'wrong-agent-key'
  | 'rolled-back'
  | 'not-yet-valid'
  | 'expired';

export type VerifyOfflineBundleResult =
  | { ok: true; claims: OfflineBundleClaims }
  /**
   * `claims` is set only when the signature verified (`wrong-*`,
   * `rolled-back`, `not-yet-valid`, `expired`): an expired bundle's signed
   * `stale` rule still applies ("Stale or missing bundle").
   */
  | { ok: false; reason: OfflineBundleRejection; claims?: OfflineBundleClaims };

export interface VerifyOfflineBundleOptions {
  /** Unix ms; default `Date.now()`. */
  now?: number;
  /** A bundle with a lower sequence is `rolled-back` (the hook passes the one it holds). */
  minSeq?: number;
  /** When set, the bundle must name this tenant slug, agent id (case-insensitive) and agent-key fingerprint. */
  tenantSlug?: string;
  agentId?: string;
  agentKey?: string;
  /** The size limit, in characters of the token (ASCII); default `MAX_OFFLINE_BUNDLE_BYTES`. */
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
 * Verify a bundle: the size (before anything is parsed), the format, the
 * signature with a key of the bundle's kid, the canonical form, the tenant,
 * agent and agent key it was issued to, the sequence against `minSeq`, and the
 * time window. Never throws.
 */
export function verifyOfflineBundle(token: string, publicKeys: readonly OfflineBundleKey[], opts: VerifyOfflineBundleOptions = {}): VerifyOfflineBundleResult {
  const limit = bundleSizeLimit(opts.maxBytes, MAX_OFFLINE_BUNDLE_BYTES);
  if (typeof token === 'string' && token.length > limit) return { ok: false, reason: 'too-large' };
  const claims = parseOfflineBundle(token, limit);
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
  // The signature covers the canonical form: a payload in any other form is refused.
  if (b64url(Buffer.from(canonicalOfflineClaims(claims), 'utf8')) !== parts[1]) return { ok: false, reason: 'signature' };
  if (opts.tenantSlug !== undefined && claims.tenantSlug !== opts.tenantSlug) return { ok: false, reason: 'wrong-tenant', claims };
  if (opts.agentId !== undefined && claims.agent.toLowerCase() !== opts.agentId.toLowerCase()) return { ok: false, reason: 'wrong-agent', claims };
  if (opts.agentKey !== undefined && claims.agentKey !== opts.agentKey) return { ok: false, reason: 'wrong-agent-key', claims };
  if (opts.minSeq !== undefined && claims.seq < opts.minSeq) return { ok: false, reason: 'rolled-back', claims };
  const now = opts.now ?? Date.now();
  if (claims.iat > now + OFFLINE_BUNDLE_MAX_SKEW_MS) return { ok: false, reason: 'not-yet-valid', claims };
  if (now >= claims.exp) return { ok: false, reason: 'expired', claims };
  return { ok: true, claims };
}

/** The public half of a bundle-signing key, as the hook's config lists it. */
export function offlineBundlePublicKey(privateKeyPem: string, kid: string): OfflineBundleKey {
  if (!KID_RE.test(kid)) throw new Error('kid must be 1 to 64 letters, digits, _ or -');
  const pub = crypto.createPublicKey(crypto.createPrivateKey({ key: privateKeyPem, format: 'pem' }));
  if (pub.asymmetricKeyType !== 'ed25519') throw new Error('the bundle-signing key must be an Ed25519 key');
  const x = (pub.export({ format: 'jwk' }) as { x?: string }).x;
  if (!x) throw new Error('ed25519 public key export failed');
  return { kid, publicKey: x };
}

/** `<kid>:<base64url raw key>`: one entry of the hook config's `bundlePublicKeys`. */
export function formatOfflineBundleKey(key: OfflineBundleKey): string {
  return `${key.kid}:${key.publicKey}`;
}

/** Parse one `bundlePublicKeys` entry; null when it is not `<kid>:<32-byte base64url key>`. */
export function parseOfflineBundleKey(entry: string): OfflineBundleKey | null {
  if (typeof entry !== 'string') return null;
  const at = entry.indexOf(':');
  if (at <= 0) return null;
  const kid = entry.slice(0, at).trim();
  const publicKey = entry.slice(at + 1).trim();
  if (!KID_RE.test(kid) || !/^[A-Za-z0-9_-]{43}$/.test(publicKey) || fromB64url(publicKey).length !== 32) return null;
  return keyObject(publicKey) ? { kid, publicKey } : null;
}

/** The fingerprint a bundle's `agentKey` claim carries for an agent private key (PKCS#8 PEM), or null. */
export function agentKeyFingerprintFromPrivateKey(privateKeyPem: string): string | null {
  try {
    const pub = crypto.createPublicKey(crypto.createPrivateKey({ key: privateKeyPem, format: 'pem' }));
    const x = (pub.export({ format: 'jwk' }) as { x?: string }).x;
    return x ? keyFingerprint(x) : null;
  } catch {
    return null;
  }
}
