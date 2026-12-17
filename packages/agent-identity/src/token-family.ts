/**
 * Govern Agents' own token family ("Govern Agents' own
 * credentials get one checksummed family").
 *
 * Every Govern Agents credential minted from this release on has the form
 *
 *     swy<kind>_<body><checksum>
 *
 *   - `swy`, one lowercase letter naming the kind (`SWY_TOKEN_KINDS`), then `_`;
 *   - the body. A random kind's body is 32 base62 characters (about 190 bits) from the
 *     platform CSPRNG. A signed kind's body (delegation, license) is the signed part the old
 *     `syd1.` / `syl1.` token carried after its version tag, `<base64url(claims)>.<base64url(sig)>`;
 *     the signature is unchanged and still covers `syd1.<claims>` / `syl1.<claims>`, so the
 *     family is only the envelope. A routed proxy body's first 64 lowercase hex characters
 *     are the public tenant and lease UUIDs without hyphens, followed by 32 random base62
 *     characters. Those routing ids confer no authority; verify the full credential hash;
 *   - the checksum: CRC-32 (IEEE 802.3, the polynomial zlib uses) of the body's UTF-8 bytes,
 *     written as 6 base62 characters, most significant first, zero-padded.
 *
 * The checksum is not a security property: anyone can compute it. It lets a secret scanner
 * (the `secret.swayantra-token` detector in `@governagents/policy`, and GitHub's secret-scanning
 * partner programme later) tell a real token from a placeholder or a typo without a lookup, so
 * a Govern Agents token is detected at high confidence and a value whose checksum fails is a
 * placeholder ("fails a length or checksum test"). Verifiers use it too, to refuse a
 * mistyped token before the hash lookup.
 *
 * The CLI token (`swyc_`, `packages/tenant/src/cli-identity.ts`) was built in this
 * exact shape before this module landed; `mintCliTokenValue` now calls `mintSwyToken('cli')`, and
 * the CLI-login revoke link is an `approval-link` token.
 *
 * Legacy forms (`LEGACY_TOKEN_FORMS`). `swyt_` (REST API), `swy_` (MCP gateway and SCIM),
 * `syet_` (enrollment) and `syal_` (approval links) are accepted and detected for one release; `ONE_RELEASE_LEGACY_WINDOW_OPEN` closes them in the release after. `syd1.`
 * (delegation) and `syl1.` (offline license) tokens are accepted until each token's own expiry,
 * with no one-release sunset: a dedicated or air-gapped installation
 * refuses to boot without a valid license.
 *
 * No runtime dependencies and no Node built-ins, so the hook and the 8.3 browser build
 * can import it (`@governagents/agent-identity/token-family`). `@governagents/policy` and
 * `@governagents/license` carry their own copy of the checksum (both are dependency-free open
 * packages); `apps/app/test/token-family-conformance.test.ts` proves the copies agree.
 */

export const SWY_TOKEN_KIND_NAMES = ['api', 'gateway', 'cli', 'fleet', 'enrollment', 'approval-link', 'delegation', 'license', 'mcp-oauth-access', 'mcp-oauth-refresh', 'lease', 'proxy', 'model-key', 'approver-pairing', 'approver-device'] as const;
export type SwyTokenKind = (typeof SWY_TOKEN_KIND_NAMES)[number];

/** `routed`: public tenant/lease ids followed by random secret material; authentication still requires a hash lookup. */
export type SwyTokenBodyForm = 'random' | 'signed' | 'routed';

export interface SwyTokenKindSpec {
  readonly kind: SwyTokenKind;
  /** The letter after `swy`. */
  readonly letter: string;
  /** `swy<letter>_`. */
  readonly prefix: string;
  readonly form: SwyTokenBodyForm;
  readonly what: string;
  /** Who mints it. */
  readonly mintedBy: string;
}

function kind(kind: SwyTokenKind, letter: string, form: SwyTokenBodyForm, what: string, mintedBy: string): SwyTokenKindSpec {
  return Object.freeze({ kind, letter, prefix: `swy${letter}_`, form, what, mintedBy });
}

/**
 * The kinds table. A letter, once used, is never reused for
 * another kind.
 */
export const SWY_TOKEN_KINDS: Readonly<Record<SwyTokenKind, SwyTokenKindSpec>> = Object.freeze({
  api: kind('api', 'a', 'random', 'tenant REST API token (`Authorization: Bearer`, scoped)', 'packages/tenant/src/api-tokens.ts issueApiToken (POST /api-tokens)'),
  gateway: kind('gateway', 'g', 'random', 'MCP gateway and SCIM bearer token', 'packages/mcp/src/tokens.ts issueToken (POST /mcp-tokens, the SCIM token)'),
  cli: kind('cli', 'c', 'random', 'user-bound CLI access and refresh token', 'packages/tenant/src/cli-identity.ts'),
  fleet: kind('fleet', 'f', 'random', 'fleet enrollment token', 'phase-5 5.5 issueFleetToken'),
  enrollment: kind('enrollment', 'e', 'random', 'one-time agent enrollment token', '@governagents/agent-identity generateEnrollmentToken'),
  'approval-link': kind('approval-link', 'v', 'random', 'emailed link credential: the approval (vote) link in /t/{slug}/approve/{token} and the CLI-login revoke link in /t/{slug}/cli-revoke/{token}', 'packages/tenant/src/approval-links.ts issueApprovalLink, packages/tenant/src/cli-identity.ts issueRevokeLink'),
  delegation: kind('delegation', 'd', 'signed', 'delegation token (x-swayantra-delegation)', '@governagents/agent-identity createDelegationToken, the Python SDK create_delegation_token'),
  license: kind('license', 'o', 'signed', 'offline license (SWAYANTRA_LICENSE)', '@governagents/license mintLicense'),
  'mcp-oauth-access': kind('mcp-oauth-access', 'm', 'random', 'MCP sign-in OAuth access token (60 minutes, bound to the user, the client and the gateway URL)', 'packages/tenant/src/mcp-oauth.ts exchangeCode / refreshTokens'),
  'mcp-oauth-refresh': kind('mcp-oauth-refresh', 'r', 'random', 'MCP sign-in OAuth refresh token (rotating; a reused one revokes its family)', 'packages/tenant/src/mcp-oauth.ts exchangeCode / refreshTokens'),
  lease: kind('lease', 'l', 'random', 'one-time credential lease nonce', 'packages/tenant/src/credential-leases.ts mintLeaseNonce'),
  proxy: kind('proxy', 'p', 'routed', 'lease-bound proxy credential with public tenant/lease routing ids', '@governagents/agent-identity mintProxyCredential'),
  'model-key': kind('model-key', 'k', 'random', 'short-lived LLM gateway model key (`x-api-key` or `Authorization: Bearer` on /t/{slug}/llm)', 'packages/tenant/src/llm-gateway.ts issueModelKey'),
  'approver-pairing': kind('approver-pairing', 'q', 'random', 'one-time approver app pairing code (QR or link, ten minutes)', 'packages/tenant/src/approver-devices.ts startApproverPairing'),
  'approver-device': kind('approver-device', 'h', 'random', 'approver app device token (`Authorization: Bearer`, one phone, revocable)', 'packages/tenant/src/approver-devices.ts completeApproverPairing'),
});

/**
 * Letters no kind may take. `t`: a family token must never share the legacy `swyt_` prefix,
 * which routes to the legacy API-token path for one more release.
 */
export const RESERVED_SWY_KIND_LETTERS: Readonly<Record<string, string>> = Object.freeze({
  t: 'legacy REST API token prefix swyt_ (accepted for one release)',
});

/** How long a legacy form is accepted. */
export type LegacySunset = 'one-release' | 'token-expiry';

export interface LegacyTokenForm {
  readonly prefix: string;
  readonly kind: SwyTokenKind;
  readonly sunset: LegacySunset;
}

/** The forms minted before the family. Each is still detected at high confidence. */
export const LEGACY_TOKEN_FORMS: readonly LegacyTokenForm[] = Object.freeze([
  Object.freeze({ prefix: 'swyt_', kind: 'api', sunset: 'one-release' }),
  Object.freeze({ prefix: 'swy_', kind: 'gateway', sunset: 'one-release' }),
  Object.freeze({ prefix: 'syet_', kind: 'enrollment', sunset: 'one-release' }),
  Object.freeze({ prefix: 'syal_', kind: 'approval-link', sunset: 'one-release' }),
  Object.freeze({ prefix: 'syd1.', kind: 'delegation', sunset: 'token-expiry' }),
  Object.freeze({ prefix: 'syl1.', kind: 'license', sunset: 'token-expiry' }),
] as const);

/**
 * True while the one-release window for `swyt_`, `swy_`, `syet_` and `syal_` is open. The
 * release after the one that introduced the family sets it to false; nothing else
 * changes, and `syd1.` / `syl1.` stay accepted until their own expiry.
 */
export const ONE_RELEASE_LEGACY_WINDOW_OPEN = true;

/** Random bodies: 32 base62 characters. */
export const SWY_RANDOM_BODY_LENGTH = 32;
export const SWY_CHECKSUM_LENGTH = 6;
/** Longest token `parseSwyToken` looks at (a license with many tenants and features stays well under it). */
export const SWY_TOKEN_MAX_LENGTH = 16_384;

const BASE62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
const BODY_RE = /^[0-9A-Za-z._-]+$/;
const RANDOM_BODY_RE = /^[0-9A-Za-z]+$/;
const SIGNED_BODY_RE = /^[0-9A-Za-z_-]+\.[0-9A-Za-z_-]+$/;
const ROUTED_BODY_RE = /^[0-9a-f]{64}[0-9A-Za-z]{32}$/;
const UUID_RE = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const FAMILY_RE = /^swy([a-z])_([0-9A-Za-z._-]+)$/;

let CRC_TABLE: Uint32Array | null = null;

/** CRC-32 (IEEE 802.3, reflected, polynomial 0xEDB88320) of a string's UTF-8 bytes. `crc32('123456789')` is `0xCBF43926`. */
export function crc32(text: string): number {
  if (!CRC_TABLE) {
    CRC_TABLE = new Uint32Array(256);
    for (let i = 0; i < 256; i++) {
      let c = i;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      CRC_TABLE[i] = c >>> 0;
    }
  }
  let crc = 0xffffffff;
  for (const byte of new TextEncoder().encode(text)) crc = CRC_TABLE[(crc ^ byte) & 0xff]! ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

/** The family checksum of a body: its CRC-32 in 6 base62 characters. */
export function swyChecksum(body: string): string {
  let v = crc32(body);
  let out = '';
  for (let i = 0; i < SWY_CHECKSUM_LENGTH; i++) {
    out = BASE62[v % 62] + out;
    v = Math.floor(v / 62);
  }
  return out;
}

export function swyTokenPrefix(k: SwyTokenKind): string {
  return SWY_TOKEN_KINDS[k].prefix;
}

/** The kind a letter names, or null for a letter no kind uses (yet). */
export function swyKindForLetter(letter: string): SwyTokenKind | null {
  for (const spec of Object.values(SWY_TOKEN_KINDS)) if (spec.letter === letter) return spec.kind;
  return null;
}

/** Random bytes source: `n` bytes from a CSPRNG. Tests pass a deterministic one. */
export type RandomBytes = (n: number) => Uint8Array;

const defaultRandom: RandomBytes = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));

function base62Random(length: number, random: RandomBytes): string {
  let out = '';
  while (out.length < length) {
    for (const b of random(length * 2)) {
      if (b >= 248) continue; // 248 = 4 * 62: no modulo bias
      out += BASE62[b % 62];
      if (out.length === length) break;
    }
  }
  return out;
}

/** `swy<kind>_<body><checksum>` for a body you already have (signed or routed kinds use their own minter). */
export function wrapSwyToken(k: SwyTokenKind, body: string): string {
  const spec = SWY_TOKEN_KINDS[k];
  if (!spec) throw new Error(`unknown token kind ${String(k)}`);
  if (!bodyFits(spec.form, body)) throw new Error(`invalid ${spec.form} body for ${k} token`);
  return `${spec.prefix}${body}${swyChecksum(body)}`;
}

/** A new random token of a random kind. Signed kinds (delegation, license) are minted by their own modules with `wrapSwyToken`. */
export function mintSwyToken(k: SwyTokenKind, random: RandomBytes = defaultRandom): string {
  const spec = SWY_TOKEN_KINDS[k];
  if (!spec) throw new Error(`unknown token kind ${String(k)}`);
  if (spec.form === 'routed') throw new Error(`${k} tokens require tenant/lease routing ids; use mintProxyCredential`);
  if (spec.form !== 'random') throw new Error(`${k} tokens are signed; wrap the signed body with wrapSwyToken`);
  return wrapSwyToken(k, base62Random(SWY_RANDOM_BODY_LENGTH, random));
}

/** Public routing prefix (two compact UUIDs), 190 random bits, and the family checksum. Store only its hash. */
export function mintProxyCredential(tenantId: string, leaseId: string, random: RandomBytes = defaultRandom): string {
  if (!UUID_RE.test(tenantId) || !UUID_RE.test(leaseId)) throw new Error('proxy credentials require tenant and lease UUIDs');
  const route = tenantId.replaceAll('-', '').toLowerCase() + leaseId.replaceAll('-', '').toLowerCase();
  return wrapSwyToken('proxy', route + base62Random(SWY_RANDOM_BODY_LENGTH, random));
}

/** Unauthenticated routing hint only. The proxy must verify the complete credential hash inside withTenant. */
export function proxyCredentialRoute(token: string): { tenantId: string; leaseId: string } | null {
  if (!isSwyToken(token, 'proxy')) return null;
  const body = parseSwyToken(token)!.body;
  const uuid = (s: string) => `${s.slice(0, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}-${s.slice(16, 20)}-${s.slice(20)}`;
  return { tenantId: uuid(body.slice(0, 32)), leaseId: uuid(body.slice(32, 64)) };
}

/**
 * The AWS access key id that stands for a proxied lease's proxy credential (its secret access key).
 * Public routing only, like `proxyCredentialRoute`: `SWYP` + the tenant and lease ids as 64 uppercase hex characters.
 * IAM's AccessKeyId is `[\w]+`, 16–128 characters.
 */
export function proxyAwsAccessKeyId(token: string): string | null {
  const route = proxyCredentialRoute(token);
  return route ? `SWYP${(route.tenantId + route.leaseId).replaceAll('-', '').toUpperCase()}` : null;
}

export function proxyAwsKeyRoute(accessKeyId: string): { tenantId: string; leaseId: string } | null {
  const match = /^SWYP([0-9A-F]{32})([0-9A-F]{32})$/.exec(accessKeyId);
  if (!match) return null;
  const uuid = (s: string) => `${s.slice(0, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}-${s.slice(16, 20)}-${s.slice(20)}`.toLowerCase();
  return { tenantId: uuid(match[1]!), leaseId: uuid(match[2]!) };
}

export interface ParsedSwyToken {
  /** Null for a letter no kind uses yet: still a Govern Agents token (the checksum held), just not one this build mints. */
  kind: SwyTokenKind | null;
  letter: string;
  prefix: string;
  body: string;
  checksum: string;
}

/** The parts of a family token whose checksum holds; null for anything else (a legacy form, a placeholder, a typo). */
export function parseSwyToken(text: string): ParsedSwyToken | null {
  if (typeof text !== 'string' || text.length > SWY_TOKEN_MAX_LENGTH) return null;
  const m = FAMILY_RE.exec(text);
  if (!m) return null;
  const letter = m[1]!;
  const rest = m[2]!;
  if (rest.length <= SWY_CHECKSUM_LENGTH) return null;
  const body = rest.slice(0, -SWY_CHECKSUM_LENGTH);
  const checksum = rest.slice(-SWY_CHECKSUM_LENGTH);
  if (!BODY_RE.test(body) || swyChecksum(body) !== checksum) return null;
  return { kind: swyKindForLetter(letter), letter, prefix: `swy${letter}_`, body, checksum };
}

function bodyFits(form: SwyTokenBodyForm, body: string): boolean {
  if (form === 'random') return RANDOM_BODY_RE.test(body);
  if (form === 'routed') return ROUTED_BODY_RE.test(body);
  return SIGNED_BODY_RE.test(body);
}

/** A family token of this kind: its checksum and kind-specific body shape hold. Not authentication. */
export function isSwyToken(text: string, k: SwyTokenKind): boolean {
  const p = parseSwyToken(text);
  if (!p || p.kind !== k) return false;
  const spec = SWY_TOKEN_KINDS[k];
  if (spec.form === 'random') return p.body.length === SWY_RANDOM_BODY_LENGTH && RANDOM_BODY_RE.test(p.body);
  return bodyFits(spec.form, p.body);
}

/** A signed kind's body (`<claims>.<signature>`), or null when the text is not a valid family token of that kind. */
export function unwrapSwyToken(text: string, k: SwyTokenKind): string | null {
  return isSwyToken(text, k) ? parseSwyToken(text)!.body : null;
}

/** The legacy form a value starts with, or null. */
export function legacyTokenForm(text: string): LegacyTokenForm | null {
  if (typeof text !== 'string') return null;
  for (const f of LEGACY_TOKEN_FORMS) if (text.startsWith(f.prefix)) return f;
  return null;
}

export interface TokenFormOptions {
  /** Defaults to `ONE_RELEASE_LEGACY_WINDOW_OPEN`; tests pass false to see the release after. */
  oneReleaseLegacyWindowOpen?: boolean;
}

/** True when a legacy form is still accepted: until its own expiry, or while the one-release window is open. */
export function legacyFormAccepted(form: LegacyTokenForm, opts: TokenFormOptions = {}): boolean {
  return form.sunset === 'token-expiry' || (opts.oneReleaseLegacyWindowOpen ?? ONE_RELEASE_LEGACY_WINDOW_OPEN);
}

/**
 * Which accepted form of `kind` a presented credential has: `family` (a checksummed
 * `swy<kind>_` token of the kind's shape), `legacy` (the kind's old prefix, while it is
 * accepted), or null, which the caller treats as an invalid credential before any lookup.
 * A legacy value is matched by prefix only, as the old verifiers did; its hash lookup or
 * signature check decides the rest.
 */
export function acceptedTokenForm(k: SwyTokenKind, text: string, opts: TokenFormOptions = {}): 'family' | 'legacy' | null {
  if (typeof text !== 'string' || text.length === 0) return null;
  if (isSwyToken(text, k)) return 'family';
  const legacy = legacyTokenForm(text);
  if (legacy && legacy.kind === k && legacyFormAccepted(legacy, opts)) return 'legacy';
  return null;
}

/** True when the value carries `kind`'s family prefix or one of its accepted legacy prefixes (no checksum check): where a bearer is routed. */
export function hasTokenPrefix(k: SwyTokenKind, text: string, opts: TokenFormOptions = {}): boolean {
  if (typeof text !== 'string') return false;
  if (text.startsWith(SWY_TOKEN_KINDS[k].prefix)) return true;
  const legacy = legacyTokenForm(text);
  return !!legacy && legacy.kind === k && legacyFormAccepted(legacy, opts);
}

/** Display prefix: 5 kind characters and 8 body characters (public routing metadata for a proxy credential). */
export const SWY_DISPLAY_PREFIX_LENGTH = 13;

export function swyTokenDisplayPrefix(token: string): string {
  return token.slice(0, SWY_DISPLAY_PREFIX_LENGTH);
}
