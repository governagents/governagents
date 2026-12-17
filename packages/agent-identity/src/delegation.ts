/**
 * Delegation tokens: how one agent lets another act on its behalf.
 *
 * A token is `swyd_<base64url(claims)>.<base64url(ed25519 signature)><checksum>`, signed by the
 * issuer (the delegating agent) with its own enrolled key over
 * `syd1.<base64url(claims)>`, the same message as before the family. Tokens in
 * the earlier form `syd1.<claims>.<signature>` are accepted until their own
 * expiry, with no one-release sunset. Claims:
 *
 *   { v: 1, iss: <parent agent id>, sub: <child agent id>, iat, exp, jti,
 *     scope?: { tools?: string[], hosts?: string[], actions?: string[] }, purpose? }
 *
 * A request carries the chain in `x-swayantra-delegation`, root first:
 * `tok(root→A),tok(A→B)`; the last subject must be the agent that signed the
 * request. The control plane verifies every hop against the issuer's active
 * keys, intersects the scopes, and records the chain — the `act` claim of
 * RFC 8693, made concrete for agents. Budgets and kill switches on the root
 * cover everything acting under its delegation.
 */
import * as crypto from 'node:crypto';
import { privateKeyObject, publicKeyObject, sha256Hex } from './index';
import { acceptedTokenForm, unwrapSwyToken, wrapSwyToken } from './token-family';

/** The claims-format tag the signature covers (`syd1.<claims>`), and the prefix of the legacy token form. */
export const DELEGATION_VERSION = 'syd1';
export const HEADER_DELEGATION = 'x-swayantra-delegation';
export const MAX_DELEGATION_DEPTH = 8;
export const DEFAULT_DELEGATION_TTL_MS = 15 * 60_000;

export interface DelegationScope {
  /** Governed tool ids (`server/tool`) or tool names the subject may call. Empty or absent means "whatever the issuer may". */
  tools?: string[];
  /** Egress hosts the subject may reach. */
  hosts?: string[];
  /** Cedar actions (`tool.call`, `http.request`, `sampling.create`). */
  actions?: string[];
}

export interface DelegationClaims {
  v: 1;
  iss: string;
  sub: string;
  iat: number;
  exp: number;
  jti: string;
  scope?: DelegationScope;
  purpose?: string;
}

const b64url = (b: Buffer | string) => Buffer.from(b).toString('base64url');

function canonicalClaims(claims: DelegationClaims): string {
  // Key order is fixed so a token round-trips byte for byte across the TS and Python SDKs.
  const ordered: Record<string, unknown> = { v: claims.v, iss: claims.iss, sub: claims.sub, iat: claims.iat, exp: claims.exp, jti: claims.jti };
  if (claims.scope) {
    const scope: Record<string, unknown> = {};
    if (claims.scope.tools) scope.tools = [...claims.scope.tools];
    if (claims.scope.hosts) scope.hosts = [...claims.scope.hosts];
    if (claims.scope.actions) scope.actions = [...claims.scope.actions];
    ordered.scope = scope;
  }
  if (claims.purpose) ordered.purpose = claims.purpose;
  return JSON.stringify(ordered);
}

export interface CreateDelegationInput {
  issuerAgentId: string;
  subjectAgentId: string;
  /** The issuer's PKCS#8 PEM. */
  privateKeyPem: string;
  ttlMs?: number;
  scope?: DelegationScope;
  purpose?: string;
  nowMs?: number;
}

export function createDelegationToken(input: CreateDelegationInput): string {
  if (input.issuerAgentId === input.subjectAgentId) throw new Error('an agent cannot delegate to itself');
  const now = input.nowMs ?? Date.now();
  const claims: DelegationClaims = {
    v: 1,
    iss: input.issuerAgentId,
    sub: input.subjectAgentId,
    iat: now,
    exp: now + (input.ttlMs ?? DEFAULT_DELEGATION_TTL_MS),
    jti: crypto.randomBytes(12).toString('base64url'),
    ...(input.scope ? { scope: input.scope } : {}),
    ...(input.purpose ? { purpose: input.purpose } : {}),
  };
  const payload = b64url(canonicalClaims(claims));
  const sig = crypto.sign(null, Buffer.from(`${DELEGATION_VERSION}.${payload}`, 'utf8'), privateKeyObject(input.privateKeyPem));
  return wrapSwyToken('delegation', `${payload}.${sig.toString('base64url')}`);
}

/** `<claims>.<signature>` from either accepted form, or null. */
function signedParts(token: string): [string, string] | null {
  const t = token.trim();
  const form = acceptedTokenForm('delegation', t);
  if (form === 'family') {
    const [payload, sig] = unwrapSwyToken(t, 'delegation')!.split('.');
    return payload && sig ? [payload, sig] : null;
  }
  if (form === 'legacy') {
    const parts = t.split('.');
    if (parts.length !== 3 || parts[0] !== DELEGATION_VERSION || !parts[1] || !parts[2]) return null;
    return [parts[1], parts[2]];
  }
  return null;
}

export type ParsedDelegation = { ok: true; claims: DelegationClaims; payload: string; signature: Buffer } | { ok: false; reason: 'malformed' };

export function parseDelegationToken(token: string): ParsedDelegation {
  const parts = signedParts(token);
  if (!parts) return { ok: false, reason: 'malformed' };
  let claims: DelegationClaims;
  try {
    claims = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')) as DelegationClaims;
  } catch {
    return { ok: false, reason: 'malformed' };
  }
  const isStrArray = (v: unknown) => v === undefined || (Array.isArray(v) && v.every((x) => typeof x === 'string'));
  if (
    !claims || claims.v !== 1 || typeof claims.iss !== 'string' || typeof claims.sub !== 'string' || typeof claims.iat !== 'number' || typeof claims.exp !== 'number' || typeof claims.jti !== 'string' ||
    (claims.scope !== undefined && (typeof claims.scope !== 'object' || claims.scope === null || !isStrArray(claims.scope.tools) || !isStrArray(claims.scope.hosts) || !isStrArray(claims.scope.actions))) ||
    (claims.purpose !== undefined && typeof claims.purpose !== 'string')
  ) return { ok: false, reason: 'malformed' };
  return { ok: true, claims, payload: parts[0], signature: Buffer.from(parts[1], 'base64url') };
}

export type DelegationFailure = 'malformed' | 'bad-signature' | 'expired' | 'not-yet-valid' | 'subject-mismatch' | 'self-delegation' | 'issuer-mismatch' | 'cycle' | 'too-deep' | 'no-keys' | 'empty';

export function verifyDelegationToken(token: string, opts: { publicKeys: readonly string[]; nowMs?: number; subjectAgentId?: string; maxSkewMs?: number }): { ok: true; claims: DelegationClaims } | { ok: false; reason: DelegationFailure } {
  const parsed = parseDelegationToken(token);
  if (!parsed.ok) return parsed;
  const { claims } = parsed;
  if (claims.iss === claims.sub) return { ok: false, reason: 'self-delegation' };
  const now = opts.nowMs ?? Date.now();
  if (claims.exp <= now) return { ok: false, reason: 'expired' };
  if (claims.iat > now + (opts.maxSkewMs ?? 5 * 60_000)) return { ok: false, reason: 'not-yet-valid' };
  if (opts.subjectAgentId && claims.sub !== opts.subjectAgentId) return { ok: false, reason: 'subject-mismatch' };
  if (opts.publicKeys.length === 0) return { ok: false, reason: 'no-keys' };
  const message = Buffer.from(`${DELEGATION_VERSION}.${parsed.payload}`, 'utf8');
  for (const pk of opts.publicKeys) {
    try {
      if (crypto.verify(null, message, publicKeyObject(pk), parsed.signature)) return { ok: true, claims };
    } catch {
      // a malformed stored key never validates a token
    }
  }
  return { ok: false, reason: 'bad-signature' };
}

/** Comma-separated tokens, root first. */
export function parseDelegationHeader(header: string | null | undefined): string[] {
  if (!header) return [];
  return header.split(',').map((t) => t.trim()).filter(Boolean);
}

export function formatDelegationHeader(tokens: readonly string[]): string {
  return tokens.join(',');
}

/** Stable identity of a chain: the hash of its tokens in order. */
export function delegationChainHash(tokens: readonly string[]): string {
  return sha256Hex(tokens.join('\n'));
}

export interface DelegationHop {
  iss: string;
  sub: string;
  exp: number;
  jti: string;
  scope?: DelegationScope;
  purpose?: string;
  /** Review R2-02: the id of the issuer key that signed this hop, when the caller named its keys (stored with the chain). */
  kid?: string;
  /** Review R2-02: that key's own expiry (ms), when it has one; the chain lives no longer than it. */
  keyExpiresAt?: number;
}

export interface VerifiedDelegationChain {
  rootAgentId: string;
  leafAgentId: string;
  hops: DelegationHop[];
  depth: number;
  /** The earliest expiry along the chain. */
  expiresAt: number;
  /** Intersection of every hop's scope; a hop without a scope narrows nothing. */
  scope: DelegationScope;
  chainHash: string;
}

function intersect(a: string[] | undefined, b: string[] | undefined): string[] | undefined {
  if (!a) return b ? [...b] : undefined;
  if (!b) return [...a];
  const set = new Set(b);
  return a.filter((x) => set.has(x));
}

export function intersectScopes(scopes: ReadonlyArray<DelegationScope | undefined>): DelegationScope {
  let tools: string[] | undefined;
  let hosts: string[] | undefined;
  let actions: string[] | undefined;
  for (const s of scopes) {
    if (!s) continue;
    tools = intersect(tools, s.tools);
    hosts = intersect(hosts, s.hosts);
    actions = intersect(actions, s.actions);
  }
  const out: DelegationScope = {};
  if (tools) out.tools = tools;
  if (hosts) out.hosts = hosts;
  if (actions) out.actions = actions;
  return out;
}

/**
 * Review R2-02: an issuer key with its id and lifetime. With these, each hop records which key signed it (`kid`), a key
 * past its own expiry never signs, and the chain expires no later than the keys that signed it.
 */
export interface DelegationIssuerKey {
  id: string;
  publicKey: string;
  /** The key's expiry in ms since the epoch; null or absent for a key without one. */
  expiresAtMs?: number | null;
}

export interface VerifyChainOptions {
  /** The agent that signed the request; it must be the last subject. */
  requesterAgentId: string;
  /** The keys an agent may sign with (empty when unknown or inactive): bare public keys, or keys with id and expiry. */
  keysFor: (agentId: string) => Promise<ReadonlyArray<string | DelegationIssuerKey>> | ReadonlyArray<string | DelegationIssuerKey>;
  nowMs?: number;
  maxDepth?: number;
}

/** One hop against the issuer's keys: which key verified it (null for a bare public key), or why none did. */
function verifyHopWithKeys(token: string, keys: ReadonlyArray<string | DelegationIssuerKey>, opts: { nowMs?: number; subjectAgentId?: string }): { ok: true; claims: DelegationClaims; key: DelegationIssuerKey | null } | { ok: false; reason: DelegationFailure } {
  const now = opts.nowMs ?? Date.now();
  // A key past its own lifetime never signs, whatever its status row says (R2-02).
  const live = keys.filter((k) => typeof k === 'string' || k.expiresAtMs == null || k.expiresAtMs > now);
  if (live.length === 0) {
    // The token's own failures first (expired, subject), then no keys; with no key it can never verify.
    const v = verifyDelegationToken(token, { ...opts, publicKeys: [] });
    return v.ok ? { ok: false, reason: 'no-keys' } : v;
  }
  let failure: { ok: false; reason: DelegationFailure } | null = null;
  for (const k of live) {
    const v = verifyDelegationToken(token, { ...opts, publicKeys: [typeof k === 'string' ? k : k.publicKey] });
    if (v.ok) return { ok: true, claims: v.claims, key: typeof k === 'string' ? null : k };
    failure = v;
  }
  return failure!;
}

export async function verifyDelegationChain(tokens: readonly string[], opts: VerifyChainOptions): Promise<{ ok: true; chain: VerifiedDelegationChain } | { ok: false; reason: DelegationFailure; hop: number }> {
  if (tokens.length === 0) return { ok: false, reason: 'empty', hop: 0 };
  if (tokens.length > (opts.maxDepth ?? MAX_DELEGATION_DEPTH)) return { ok: false, reason: 'too-deep', hop: tokens.length };
  const hops: DelegationHop[] = [];
  const seen = new Set<string>();
  let expectedIssuer: string | null = null;
  for (let i = 0; i < tokens.length; i += 1) {
    const parsed = parseDelegationToken(tokens[i]!);
    if (!parsed.ok) return { ok: false, reason: 'malformed', hop: i };
    if (expectedIssuer && parsed.claims.iss !== expectedIssuer) return { ok: false, reason: 'issuer-mismatch', hop: i };
    if (i === 0) seen.add(parsed.claims.iss);
    if (seen.has(parsed.claims.sub)) return { ok: false, reason: 'cycle', hop: i };
    seen.add(parsed.claims.sub);
    const keys = await opts.keysFor(parsed.claims.iss);
    const v = verifyHopWithKeys(tokens[i]!, keys, { nowMs: opts.nowMs, subjectAgentId: i === tokens.length - 1 ? opts.requesterAgentId : undefined });
    if (!v.ok) return { ok: false, reason: v.reason, hop: i };
    hops.push({
      iss: v.claims.iss, sub: v.claims.sub, exp: v.claims.exp, jti: v.claims.jti, ...(v.claims.scope ? { scope: v.claims.scope } : {}), ...(v.claims.purpose ? { purpose: v.claims.purpose } : {}),
      ...(v.key ? { kid: v.key.id } : {}), ...(v.key?.expiresAtMs != null ? { keyExpiresAt: v.key.expiresAtMs } : {}),
    });
    expectedIssuer = v.claims.sub;
  }
  return {
    ok: true,
    chain: {
      rootAgentId: hops[0]!.iss,
      leafAgentId: hops[hops.length - 1]!.sub,
      hops,
      depth: hops.length,
      // R2-02: no later than any hop's token, nor than any key that signed one.
      expiresAt: Math.min(...hops.map((h) => Math.min(h.exp, h.keyExpiresAt ?? Number.POSITIVE_INFINITY))),
      scope: intersectScopes(hops.map((h) => h.scope)),
      chainHash: delegationChainHash(tokens),
    },
  };
}

/** Does a scope admit this call? An absent list admits everything; an empty list admits nothing. */
export function scopeAdmits(scope: DelegationScope, call: { action: string; toolId?: string; toolName?: string; host?: string }): { ok: true } | { ok: false; reason: string } {
  if (scope.actions && !scope.actions.includes(call.action)) return { ok: false, reason: `action ${call.action} is outside the delegation scope` };
  if (call.action === 'http.request') {
    if (scope.hosts && (!call.host || !scope.hosts.includes(call.host))) return { ok: false, reason: `host ${call.host ?? '?'} is outside the delegation scope` };
  } else if (scope.tools && !((call.toolId && scope.tools.includes(call.toolId)) || (call.toolName && scope.tools.includes(call.toolName)))) {
    return { ok: false, reason: `tool ${call.toolId ?? call.toolName ?? '?'} is outside the delegation scope` };
  }
  return { ok: true };
}
