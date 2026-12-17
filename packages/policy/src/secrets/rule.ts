/**
 * Secret-detector rules: the shape a rule file declares, the shape the build
 * pipeline generates, and the per-rule matcher.
 *
 * A rule file (clean-room rules in `clean-room.ts`; vendored upstream rules) declares patterns in RE2 syntax, the dialect Gitleaks and
 * Betterleaks rules are written in. `packages/policy/scripts/port-secret-rules.ts`
 * translates each pattern to JavaScript, runs the ReDoS check and writes
 * `rules.generated.ts` (the `SecretRule` values below) and `manifest.json`.
 *
 * This module imports only `./placeholders` (which imports nothing at run
 * time) and types from `./classes`: the hook compiles the catalog in,
 * with no cedar-wasm and nothing proprietary, and the 8.3 browser build
 * reuses it.
 */
import type { SecretClass, SecretConfidence } from './classes';
import { isPlaceholder } from './placeholders';

/** Where a rule comes from. Only MIT sources may be ported (assumption 9); everything else is clean-room. */
export type SecretRuleSourceName = 'clean-room' | 'betterleaks' | 'gitleaks' | 'secretlint';

/** Named checks a rule can apply to its secret after the regex matches. */
export type SecretValidator = 'basic-auth' | 'not-identifier' | 'swy-checksum' | 'jwt-role-service-role' | 'jwt-role-anon' | 'userinfo-not-default';

/**
 * Named span extenders: the regex matches a short,
 * anchored header and the extender widens the finding over the key material
 * that follows it, on the whole scanned text, with a linear scan instead of a
 * nested regex. The mask and the fingerprint then cover the whole block.
 */
export type SecretExtender = 'private-key-block' | 'putty-private-key';

/** One rule as a rule file declares it. Patterns are RE2. */
export interface SecretRuleSpec {
  /** Stable id: `secret.<provider>-<kind>`. Evidence and settings refer to it. */
  id: string;
  description: string;
  /** RE2 pattern. Translated to JavaScript at build time. */
  regex: string;
  /** Capture group that holds the secret; 0 (the default) is the whole match. */
  secretGroup?: number;
  /** Lowercase literals; the engine runs the rule only when the lowercased text contains one. */
  keywords: string[];
  /** Minimum Shannon entropy (bits per character) of the secret. */
  entropy?: number;
  /** RE2 patterns; a secret any of them matches is not a finding (placeholder shapes). */
  allow?: string[];
  /** Case-insensitive substrings; a secret containing one is not a finding. */
  stopwords?: string[];
  validate?: SecretValidator;
  /** Vendor documentation the rule follows. */
  references?: string[];
  /**
   * False when the vendor documents only the prefix, so the body's length and
   * alphabet are a tolerant guess until a live token confirms them.
   */
  formatVerified?: boolean;
  /** The upstream rule id, for ported rules. */
  upstreamId?: string;
  /**
   * Confidence, secret class and provider host set. A clean-room rule
   * takes them from `SECRET_CLASS_TABLE` in `./classes` and leaves these
   * unset; a ported rule sets all three here. The pipeline refuses a
   * rule with neither, or with both.
   */
  confidence?: SecretConfidence;
  secretClass?: SecretClass;
  providerHosts?: string[];
  /** Exact key-body lengths the vendor documents; a body of another length is a placeholder (`isPlaceholder`). */
  bodyLengths?: number[];
  /**
   * True when the secret group starts with the rule's prefix keyword (`sk_live_…`, `AIza…`, `eyJ…`), so
   * the placeholder check strips the keyword to find the key body. False (the default) when the secret
   * is a value after a name, a flag or a scheme: a password that happens to start with a keyword (such as
   * `postgres`) is then judged as it is.
   */
  stripPrefix?: boolean;
  /** Widens the finding past the regex match over the key material that follows (see `SecretExtender`). */
  extend?: SecretExtender;
}

/** A rule file: one source, one licence, one upstream commit. */
export interface SecretRuleFile {
  source: SecretRuleSourceName;
  /** SPDX id. Clean-room rules carry this package's licence. */
  licence: string;
  /** Upstream commit the rules were taken from; null for clean-room rules. */
  sourceCommit: string | null;
  rules: SecretRuleSpec[];
}

/** One generated rule, ready to run. */
export interface SecretRule {
  readonly id: string;
  /** Global; also `d` (match indices) when `secretGroup` is above 0. Never shared across concurrent scans. */
  readonly re: RegExp;
  readonly secretGroup: number;
  readonly keywords: readonly string[];
  readonly entropy: number | null;
  readonly allow: readonly RegExp[];
  readonly stopwords: readonly string[];
  readonly validate: SecretValidator | null;
  /** What every value this rule finds is, before the context refinements in `classifySecretFinding`. */
  readonly confidence: SecretConfidence;
  readonly secretClass: SecretClass;
  readonly providerHosts: readonly string[];
  readonly bodyLengths: readonly number[] | null;
  /** See `SecretRuleSpec.stripPrefix`. */
  readonly stripPrefix: boolean;
  /** See `SecretRuleSpec.extend`. */
  readonly extend: SecretExtender | null;
  /**
   * The longest match the regex can produce, from its RE2 tree; null when unbounded. The engine
   * runs a rule whose matches can be longer than the chunk overlap once over the whole scanned
   * text, so a long token that crosses a chunk window is never cut.
   */
  readonly maxLength: number | null;
}

export interface SecretFinding {
  rule: string;
  /** The whole match. */
  start: number;
  end: number;
  /** The secret group inside it. */
  secretStart: number;
  secretEnd: number;
}

/** Shannon entropy in bits per character (the measure Gitleaks rules use). */
export function shannonEntropy(s: string): number {
  if (s.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  const n = [...s].length;
  for (const c of counts.values()) {
    const p = c / n;
    h -= p * Math.log2(p);
  }
  return h;
}

const BASIC_PLACEHOLDER = /^(?:password|passwd|pass|secret|changeme|x+|\*+|\.+)$/i;

/*
 * Govern Agents' own token family: `swy<kind>_<body><checksum>`, the checksum
 * being the CRC-32 (IEEE) of the body's UTF-8 bytes in 6 base62 characters. The minting side
 * is `@swayantra/agent-identity/token-family`; this package has no dependencies, so it keeps
 * this copy, and `apps/app/test/token-family-conformance.test.ts` proves the two agree.
 */
const SWY_BASE62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
const SWY_TOKEN = /^swy[a-z]_([0-9A-Za-z._-]{7,})$/;
let swyCrcTable: Uint32Array | null = null;

/** The family checksum of a token body. */
export function swyTokenChecksum(body: string): string {
  if (!swyCrcTable) {
    swyCrcTable = new Uint32Array(256);
    for (let i = 0; i < 256; i++) {
      let c = i;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      swyCrcTable[i] = c >>> 0;
    }
  }
  let crc = 0xffffffff;
  for (const byte of new TextEncoder().encode(body)) crc = swyCrcTable[(crc ^ byte) & 0xff]! ^ (crc >>> 8);
  let v = (crc ^ 0xffffffff) >>> 0;
  let out = '';
  for (let i = 0; i < 6; i++) {
    out = SWY_BASE62[v % 62] + out;
    v = Math.floor(v / 62);
  }
  return out;
}

function decodeBase64(s: string): string | null {
  try {
    return atob(s);
  } catch {
    return null;
  }
}

/** The `role` claim of a JWT's payload, or null when the payload is not base64url JSON with a string role. */
export function jwtRole(token: string): string | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const b64 = parts[1]!.replace(/-/g, '+').replace(/_/g, '/');
  const json = decodeBase64(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
  if (json === null) return null;
  try {
    const claims = JSON.parse(json) as unknown;
    const role = typeof claims === 'object' && claims !== null ? (claims as Record<string, unknown>).role : undefined;
    return typeof role === 'string' ? role : null;
  } catch {
    return null;
  }
}

/**
 * Passwords that are the documented default of a database, broker or admin console, or the user
 * name repeated: local-development credentials such as `postgres:postgres` or `guest:guest`, which a
 * rule treats as placeholders ("fails a length or checksum test" style) whatever the host.
 */
export const DEFAULT_PASSWORDS: ReadonlySet<string> = new Set(['postgres', 'root', 'admin', 'guest', 'password', 'pass', 'mysql', 'redis', 'changeme', 'secret', 'test']);

export const VALIDATORS: Readonly<Record<SecretValidator, (secret: string, match: string) => boolean>> = {
  /** HTTP Basic credentials: base64 of printable `user:password` with a password that is not a placeholder word. */
  'basic-auth': (secret) => {
    const decoded = decodeBase64(secret);
    if (decoded === null || !/^[\x20-\x7e]+$/.test(decoded)) return false;
    const colon = decoded.indexOf(':');
    if (colon < 0) return false;
    const password = decoded.slice(colon + 1);
    return password.length >= 3 && !BASIC_PLACEHOLDER.test(password);
  },
  /** Rejects bodies made only of lowercase letters, `_` and `-` (snake or kebab identifiers such as `build_cache_settings`). */
  'not-identifier': (secret) => /[0-9A-Z]/.test(secret),
  /** A JWT whose payload's `role` claim is `service_role` (Supabase's legacy service key, "Embedded JWT with role: service_role"). */
  'jwt-role-service-role': (secret) => jwtRole(secret) === 'service_role',
  /** A JWT whose payload's `role` claim is `anon` (Supabase's legacy anon key). */
  'jwt-role-anon': (secret) => jwtRole(secret) === 'anon',
  /**
   * A Govern Agents family token (`swy<kind>_…`) whose checksum holds. A value that fails it is a
   * placeholder or a typo, never a finding ("fails a length or checksum test"); a
   * random string passes by chance once in 2^32.
   */
  'swy-checksum': (secret) => {
    const m = SWY_TOKEN.exec(secret);
    if (!m) return false;
    const rest = m[1]!;
    return swyTokenChecksum(rest.slice(0, -6)) === rest.slice(-6);
  },
  /**
   * A userinfo password (or a `curl -u user:password` pair) that is not a local-development default:
   * not the user name repeated and not in `DEFAULT_PASSWORDS`. Detection stays independent of the host.
   */
  'userinfo-not-default': (secret, match) => {
    // A URL's userinfo password sits between `//user:` and `@`; a `curl -u` value is `user:password`.
    let user: string | null = null;
    let password = secret;
    const at = match.indexOf(`:${secret}@`);
    if (at >= 0) {
      const head = match.slice(0, at);
      user = head.slice(head.lastIndexOf('//') + 2);
    } else {
      const colon = secret.indexOf(':');
      if (colon >= 0) {
        user = secret.slice(0, colon);
        password = secret.slice(colon + 1);
      }
    }
    const pw = password.replace(/^["']|["']$/g, '').toLowerCase();
    if (DEFAULT_PASSWORDS.has(pw)) return false;
    return user === null || user.replace(/^["']/, '').toLowerCase() !== pw;
  },
};

/** Characters of a random-kind family token after `swy<kind>_`: a 32-character body and the 6-character checksum (`SWY_RANDOM_BODY_LENGTH` + 6 in `@swayantra/agent-identity/token-family`). */
export const SWY_RANDOM_TOKEN_TAIL = 38;

/**
 * The family token at the start of `secret`: the whole match when its checksum holds, else its
 * random-kind prefix (`swy<kind>_` and 38 characters) when that one's does. The rule's random branch
 * is greedy, so a token glued to more letters or digits (`swya_<38>abc`) matches too long; this
 * recovers it. Null when neither holds.
 */
export function swyTokenAt(secret: string): string | null {
  if (VALIDATORS['swy-checksum'](secret, secret)) return secret;
  const prefixed = secret.slice(0, 5 + SWY_RANDOM_TOKEN_TAIL);
  if (secret.length > prefixed.length && VALIDATORS['swy-checksum'](prefixed, prefixed)) return prefixed;
  return null;
}

// ---------------------------------------------------------------------------
// Span extenders
// ---------------------------------------------------------------------------

/** Characters an extender may add after the regex match. */
export const EXTEND_LIMIT = 16_384;

const isB64 = (c: number) => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 43 || c === 47 || c === 61;

/** Length of a `\n`, `\r` or `\t` escape at `i` (JSON or shell `echo -e`), else 0. */
function escapeAt(text: string, i: number): number {
  if (text.charCodeAt(i) !== 92) return 0;
  const n = text.charCodeAt(i + 1);
  return n === 110 || n === 114 || n === 116 ? 2 : 0;
}

/** A line break at `i`: a real LF (or CR LF / CR) or a `\\n` / `\\r` escape. Returns [characters, counts as a new line]. */
function breakAt(text: string, i: number): [number, boolean] {
  const c = text.charCodeAt(i);
  if (c === 13) return text.charCodeAt(i + 1) === 10 ? [2, true] : [1, true];
  if (c === 10) return [1, true];
  if (c === 92) {
    const n = text.charCodeAt(i + 1);
    if (n === 110) return [2, true];
    if (n === 114) return text.startsWith('\\n', i + 2) ? [4, true] : [2, true];
    if (n === 116) return [2, false];
  }
  return [0, false];
}

/**
 * `-----BEGIN … PRIVATE KEY-----` (PEM, PKCS#8, OpenSSH, PGP armor): the block runs to its
 * `-----END …-----` line when one follows within `EXTEND_LIMIT`, else over the base64 body after the
 * header. Armor header lines (`Proc-Type: 4,ENCRYPTED`, `DEK-Info: …`, `Comment: …`) may come before
 * the body; once the body has started, a blank line ends a block with no END line. Line breaks may be
 * real or `\\n` escapes (an escaped JSON string), and tokens may be space-separated (a key pasted into
 * one line). Stops at any other `-----` and at a quote, so two blocks never merge and a block inside
 * a JSON string stays inside it.
 */
function extendPrivateKeyBlock(text: string, _start: number, end: number): number {
  const limit = Math.min(text.length, end + EXTEND_LIMIT);
  let i = end;
  let last = end;
  let body = false;
  let breaks = 0;
  while (i < limit) {
    const [n, isBreak] = breakAt(text, i);
    if (n > 0) {
      i += n;
      if (isBreak && ++breaks >= 2 && body) break;
      continue;
    }
    const c = text.charCodeAt(i);
    if (c === 32 || c === 9) {
      i += 1;
      continue;
    }
    if (text.startsWith('-----', i)) {
      if (!text.startsWith('-----END', i)) break;
      const close = text.indexOf('-----', i + 8);
      if (close >= 0 && close - i <= 96) return close + 5;
      break;
    }
    // One token: up to whitespace, a line break, a quote or `-----`.
    let j = i;
    let b64 = true;
    while (j < limit) {
      const d = text.charCodeAt(j);
      if (d === 32 || d === 9 || d === 10 || d === 13 || d === 34 || d === 39 || d === 96 || breakAt(text, j)[0] > 0 || text.startsWith('-----', j)) break;
      if (!isB64(d)) b64 = false;
      j += 1;
    }
    if (j === i) break;
    if (b64 && (body || j - i >= 16)) body = true;
    else if (body || !/^[\x21-\x7e]+$/.test(text.slice(i, j))) break;
    // Before the body, any printable token is an armor header (`Version:`, `GnuPG`, `4,ENCRYPTED`).
    i = j;
    last = j;
    breaks = 0;
  }
  return last;
}

/**
 * `PuTTY-User-Key-File-2:` or `-3:` (PuTTY's PPK format, "PPK file format" in the PuTTY manual):
 * the header lines (`Encryption`, `Comment`, `Public-Lines`, the Argon2 lines, `Private-Lines`) and
 * their base64 lines, through the final `Private-MAC:` line, within `EXTEND_LIMIT`. Lines end in
 * CR, LF, CR LF or a `\n` escape.
 */
function extendPuttyKey(text: string, _start: number, end: number): number {
  const limit = Math.min(text.length, end + EXTEND_LIMIT);
  let i = end;
  let last = end;
  let lineStart = true;
  while (i < limit) {
    if (lineStart && text.startsWith('Private-MAC:', i)) {
      let j = i + 12;
      while (j < limit && (text.charCodeAt(j) === 32 || text.charCodeAt(j) === 9)) j++;
      while (j < limit && /[0-9a-fA-F]/.test(text[j]!)) j++;
      return j;
    }
    const c = text.charCodeAt(i);
    const esc = escapeAt(text, i);
    if (c === 10 || c === 13 || esc > 0) {
      i += esc > 0 ? esc : 1;
      lineStart = true;
      continue;
    }
    // Inside a line: header lines (`Name: value`) and base64 lines. A quote, a control character or the next key's header ends the key.
    if (c === 34 || c === 39 || c === 96 || c < 32) break;
    if (c === 80 && i > end && text.startsWith('PuTTY-User-Key-File-', i)) break;
    lineStart = false;
    i += 1;
    last = i;
  }
  return last;
}

export const EXTENDERS: Readonly<Record<SecretExtender, (text: string, start: number, end: number) => number>> = {
  'private-key-block': extendPrivateKeyBlock,
  'putty-private-key': extendPuttyKey,
};

/**
 * True when a regex match's secret survives the rule's entropy, stopword and
 * allow checks, is not a placeholder in the key body's position or by length
 * (`isPlaceholder`), and passes the rule's validator (a checksum test
 * where the vendor documents one).
 */
export function acceptSecret(rule: SecretRule, secret: string, match: string = secret): boolean {
  if (secret.length === 0) return false;
  // For Govern Agents' own family the checksum is the whole test: a value that fails it is
  // a placeholder whatever it looks like.
  if (rule.validate === 'swy-checksum') return VALIDATORS['swy-checksum'](secret, match);
  if (isPlaceholder(rule, secret)) return false;
  if (rule.entropy !== null && shannonEntropy(secret) < rule.entropy) return false;
  if (rule.stopwords.length > 0) {
    const lower = secret.toLowerCase();
    for (const w of rule.stopwords) if (lower.includes(w)) return false;
  }
  for (const a of rule.allow) if (a.test(secret)) return false;
  if (rule.validate !== null && !VALIDATORS[rule.validate](secret, match)) return false;
  return true;
}

/**
 * The accepted secret span of one regex match, or null: the secret group checked by
 * `acceptSecret`, trimmed to the family token for the swy rule (`swyTokenAt`) and widened by the
 * rule's extender over `text` (the whole scanned text; `base` is the match's offset in it).
 */
export function acceptedSpan(rule: SecretRule, m: RegExpExecArray & { indices?: Array<[number, number] | undefined> }, text: string, base: number): [number, number] | null {
  const g = rule.secretGroup;
  let secret = g === 0 ? m[0] : m[g];
  if (secret === undefined) return null;
  if (rule.validate === 'swy-checksum') {
    const t = swyTokenAt(secret);
    if (t === null) return null;
    secret = t;
  } else if (!acceptSecret(rule, secret, m[0])) return null;
  let span = g === 0 ? undefined : m.indices?.[g];
  if (g !== 0 && !span) {
    const at = m[0].indexOf(secret);
    span = [m.index + at, m.index + at + secret.length];
  }
  const s = base + (span ? span[0] : m.index);
  let e = s + secret.length;
  if (rule.extend) e = Math.max(e, EXTENDERS[rule.extend](text, s, e));
  return [s, e];
}

/** True when the lowercased text holds one of the rule's keywords (the prefilter). A rule without keywords always runs. */
export function keywordHit(rule: SecretRule, lowerText: string): boolean {
  if (rule.keywords.length === 0) return true;
  for (const k of rule.keywords) if (lowerText.includes(k)) return true;
  return false;
}

type IndexedMatch = RegExpExecArray & { indices?: Array<[number, number] | undefined> };

/** Every accepted match of one rule in `text`, earliest first (extended and trimmed as the engine does). Resets the rule's `lastIndex`. */
export function findSecrets(rule: SecretRule, text: string, limit = 1000): SecretFinding[] {
  const re = rule.re;
  const out: SecretFinding[] = [];
  re.lastIndex = 0;
  let m: IndexedMatch | null;
  while ((m = re.exec(text) as IndexedMatch | null) !== null) {
    if (m[0].length === 0) {
      re.lastIndex += 1;
      continue;
    }
    const span = acceptedSpan(rule, m, text, 0);
    if (span === null) continue;
    out.push({ rule: rule.id, start: m.index, end: Math.max(m.index + m[0].length, span[1]), secretStart: span[0], secretEnd: span[1] });
    if (out.length >= limit) break;
  }
  re.lastIndex = 0;
  return out;
}
