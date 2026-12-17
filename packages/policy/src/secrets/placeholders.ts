/**
 * Catalog-wide placeholder rules ("Placeholders").
 *
 * Values such as `EXAMPLE`, `xxxx`, `${VAR}`, `<token>` or a body of one
 * repeated character are not credentials, but only when the placeholder sits
 * where the key body would be, or the value fails a length or checksum test.
 * A real-looking key is never a placeholder because of where it appears: no
 * file path, comment, surrounding word or prefix suppresses a finding, and no
 * class is suppressed by prefix (an `sk_test_` key and a `pk_` key are still
 * found; their class decides the action).
 *
 * `isPlaceholder(rule, match)` therefore looks only at the matched secret:
 *
 *   1. the key body: for a rule whose secret starts with its prefix
 *      (`stripPrefix`), the secret with that leading keyword (`sk_live_`,
 *      `akia`) and any separator after it removed; for a value rule (a
 *      password after a scheme, a value after a name) the secret as it is;
 *   2. the body-position shapes below, tested on that body;
 *   3. the rule's length test (`bodyLengths`: the exact body lengths a vendor
 *      documents).
 *
 * The checksum test is the rule's `validate` (a validator that recomputes a
 * documented checksum, such as Govern Agents' own `swy<kind>_` family);
 * `acceptSecret` in `./rule` runs it after this function.
 *
 * Every pattern is anchored and runs on one secret (at most a few KB), never
 * on the scanned text; `secrets-classes.test.ts` probes each for ReDoS like
 * the catalog rules. Type-only imports, so the hook compiles this in.
 */
import type { SecretRule } from './rule';

/**
 * The fields `isPlaceholder` reads. A legacy detector passes its keywords only; its match starts
 * with its keyword (`ghp_…`, `Bearer …`), so `stripPrefix` defaults to true when absent.
 */
export type PlaceholderRule = Pick<SecretRule, 'keywords'> & { readonly bodyLengths?: readonly number[] | null; readonly stripPrefix?: boolean };

/** Exact placeholder words: the whole body is the word. */
const WORDS = /^(?:changeme|change[-_.]me|replaceme|replace[-_.]me|placeholder|redacted|dummy|sample|example|password|passwd|secret|token|apikey|api[-_]key|access[-_]?token|secret[-_]?key|none|null|nil|undefined|todo|tbd|xxx)$/i;
/** Instructions in place of a value: `your-api-key`, `insert_token_here`, `YOUR_STRIPE_KEY`. All letters, digits and separators, never a mixed-case random string. */
const PROMPTS = /^(?:your|insert|enter|put|paste|add|my)[-_.][A-Za-z0-9_.-]*$/i;
/** Template and variable references: `${VAR}`, `$VAR`, `{{ var }}`, `<token>`, `%VAR%`, `process.env.X`, `os.environ[…]`. */
const REFERENCES = /^(?:\$\{[^}]*\}|\$\(?[A-Za-z_][A-Za-z0-9_]*\)?|\{\{.*\}\}|<[^>]*>|%[A-Za-z_][A-Za-z0-9_]*%|(?:process\.env|import\.meta\.env|os\.environ|env|ENV|secrets|vars|inputs|self|this|config|settings)[.[][A-Za-z0-9_.'"\]-]*)$/;
/** A key truncated around an ellipsis, as documentation shows it: `sk_live_...`, `AKIA…`. */
const TRUNCATED = /^[A-Za-z0-9_+/=-]{0,32}(?:\.\.\.|…)[A-Za-z0-9_+/=-]{0,8}$/;
/**
 * Words that mark a sample anywhere in the body: AWS's `…EXAMPLEKEY`, `your_api_key`. A random body
 * holds one of these by chance far less than once in 10^9 keys (a bare `your_` matched about one
 * real 150-character key in 200,000, so it must be followed by a placeholder word).
 */
const MARKERS = /example|placeholder|changeme|redacted|\*{4,}|your[-_](?:[a-z]+[-_]){0,3}(?:key|token|secret|api|password|pass|here|id)(?![a-z])|<[a-z_-]+>/i;
/** A body of x's only, in any case, with optional separators: `xxxx-xxxx-xxxx`, `xXxX` (at least four x's, see `isAllX`). */
const ALL_X = /^[xX]+(?:[-_.][xX]+)*$/;
/**
 * A run of eight x's of one case (`sk_live_51Hxxxxxxxx…`). A random base62 body holds one about once
 * in 10^13 keys, where the four-x run of PLACEHOLDER_RULES_VERSION 1 marked about one real key in
 * 10,000 as a placeholder.
 */
const X_RUN = /x{8,}|X{8,}/;
/** Runs of four or more x's, for the half-the-body test. */
const X_RUNS = /[xX]{4,}/g;

/** Separators between a prefix keyword and the body (`Bearer <body>`, `_authToken=<body>`). */
const LEAD = /^[\s:="'`]+/;

/** The key body: `match` without its longest leading keyword and the separator after it (a prefixed rule), or `match` (a value rule). */
export function keyBody(rule: Pick<PlaceholderRule, 'keywords' | 'stripPrefix'>, match: string): string {
  if (rule.stripPrefix === false) return match;
  const lower = match.toLowerCase();
  let cut = 0;
  for (const k of rule.keywords) if (k.length > cut && lower.startsWith(k)) cut = k.length;
  const body = cut > 0 ? match.slice(cut) : match;
  return cut > 0 ? body.replace(LEAD, '') : body;
}

/** True for a body of at least four characters, all one character repeated (`0000…`, `aaaa…`, `----`). */
export function isRepeated(body: string): boolean {
  if (body.length < 4) return false;
  const c = body[0]!;
  for (let i = 1; i < body.length; i++) if (body[i] !== c) return false;
  return true;
}

/** The shape names `placeholderReason` can return. */
export type PlaceholderReason = 'empty' | 'repeated' | 'word' | 'prompt' | 'reference' | 'truncated' | 'marker' | 'length';

/** Why `match` is a placeholder for `rule`, or null when it is not one. */
export function placeholderReason(rule: PlaceholderRule, match: string): PlaceholderReason | null {
  const body = keyBody(rule, match);
  if (body.length === 0) return 'empty';
  if (isRepeated(body)) return 'repeated';
  if (WORDS.test(body)) return 'word';
  if (PROMPTS.test(body) && !hasRandomRun(body)) return 'prompt';
  if (REFERENCES.test(body)) return 'reference';
  if (TRUNCATED.test(body)) return 'truncated';
  if (MARKERS.test(body) || isAllX(body) || X_RUN.test(body) || xShare(body) * 2 >= body.length) return 'marker';
  if (rule.bodyLengths && rule.bodyLengths.length > 0 && !rule.bodyLengths.includes(body.length)) return 'length';
  return null;
}

/** True for a body of at least four x's and nothing but separators between them. */
const isAllX = (body: string) => ALL_X.test(body) && body.replace(/[-_.]/g, '').length >= 4;

/** Characters of `body` in runs of four or more x's. */
function xShare(body: string): number {
  let n = 0;
  for (const m of body.matchAll(X_RUNS)) n += m[0].length;
  return n;
}

/**
 * True when the text after an instruction word holds a run that does not read as a word: anything
 * but one-case letters with at most two trailing digits (`your`, `API`, `key2`). `YOUR_STRIPE_KEY`
 * and `your-api-key` are words; `add_Zq8R2mXv7LpK` or `my-k9Qz` is not, so a real value that happens
 * to start with `add_` or `my-` stays a finding (a mixed-run test let about one random 20-character
 * GitLab body in 200,000 through).
 */
function hasRandomRun(body: string): boolean {
  const tail = body.replace(/^(?:your|insert|enter|put|paste|add|my)[-_.]/i, '');
  for (const run of tail.split(/[-_.]/)) if (run !== '' && !/^(?:[a-z]+|[A-Z]+)[0-9]{0,2}$/.test(run)) return true;
  return false;
}

/**
 * True when `match`, the secret a rule matched, is a placeholder: a
 * placeholder shape in the key body's position, or a body that fails the
 * rule's length test. Never true because of the text around the match.
 */
export function isPlaceholder(rule: PlaceholderRule, match: string): boolean {
  return placeholderReason(rule, match) !== null;
}

/** The anchored patterns above, for the ReDoS probe in the tests and the catalog hash. */
export const PLACEHOLDER_PATTERNS: readonly RegExp[] = [WORDS, PROMPTS, REFERENCES, TRUNCATED, MARKERS, ALL_X, X_RUN, X_RUNS, LEAD];

/**
 * v2: x runs mark a placeholder only as a whole body, a run of eight of one case
 * or half the body; `your_` only before a placeholder word; a prompt's tail must read as words;
 * `keyBody` strips a keyword only for prefixed rules (`stripPrefix`).
 *
 * Bump whenever the logic in this file changes (the patterns are hashed
 * as they are). Both go into the catalog hash (`catalogHash` in
 * `scripts/port-secret-rules.ts`), so a placeholder change needs a new
 * catalog version, which the hook and the signed bundle compare.
 */
export const PLACEHOLDER_RULES_VERSION = 2;
