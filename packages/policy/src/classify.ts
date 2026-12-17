/**
 * Data-class detection and redaction.
 *
 * Guardrails runs all of it on the detector engine
 * (`./secrets/engine.ts`): a keyword prefilter, secrets before everything
 * else, overlap suppression, and a full scan in overlapping chunks up to
 * `SCAN_LIMIT` (1 MiB) with no 20 KB slice. The secret-detector catalog
 * (`./secrets/rules.generated.ts`) joins the built-in detectors, and
 * fingerprints (`./secrets/fingerprint.ts`) let evidence keep a detector id and
 * a tenant-keyed fingerprint instead of a value. The exported names and
 * signatures are unchanged: `apps/proxy` and `packages/tenant/src/dlp.ts`
 * import them.
 *
 * Detectors stay deliberately conservative: a false positive makes a call
 * flagged, redacted or gated — never silently allowed.
 *
 * This module imports only `./secrets/*`, which import nothing else: it is the
 * cedar-free subpath `@swayantra/policy/classify` the compiled hook embeds.
 */
import { SECRET_CLASS_TABLE, type SecretMeta } from './secrets/classes';
import { findingValue, MAX_SCAN_DEPTH, newScanBudget, scanString, scanValue, type Detector, type ScanBudget, type TextFinding } from './secrets/engine';
import { SECRET_RULES } from './secrets/rules.generated';

export type { Detector, DetailedValueScan, EngineOptions, ScanBudget, StringScan, TextFinding, ValueFinding, ValueScan } from './secrets/engine';
export { CHUNK_OVERLAP, CHUNK_SIZE, exceedsScanLimits, findingValue, MAX_SCAN_DEPTH, SCAN_LIMIT, newScanBudget, scanString, scanValue, scanValueFindings } from './secrets/engine';
// What a finding does on each surface (the per-surface rule, the class table and the hard floors).
export type { DlpActionReason, DlpDestinations, DlpExemptionContext, DlpExemptionHit, DlpExemptionKind, DlpExemptionRule, DlpFileContext, DlpFinding, DlpFindingVerdict, DlpRequestContext, DlpRequestEvaluation, SecretActionSurface, SecretRequestAction } from './secrets/actions';
export {
  DESTINATION_SURFACES,
  destinationsFromHosts,
  evaluateDlpRequest,
  // Exemptions
  exemptionSurfaceRefused,
  fingerprintKeyOf,
  FIXTURE_CONTEXT_SURFACES,
  sendsToNetwork,
  VENDOR_SAMPLE_SURFACES,
  isEnvFilePath,
  isResolvedHost,
  isSecretProvider,
  LIVE_SECRET_FLOOR_SURFACES,
  providerBound,
  SCAN_LIMIT_DENY_SURFACES,
  scanLimitDenyMessage,
  SECRET_ACTION_SURFACES,
  SECRET_PROVIDER_IDS,
  SECRET_PROVIDERS,
  secretDenyMessage,
  SURFACE_LABELS,
} from './secrets/actions';
export type { FingerprintKey, FingerprintTokenFinding, HmacSha256, AsyncHmacSha256 } from './secrets/fingerprint';
export { FINGERPRINT_HEX_LENGTH, FINGERPRINT_TOKEN_PREFIX, fingerprintSecret, fingerprintSecretAsync, fingerprintToken, parseFingerprintTokens, portableHmacSha256, replaceWithFingerprints, UNKNOWN_TOKEN_DETECTOR, webCryptoHmac } from './secrets/fingerprint';
export { SECRET_CATALOG_HASH, SECRET_CATALOG_VERSION } from './secrets/rules.generated';
export type { SecretClass, SecretClassification, SecretConfidence, SecretMeta, SecretSubclass } from './secrets/classes';
export {
  CLERK_HOSTS,
  classifySecretFinding,
  CONFIDENCE_RANK,
  GEMINI_API_HOSTS,
  GOOGLE_API_HOSTS,
  hostInSet,
  SECRET_CLASS_TABLE,
  SECRET_CLASSES,
  SECRET_CONFIDENCES,
  STRIPE_HOSTS,
  UNKNOWN_SECRET,
} from './secrets/classes';
export type { PlaceholderReason, PlaceholderRule } from './secrets/placeholders';
export { isPlaceholder, keyBody, placeholderReason } from './secrets/placeholders';
// Path and repository globs (exemptions, fixture contexts) and vendor-published samples.
export { allPathsMatch, matchPathGlob, normaliseGlob, PATH_GLOB_LIMITS, pathGlobProblem, pathSegments, relativeToRoot, repoGlobProblem, repoMatches, segmentMatch } from './secrets/path-globs';
export type { VendorSample } from './secrets/vendor-samples';
export { VENDOR_SAMPLES, vendorSampleValue } from './secrets/vendor-samples';

export type BuiltinDataClass = 'pii' | 'secret' | 'financial' | 'phi';
/** Built-in classes plus tenant-defined slugs. */
export type DataClass = BuiltinDataClass | (string & {});

/**
 * The same pattern as `DIGIT_RUN`, written as its two branches: a greedy `x?` tries `x` first and then nothing, exactly
 * as `x…|…` tries its branches, so the matches are the same. A pattern that starts with an optional character is tried
 * by the regex engine at every position, and one whose every branch starts with one character is not: 0.14 ms a
 * megabyte against 0.46 ms on the bench text.
 */
const DIGIT_RUN_BRANCHES = /\+\d[\d\s().-]{6,}\d|\d[\d\s().-]{6,}\d/g;
/** The characters after a match's first digit, `[\d\s().-]`, as the pattern reads them (JavaScript white space included). */
const RUN_CHAR = /[\d\s().-]/;
const RUN_ASCII = Uint8Array.from({ length: 128 }, (_, c) => (RUN_CHAR.test(String.fromCharCode(c)) ? 1 : 0));

/**
 * `\+?\d[\d\s().-]{6,}\d`, whose `exec` (and so `test`, `wholeTextMatches` in the engine, …) returns only the matches
 * that hold ten digits or more (CI fix, 22 Oct 2026). The two detectors that read it, `pii.phone` (10–12 digits) and
 * `financial.card` (13–19), accept nothing shorter, so their findings are the same (`test/classify.test.ts` compares
 * them with the plain pattern's on fuzzed and corpus text); but source text holds a match with fewer digits on every
 * log line (`2026-10-16`), and building each one cost about 160 KB a megabyte of garbage, and so a GC pause every few
 * dozen scans (the classifier bench's tail on CI).
 *
 * How the others are skipped unbuilt: `test` on the two-branch pattern gives each match's end (`lastIndex`). A match is
 * made of the characters of one run of `[\d\s().-]` (a `+` only first), so it starts at that run's first digit at or
 * after the search's start (or the `+` just before it), and the digits it holds are the run's from there; counting
 * them back from the end costs a few characters. Only a match with ten digits is built, by the pattern itself from its
 * start. The source and flags are the pattern's (the DLP profile hash reads them), and a copy (`new RegExp(re)`, or the
 * species `split` and `matchAll` build) is a plain `RegExp` that returns every match.
 */
class TenDigitRuns extends RegExp {
  static override get [Symbol.species](): RegExpConstructor {
    return RegExp;
  }

  override exec(text: string): RegExpExecArray | null {
    const from = this.lastIndex;
    const fast = DIGIT_RUN_BRANCHES;
    fast.lastIndex = from;
    while (fast.test(text)) {
      const end = fast.lastIndex;
      let digits = 0;
      let first = end;
      for (let p = end - 1; p >= from; p--) {
        const c = text.charCodeAt(p);
        if (c >= 48 && c <= 57) {
          digits += 1;
          first = p;
        } else if (c < 128 ? RUN_ASCII[c] !== 1 : !RUN_CHAR.test(text[p]!)) break;
      }
      if (digits >= 10) {
        fast.lastIndex = 0;
        this.lastIndex = first > from && text.charCodeAt(first - 1) === 43 ? first - 1 : first;
        return super.exec(text);
      }
    }
    fast.lastIndex = 0;
    this.lastIndex = 0;
    return null;
  }
}

/** A run of digits, spaces and phone punctuation (`pii.phone` and `financial.card` tell them apart by digit count). */
const DIGIT_RUN: RegExp = new TenDigitRuns(String.raw`\+?\d[\d\s().-]{6,}\d`, 'g');
const digitCount = (m: string): number => {
  let count = 0;
  for (let i = 0; i < m.length; i++) { const c = m.charCodeAt(i); if (c >= 48 && c <= 57) count++; }
  return count;
};
const digitsBetween = (m: string, min: number, max: number): boolean => { const n = digitCount(m); return n >= min && n <= max; };

/**
 * Catalog rules anchored on context (a variable name, a flag, a URL scheme, a
 * header) rather than a provider's prefix. The engine ranks
 * overlapping secrets by confidence first; this list order is the tie-break
 * within one confidence, so a provider rule still wins over a context rule of
 * the same confidence and evidence names the provider.
 */
export const CONTEXT_SECRET_RULE_IDS: ReadonlySet<string> = new Set([
  'secret.basic-auth',
  'secret.cli-credential-flag',
  'secret.curl-user',
  'secret.database-url-password',
  'secret.docker-config-auth',
  'secret.env-assignment',
  'secret.google-authorization-key',
  'secret.http-auth-header',
  'secret.quoted-assignment',
  'secret.url-userinfo-password',
  'secret.url-userinfo-token',
]);

/** The secret-detector catalog as detectors: each runs its rule's secret group, entropy, allow list and validator. */
export const SECRET_CATALOG_DETECTORS: readonly Detector[] = SECRET_RULES.map((rule) => ({ id: rule.id, cls: 'secret', re: rule.re, keywords: rule.keywords, rule }));

const legacyMeta = (id: string): SecretMeta => SECRET_CLASS_TABLE[id]!;

/**
 * What may precede a provider prefix in the legacy detectors: the start, any character but a letter
 * or digit (`_` included), a literal `\n`, `\r`, `\t` or `\v` escape, or a percent-encoded byte. The
 * catalog's RE2 rules consume the same set (`PRE` in `./secrets/clean-room`); these JavaScript
 * detectors use a lookbehind, so the span stays the token itself.
 */
const LB = String.raw`(?<=^|[^0-9A-Za-z]|\\[nrtv]|%[0-9A-Fa-f]{2})`;
/**
 * `Bearer <token>` in the scheme's canonical case is a finding as it always was. In any other case
 * (`bearer`, `BEARER`, which HTTP allows) the token must not read as a word: it has a digit or an
 * upper-case letter, so prose such as `the bearer tokenization.process` is not a secret.
 */
const bearerToken = (m: string) => m.startsWith('Bearer') || /[0-9A-Z]/.test(m.replace(/^bearer(?:\s+|%20|\+)/i, ''));

/**
 * The secret detectors that predate the catalog. They stay until the catalog
 * covers their providers; dropping them now would lose AWS key id, classic
 * GitHub, Slack, bearer, generic JWT and lower-case unquoted assignment
 * detection. Moved `secret.stripe` (split by class into
 * `secret.stripe-live-key`, `-test-key`, `-org-key`, `-webhook-secret` and
 * `-publishable-key`) and `secret.google-api-key` into the catalog
 * (`secrets/clean-room-classes.ts`), and gave each of these its confidence,
 * class and host set from `SECRET_CLASS_TABLE`. Catalog v5 moved
 * `secret.private-key` into the catalog too, so its mask covers the whole key
 * block, not the header. The first group is provider-prefixed, the last two
 * (`secret.bearer`, `secret.assignment`) are context rules. Every match
 * contains one of its keywords.
 *
 * Catalog v5 (review): AWS key ids include every documented access-key prefix
 * (`AKIA` long-term, `ASIA` temporary STS, `ABIA` STS service bearer token,
 * `ACCA` context-specific credential: IAM "Understanding unique ID prefixes");
 * Slack includes app-level `xapp-`, workflow `xwfp-`, rotating `xoxe.`-prefixed
 * tokens and `xoxe-` refresh tokens (Slack token types and token rotation);
 * `secret.bearer` is case-insensitive (HTTP auth schemes are) and also reads
 * `%20` and `+` separators; `secret.assignment` also follows a `_`.
 */
export const LEGACY_SECRET_DETECTORS: readonly Detector[] = [
  { id: 'secret.aws-access-key', cls: 'secret', re: new RegExp(String.raw`${LB}(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`, 'g'), keywords: ['akia', 'asia', 'abia', 'acca'], secret: legacyMeta('secret.aws-access-key'), maxLength: 20 },
  { id: 'secret.github', cls: 'secret', re: new RegExp(String.raw`${LB}gh[pousr]_[A-Za-z0-9]{20,}\b`, 'g'), keywords: ['ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_'], secret: legacyMeta('secret.github') },
  {
    id: 'secret.slack',
    cls: 'secret',
    re: new RegExp(String.raw`${LB}(?:(?:xoxe\.)?(?:xox[baprs]|xapp|xwfp)-[A-Za-z0-9-]{10,}|xoxe-[0-9]-[A-Za-z0-9-]{20,})`, 'g'),
    keywords: ['xoxb-', 'xoxa-', 'xoxp-', 'xoxr-', 'xoxs-', 'xapp-', 'xwfp-', 'xoxe-', 'xoxe.xoxb-', 'xoxe.xoxp-', 'xoxe.xapp-'],
    secret: legacyMeta('secret.slack'),
  },
  { id: 'secret.jwt', cls: 'secret', re: new RegExp(String.raw`${LB}eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`, 'g'), keywords: ['eyj'], secret: legacyMeta('secret.jwt') },
  { id: 'secret.bearer', cls: 'secret', re: new RegExp(String.raw`(?:\b|(?<=\\[nrt]|%[0-9A-Fa-f]{2}))bearer(?:\s+|%20|\+)[A-Za-z0-9._~+/=-]{16,}`, 'gi'), accept: bearerToken, keywords: ['bearer'], secret: legacyMeta('secret.bearer') },
  { id: 'secret.assignment', cls: 'secret', re: /(?:\b|_)(?:api[_-]?key|client[_-]?secret|password|passwd)[ \t]*[:=][ \t]*['"]?[A-Za-z0-9_\-./+=]{12,}/gi, keywords: ['apikey', 'api_key', 'api-key', 'clientsecret', 'client_secret', 'client-secret', 'password', 'passwd'], secret: legacyMeta('secret.assignment') },
];
const LEGACY_CONTEXT_IDS = new Set(['secret.bearer', 'secret.assignment']);

/** PII, financial and PHI detectors. Those with keywords are gated by the prefilter; digit shapes always run. */
export const NON_SECRET_DETECTORS: readonly Detector[] = [
  { id: 'pii.email', cls: 'pii', re: /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, keywords: ['@'] },
  { id: 'pii.ssn', cls: 'pii', re: /\b\d{3}-\d{2}-\d{4}\b/g },
  // Phone numbers (10–12 digits) and card numbers (13–19 digits) share a shape; digit count tells them apart.
  { id: 'pii.phone', cls: 'pii', re: DIGIT_RUN, accept: (m) => digitsBetween(m, 10, 12) },
  { id: 'financial.iban', cls: 'financial', re: /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g },
  { id: 'financial.card', cls: 'financial', re: DIGIT_RUN, accept: (m) => digitsBetween(m, 13, 19) },
  { id: 'phi.mrn', cls: 'phi', re: /\b(?:MRN|medical record (?:number|no\.?))\s*[:#]?\s*[A-Z0-9-]{5,}/gi, keywords: ['mrn', 'medical record '] },
  { id: 'phi.npi', cls: 'phi', re: /\bNPI\s*[:#]?\s*\d{10}\b/gi, keywords: ['npi'] },
  { id: 'phi.dea', cls: 'phi', re: /\bDEA\s*[:#]?\s*[ABFGMPRX][A-Z]\d{7}\b/g, keywords: ['dea'] },
  { id: 'phi.icd10', cls: 'phi', re: /\b(?:ICD-?10|diagnosis code|dx)\s*[:#]?\s*[A-TV-Z]\d{2}(?:\.\d{1,4})?\b/gi, keywords: ['icd10', 'icd-10', 'diagnosis code', 'dx'] },
  { id: 'phi.context', cls: 'phi', re: /\b(?:diagnosed with|diagnosis of|prescribed|prescription for|patient (?:id|name|dob)|blood type|HIV[- ]positive|hepatitis [ABC]|chemotherapy|psychiatric (?:history|evaluation))\b/gi, keywords: ['diagnos', 'prescri', 'patient ', 'blood type', 'hiv', 'hepatitis ', 'chemotherapy', 'psychiatric '] },
];

/**
 * Every built-in detector: provider-prefixed secrets (catalog, then legacy),
 * context secrets (catalog, then legacy), then PII, financial and PHI. The
 * engine ranks overlapping secrets by confidence first and by this order
 * second. The OSS proxy and the tenant DLP profile both start from
 * this list.
 */
export const BUILTIN_DETECTORS: readonly Detector[] = [
  ...SECRET_CATALOG_DETECTORS.filter((d) => !CONTEXT_SECRET_RULE_IDS.has(d.id)),
  ...LEGACY_SECRET_DETECTORS.filter((d) => !LEGACY_CONTEXT_IDS.has(d.id)),
  ...SECRET_CATALOG_DETECTORS.filter((d) => CONTEXT_SECRET_RULE_IDS.has(d.id)),
  ...LEGACY_SECRET_DETECTORS.filter((d) => LEGACY_CONTEXT_IDS.has(d.id)),
  ...NON_SECRET_DETECTORS,
];

export const BUILTIN_DATA_CLASSES: readonly BuiltinDataClass[] = ['pii', 'secret', 'financial', 'phi'];

/**
 * What a built-in secret detector says about every value it finds (confidence, class,
 * provider hosts), before the context refinements; `UNKNOWN_SECRET`'s strictest case for a
 * detector this catalog does not know (a tenant class, a token from a newer hook). Exemptions read
 * it when they are created: the stored class and the allowed-host check come from the catalog,
 * never from the request.
 */
export function secretMetaForDetector(detectorId: string): SecretMeta & { known: boolean } {
  const d = BUILTIN_DETECTORS.find((x) => x.id === detectorId && x.cls === 'secret');
  const meta: SecretMeta | undefined = d?.secret ?? (d?.rule ? { confidence: d.rule.confidence, secretClass: d.rule.secretClass, providerHosts: d.rule.providerHosts } : SECRET_CLASS_TABLE[detectorId]);
  return meta ? { confidence: meta.confidence, secretClass: meta.secretClass, providerHosts: meta.providerHosts, known: Boolean(d) } : { confidence: 'high', secretClass: 'live', providerHosts: [], known: false };
}

/** Sorted, de-duplicated data classes found anywhere in `value` (`scanValue` also says whether a limit was hit). */
export function classifyArguments(value: unknown, detectors: readonly Detector[] = BUILTIN_DETECTORS): string[] {
  return scanValue(value, detectors).classes;
}

/**
 * Every non-overlapping finding in `text`, earliest first. Secrets claim their
 * spans first; among the rest the earlier start wins, then the longer span.
 * Only the first `SCAN_LIMIT` characters are scanned (`scanString` reports
 * when that cut anything).
 */
export function scanText(text: string, detectors: readonly Detector[] = BUILTIN_DETECTORS): TextFinding[] {
  return scanString(text, detectors).findings;
}

export interface RedactOptions {
  /** Only redact these classes (default: every class the detectors know). */
  classes?: ReadonlySet<string>;
  /** The replacement for one finding; `value` is the detected value (`findingValue`), which a fingerprint covers. */
  mask?: (finding: TextFinding, value: string) => string;
  /**
   * What happens to text past the scan limit: `keep` (the default) leaves it as
   * it was, so a forwarded value is unchanged and the caller acts on
   * `limitExceeded`; `mask` replaces it with `[UNSCANNED]`, so evidence never
   * holds text no detector looked at.
   */
  unscanned?: 'keep' | 'mask';
}

export interface RedactedText {
  text: string;
  classes: string[];
  redactions: number;
  /** Part of the text was past the scan limit. */
  limitExceeded: boolean;
}

/** What replaces text no detector scanned, with `unscanned: 'mask'`. */
export const UNSCANNED_MASK = '[UNSCANNED]';

const defaultMask = (f: TextFinding) => `[REDACTED:${f.cls}]`;

function redactWithBudget(text: string, detectors: readonly Detector[], opts: RedactOptions, budget: ScanBudget): RedactedText {
  const scan = scanString(text, detectors, budget);
  const classesToMask = opts.classes;
  const findings = classesToMask ? scan.findings.filter((f) => classesToMask.has(f.cls)) : scan.findings;
  // Only text past what was scanned is unscanned; past the budget a string still gets LEAF_FLOOR characters.
  const cut = scan.scanned < text.length;
  const tail = cut && opts.unscanned === 'mask' ? UNSCANNED_MASK : text.slice(scan.scanned);
  if (findings.length === 0) return { text: cut ? text.slice(0, scan.scanned) + tail : text, classes: [], redactions: 0, limitExceeded: scan.limitExceeded };
  const mask = opts.mask ?? defaultMask;
  let out = '';
  let cursor = 0;
  const classes = new Set<string>();
  for (const f of findings) {
    out += text.slice(cursor, f.start) + mask(f, findingValue(text, f));
    cursor = f.end;
    classes.add(f.cls);
  }
  out += text.slice(cursor, scan.scanned) + tail;
  return { text: out, classes: [...classes].sort(), redactions: findings.length, limitExceeded: scan.limitExceeded };
}

/** `text` with every matching span masked, from the same full scan as `scanText`. */
export function redactText(text: string, detectors: readonly Detector[] = BUILTIN_DETECTORS, opts: RedactOptions = {}): RedactedText {
  return redactWithBudget(text, detectors, opts, newScanBudget());
}

export interface RedactedValue {
  value: unknown;
  classes: string[];
  redactions: number;
  /** Part of the value was past the scan limit or deeper than redaction walks (`[truncated]`). */
  limitExceeded: boolean;
}

/** Containers deeper than this become `[truncated]` in redacted output (deeper than `MAX_SCAN_DEPTH`, so evidence keeps a little more shape). */
const REDACT_MAX_DEPTH = Math.max(MAX_SCAN_DEPTH, 8);

/**
 * Deep copy of `value` with every matching span masked, object keys included
 * (a masked key that collides with another gets a `#2`, `#3`… suffix). Numbers
 * that classify (a card number) become the mask. All strings share one scan
 * budget, each still scanned for at least `LEAF_FLOOR` characters.
 */
export function redactValue(value: unknown, detectors: readonly Detector[] = BUILTIN_DETECTORS, opts: RedactOptions = {}): RedactedValue {
  const classes = new Set<string>();
  let redactions = 0;
  let limitExceeded = false;
  const budget = newScanBudget();
  const text = (s: string): RedactedText => {
    const r = redactWithBudget(s, detectors, opts, budget);
    for (const c of r.classes) classes.add(c);
    redactions += r.redactions;
    if (r.limitExceeded) limitExceeded = true;
    return r;
  };
  const walk = (v: unknown, depth: number): unknown => {
    if (v === null || v === undefined) return v;
    if (typeof v === 'string') return text(v).text;
    if (typeof v === 'number' || typeof v === 'boolean') {
      const r = text(String(v));
      return r.redactions === 0 && !(r.limitExceeded && opts.unscanned === 'mask') ? v : r.text;
    }
    if (depth > REDACT_MAX_DEPTH) {
      limitExceeded = true;
      return '[truncated]';
    }
    if (Array.isArray(v)) return v.map((x) => walk(x, depth + 1));
    if (typeof v === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
        // Keys are scanned and masked too (an agent controls them), in the order the scans visit them.
        let key = k.length > 0 ? text(k).text : k;
        if (key !== k || Object.prototype.hasOwnProperty.call(out, key)) {
          for (let n = 2; Object.prototype.hasOwnProperty.call(out, key); n++) key = `${key.replace(/#\d+$/, '')}#${n}`;
        }
        out[key] = walk(x, depth + 1);
      }
      return out;
    }
    return v;
  };
  const out = walk(value, 0);
  return { value: out, classes: [...classes].sort(), redactions, limitExceeded };
}

export type TransmissionRedaction =
  | { ok: true; value: unknown; classes: string[]; redactions: number }
  | { ok: false; reason: 'scan-incomplete' | 'scan-failed' };

/**
 * Redact a value intended to leave the current process. Unlike `redactValue`,
 * this helper never returns a value when any portion was outside scan bounds
 * or when a detector fails. Existing callers that rely on partial previews
 * should keep using `redactValue` and inspect `limitExceeded`.
 */
export function redactForTransmission(value: unknown, detectors: readonly Detector[] = BUILTIN_DETECTORS, opts: RedactOptions = {}): TransmissionRedaction {
  try {
    const result = redactValue(value, detectors, { ...opts, unscanned: 'mask' });
    if (result.limitExceeded) return { ok: false, reason: 'scan-incomplete' };
    return { ok: true, value: result.value, classes: result.classes, redactions: result.redactions };
  } catch {
    return { ok: false, reason: 'scan-failed' };
  }
}

// ---------------------------------------------------------------------------
// Labels: where a key was found, never what it is (QA DH-A9b)
// ---------------------------------------------------------------------------

const LABEL_MASK = '[REDACTED:secret]';
/** What may stay after a credential name in a label: an earlier mask, or a reference to an environment variable. */
const LABEL_KEEP = /^(?:\[(?:REDACTED:[a-z]+|UNSCANNED)\]|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[A-Za-z_][A-Za-z0-9_]*%)$/;
const LABEL_CRED = String.raw`(?:auth|token|passw(?:or)?d|pwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|credential)`;
/** `scheme://user:password@` (the password is masked) or `scheme://<16+ characters>@` (a token as the user name). */
const LABEL_USERINFO = /\b([a-z][a-z0-9+.-]{0,30}:\/\/)([^\s/?#@]{1,256})@/gi;
/** A credential-named key and its value: `_authToken=…`, `NPM_TOKEN=…`, `password: …`, `"api_key":"…"`, `Authorization: Bearer …`, `--token=…`. */
const LABEL_ASSIGNMENT = new RegExp(String.raw`(?<![A-Za-z0-9_.\-])(["']?)([A-Za-z0-9_.\-]{0,80}${LABEL_CRED}[A-Za-z0-9_.\-]{0,80})\1([ \t]*)([:=])([ \t]*)(["']?)((?:bearer|basic|token)[ \t]+)?(\[[A-Z]+(?::[a-z]+)?\]|[^\s"',;)}\]]+)`, 'gi');
/** A command-line flag and its value: `--token abc`, `--db-password abc`. */
const LABEL_FLAG = /(?<![A-Za-z0-9_-])(--?[A-Za-z0-9-]{0,40}(?:auth|token|passw(?:or)?d|pwd|secret|api-?key|access-?key|private-?key|credential)[A-Za-z0-9-]{0,40})([ \t]+)(["']?)([^\s"']+)/gi;
/** `-u user:password` (curl and friends). */
const LABEL_USER_FLAG = /(?<![A-Za-z0-9_-])(-u|--user)([ \t]+|=)(["']?)([^\s:"']{1,128}):([^\s"']+)/g;
/** A netrc entry's `password <value>`. */
const LABEL_PASSWORD_WORD = /(?<![A-Za-z0-9_.-])(password|passwd)([ \t]+)(?![:=])([^\s"']+)/gi;
/** A fingerprint token a caller's own scan wrote (the CLI's printed form). */
const LABEL_FINGERPRINT_TOKEN = /(⟦secret:[^⟦⟧\s]{1,160}⟧)/;

const notMasked = (m: string) => !m.includes('[REDACTED:') && !m.includes('[UNSCANNED]');
let labelDetectors: readonly Detector[] | null = null;
/**
 * Every built-in secret detector's own pattern, without the checks that let a match pass as a placeholder, a word or
 * a low-entropy value (a catalog rule's placeholder check, entropy, stopwords, allow list and validator, and the
 * legacy placeholder check). The whole match is masked. Built on first use (the hook never calls it).
 */
function labelSecretDetectors(): readonly Detector[] {
  return labelDetectors ??= [...SECRET_CATALOG_DETECTORS, ...LEGACY_SECRET_DETECTORS].map((d) => {
    const accept = d.accept;
    const maxLength = d.rule ? d.rule.maxLength : d.maxLength;
    return { id: d.id, cls: 'secret', re: d.re, keywords: d.keywords, accept: accept ? (m: string) => notMasked(m) && accept(m) : notMasked, ...(maxLength ? { maxLength } : {}) };
  });
}

/**
 * A location label (a path, a config entry, a URL or a command) with every credential value masked. A label says
 * where a key was found, never what it is, so after the caller's own scan (`redactText`, or the CLI's redactor) it
 * gets a strict pass with no exemption (QA DH-A9b: a fixture token made of one repeated character passed the shared
 * catalog's placeholder rule and stayed in the inventory):
 *
 *   - the value after a credential-named key (`_authToken=`, `NPM_TOKEN=`, `password:`, `Authorization: Bearer`),
 *     a credential-named flag (`--token abc`), `-u user:password`, a netrc `password <value>`, and a URL's userinfo
 *     password (or a 16+ character user name) is masked, whatever it looks like; an environment reference
 *     (`${NPM_TOKEN}`) and an earlier mask stay;
 *   - then every built-in secret detector's pattern runs without its placeholder, entropy, stopword, allow-list or
 *     validator checks (`labelSecretDetectors`).
 *
 * `path:line` and `host:port` are left alone (`secrets.yaml:22`, `auth.example.com:8443`), and so is a fingerprint
 * token the caller's own scan wrote (`⟦secret:<detector>:<fingerprint>⟧`, the CLI's printed form; the server's
 * `redactText` has already turned any into a mask). Masks read `[REDACTED:secret]`. Never throws: on an internal
 * error the whole label is withheld.
 */
export function maskLabelSecrets(label: string): string {
  try {
    // Odd parts are fingerprint tokens: kept as written.
    return label.split(LABEL_FINGERPRINT_TOKEN).map((part, i) => (i % 2 === 1 ? part : maskLabelPart(part))).join('');
  } catch {
    return '(label withheld)';
  }
}

/** The strict pass over one part of a label (no fingerprint token in it). */
function maskLabelPart(label: string): string {
  if (label === '') return label;
  let s = label.replace(LABEL_USERINFO, (m: string, scheme: string, info: string) => {
    const i = info.indexOf(':');
    if (i < 0) return info.length >= 16 && !LABEL_KEEP.test(info) ? `${scheme}${LABEL_MASK}@` : m;
    const pass = info.slice(i + 1);
    return !pass || LABEL_KEEP.test(pass) ? m : `${scheme}${info.slice(0, i)}:${LABEL_MASK}@`;
  });
  s = s.replace(LABEL_ASSIGNMENT, (m: string, q: string, key: string, s1: string, sep: string, s2: string, vq: string, scheme: string | undefined, value: string) => {
    // A file and line or a host and port is not an assignment: `secrets.yaml:22`, `auth.example.com:8443`, `oauth://`.
    if (sep === ':' && !s1 && !s2 && !q && !vq && !scheme && (key.includes('.') || value.startsWith('//'))) return m;
    if (LABEL_KEEP.test(value)) return m;
    return `${q}${key}${q}${s1}${sep}${s2}${vq}${scheme ?? ''}${LABEL_MASK}`;
  });
  s = s.replace(LABEL_FLAG, (m: string, flag: string, sp: string, vq: string, value: string) => (value.startsWith('-') || LABEL_KEEP.test(value) ? m : `${flag}${sp}${vq}${LABEL_MASK}`));
  s = s.replace(LABEL_USER_FLAG, (m: string, flag: string, sp: string, vq: string, user: string, pass: string) => (!notMasked(m) || LABEL_KEEP.test(pass) ? m : `${flag}${sp}${vq}${user}:${LABEL_MASK}`));
  s = s.replace(LABEL_PASSWORD_WORD, (m: string, word: string, sp: string, value: string) => (LABEL_KEEP.test(value) ? m : `${word}${sp}${LABEL_MASK}`));
  // A catalog pattern takes the character before a token with it (`=npm_…`, ` ghp_…`): that character stays.
  return redactText(s, labelSecretDetectors(), { unscanned: 'mask', mask: (_f, value) => `${/^[\s=:"'/]/.exec(value)?.[0] ?? ''}${LABEL_MASK}` }).text;
}

/** True when `text` holds anything `maskLabelSecrets` masks: a credential sent in a field meant for an id. */
export function labelHasSecret(text: string): boolean {
  return maskLabelSecrets(text) !== text;
}

export interface DetectorSpec {
  id: string;
  cls: string;
  kind: 'regex' | 'keyword';
  pattern: string;
}

export type CompiledDetector = { ok: true; detector: Detector } | { ok: false; error: string };

const MAX_PATTERN = 300;
const PROBE = `${'lorem ipsum 4111 1111 1111 1111 jane@example.com sk_live_abcdefghijklmnop '.repeat(40)}${'a'.repeat(1000)}`;
const PROBE_BUDGET_MS = 25;

/** Compile a tenant-defined detector. Rejects unparsable, oversized, or pathologically slow patterns. */
export function compileDetector(spec: DetectorSpec): CompiledDetector {
  if (!spec.pattern || spec.pattern.length > MAX_PATTERN) return { ok: false, error: `pattern must be 1–${MAX_PATTERN} characters` };
  let re: RegExp;
  try {
    re = spec.kind === 'keyword' ? new RegExp(`\\b${spec.pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'gi') : new RegExp(spec.pattern, 'gi');
  } catch (err) {
    return { ok: false, error: `invalid regex: ${(err as Error).message}` };
  }
  const started = performance.now();
  re.lastIndex = 0;
  let guard = 0;
  while (re.exec(PROBE) !== null && guard < 10_000) { guard += 1; if (re.lastIndex === 0) break; }
  if (performance.now() - started > PROBE_BUDGET_MS) return { ok: false, error: 'pattern is too slow (backtracking); simplify it' };
  return { ok: true, detector: { id: spec.id, cls: spec.cls, re } };
}
