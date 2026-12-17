/**
 * Safe data access: the pure half.
 *
 * An agent that needs production Postgres gets a masked view: classified columns (names, emails, card numbers, …)
 * are masked inside the database, everything else is the real value. This module builds the SQL; the tenant
 * service (`packages/tenant/src/safe-data.ts`) runs it over the broker's admin connection and records the result.
 *
 * Three guarantees come from the SQL itself, not from code that runs after a query:
 *
 *   1. **Masking happens in the database.** The masked schema holds one `security_barrier` view per table. Each view
 *      selects every kept column as it is and every classified column through a masking expression, so a masked
 *      value is computed by Postgres and the raw value never leaves it. The views are owned by the admin role that
 *      created them, so they read the base tables with the owner's privileges.
 *   2. **The reader never touches a base table.** The reader role (`NOLOGIN`) gets `USAGE` on the masked schema and
 *      `SELECT` on its views, nothing else. The broker's scoped login role is a member of it (`INHERIT TRUE, SET
 *      FALSE`, packages/broker/src/postgres-role.ts), so an agent holds only the reader's rights. `verifySql` checks the
 *      reader has no privilege on any base table in scope, including through `PUBLIC` grants or other memberships.
 *   3. **Suggestions never move values.** Column classification reads names and, optionally, a bounded sample. The
 *      sample query (`sampleSql`) counts pattern matches inside Postgres and returns counts only: no sampled value
 *      reaches Govern Agents.
 *
 * Pseudonyms (`pseudonym`) are a keyed SHA-256 of the value, with the key in a table of the masked schema that only
 * the owner can read: the same email gives the same pseudonym in every table, so joins and "is this the same
 * customer" questions still work, and nobody without the key can reverse or test a guess.
 *
 * Identifiers from the customer's catalog are always quoted (`quoteIdentifier`); masking labels and regular
 * expressions are constants of this module and contain no backslash, so the SQL is the same under any
 * `standard_conforming_strings`. The whole apply script is one `DO` block: it is one statement (the broker's admin
 * connection runs one statement per call) and runs in one transaction, so a failure leaves the previous views.
 *
 * Pure: no I/O, no imports. Docs: docs/dev/safe-data-access.md.
 */

/** The DLP classes a column can carry (`BUILTIN_DATA_CLASSES` in ./classify.ts). */
export const SAFE_DATA_CLASSES = ['pii', 'financial', 'secret', 'phi'] as const;
export type SafeDataClass = (typeof SAFE_DATA_CLASSES)[number];

/**
 * How a column reaches a masked reader:
 *   keep          the real value (a column confirmed as not sensitive);
 *   redact        a fixed label (`[pii]`) for a text column, NULL otherwise;
 *   partial       text only: everything but the last four characters starred (values of eight characters or
 *                 fewer are fully starred); other types are redacted;
 *   email-domain  text only: `***@example.com`; other types are redacted;
 *   pseudonym     `p_` and 16 hex of a keyed SHA-256 of the value: stable across tables, not reversible;
 *   year          dates and timestamps truncated to the year; other types are redacted;
 *   null          always NULL, with the column's type;
 *   hide          the column is left out of the view.
 */
export const MASK_STRATEGIES = ['keep', 'redact', 'partial', 'email-domain', 'pseudonym', 'year', 'null', 'hide'] as const;
export type MaskStrategy = (typeof MASK_STRATEGIES)[number];

/** The strategies that mask (everything but `keep`). */
export function strategyMasks(strategy: MaskStrategy): boolean {
  return strategy !== 'keep';
}

/** Default strategy per class (the plan catalog's default; a tenant may change it). */
export const DEFAULT_CLASS_STRATEGIES: Readonly<Record<SafeDataClass, MaskStrategy>> = Object.freeze({
  pii: 'pseudonym',
  financial: 'partial',
  secret: 'redact',
  phi: 'redact',
});

/** Postgres type categories (`pg_type.typcategory`) the expressions care about: `S` string, `D` date/time. */
export type TypeCategory = string;

// ---------------------------------------------------------------------------
// Identifiers
// ---------------------------------------------------------------------------

/** Postgres's identifier length (NAMEDATALEN - 1). */
export const MAX_IDENTIFIER_BYTES = 63;

/** A quoted identifier for any name from the customer's catalog: `"` doubled, NUL refused, at most 63 bytes. */
export function quoteIdentifier(name: string): string {
  if (typeof name !== 'string' || name.length === 0) throw new Error('an identifier cannot be empty');
  if (name.includes('\u0000')) throw new Error('an identifier cannot contain NUL');
  if (new TextEncoder().encode(name).length > MAX_IDENTIFIER_BYTES) throw new Error('an identifier is longer than 63 bytes');
  return `"${name.replaceAll('"', '""')}"`;
}

/** The names Govern Agents itself creates (the masked schema, the reader role): lower-case identifiers only. */
export const OWN_IDENTIFIER_RE = /^[a-z_][a-z0-9_]{0,62}$/;

export function assertOwnIdentifier(name: string, what: string): void {
  if (!OWN_IDENTIFIER_RE.test(name)) throw new Error(`${what} must be a lower-case identifier (letters, digits, underscore; at most 63)`);
}

/** A string literal for a name that already passed `OWN_IDENTIFIER_RE` (no quote can occur). */
function ownLiteral(name: string): string {
  if (!OWN_IDENTIFIER_RE.test(name)) throw new Error(`invalid identifier: ${name}`);
  return `'${name}'`;
}

/** A string literal for a catalog name (quotes doubled; NUL refused). Used only in catalog lookups. */
export function quoteLiteral(value: string): string {
  if (value.includes('\u0000')) throw new Error('a literal cannot contain NUL');
  return `'${value.replaceAll("'", "''")}'`;
}

/**
 * The view name for a base table: `<schema>__<table>`, cut to fit, with a short hash when cut or when names could
 * collide. `a__b.c` and `a.b__c` would both be `a__b__c`: whenever the `__` split is ambiguous
 * (a name containing `__`, a schema ending in `_` or a table starting with `_`), the hash of `<schema>.<table>` is added.
 */
export function maskedViewName(schema: string, table: string): string {
  const plain = `${schema}__${table}`;
  const ambiguous = schema.includes('__') || table.includes('__') || schema.endsWith('_') || table.startsWith('_');
  if (!ambiguous && new TextEncoder().encode(plain).length <= MAX_IDENTIFIER_BYTES) return plain;
  const tag = shortHash(ambiguous ? `${schema}.${table}` : plain);
  let head = plain;
  while (new TextEncoder().encode(`${head}_${tag}`).length > MAX_IDENTIFIER_BYTES) head = head.slice(0, -1);
  return `${head}_${tag}`;
}

/** 8 hex of FNV-1a 32: a stable, dependency-free tag for a long name (not a security property). */
function shortHash(s: string): string {
  let h = 0x811c9dc5;
  for (const ch of new TextEncoder().encode(s)) {
    h ^= ch;
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, '0');
}

// ---------------------------------------------------------------------------
// Column-name suggestions
// ---------------------------------------------------------------------------

export interface NameRule {
  /** Detector-style id, the same family as ./classify.ts (`pii.email`, `financial.card`). */
  id: string;
  cls: SafeDataClass;
  /** Matched against the normalised name (`normaliseColumnName`). */
  re: RegExp;
  /** Plain words for the console. */
  label: string;
}

/** `firstName` → `first_name`, `E-Mail` → `e_mail`. */
export function normaliseColumnName(name: string): string {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

/** A name rule's words, each also in its plural (`emails`, `addresses`, `tokens`). */
const t = (alts: string): RegExp => new RegExp(`(?:^|_)(?:${alts})(?:e?s)?(?:$|_)`);

/** Name rules, most specific first. A name matching none has no name suggestion. */
export const COLUMN_NAME_RULES: readonly NameRule[] = [
  { id: 'secret.password', cls: 'secret', re: t('password|passwd|pwd|password_hash|pass_hash|passcode'), label: 'password or password hash' },
  { id: 'secret.token', cls: 'secret', re: t('api_?key|secret|secret_key|client_secret|access_token|refresh_token|auth_token|private_key|otp_secret|totp_secret|session_token|token'), label: 'key, token or secret' },
  { id: 'financial.card', cls: 'financial', re: t('card_?number|card_no|cc_?number|ccn|pan|credit_card|debit_card|card_pan'), label: 'card number' },
  { id: 'financial.cvv', cls: 'financial', re: t('cvv2?|cvc2?|card_security_code|security_code'), label: 'card security code' },
  { id: 'financial.account', cls: 'financial', re: t('iban|account_number|bank_account|account_no|routing_number|sort_code|bsb'), label: 'bank account' },
  { id: 'pii.national-id', cls: 'pii', re: t('ssn|social_security(?:_number)?|national_id|nin|passport(?:_number|_no)?|tax_id|tin|sin|aadhaar|nric|driver_?licen[cs]e(?:_number)?|id_number'), label: 'national or government id' },
  { id: 'pii.email', cls: 'pii', re: t('e_?mail(?:_address)?|mail_address|contact_email|billing_email'), label: 'email address' },
  { id: 'pii.phone', cls: 'pii', re: t('phone(?:_number)?|mobile(?:_number)?|telephone|tel|cell(?:_phone)?|msisdn|fax'), label: 'phone number' },
  { id: 'pii.name', cls: 'pii', re: t('first_?name|last_?name|full_?name|given_?name|family_?name|surname|middle_?name|maiden_?name|legal_?name|contact_?name|customer_?name|display_?name'), label: 'person name' },
  { id: 'pii.dob', cls: 'pii', re: t('dob|date_of_birth|birth_?date|birthday'), label: 'date of birth' },
  { id: 'pii.address', cls: 'pii', re: t('address|street|address_line_?[0-9]?|postcode|postal_code|zip|zip_?code|house_number'), label: 'postal address' },
  { id: 'pii.contact', cls: 'pii', re: t('contact_?info|contact_?details|contact_?data'), label: 'contact details' },
  { id: 'pii.ip', cls: 'pii', re: t('ip|ip_?address|ip_addr|remote_addr|client_ip|last_ip'), label: 'IP address' },
  { id: 'pii.geo', cls: 'pii', re: t('lat|latitude|lng|lon|longitude|geo_?location'), label: 'precise location' },
  { id: 'phi.record', cls: 'phi', re: t('diagnosis|diagnoses|mrn|medical_record(?:_number)?|icd_?10|prescription|medication|blood_type|allergies|health_condition|treatment'), label: 'health record' },
];

/** Table names that make a bare `name` column a person's name. */
const PERSON_TABLE_RE = t('users?|customers?|people|persons?|contacts?|members?|employees?|patients?|clients?|accounts?|profiles?|leads?|subscribers?|students?|staff');

export interface NameSuggestion {
  id: string;
  cls: SafeDataClass;
  label: string;
  /** `high` for an exact rule, `low` for a bare `name` on a person-like table. */
  confidence: 'high' | 'low';
}

/** The class a column's name suggests, or null. */
export function suggestFromName(column: string, table = ''): NameSuggestion | null {
  const n = normaliseColumnName(column);
  for (const rule of COLUMN_NAME_RULES) if (rule.re.test(n)) return { id: rule.id, cls: rule.cls, label: rule.label, confidence: 'high' };
  if ((n === 'name' || n === 'names') && PERSON_TABLE_RE.test(normaliseColumnName(table))) return { id: 'pii.name', cls: 'pii', label: 'person name', confidence: 'low' };
  return null;
}

// ---------------------------------------------------------------------------
// Sample patterns (counted inside Postgres)
// ---------------------------------------------------------------------------

export interface SamplePattern {
  id: string;
  cls: SafeDataClass;
  /**
   * A boolean SQL expression over `v` (the value as text, an already-quoted column reference). Constant text with no
   * backslash: every character class is a bracket, so the expression means the same under any
   * `standard_conforming_strings`.
   */
  sql: (v: string) => string;
  /**
   * The shape anywhere in the value: an email in a sentence, a card number in JSON. Counted for
   * free text and for JSON, arrays and XML (as text). Absent: the shape has no useful unanchored form.
   */
  containsSql?: (v: string) => string;
  label: string;
}

const digits = (v: string) => `length(regexp_replace(${v}, '[^0-9]', '', 'g'))`;

/** The value shapes a sample counts, the same families as ./classify.ts's PII, financial and secret detectors. */
export const SAMPLE_PATTERNS: readonly SamplePattern[] = [
  { id: 'pii.email', cls: 'pii', label: 'email address', sql: (v) => `${v} ~ '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+[.][A-Za-z]{2,}$'`, containsSql: (v) => `${v} ~ '[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+([.][A-Za-z0-9-]+)*[.][A-Za-z]{2,}'` },
  { id: 'pii.ssn', cls: 'pii', label: 'US social security number', sql: (v) => `${v} ~ '^[0-9]{3}-[0-9]{2}-[0-9]{4}$'`, containsSql: (v) => `${v} ~ '(^|[^0-9])[0-9]{3}-[0-9]{2}-[0-9]{4}([^0-9]|$)'` },
  { id: 'pii.phone', cls: 'pii', label: 'phone number', sql: (v) => `${v} ~ '^[+]?[0-9][0-9 ().-]{8,18}[0-9]$' AND ${digits(v)} BETWEEN 10 AND 12`, containsSql: (v) => `${v} ~ '(^|[^0-9])[+][0-9][0-9 ().-]{8,16}[0-9]([^0-9]|$)'` },
  { id: 'pii.ip', cls: 'pii', label: 'IPv4 address', sql: (v) => `${v} ~ '^[0-9]{1,3}([.][0-9]{1,3}){3}$'` },
  { id: 'financial.card', cls: 'financial', label: 'card number', sql: (v) => `${v} ~ '^[0-9][0-9 -]{11,21}[0-9]$' AND ${digits(v)} BETWEEN 13 AND 19`, containsSql: (v) => `${v} ~ '(^|[^0-9])[0-9]{4}([ -]?[0-9]{4}){2}[ -]?[0-9]{1,7}([^0-9]|$)'` },
  { id: 'financial.iban', cls: 'financial', label: 'IBAN', sql: (v) => `${v} ~ '^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$'`, containsSql: (v) => `${v} ~ '(^|[^A-Za-z0-9])[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}([^A-Za-z0-9]|$)'` },
  { id: 'secret.aws-access-key', cls: 'secret', label: 'AWS access key id', sql: (v) => `${v} ~ '^(AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}$'`, containsSql: (v) => `${v} ~ '(AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}'` },
  { id: 'secret.github', cls: 'secret', label: 'GitHub token', sql: (v) => `${v} ~ '^(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})$'`, containsSql: (v) => `${v} ~ '(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})'` },
  { id: 'secret.jwt', cls: 'secret', label: 'JSON web token', sql: (v) => `${v} ~ '^eyJ[A-Za-z0-9_-]{8,}[.]eyJ[A-Za-z0-9_-]{8,}[.][A-Za-z0-9_-]{8,}$'`, containsSql: (v) => `${v} ~ 'eyJ[A-Za-z0-9_-]{8,}[.]eyJ[A-Za-z0-9_-]{8,}[.][A-Za-z0-9_-]{8,}'` },
  { id: 'secret.password-hash', cls: 'secret', label: 'password hash', sql: (v) => `${v} ~ '^([$]2[aby]?[$][0-9]{2}[$]|[$]argon2(id|i|d)[$]|pbkdf2_sha256[$])'` },
  { id: 'secret.private-key', cls: 'secret', label: 'private key', sql: (v) => `${v} ~ '-----BEGIN [A-Z ]*PRIVATE KEY-----'` },
];

/** The most rows a sample may read per table (the tenant setting is bounded by it). */
export const MAX_SAMPLE_ROWS = 10_000;

export interface SampleColumn {
  name: string;
  /**
   * `pg_type.typcategory`. String columns (`S`) are sampled for whole-value shapes and for shapes anywhere in the text;
   * arrays (`A`) and JSON or XML (`U` with `dataType` json, jsonb or xml) as text, for shapes anywhere. A number or date has no PII shape to count.
   */
  category: TypeCategory;
  /** `format_type` of the column. */
  dataType?: string | null;
}

/** Whether a column is sampled for shapes anywhere in its text (see `SampleColumn`). */
export function samplesContents(c: Pick<SampleColumn, 'category' | 'dataType'>): boolean {
  return c.category === 'S' || c.category === 'A' || (c.category === 'U' && /^(jsonb?|xml)\b/.test(c.dataType ?? ''));
}

export interface SampleQuery {
  sql: string;
  /**
   * The result key of each count: `[columnIndex, patternId]` (whole-value), `[columnIndex, patternId, 'contains']`,
   * `[columnIndex, null]` (the non-null count) or `[columnIndex, null, 'distinct']` (distinct values, SD-7).
   */
  keys: Record<string, [number, string | null] | [number, string, 'contains'] | [number, null, 'distinct']>;
}

/**
 * One query per table that returns counts only: the rows read, and per string column its non-null values and the
 * values matching each `SAMPLE_PATTERNS` shape. Every value stays in Postgres. `rows` is clamped to 1..10,000.
 * Null when the table has no string column (nothing to count).
 */
export function sampleSql(schema: string, table: string, columns: readonly SampleColumn[], rows: number): SampleQuery | null {
  // Every column is counted for its non-null and distinct values (SD-7: a small value set is labelled, never coded);
  // only text, JSON, arrays and XML are counted for value shapes.
  const sampled = columns.map((c, i) => ({ c, i }));
  if (!sampled.length) return null;
  const limit = Math.max(1, Math.min(MAX_SAMPLE_ROWS, Math.floor(rows)));
  const keys: SampleQuery['keys'] = {};
  const select: string[] = ['count(*)::int AS "n"'];
  sampled.forEach(({ c, i }) => {
    const v = `s.${quoteIdentifier(`c${i}`)}`;
    keys[`c${i}_nn`] = [i, null];
    select.push(`count(${v})::int AS "c${i}_nn"`);
    keys[`c${i}_nd`] = [i, null, 'distinct'];
    select.push(`count(DISTINCT ${v})::int AS "c${i}_nd"`);
    if (!samplesContents(c)) return;
    SAMPLE_PATTERNS.forEach((p, j) => {
      // Whole-value shapes only for strings; JSON, arrays and XML are never one bare value.
      if (c.category === 'S') {
        keys[`c${i}_p${j}`] = [i, p.id];
        select.push(`count(*) FILTER (WHERE ${p.sql(v)})::int AS "c${i}_p${j}"`);
      }
      if (p.containsSql) {
        keys[`c${i}_q${j}`] = [i, p.id, 'contains'];
        select.push(`count(*) FILTER (WHERE ${p.containsSql(v)})::int AS "c${i}_q${j}"`);
      }
    });
  });
  const inner = sampled.map(({ c, i }) => `${quoteIdentifier(c.name)}::text AS ${quoteIdentifier(`c${i}`)}`).join(', ');
  return { sql: `SELECT ${select.join(', ')} FROM (SELECT ${inner} FROM ${quoteIdentifier(schema)}.${quoteIdentifier(table)} LIMIT ${limit}) AS s`, keys };
}

export interface ColumnSampleStats {
  rows: number;
  nonNull: number;
  /** Matches per pattern id (only patterns with at least one match). */
  matches: Record<string, number>;
  /** Values containing the shape anywhere, per pattern id (only patterns with at least one). */
  contains?: Record<string, number>;
  /** Distinct values among those sampled (SD-7). */
  distinct?: number;
}

/** Read `sampleSql`'s single row back into per-column counts. Unknown or non-numeric fields are ignored. */
export function readSampleRow(query: SampleQuery, row: Record<string, unknown> | undefined, columnCount: number): Array<ColumnSampleStats | null> {
  const out: Array<ColumnSampleStats | null> = Array.from({ length: columnCount }, () => null);
  if (!row) return out;
  const rows = Number(row.n);
  for (const [key, spec] of Object.entries(query.keys)) {
    const [i, pattern] = spec;
    const n = Number(row[key]);
    if (!Number.isFinite(n) || n < 0) continue;
    const stats = (out[i] ??= { rows: Number.isFinite(rows) ? rows : 0, nonNull: 0, matches: {} });
    if (pattern === null && spec[2] === 'distinct') stats.distinct = n;
    else if (pattern === null) stats.nonNull = n;
    else if (n > 0 && spec[2] === 'contains') (stats.contains ??= {})[pattern] = n;
    else if (n > 0) stats.matches[pattern] = n;
  }
  return out;
}

/** A sampled shape counts when it matches at least this share of the non-null values sampled (and at least 3). */
export const SAMPLE_MATCH_SHARE = 0.6;

export interface ColumnSuggestion {
  cls: SafeDataClass | null;
  /** The detector-style id that decided it. */
  detector: string | null;
  strategy: MaskStrategy;
  confidence: 'high' | 'medium' | 'low' | null;
  /** Why, in short fixed phrases (`name: email address`, `sample: email address 18/20`). Never a value. */
  reasons: string[];
}

/** Combine the name and the sample into one suggestion; the strategy is the class's from `strategies`. */
export function suggestColumn(input: { column: string; table: string; category: TypeCategory; dataType?: string | null; sample?: ColumnSampleStats | null }, strategies: Readonly<Record<SafeDataClass, MaskStrategy>> = DEFAULT_CLASS_STRATEGIES): ColumnSuggestion {
  const reasons: string[] = [];
  const byName = suggestFromName(input.column, input.table);
  if (byName) reasons.push(`name: ${byName.label}`);
  let bySample: { id: string; cls: SafeDataClass; label: string; n: number } | null = null;
  const s = input.sample;
  if (s && s.nonNull > 0) {
    for (const p of SAMPLE_PATTERNS) {
      const n = s.matches[p.id] ?? 0;
      if (n >= 3 && n / s.nonNull >= SAMPLE_MATCH_SHARE && (!bySample || n > bySample.n)) bySample = { id: p.id, cls: p.cls, label: p.label, n };
    }
    if (bySample) reasons.push(`sample: ${bySample.label} ${bySample.n}/${s.nonNull}`);
  }
  // A secret-shaped sample outranks a name (a `notes` column full of keys); otherwise the name decides and the sample confirms.
  const pick = bySample && (bySample.cls === 'secret' || !byName) ? { id: bySample.id, cls: bySample.cls } : byName ? { id: byName.id, cls: byName.cls } : null;
  if (!pick) {
    // Free text, JSON or arrays that hold a shape somewhere (below the whole-value share): suggest the
    // class with low confidence, so the column is masked while unconfirmed (the default) and a person reviews it.
    // A secret shape first, then the shape found most often.
    const inside = SAMPLE_PATTERNS.map((p) => ({ id: p.id, cls: p.cls, label: p.label, n: s?.contains?.[p.id] ?? 0 }))
      .filter((x) => x.n >= 1)
      .sort((a, b) => Number(b.cls === 'secret') - Number(a.cls === 'secret') || b.n - a.n)[0] ?? null;
    if (!inside || !s) return { cls: null, detector: null, strategy: 'keep', confidence: null, reasons };
    reasons.push(`sample: contains ${inside.label} ${inside.n}/${s.nonNull}`);
    return { cls: inside.cls, detector: inside.id, strategy: defaultStrategyFor(inside.cls, inside.id, input.category, strategies, input.dataType), confidence: 'low', reasons };
  }
  const agree = Boolean(byName && bySample && byName.cls === bySample.cls);
  const confidence = agree ? 'high' : byName && byName.confidence === 'high' ? 'medium' : bySample ? 'medium' : 'low';
  return { cls: pick.cls, detector: pick.id, strategy: defaultStrategyFor(pick.cls, pick.id, input.category, strategies, input.dataType), confidence, reasons };
}

/** The class's strategy, with two refinements: a card security code is always NULL, a date of birth keeps its year. */
export function defaultStrategyFor(cls: SafeDataClass, detector: string | null, category: TypeCategory, strategies: Readonly<Record<SafeDataClass, MaskStrategy>> = DEFAULT_CLASS_STRATEGIES, dataType?: string | null): MaskStrategy {
  if (detector === 'financial.cvv') return 'null';
  if (detector === 'pii.dob' && truncatesToYear(category, dataType ?? 'date') && strategies.pii === 'pseudonym') return 'year';
  return strategies[cls];
}

// ---------------------------------------------------------------------------
// Stable codes: scopes, join groups and small value sets
// ---------------------------------------------------------------------------

/**
 * The stable-code scheme. 1: one key for every column (codes comparable across columns and tables). 2: a key per
 * column, shared only within a join group the customer confirmed, and small value sets labelled instead of coded.
 * Moving from 1 to 2 changes every stable code once (audited on the apply that does it).
 */
export const PSEUDONYM_SCHEME = 2;

/** A join group's name: lower case, as a Postgres identifier. */
export const JOIN_GROUP_RE = /^[a-z][a-z0-9_]{0,62}$/;

/** The scope a pseudonymised column's key is derived from: its join group, else the column itself. */
export function pseudonymScope(c: { schema: string; table: string; column: string; joinGroup?: string | null }): string {
  if (c.joinGroup) {
    if (!JOIN_GROUP_RE.test(c.joinGroup)) throw new Error('a join group is a lower-case identifier');
    return `join:${c.joinGroup}`;
  }
  return `col:${c.schema}.${c.table}.${c.column}`;
}

/** The default distinct-value count below which a sampled column is a small value set (the tenant setting overrides). */
export const DEFAULT_SMALL_DOMAIN_THRESHOLD = 100;

const SMALL_NAME_RULES: ReadonlyArray<{ re: RegExp; reason: string }> = [
  { re: /(?:^|_)last_?(?:4|four)(?:$|_)|(?:^|_)last4|(?:^|_)l4(?:$|_)/, reason: 'last four digits' },
  { re: /(?:^|_)(?:birth_?)?year(?:$|_)|(?:^|_)yob(?:$|_)|(?:^|_)year_of_birth(?:$|_)/, reason: 'a year' },
  { re: /(?:^|_)(?:gender|sex)(?:$|_)/, reason: 'gender' },
];

/**
 * Whether a column is a small value set, so a stable code could be brute-forced through any write path (a sign-up
 * form, a profile update): its strategy `pseudonym` becomes a fixed label (SD-7). From its shape (an enum or boolean
 * type; a last-four, year or gender column) or from the sample: fewer distinct values than `threshold` that repeat
 * (at most half as many distinct values as non-null ones, so a small table of unique ids is not mistaken for one).
 * `threshold` 0 turns the sample rule off. Pure.
 */
export function smallDomainReason(c: { column: string; category: TypeCategory; dataType?: string | null; sampleDistinct?: number | null; sampleNonNull?: number | null }, threshold: number): string | null {
  if (c.category === 'E') return 'an enum';
  if (c.category === 'B') return 'a boolean';
  const name = normaliseColumnName(c.column);
  for (const rule of SMALL_NAME_RULES) if (rule.re.test(name)) return rule.reason;
  const distinct = c.sampleDistinct ?? null;
  const nonNull = c.sampleNonNull ?? null;
  if (threshold > 0 && distinct !== null && nonNull !== null && nonNull > 0 && distinct < threshold && distinct * 2 <= nonNull) return `${distinct} distinct values sampled`;
  return null;
}

/**
 * The foreign keys among the named schemas, one row per column pair (`schema_name`, `table_name`, `column_name`, and
 * the `ref_*` it references), for join-group suggestions. Read only.
 */
export function foreignKeysSql(schemas: readonly string[]): string {
  if (!schemas.length) throw new Error('name at least one schema');
  const list = schemas.map(quoteLiteral).join(', ');
  return [
    'SELECT ns.nspname AS schema_name, cl.relname AS table_name, a.attname AS column_name,',
    '       nt.nspname AS ref_schema, ct.relname AS ref_table, af.attname AS ref_column',
    'FROM pg_catalog.pg_constraint co',
    'JOIN pg_catalog.pg_class cl ON cl.oid = co.conrelid JOIN pg_catalog.pg_namespace ns ON ns.oid = cl.relnamespace',
    'JOIN pg_catalog.pg_class ct ON ct.oid = co.confrelid JOIN pg_catalog.pg_namespace nt ON nt.oid = ct.relnamespace',
    'CROSS JOIN LATERAL unnest(co.conkey, co.confkey) AS k(attnum, refnum)',
    'JOIN pg_catalog.pg_attribute a ON a.attrelid = co.conrelid AND a.attnum = k.attnum',
    'JOIN pg_catalog.pg_attribute af ON af.attrelid = co.confrelid AND af.attnum = k.refnum',
    `WHERE co.contype = 'f' AND ns.nspname IN (${list}) AND nt.nspname IN (${list})`,
    'LIMIT 20000',
  ].join('\n');
}

// ---------------------------------------------------------------------------
// Masking expressions and the apply script
// ---------------------------------------------------------------------------

export const SOURCE_ALIAS = 'sy_src';
export const KEY_ALIAS = 'sy_key';
/** The owner-only table in the masked schema that holds the pseudonym key. */
export const KEY_TABLE = '_swayantra_key';
/** The comment every Govern Agents view carries, so a re-apply drops only its own views. */
export const VIEW_COMMENT_PREFIX = 'swayantra masked view of ';
const PROFILE_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * A view's comment: `swayantra masked view of <schema>.<table> (profile <id>)`. The profile id lets
 * a re-apply drop only its own profile's views when two profiles share a masked schema; a view from before profile
 * ids (no suffix) is still treated as the applying profile's.
 */
export function viewComment(schema: string, table: string, profileId?: string | null): string {
  if (profileId && !PROFILE_ID_RE.test(profileId)) throw new Error('the profile id must be a uuid');
  return `${VIEW_COMMENT_PREFIX}${schema}.${table}${profileId ? ` (profile ${profileId})` : ''}`;
}

/** Types `year` truncates (`date_trunc` has no overload for a bare time of day). */
export function truncatesToYear(category: TypeCategory, dataType: string | null | undefined): boolean {
  return category === 'D' && /^(date|timestamp)\b/.test(dataType ?? '');
}

/** The SQL a masked column is selected through (never `hide`, which leaves the column out). */
export function maskExpression(column: string, category: TypeCategory, strategy: Exclude<MaskStrategy, 'hide'>, cls: SafeDataClass | null, dataType?: string | null, scope?: string): string {
  const c = `${SOURCE_ALIAS}.${quoteIdentifier(column)}`;
  const label = `'[${cls ?? 'masked'}]'`;
  const nullOfType = `(CASE WHEN false THEN ${c} END)`;
  const text = category === 'S';
  switch (strategy) {
    case 'keep':
      return c;
    case 'null':
      return nullOfType;
    case 'redact':
      return text ? `(CASE WHEN ${c} IS NULL THEN NULL ELSE ${label} END)` : nullOfType;
    case 'partial':
      return text
        ? `(CASE WHEN ${c} IS NULL THEN NULL WHEN length(${c}::text) <= 8 THEN repeat('*', length(${c}::text)) ELSE repeat('*', length(${c}::text) - 4) || right(${c}::text, 4) END)`
        : nullOfType;
    case 'email-domain':
      return text ? `(CASE WHEN ${c} IS NULL THEN NULL WHEN position('@' in ${c}::text) > 0 THEN '***@' || split_part(${c}::text, '@', 2) ELSE '***' END)` : nullOfType;
    case 'pseudonym': {
      // SD-7: the stable code is keyed per scope. The scope's key is derived from the profile's secret key inside
      // Postgres (sha256(k || ':' || scope)), so each column (or join group) has its own key and codes of different
      // scopes cannot be compared; columns of one join group share a scope, so their codes match and joins work.
      const scopeKey = `encode(sha256(convert_to(${KEY_ALIAS}.k || ':' || ${quoteLiteral(scope ?? `col:${column}`)}, 'UTF8')), 'hex')`;
      return `(CASE WHEN ${c} IS NULL THEN NULL ELSE 'p_' || left(encode(sha256(convert_to(${scopeKey} || ':' || ${c}::text, 'UTF8')), 'hex'), 16) END)`;
    }
    case 'year':
      if (!truncatesToYear(category, dataType)) return nullOfType;
      // SD-12: a timestamptz is truncated in UTC, never in the reader's session time zone (which the reader can set to
      // probe a value near a year boundary); the result stays a timestamptz.
      return /^timestamp(\(\d\))? with time zone/.test(dataType ?? '') ? `(date_trunc('year', ${c} AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')` : `date_trunc('year', ${c})`;
  }
}

export interface MaskedColumn {
  name: string;
  /** SD-7: the confirmed join group of a pseudonymised column (its code matches the group's other columns). */
  joinGroup?: string | null;
  category: TypeCategory;
  /** `format_type` of the column (`timestamp with time zone`); decides whether `year` applies. */
  dataType?: string | null;
  strategy: MaskStrategy;
  cls: SafeDataClass | null;
}

export interface MaskedTable {
  schema: string;
  table: string;
  columns: readonly MaskedColumn[];
}

export interface ApplyPlanInput {
  maskedSchema: string;
  readerRole: string;
  tables: readonly MaskedTable[];
  /** Views of an earlier apply that are no longer wanted (from `existingViewsSql`); dropped. */
  dropViews?: readonly string[];
  /**
   * The profile was applied before (its reader role is fixed at creation, so an earlier apply created it): mark an
   * existing reader that carries no comment yet as Govern Agents', provided it cannot log in, is no superuser and is not a
   * built-in `pg_` role. A role Govern Agents did not create stays unmarked, and verify reports it (`reused-role`).
   */
  adoptUnmarkedRole?: boolean;
  /** The profile applying: its id goes in each view's comment (`viewComment`). */
  profileId?: string | null;
}

/** The comment the apply puts on the reader role it creates; verify reports a reader without it (`reused-role`). */
export const READER_ROLE_COMMENT = 'swayantra masked reader';

export interface ApplyPlan {
  /** One statement (a `DO` block): runs in one transaction. */
  sql: string;
  views: Array<{ view: string; schema: string; table: string; masked: number; kept: number; hidden: number }>;
}

/** The SELECT list of a table's view; null when every column is hidden (the view is skipped). */
function viewSelect(t: MaskedTable): { list: string; masked: number; kept: number; hidden: number; pseudonym: boolean } | null {
  const parts: string[] = [];
  let masked = 0, kept = 0, hidden = 0, pseudonym = false;
  for (const col of t.columns) {
    if (col.strategy === 'hide') {
      hidden++;
      continue;
    }
    if (col.strategy === 'keep') kept++;
    else masked++;
    if (col.strategy === 'pseudonym') pseudonym = true;
    parts.push(`${maskExpression(col.name, col.category, col.strategy, col.cls, col.dataType, pseudonymScope({ schema: t.schema, table: t.table, column: col.name, joinGroup: col.joinGroup ?? null }))} AS ${quoteIdentifier(col.name)}`);
  }
  return parts.length ? { list: parts.join(', '), masked, kept, hidden, pseudonym } : null;
}

const DO_TAG = '$swayantra_masking$';

/**
 * The apply script: the reader role (NOLOGIN, created when missing), the masked schema (no PUBLIC rights), the
 * pseudonym key table (owner only, one strong random key, kept across applies), each view dropped and recreated with
 * `security_barrier`, a comment marking it as Govern Agents', and SELECT on it granted to the reader. Views of an earlier
 * apply that are no longer wanted are dropped. Nothing is granted on a base table, ever.
 */
export function applyPlanSql(input: ApplyPlanInput): ApplyPlan {
  assertOwnIdentifier(input.maskedSchema, 'the masked schema');
  assertOwnIdentifier(input.readerRole, 'the reader role');
  const schema = quoteIdentifier(input.maskedSchema);
  const reader = quoteIdentifier(input.readerRole);
  const keyTable = `${schema}.${quoteIdentifier(KEY_TABLE)}`;
  const roleName = ownLiteral(input.readerRole);
  // Mark the reader Govern Agents creates, so verify can tell it from an existing role reused by name.
  // A comment that cannot be written is skipped (verify then reports the role as reused; nothing is blocked).
  const markRole = [
    '  BEGIN',
    `    COMMENT ON ROLE ${reader} IS ${quoteLiteral(READER_ROLE_COMMENT)};`,
    '  EXCEPTION WHEN insufficient_privilege THEN NULL;',
    '  END;',
  ];
  const lines: string[] = [
    `IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = ${roleName}) THEN`,
    `  CREATE ROLE ${reader} NOLOGIN NOINHERIT;`,
    ...markRole,
    ...(input.adoptUnmarkedRole
      ? [
        `ELSIF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = ${roleName} AND NOT rolcanlogin AND NOT rolsuper AND left(rolname, 3) <> 'pg_'`,
        `    AND pg_catalog.shobj_description(oid, 'pg_authid') IS NULL) THEN`,
        ...markRole,
      ]
      : []),
    'END IF;',
    `CREATE SCHEMA IF NOT EXISTS ${schema};`,
    `REVOKE ALL ON SCHEMA ${schema} FROM PUBLIC;`,
    `CREATE TABLE IF NOT EXISTS ${keyTable} (k text NOT NULL);`,
    `REVOKE ALL ON ${keyTable} FROM PUBLIC;`,
    `REVOKE ALL ON ${keyTable} FROM ${reader};`,
    `IF NOT EXISTS (SELECT 1 FROM ${keyTable}) THEN`,
    `  INSERT INTO ${keyTable} (k) VALUES (replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', ''));`,
    'END IF;',
    `GRANT USAGE ON SCHEMA ${schema} TO ${reader};`,
  ];
  const wanted = new Set<string>();
  const views: ApplyPlan['views'] = [];
  for (const t of input.tables) {
    const view = maskedViewName(t.schema, t.table);
    if (wanted.has(view)) throw new Error(`two tables map to the view ${view}`);
    const sel = viewSelect(t);
    const qView = `${schema}.${quoteIdentifier(view)}`;
    lines.push(`DROP VIEW IF EXISTS ${qView};`);
    if (!sel) continue;
    wanted.add(view);
    const from = `${quoteIdentifier(t.schema)}.${quoteIdentifier(t.table)} AS ${SOURCE_ALIAS}${sel.pseudonym ? ` CROSS JOIN (SELECT k FROM ${keyTable} LIMIT 1) AS ${KEY_ALIAS}` : ''}`;
    lines.push(`CREATE VIEW ${qView} WITH (security_barrier = true) AS SELECT ${sel.list} FROM ${from};`);
    lines.push(`COMMENT ON VIEW ${qView} IS ${quoteLiteral(viewComment(t.schema, t.table, input.profileId))};`);
    lines.push(`REVOKE ALL ON ${qView} FROM PUBLIC;`);
    lines.push(`GRANT SELECT ON ${qView} TO ${reader};`);
    views.push({ view, schema: t.schema, table: t.table, masked: sel.masked, kept: sel.kept, hidden: sel.hidden });
  }
  for (const old of input.dropViews ?? []) if (!wanted.has(old)) lines.push(`DROP VIEW IF EXISTS ${schema}.${quoteIdentifier(old)};`);
  const body = lines.map((l) => `  ${l}`).join('\n');
  if (body.includes(DO_TAG)) throw new Error('the apply script cannot contain its own dollar-quote tag');
  return { sql: `DO ${DO_TAG}\nBEGIN\n${body}\nEND\n${DO_TAG}`, views };
}

// ---------------------------------------------------------------------------
// Discovery and verification queries (read only)
// ---------------------------------------------------------------------------

/** The columns of ordinary and partitioned tables in the named schemas, with their type category; never the masked schema. */
export function discoverySql(schemas: readonly string[], maskedSchema: string): string {
  if (!schemas.length) throw new Error('name at least one schema');
  assertOwnIdentifier(maskedSchema, 'the masked schema');
  const list = schemas.map(quoteLiteral).join(', ');
  return [
    'SELECT n.nspname AS schema_name, c.relname AS table_name, a.attname AS column_name, a.attnum AS ordinal,',
    '       pg_catalog.format_type(a.atttypid, a.atttypmod) AS data_type, ty.typcategory::text AS category',
    'FROM pg_catalog.pg_attribute a',
    'JOIN pg_catalog.pg_class c ON c.oid = a.attrelid',
    'JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace',
    'JOIN pg_catalog.pg_type ty ON ty.oid = a.atttypid',
    `WHERE c.relkind IN ('r', 'p') AND a.attnum > 0 AND NOT a.attisdropped AND n.nspname IN (${list}) AND n.nspname <> ${ownLiteral(maskedSchema)}`,
    'ORDER BY n.nspname, c.relname, a.attnum',
    'LIMIT 20000',
  ].join('\n');
}

/**
 * Govern Agents' views in the masked schema (by their comment), for the apply to drop the ones no longer wanted. With a
 * profile id, only that profile's views and views from before profile ids: another profile's views
 * in a shared schema are never dropped.
 */
export function existingViewsSql(maskedSchema: string, profileId?: string | null): string {
  assertOwnIdentifier(maskedSchema, 'the masked schema');
  if (profileId && !PROFILE_ID_RE.test(profileId)) throw new Error('the profile id must be a uuid');
  const comment = "pg_catalog.obj_description(c.oid, 'pg_class')";
  return [
    'SELECT c.relname AS view_name FROM pg_catalog.pg_class c',
    'JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace',
    `WHERE c.relkind = 'v' AND n.nspname = ${ownLiteral(maskedSchema)}`,
    `  AND ${comment} LIKE ${quoteLiteral(`${VIEW_COMMENT_PREFIX}%`)}`,
    ...(profileId ? [`  AND (right(${comment}, ${` (profile ${profileId})`.length}) = ${quoteLiteral(` (profile ${profileId})`)} OR strpos(${comment}, ' (profile ') = 0)`] : []),
  ].join('\n');
}

/**
 * What the reader could reach that it should not, one row per problem (`problem`, `object`):
 *   base-table      SELECT on a base table in scope, by any route (a grant to the reader, to PUBLIC, or a membership);
 *   key-table       any privilege on the pseudonym key table;
 *   membership      the reader is a member of another role (it would inherit that role's rights);
 *   attribute       the reader is a superuser, bypasses RLS, or can log in;
 *   view-option     a Govern Agents view lost `security_barrier` or became `security_invoker`;
 *   missing-role    the reader role does not exist (nothing was applied yet);
 *   reused-role     the reader is a role Govern Agents did not create (no `READER_ROLE_COMMENT`): an existing role named
 *                   as the reader keeps every right it had;
 *   predefined-role the reader is a built-in `pg_` role (`pg_read_all_data` reads every table);
 *   schema-create   the reader may create objects in a schema (clusters upgraded from PostgreSQL 14 or older keep
 *                   `CREATE` for PUBLIC on `public`): an agent could plant a function or operator that another role
 *                   later runs (the CVE-2018-1058 class);
 *   other-relation  the reader may read a table, view, materialized view or foreign table outside the profile's scope
 *                   (another schema, or a relation discovery does not list), not belonging to an extension, and not
 *                   one of Govern Agents' own views.
 * And warnings (`VERIFY_WARNINGS`: reported and shown, never a failed verification):
 *   rls-bypassed    a table in scope has row-level security, but its Govern Agents view's owner bypasses it (a superuser,
 *                   `BYPASSRLS`, or the table's owner on a table without `FORCE ROW LEVEL SECURITY`): the view reads
 *                   every row, more than a role subject to the policies could;
 *   definer-function a `SECURITY DEFINER` function the reader may execute (not an extension's): it runs with its
 *                   owner's rights and may return real data; review it or revoke `EXECUTE` from PUBLIC (SD-6).
 * An empty result (or warnings only) is a clean verification. A source is labelled `masked` only while its profile's last verification
 * is clean (`dataAccessModeFor`).
 */
export function verifySql(input: { maskedSchema: string; readerRole: string; tables: ReadonlyArray<{ schema: string; table: string }> }): string {
  assertOwnIdentifier(input.maskedSchema, 'the masked schema');
  assertOwnIdentifier(input.readerRole, 'the reader role');
  const reader = ownLiteral(input.readerRole);
  const schema = ownLiteral(input.maskedSchema);
  const pairs = input.tables.length
    ? input.tables.map((x) => `(${quoteLiteral(x.schema)}, ${quoteLiteral(x.table)})`).join(', ')
    : `(NULL::text, NULL::text)`;
  return [
    `WITH r AS (SELECT oid, rolsuper, rolbypassrls, rolcanlogin FROM pg_catalog.pg_roles WHERE rolname = ${reader}),`,
    `     t(schema_name, table_name) AS (VALUES ${pairs})`,
    `SELECT 'missing-role' AS problem, ${reader} AS object WHERE NOT EXISTS (SELECT 1 FROM r)`,
    'UNION ALL',
    `SELECT 'attribute', CASE WHEN r.rolsuper THEN 'superuser' WHEN r.rolbypassrls THEN 'bypassrls' ELSE 'login' END FROM r WHERE r.rolsuper OR r.rolbypassrls OR r.rolcanlogin`,
    'UNION ALL',
    `SELECT 'membership', g.rolname FROM r JOIN pg_catalog.pg_auth_members m ON m.member = r.oid JOIN pg_catalog.pg_roles g ON g.oid = m.roleid`,
    'UNION ALL',
    `SELECT 'reused-role', ${reader} FROM r WHERE coalesce(pg_catalog.shobj_description(r.oid, 'pg_authid'), '') <> ${quoteLiteral(READER_ROLE_COMMENT)}`,
    'UNION ALL',
    `SELECT 'predefined-role', ${reader} FROM r WHERE left(${reader}, 3) = 'pg_'`,
    'UNION ALL',
    `SELECT 'base-table', t.schema_name || '.' || t.table_name FROM t JOIN pg_catalog.pg_namespace n ON n.nspname = t.schema_name`,
    '  JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = t.table_name',
    `  WHERE EXISTS (SELECT 1 FROM r) AND (pg_catalog.has_table_privilege(${reader}, c.oid, 'SELECT') OR pg_catalog.has_any_column_privilege(${reader}, c.oid, 'SELECT'))`,
    'UNION ALL',
    `SELECT 'key-table', ${quoteLiteral(`${input.maskedSchema}.${KEY_TABLE}`)} FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace`,
    `  WHERE n.nspname = ${schema} AND c.relname = ${quoteLiteral(KEY_TABLE)} AND EXISTS (SELECT 1 FROM r)`,
    `  AND (pg_catalog.has_table_privilege(${reader}, c.oid, 'SELECT') OR pg_catalog.has_any_column_privilege(${reader}, c.oid, 'SELECT'))`,
    'UNION ALL',
    `SELECT 'view-option', c.relname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace`,
    `  WHERE c.relkind = 'v' AND n.nspname = ${schema} AND pg_catalog.obj_description(c.oid, 'pg_class') LIKE ${quoteLiteral(`${VIEW_COMMENT_PREFIX}%`)}`,
    `  AND (NOT coalesce('security_barrier=true' = ANY(c.reloptions), false) OR coalesce('security_invoker=true' = ANY(c.reloptions), false))`,
    'UNION ALL',
    // SD-3: the view reads its table as the view's owner; RLS is applied as that owner, who may skip it.
    `SELECT 'rls-bypassed', t.schema_name || '.' || t.table_name FROM t JOIN pg_catalog.pg_namespace n ON n.nspname = t.schema_name`,
    '  JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = t.table_name',
    `  WHERE c.relrowsecurity AND EXISTS (SELECT 1 FROM pg_catalog.pg_class v JOIN pg_catalog.pg_namespace vn ON vn.oid = v.relnamespace JOIN pg_catalog.pg_roles o ON o.oid = v.relowner`,
    // The view of this table: its comment is the prefix and the table, with or without a profile id (SD-4).
    `    WHERE v.relkind = 'v' AND vn.nspname = ${schema} AND (pg_catalog.obj_description(v.oid, 'pg_class') = ${quoteLiteral(VIEW_COMMENT_PREFIX)} || t.schema_name || '.' || t.table_name`,
    `      OR left(pg_catalog.obj_description(v.oid, 'pg_class'), length(${quoteLiteral(VIEW_COMMENT_PREFIX)} || t.schema_name || '.' || t.table_name || ' (profile ')) = ${quoteLiteral(VIEW_COMMENT_PREFIX)} || t.schema_name || '.' || t.table_name || ' (profile ')`,
    '    AND (o.rolsuper OR o.rolbypassrls OR (o.oid = c.relowner AND NOT c.relforcerowsecurity)))',
    'UNION ALL',
    // SD-6: CREATE on any schema (the masked one included), not a system schema.
    `(SELECT 'schema-create', n.nspname::text FROM pg_catalog.pg_namespace n WHERE EXISTS (SELECT 1 FROM r)`,
    `  AND n.nspname <> 'information_schema' AND left(n.nspname, 3) <> 'pg_' AND pg_catalog.has_schema_privilege(${reader}, n.oid, 'CREATE') ORDER BY 2 LIMIT 100)`,
    'UNION ALL',
    // SD-6: any other relation the reader can read: outside the scope, any kind, not an extension's, not Govern Agents'.
    `(SELECT 'other-relation', n.nspname || '.' || c.relname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace`,
    `  WHERE EXISTS (SELECT 1 FROM r) AND c.relkind IN ('r', 'p', 'v', 'm', 'f') AND n.nspname <> 'information_schema' AND left(n.nspname, 3) <> 'pg_'`,
    '  AND NOT EXISTS (SELECT 1 FROM t WHERE t.schema_name = n.nspname AND t.table_name = c.relname)',
    `  AND NOT (n.nspname = ${schema} AND (c.relname = ${quoteLiteral(KEY_TABLE)} OR coalesce(pg_catalog.obj_description(c.oid, 'pg_class'), '') LIKE ${quoteLiteral(`${VIEW_COMMENT_PREFIX}%`)}))`,
    "  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid = 'pg_catalog.pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')",
    `  AND (pg_catalog.has_table_privilege(${reader}, c.oid, 'SELECT') OR pg_catalog.has_any_column_privilege(${reader}, c.oid, 'SELECT')) ORDER BY 2 LIMIT 200)`,
    'UNION ALL',
    // SD-6 (a warning): SECURITY DEFINER functions the reader may execute, not an extension's.
    `(SELECT 'definer-function', n.nspname || '.' || p.proname FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace`,
    `  WHERE EXISTS (SELECT 1 FROM r) AND p.prosecdef AND n.nspname <> 'information_schema' AND left(n.nspname, 3) <> 'pg_'`,
    "  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid = 'pg_catalog.pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')",
    `  AND pg_catalog.has_function_privilege(${reader}, p.oid, 'EXECUTE') ORDER BY 2 LIMIT 100)`,
  ].join('\n');
}

export const VERIFY_PROBLEMS = ['missing-role', 'attribute', 'membership', 'base-table', 'key-table', 'view-option', 'reused-role', 'predefined-role', 'schema-create', 'other-relation'] as const;
export type VerifyProblem = (typeof VERIFY_PROBLEMS)[number];
/** What verify reports without failing (see `verifySql`). */
export const VERIFY_WARNINGS = ['rls-bypassed', 'definer-function'] as const;
export type VerifyWarning = (typeof VERIFY_WARNINGS)[number];

/** `verifySql`'s rows split into problems (`readVerifyRows`) and warnings. */
export function readVerifyResult(rows: readonly Record<string, unknown>[] | void | null): { problems: Array<{ problem: VerifyProblem; object: string }>; warnings: Array<{ warning: VerifyWarning; object: string }> } {
  const isWarning = (r: Record<string, unknown>) => (VERIFY_WARNINGS as readonly string[]).includes(String(r.problem));
  const all = rows ?? [];
  return {
    problems: readVerifyRows(all.filter((r) => !isWarning(r))),
    warnings: all.filter(isWarning).map((r) => ({ warning: String(r.problem) as VerifyWarning, object: String(r.object ?? '').slice(0, 200) })),
  };
}

/** `verifySql`'s rows as `{ problem, object }`; an unknown problem is kept as `base-table` (the stricter reading). */
export function readVerifyRows(rows: readonly Record<string, unknown>[] | void | null): Array<{ problem: VerifyProblem; object: string }> {
  return (rows ?? []).map((r) => {
    const problem = (VERIFY_PROBLEMS as readonly string[]).includes(String(r.problem)) ? (String(r.problem) as VerifyProblem) : 'base-table';
    return { problem, object: String(r.object ?? '').slice(0, 200) };
  });
}

/** The Cedar attribute a `credential.issue` decision carries for a Postgres source (`dataAccess`). */
export type DataAccessMode = 'masked' | 'real' | 'none';

/** What `dataAccessModeFor` needs of the safe-data profile a source names (`config.dataProfileId`). */
export interface MaskedProfileFacts {
  id: string;
  readerRole: string;
  /** draft | applied | stale | failed */
  status: string;
  /** `{ ok, problems }` of the last verification, or null. */
  lastVerify: unknown;
}

/**
 * What a credential source hands out: `masked` only for a source of a safe-data profile that still stands behind it: the profile named by `config.dataProfileId` exists, the source's base role is that
 * profile's reader, the profile is applied (or stale: its views are still in place) and its last verification was
 * clean. Anything else is `real`: config alone (`dataAccess: masked`) is never enough, so an edited base role, a
 * deleted profile, a reused or built-in reader role, or a failed verification reads as real data, and policies on
 * real data (the `real-data-needs-approval` starter pack) apply to it. `none` for every other provider. Nothing is
 * refused here; the label changes.
 */
export function dataAccessModeFor(source: { provider: string; config?: unknown }, profile?: MaskedProfileFacts | null): DataAccessMode {
  if (source.provider !== 'postgres-role') return 'none';
  const config = source.config && typeof source.config === 'object' ? (source.config as Record<string, unknown>) : {};
  if (config.dataAccess !== 'masked' || typeof config.dataProfileId !== 'string' || !profile) return 'real';
  const verify = profile.lastVerify && typeof profile.lastVerify === 'object' ? (profile.lastVerify as { ok?: unknown }) : null;
  const standing = profile.id === config.dataProfileId
    && config.baseRole === profile.readerRole
    && (profile.status === 'applied' || profile.status === 'stale')
    && verify?.ok === true;
  return standing ? 'masked' : 'real';
}

/**
 * Whether one Cedar statement is an explicit grant of real (unmasked) data: a `permit` whose `when` clause says
 * `dataAccess == "real"` (not negated, and no `unless` clause naming dataAccess), or one annotated
 * `@grants("real-data")`. When an agent's database command matches both a profile's masked source and
 * the real one, the lease step picks the real source only when such a permit is among the permits that allowed a
 * real-data `credential.issue` for that agent (packages/mcp-gateway/src/data-access.ts). A catch-all permit
 * (`allow-all-baseline`, the broker issuance baseline) names neither, so it never selects real data. Comments are
 * ignored, so a commented-out condition does not count.
 */
export function isExplicitRealDataPermit(statement: string): boolean {
  const code = statement.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/\/\/[^\n]*/g, ' ');
  const annotations = code.match(/^\s*(?:@[A-Za-z_][\w]*\s*(?:\(\s*"(?:[^"\\]|\\.)*"\s*\))?\s*)*/)?.[0] ?? '';
  const body = code.slice(annotations.length);
  if (!/^permit\b/.test(body)) return false;
  // An explicit annotation says it in so many words.
  if (/@grants\s*\(\s*"real-data"\s*\)/.test(annotations)) return true;
  // SD-10: a positive `dataAccess == "real"` in a `when` clause, never a mention. A negation (`!=`, `!(...)`) or an
  // `unless` clause naming dataAccess means the rule was written to exclude real data, so it does not grant it.
  const unlessAt = body.search(/\bunless\b/);
  const when = unlessAt >= 0 ? body.slice(0, unlessAt) : body;
  if (unlessAt >= 0 && /\bdataAccess\b/.test(body.slice(unlessAt))) return false;
  if (/dataAccess\s*!=|!=\s*[A-Za-z_.]*dataAccess\b/.test(when)) return false;
  if (/!\s*\([^()]*\bdataAccess\b[^()]*\)/.test(when)) return false;
  return /\bwhen\b/.test(when) && /dataAccess\s*==\s*"real"|"real"\s*==\s*[A-Za-z_.]*dataAccess\b/.test(when);
}

