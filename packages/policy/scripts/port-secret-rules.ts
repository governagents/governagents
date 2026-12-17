#!/usr/bin/env bun
/**
 * port-secret-rules — builds the secret-detector catalog.
 *
 *   bun packages/policy/scripts/port-secret-rules.ts                   # write rules.generated.ts and manifest.json
 *   bun packages/policy/scripts/port-secret-rules.ts --check           # fail when the committed files differ from a fresh run
 *   bun packages/policy/scripts/port-secret-rules.ts --encode-fixture < plain.json > fixture.json
 *
 * It reads the rule files (the clean-room rules in `src/secrets/clean-room.ts`;
 * the vendored Betterleaks, Gitleaks and secretlint rules under
 * `vendor/secret-rules/<source>/` once this is recorded as yes,
 * see `PORTING_SIGN_OFF`), checks each rule's source and licence (MIT sources
 * or clean-room only, assumption 9), translates every RE2 pattern to
 * JavaScript (`src/secrets/re2.ts`), runs the ReDoS check on it
 * (`src/secrets/redos.ts`: the static nested-quantifier check here, the timed
 * probe in a child process with a hard timeout, so a catastrophic pattern
 * fails the build instead of hanging it), and writes
 * `src/secrets/rules.generated.ts` and `src/secrets/manifest.json`.
 *
 * The catalog version (`CATALOG_VERSION` below) is bumped by hand whenever
 * the compiled rules change; a run refuses to write a changed catalog under an
 * unchanged version, because the signed offline bundle and the hook compare versions, not hashes.
 *
 * Fixtures (`test/secrets/fixtures/<rule-id>.json`) hold every value as base64
 * chunks of at most 6 bytes, so no chunk holds a whole token: gitleaks decodes
 * base64 (8.30.1 does, to depth 5) and still sees nothing, and GitHub push
 * protection sees no literal token. `--encode-fixture` turns a plain fixture
 * (`{ rule, truePositives: [{ note, input, expect }], placeholderNegatives:
 * [{ note, input }] }`) into that form; `expect` is the secret the rule's
 * secret group must capture. Every value must be fake.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, writeFileSync, writeSync } from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SECRET_CLASS_TABLE, SECRET_CLASSES, SECRET_CONFIDENCES, type SecretClass, type SecretConfidence, type SecretMeta } from '../src/secrets/classes';
import { CLEAN_ROOM_RULES } from '../src/secrets/clean-room';
import { CLASS_TABLE_RULES } from '../src/secrets/clean-room-classes';
import { PLACEHOLDER_PATTERNS, PLACEHOLDER_RULES_VERSION } from '../src/secrets/placeholders';
import { probeRegex, probeSamples, staticRedosCheck } from '../src/secrets/redos';
import { translateRe2, type Re2Node } from '../src/secrets/re2';
import { EXTENDERS, VALIDATORS, type SecretExtender, type SecretRuleFile, type SecretRuleSourceName, type SecretValidator } from '../src/secrets/rule';

/**
 * Bump on every change to the compiled rules. v2: the clean-room provider rules. v3: the Govern Agents token family.
 * v4: the confidence, secret classes, provider host sets, catalog-wide placeholders and the class-table rules.
 * v5: private-key and PuTTY blocks masked whole, consuming prefixes instead of `\b`, case-insensitive
 * context rules, URL userinfo and header rules, the Slack, Discord, Shopify, Google OAuth and Docker rules, placeholder
 * rules v2, `stripPrefix`, `extend` and `maxLength`.
 */
export const CATALOG_VERSION = 5;

/**
 * Legal sign-off on porting MIT-licensed detector rules
 * with attribution. Until it is recorded as `yes`, with
 * who recorded it and when, the default holds: clean-room rules only, and
 * `buildCatalog` refuses any ported rule file. No sign-off is
 * recorded, so the state is `open`.
 */
export const PORTING_SIGN_OFF: Readonly<{ decision: 8; state: 'open' | 'yes' | 'no'; recordedBy: string | null; recordedOn: string | null }> = {
  decision: 8,
  state: 'open',
  recordedBy: null,
  recordedOn: null,
};

/** The only sources a rule may come from, with the licence each must carry (assumption 9). */
export const ALLOWED_SOURCES: Readonly<Record<SecretRuleSourceName, string>> = {
  'clean-room': 'Apache-2.0',
  betterleaks: 'MIT',
  gitleaks: 'MIT',
  secretlint: 'MIT',
};
/** Named so a rule file claiming them fails loudly: TruffleHog is AGPL, Destructive Command Guard's rider bars our use. */
export const FORBIDDEN_SOURCES: readonly string[] = ['trufflehog', 'destructive-command-guard'];

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const PATHS = {
  script: fileURLToPath(import.meta.url),
  generated: path.resolve(HERE, '../src/secrets/rules.generated.ts'),
  manifest: path.resolve(HERE, '../src/secrets/manifest.json'),
  fixtures: path.resolve(HERE, '../test/secrets/fixtures'),
  /** One directory per ported source, each with the upstream rule files at a recorded commit and its LICENSE. */
  vendor: path.resolve(HERE, '../vendor/secret-rules'),
  /** The MIT notices for every vendored source. */
  notices: path.resolve(HERE, '../THIRD_PARTY_NOTICES.md'),
};
const DISPLAY = 'packages/policy/scripts/port-secret-rules.ts';

/**
 * The rule files the catalog is built from. This is open, so this is the
 * clean-room file only; the vendored sources are appended here when it is
 * recorded as yes (and `vendoredSources()` is then non-empty).
 */
export function ruleFiles(): SecretRuleFile[] {
  return [CLEAN_ROOM_RULES, CLASS_TABLE_RULES];
}

/** The source directories under `vendor/secret-rules/` (none while this is open). */
export function vendoredSources(dir: string = PATHS.vendor): string[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();
}

/** Refuses ported rule files until a later change is recorded as yes, and an unrecorded yes. */
export function portingProblems(files: readonly SecretRuleFile[], signOff: typeof PORTING_SIGN_OFF = PORTING_SIGN_OFF): string[] {
  const ported = [...new Set(files.filter((f) => f.source !== 'clean-room').map((f) => String(f.source)))];
  if (ported.length === 0) return [];
  if (signOff.state !== 'yes') return [`ported rules (${ported.join(', ')}) need the porting decision recorded as yes; it is ${signOff.state}, so the catalog stays clean-room (PORTING_SIGN_OFF in ${DISPLAY})`];
  if (!signOff.recordedBy || !signOff.recordedOn) return [`This is yes but PORTING_SIGN_OFF does not say who recorded it and when`];
  return [];
}

export interface CompiledRegex {
  source: string;
  flags: string;
}

export interface CompiledRule {
  id: string;
  source: SecretRuleSourceName;
  licence: string;
  sourceCommit: string | null;
  upstreamId: string | null;
  description: string;
  references: string[];
  formatVerified: boolean;
  re: CompiledRegex;
  secretGroup: number;
  keywords: string[];
  entropy: number | null;
  allow: CompiledRegex[];
  stopwords: string[];
  validate: SecretValidator | null;
  /** From the rule file (a ported rule) or `SECRET_CLASS_TABLE` (a clean-room rule). */
  confidence: SecretConfidence;
  secretClass: SecretClass;
  providerHosts: string[];
  bodyLengths: number[] | null;
  stripPrefix: boolean;
  extend: SecretExtender | null;
  /** The longest match of the regex (from its RE2 tree), or null when unbounded. */
  maxLength: number | null;
  /** Probe inputs derived from the parsed patterns: the rule's, then each allow pattern's. */
  samples: string[][];
}

/** The longest string an RE2 tree can match, in UTF-16 code units (Infinity when a repeat is unbounded). */
export function maxMatchLength(n: Re2Node): number {
  switch (n.t) {
    case 'empty':
    case 'assert':
      return 0;
    case 'set':
      // A code point past U+FFFF is two UTF-16 code units in a JavaScript string.
      return n.ranges.some(([, hi]) => hi > 0xffff) ? 2 : 1;
    case 'seq':
      return n.items.reduce((a, x) => a + maxMatchLength(x), 0);
    case 'alt':
      return Math.max(0, ...n.branches.map(maxMatchLength));
    case 'group':
      return maxMatchLength(n.body);
    case 'repeat': {
      const b = maxMatchLength(n.body);
      return b === 0 ? 0 : n.max === Infinity ? Infinity : b * n.max;
    }
  }
}

/** A provider host: a lower-case DNS name, optionally `*.` (any subdomain) or `*-` (a regional prefix, as in `*-aiplatform.googleapis.com`). */
const HOST = /^(?:\*[.-])?[a-z0-9]+(?:[.-][a-z0-9]+)*$/;

/**
 * A rule's confidence, class and host set: all three in the rule file,
 * or none there and a row in `classTable`. Pushes an error and returns null
 * otherwise.
 */
function resolveMeta(spec: SecretRuleSpecLike, where: string, classTable: Readonly<Record<string, SecretMeta>>, errors: string[]): SecretMeta | null {
  const inline = [spec.confidence, spec.secretClass, spec.providerHosts].filter((x) => x !== undefined).length;
  const row = Object.prototype.hasOwnProperty.call(classTable, spec.id) ? classTable[spec.id] : undefined;
  let m: SecretMeta | null = null;
  if (inline === 3 && row) errors.push(`${where}: confidence, secretClass and providerHosts are both in the rule and in SECRET_CLASS_TABLE; keep one`);
  else if (inline === 3) m = { confidence: spec.confidence!, secretClass: spec.secretClass!, providerHosts: spec.providerHosts! };
  else if (inline > 0) errors.push(`${where}: set all of confidence, secretClass and providerHosts, or none and add a SECRET_CLASS_TABLE row`);
  else if (row) m = row;
  else errors.push(`${where}: no confidence, secret class or provider host set (add a row to SECRET_CLASS_TABLE in src/secrets/classes.ts)`);
  if (!m) return null;
  const before = errors.length;
  if (!SECRET_CONFIDENCES.includes(m.confidence)) errors.push(`${where}: confidence ${String(m.confidence)} must be one of ${SECRET_CONFIDENCES.join(', ')}`);
  if (!SECRET_CLASSES.includes(m.secretClass)) errors.push(`${where}: secretClass ${String(m.secretClass)} must be one of ${SECRET_CLASSES.join(', ')}`);
  if (!Array.isArray(m.providerHosts)) errors.push(`${where}: providerHosts must be a list`);
  else for (const h of m.providerHosts) if (!HOST.test(h)) errors.push(`${where}: provider host ${JSON.stringify(h)} must be a lower-case host, *.host or *-host`);
  return errors.length > before ? null : m;
}

type SecretRuleSpecLike = SecretRuleFile['rules'][number];

const ID = /^secret\.[a-z0-9]+(?:[.-][a-z0-9]+)*$/;

/** Validates, translates and statically checks every rule. Returns the rules that passed and every error. */
export function compileRuleFiles(files: readonly SecretRuleFile[], classTable: Readonly<Record<string, SecretMeta>> = SECRET_CLASS_TABLE): { rules: CompiledRule[]; errors: string[] } {
  const errors: string[] = [];
  const rules: CompiledRule[] = [];
  const seen = new Set<string>();
  for (const file of files) {
    const src = String(file.source);
    if (FORBIDDEN_SOURCES.includes(src.toLowerCase())) {
      errors.push(`source ${src}: forbidden (assumption 9: only MIT sources or clean-room rules)`);
      continue;
    }
    const licence = ALLOWED_SOURCES[file.source];
    if (licence === undefined) {
      errors.push(`source ${src}: not an allowed source (${Object.keys(ALLOWED_SOURCES).join(', ')})`);
      continue;
    }
    if (file.licence !== licence) errors.push(`source ${src}: licence ${file.licence} must be ${licence}`);
    if (file.source === 'clean-room' ? file.sourceCommit !== null : !file.sourceCommit) {
      errors.push(`source ${src}: ${file.source === 'clean-room' ? 'clean-room rules have no source commit' : 'a ported source needs the upstream commit'}`);
    }
    for (const spec of file.rules) {
      const where = `${spec.id} (${src})`;
      const before = errors.length;
      if (!ID.test(spec.id)) errors.push(`${where}: id must look like secret.<provider>-<kind>`);
      if (seen.has(spec.id)) errors.push(`${where}: duplicate id`);
      seen.add(spec.id);
      if (!spec.description?.trim()) errors.push(`${where}: description is required`);
      if (file.source === 'clean-room' ? spec.upstreamId !== undefined : !spec.upstreamId) {
        errors.push(`${where}: ${file.source === 'clean-room' ? 'a clean-room rule has no upstream id' : 'a ported rule needs its upstream id'}`);
      }
      for (const k of spec.keywords) if (k === '' || k !== k.toLowerCase()) errors.push(`${where}: keyword ${JSON.stringify(k)} must be non-empty lowercase`);
      if (new Set(spec.keywords).size !== spec.keywords.length) errors.push(`${where}: duplicate keywords`);
      for (const w of spec.stopwords ?? []) if (w === '' || w !== w.toLowerCase()) errors.push(`${where}: stopword ${JSON.stringify(w)} must be non-empty lowercase`);
      if (spec.entropy !== undefined && !(spec.entropy >= 0 && spec.entropy <= 8)) errors.push(`${where}: entropy must be between 0 and 8`);
      if (spec.validate !== undefined && !(spec.validate in VALIDATORS)) errors.push(`${where}: unknown validator ${spec.validate}`);
      if (spec.extend !== undefined && !(spec.extend in EXTENDERS)) errors.push(`${where}: unknown extender ${spec.extend}`);
      if (spec.bodyLengths !== undefined && (spec.bodyLengths.length === 0 || !spec.bodyLengths.every((n) => Number.isInteger(n) && n > 0))) errors.push(`${where}: bodyLengths must be positive integers`);
      const secretMeta = resolveMeta(spec, where, classTable, errors);
      const samples: string[][] = [];
      let re: CompiledRegex | null = null;
      let maxLength: number | null = null;
      const secretGroup = spec.secretGroup ?? 0;
      try {
        const t = translateRe2(spec.regex);
        const longest = maxMatchLength(t.ast);
        maxLength = longest === Infinity ? null : longest;
        for (const issue of staticRedosCheck(t.ast)) errors.push(`${where}: ReDoS (${issue.kind}): ${issue.detail}`);
        if (!Number.isInteger(secretGroup) || secretGroup < 0 || secretGroup > t.groups) errors.push(`${where}: secretGroup ${secretGroup} but the pattern has ${t.groups} groups`);
        re = { source: t.source, flags: secretGroup > 0 ? 'dg' : 'g' };
        samples.push(probeSamples(t.ast));
      } catch (err) {
        errors.push(`${where}: regex: ${(err as Error).message}`);
      }
      const allow: CompiledRegex[] = [];
      for (const [i, a] of (spec.allow ?? []).entries()) {
        try {
          const t = translateRe2(a);
          for (const issue of staticRedosCheck(t.ast)) errors.push(`${where}: allow ${i}: ReDoS (${issue.kind}): ${issue.detail}`);
          allow.push({ source: t.source, flags: '' });
          samples.push(probeSamples(t.ast));
        } catch (err) {
          errors.push(`${where}: allow ${i}: ${(err as Error).message}`);
        }
      }
      if (errors.length > before || re === null || secretMeta === null) continue;
      rules.push({
        id: spec.id,
        source: file.source,
        licence: file.licence,
        sourceCommit: file.sourceCommit,
        upstreamId: spec.upstreamId ?? null,
        description: spec.description.trim(),
        references: [...(spec.references ?? [])],
        formatVerified: spec.formatVerified ?? false,
        re,
        secretGroup,
        keywords: [...spec.keywords].sort(),
        entropy: spec.entropy ?? null,
        allow,
        stopwords: [...(spec.stopwords ?? [])],
        validate: spec.validate ?? null,
        confidence: secretMeta.confidence,
        secretClass: secretMeta.secretClass,
        providerHosts: [...secretMeta.providerHosts],
        bodyLengths: spec.bodyLengths ? [...spec.bodyLengths] : null,
        stripPrefix: spec.stripPrefix ?? false,
        extend: spec.extend ?? null,
        maxLength,
        samples,
      });
    }
  }
  rules.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return { rules, errors };
}

// ── ReDoS probe in a child process ────────────────────────────────────────────

export interface ProbeEntry {
  key: string;
  source: string;
  flags: string;
  samples: string[];
  keywords: string[];
}

export interface ProbeOutcome {
  key: string;
  ok: boolean;
  ms: number;
  detail: string;
}

export interface ProbeIsolationOptions {
  /** Wall-clock limit for one child process. Default 60 s. */
  hardTimeoutMs?: number;
  /** Per-input budget passed to `probeRegex`. */
  budgetMs?: number;
  /** The child command; defaults to this script with `--probe-child`. Tests replace it. */
  command?: string[];
}

/** The probe entries for a rule: its pattern, then each allow pattern (keyed `<id>#allow<n>`). */
export function probeEntries(rule: CompiledRule): ProbeEntry[] {
  const entries: ProbeEntry[] = [{ key: rule.id, source: rule.re.source, flags: rule.re.flags, samples: rule.samples[0] ?? [], keywords: rule.keywords }];
  rule.allow.forEach((a, i) => entries.push({ key: `${rule.id}#allow${i}`, source: a.source, flags: a.flags, samples: rule.samples[i + 1] ?? [], keywords: [] }));
  return entries;
}

/**
 * Runs `probeRegex` on every entry in a child process. A child that passes the
 * hard timeout is killed; the entry it was probing fails and the rest run in a
 * fresh child.
 */
export function probeIsolated(entries: readonly ProbeEntry[], opts: ProbeIsolationOptions = {}): ProbeOutcome[] {
  const hardTimeoutMs = opts.hardTimeoutMs ?? 60_000;
  const command = opts.command ?? [process.execPath, PATHS.script, '--probe-child'];
  const results = new Map<string, ProbeOutcome>();
  let pending = [...entries];
  while (pending.length > 0) {
    const res = spawnSync(command[0]!, command.slice(1), {
      input: JSON.stringify({ entries: pending, budgetMs: opts.budgetMs }),
      encoding: 'utf8',
      timeout: hardTimeoutMs,
      killSignal: 'SIGKILL',
      maxBuffer: 64 * 1024 * 1024,
    });
    let started: string | null = null;
    for (const line of (res.stdout ?? '').split('\n')) {
      const [tag, key, ok, ms, ...rest] = line.split('\t');
      if (tag === 'start' && key) started = key;
      if (tag === 'done' && key) {
        results.set(key, { key, ok: ok === '1', ms: Number(ms), detail: rest.join('\t') });
        if (started === key) started = null;
      }
    }
    const remaining = pending.filter((e) => !results.has(e.key));
    if (remaining.length === 0) break;
    const timedOut = (res.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT';
    if (!timedOut || started === null) {
      const why = timedOut ? 'the probe process timed out before it started' : `the probe process exited ${res.status ?? res.signal}: ${(res.stderr ?? '').trim().slice(0, 400)}`;
      for (const e of remaining) results.set(e.key, { key: e.key, ok: false, ms: 0, detail: why });
      break;
    }
    results.set(started, { key: started, ok: false, ms: hardTimeoutMs, detail: `exceeded the hard timeout of ${hardTimeoutMs} ms (catastrophic backtracking)` });
    const culprit = started;
    pending = remaining.filter((e) => e.key !== culprit);
  }
  return entries.map((e) => results.get(e.key)!);
}

function probeChild(): number {
  const { entries, budgetMs } = JSON.parse(readFileSync(0, 'utf8')) as { entries: ProbeEntry[]; budgetMs?: number };
  for (const e of entries) {
    writeSync(1, `start\t${e.key}\n`);
    const r = probeRegex(new RegExp(e.source, e.flags), e.samples, e.keywords, budgetMs === undefined ? {} : { budgetMs });
    const detail = r.failure ? `${r.failure.input} at ${r.failure.size} chars took ${r.failure.ms.toFixed(1)} ms` : `slowest: ${r.worst}`;
    writeSync(1, `done\t${e.key}\t${r.ok ? 1 : 0}\t${r.worstMs.toFixed(3)}\t${detail}\n`);
  }
  return 0;
}

// ── rendering ─────────────────────────────────────────────────────────────────

export interface ManifestRule {
  id: string;
  source: SecretRuleSourceName;
  upstreamId: string | null;
  licence: string;
  sourceCommit: string | null;
  description: string;
  references: string[];
  formatVerified: boolean;
  /** What every value the rule finds is, before the context refinements (`classifySecretFinding`). */
  confidence: SecretConfidence;
  secretClass: SecretClass;
  providerHosts: string[];
  /** Exact key-body lengths, when the vendor documents them. */
  bodyLengths: number[] | null;
}

export interface Manifest {
  catalogVersion: number;
  catalogHash: string;
  generatedBy: string;
  rules: ManifestRule[];
}

function runtimeShape(r: CompiledRule) {
  return { id: r.id, re: r.re, secretGroup: r.secretGroup, keywords: r.keywords, entropy: r.entropy, allow: r.allow, stopwords: r.stopwords, validate: r.validate, confidence: r.confidence, secretClass: r.secretClass, providerHosts: r.providerHosts, bodyLengths: r.bodyLengths, stripPrefix: r.stripPrefix, extend: r.extend, maxLength: r.maxLength };
}

/** The catalog-wide placeholder rules change what every rule finds, so they are part of the hash. */
const placeholderShape = () => ({ version: PLACEHOLDER_RULES_VERSION, patterns: PLACEHOLDER_PATTERNS.map((r) => `/${r.source}/${r.flags}`) });

export function catalogHash(rules: readonly CompiledRule[]): string {
  return `sha256:${createHash('sha256').update(JSON.stringify({ placeholders: placeholderShape(), rules: rules.map(runtimeShape) })).digest('hex')}`;
}

const regexLiteral = (r: CompiledRegex) => `/${r.source}/${r.flags}`;
const list = (xs: readonly string[]) => `[${xs.map((x) => JSON.stringify(x)).join(', ')}]`;

export function renderGenerated(rules: readonly CompiledRule[], version: number, hash: string): string {
  const body = rules
    .map((r) =>
      [
        '  {',
        `    id: ${JSON.stringify(r.id)},`,
        `    re: ${regexLiteral(r.re)},`,
        `    secretGroup: ${r.secretGroup},`,
        `    keywords: ${list(r.keywords)},`,
        `    entropy: ${r.entropy === null ? 'null' : String(r.entropy)},`,
        `    allow: [${r.allow.map(regexLiteral).join(', ')}],`,
        `    stopwords: ${list(r.stopwords)},`,
        `    validate: ${r.validate === null ? 'null' : JSON.stringify(r.validate)},`,
        `    confidence: ${JSON.stringify(r.confidence)},`,
        `    secretClass: ${JSON.stringify(r.secretClass)},`,
        `    providerHosts: ${list(r.providerHosts)},`,
        `    bodyLengths: ${r.bodyLengths === null ? 'null' : `[${r.bodyLengths.join(', ')}]`},`,
        `    stripPrefix: ${String(r.stripPrefix)},`,
        `    extend: ${r.extend === null ? 'null' : JSON.stringify(r.extend)},`,
        `    maxLength: ${r.maxLength === null ? 'null' : String(r.maxLength)},`,
        '  },',
      ].join('\n'),
    )
    .join('\n');
  return [
    `// Generated by ${DISPLAY} from the rule files it lists. Do not edit by hand.`,
    `// Regenerate with \`bun ${DISPLAY}\`; the golden test runs it with \`--check\`.`,
    `// Rule metadata (source, licence, upstream id, references, class) is in manifest.json.`,
    `import type { SecretRule } from './rule';`,
    '',
    `/** Bumped by hand (CATALOG_VERSION in ${DISPLAY}) whenever a rule changes. */`,
    `export const SECRET_CATALOG_VERSION = ${version};`,
    '/** sha256 over the compiled rules. */',
    `export const SECRET_CATALOG_HASH = ${JSON.stringify(hash)};`,
    '',
    'export const SECRET_RULES: readonly SecretRule[] = [',
    body,
    '];',
    '',
  ].join('\n');
}

export function buildManifest(rules: readonly CompiledRule[], version: number, hash: string): Manifest {
  return {
    catalogVersion: version,
    catalogHash: hash,
    generatedBy: DISPLAY,
    rules: rules.map((r) => ({
      id: r.id,
      source: r.source,
      upstreamId: r.upstreamId,
      licence: r.licence,
      sourceCommit: r.sourceCommit,
      description: r.description,
      references: r.references,
      formatVerified: r.formatVerified,
      confidence: r.confidence,
      secretClass: r.secretClass,
      providerHosts: r.providerHosts,
      bodyLengths: r.bodyLengths,
    })),
  };
}

export const renderManifest = (m: Manifest) => `${JSON.stringify(m, null, 2)}\n`;

/** Refuses a changed catalog under an unchanged (or lower) version. */
export function versionProblem(previous: Pick<Manifest, 'catalogVersion' | 'catalogHash'> | null, version: number, hash: string): string | null {
  if (previous === null) return null;
  if (previous.catalogVersion > version) return `CATALOG_VERSION ${version} is lower than the committed ${previous.catalogVersion}`;
  if (previous.catalogVersion === version && previous.catalogHash !== hash) return `the compiled rules changed; bump CATALOG_VERSION (now ${version}) in ${DISPLAY}`;
  return null;
}

function readManifest(file: string): Manifest | null {
  if (!existsSync(file)) return null;
  try {
    return JSON.parse(readFileSync(file, 'utf8')) as Manifest;
  } catch {
    return null;
  }
}

export interface BuildOutput {
  ok: boolean;
  problems: string[];
  rules: CompiledRule[];
  probes: ProbeOutcome[];
  generated: string;
  manifest: string;
}

/** A fresh run: compile, ReDoS-check (static, then the isolated probe) and render. Writes nothing. */
export function buildCatalog(files: readonly SecretRuleFile[] = ruleFiles(), opts: ProbeIsolationOptions & { previous?: Manifest | null; signOff?: typeof PORTING_SIGN_OFF } = {}): BuildOutput {
  const compiled = compileRuleFiles(files);
  const { rules } = compiled;
  const errors = [...portingProblems(files, opts.signOff), ...compiled.errors];
  const probes = errors.length === 0 ? probeIsolated(rules.flatMap(probeEntries), opts) : [];
  const problems = [...errors, ...probes.filter((p) => !p.ok).map((p) => `${p.key}: ReDoS (probe): ${p.detail}`)];
  const hash = catalogHash(rules);
  const previous = opts.previous === undefined ? readManifest(PATHS.manifest) : opts.previous;
  const vp = problems.length === 0 ? versionProblem(previous, CATALOG_VERSION, hash) : null;
  if (vp) problems.push(vp);
  return {
    ok: problems.length === 0,
    problems,
    rules,
    probes,
    generated: renderGenerated(rules, CATALOG_VERSION, hash),
    manifest: renderManifest(buildManifest(rules, CATALOG_VERSION, hash)),
  };
}

/** `--check`: the problems a fresh run finds, plus every committed file that differs from it. */
export function checkCatalog(out: BuildOutput = buildCatalog()): string[] {
  const problems = [...out.problems];
  for (const [file, text] of [[PATHS.generated, out.generated], [PATHS.manifest, out.manifest]] as const) {
    const current = existsSync(file) ? readFileSync(file, 'utf8') : null;
    if (current !== text) problems.push(`${path.relative(process.cwd(), file) || file} is out of date; run \`bun ${DISPLAY}\``);
  }
  return problems;
}

// ── fixtures ──────────────────────────────────────────────────────────────────

export const FIXTURE_ENCODING = 'base64-chunks-v1';
/** Bytes per chunk: short enough that no chunk holds a whole token. */
export const CHUNK_BYTES = 6;

export interface PlainFixture {
  rule: string;
  truePositives: Array<{ note: string; input: string; expect: string }>;
  placeholderNegatives: Array<{ note: string; input: string }>;
}

export interface EncodedFixture {
  rule: string;
  encoding: typeof FIXTURE_ENCODING;
  truePositives: Array<{ note: string; input: string[]; expect: string[] }>;
  placeholderNegatives: Array<{ note: string; input: string[] }>;
}

export function encodeText(text: string): string[] {
  const bytes = Buffer.from(text, 'utf8');
  const out: string[] = [];
  for (let i = 0; i < bytes.length; i += CHUNK_BYTES) out.push(bytes.subarray(i, i + CHUNK_BYTES).toString('base64'));
  return out;
}

export function decodeText(chunks: readonly string[]): string {
  return Buffer.concat(chunks.map((c) => Buffer.from(c, 'base64'))).toString('utf8');
}

export function encodeFixture(p: PlainFixture): EncodedFixture {
  return {
    rule: p.rule,
    encoding: FIXTURE_ENCODING,
    truePositives: p.truePositives.map((t) => ({ note: t.note, input: encodeText(t.input), expect: encodeText(t.expect) })),
    placeholderNegatives: p.placeholderNegatives.map((n) => ({ note: n.note, input: encodeText(n.input) })),
  };
}

/** A fixture file's text: two-space JSON with each chunk list on one line. */
export function renderFixture(e: EncodedFixture): string {
  return `${JSON.stringify(e, null, 2).replace(/\[\n\s*("[A-Za-z0-9+/=]*"(?:,\n\s*"[A-Za-z0-9+/=]*")*)\n\s*\]/g, (_m, items: string) => `[${items.replace(/,\n\s*/g, ', ')}]`)}\n`;
}

export function decodeFixture(e: EncodedFixture): PlainFixture {
  if (e.encoding !== FIXTURE_ENCODING) throw new Error(`${e.rule}: unknown fixture encoding ${String(e.encoding)}`);
  return {
    rule: e.rule,
    truePositives: e.truePositives.map((t) => ({ note: t.note, input: decodeText(t.input), expect: decodeText(t.expect) })),
    placeholderNegatives: e.placeholderNegatives.map((n) => ({ note: n.note, input: decodeText(n.input) })),
  };
}

// ── CLI ───────────────────────────────────────────────────────────────────────

export async function run(argv: readonly string[]): Promise<number> {
  if (argv.includes('--probe-child')) return probeChild();
  if (argv.includes('--encode-fixture')) {
    process.stdout.write(renderFixture(encodeFixture(JSON.parse(readFileSync(0, 'utf8')) as PlainFixture)));
    return 0;
  }
  const out = buildCatalog();
  if (argv.includes('--check')) {
    const problems = checkCatalog(out);
    for (const p of problems) console.error(`port-secret-rules: ${p}`);
    if (problems.length === 0) console.log(`port-secret-rules: ${out.rules.length} rules, catalog v${CATALOG_VERSION}, up to date`);
    return problems.length === 0 ? 0 : 1;
  }
  if (!out.ok) {
    for (const p of out.problems) console.error(`port-secret-rules: ${p}`);
    return 1;
  }
  writeFileSync(PATHS.generated, out.generated);
  writeFileSync(PATHS.manifest, out.manifest);
  const slowest = [...out.probes].sort((a, b) => b.ms - a.ms)[0];
  console.log(`port-secret-rules: wrote ${out.rules.length} rules (catalog v${CATALOG_VERSION})${slowest ? `; slowest probe ${slowest.key} ${slowest.ms.toFixed(2)} ms` : ''}`);
  return 0;
}

if (import.meta.main) process.exit(await run(process.argv.slice(2)));
