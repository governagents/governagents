#!/usr/bin/env bun
/**
 * secret-quality — recall and precision of the secret detectors on a labelled
 * set. Our corpus keeps
 * 95% recall / 90% precision. CredData uses exclusive tiers and upward-only ratchets;
 * the FULL Tier 1 launch target remains 95% / 95%, Tier 2 precision 80%.
 * `secret-quality-tiers.ts` defines the taxonomy and prints the remaining gaps.
 *
 *   bun packages/policy/scripts/secret-quality.ts                        # our labelled corpus
 *   bun packages/policy/scripts/secret-quality.ts --creddata <dir>       # plus CredData at the pinned commit
 *   bun packages/policy/scripts/secret-quality.ts --json                 # the report as JSON
 *   bun packages/policy/scripts/secret-quality.ts --gate --creddata <dir> # exit 1 on a corpus target or tier ratchet regression; needs CredData
 *   bun packages/policy/scripts/secret-quality.ts --decode-corpus > plain.jsonl   # review or edit the corpus
 *   bun packages/policy/scripts/secret-quality.ts --encode-corpus < plain.jsonl > packages/policy/test/corpus/secrets/labelled.jsonl
 *   bun packages/policy/scripts/secret-quality.ts --fetch-creddata <dir> # clone CredData at the pinned commit and check its licence
 *
 * Our corpus (`test/corpus/secrets/labelled.jsonl`) is one JSON object per
 * line: `{ id, note, text, secrets }`, where `text` is the scanned text and
 * `secrets` the exact values a detector must find in it (empty for a
 * negative). Both are stored as base64 chunks of at most 6 bytes, as the
 * fixtures are (`base64-chunks-v1`), so neither gitleaks nor push protection
 * sees a token. Every value is fake. Keep the plain form outside the
 * repository; `--decode-corpus` and `--encode-corpus` convert.
 *
 * Counting, per text: a true positive is an expected value overlapped by a
 * secret finding; a false negative is an expected value no secret finding
 * overlaps; a false positive is a secret finding that overlaps no expected
 * value. Public classes (`pk_`, `sb_publishable_`, the Supabase anon key)
 * count as positives: they are detected and masked by design, and
 * their class decides the action.
 *
 * CredData (https://github.com/Samsung/CredData, code under Apache-2.0, each
 * data file under its own project's licence) is read from a checkout at
 * `CREDDATA_COMMIT` whose data was downloaded with its `download_data.py`.
 * The licence check runs before any data file is read: the checkout's
 * `LICENSE` must be the Apache License 2.0 and `HEAD` must be the pinned
 * commit. Rows are line-level (`meta/*.csv`: `GroundTruth` T is a positive,
 * F and X are negatives); only labelled lines are scored, each labelled text
 * once (see `scoreCredData` for how findings are counted, and
 * `codePointIndex` for its value offsets). A row whose data
 * file is missing is skipped and counted, and `--gate` refuses a run that
 * scored no row or skipped more than `CREDDATA_MAX_SKIPPED` of them, so a
 * partial download never leaves the gate on our corpus alone. Nothing from
 * CredData is written anywhere: the report holds counts and row ids only.
 *
 * The report never prints a value: misses and false positives are listed by
 * corpus id (or CredData row id) and detector id.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { BUILTIN_DETECTORS, scanString, type Detector, type TextFinding } from '../src/classify';
import { decodeText, encodeText } from './port-secret-rules';
import { baselineHistoryProblems, launchGaps, newTierTotals, readBaselines, renderTiers, tierFamily, tierGateProblems, TIER3, tier3AtBase, tieringChange, type Tier3Manifest, type TierTotals } from './secret-quality-tiers';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const CORPUS_PATH = path.resolve(HERE, '../test/corpus/secrets/labelled.jsonl');
/** CredData's repository and the commit the quality numbers are measured at (main on 29 September 2026). */
export const CREDDATA_REPO = 'https://github.com/Samsung/CredData';
export const CREDDATA_COMMIT = '0b1940e171725ad8937311120b191602608a4801';
/** Plan 2.4's unchanged targets for our own labelled corpus. */
export const TARGETS = { recall: 0.95, precision: 0.9 } as const;
/**
 * The share of CredData's labelled rows whose data file may be missing before `--gate` refuses the
 * run (review of 2.7): a partial `download_data.py` must not shrink the set the gate measures. A
 * proposed value; the first CI run's skipped count is the evidence to confirm or change it.
 */
export const CREDDATA_MAX_SKIPPED = 0.02;

export interface PlainCorpusRow {
  id: string;
  note: string;
  text: string;
  secrets: string[];
}
interface EncodedCorpusRow {
  id: string;
  note: string;
  text: string[];
  secrets: string[][];
}

export interface Counts {
  tp: number;
  fn: number;
  fp: number;
}
export interface Miss {
  id: string;
  note: string;
}
export interface FalsePositive {
  id: string;
  note: string;
  detector: string;
}
export interface SetReport extends Counts {
  name: string;
  texts: number;
  /** Labelled rows not scored because their data file is missing (CredData only). */
  skipped?: number;
  /** Labelled negative rows scored, and how many of them a false positive touches (CredData only). */
  negatives?: number;
  fpRows?: number;
  /** Exclusive approved tier families; their counts sum to the CredData totals. */
  tiers?: TierTotals;
  tierProblems?: string[];
  /** Per CredData rule name (CredData only). */
  categories?: CategoryReport[];
  recall: number;
  precision: number;
  misses: Miss[];
  falsePositives: FalsePositive[];
}

export const encodeCorpusRow = (r: PlainCorpusRow): EncodedCorpusRow => ({ id: r.id, note: r.note, text: encodeText(r.text), secrets: r.secrets.map(encodeText) });
export const decodeCorpusRow = (r: EncodedCorpusRow): PlainCorpusRow => ({ id: r.id, note: r.note, text: decodeText(r.text), secrets: r.secrets.map(decodeText) });

export function readCorpus(file: string = CORPUS_PATH): PlainCorpusRow[] {
  return readFileSync(file, 'utf8')
    .split('\n')
    .filter((l) => l.trim() !== '')
    .map((l) => decodeCorpusRow(JSON.parse(l) as EncodedCorpusRow));
}

/** An empty denominator is 0, never 1: an empty set can never meet a target (review of 2.7). */
const ratio = (a: number, b: number) => (b === 0 ? 0 : a / b);

/** Every span of every expected value in `text`. */
function expectedSpans(text: string, secrets: readonly string[]): Array<{ start: number; end: number; secret: number }> {
  const spans: Array<{ start: number; end: number; secret: number }> = [];
  secrets.forEach((s, i) => {
    if (s === '') return;
    for (let at = text.indexOf(s); at >= 0; at = text.indexOf(s, at + 1)) spans.push({ start: at, end: at + s.length, secret: i });
  });
  return spans;
}

const overlaps = (a: { start: number; end: number }, b: { start: number; end: number }) => a.start < b.end && b.start < a.end;
/** The detected value's span (a widened mask keeps it in `valueStart`/`valueEnd`). */
const valueSpan = (f: TextFinding) => ({ start: f.valueStart ?? f.start, end: f.valueEnd ?? f.end });

/** Score one text: which expected values were found, and which secret findings were not expected. */
export function scoreText(text: string, secrets: readonly string[], detectors: readonly Detector[] = BUILTIN_DETECTORS): Counts & { missed: number[]; extra: string[] } {
  const findings = scanString(text, detectors).findings.filter((f) => f.cls === 'secret');
  const spans = expectedSpans(text, secrets);
  const missed: number[] = [];
  let tp = 0;
  secrets.forEach((s, i) => {
    const mine = spans.filter((x) => x.secret === i);
    if (s !== '' && mine.length === 0) throw new Error(`expected secret ${i} does not occur in its text`);
    if (mine.some((x) => findings.some((f) => overlaps(valueSpan(f), x) || overlaps(f, x)))) tp += 1;
    else missed.push(i);
  });
  const extra = findings.filter((f) => !spans.some((x) => overlaps(f, x))).map((f) => f.detector);
  return { tp, fn: missed.length, fp: extra.length, missed, extra };
}

export function scoreCorpus(rows: readonly PlainCorpusRow[], detectors: readonly Detector[] = BUILTIN_DETECTORS, name = 'labelled corpus'): SetReport {
  const total: Counts = { tp: 0, fn: 0, fp: 0 };
  const misses: Miss[] = [];
  const falsePositives: FalsePositive[] = [];
  for (const r of rows) {
    const s = scoreText(r.text, r.secrets, detectors);
    total.tp += s.tp;
    total.fn += s.fn;
    total.fp += s.fp;
    if (s.fn > 0) misses.push({ id: r.id, note: r.note });
    for (const d of s.extra) falsePositives.push({ id: r.id, note: r.note, detector: d });
  }
  return { name, texts: rows.length, ...total, recall: ratio(total.tp, total.tp + total.fn), precision: ratio(total.tp, total.tp + total.fp), misses, falsePositives };
}

// ── CredData ──────────────────────────────────────────────────────────────────

/** Problems that stop CredData from being read: run before any data file is opened. */
export function credDataLicenceProblems(dir: string, opts: { requirePinned?: boolean } = {}): string[] {
  const problems: string[] = [];
  const licence = path.join(dir, 'LICENSE');
  if (!existsSync(licence)) problems.push(`${licence} is missing`);
  else if (!/Apache License\s+Version 2\.0/.test(readFileSync(licence, 'utf8'))) problems.push(`${licence} is not the Apache License 2.0 (CredData's code licence)`);
  if (!existsSync(path.join(dir, 'meta'))) problems.push(`${path.join(dir, 'meta')} is missing`);
  if (opts.requirePinned !== false) {
    const head = spawnSync('git', ['-C', dir, 'rev-parse', 'HEAD'], { encoding: 'utf8' });
    const sha = head.status === 0 ? head.stdout.trim() : null;
    if (sha !== CREDDATA_COMMIT) problems.push(`CredData HEAD is ${sha ?? 'unknown (not a git checkout)'}, not the pinned ${CREDDATA_COMMIT}`);
  }
  return problems;
}

/** One CSV line, with double-quoted fields. */
export function parseCsvLine(line: string): string[] {
  const out: string[] = [];
  let cur = '';
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i]!;
    if (quoted) {
      if (c === '"' && line[i + 1] === '"') {
        cur += '"';
        i += 1;
      } else if (c === '"') quoted = false;
      else cur += c;
    } else if (c === '"') quoted = true;
    else if (c === ',') {
      out.push(cur);
      cur = '';
    } else cur += c;
  }
  out.push(cur);
  return out;
}

export interface CredDataRow {
  id: string;
  filePath: string;
  lineStart: number;
  lineEnd: number;
  positive: boolean;
  valueStart: number | null;
  valueEnd: number | null;
  /** CredData's rule names (`Category`, split on `:`), e.g. `['Password']` or `['Slack Token', 'Token']`; empty when the column is absent. */
  categories: string[];
}

/** Every row of `meta/*.csv` (columns Id, FileID, Domain, RepoName, FilePath, LineStart, LineEnd, GroundTruth, ValueStart, ValueEnd, …, Category). */
export function readCredDataMeta(dir: string): CredDataRow[] {
  const rows: CredDataRow[] = [];
  const metaDir = path.join(dir, 'meta');
  for (const f of readdirSync(metaDir).filter((x) => x.endsWith('.csv')).sort()) {
    const lines = readFileSync(path.join(metaDir, f), 'utf8').split(/\r?\n/).filter((l) => l !== '');
    const header = parseCsvLine(lines[0] ?? '');
    const col = (name: string) => header.indexOf(name);
    const [cId, cPath, cStart, cEnd, cTruth, cVs, cVe, cCat] = ['Id', 'FilePath', 'LineStart', 'LineEnd', 'GroundTruth', 'ValueStart', 'ValueEnd', 'Category'].map(col);
    if ([cId, cPath, cStart, cEnd, cTruth].some((c) => c === undefined || c < 0)) throw new Error(`${f}: unexpected header ${header.join(',')}`);
    for (const line of lines.slice(1)) {
      const v = parseCsvLine(line);
      const num = (i: number | undefined) => (i === undefined || i < 0 || v[i] === undefined || v[i] === '' || Number(v[i]) < 0 ? null : Number(v[i]));
      const categories = cCat === undefined || cCat < 0 || !v[cCat] ? [] : v[cCat]!.split(':');
      rows.push({ id: v[cId!]!, filePath: v[cPath!]!, lineStart: Number(v[cStart!]), lineEnd: Number(v[cEnd!]), positive: v[cTruth!] === 'T', valueStart: num(cVs), valueEnd: num(cVe), categories });
    }
  }
  return rows;
}

/**
 * The UTF-16 index (a JavaScript string's) of code point `cp` of `line`. CredData's ValueStart and
 * ValueEnd are Python `str` indices, which count code points: its obfuscator and its benchmark slice
 * `line[ValueStart:ValueEnd]`. Every character outside the BMP (an emoji) before the value is two
 * code units here and one there, so the raw offset points before the value. Clamped to the line.
 */
export function codePointIndex(line: string, cp: number): number {
  let i = 0;
  for (let n = 0; n < cp && i < line.length; n++) {
    const hi = line.charCodeAt(i);
    i += hi >= 0xd800 && hi <= 0xdbff && i + 1 < line.length && (line.charCodeAt(i + 1) & 0xfc00) === 0xdc00 ? 2 : 1;
  }
  return i;
}

/** Recall and precision for one of CredData's rule names (a row counts under each of its `Category` names, as CredData's own benchmark counts it). */
export interface CategoryReport extends Counts {
  category: string;
  /** Labelled negative rows (F and X) under this name. */
  negatives: number;
  recall: number;
  precision: number;
}

/**
 * Score the labelled lines of a CredData checkout (data downloaded). Rows whose file is missing are skipped and counted.
 *
 * Each labelled text (file, LineStart..LineEnd) is scanned once and every row on it is scored against
 * that scan. A T row is a true positive when a secret finding overlaps its value, else a false
 * negative. Every secret finding that overlaps an F or X row and overlaps no T value of the same text
 * is a false positive, one per finding (the stricter unit, as for our corpus; CredData's own benchmark
 * counts a wrong row once). A finding that found a T value is that row's true positive and never also
 * a neighbouring negative row's false positive. `fpRows`, the negative rows such findings touch, is
 * reported beside it for comparison with CredData's unit; the targets read `fp`.
 */
export function scoreCredData(dir: string, detectors: readonly Detector[] = BUILTIN_DETECTORS, manifest: Tier3Manifest = TIER3): SetReport & { skipped: number; negatives: number; fpRows: number; categories: CategoryReport[]; tiers: TierTotals; tierProblems: string[] } {
  const total: Counts = { tp: 0, fn: 0, fp: 0 };
  const misses: Miss[] = [];
  const falsePositives: FalsePositive[] = [];
  const files = new Map<string, string[] | null>();
  const byCategory = new Map<string, Counts & { negatives: number }>();
  const tiers = newTierTotals();
  const tierProblems = new Set<string>();
  let skipped = 0;
  let texts = 0;
  let negatives = 0;
  let fpRows = 0;
  const groups = new Map<string, CredDataRow[]>();
  for (const r of readCredDataMeta(dir)) {
    const key = `${r.filePath}\u0000${r.lineStart}\u0000${r.lineEnd}`;
    const g = groups.get(key);
    if (g) g.push(r);
    else groups.set(key, [r]);
  }
  for (const group of groups.values()) {
    const { filePath, lineStart, lineEnd } = group[0]!;
    if (!files.has(filePath)) {
      const p = path.join(dir, filePath);
      files.set(filePath, existsSync(p) ? readFileSync(p, 'utf8').split('\n') : null);
    }
    const lines = files.get(filePath);
    if (!lines || lineStart < 1 || lineEnd > lines.length) {
      skipped += group.length;
      continue;
    }
    texts += group.length;
    const text = lines.slice(lineStart - 1, lineEnd).join('\n');
    const findings = scanString(text, detectors).findings.filter((f) => f.cls === 'secret');
    const firstLine = lines[lineStart - 1]!;
    const lastLine = lines[lineEnd - 1]!;
    const lastLineAt = text.length - lastLine.length;
    // The value's span: ValueStart on the first line, ValueEnd on the last (code points, see codePointIndex); the whole text when unmarked.
    const spanOf = (r: CredDataRow) =>
      r.valueStart === null ? { start: 0, end: text.length } : { start: codePointIndex(firstLine, r.valueStart), end: r.valueEnd === null ? text.length : lastLineAt + codePointIndex(lastLine, r.valueEnd) };
    const hits = (span: { start: number; end: number }) => findings.filter((f) => overlaps(valueSpan(f), span) || overlaps(f, span));
    const positiveSpans = group.filter((r) => r.positive).map(spanOf);
    for (const r of group) {
      const span = spanOf(r);
      let tp = 0;
      let fn = 0;
      let fp = 0;
      if (r.positive) {
        if (hits(span).length > 0) tp = 1;
        else {
          fn = 1;
          misses.push({ id: r.id, note: filePath });
        }
      } else {
        negatives += 1;
        const own = hits(span).filter((f) => !positiveSpans.some((p) => overlaps(valueSpan(f), p) || overlaps(f, p)));
        fp = own.length;
        if (own.length > 0) fpRows += 1;
        for (const f of own) falsePositives.push({ id: r.id, note: filePath, detector: f.detector });
      }
      total.tp += tp;
      total.fn += fn;
      total.fp += fp;
      try {
        const family = tiers[tierFamily(r.categories, r.filePath, manifest)];
        family.tp += tp; family.fn += fn; family.fp += fp;
      } catch (error) { tierProblems.add(String(error)); }
      for (const c of r.categories) {
        const a = byCategory.get(c) ?? { tp: 0, fn: 0, fp: 0, negatives: 0 };
        a.tp += tp;
        a.fn += fn;
        a.fp += fp;
        if (!r.positive) a.negatives += 1;
        byCategory.set(c, a);
      }
    }
  }
  const categories = [...byCategory.entries()]
    .map(([category, a]) => ({ category, ...a, recall: ratio(a.tp, a.tp + a.fn), precision: ratio(a.tp, a.tp + a.fp) }))
    .sort((x, y) => y.tp + y.fn - (x.tp + x.fn) || x.category.localeCompare(y.category));
  return { name: `CredData ${CREDDATA_COMMIT.slice(0, 12)}`, texts, ...total, recall: ratio(total.tp, total.tp + total.fn), precision: ratio(total.tp, total.tp + total.fp), misses, falsePositives, skipped, negatives, fpRows, categories, tiers, tierProblems: [...tierProblems] };
}

/** Clone CredData at the pinned commit into `dir` (metadata only; its own `download_data.py` fetches the data) and check its licence. */
export function fetchCredData(dir: string): string[] {
  const run = (args: string[], cwd?: string) => spawnSync('git', args, { encoding: 'utf8', cwd, stdio: ['ignore', 'pipe', 'pipe'] });
  if (!existsSync(dir)) {
    const c = run(['clone', '--filter=blob:none', '--no-checkout', CREDDATA_REPO, dir]);
    if (c.status !== 0) return [`git clone failed: ${c.stderr.trim()}`];
  }
  const co = run(['-C', dir, 'checkout', '--quiet', CREDDATA_COMMIT]);
  if (co.status !== 0) return [`git checkout ${CREDDATA_COMMIT} failed: ${co.stderr.trim()}`];
  return credDataLicenceProblems(dir);
}

// ── report ────────────────────────────────────────────────────────────────────

export function combine(reports: readonly SetReport[]): Counts & { recall: number; precision: number } {
  const c = reports.reduce<Counts>((a, r) => ({ tp: a.tp + r.tp, fn: a.fn + r.fn, fp: a.fp + r.fp }), { tp: 0, fn: 0, fp: 0 });
  return { ...c, recall: ratio(c.tp, c.tp + c.fn), precision: ratio(c.tp, c.tp + c.fp) };
}

const pct = (x: number) => `${(x * 100).toFixed(1)} %`;
/** Rule names the text report lists (the JSON report has every one). */
export const REPORT_CATEGORIES = 25;

export function renderReport(reports: readonly SetReport[], gate: boolean): string[] {
  const out: string[] = [];
  for (const r of reports) {
    out.push(`secret-quality: ${r.name}: ${r.texts} texts, ${r.tp + r.fn} expected secrets${r.skipped === undefined ? '' : `, ${r.skipped} labelled row(s) skipped (data file missing)`}`);
    out.push(`  recall ${pct(r.recall)} (${r.tp}/${r.tp + r.fn}), precision ${pct(r.precision)} (${r.tp}/${r.tp + r.fp})`);
    if (r.fpRows !== undefined) out.push(`  negative rows: ${r.negatives ?? 0} scored, ${r.fpRows} with a false-positive finding (${r.fp} findings); precision by row, CredData's own unit and not the gate's: ${pct(ratio(r.tp, r.tp + r.fpRows))}`);
    if (r.categories && r.categories.length > 0) {
      out.push(`  by CredData rule (a row counts under each of its names; ${Math.min(REPORT_CATEGORIES, r.categories.length)} of ${r.categories.length} by positives, --json has all):`);
      // A rule with no finding has no precision to show (the JSON keeps ratio()'s 0).
      for (const c of r.categories.slice(0, REPORT_CATEGORIES)) out.push(`    ${c.category}: recall ${pct(c.recall)} (${c.tp}/${c.tp + c.fn}), precision ${c.tp + c.fp === 0 ? 'n/a' : pct(c.precision)} (${c.tp}/${c.tp + c.fp}), ${c.negatives} negative row(s)`);
    }
    if (r.misses.length > 0) out.push(`  missed: ${r.misses.map((m) => `${m.id} (${m.note})`).join('; ')}`);
    if (r.falsePositives.length > 0) out.push(`  false positives: ${r.falsePositives.map((f) => `${f.id} ${f.detector}`).join('; ')}`);
  }
  const all = combine(reports);
  out.push(`secret-quality: combined recall ${pct(all.recall)}, precision ${pct(all.precision)}; diagnostic combined score; corpus-only targets recall >= ${pct(TARGETS.recall)}, precision >= ${pct(TARGETS.precision)} (tiered gate ${gate ? 'on' : 'off; pass --gate, as CI\'s secret-quality job does (2.7)'})`);
  return out;
}

export function meetsTargets(reports: readonly SetReport[]): boolean {
  const all = combine(reports);
  return all.recall >= TARGETS.recall && all.precision >= TARGETS.precision;
}

/**
 * Why a CredData run cannot back the gate: no labelled row scored, or more than
 * `CREDDATA_MAX_SKIPPED` of them skipped because the data download was partial. The combined
 * number would otherwise fall back to our own corpus, which is not a recall gate (review of 2.7).
 */
export function credDataGateProblems(r: Pick<SetReport, 'texts' | 'skipped'>): string[] {
  const skipped = r.skipped ?? 0;
  if (r.texts === 0) return [`CredData scored no labelled row (${skipped} skipped: data files missing); run its download_data.py in the checkout`];
  const share = skipped / (r.texts + skipped);
  if (share > CREDDATA_MAX_SKIPPED) return [`CredData skipped ${skipped} of ${r.texts + skipped} labelled rows (${(share * 100).toFixed(1)} %, over ${(CREDDATA_MAX_SKIPPED * 100).toFixed(0)} %): the data download is incomplete`];
  return [];
}

function argValue(argv: readonly string[], flag: string): string | null {
  const i = argv.indexOf(flag);
  return i >= 0 && i + 1 < argv.length ? argv[i + 1]! : null;
}

/** `requirePinned: false` is for tests only: the CLI always requires the pinned commit. */
export async function run(argv: readonly string[], opts: { requirePinned?: boolean } = {}): Promise<number> {
  if (argv.includes('--encode-corpus')) {
    const rows = readFileSync(0, 'utf8').split('\n').filter((l) => l.trim() !== '').map((l) => JSON.parse(l) as PlainCorpusRow);
    for (const r of rows) for (const [i, s] of r.secrets.entries()) if (!r.text.includes(s)) throw new Error(`${r.id}: secret ${i} does not occur in its text`);
    process.stdout.write(rows.map((r) => JSON.stringify(encodeCorpusRow(r))).join('\n') + '\n');
    return 0;
  }
  if (argv.includes('--decode-corpus')) {
    process.stdout.write(readCorpus().map((r) => JSON.stringify(r)).join('\n') + '\n');
    return 0;
  }
  const fetchDir = argValue(argv, '--fetch-creddata');
  if (fetchDir) {
    const problems = fetchCredData(fetchDir);
    for (const p of problems) console.error(`secret-quality: ${p}`);
    if (problems.length === 0) console.log(`secret-quality: CredData ${CREDDATA_COMMIT} in ${fetchDir}, licence checked; run its download_data.py there, then pass --creddata ${fetchDir}`);
    return problems.length === 0 ? 0 : 1;
  }
  const historyBase = argValue(argv, '--check-ratchet-base');
  if (historyBase) {
    const problems = baselineHistoryProblems(historyBase, readBaselines());
    for (const problem of problems) console.error(`secret-quality: ${problem}`);
    return problems.length ? 1 : 0;
  }
  const reports: SetReport[] = [scoreCorpus(readCorpus())];
  const cred = argValue(argv, '--creddata');
  // The gate measures real traffic, not only our own labelled corpus, which avoids most formats it was written without.
  if (argv.includes('--gate') && !cred) {
    console.error('secret-quality: --gate needs a CredData run (--creddata <dir>; --fetch-creddata <dir> clones the pinned commit): our corpus alone is not a recall gate');
    return 1;
  }
  const gate = argv.includes('--gate');
  const gateProblems: string[] = [];
  if (cred) {
    const problems = credDataLicenceProblems(cred, { requirePinned: opts.requirePinned });
    if (problems.length > 0) {
      for (const p of problems) console.error(`secret-quality: ${p}`);
      return 1;
    }
    const credReport = scoreCredData(cred);
    reports.push(credReport);
    if (gate) gateProblems.push(...credDataGateProblems(credReport), ...credReport.tierProblems, ...tierGateProblems(reports[0]!, credReport.tiers, readBaselines()));
  }
  const tierBase = argValue(argv, '--tier-base');
  let tierChange;
  if (cred && tierBase) {
    const prior = tier3AtBase(tierBase);
    const previous = scoreCredData(cred, BUILTIN_DETECTORS, prior ?? { ...TIER3, files: [], identifierRules: [] });
    tierChange = tieringChange(prior, previous.tiers, reports[1]!.tiers!);
  }
  const report = { tier3Membership: TIER3, ...(tierChange ? { tieringChange: tierChange } : {}), targets: TARGETS, sets: reports, combined: combine(reports), ...(reports[1]?.tiers ? { launchGaps: launchGaps(reports[1].tiers) } : {}), ...(gate ? { gateProblems } : {}) };
  const output = argValue(argv, '--out');
  if (output) writeFileSync(output, JSON.stringify(report, null, 2) + '\n');
  if (argv.includes('--json')) console.log(JSON.stringify(report, null, 2));
  else {
    for (const l of renderReport(reports, gate)) console.log(l);
    const tiers = reports[1]?.tiers;
    if (tiers) for (const l of renderTiers(tiers, readBaselines())) console.log(l);
    if (tierChange) console.log(`secret-quality: Tier 3 membership ${tierChange.changed ? 'CHANGED' : 'unchanged'}; counts before/after/delta: ${JSON.stringify(tierChange)}`);
  }
  if (!cred && !argv.includes('--json')) console.log(`secret-quality: CredData not measured (pass --creddata <dir>; --fetch-creddata <dir> clones ${CREDDATA_COMMIT.slice(0, 12)})`);
  for (const p of gateProblems) console.error(`secret-quality: gate refused: ${p}`);
  if (gateProblems.length > 0) return 1;
  return 0; // --gate enforces the corpus targets and tier ratchets through gateProblems above.
}

if (import.meta.main) process.exit(await run(process.argv.slice(2)));
