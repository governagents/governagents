/**
 * The arguments and the input of `bench-local-scan.ts`, apart from the bench itself so a test can
 * read them without loading the bench (which builds and spawns the compiled hook).
 */
import * as path from 'node:path';
import { benchText, parseBenchTextVariant, type BenchTextVariant } from '../../policy/scripts/bench-text';

export interface BenchArgs {
  runs: number;
  warmup: number;
  bytes: number;
  p99Ms: number;
  binary: string | null;
  /** The text (`packages/policy/scripts/bench-text.ts`): `representative` (the default) or the old `ascii` one. */
  text: BenchTextVariant;
  json: boolean;
  /**
   * `--out <file>` (CI): the report as JSON, written whether the gate passes or fails, so CI keeps it as an
   * artifact while the log keeps the readable summary (`bench-classify.ts` has the same flag).
   */
  out: string | null;
  /** Temporary Windows CI exception: report latency misses, still fail functional errors. */
  reportLatencyOnly: boolean;
}

export function parseBenchArgs(argv: readonly string[]): BenchArgs {
  const out: BenchArgs = { runs: 50, warmup: 3, bytes: 1_000_000, p99Ms: 10, binary: null, text: 'representative', json: false, out: null, reportLatencyOnly: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    const num = () => { const v = Number(argv[++i]); if (!Number.isFinite(v) || v < 0) throw new Error(`bench-local-scan: ${a} needs a number`); return v; };
    if (a === '--runs') out.runs = Math.max(1, Math.floor(num()));
    else if (a === '--warmup') out.warmup = Math.floor(num());
    else if (a === '--bytes') out.bytes = Math.floor(num());
    else if (a === '--p99-ms') out.p99Ms = num();
    else if (a === '--binary') { const v = argv[++i]; if (!v) throw new Error('bench-local-scan: --binary needs a path'); out.binary = path.resolve(v); }
    else if (a === '--json') out.json = true;
    else if (a === '--report-latency-only') out.reportLatencyOnly = true;
    else if (a === '--out') { const v = argv[++i]; if (!v || v.startsWith('--')) throw new Error('bench-local-scan: --out needs a path'); out.out = v; }
    else if (a === '--text') out.text = parseBenchTextVariant(argv[++i], 'bench-local-scan');
    else throw new Error(`bench-local-scan: unknown argument ${JSON.stringify(a)}`);
  }
  // The engine scans at most 1 MiB of text per event; the rest of the event (paths, ids) needs room too.
  if (out.bytes > 1_040_000) throw new Error('bench-local-scan: --bytes must leave room under the 1 MiB scan limit (at most 1040000)');
  return out;
}

/**
 * `bytes` of text that looks like a working tree, with five fake credentials spread through it: the builder
 * `bench-classify.ts` uses too (`packages/policy/scripts/bench-text.ts`), so the two gates read the same text.
 * Review fix (17 Oct 2026): representative by default (`@`, one non-ASCII character per few lines; the old pure-ASCII
 * text made every run take the engine's byte path); `--text ascii` is the old one.
 */
export function benchInput(bytes: number, variant: BenchTextVariant = 'representative'): { text: string; secrets: string[] } {
  const { text, secrets } = benchText(bytes, variant);
  return { text, secrets };
}

/**
 * What `--out` writes and `--json` prints: the bench's result, the gate's failures and whether it passed. The
 * failures are the run problems plus the p99 verdict, so a red CI step's artifact says why, with its numbers.
 */
export function benchReport<R extends object>(result: R, failures: readonly string[]): R & { failures: string[]; ok: boolean } {
  return { ...result, failures: [...failures], ok: failures.length === 0 };
}

/** Preserve every measured failure in the report; only an explicit latency exception softens the exit status. */
export function scanBenchVerdict(problems: readonly string[], totalMs: { p99: number } | null, limit: number, reportLatencyOnly = false): { failures: string[]; blockingFailures: string[] } {
  const failures = [...problems];
  const blockingFailures = [...problems];
  if (!totalMs || !Number.isFinite(totalMs.p99)) {
    failures.push('no run reported valid timings');
    blockingFailures.push('no run reported valid timings');
  } else if (totalMs.p99 >= limit) {
    const miss = `p99 of the local scan (prepare and scan) is ${totalMs.p99} ms, at or above ${limit} ms`;
    failures.push(miss);
    if (!reportLatencyOnly) blockingFailures.push(miss);
  }
  return { failures, blockingFailures };
}
