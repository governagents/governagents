/**
 * The bench itself builds and
 * spawns the compiled hook; this checks its arguments and its input without building anything.
 *
 * Review fix (17 Oct 2026): the 1 MB Write was pure ASCII, so every run took the engine's byte path and the
 * 10 ms gate measured only that best case. The input now comes from the builder `bench-classify.ts` uses
 * (`packages/policy/scripts/bench-text.ts`), representative of real source by default.
 */
import { describe, expect, it } from 'bun:test';
import { benchInput, benchReport, parseBenchArgs, scanBenchVerdict } from '../scripts/bench-local-scan-input';
import { benchLines } from '../../policy/scripts/bench-text';

describe('bench-local-scan', () => {
  it('only softens latency; functional failures, missing timings and the strict default still block', () => {
    expect(parseBenchArgs(['--report-latency-only']).reportLatencyOnly).toBe(true);
    const strict = scanBenchVerdict([], { p99: 80 }, 10);
    expect(strict.blockingFailures).toEqual(strict.failures);
    expect(strict.failures).toHaveLength(1);
    const reported = scanBenchVerdict([], { p99: 80 }, 10, true);
    expect(reported.failures).toEqual(strict.failures);
    expect(reported.blockingFailures).toEqual([]);
    for (const problem of ['run 1: exit 2', 'run 1: replaced 4 of the 5 secrets', 'run 1: no timings']) {
      expect(scanBenchVerdict([problem], { p99: 80 }, 10, true).blockingFailures).toEqual([problem]);
    }
    expect(scanBenchVerdict([], null, 10, true).blockingFailures).toHaveLength(1);
    expect(scanBenchVerdict([], { p99: NaN }, 10, true).blockingFailures).toHaveLength(1);
    expect(scanBenchVerdict([], { p99: 9 }, 10, true)).toEqual({ failures: [], blockingFailures: [] });
  });
  it('parses its arguments, the text variant included, and refuses bad ones', () => {
    expect(parseBenchArgs([])).toEqual({ runs: 50, warmup: 3, bytes: 1_000_000, p99Ms: 10, binary: null, text: 'representative', json: false, out: null, reportLatencyOnly: false });
    expect(parseBenchArgs(['--text', 'ascii']).text).toBe('ascii');
    expect(() => parseBenchArgs(['--text', 'latin1'])).toThrow('--text');
    expect(() => parseBenchArgs(['--bytes', '2000000'])).toThrow('1 MiB scan limit');
    expect(() => parseBenchArgs(['--nope'])).toThrow('unknown argument');
  });

  // CI keeps the report as an artifact, pass or fail, while the log keeps the readable summary.
  it('--out takes a path, and the report it writes carries the failures and whether the gate passed', () => {
    expect(parseBenchArgs(['--out', '/tmp/bench-local-scan.json']).out).toBe('/tmp/bench-local-scan.json');
    expect(parseBenchArgs(['--out', 'r.json', '--json'])).toMatchObject({ out: 'r.json', json: true });
    expect(() => parseBenchArgs(['--out'])).toThrow('--out needs a path');
    expect(() => parseBenchArgs(['--out', '--json'])).toThrow('--out needs a path');
    const result = { runs: 50, totalMs: { min: 8, p50: 9, p95: 9.5, p99: 11, max: 12 }, p99Limit: 10, problems: [] as string[] };
    const red = benchReport(result, ['p99 of the local scan (prepare and scan) is 11 ms, at or above 10 ms']);
    expect(red).toEqual({ ...result, failures: ['p99 of the local scan (prepare and scan) is 11 ms, at or above 10 ms'], ok: false });
    expect(benchReport(result, [])).toMatchObject({ failures: [], ok: true, totalMs: result.totalMs });
  });

  it('the Write content is the shared representative text: `@`, a non-ASCII character, five secrets', () => {
    const { text, secrets } = benchInput(100_000);
    expect(text.length).toBe(100_000);
    expect(secrets).toHaveLength(5);
    for (const s of secrets) expect(text).toContain(s);
    expect(text).toContain('@');
    expect(/[^\x00-\x7f]/.test(text)).toBe(true);
    // Every line of the shared builder's representative set appears, so the two gates read the same text.
    for (const line of benchLines('representative')) expect(text).toContain(line);
    const ascii = benchInput(100_000, 'ascii').text;
    expect([ascii.includes('@'), /[^\x00-\x7f]/.test(ascii)]).toEqual([false, false]);
  });
});
