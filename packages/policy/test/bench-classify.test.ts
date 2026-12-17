/**
 * The classifier bench (`scripts/bench-classify.ts`). The gate itself (p99 under 5 ms on
 * 1 MB) runs in CI's `corpus-quality-gates` job; this checks the arguments, the input and a small run.
 */
import { describe, expect, it } from 'bun:test';
import { benchShape, benchText, judge, parseBenchArgs, run, SHAPES } from '../scripts/bench-classify';
import { BENCH_TEXT_VARIANTS, benchLines } from '../scripts/bench-text';

describe('bench-classify', () => {
  it('parses its arguments and refuses bad ones', () => {
    expect(parseBenchArgs([])).toEqual({ runs: 200, warmup: 20, bytes: 1_000_000, p99Ms: 5, shapes: [...SHAPES], text: 'representative', json: false, out: null });
    expect(parseBenchArgs(['--text', 'ascii']).text).toBe('ascii');
    expect(() => parseBenchArgs(['--text', 'utf8'])).toThrow('--text');
    expect(parseBenchArgs(['--runs', '3', '--bytes', '5000', '--shapes', 'mcp,shell', '--p99-ms', '9']).shapes).toEqual(['mcp', 'shell']);
    expect(() => parseBenchArgs(['--shapes', 'egress'])).toThrow('--shapes');
    expect(() => parseBenchArgs(['--runs', 'x'])).toThrow('needs a number');
    expect(() => parseBenchArgs(['--nope'])).toThrow('unknown argument');
  });

  it('builds the input at the requested size with five fake secrets, and every shape finds them', () => {
    const { text, secrets } = benchText(20_000);
    expect(text.length).toBe(20_000);
    expect(secrets).toHaveLength(5);
    for (const s of secrets) expect(text).toContain(s);
    for (const shape of SHAPES) {
      const r = benchShape(shape, { runs: 3, warmup: 1, bytes: 20_000 });
      expect(r.secretsFound).toBeGreaterThanOrEqual(5);
      expect(r.action.startsWith('deny')).toBe(true);
      expect(r.runs).toBe(3);
    }
  });

  // Review fix (17 Oct 2026): the gated text is representative of real source. The engine's fast paths are the byte walk
  // (all-ASCII strings only) and skipping the `@` rules when the text has no `@`, so a pure-ASCII, `@`-free text times
  // only their best case.
  it('the gated text has what real source has: `@`, a non-ASCII character, keyword-like words; `ascii` is the old best case', () => {
    const { text } = benchText(200_000);
    expect(text).toContain('@');
    expect(/[^\x00-\x7f]/.test(text)).toBe(true);
    for (const w of ['idx', 'token', 'password', "from '@", '@param', '@example.com']) expect(text).toContain(w);
    const ascii = benchText(200_000, 'ascii').text;
    expect([ascii.includes('@'), /[^\x00-\x7f]/.test(ascii)]).toEqual([false, false]);
    // The default the gate (and CI) runs is the representative text.
    expect(parseBenchArgs([]).text).toBe('representative');
    expect(BENCH_TEXT_VARIANTS).toEqual(['representative', 'ascii', 'repo']);
    expect(benchLines('representative').length).toBeGreaterThan(benchLines('ascii').length);
    // `repo`: this repository's own src/ TypeScript, with the five secrets between its lines.
    const repo = benchText(100_000, 'repo');
    expect(repo.text.length).toBe(100_000);
    for (const secret of repo.secrets) expect(repo.text).toContain(secret);
    expect(repo.text).toContain('import ');
    expect(parseBenchArgs(['--text', 'repo']).text).toBe('repo');
  });

  it('judges the p99 budget and the secrets found', () => {
    const r = { shape: 'mcp' as const, inputBytes: 1, runs: 1, secretsFound: 5, action: 'deny', ms: { min: 1, p50: 1, p95: 1, p99: 6, max: 6 } };
    expect(judge([r], 5)).toEqual(['mcp: p99 6 ms is at or above 5 ms']);
    expect(judge([{ ...r, ms: { ...r.ms, p99: 4 } }], 5)).toEqual([]);
    expect(judge([{ ...r, ms: { ...r.ms, p99: 4 }, secretsFound: 3 }], 5)).toEqual(['mcp: found 3 of the 5 secrets']);
    const out: string[] = [];
    expect(run(['--runs', '2', '--warmup', '0', '--bytes', '5000', '--p99-ms', '1000'], (s) => out.push(s))).toBe(0);
    expect(out.join('\n')).toContain('every shape under 1000 ms p99');
    expect(run(['--bogus'], () => {}, () => {})).toBe(2);
  });
});
