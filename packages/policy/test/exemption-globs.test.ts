/**
 * Path and repository globs and vendor-published samples (`src/secrets/path-globs.ts`, `src/secrets/vendor-samples.ts`).
 */
import { describe, expect, it } from 'bun:test';
import { allPathsMatch, matchPathGlob, pathGlobProblem, pathSegments, relativeToRoot, repoGlobProblem, repoMatches, scanText, segmentMatch, VENDOR_SAMPLES, vendorSampleValue } from '../src/classify';

describe('path globs', () => {
  it('saved globs: relative, *, ** and ? only, no . or .. segment, ** as a whole segment', () => {
    for (const g of ['**/test/fixtures/**', '.env.example', 'test/*.json', 'a/?b/**', './fixtures/**', '*']) expect({ g, problem: pathGlobProblem(g) }).toEqual({ g, problem: null });
    for (const g of ['', '   ', '/etc/**', '~/x', 'C:/x', 'a\\b', 'a//b', 'a/', 'a/../b', './../x', 'a/./b', 'a**', 'x/**y/z', '[ab]', '{a,b}', '!x', 'a\u0000b', 'x'.repeat(257), Array(33).fill('a').join('/'), 7]) {
      expect({ g, ok: pathGlobProblem(g) === null }).toEqual({ g, ok: false });
    }
  });

  it('a glob without / matches the file name anywhere; with / the whole path from the workspace root', () => {
    expect(matchPathGlob('.env.example', 'apps/web/.env.example')).toBe(true);
    expect(matchPathGlob('.env.example', '/w/repo/.env.example', '/w/repo')).toBe(true);
    expect(matchPathGlob('*.json', '/w/repo/a/.env.json', '/w/repo')).toBe(true);
    expect(matchPathGlob('test/fixtures/**', '/w/repo/test/fixtures/a/b.json', '/w/repo')).toBe(true);
    expect(matchPathGlob('test/fixtures/**', '/w/repo/src/test/fixtures/a.json', '/w/repo')).toBe(false);
    expect(matchPathGlob('**/test/fixtures/**', '/w/repo/src/test/fixtures/a.json', '/w/repo')).toBe(true);
    expect(matchPathGlob('**/test/fixtures/**', 'test/fixtures/a.json')).toBe(true);
    expect(matchPathGlob('**/test/fixtures/**', 'C:\\w\\repo\\test\\fixtures\\a.json', 'C:\\w\\repo')).toBe(true);
    expect(matchPathGlob('a/?.ts', 'a/b.ts')).toBe(true);
    expect(matchPathGlob('a/?.ts', 'a/bc.ts')).toBe(false);
  });

  it('fails closed: .. in a path never matches; an absolute path outside the root matches only file-name and leading-** globs', () => {
    expect(matchPathGlob('**/test/fixtures/**', '/w/repo/test/fixtures/../../src/config.ts', '/w/repo')).toBe(false);
    expect(matchPathGlob('test/fixtures/**', '/etc/test/fixtures/x', '/w/repo')).toBe(false);
    expect(matchPathGlob('**/fixtures/**', '/etc/fixtures/x', '/w/repo')).toBe(true);
    expect(matchPathGlob('test/**', '/test/x', null)).toBe(false);
    expect(matchPathGlob('/etc/**', '/etc/x')).toBe(false);
    expect(pathSegments('')).toBeNull();
    expect(pathSegments('a/../b')).toBeNull();
    expect(pathSegments('./a//b/')).toEqual(['a', 'b']);
    expect(relativeToRoot('/w/repo/a', '/w/repo/')).toBe('a');
    expect(relativeToRoot('/w/repository/a', '/w/repo')).toBe('/w/repository/a');
  });

  it('every path must match for allPathsMatch; none given is no match', () => {
    expect(allPathsMatch(['**/fixtures/**'], ['/w/r/fixtures/a', '/w/r/x/fixtures/b'], '/w/r')).toBe(true);
    expect(allPathsMatch(['**/fixtures/**'], ['/w/r/fixtures/a', '/w/r/src/b'], '/w/r')).toBe(false);
    expect(allPathsMatch(['**/fixtures/**'], [], '/w/r')).toBe(false);
    expect(allPathsMatch([], ['/w/r/fixtures/a'], '/w/r')).toBe(false);
  });

  it('repository globs match the workspace directory name only', () => {
    expect(repoGlobProblem('payments-*')).toBeNull();
    expect(repoGlobProblem('org/payments')).not.toBeNull();
    expect(repoGlobProblem('**')).not.toBeNull();
    expect(repoMatches(['payments-*'], '/Users/dev/code/payments-api')).toBe(true);
    expect(repoMatches(['payments-*'], '/Users/dev/code/billing')).toBe(false);
    expect(repoMatches(['payments-*'], null)).toBe(false);
    expect(repoMatches(['org/payments'], '/x/org/payments')).toBe(false);
  });

  it('the wildcard match is linear: a hostile glob and path finish at once', () => {
    const started = performance.now();
    expect(segmentMatch('*a*a*a*a*a*a*a*a*b', 'a'.repeat(4_000))).toBe(false);
    expect(matchPathGlob(Array(16).fill('**').join('/') + '/z', Array(200).fill('a').join('/'))).toBe(false);
    expect(performance.now() - started).toBeLessThan(500);
  });
});

describe('vendor samples', () => {
  it('each decodes to a value the engine finds with the listed detector, over the whole value, as a sandbox key, with an official source', () => {
    expect(VENDOR_SAMPLES.length).toBeGreaterThan(0);
    const ids = new Set<string>();
    for (const sample of VENDOR_SAMPLES) {
      expect(ids.has(sample.id)).toBe(false);
      ids.add(sample.id);
      const value = vendorSampleValue(sample);
      const text = `key: ${value}`;
      const [f] = scanText(text);
      expect({ id: sample.id, detector: f?.detector, start: f?.start, end: f?.end, cls: f?.secret?.secretClass }).toEqual({ id: sample.id, detector: sample.detector, start: 5, end: text.length, cls: 'sandbox' });
      expect(sample.sourceUrl).toMatch(/^https:\/\/[a-z0-9.-]+\//);
      expect(sample.source.length).toBeGreaterThan(10);
    }
  });
});
