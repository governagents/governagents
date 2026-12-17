import { describe, expect, test } from 'bun:test';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseArgs } from '../scripts/check-sources';
import { INCIDENTS } from '../src/index';
import { changedSources, checkLink, checkSources, librarySources, sourceCheckText, type FetchLike } from '../src/source-check';

type Route = number | { status: number; location?: string } | 'hang' | 'throw';

function stub(routes: Record<string, Route | { HEAD?: Route; GET?: Route }>): { fetch: FetchLike; calls: string[] } {
  const calls: string[] = [];
  const fetch: FetchLike = (url, init) => {
    calls.push(`${init.method} ${url}`);
    const entry = routes[url];
    const route = (entry && typeof entry === 'object' && ('HEAD' in entry || 'GET' in entry) ? (entry as { HEAD?: Route; GET?: Route })[init.method] : entry) as Route | undefined;
    if (route === undefined) return Promise.resolve(new Response(null, { status: 404 }));
    if (route === 'throw') return Promise.reject(new Error('ECONNREFUSED'));
    if (route === 'hang') return new Promise<Response>((_, reject) => init.signal.addEventListener('abort', () => reject(new Error('aborted'))));
    const r = typeof route === 'number' ? { status: route } : route;
    return Promise.resolve(new Response(null, { status: r.status, headers: r.location ? { location: r.location } : {} }));
  };
  return { fetch, calls };
}

describe('checkLink', () => {
  test('200 passes on HEAD alone', async () => {
    const s = stub({ 'https://a.test/x': 200 });
    const r = await checkLink('https://a.test/x', { fetch: s.fetch });
    expect(r).toMatchObject({ status: 'ok', httpStatus: 200, method: 'HEAD', redirects: 0 });
    expect(s.calls).toEqual(['HEAD https://a.test/x']);
  });

  test('a redirect to a 200 passes and reports where it ended', async () => {
    const s = stub({ 'https://a.test/old': { status: 301, location: '/new' }, 'https://a.test/new': 200 });
    const r = await checkLink('https://a.test/old', { fetch: s.fetch });
    expect(r).toMatchObject({ status: 'ok', redirects: 1, finalUrl: 'https://a.test/new' });
  });

  test('404 is broken, after a GET retry', async () => {
    const s = stub({});
    const r = await checkLink('https://a.test/gone', { fetch: s.fetch });
    expect(r).toMatchObject({ status: 'broken', httpStatus: 404, method: 'GET', reason: 'HTTP 404' });
    expect(s.calls).toEqual(['HEAD https://a.test/gone', 'GET https://a.test/gone']);
  });

  test('a timeout is broken', async () => {
    const s = stub({ 'https://slow.test/': 'hang' });
    const r = await checkLink('https://slow.test/', { fetch: s.fetch, timeoutMs: 20 });
    expect(r.status).toBe('broken');
    expect(r.reason).toBe('timeout after 20 ms');
  });

  test('a redirect loop is broken', async () => {
    const s = stub({ 'https://a.test/1': { status: 302, location: 'https://a.test/2' }, 'https://a.test/2': { status: 302, location: 'https://a.test/1' } });
    const r = await checkLink('https://a.test/1', { fetch: s.fetch });
    expect(r).toMatchObject({ status: 'broken', reason: 'redirect loop' });
  });

  test('too many redirects is broken', async () => {
    const routes: Record<string, Route> = {};
    for (let i = 0; i < 10; i++) routes[`https://a.test/${i}`] = { status: 307, location: `https://a.test/${i + 1}` };
    const r = await checkLink('https://a.test/0', { fetch: stub(routes).fetch, maxRedirects: 3 });
    expect(r).toMatchObject({ status: 'broken', reason: 'more than 3 redirects' });
  });

  test('a redirect with no Location is broken', async () => {
    const r = await checkLink('https://a.test/x', { fetch: stub({ 'https://a.test/x': 302 }).fetch });
    expect(r).toMatchObject({ status: 'broken', reason: 'HTTP 302 with no Location' });
  });

  test('a network error is broken', async () => {
    const r = await checkLink('https://down.test/', { fetch: stub({ 'https://down.test/': 'throw' }).fetch });
    expect(r).toMatchObject({ status: 'broken', reason: 'network error: ECONNREFUSED' });
  });

  test('a site that refuses HEAD but serves GET passes', async () => {
    const r = await checkLink('https://a.test/x', { fetch: stub({ 'https://a.test/x': { HEAD: 405, GET: 200 } }).fetch });
    expect(r).toMatchObject({ status: 'ok', method: 'GET' });
  });

  test('401, 403 and 429 are blocked (a person must open the link), not broken', async () => {
    for (const code of [401, 403, 429]) {
      const r = await checkLink('https://a.test/x', { fetch: stub({ 'https://a.test/x': code }).fetch });
      expect(r.status).toBe('blocked');
    }
  });

  test('sends a user agent and never follows redirects automatically', async () => {
    const seen: Parameters<FetchLike>[1][] = [];
    await checkLink('https://a.test/x', { fetch: (_u, init) => { seen.push(init); return Promise.resolve(new Response(null, { status: 200 })); } });
    expect(seen[0]!.redirect).toBe('manual');
    expect(seen[0]!.headers['user-agent']).toContain('swayantra-incident-source-check');
  });
});

describe('checkSources', () => {
  const lib = [
    { id: 'doc', provenance: 'documented' as const, sources: [{ url: 'https://p.test/', kind: 'primary' as const, checkedAt: '2026-07-01' }, { url: 'https://s.test/', kind: 'secondary' as const }] },
    { id: 'rep', provenance: 'reconstructed' as const, sources: [{ url: 'https://r.test/', kind: 'primary' as const }] },
    { id: 'syn', provenance: 'synthetic' as const },
  ];

  test('a broken primary of a documented incident fails; a broken secondary or reconstructed source is only reported', async () => {
    const report = await checkSources(librarySources(lib), { fetch: stub({}).fetch, now: () => new Date('2026-10-20T00:00:00Z') });
    expect(report.counts).toEqual({ ok: 0, blocked: 0, broken: 3 });
    expect(report.failures.map((f) => `${f.incident} ${f.url}`)).toEqual(['doc https://p.test/']);
    expect(report.results.find((r) => r.url === 'https://p.test/')!.checkedAt).toBe('2026-07-01');
    const text = sourceCheckText(report);
    expect(text[0]).toBe('incident sources (all): 0 ok, 0 blocked, 3 broken; 1 failing');
    expect(text[1]).toStartWith('  FAIL doc (documented, primary) https://p.test/');
  });

  test('on a pull request (changed scope) any broken source fails', async () => {
    const report = await checkSources(librarySources(lib), { fetch: stub({ 'https://p.test/': 200 }).fetch, scope: 'changed' });
    expect(report.failures.map((f) => f.url)).toEqual(['https://s.test/', 'https://r.test/']);
  });

  test('a blocked primary does not fail', async () => {
    const report = await checkSources(librarySources(lib), { fetch: stub({ 'https://p.test/': 403, 'https://s.test/': 200, 'https://r.test/': 200 }).fetch });
    expect(report.failures).toEqual([]);
    expect(report.counts).toEqual({ ok: 2, blocked: 1, broken: 0 });
  });

  test('each URL is fetched once', async () => {
    const s = stub({ 'https://p.test/': 200 });
    const twice = [...librarySources(lib).slice(0, 1), { ...librarySources(lib)[0]!, incident: 'other' }];
    await checkSources(twice, { fetch: s.fetch });
    expect(s.calls).toEqual(['HEAD https://p.test/']);
  });

  test('changedSources keeps only new or re-kinded sources', () => {
    const head = [
      { ...lib[0]!, sources: [...lib[0]!.sources!.slice(0, 1), { url: 'https://s.test/', kind: 'primary' as const }, { url: 'https://new.test/', kind: 'secondary' as const }] },
      lib[1]!,
      { id: 'added', provenance: 'documented' as const, sources: [{ url: 'https://p.test/', kind: 'primary' as const }] },
    ];
    expect(changedSources(lib, head).map((r) => `${r.incident} ${r.source.url} ${r.source.kind}`)).toEqual([
      'doc https://s.test/ primary',
      'doc https://new.test/ secondary',
      'added https://p.test/ primary',
    ]);
  });

  test('the shipped library: every source is an absolute https link, and every documented incident has a primary one', () => {
    const refs = librarySources(INCIDENTS);
    expect(refs.length).toBeGreaterThan(0);
    for (const r of refs) expect(new URL(r.source.url).protocol).toBe('https:');
    for (const i of INCIDENTS.filter((x) => x.provenance === 'documented')) {
      expect(i.sources?.some((s) => s.kind === 'primary')).toBe(true);
    }
  });
});

// The public copy of the open packages (scripts/export-oss.mjs) has no workflows, so there is no wiring to check there.
const REPO = join(import.meta.dir, '..', '..', '..');
const WORKFLOW = join(REPO, '.github/workflows/incident-sources.yml');
describe.skipIf(!existsSync(WORKFLOW))('the wiring', () => {
  const repo = REPO;
  const wf = existsSync(WORKFLOW) ? readFileSync(WORKFLOW, 'utf8') : '';

  test('the workflow runs weekly and on pull requests that change the data, checking only their sources', () => {
    expect(wf).toMatch(/schedule:\n\s+- cron: '\d+ \d+ \* \* \d'/);
    expect(wf).toContain("pull_request:\n    paths:\n      - 'packages/incidents/data/**'");
    expect(wf).toContain('node scripts/check-incident-sources.mjs --changed-since "$BASE_SHA"');
    expect(wf).toContain('BASE_SHA: ${{ github.event.pull_request.base.sha }}');
    expect(wf).toContain('persist-credentials: false');
    expect(wf).not.toMatch(/secrets\./);
  });

  test('the CLI reads its flags', () => {
    expect(parseArgs([])).toEqual({ json: false });
    expect(parseArgs(['--changed-since', 'abc123', '--json', '--out', 'r.json', '--timeout-ms', '5000'])).toEqual({ changedSince: 'abc123', json: true, out: 'r.json', timeoutMs: 5000 });
  });

  test('the wrapper runs the bun script, and the PR template asks for the incident checklist', () => {
    expect(readFileSync(join(repo, 'scripts/check-incident-sources.mjs'), 'utf8')).toContain('../packages/incidents/scripts/check-sources.ts');
    expect(existsSync(join(repo, 'packages/incidents/scripts/check-sources.ts'))).toBe(true);
    const template = readFileSync(join(repo, '.github/PULL_REQUEST_TEMPLATE.md'), 'utf8');
    expect(template).toContain('provenance label');
    expect(template).toContain('all four runtimes');
  });
});
