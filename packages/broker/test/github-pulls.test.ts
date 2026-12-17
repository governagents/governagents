/**
 * Merged pull requests read through an installation token narrowed to pull_requests
 * and metadata read, stopping at `since`, the page bound reported as truncated, the token revoked afterwards.
 */
import { describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import { listMergedPullRequests, ProviderError } from '../src/index';

const pem = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const pull = (n: number, updated: string, merged: string | null, extra: Record<string, unknown> = {}) => ({ number: n, title: `PR ${n}`, body: null, merged_at: merged, updated_at: updated, user: { login: 'alice' }, head: { ref: `claude/${n}` }, ...extra });

describe('listMergedPullRequests', () => {
  it('reads the installation repositories, keeps merged pulls since `since`, and revokes the token', async () => {
    const calls: Array<{ url: string; method: string; body?: string }> = [];
    const fetchImpl = async (url: string, init?: RequestInit) => {
      calls.push({ url, method: init?.method ?? 'GET', body: typeof init?.body === 'string' ? init.body : undefined });
      if (url.endsWith('/access_tokens')) return json({ token: 'ghs_test', expires_at: new Date(Date.now() + 3_600_000).toISOString() }, 201);
      if (url.includes('/installation/repositories')) return json({ total_count: 1, repositories: [{ full_name: 'acme/api' }] });
      if (url.includes('/repos/acme/api/pulls')) return json([pull(3, '2026-11-19T00:00:00Z', '2026-11-19T00:00:00Z'), pull(2, '2026-11-18T00:00:00Z', null), pull(1, '2026-10-01T00:00:00Z', '2026-10-01T00:00:00Z')]);
      if (url.endsWith('/installation/token')) return new Response(null, { status: 204 });
      return json({}, 404);
    };
    const r = await listMergedPullRequests({ appId: '1', privateKeyPem: pem, installationId: '9', since: new Date('2026-11-01T00:00:00Z'), fetchImpl });
    expect(r.pulls.map((p) => p.number)).toEqual([3]);
    expect(r.pulls[0]).toMatchObject({ repo: 'acme/api', headRef: 'claude/3', authorLogin: 'alice' });
    expect(r.truncated).toEqual([]);
    expect(JSON.parse(calls[0]!.body!)).toEqual({ permissions: { pull_requests: 'read', metadata: 'read' } });
    expect(calls.at(-1)).toMatchObject({ method: 'DELETE' });
  });

  it('reports a repository cut short by the page bound', async () => {
    const page = Array.from({ length: 100 }, (_, i) => pull(1000 - i, '2026-11-19T00:00:00Z', '2026-11-19T00:00:00Z'));
    const fetchImpl = async (url: string) => (url.endsWith('/access_tokens') ? json({ token: 't' }, 201) : url.endsWith('/installation/token') ? new Response(null, { status: 204 }) : json(page));
    const r = await listMergedPullRequests({ appId: '1', privateKeyPem: pem, installationId: '9', repos: ['acme/api'], since: new Date('2026-01-01T00:00:00Z'), maxPagesPerRepo: 2, fetchImpl });
    expect(r.truncated).toEqual(['acme/api']);
    expect(r.pulls).toHaveLength(200);
  });

  it('M2: says where a cut-short repository resumes, and reads from that page when asked', async () => {
    const pages: number[] = [];
    const page = Array.from({ length: 100 }, (_, i) => pull(1000 - i, '2026-11-19T00:00:00Z', '2026-11-19T00:00:00Z'));
    const fetchImpl = async (url: string) => {
      if (url.endsWith('/access_tokens')) return json({ token: 't' }, 201);
      if (url.endsWith('/installation/token')) return new Response(null, { status: 204 });
      pages.push(Number(new URL(url).searchParams.get('page')));
      return json(page);
    };
    const first = await listMergedPullRequests({ appId: '1', privateKeyPem: pem, installationId: '9', repos: ['acme/api'], since: new Date('2026-01-01T00:00:00Z'), maxPagesPerRepo: 2, fetchImpl });
    expect(first.resumeAt).toEqual({ 'acme/api': 3 });
    pages.length = 0;
    const next = await listMergedPullRequests({ appId: '1', privateKeyPem: pem, installationId: '9', repos: ['acme/api'], since: new Date('2026-01-01T00:00:00Z'), maxPagesPerRepo: 2, startPage: 3, fetchImpl });
    expect(pages).toEqual([3, 4]);
    expect(next.resumeAt).toEqual({ 'acme/api': 5 });
  });

  it('L7: a listed repository with no push since `since` is not read (no pull request merged there since)', async () => {
    const read: string[] = [];
    const fetchImpl = async (url: string) => {
      if (url.endsWith('/access_tokens')) return json({ token: 't' }, 201);
      if (url.endsWith('/installation/token')) return new Response(null, { status: 204 });
      if (url.includes('/installation/repositories')) return json({ total_count: 3, repositories: [{ full_name: 'acme/busy', pushed_at: '2026-11-19T00:00:00Z' }, { full_name: 'acme/idle', pushed_at: '2025-01-01T00:00:00Z' }, { full_name: 'acme/unknown' }] });
      read.push(new URL(url).pathname);
      return json([]);
    };
    const r = await listMergedPullRequests({ appId: '1', privateKeyPem: pem, installationId: '9', since: new Date('2026-11-01T00:00:00Z'), fetchImpl });
    expect(read).toEqual(['/repos/acme/busy/pulls', '/repos/acme/unknown/pulls']);
    expect(r.repos).toBe(3);
  });

  it('an App without the permission fails with the status only', async () => {
    const fetchImpl = async () => json({ message: 'denied' }, 422);
    await expect(listMergedPullRequests({ appId: '1', privateKeyPem: pem, installationId: '9', since: new Date(), fetchImpl })).rejects.toBeInstanceOf(ProviderError);
  });
});
