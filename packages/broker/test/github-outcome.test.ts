/** Whether a merge, a release or a workflow start took effect, read from GitHub with the least it needs, the token revoked after. */
import { describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import { githubOutcomeState, ProviderError, type GithubOutcomeTarget } from '../src/index';

const pem = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const STARTED = new Date('2026-12-22T10:00:00Z');

async function look(target: GithubOutcomeTarget, answer: () => Response) {
  const calls: Array<{ url: string; method: string; body?: string }> = [];
  const fetchImpl = async (url: string, init?: RequestInit) => {
    calls.push({ url, method: init?.method ?? 'GET', body: typeof init?.body === 'string' ? init.body : undefined });
    if (url.endsWith('/access_tokens')) return json({ token: 'ghs_test', expires_at: new Date(Date.now() + 3_600_000).toISOString() }, 201);
    if (url.endsWith('/installation/token')) return new Response(null, { status: 204 });
    return answer();
  };
  const state = await githubOutcomeState({ appId: '1', privateKeyPem: pem, installationId: '9', owner: 'acme', repo: 'api', target, startedAt: STARTED, fetchImpl }).catch((e: unknown) => e as ProviderError);
  return { state, calls };
}

describe('githubOutcomeState', () => {
  it('a pull request: merged, open, closed, or waiting for GitHub to merge it', async () => {
    const pull = (body: unknown) => look({ kind: 'pull', number: 12 }, () => json(body));
    const merged = await pull({ state: 'closed', merged: true });
    expect(merged.state).toEqual({ settled: 'happened', detail: 'pull request 12 is merged' });
    expect(JSON.parse(merged.calls[0]!.body!)).toEqual({ permissions: { metadata: 'read', pull_requests: 'read' }, repositories: ['api'] });
    expect(new URL(merged.calls[1]!.url).pathname).toBe('/repos/acme/api/pulls/12');
    expect(merged.calls.map((c) => c.method)).toEqual(['POST', 'GET', 'DELETE']);
    expect((await pull({ state: 'open', merged: false })).state).toEqual({ settled: 'did-not-happen', detail: 'pull request 12 is open and not merged' });
    expect((await pull({ state: 'closed', merged: false })).state).toMatchObject({ settled: 'did-not-happen' });
    expect((await pull({ state: 'open', merged: false, auto_merge: { merge_method: 'squash' } })).state).toMatchObject({ settled: null });
  });

  it('a release: published by this run, already there before, or absent', async () => {
    const release = (answer: () => Response) => look({ kind: 'release', tag: 'v1.2.0' }, answer);
    const made = await release(() => json({ published_at: '2026-12-22T10:00:30Z' }));
    expect(made.state).toMatchObject({ settled: 'happened' });
    expect(JSON.parse(made.calls[0]!.body!).permissions).toEqual({ metadata: 'read', contents: 'read' });
    expect((await release(() => json({ published_at: '2026-12-01T10:00:00Z' }))).state).toEqual({ settled: 'did-not-happen', detail: 'release v1.2.0 was already there before' });
    expect((await release(() => json({}, 404))).state).toEqual({ settled: 'did-not-happen', detail: 'there is no release v1.2.0' });
    expect((await release(() => json({ published_at: null }))).state).toMatchObject({ settled: null });
  });

  it('a workflow: started by hand in the window, or not', async () => {
    const started = await look({ kind: 'workflow', workflow: 'deploy.yml' }, () => json({ total_count: 1 }));
    expect(started.state).toMatchObject({ settled: 'happened' });
    const q = new URL(started.calls[1]!.url);
    expect(q.pathname).toBe('/repos/acme/api/actions/workflows/deploy.yml/runs');
    expect(q.searchParams.get('event')).toBe('workflow_dispatch');
    expect(q.searchParams.get('created')).toBe('2026-12-22T09:58:00.000Z..2026-12-22T10:10:00.000Z');
    expect((await look({ kind: 'workflow', workflow: 'deploy.yml' }, () => json({ total_count: 0 }))).state).toMatchObject({ settled: 'did-not-happen' });
  });

  it('a refusal is a failure, not an answer: the run stays unknown, GitHub\'s own words are not repeated, and the token is still revoked', async () => {
    for (const target of [{ kind: 'pull', number: 12 }, { kind: 'release', tag: 'v1' }, { kind: 'workflow', workflow: 'deploy.yml' }] as const) {
      const r = await look(target, () => json({ message: 'SECRET-WORDS' }, 403));
      expect(r.state).toBeInstanceOf(ProviderError);
      expect((r.state as ProviderError).message).toContain('HTTP 403');
      expect((r.state as ProviderError).message).not.toContain('SECRET-WORDS');
      expect(r.calls.at(-1)!.method).toBe('DELETE');
    }
    // A pull request GitHub cannot find is not "did not happen".
    expect((await look({ kind: 'pull', number: 12 }, () => json({}, 404))).state).toBeInstanceOf(ProviderError);
  });
});
