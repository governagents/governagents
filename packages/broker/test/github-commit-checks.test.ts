/** The checks on one commit, read from GitHub with the least it needs; and the certificate's own check when a claim is not proven. */
import { describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import { createCertificateCheckRun, githubCommitChecks, postCertificateStatus, ProviderError, type GithubAttestationTarget } from '../src/index';

const pem = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const SHA = 'a'.repeat(40);

async function look(answer: () => Response) {
  const calls: Array<{ url: string; method: string; body?: string }> = [];
  const fetchImpl = async (url: string, init?: RequestInit) => {
    calls.push({ url, method: init?.method ?? 'GET', body: typeof init?.body === 'string' ? init.body : undefined });
    if (url.endsWith('/access_tokens')) return json({ token: 'ghs_test', expires_at: new Date(Date.now() + 3_600_000).toISOString() }, 201);
    if (url.endsWith('/installation/token')) return new Response(null, { status: 204 });
    return answer();
  };
  const state = await githubCommitChecks({ appId: '1', privateKeyPem: pem, installationId: '9', owner: 'acme', repo: 'api', sha: SHA, fetchImpl }).catch((e: unknown) => e as ProviderError);
  return { state, calls };
}
const run = (conclusion: string | null, name = 'test') => ({ name, status: conclusion === null ? 'in_progress' : 'completed', conclusion });
const checks = (runs: unknown[], total = runs.length) => look(() => json({ total_count: total, check_runs: runs })).then((r) => r.state);

describe('githubCommitChecks', () => {
  it('passed, failed, still running, or nothing to say', async () => {
    expect(await checks([run('success'), run('skipped'), run('neutral')])).toBe('passed');
    expect(await checks([run('success'), run('failure'), run(null)])).toBe('failed');
    expect(await checks([run('success'), run('cancelled')])).toBe('failed');
    expect(await checks([run('success'), run(null)])).toBe('running');
    expect(await checks([])).toBeNull();
    expect(await checks([run('skipped')])).toBeNull();
  });
  it('our own check is no evidence, and more checks than one page is no pass', async () => {
    expect(await checks([run('success', 'Govern Agents proof certificate')])).toBeNull();
    expect(await checks([run('success')], 101)).toBeNull();
    expect(await checks([run('failure')], 101)).toBe('failed');
  });
  it('reads one repository with checks: read, and gives the token back even when GitHub fails', async () => {
    const r = await look(() => json({}, 500));
    expect(r.state).toBeInstanceOf(ProviderError);
    expect(JSON.parse(r.calls[0]!.body!)).toEqual({ permissions: { metadata: 'read', checks: 'read' }, repositories: ['api'] });
    expect(new URL(r.calls[1]!.url).pathname).toBe(`/repos/acme/api/commits/${SHA}/check-runs`);
    expect(r.calls.map((c) => c.method)).toEqual(['POST', 'GET', 'DELETE']);
    expect((await look(() => json({}, 422))).state).toBeNull();
  });
});

describe('the proof certificate on GitHub', () => {
  const target: GithubAttestationTarget = { owner: 'acme', repo: 'api', commitSha: SHA, releaseTag: null, certificateId: 'c', certificateUrl: null, description: 'd', summary: 's', scansFailed: 0, fileJson: '' };
  const send = async (t: GithubAttestationTarget) => {
    const bodies: Array<Record<string, unknown>> = [];
    const fetchImpl = async (_u: string, init?: RequestInit) => { bodies.push(JSON.parse(String(init!.body))); return json({}, 201); };
    await createCertificateCheckRun('t', t, { fetchImpl });
    await postCertificateStatus('t', t, { fetchImpl });
    return [bodies[0]!.conclusion, bodies[1]!.state];
  };
  it('is a success; neutral when a claim is not proven; failed only when the workspace asked for that', async () => {
    expect(await send(target)).toEqual(['success', 'success']);
    expect(await send({ ...target, claims: 'neutral' })).toEqual(['neutral', 'success']);
    expect(await send({ ...target, claims: 'failure' })).toEqual(['failure', 'failure']);
  });
});
