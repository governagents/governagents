/**
 * A proof certificate reaches GitHub as a commit status, a check run and a
 * release asset, against a fake GitHub. One installation token, narrowed to the repository and the permissions the
 * wanted steps need, revoked after; a failure reports GitHub's status, never its body or the token.
 */
import { describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import { CERTIFICATE_STATUS_CONTEXT, deliverGithubAttestations, type GithubAttestationTarget } from '../src/github-attestations';

const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const PEM = privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
const MARKER = 'MARKER-github-body';
const SHA = 'c'.repeat(40);

const target = (over: Partial<GithubAttestationTarget> = {}): GithubAttestationTarget => ({ owner: 'acme', repo: 'web', commitSha: SHA, releaseTag: null, certificateId: 'cert-1', certificateUrl: 'https://app.example/t/acme/admin/proof-certificates?certificate=cert-1', description: 'Signed: 2 governed agent actions, 1 approval, no scans recorded', summary: '**Certificate**', scansFailed: 0, fileJson: '{"kind":"ai-change-certificate"}', ...over });

function fakeGithub(over: (url: string, init: RequestInit) => Response | null = () => null) {
  const calls: Array<{ url: string; method: string; body: unknown; auth: string | null }> = [];
  const fetchImpl = async (url: string, init: RequestInit = {}) => {
    const body = typeof init.body === 'string' ? (() => { try { return JSON.parse(init.body as string); } catch { return init.body; } })() : null;
    calls.push({ url, method: init.method ?? 'GET', body, auth: (init.headers as Record<string, string> | undefined)?.authorization ?? null });
    const special = over(url, init);
    if (special) return special;
    if (url.endsWith('/access_tokens')) return Response.json({ token: 'ghs_installation_token', expires_at: '2026-11-20T11:00:00Z', permissions: body && typeof body === 'object' ? (body as { permissions?: unknown }).permissions : {}, repositories: [{ id: 77, name: 'web' }] }, { status: 201 });
    if (url.includes('/statuses/')) return Response.json({ id: 1 }, { status: 201 });
    if (url.endsWith('/check-runs')) return Response.json({ id: 2, html_url: 'https://github.com/acme/web/runs/2' }, { status: 201 });
    if (url.includes('/releases/tags/')) return Response.json({ id: 9 });
    if (url.includes('uploads.github.com')) return Response.json({ id: 3, browser_download_url: 'https://github.com/acme/web/releases/download/v1/cert.json' }, { status: 201 });
    if (url.endsWith('/installation/token')) return new Response(null, { status: 204 });
    return new Response('not found', { status: 404 });
  };
  return { calls, fetchImpl };
}

describe('GitHub delivery of a proof certificate', () => {
  it('without a console link (a repository treated as public), the status and the check run carry no URL of ours', async () => {
    const gh = fakeGithub();
    await deliverGithubAttestations({ appId: '1', privateKeyPem: PEM, installationId: '42', repositoryId: 77, target: target({ certificateUrl: null }), want: { commitStatus: true, checkRun: true, releaseAsset: false }, fetchImpl: gh.fetchImpl });
    const status = gh.calls.find((c) => c.url.includes('/statuses/'))!.body as Record<string, unknown>;
    const check = gh.calls.find((c) => c.url.endsWith('/check-runs'))!.body as Record<string, unknown>;
    expect(status).not.toHaveProperty('target_url');
    expect(check).not.toHaveProperty('details_url');
    expect(JSON.stringify([status, check])).not.toContain('app.example');
  });

  it('posts a commit status and a check run with one narrowed token, then revokes it', async () => {
    const gh = fakeGithub();
    const r = await deliverGithubAttestations({ appId: '1', privateKeyPem: PEM, installationId: '42', repositoryId: 77, target: target(), want: { commitStatus: true, checkRun: true, releaseAsset: true }, fetchImpl: gh.fetchImpl });
    expect(r.ok).toBe(true);
    expect(r.releaseAsset).toBeNull(); // a commit certificate has no release
    const mint = gh.calls[0]!;
    expect(mint.url).toBe('https://api.github.com/app/installations/42/access_tokens');
    expect(mint.body).toEqual({ permissions: { statuses: 'write', checks: 'write' }, repository_ids: [77] });
    const status = gh.calls.find((c) => c.url.includes('/statuses/'))!;
    expect(status.url).toBe(`https://api.github.com/repos/acme/web/statuses/${SHA}`);
    expect(status.auth).toBe('Bearer ghs_installation_token');
    expect(status.body).toMatchObject({ state: 'success', context: CERTIFICATE_STATUS_CONTEXT, target_url: target().certificateUrl });
    const check = gh.calls.find((c) => c.url.endsWith('/check-runs'))!;
    expect(check.body).toMatchObject({ head_sha: SHA, status: 'completed', conclusion: 'success', external_id: 'cert-1' });
    expect(gh.calls.at(-1)).toMatchObject({ url: 'https://api.github.com/installation/token', method: 'DELETE' });
  });

  it('uploads the certificate to a release; an existing asset of the same name counts as delivered', async () => {
    const gh = fakeGithub();
    const r = await deliverGithubAttestations({ appId: '1', privateKeyPem: PEM, installationId: '42', repositoryId: 77, target: target({ commitSha: null, releaseTag: 'v1.2.0' }), want: { commitStatus: true, checkRun: false, releaseAsset: true }, fetchImpl: gh.fetchImpl });
    expect(r).toMatchObject({ ok: true, commitStatus: null, checkRun: null, releaseAsset: { ok: true, status: 201 } });
    expect(gh.calls[0]!.body).toEqual({ permissions: { contents: 'write' }, repository_ids: [77] });
    const upload = gh.calls.find((c) => c.url.includes('uploads.github.com'))!;
    expect(upload.url).toBe('https://uploads.github.com/repos/acme/web/releases/9/assets?name=swayantra-certificate-cert-1.intoto.json');
    const again = fakeGithub((url) => (url.includes('uploads.github.com') ? new Response(MARKER, { status: 422 }) : null));
    expect((await deliverGithubAttestations({ appId: '1', privateKeyPem: PEM, installationId: '42', repositoryId: 77, target: target({ releaseTag: 'v1.2.0' }), want: { commitStatus: false, checkRun: false, releaseAsset: true }, fetchImpl: again.fetchImpl })).ok).toBe(true);
  });

  it('a failure carries GitHub\'s status only; a failed mint fails every wanted step; nothing wanted calls nothing', async () => {
    const denied = fakeGithub((url) => (url.includes('/statuses/') ? new Response(MARKER, { status: 403 }) : null));
    const r = await deliverGithubAttestations({ appId: '1', privateKeyPem: PEM, installationId: '42', repositoryId: 77, target: target(), want: { commitStatus: true, checkRun: true, releaseAsset: false }, fetchImpl: denied.fetchImpl });
    expect(r).toMatchObject({ ok: false, commitStatus: { ok: false, status: 403, error: 'commit status: GitHub answered HTTP 403' }, checkRun: { ok: true } });
    expect(JSON.stringify(r)).not.toContain(MARKER);
    expect(JSON.stringify(r)).not.toContain('ghs_installation_token');
    expect(denied.calls.at(-1)!.method).toBe('DELETE'); // still revoked

    const noMint = fakeGithub((url) => (url.endsWith('/access_tokens') ? new Response(MARKER, { status: 401 }) : null));
    const m = await deliverGithubAttestations({ appId: '1', privateKeyPem: PEM, installationId: '42', repositoryId: 77, target: target(), want: { commitStatus: true, checkRun: false, releaseAsset: false }, fetchImpl: noMint.fetchImpl });
    expect(m.ok).toBe(false);
    expect(m.commitStatus).toMatchObject({ ok: false, error: 'installation token: GitHub installation token failed (HTTP 401)' });
    expect(JSON.stringify(m)).not.toContain(MARKER);

    const none = fakeGithub();
    expect(await deliverGithubAttestations({ appId: '1', privateKeyPem: PEM, installationId: '42', repositoryId: 77, target: target(), want: { commitStatus: false, checkRun: false, releaseAsset: false }, fetchImpl: none.fetchImpl })).toEqual({ commitStatus: null, checkRun: null, releaseAsset: null, ok: true, error: null });
    expect(none.calls).toHaveLength(0);
  });
});
