/**
 * GitHub's REST API refuses a request without a User-Agent (403), and the
 * broker's provider calls go through the pinned transport (node https), which sends none, so every installation-token
 * mint was refused `provider-error`. Every GitHub request the broker makes now names GITHUB_USER_AGENT.
 */
import { describe, expect, it } from 'bun:test';
import { generateKeyPairSync } from 'node:crypto';
import {
  deleteGithubUserToken, exchangeGithubUserCode, GITHUB_USER_AGENT, githubAuthenticatedUser, githubInstallationToken, githubUserInstallation,
  githubUserIsAccountAdmin, listInstallationRepositories, revokeGithubInstallationToken,
} from '../src/github-app';

const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

/** A fake GitHub that answers every route the broker uses and records each request's headers. */
function fakeGithub() {
  const seen: Array<{ method: string; path: string; ua: string | null }> = [];
  const fetchImpl = async (input: string | URL | Request, init: RequestInit = {}) => {
    const url = new URL(String(input));
    const ua = new Headers(init.headers).get('user-agent');
    const method = init.method ?? 'GET';
    seen.push({ method, path: url.pathname, ua });
    const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
    if (url.pathname.endsWith('/access_tokens')) return json({ token: 'ghs_fixture', expires_at: new Date(Date.now() + 3_600_000).toISOString(), permissions: { contents: 'read' }, repositories: [{ id: 1, name: 'r' }] }, 201);
    if (url.pathname === '/installation/token') return new Response(null, { status: 204 });
    if (url.pathname === '/installation/repositories') return json({ total_count: 1, repositories: [{ id: 1, name: 'r', full_name: 'o/r', owner: { login: 'o' } }] });
    if (url.pathname === '/login/oauth/access_token') return json({ access_token: 'ghu_fixture' });
    if (url.pathname === '/user') return json({ id: 7, login: 'u' });
    if (url.pathname.startsWith('/user/installations')) return json({ total_count: 1, installations: [{ id: 5, account: { login: 'o', id: 9, type: 'Organization' } }] });
    if (url.pathname.includes('/memberships/')) return json({ role: 'admin', state: 'active' });
    if (url.pathname.startsWith('/applications/')) return new Response(null, { status: 204 });
    return json({}, 404);
  };
  return { seen, fetchImpl: fetchImpl as unknown as typeof fetch };
}

describe('every GitHub request the broker makes carries a User-Agent', () => {
  it('the mint, its revocation, the repository list, the OAuth exchange and the user checks', async () => {
    const gh = fakeGithub();
    const minted = await githubInstallationToken({ appId: '1', privateKeyPem: pem, installationId: '2', permissions: { contents: 'read' }, repositories: ['r'], fetchImpl: gh.fetchImpl });
    expect(minted.secret).toBe('ghs_fixture');
    await revokeGithubInstallationToken('ghs_fixture', { fetchImpl: gh.fetchImpl });
    await listInstallationRepositories({ appId: '1', privateKeyPem: pem, installationId: '2', fetchImpl: gh.fetchImpl });
    await exchangeGithubUserCode({ clientId: 'c', clientSecret: 's', code: 'x', fetchImpl: gh.fetchImpl });
    const user = await githubAuthenticatedUser('ghu_fixture', { fetchImpl: gh.fetchImpl }).catch(() => null);
    await githubUserInstallation('ghu_fixture', 5, { fetchImpl: gh.fetchImpl }).catch(() => null);
    if (user) await githubUserIsAccountAdmin('ghu_fixture', user, { login: 'o', id: 9, type: 'Organization' } as never, { fetchImpl: gh.fetchImpl }).catch(() => null);
    await deleteGithubUserToken({ clientId: 'c', clientSecret: 's', token: 'ghu_fixture', fetchImpl: gh.fetchImpl }).catch(() => null);
    expect(gh.seen.length).toBeGreaterThanOrEqual(8);
    for (const r of gh.seen) expect({ ...r, ua: r.ua }).toEqual({ ...r, ua: GITHUB_USER_AGENT });
    expect(GITHUB_USER_AGENT).toMatch(/^GovernAgents-/);
  });
});
