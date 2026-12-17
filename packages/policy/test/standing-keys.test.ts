/** Provider and replacement per finding, config paths, repository references. */
import { describe, expect, it } from 'bun:test';
import { isConfigPath, keyProviderFor, normaliseLocation, REPLACEMENT_PROVIDER, REPLACEMENT_SOURCES, repoRefFromRemote } from '../src/standing-keys';

describe('the broker source that replaces a key', () => {
  it('maps detectors to the five short-lived sources, else broker-held injection', () => {
    const cases: Array<[Parameters<typeof keyProviderFor>[0], string, string]> = [
      [{ detector: 'secret.github' }, 'github', 'github-app'],
      [{ detector: 'secret.github-fine-grained-pat' }, 'github', 'github-app'],
      [{ detector: 'secret.aws-access-key' }, 'aws', 'aws-sts'],
      [{ detector: 'secret.aws-secret-access-key' }, 'aws', 'aws-sts'],
      [{ detector: 'secret.database-url-password' }, 'postgres', 'postgres-role'],
      [{ detector: 'secret.npm-access-token' }, 'npm', 'oidc'],
      [{ detector: 'secret.pypi-api-token' }, 'pypi', 'oidc'],
      [{ detector: 'secret.google-api-key' }, 'google', 'oidc'],
      [{ detector: 'secret.openai-api-key' }, 'openai', 'static-inject'],
      [{ detector: 'secret.stripe-live-key' }, 'stripe', 'static-inject'],
      [{ detector: 'scan.unclassified', fileType: 'kube' }, 'kubernetes', 'kubernetes-token'],
      [{ detector: 'scan.unclassified', fileType: 'aws' }, 'aws', 'aws-sts'],
      [{ detector: 'scan.unclassified', fileType: 'netrc', host: 'github.com' }, 'github', 'github-app'],
      [{ detector: 'scan.unclassified', fileType: 'git-credentials', host: 'gitlab.com' }, 'gitlab', 'oidc'],
      [{ detector: 'secret.env-assignment' }, 'generic', 'static-inject'],
      [{ detector: null }, 'generic', 'static-inject'],
    ];
    for (const [input, provider, replacement] of cases) expect([input, keyProviderFor(input).provider, keyProviderFor(input).replacement]).toEqual([input, provider, replacement]);
  });

  it('names a broker provider for every replacement and a revocation page for the big providers', () => {
    for (const r of REPLACEMENT_SOURCES) expect(typeof REPLACEMENT_PROVIDER[r]).toBe('string');
    expect(REPLACEMENT_PROVIDER.oidc).toBe('oauth-exchange');
    expect(keyProviderFor({ detector: 'secret.github' }).revokeAt).toContain('github.com');
    expect(keyProviderFor({ detector: 'secret.aws-access-key' }).revokeAt).toContain('aws.amazon.com');
  });
});

describe('paths and references', () => {
  it('reads config files as config', () => {
    for (const p of ['.env', 'apps/api/.env.production', 'deploy/prod.tfvars', '.github/workflows/ci.yml', 'docker-compose.override.yml', '.npmrc', 'config/settings.toml', '.mcp.json']) expect([p, isConfigPath(p)]).toEqual([p, true]);
    for (const p of ['src/index.ts', 'README.md', 'scripts/deploy.sh']) expect([p, isConfigPath(p)]).toEqual([p, false]);
  });

  it('turns a remote into host/owner/name and refuses anything else', () => {
    expect(repoRefFromRemote('git@github.com:Acme/API.git')).toBe('github.com/acme/api');
    expect(repoRefFromRemote('https://github.com/acme/api.git')).toBe('github.com/acme/api');
    expect(repoRefFromRemote('https://gitlab.example.com/group/sub/repo')).toBe('gitlab.example.com/group/sub/repo');
    expect(repoRefFromRemote('not a url')).toBeNull();
    expect(repoRefFromRemote('https://github.com/')).toBeNull();
  });

  it('keeps location labels short and free of control characters', () => {
    expect(normaliseLocation('a\u0000b\nc')).toBe('a b c');
    expect(normaliseLocation('x'.repeat(400)).length).toBe(300);
  });
});
