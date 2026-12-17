import { describe, expect, it } from 'bun:test';
import { ecrAuthorizationToken, ecrRegistryHost, ghcrCredential, issueFromProvider, ProviderError, type FetchLike } from '../src';

const region = 'eu-west-1', roleArn = 'arn:aws:iam::111122223333:role/registry';
const host = ecrRegistryHost(region, roleArn), token = Buffer.from('AWS:fixture-server-password').toString('base64');
const credentials = JSON.stringify({ accessKeyId: 'ASIA' + 'EXAMPLESESSION01', secretAccessKey: 'fixture-secret', sessionToken: 'fixture-session' });
const now = new Date('2030-01-01T00:00:00Z'), expiresAt = now.getTime() / 1000 + 43200;
const data = (patch: Record<string, unknown> = {}) => ({ authorizationData: [{ authorizationToken: token, proxyEndpoint: `https://${host}`, expiresAt, ...patch }] });
describe('server-side registry credentials', () => {
  it('GHCR builds Basic auth from the classic PAT without inventing an expiry', () => {
    const issued = ghcrCredential('fixture-user', 'fixture-pat');
    expect(issued).toMatchObject({ provider: 'ghcr', expiresAt: null, cleanup: null });
    expect(issued.inject?.value).toBe(`Basic ${Buffer.from('fixture-user:fixture-pat').toString('base64')}`);
    expect(() => ghcrCredential('bad:user', 'pat')).toThrow(ProviderError);
    expect(() => ghcrCredential('user', 'pat\nheader')).toThrow(ProviderError);
  });
  it('signs the documented ECR JSON API and retains its real expiry', async () => {
    const fetchImpl: FetchLike = async (url, init) => {
      expect(url).toBe(`https://ecr.${region}.amazonaws.com/`);
      expect(init?.method).toBe('POST'); expect(init?.body).toBe('{}');
      const headers = new Headers(init?.headers);
      expect(headers.get('x-amz-target')).toBe('AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken');
      expect(headers.get('authorization')).toContain(`/eu-west-1/ecr/aws4_request`);
      return Response.json(data());
    };
    const issued = await ecrAuthorizationToken({ region, roleArn, credentials, fetchImpl, now });
    expect(issued.secret).toBe(token); expect(issued.expiresAt?.getTime()).toBe(expiresAt * 1000);
    expect(issued.inject?.value).toBe(`Basic ${token}`);
  });
  it('rejects malformed, wrong-account, expired or empty ECR tokens without echoing provider content', async () => {
    for (const patch of [{ proxyEndpoint: 'https://evil.example' }, { expiresAt: 1 }, { expiresAt: 1e300 }, { expiresAt: '2030-01-01' },
      { authorizationToken: Buffer.from('AWS:').toString('base64') }, { authorizationToken: token + '!' }, { authorizationToken: 'fixture-secret' }]) {
      await expect(ecrAuthorizationToken({ region, roleArn, credentials, now, fetchImpl: async () => Response.json(data(patch)) })).rejects.toThrow(ProviderError);
    }
    await expect(ecrAuthorizationToken({ region, roleArn, credentials, now, fetchImpl: async () => new Response('raw-secret-invalid-json') })).rejects.toThrow('invalid ECR credential response');
    await expect(ecrAuthorizationToken({ region, roleArn, credentials, now, fetchImpl: async () => new Response('raw-secret', { status: 403 }) })).rejects.toThrow('HTTP 403');
    expect(() => ecrRegistryHost('cn-north-1', roleArn)).toThrow('unsupported');
    expect(() => ecrRegistryHost(region, 'arn:aws:iam::1:role/x')).toThrow('unsupported');
  });
  it('assumes the tenant role with its ExternalId, not pasted AWS keys', async () => {
    const calls: string[] = [];
    const fetchImpl: FetchLike = async (url, init) => {
      calls.push(url);
      if (url.includes('sts.')) {
        const body = new URLSearchParams(String(init?.body));
        expect(body.get('ExternalId')).toBe('tenant-external-id');
        expect(body.get('RoleArn')).toBe(roleArn);
        return new Response(`<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIAEXAMPLE</AccessKeyId><SecretAccessKey>fixture-secret</SecretAccessKey><SessionToken>fixture-session</SessionToken><Expiration>2030-01-01T00:15:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`);
      }
      return Response.json(data());
    };
    const input = { provider: 'ecr' as const, config: { region, roleArn }, secrets: {}, scope: {}, ttlSeconds: 60, subject: 'agent', externalId: 'tenant-external-id' };
    const deps = { fetchImpl, now, awsOperator: { kind: 'static' as const, accessKeyId: 'AKIA' + 'EXAMPLE', secretAccessKey: 'fixture-operator', region, principalArn: null, chained: false } };
    expect((await issueFromProvider(input, deps)).secret).toBe(token); expect(calls.length).toBe(2);
    await expect(issueFromProvider({ ...input, secrets: { accessKeyId: 'pasted' } }, deps)).rejects.toThrow('operator identity');
    await expect(issueFromProvider({ ...input, externalId: undefined }, deps)).rejects.toThrow('ExternalId');
  });
});
