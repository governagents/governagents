import { amzDateNow, signV4 } from './sigv4';
import { credentialHint, ProviderError, type FetchLike, type IssuedCredential } from './types';

function json(text: string): unknown {
  try { return JSON.parse(text); }
  catch (error) { if (error instanceof SyntaxError) throw new ProviderError('ecr', null, 'invalid ECR credential response'); throw error; }
}

export function ghcrCredential(username: string, token: string): IssuedCredential {
  if (!/^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/.test(username) || !token || /[\s\0]/.test(token)) throw new ProviderError('ghcr', null, 'invalid GHCR source credential');
  return { provider: 'ghcr', secret: token, expiresAt: null, hint: credentialHint(token), scope: { host: 'ghcr.io' }, cleanup: null,
    inject: { header: 'authorization', value: `Basic ${Buffer.from(`${username}:${token}`).toString('base64')}` } };
}

export function ecrRegistryHost(region: string, roleArn: string): string {
  const account = /^arn:aws:iam::(\d{12}):role\/[A-Za-z0-9_+=,.@/-]+$/.exec(roleArn)?.[1];
  if (!account || !/^[a-z]{2}(?:-[a-z]+)+-\d{1,2}$/.test(region) || region.startsWith('cn-')) throw new ProviderError('ecr', null, 'unsupported ECR role or region');
  return `${account}.dkr.ecr.${region}.amazonaws.com`;
}

export async function ecrAuthorizationToken(input: { region: string; roleArn: string; credentials: string; fetchImpl: FetchLike; now?: Date }): Promise<IssuedCredential> {
  const host = ecrRegistryHost(input.region, input.roleArn);
  const credentials = json(input.credentials);
  if (!credentials || typeof credentials !== 'object' || !('accessKeyId' in credentials) || typeof credentials.accessKeyId !== 'string'
    || !('secretAccessKey' in credentials) || typeof credentials.secretAccessKey !== 'string'
    || !('sessionToken' in credentials) || typeof credentials.sessionToken !== 'string') throw new ProviderError('ecr', null, 'invalid ECR role credentials');
  const url = `https://ecr.${input.region}.amazonaws.com/`, body = '{}';
  const { headers } = signV4({ method: 'POST', url, body, accessKeyId: credentials.accessKeyId,
    secretAccessKey: credentials.secretAccessKey, sessionToken: credentials.sessionToken, region: input.region, service: 'ecr', amzDate: amzDateNow(input.now),
    headers: { 'content-type': 'application/x-amz-json-1.1', 'x-amz-target': 'AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken' } });
  const response = await input.fetchImpl(url, { method: 'POST', headers, body });
  if (!response.ok) { await response.body?.cancel(); throw new ProviderError('ecr', response.status); }
  const value = json(await response.text());
  if (!value || typeof value !== 'object' || !('authorizationData' in value) || !Array.isArray(value.authorizationData)) throw new ProviderError('ecr', response.status, 'invalid ECR authorization data');
  const entry: unknown = value.authorizationData.find((entry: unknown) => !!entry && typeof entry === 'object' && 'proxyEndpoint' in entry && entry.proxyEndpoint === `https://${host}`);
  if (!entry || typeof entry !== 'object' || !('authorizationToken' in entry) || typeof entry.authorizationToken !== 'string'
    || Buffer.from(entry.authorizationToken, 'base64').toString('base64') !== entry.authorizationToken
    || !/^AWS:[^\s\0]+$/.test(Buffer.from(entry.authorizationToken, 'base64').toString())
    || !('expiresAt' in entry) || typeof entry.expiresAt !== 'number' || !Number.isFinite(entry.expiresAt)
    || !Number.isFinite(new Date(entry.expiresAt * 1000).getTime())
    || entry.expiresAt * 1000 <= (input.now ?? new Date()).getTime()) throw new ProviderError('ecr', response.status, 'invalid ECR authorization token');
  return { provider: 'ecr', secret: entry.authorizationToken, expiresAt: new Date(entry.expiresAt * 1000),
    hint: credentialHint(entry.authorizationToken), scope: { host }, cleanup: null, inject: { header: 'authorization', value: `Basic ${entry.authorizationToken}` } };
}
