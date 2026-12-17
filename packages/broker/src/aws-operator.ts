/**
 * AWS without pasted keys. Govern Agents assumes each tenant's role from one operator base identity,
 * with a tenant-specific ExternalId, so tenants never paste access keys.
 *
 * The base identity is either static keys (`SWAYANTRA_AWS_BROKER_ACCESS_KEY_ID`, `_SECRET_ACCESS_KEY`, optionally
 * `_SESSION_TOKEN`) or a role through the standard AWS web-identity variables (`AWS_ROLE_ARN`,
 * `AWS_WEB_IDENTITY_TOKEN_FILE`, optionally `AWS_ROLE_SESSION_NAME`; STS `AssumeRoleWithWebIdentity`), plus
 * `SWAYANTRA_AWS_BROKER_REGION`. When the base identity is itself a role session (web identity, or static keys that
 * carry a session token), assuming the tenant role is role chaining, which AWS caps at one hour: `chained` is true and
 * the broker caps `DurationSeconds` at 3,600.
 */
import { readFile } from 'node:fs/promises';
import { ProviderError, type FetchLike } from './types';

export const AWS_BROKER_ENV = {
  accessKeyId: 'SWAYANTRA_AWS_BROKER_ACCESS_KEY_ID',
  secretAccessKey: 'SWAYANTRA_AWS_BROKER_SECRET_ACCESS_KEY',
  sessionToken: 'SWAYANTRA_AWS_BROKER_SESSION_TOKEN',
  region: 'SWAYANTRA_AWS_BROKER_REGION',
  /** The operator principal tenants trust; defaults to `AWS_ROLE_ARN` under web identity. */
  principalArn: 'SWAYANTRA_AWS_BROKER_PRINCIPAL_ARN',
  roleArn: 'AWS_ROLE_ARN',
  webIdentityTokenFile: 'AWS_WEB_IDENTITY_TOKEN_FILE',
  roleSessionName: 'AWS_ROLE_SESSION_NAME',
} as const;

/** AWS caps a role-chained session at one hour. */
export const AWS_CHAINED_SESSION_MAX_SECONDS = 3_600;

export type OperatorAwsIdentity =
  | { kind: 'static'; accessKeyId: string; secretAccessKey: string; sessionToken?: string; region: string; principalArn: string | null; chained: boolean }
  | { kind: 'web-identity'; roleArn: string; tokenFile: string; roleSessionName: string; region: string; principalArn: string; chained: true };

const REGION_RE = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;

/** The operator base identity from the environment, or null when it is not configured (AWS sources are then refused). */
export function operatorAwsIdentityFromEnv(env: Record<string, string | undefined> = process.env): OperatorAwsIdentity | null {
  const get = (k: string) => (env[k] ?? '').trim();
  const region = get(AWS_BROKER_ENV.region);
  if (!REGION_RE.test(region)) return null;
  const principalOverride = get(AWS_BROKER_ENV.principalArn) || null;
  const accessKeyId = get(AWS_BROKER_ENV.accessKeyId);
  const secretAccessKey = get(AWS_BROKER_ENV.secretAccessKey);
  if (accessKeyId && secretAccessKey) {
    const sessionToken = get(AWS_BROKER_ENV.sessionToken) || undefined;
    return { kind: 'static', accessKeyId, secretAccessKey, sessionToken, region, principalArn: principalOverride, chained: Boolean(sessionToken) };
  }
  const roleArn = get(AWS_BROKER_ENV.roleArn);
  const tokenFile = get(AWS_BROKER_ENV.webIdentityTokenFile);
  if (roleArn && tokenFile) return { kind: 'web-identity', roleArn, tokenFile, roleSessionName: get(AWS_BROKER_ENV.roleSessionName) || 'swayantra-broker', region, principalArn: principalOverride ?? roleArn, chained: true };
  return null;
}

export interface AwsBaseCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  /** True when assuming a tenant role from these credentials is role chaining (1-hour cap). */
  chained: boolean;
}

function xmlValue(xml: string, tag: string): string | null {
  const m = xml.match(new RegExp(`<${tag}>([^<]*)</${tag}>`));
  return m ? m[1]! : null;
}

const webIdentityCache = new Map<string, { creds: AwsBaseCredentials; refreshAt: number }>();

/** Test hook: forget cached web-identity sessions. */
export function resetOperatorAwsCache(): void {
  webIdentityCache.clear();
}

/**
 * The base credentials the broker signs `AssumeRole` with. Web identity calls STS `AssumeRoleWithWebIdentity`
 * (unsigned; the projected token authenticates) and caches the session until five minutes before it expires.
 */
export async function operatorAwsCredentials(identity: OperatorAwsIdentity, deps: { fetchImpl?: FetchLike; now?: Date; readToken?: (path: string) => Promise<string> } = {}): Promise<AwsBaseCredentials> {
  if (identity.kind === 'static') return { accessKeyId: identity.accessKeyId, secretAccessKey: identity.secretAccessKey, sessionToken: identity.sessionToken, chained: identity.chained };
  const now = (deps.now ?? new Date()).getTime();
  const key = `${identity.roleArn}|${identity.region}`;
  const hit = webIdentityCache.get(key);
  if (hit && hit.refreshAt > now) return hit.creds;
  const token = (await (deps.readToken ?? ((p) => readFile(p, 'utf8')))(identity.tokenFile)).trim();
  const body = new URLSearchParams({ Action: 'AssumeRoleWithWebIdentity', Version: '2011-06-15', RoleArn: identity.roleArn, RoleSessionName: identity.roleSessionName.replace(/[^\w+=,.@-]/g, '-').slice(0, 64), WebIdentityToken: token }).toString();
  const url = `https://sts.${identity.region}.amazonaws.com/`;
  const res = await (deps.fetchImpl ?? fetch)(url, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded; charset=utf-8' }, body });
  const xml = await res.text();
  if (!res.ok) throw new ProviderError('aws-sts', res.status, `STS AssumeRoleWithWebIdentity failed (HTTP ${res.status})`);
  const accessKeyId = xmlValue(xml, 'AccessKeyId');
  const secretAccessKey = xmlValue(xml, 'SecretAccessKey');
  const sessionToken = xmlValue(xml, 'SessionToken');
  const expiration = xmlValue(xml, 'Expiration');
  if (!accessKeyId || !secretAccessKey || !sessionToken || !expiration) throw new ProviderError('aws-sts', res.status, 'STS AssumeRoleWithWebIdentity: credentials missing from the response');
  const creds: AwsBaseCredentials = { accessKeyId, secretAccessKey, sessionToken, chained: true };
  webIdentityCache.set(key, { creds, refreshAt: new Date(expiration).getTime() - 5 * 60_000 });
  return creds;
}

/** The session name revocation uses; the optional grant below is limited to it. */
export const AWS_REVOKER_SESSION_NAME = 'swayantra-revoker';
/** The session tag that names the agent in CloudTrail (each lease is its own session, `swayantra-<lease id>`). */
export const AWS_AGENT_SESSION_TAG = 'swayantra-agent';

/**
 * What a tenant pastes into AWS (`GET /broker/aws/external-id`). `roleArn` placeholders stay placeholders: the tenant
 * names its own role. The trust policy lets the operator principal assume the role only with this tenant's
 * ExternalId, tag the session (the agent tag) and set a source identity. The permissions policy is the
 * optional decision-12 grant: `iam:PutRolePolicy` / `iam:GetRolePolicy` on the role itself, only from the revoker
 * session, so Govern Agents can deny one lease; the role keeps a permissions boundary it cannot remove, which caps
 * whatever an inline policy could add.
 */
export function awsOnboardingTemplates(input: { externalId: string; principalArn: string | null }): { trustPolicy: Record<string, unknown>; permissionsPolicy: Record<string, unknown>; permissionsBoundary: Record<string, unknown> } {
  const principal = input.principalArn ?? '<SWAYANTRA_OPERATOR_PRINCIPAL_ARN>';
  const role = 'arn:aws:iam::<ACCOUNT_ID>:role/<ROLE_NAME>';
  return {
    trustPolicy: {
      Version: '2012-10-17',
      Statement: [
        { Sid: 'SwaYantraAssume', Effect: 'Allow', Principal: { AWS: principal }, Action: 'sts:AssumeRole', Condition: { StringEquals: { 'sts:ExternalId': input.externalId } } },
        { Sid: 'SwaYantraSessionTags', Effect: 'Allow', Principal: { AWS: principal }, Action: ['sts:TagSession', 'sts:SetSourceIdentity'] },
      ],
    },
    permissionsPolicy: {
      Version: '2012-10-17',
      Statement: [
        { Sid: 'SwaYantraLeaseDenies', Effect: 'Allow', Action: ['iam:PutRolePolicy', 'iam:GetRolePolicy'], Resource: role, Condition: { StringLike: { 'aws:userid': `*:${AWS_REVOKER_SESSION_NAME}` } } },
        { Sid: 'SwaYantraKeepBoundary', Effect: 'Deny', Action: ['iam:DeleteRolePermissionsBoundary', 'iam:PutRolePermissionsBoundary'], Resource: role },
      ],
    },
    permissionsBoundary: {
      Version: '2012-10-17',
      Statement: [
        { Sid: 'AgentActions', Effect: 'Allow', Action: ['<THE_ACTIONS_AGENTS_MAY_USE>'], Resource: ['<THE_RESOURCES_AGENTS_MAY_USE>'] },
        { Sid: 'SwaYantraLeaseDenies', Effect: 'Allow', Action: ['iam:PutRolePolicy', 'iam:GetRolePolicy'], Resource: role },
      ],
    },
  };
}
