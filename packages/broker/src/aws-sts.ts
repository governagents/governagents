/** AWS STS AssumeRole with an optional session policy (scope-down) and session tags — the agent gets keys that die in minutes. */
import { signV4 } from './sigv4';
import { credentialHint, ProviderError, type FetchLike, type IssuedCredential } from './types';

export interface AssumeRoleInput {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  region: string;
  roleArn: string;
  roleSessionName: string;
  /** 900–43200; the role's max-session-duration still applies. */
  durationSeconds?: number;
  /** IAM policy JSON that further restricts the session (scope-down). */
  policy?: string;
  tags?: Record<string, string>;
  externalId?: string;
  /** `SourceIdentity` (the lease id); it persists across role chaining and cannot be changed in the session. */
  sourceIdentity?: string;
  /** The signing identity is itself a role session, so this is role chaining (1-hour cap). */
  chained?: boolean;
  fetchImpl?: FetchLike;
  endpoint?: string;
  now?: Date;
}

function xmlValue(xml: string, tag: string): string | null {
  const m = xml.match(new RegExp(`<${tag}>([^<]*)</${tag}>`));
  return m ? m[1]! : null;
}

export async function assumeRole(input: AssumeRoleInput): Promise<IssuedCredential> {
  const params = new URLSearchParams({ Action: 'AssumeRole', Version: '2011-06-15', RoleArn: input.roleArn, RoleSessionName: input.roleSessionName.replace(/[^\w+=,.@-]/g, '-').slice(0, 64), DurationSeconds: String(Math.min(input.chained ? 3_600 : 43_200, Math.max(900, input.durationSeconds ?? 900))) });
  if (input.policy) params.set('Policy', input.policy);
  if (input.externalId) params.set('ExternalId', input.externalId);
  if (input.sourceIdentity) params.set('SourceIdentity', input.sourceIdentity);
  Object.entries(input.tags ?? {}).forEach(([k, v], i) => { params.set(`Tags.member.${i + 1}.Key`, k); params.set(`Tags.member.${i + 1}.Value`, v); });
  const body = params.toString();
  const url = input.endpoint ?? `https://sts.${input.region}.amazonaws.com/`;
  const { headers } = signV4({ method: 'POST', url, headers: { 'content-type': 'application/x-www-form-urlencoded; charset=utf-8' }, body, accessKeyId: input.accessKeyId, secretAccessKey: input.secretAccessKey, sessionToken: input.sessionToken, region: input.region, service: 'sts', amzDate: input.now ? input.now.toISOString().replace(/[:-]|\.\d{3}/g, '') : undefined });
  const res = await (input.fetchImpl ?? fetch)(url, { method: 'POST', headers, body });
  const xml = await res.text();
  // The status only, never the STS error message or body.
  if (!res.ok) throw new ProviderError('aws-sts', res.status, `STS AssumeRole failed (HTTP ${res.status})`);
  const accessKeyId = xmlValue(xml, 'AccessKeyId');
  const secretAccessKey = xmlValue(xml, 'SecretAccessKey');
  const sessionToken = xmlValue(xml, 'SessionToken');
  const expiration = xmlValue(xml, 'Expiration');
  if (!accessKeyId || !secretAccessKey || !sessionToken || !expiration) throw new ProviderError('aws-sts', res.status, 'STS AssumeRole: credentials missing from the response');
  const secret = JSON.stringify({ accessKeyId, secretAccessKey, sessionToken, expiration });
  // `AssumedRoleUser/AssumedRoleId` is `<role id>:<session name>`, the session's `aws:userid`; with a per-lease
  // session name it names one lease. Recorded with the source identity so the lease can be denied on its own.
  const userId = xmlValue(xml, 'AssumedRoleId');
  const cleanup = userId ? { roleArn: input.roleArn, userId, ...(input.sourceIdentity ? { sourceIdentity: input.sourceIdentity } : {}), expiresAt: new Date(expiration).toISOString() } : null;
  return { provider: 'aws-sts', secret, expiresAt: new Date(expiration), hint: credentialHint(accessKeyId), scope: { roleArn: input.roleArn, policy: input.policy ? 'scoped-down' : 'role-default', tags: Object.keys(input.tags ?? {}) }, cleanup, inject: null };
}
