/**
 * Deny one AWS lease.
 *
 * Each lease is its own role session (`RoleSessionName` `swayantra-<lease id>`, `SourceIdentity` the lease id), so
 * its `aws:userid` (`<role id>:swayantra-<lease id>`) names one lease. Where the tenant granted it (the optional
 * permissions policy of 7.4.2: `iam:GetRolePolicy` / `iam:PutRolePolicy` on the role, only from the session
 * `swayantra-revoker`), Govern Agents assumes the role as that session and writes two Deny statements for the lease into
 * the role's inline policy `swayantra-lease-denies`:
 *
 *   - one on `aws:userid`, the lease's own session;
 *   - one on `aws:SourceIdentity`, which also covers any session chained from it (the source identity persists across
 *     role chaining and cannot be changed in the session).
 *
 * The two are separate statements because keys under one condition operator are ANDed. Every other lease of the same
 * agent and role keeps working. A statement whose session has expired is pruned on each write, so the policy stays
 * under the role's inline-policy limit (10,240 characters for all of a role's inline policies, whitespace not
 * counted). The console's "revoke active sessions" is never used: it denies every session of the role.
 *
 * IAM Query API (2010-05-08), `https://iam.amazonaws.com/`, SigV4 with service `iam` in `us-east-1`. `GetRolePolicy`
 * answers `NoSuchEntity` (404) when the policy does not exist yet and returns the document URL-encoded (RFC 3986).
 * Concurrent denies on one role can race (read, then write the whole document): the write is read back and retried
 * until every statement it wrote is present.
 *
 * Open package (Apache-2.0): no dependencies.
 */
import { signV4 } from './sigv4';
import { ProviderError, type FetchLike } from './types';

export const AWS_LEASE_DENY_POLICY = 'swayantra-lease-denies';
export const AWS_IAM_ENDPOINT = 'https://iam.amazonaws.com/';
/** IAM is a global service: requests are signed for us-east-1. */
export const AWS_IAM_SIGNING_REGION = 'us-east-1';
/** The aggregate inline-policy size of one role (whitespace not counted). */
export const AWS_ROLE_INLINE_POLICY_MAX_CHARS = 10_240;
/** The longest a role session can last (`DurationSeconds` 43,200): an entry with no recorded expiry is kept this long. */
export const AWS_SESSION_MAX_SECONDS = 43_200;

export interface AwsSigningCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
}

interface PolicyStatement {
  Sid?: string;
  Effect?: string;
  [k: string]: unknown;
}
interface PolicyDocument {
  Version: string;
  Statement: PolicyStatement[];
}

/** The role name of a role ARN (`arn:aws:iam::<account>:role/<path/>name`): the last path segment; null otherwise. */
export function awsRoleNameFromArn(roleArn: string): string | null {
  const m = /^arn:aws[\w-]*:iam::\d{12}:role\/(?:[\w+=,.@/-]*\/)?([\w+=,.@-]{1,64})$/.exec(roleArn);
  return m ? m[1]! : null;
}

// Sids are alphanumeric: `L` + the lease id without dashes, `E` + the session's expiry (Unix seconds), `U` or `S`.
const SID_RE = /^L([0-9A-Za-z]{1,64})E(\d{1,12})([US])$/;
const sidKey = (sourceIdentity: string) => sourceIdentity.replace(/[^0-9A-Za-z]/g, '');

/** The two Deny statements for one lease (exported for tests and the docs). */
export function awsLeaseDenyStatements(input: { userId: string; sourceIdentity: string; expiresAt: Date }): PolicyStatement[] {
  const base = `L${sidKey(input.sourceIdentity)}E${Math.ceil(input.expiresAt.getTime() / 1000)}`;
  return [
    { Sid: `${base}U`, Effect: 'Deny', Action: '*', Resource: '*', Condition: { StringEquals: { 'aws:userid': input.userId } } },
    { Sid: `${base}S`, Effect: 'Deny', Action: '*', Resource: '*', Condition: { StringEquals: { 'aws:SourceIdentity': input.sourceIdentity } } },
  ];
}

/** Drops the statements this module wrote whose session has expired; leaves any other statement alone. */
export function pruneLeaseDenies(doc: PolicyDocument, now: Date): PolicyDocument {
  const nowS = Math.floor(now.getTime() / 1000);
  return { Version: doc.Version, Statement: doc.Statement.filter((s) => {
    const m = typeof s.Sid === 'string' ? SID_RE.exec(s.Sid) : null;
    return !m || Number(m[2]) > nowS;
  }) };
}

/** The size IAM counts: the JSON without whitespace outside strings (our documents carry none). */
export function policySize(doc: PolicyDocument): number {
  return JSON.stringify(doc).length;
}

async function iamCall(params: Record<string, string>, creds: AwsSigningCredentials, deps: { fetchImpl?: FetchLike; endpoint?: string; now?: Date }): Promise<{ status: number; xml: string }> {
  const url = deps.endpoint ?? AWS_IAM_ENDPOINT;
  const body = new URLSearchParams({ ...params, Version: '2010-05-08' }).toString();
  const { headers } = signV4({ method: 'POST', url, headers: { 'content-type': 'application/x-www-form-urlencoded; charset=utf-8' }, body, accessKeyId: creds.accessKeyId, secretAccessKey: creds.secretAccessKey, sessionToken: creds.sessionToken, region: AWS_IAM_SIGNING_REGION, service: 'iam', amzDate: deps.now ? deps.now.toISOString().replace(/[:-]|\.\d{3}/g, '') : undefined });
  const res = await (deps.fetchImpl ?? fetch)(url, { method: 'POST', headers, body });
  return { status: res.status, xml: await res.text() };
}

const XML_ENTITIES: Record<string, string> = { '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&apos;': "'" };

/** The role's lease-deny policy, or an empty one when it does not exist yet. */
export async function getLeaseDenyPolicy(input: { roleName: string; creds: AwsSigningCredentials; fetchImpl?: FetchLike; endpoint?: string; now?: Date }): Promise<PolicyDocument> {
  const { status, xml } = await iamCall({ Action: 'GetRolePolicy', RoleName: input.roleName, PolicyName: AWS_LEASE_DENY_POLICY }, input.creds, input);
  if (status === 404) return { Version: '2012-10-17', Statement: [] };
  // The status only, never IAM's message.
  if (status < 200 || status > 299) throw new ProviderError('aws-sts', status, `IAM GetRolePolicy failed (HTTP ${status})`);
  const m = /<PolicyDocument>([^<]*)<\/PolicyDocument>/.exec(xml);
  if (!m) throw new ProviderError('aws-sts', status, 'IAM GetRolePolicy: no policy document in the response');
  let doc: unknown;
  try {
    doc = JSON.parse(decodeURIComponent(m[1]!.replace(/&(amp|lt|gt|quot|apos);/g, (e) => XML_ENTITIES[e]!).trim()));
  } catch {
    throw new ProviderError('aws-sts', status, 'IAM GetRolePolicy: the policy document is not JSON');
  }
  const d = doc as { Version?: unknown; Statement?: unknown };
  const statements = Array.isArray(d.Statement) ? (d.Statement as PolicyStatement[]) : d.Statement && typeof d.Statement === 'object' ? [d.Statement as PolicyStatement] : [];
  return { Version: typeof d.Version === 'string' ? d.Version : '2012-10-17', Statement: statements };
}

export interface DenyAwsSessionInput {
  /** The tenant role's name (not its ARN). */
  roleName: string;
  /** The lease session's `aws:userid`, `<role id>:swayantra-<lease id>` (from `AssumedRoleUser/AssumedRoleId`). */
  userId: string;
  /** The lease session's `SourceIdentity` (the lease id). */
  sourceIdentity: string;
  /** When the lease session expires; absent means the longest a session can last from `now`. */
  expiresAt?: Date | null;
  /** The revoker session's credentials (`swayantra-revoker` on the tenant role). */
  creds: AwsSigningCredentials;
  fetchImpl?: FetchLike;
  endpoint?: string;
  now?: Date;
  /** Read-back attempts when a concurrent write dropped the statements (default 3). */
  attempts?: number;
}

/**
 * Write the lease's Deny into `swayantra-lease-denies` (`iam:PutRolePolicy`), pruning expired entries first, then
 * read the policy back. Resolves when both statements are in the stored policy; throws `ProviderError` otherwise
 * (a refusal, the size limit, or a write lost to a concurrent one after every attempt).
 */
export async function denyAwsSession(input: DenyAwsSessionInput): Promise<{ statements: number; pruned: number }> {
  const now = input.now ?? new Date();
  if (!/^[\w+=,.@-]{1,64}$/.test(input.roleName)) throw new ProviderError('aws-sts', null, 'IAM: not a role name');
  if (!/^[\w+=,.@:-]{2,193}$/.test(input.userId) || !/^[\w+=,.@-]{2,64}$/.test(input.sourceIdentity)) throw new ProviderError('aws-sts', null, 'IAM: not a lease session');
  const expiresAt = input.expiresAt ?? new Date(now.getTime() + AWS_SESSION_MAX_SECONDS * 1_000);
  const mine = awsLeaseDenyStatements({ userId: input.userId, sourceIdentity: input.sourceIdentity, expiresAt });
  const sids = new Set(mine.map((s) => s.Sid!));
  const attempts = Math.max(1, input.attempts ?? 3);
  for (let i = 0; i < attempts; i++) {
    const current = await getLeaseDenyPolicy({ roleName: input.roleName, creds: input.creds, fetchImpl: input.fetchImpl, endpoint: input.endpoint, now });
    const pruned = pruneLeaseDenies(current, now);
    const next: PolicyDocument = { Version: '2012-10-17', Statement: [...pruned.Statement.filter((s) => !(typeof s.Sid === 'string' && sids.has(s.Sid))), ...mine] };
    if (policySize(next) > AWS_ROLE_INLINE_POLICY_MAX_CHARS) throw new ProviderError('aws-sts', null, 'IAM: the lease-deny policy would pass the role inline-policy limit');
    const put = await iamCall({ Action: 'PutRolePolicy', RoleName: input.roleName, PolicyName: AWS_LEASE_DENY_POLICY, PolicyDocument: JSON.stringify(next) }, input.creds, { fetchImpl: input.fetchImpl, endpoint: input.endpoint, now });
    if (put.status < 200 || put.status > 299) throw new ProviderError('aws-sts', put.status, `IAM PutRolePolicy failed (HTTP ${put.status})`);
    const stored = await getLeaseDenyPolicy({ roleName: input.roleName, creds: input.creds, fetchImpl: input.fetchImpl, endpoint: input.endpoint, now });
    if (stored.Statement.filter((s) => typeof s.Sid === 'string' && sids.has(s.Sid)).length === sids.size) return { statements: next.Statement.length, pruned: current.Statement.length - pruned.Statement.length };
  }
  throw new ProviderError('aws-sts', null, 'IAM: the lease deny was not kept (concurrent writes)');
}
