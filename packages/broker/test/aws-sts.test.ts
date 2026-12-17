/**
 * AWS without pasted keys. The operator base identity comes from the environment (static keys or
 * web identity), every operator mint carries the tenant's ExternalId, each lease is its own session
 * (`swayantra-<lease id>`) with the agent in a session tag, and a chained session asks for at most one hour.
 * STS is stubbed; no request leaves the process.
 */
import { beforeEach, describe, expect, it } from 'bun:test';
import { AWS_CHAINED_SESSION_MAX_SECONDS, AWS_LEASE_DENY_POLICY, AWS_ROLE_INLINE_POLICY_MAX_CHARS, awsLeaseDenyStatements, awsOnboardingTemplates, awsRoleNameFromArn, cleanupCredential, denyAwsSession, issueFromProvider, lifecycleFor, policySize, pruneLeaseDenies, operatorAwsIdentityFromEnv, resetOperatorAwsCache, type OperatorAwsIdentity } from '../src';

const END = new Date('2030-01-01T00:15:00Z');
/** Access key ids built at run time, so the repository scan (2.7) never reads them as keys (as 2.12's test keys are). */
const keyId = (...parts: string[]) => parts.join('');
const OPERATOR_KEY_ID = keyId('AKIA', 'OPERATOREXAMPLE0');
const OPERATOR_WEB_KEY_ID = keyId('ASIA', 'OPERATORWEBID001');
const SESSION_KEY_ID = keyId('ASIA', 'EXAMPLESESSION01');
const assumeRoleXml = (id = SESSION_KEY_ID) => `<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>${id}</AccessKeyId><SecretAccessKey>example-session-secret</SecretAccessKey><SessionToken>example-session-token</SessionToken><Expiration>${END.toISOString()}</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`;
const webIdentityXml = `<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>${OPERATOR_WEB_KEY_ID}</AccessKeyId><SecretAccessKey>operator-web-secret</SecretAccessKey><SessionToken>operator-web-token</SessionToken><Expiration>2030-01-01T01:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`;

interface Call { url: string; body: URLSearchParams; headers: Record<string, string> }
function stubSts() {
  const calls: Call[] = [];
  const fetchImpl = (async (url: string, init?: RequestInit) => {
    const body = new URLSearchParams(String(init!.body));
    calls.push({ url, body, headers: (init!.headers ?? {}) as Record<string, string> });
    return new Response(body.get('Action') === 'AssumeRoleWithWebIdentity' ? webIdentityXml : assumeRoleXml(), { status: 200 });
  }) as never;
  return { calls, fetchImpl };
}

const staticOperator: OperatorAwsIdentity = { kind: 'static', accessKeyId: OPERATOR_KEY_ID, secretAccessKey: 'operator-example-secret', region: 'eu-west-1', principalArn: 'arn:aws:iam::111122223333:user/swayantra-broker', chained: false };
const source = { config: { region: 'eu-west-1', roleArn: 'arn:aws:iam::123456789012:role/agent' }, secrets: {}, scope: {} };
const mint = (o: { leaseId?: string; externalId?: string; ttlSeconds?: number; subject?: string }, deps: Parameters<typeof issueFromProvider>[1]) =>
  issueFromProvider({ provider: 'aws-sts', ...source, ttlSeconds: o.ttlSeconds ?? 900, subject: o.subject ?? 'fetcher', leaseId: o.leaseId, externalId: o.externalId }, deps);

describe('operator AWS identity', () => {
  beforeEach(() => resetOperatorAwsCache());

  it('reads static keys, static keys with a session token (chained), or the standard web-identity variables; nothing without a region', () => {
    const base = { SWAYANTRA_AWS_BROKER_REGION: 'eu-west-1' };
    expect(operatorAwsIdentityFromEnv({ ...base, SWAYANTRA_AWS_BROKER_ACCESS_KEY_ID: 'AKIA1', SWAYANTRA_AWS_BROKER_SECRET_ACCESS_KEY: 's' })).toMatchObject({ kind: 'static', chained: false, principalArn: null });
    expect(operatorAwsIdentityFromEnv({ ...base, SWAYANTRA_AWS_BROKER_ACCESS_KEY_ID: 'ASIA1', SWAYANTRA_AWS_BROKER_SECRET_ACCESS_KEY: 's', SWAYANTRA_AWS_BROKER_SESSION_TOKEN: 't', SWAYANTRA_AWS_BROKER_PRINCIPAL_ARN: 'arn:aws:iam::1:role/broker' })).toMatchObject({ kind: 'static', chained: true, principalArn: 'arn:aws:iam::1:role/broker' });
    expect(operatorAwsIdentityFromEnv({ ...base, AWS_ROLE_ARN: 'arn:aws:iam::1:role/broker', AWS_WEB_IDENTITY_TOKEN_FILE: '/var/run/token' })).toMatchObject({ kind: 'web-identity', chained: true, principalArn: 'arn:aws:iam::1:role/broker', roleSessionName: 'swayantra-broker' });
    expect(operatorAwsIdentityFromEnv({ SWAYANTRA_AWS_BROKER_ACCESS_KEY_ID: 'AKIA1', SWAYANTRA_AWS_BROKER_SECRET_ACCESS_KEY: 's' })).toBeNull();
    expect(operatorAwsIdentityFromEnv(base)).toBeNull();
  });

  it('every operator mint sets the ExternalId it is given; a different tenant id gives a different one; none refuses', async () => {
    const { calls, fetchImpl } = stubSts();
    await mint({ leaseId: 'lease-a', externalId: 'swayantra-tenant-a' }, { fetchImpl, awsOperator: staticOperator });
    await mint({ leaseId: 'lease-b', externalId: 'swayantra-tenant-b' }, { fetchImpl, awsOperator: staticOperator });
    expect(calls.map((c) => c.body.get('ExternalId'))).toEqual(['swayantra-tenant-a', 'swayantra-tenant-b']);
    expect(calls[0]!.headers.authorization).toContain(`Credential=${OPERATOR_KEY_ID}/`);
    await expect(mint({ leaseId: 'lease-c' }, { fetchImpl, awsOperator: staticOperator })).rejects.toThrow(/ExternalId/);
    await expect(mint({ leaseId: 'lease-c', externalId: 'x' }, { fetchImpl, awsOperator: null })).rejects.toThrow(/not configured/);
  });

  it('two leases of the same agent are two sessions, swayantra-<lease id>, each tagged with the agent', async () => {
    const { calls, fetchImpl } = stubSts();
    const a = '7d5e1c9a-0000-4000-8000-000000000001';
    const b = '7d5e1c9a-0000-4000-8000-000000000002';
    await mint({ leaseId: a, externalId: 'e' }, { fetchImpl, awsOperator: staticOperator });
    await mint({ leaseId: b, externalId: 'e' }, { fetchImpl, awsOperator: staticOperator });
    expect(calls.map((c) => c.body.get('RoleSessionName'))).toEqual([`swayantra-${a}`, `swayantra-${b}`]);
    for (const c of calls) {
      expect(c.body.get('Tags.member.1.Key')).toBe('swayantra-agent');
      expect(c.body.get('Tags.member.1.Value')).toBe('fetcher');
    }
  });

  it('a source tag cannot replace the agent tag', async () => {
    const { calls, fetchImpl } = stubSts();
    await issueFromProvider({ provider: 'aws-sts', config: { ...source.config, tags: { team: 'data', 'Swayantra-Agent': 'someone-else' } }, secrets: {}, scope: {}, ttlSeconds: 900, subject: 'fetcher', leaseId: 'l', externalId: 'e' }, { fetchImpl, awsOperator: staticOperator });
    const tags = Object.fromEntries([1, 2, 3].map((i) => [calls[0]!.body.get(`Tags.member.${i}.Key`), calls[0]!.body.get(`Tags.member.${i}.Value`)]).filter(([k]) => k));
    expect(tags).toEqual({ team: 'data', 'swayantra-agent': 'fetcher' });
  });

  it('caps DurationSeconds at 3,600 when the operator identity is itself a role session; 43,200 otherwise', async () => {
    const { calls, fetchImpl } = stubSts();
    await mint({ leaseId: 'l1', externalId: 'e', ttlSeconds: 43_200 }, { fetchImpl, awsOperator: staticOperator });
    await mint({ leaseId: 'l2', externalId: 'e', ttlSeconds: 43_200 }, { fetchImpl, awsOperator: { ...staticOperator, sessionToken: 'operator-session', chained: true } });
    expect(calls.map((c) => c.body.get('DurationSeconds'))).toEqual(['43200', String(AWS_CHAINED_SESSION_MAX_SECONDS)]);
  });

  it('web identity: AssumeRoleWithWebIdentity (unsigned) once, cached; AssumeRole is signed with that session and capped as chained', async () => {
    const { calls, fetchImpl } = stubSts();
    const identity = operatorAwsIdentityFromEnv({ SWAYANTRA_AWS_BROKER_REGION: 'eu-west-1', AWS_ROLE_ARN: 'arn:aws:iam::111122223333:role/swayantra-broker', AWS_WEB_IDENTITY_TOKEN_FILE: '/var/run/secrets/token' })!;
    const readToken = async (p: string) => { expect(p).toBe('/var/run/secrets/token'); return 'projected.jwt.token\n'; };
    const now = new Date('2030-01-01T00:00:00Z');
    await mint({ leaseId: 'l1', externalId: 'e', ttlSeconds: 7_200 }, { fetchImpl, awsOperator: identity, readToken, now });
    await mint({ leaseId: 'l2', externalId: 'e', ttlSeconds: 7_200 }, { fetchImpl, awsOperator: identity, readToken, now });
    expect(calls.map((c) => c.body.get('Action'))).toEqual(['AssumeRoleWithWebIdentity', 'AssumeRole', 'AssumeRole']);
    const web = calls[0]!;
    expect(web.url).toBe('https://sts.eu-west-1.amazonaws.com/');
    expect(web.headers.authorization).toBeUndefined();
    expect(Object.fromEntries(web.body)).toMatchObject({ RoleArn: 'arn:aws:iam::111122223333:role/swayantra-broker', RoleSessionName: 'swayantra-broker', WebIdentityToken: 'projected.jwt.token', Version: '2011-06-15' });
    expect(calls[1]!.headers.authorization).toContain(`Credential=${OPERATOR_WEB_KEY_ID}/`);
    expect(calls[1]!.headers['x-amz-security-token']).toBe('operator-web-token');
    expect(calls[1]!.body.get('DurationSeconds')).toBe('3600');
  });

  it('a web-identity failure surfaces the status only', async () => {
    const identity = operatorAwsIdentityFromEnv({ SWAYANTRA_AWS_BROKER_REGION: 'eu-west-1', AWS_ROLE_ARN: 'arn:aws:iam::1:role/b', AWS_WEB_IDENTITY_TOKEN_FILE: '/t' })!;
    const fetchImpl = (async () => new Response('<Error><Message>secret detail</Message></Error>', { status: 403 })) as never;
    const err = await mint({ leaseId: 'l', externalId: 'e' }, { fetchImpl, awsOperator: identity, readToken: async () => 'tok' }).catch((e: Error) => e);
    expect(err).toMatchObject({ provider: 'aws-sts', status: 403 });
    expect(String((err as Error).message)).not.toContain('secret detail');
  });

  it('onboarding templates: ExternalId condition on AssumeRole, TagSession and SetSourceIdentity, the optional revoker-only PutRolePolicy grant', () => {
    const t = awsOnboardingTemplates({ externalId: 'swayantra-abc', principalArn: 'arn:aws:iam::111122223333:role/swayantra-broker' });
    const trust = t.trustPolicy.Statement as Array<Record<string, unknown>>;
    expect(trust[0]).toMatchObject({ Effect: 'Allow', Principal: { AWS: 'arn:aws:iam::111122223333:role/swayantra-broker' }, Action: 'sts:AssumeRole', Condition: { StringEquals: { 'sts:ExternalId': 'swayantra-abc' } } });
    expect(trust[1]).toMatchObject({ Action: ['sts:TagSession', 'sts:SetSourceIdentity'] });
    const perms = t.permissionsPolicy.Statement as Array<Record<string, unknown>>;
    expect(perms[0]).toMatchObject({ Action: ['iam:PutRolePolicy', 'iam:GetRolePolicy'], Condition: { StringLike: { 'aws:userid': '*:swayantra-revoker' } } });
    expect(perms[1]).toMatchObject({ Effect: 'Deny', Action: ['iam:DeleteRolePermissionsBoundary', 'iam:PutRolePermissionsBoundary'] });
    expect(JSON.stringify(awsOnboardingTemplates({ externalId: 'x', principalArn: null }).trustPolicy)).toContain('<SWAYANTRA_OPERATOR_PRINCIPAL_ARN>');
  });
});

describe('per-lease AWS deny', () => {
  beforeEach(() => resetOperatorAwsCache());
  const ROLE_ID = 'AROAEXAMPLEROLEID0001';
  const leaseA = '7d5e1c9a-0000-4000-8000-0000000000a1';
  const leaseB = '7d5e1c9a-0000-4000-8000-0000000000b2';

  /**
   * A stub of STS and IAM. AssumeRole answers `AssumedRoleUser/AssumedRoleId` `<role id>:<session name>` and echoes the
   * SourceIdentity; IAM keeps the inline policy `swayantra-lease-denies` (GetRolePolicy URL-encodes it, NoSuchEntity
   * 404 when absent) and refuses a caller that is not the revoker session, as the 7.4.2 grant's condition would.
   */
  function stubAws(o: { iamStatus?: number; granted?: boolean; dropWrites?: number } = {}) {
    const calls: Call[] = [];
    let stored: string | null = null;
    let drops = o.dropWrites ?? 0;
    const sessions = new Map<string, string>();
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      const body = new URLSearchParams(String(init!.body));
      const headers = (init!.headers ?? {}) as Record<string, string>;
      calls.push({ url, body, headers });
      const action = body.get('Action');
      if (action === 'AssumeRole') {
        const name = body.get('RoleSessionName')!;
        const key = `ASIA${name === 'swayantra-revoker' ? 'REVOKER' : 'LEASE'}${String(sessions.size).padStart(9, '0')}`;
        sessions.set(key, name);
        const si = body.get('SourceIdentity');
        return new Response(`<AssumeRoleResponse><AssumeRoleResult>${si ? `<SourceIdentity>${si}</SourceIdentity>` : ''}<AssumedRoleUser><Arn>arn:aws:sts::123456789012:assumed-role/agent/${name}</Arn><AssumedRoleId>${ROLE_ID}:${name}</AssumedRoleId></AssumedRoleUser><Credentials><AccessKeyId>${key}</AccessKeyId><SecretAccessKey>example-session-secret</SecretAccessKey><SessionToken>example-session-token</SessionToken><Expiration>${END.toISOString()}</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`, { status: 200 });
      }
      const caller = sessions.get(/Credential=([A-Z0-9]+)\//.exec(headers.authorization ?? '')?.[1] ?? '');
      if (o.granted === false || caller !== 'swayantra-revoker') return new Response('<ErrorResponse><Error><Code>AccessDenied</Code><Message>IAM-ERROR-MARKER</Message></Error></ErrorResponse>', { status: 403 });
      if (o.iamStatus) return new Response('<ErrorResponse><Error><Code>ServiceFailure</Code><Message>IAM-ERROR-MARKER</Message></Error></ErrorResponse>', { status: o.iamStatus });
      if (action === 'GetRolePolicy') {
        if (stored === null) return new Response('<ErrorResponse><Error><Code>NoSuchEntity</Code></Error></ErrorResponse>', { status: 404 });
        return new Response(`<GetRolePolicyResponse><GetRolePolicyResult><PolicyName>${body.get('PolicyName')}</PolicyName><RoleName>${body.get('RoleName')}</RoleName><PolicyDocument>${encodeURIComponent(stored)}</PolicyDocument></GetRolePolicyResult></GetRolePolicyResponse>`, { status: 200 });
      }
      if (action === 'PutRolePolicy') {
        if (drops > 0) drops--;
        else stored = body.get('PolicyDocument');
        return new Response('<PutRolePolicyResponse><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></PutRolePolicyResponse>', { status: 200 });
      }
      return new Response('', { status: 400 });
    }) as never;
    const policy = () => (stored === null ? null : (JSON.parse(stored) as { Statement: { Sid: string; Effect: string; Condition: Record<string, Record<string, string>> }[] }));
    /** IAM evaluation of an explicit deny for one session: any statement whose condition matches denies. */
    const denied = (userId: string, sourceIdentity: string) => (policy()?.Statement ?? []).some((st) => st.Effect === 'Deny' && Object.entries(st.Condition.StringEquals ?? {}).every(([k, v]) => (k === 'aws:userid' ? userId : k === 'aws:SourceIdentity' ? sourceIdentity : null) === v));
    return { calls, fetchImpl, policy, denied };
  }

  const granted = { region: 'eu-west-1', roleArn: 'arn:aws:iam::123456789012:role/agent', leaseDenyGrant: true };
  const mintLease = (leaseId: string, deps: Parameters<typeof issueFromProvider>[1], config: Record<string, unknown> = granted) =>
    issueFromProvider({ provider: 'aws-sts', config, secrets: {}, scope: {}, ttlSeconds: 900, subject: 'fetcher', leaseId, externalId: 'swayantra-tenant-a' }, deps);

  it('the session is per lease: RoleSessionName swayantra-<lease id>, SourceIdentity the lease id; aws:userid recorded from AssumedRoleId', async () => {
    const aws = stubAws();
    const cred = await mintLease(leaseA, { fetchImpl: aws.fetchImpl, awsOperator: staticOperator });
    expect(aws.calls[0]!.body.get('RoleSessionName')).toBe(`swayantra-${leaseA}`);
    expect(aws.calls[0]!.body.get('SourceIdentity')).toBe(leaseA);
    expect(`swayantra-${leaseA}`.length).toBe(46);
    expect(cred.cleanup).toEqual({ roleArn: granted.roleArn, userId: `${ROLE_ID}:swayantra-${leaseA}`, sourceIdentity: leaseA, expiresAt: END.toISOString() });
  });

  it('the PutRolePolicy body carries the exact per-lease aws:userid and aws:SourceIdentity conditions, from the revoker session', async () => {
    const aws = stubAws();
    const deps = { fetchImpl: aws.fetchImpl, awsOperator: staticOperator, now: new Date('2030-01-01T00:00:00Z') };
    const a = await mintLease(leaseA, deps);
    const out = await cleanupCredential({ provider: 'aws-sts', cleanup: a.cleanup, config: granted, externalId: 'swayantra-tenant-a' }, {}, deps);
    expect(out).toEqual({ status: 'confirmed', detail: 'lease denied (swayantra-lease-denies)' });
    const revoker = aws.calls.find((c) => c.body.get('RoleSessionName') === 'swayantra-revoker')!;
    expect(revoker.body.get('ExternalId')).toBe('swayantra-tenant-a');
    expect(revoker.body.get('SourceIdentity')).toBeNull();
    const put = aws.calls.find((c) => c.body.get('Action') === 'PutRolePolicy')!;
    expect(put.url).toBe('https://iam.amazonaws.com/');
    expect(put.headers.authorization).toMatch(/\/us-east-1\/iam\/aws4_request/);
    expect(put.body.get('Version')).toBe('2010-05-08');
    expect(put.body.get('RoleName')).toBe('agent');
    expect(put.body.get('PolicyName')).toBe(AWS_LEASE_DENY_POLICY);
    const doc = JSON.parse(put.body.get('PolicyDocument')!) as { Version: string; Statement: Record<string, unknown>[] };
    expect(doc.Version).toBe('2012-10-17');
    expect(doc.Statement.map((s) => s.Condition)).toEqual([{ StringEquals: { 'aws:userid': `${ROLE_ID}:swayantra-${leaseA}` } }, { StringEquals: { 'aws:SourceIdentity': leaseA } }]);
    for (const st of doc.Statement) expect(st).toMatchObject({ Effect: 'Deny', Action: '*', Resource: '*' });
  });

  it('denying lease A leaves lease B of the same agent and role working', async () => {
    const aws = stubAws();
    const deps = { fetchImpl: aws.fetchImpl, awsOperator: staticOperator, now: new Date('2030-01-01T00:00:00Z') };
    const a = await mintLease(leaseA, deps);
    const b = await mintLease(leaseB, deps);
    expect((await cleanupCredential({ provider: 'aws-sts', cleanup: a.cleanup, config: granted, externalId: 'swayantra-tenant-a' }, {}, deps)).status).toBe('confirmed');
    expect(aws.denied(`${ROLE_ID}:swayantra-${leaseA}`, leaseA)).toBe(true);
    // A session chained from lease A keeps its source identity: still denied.
    expect(aws.denied('AROAOTHERROLE00000001:chained', leaseA)).toBe(true);
    expect(aws.denied(String(b.cleanup!.userId), leaseB)).toBe(false);
    expect(JSON.stringify(aws.policy())).not.toContain(leaseB);
  });

  it('without the tenant grant the result is not_supported, and IAM is never called', async () => {
    const aws = stubAws();
    const deps = { fetchImpl: aws.fetchImpl, awsOperator: staticOperator };
    const a = await mintLease(leaseA, deps, { region: 'eu-west-1', roleArn: granted.roleArn });
    const before = aws.calls.length;
    expect(await cleanupCredential({ provider: 'aws-sts', cleanup: a.cleanup, config: { region: 'eu-west-1', roleArn: granted.roleArn } }, {}, deps)).toEqual({ status: 'not_supported', detail: 'no tenant grant: the session expires' });
    expect(aws.calls.length).toBe(before);
  });

  it('a grant the tenant said it gave but IAM refuses is failed with the status only; the policy is untouched', async () => {
    const aws = stubAws({ granted: false });
    const deps = { fetchImpl: aws.fetchImpl, awsOperator: staticOperator };
    const a = await mintLease(leaseA, deps);
    const out = await cleanupCredential({ provider: 'aws-sts', cleanup: a.cleanup, config: granted, externalId: 'swayantra-tenant-a' }, {}, deps);
    expect(out).toEqual({ status: 'failed', detail: 'HTTP 403' });
    expect(aws.policy()).toBeNull();
    expect(await cleanupCredential({ provider: 'aws-sts', cleanup: null, config: granted }, {}, deps)).toEqual({ status: 'failed', detail: 'no lease session recorded' });
  });

  it('prunes entries past their session expiry, keeps foreign statements, and refuses past the inline-policy limit', async () => {
    const now = new Date('2030-01-01T12:00:00Z');
    const old = awsLeaseDenyStatements({ userId: `${ROLE_ID}:swayantra-old`, sourceIdentity: 'old-lease', expiresAt: new Date('2030-01-01T11:00:00Z') });
    const live = awsLeaseDenyStatements({ userId: `${ROLE_ID}:swayantra-live`, sourceIdentity: 'live-lease', expiresAt: new Date('2030-01-01T13:00:00Z') });
    const foreign = { Sid: 'TenantOwn', Effect: 'Deny', Action: 's3:*', Resource: '*' };
    const pruned = pruneLeaseDenies({ Version: '2012-10-17', Statement: [...old, foreign, ...live] }, now);
    expect(pruned.Statement).toEqual([foreign, ...live]);
    expect(AWS_ROLE_INLINE_POLICY_MAX_CHARS).toBe(10_240);
    // Each lease adds two statements; the role's limit is reached after a few dozen live leases.
    const many = Array.from({ length: 60 }, (_, i) => awsLeaseDenyStatements({ userId: `${ROLE_ID}:swayantra-${i}`, sourceIdentity: `lease-${i}`, expiresAt: new Date('2030-01-02T00:00:00Z') })).flat();
    expect(policySize({ Version: '2012-10-17', Statement: many })).toBeGreaterThan(AWS_ROLE_INLINE_POLICY_MAX_CHARS);
    const aws = stubAws();
    const keys = { accessKeyId: ['ASIA', 'REVOKER000000000'].join(''), secretAccessKey: 's', sessionToken: 't' };
    // The stub knows the revoker session's key once it has assumed the role.
    await aws.fetchImpl('https://sts.eu-west-1.amazonaws.com/', { method: 'POST', body: new URLSearchParams({ Action: 'AssumeRole', RoleSessionName: 'swayantra-revoker' }).toString(), headers: {} });
    await expect(denyAwsSession({ roleName: 'agent', userId: `${ROLE_ID}:swayantra-x`, sourceIdentity: 'x-lease', expiresAt: new Date('2030-01-02T00:00:00Z'), creds: keys, fetchImpl: aws.fetchImpl, now })).resolves.toMatchObject({ statements: 2 });
    const big = await denyAwsSession({ roleName: 'agent', userId: `${ROLE_ID}:swayantra-y`, sourceIdentity: 'y-lease', expiresAt: new Date('2030-01-01T11:30:00Z'), creds: keys, fetchImpl: aws.fetchImpl, now: new Date('2030-01-01T11:00:00Z') });
    expect(big.statements).toBe(4);
    // At 11:45 the y entry has expired: the next write prunes it.
    const after = await denyAwsSession({ roleName: 'agent', userId: `${ROLE_ID}:swayantra-z`, sourceIdentity: 'z-lease', expiresAt: new Date('2030-01-02T00:00:00Z'), creds: keys, fetchImpl: aws.fetchImpl, now: new Date('2030-01-01T11:45:00Z') });
    expect(after).toEqual({ statements: 4, pruned: 2 });
    expect(JSON.stringify(aws.policy())).not.toContain('y-lease');
    // A role whose policy is already full of live denies: the next one is refused before any write.
    const full = stubAws();
    await full.fetchImpl('https://sts.eu-west-1.amazonaws.com/', { method: 'POST', body: new URLSearchParams({ Action: 'AssumeRole', RoleSessionName: 'swayantra-revoker' }).toString(), headers: {} });
    const sign = (await import('../src/sigv4')).signV4;
    const seedBody = new URLSearchParams({ Action: 'PutRolePolicy', RoleName: 'agent', PolicyName: AWS_LEASE_DENY_POLICY, PolicyDocument: JSON.stringify({ Version: '2012-10-17', Statement: many.slice(0, 80) }) }).toString();
    await full.fetchImpl('https://iam.amazonaws.com/', { method: 'POST', body: seedBody, headers: sign({ method: 'POST', url: 'https://iam.amazonaws.com/', headers: {}, body: seedBody, ...keys, region: 'us-east-1', service: 'iam' }).headers });
    const puts = () => full.calls.filter((c) => c.body.get('Action') === 'PutRolePolicy').length;
    const before = puts();
    await expect(denyAwsSession({ roleName: 'agent', userId: `${ROLE_ID}:swayantra-q`, sourceIdentity: 'q-lease', creds: keys, fetchImpl: full.fetchImpl, now })).rejects.toThrow(/inline-policy limit/);
    expect(puts()).toBe(before);
  });

  it('a write lost to a concurrent one is read back and written again; lost every time, it fails', async () => {
    const keys = { accessKeyId: ['ASIA', 'REVOKER000000000'].join(''), secretAccessKey: 's', sessionToken: 't' };
    const once = stubAws({ dropWrites: 1 });
    await once.fetchImpl('https://sts.eu-west-1.amazonaws.com/', { method: 'POST', body: new URLSearchParams({ Action: 'AssumeRole', RoleSessionName: 'swayantra-revoker' }).toString(), headers: {} });
    await expect(denyAwsSession({ roleName: 'agent', userId: `${ROLE_ID}:swayantra-a`, sourceIdentity: 'a-lease', creds: keys, fetchImpl: once.fetchImpl })).resolves.toMatchObject({ statements: 2 });
    expect(once.calls.filter((c) => c.body.get('Action') === 'PutRolePolicy')).toHaveLength(2);
    const always = stubAws({ dropWrites: 99 });
    await always.fetchImpl('https://sts.eu-west-1.amazonaws.com/', { method: 'POST', body: new URLSearchParams({ Action: 'AssumeRole', RoleSessionName: 'swayantra-revoker' }).toString(), headers: {} });
    await expect(denyAwsSession({ roleName: 'agent', userId: `${ROLE_ID}:swayantra-a`, sourceIdentity: 'a-lease', creds: keys, fetchImpl: always.fetchImpl })).rejects.toThrow(/not kept/);
  });

  it('role names come from the role ARN, path included; anything else is refused', () => {
    expect(awsRoleNameFromArn('arn:aws:iam::123456789012:role/agent')).toBe('agent');
    expect(awsRoleNameFromArn('arn:aws:iam::123456789012:role/teams/dev/agent-role')).toBe('agent-role');
    expect(awsRoleNameFromArn('arn:aws:iam::123456789012:user/agent')).toBeNull();
  });

  it('lifecycle: tenant-grant, propagation minutes; the window still runs to the session expiry', () => {
    expect(lifecycleFor('aws-sts')!.revocation).toMatchObject({ supported: 'tenant-grant', propagation: 'minutes', propagationBoundSeconds: null });
  });
});
