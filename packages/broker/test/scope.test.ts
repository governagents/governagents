/**
 * Scope only narrows (`intersectScope`, src/scope.ts). A request wider than the
 * ceiling is narrowed or refused, never widened; the AWS session policy names exact actions and ARNs; `aws:SourceIp`
 * is present only when the source enables it.
 */
import { describe, expect, it } from 'bun:test';
import { actualScopeMismatch, buildSessionPolicy, globCovers, intersectScope, scopeCeiling, ScopeRefused, SESSION_POLICY_MAX_CHARS } from '../src';

const policyOf = (scope: Record<string, unknown>) => JSON.parse(String(scope.policy)) as { Version: string; Statement: Array<{ Effect: string; Action: string[]; Resource: string[]; Condition?: Record<string, Record<string, string[]>> }> };

describe('intersectScope: GitHub', () => {
  const ceiling = { permissions: { contents: 'write', pull_requests: 'read' }, repositories: ['api', 'web'] };
  it('takes the lower level per key and drops keys the ceiling does not list', () => {
    expect(intersectScope('github-app', ceiling, { permissions: { contents: 'admin', pull_requests: 'write', administration: 'write' }, repositories: ['api'] })).toEqual({ permissions: { contents: 'write', pull_requests: 'read' }, repositories: ['api'] });
  });
  it('narrows to the repository the action needs', () => {
    expect(intersectScope('github-app', ceiling, { permissions: { contents: 'read' }, repositories: ['API'] })).toEqual({ permissions: { contents: 'read' }, repositories: ['api'] });
  });
  it('refuses an empty intersection instead of sending an empty list (which GitHub reads as everything)', () => {
    expect(() => intersectScope('github-app', ceiling, { repositories: ['other'] })).toThrow(ScopeRefused);
    expect(() => intersectScope('github-app', ceiling, { permissions: { administration: 'write' } })).toThrow(ScopeRefused);
  });
  it('without a request the ceiling stands; with no ceiling the installation bounds the request', () => {
    expect(intersectScope('github-app', ceiling, {})).toEqual(ceiling);
    expect(intersectScope('github-app', {}, { permissions: { contents: 'write' }, repositories: ['api'] })).toEqual({ permissions: { contents: 'write' }, repositories: ['api'] });
  });
  it('refuses an unknown permission level', () => {
    expect(() => intersectScope('github-app', ceiling, { permissions: { contents: 'owner' } })).toThrow(ScopeRefused);
  });
  it('the ceiling includes the config the provider also reads', () => {
    expect(scopeCeiling('github-app', {}, { permissions: { contents: 'read' }, appId: '1' })).toEqual({ permissions: { contents: 'read' } });
  });
});

describe('intersectScope: AWS', () => {
  const ceiling = { actions: ['s3:*', 'cloudformation:Describe*'], resources: ['arn:aws:s3:::b/*', 'arn:aws:s3:::b', 'arn:aws:cloudformation:*:*:stack/*'] };
  it('the session policy names exact actions and resource ARNs', () => {
    const out = intersectScope('aws-sts', ceiling, { actions: ['s3:PutObject'], resources: ['arn:aws:s3:::b/k'] });
    expect(policyOf(out)).toEqual({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: ['s3:PutObject'], Resource: ['arn:aws:s3:::b/k'] }] });
  });
  it('anything outside the allowed action patterns or the resource ceiling is refused', () => {
    expect(() => intersectScope('aws-sts', ceiling, { actions: ['iam:CreateUser'], resources: ['*'] })).toThrow(/outside the source's allowed actions/);
    expect(() => intersectScope('aws-sts', ceiling, { actions: ['s3:GetObject'], resources: ['arn:aws:s3:::other/k'] })).toThrow(/outside the source's resources/);
    expect(() => intersectScope('aws-sts', ceiling, { actions: ['s3:GetObject'], resources: ['*'] })).toThrow(ScopeRefused);
  });
  it('action patterns match without regard to case; ARNs with it', () => {
    expect(() => intersectScope('aws-sts', ceiling, { actions: ['CloudFormation:DescribeStacks'], resources: ['arn:aws:cloudformation:us-east-1:1:stack/web/*'] })).not.toThrow();
    expect(() => intersectScope('aws-sts', ceiling, { actions: ['s3:GetObject'], resources: ['arn:aws:s3:::B/k'] })).toThrow(ScopeRefused);
  });
  it('requested actions must be exact: no wildcard widens a session', () => {
    expect(() => intersectScope('aws-sts', ceiling, { actions: ['s3:*'], resources: ['arn:aws:s3:::b/k'] })).toThrow(/exact IAM actions/);
  });
  it('aws:SourceIp is present only when the source enables it', () => {
    const needed = { actions: ['s3:GetObject'], resources: ['arn:aws:s3:::b/k'] };
    expect(policyOf(intersectScope('aws-sts', ceiling, needed)).Statement[0]!.Condition).toBeUndefined();
    expect(policyOf(intersectScope('aws-sts', ceiling, needed, { sourceIpCondition: false, sourceIps: ['203.0.113.0/24'] })).Statement[0]!.Condition).toBeUndefined();
    expect(policyOf(intersectScope('aws-sts', ceiling, needed, { sourceIpCondition: true, sourceIps: ['203.0.113.0/24'] })).Statement[0]!.Condition).toEqual({ IpAddress: { 'aws:SourceIp': ['203.0.113.0/24'] } });
    expect(() => intersectScope('aws-sts', ceiling, needed, { sourceIpCondition: true, sourceIps: [] })).toThrow(/sourceIps/);
  });
  it('a policy-document ceiling cannot be narrowed per call; a raw document only narrows a role-only source', () => {
    const doc = buildSessionPolicy({ actions: ['s3:GetObject'], resources: ['*'] });
    expect(() => intersectScope('aws-sts', { policy: doc }, { actions: ['s3:GetObject'], resources: ['arn:aws:s3:::b/k'] })).toThrow(/policy document/);
    expect(() => intersectScope('aws-sts', ceiling, { policy: doc })).toThrow(ScopeRefused);
    expect(intersectScope('aws-sts', {}, { policy: doc })).toEqual({ policy: doc });
    expect(intersectScope('aws-sts', { policy: doc }, {})).toEqual({ policy: doc });
  });
  it('session tags come from the source only', () => {
    expect(intersectScope('aws-sts', { tags: { team: 'web' } }, { actions: ['s3:GetObject'], resources: ['arn:aws:s3:::b/k'], tags: { team: 'admin' } })).toMatchObject({ tags: { team: 'web' } });
  });
  it('refuses a session policy over the documented size', () => {
    const resources = Array.from({ length: 80 }, (_, i) => `arn:aws:s3:::b/${'k'.repeat(20)}-${i}`);
    expect(() => intersectScope('aws-sts', {}, { actions: ['s3:GetObject'], resources })).toThrow(new RegExp(String(SESSION_POLICY_MAX_CHARS)));
  });
});

describe('intersectScope: the other providers', () => {
  it('OAuth: the scope string must be a subset; audience and resource are the source\'s', () => {
    expect(intersectScope('oauth-exchange', { scope: 'read write', audience: 'api' }, { scope: 'read' })).toEqual({ scope: 'read', audience: 'api' });
    expect(() => intersectScope('oauth-exchange', { scope: 'read' }, { scope: 'read admin' })).toThrow(/admin/);
    expect(() => intersectScope('oauth-exchange', {}, { scope: 'read' })).toThrow(ScopeRefused);
    expect(() => intersectScope('oauth-exchange', { audience: 'api' }, { audience: 'other' })).toThrow(ScopeRefused);
  });
  it('Postgres: the base role is fixed by the source', () => {
    expect(intersectScope('postgres-role', {}, {})).toEqual({});
    expect(() => intersectScope('postgres-role', {}, { baseRole: 'postgres' })).toThrow(ScopeRefused);
  });
  it('static: no scope', () => expect(intersectScope('static', { anything: 1 }, { more: 2 })).toEqual({}));
});

describe('actual provider scope', () => {
  it('rejects missing, narrower, or wider GitHub permissions, allowing only GitHub metadata read as an implicit permission', () => {
    const request = { permissions: { contents: 'read' } };
    expect(actualScopeMismatch('github-app', request, { permissions: {} })).toContain('differ');
    expect(actualScopeMismatch('github-app', request, { permissions: { contents: 'write' } })).toContain('differ');
    expect(actualScopeMismatch('github-app', request, { permissions: { contents: 'read', administration: 'write' } })).toContain('exceed');
    expect(actualScopeMismatch('github-app', request, { permissions: { contents: 'read', metadata: 'read' } })).toBeNull();
    expect(actualScopeMismatch('github-app', request, {})).toContain('did not report');
  });

  it('requires provider-reported repository IDs and OAuth scope to match their authorized request', () => {
    const github = { repositoryIds: [101, 202] };
    expect(actualScopeMismatch('github-app', github, { repositoryIds: [101], repositoryIdsReported: true })).toContain('repository ids');
    expect(actualScopeMismatch('github-app', github, { repositoryIds: [202, 101], repositoryIdsReported: true })).toBeNull();
    expect(actualScopeMismatch('github-app', github, { repositoryIds: [101, 202], repositoryIdsReported: false })).toBeNull();
    expect(actualScopeMismatch('github-app', { repositories: ['app'] }, { repositories: ['other'], repositoriesReported: true })).toContain('repositories');
    expect(actualScopeMismatch('github-app', { repositories: ['app'] }, { repositories: ['app'], repositoriesReported: false })).toBeNull();
    expect(actualScopeMismatch('oauth-exchange', { scope: 'read write' }, { scope: 'read admin' })).toContain('OAuth scope');
    expect(actualScopeMismatch('oauth-exchange', { scope: 'read write' }, { scope: 'write read' })).toBeNull();
    expect(actualScopeMismatch('oauth-exchange', { scope: 'Read' }, { scope: 'read' })).toContain('OAuth scope');
    expect(actualScopeMismatch('aws-sts', { actions: ['s3:GetObject'] }, { policy: 'scoped-down' })).toBeNull();
  });
});

describe('globCovers', () => {
  it.each([
    ['arn:aws:s3:::b/*', 'arn:aws:s3:::b/prefix/*', true],
    ['arn:aws:s3:::b/*', 'arn:aws:s3:::b/k', true],
    ['arn:aws:s3:::b/x*', 'arn:aws:s3:::b/*', false],
    ['a?c', 'abc', true],
    ['a?c', 'a*c', false],
    ['*', '*', true],
    ['s3:Get*', 's3:GetObject', true],
  ])('%s covers %s: %s', (p, c, want) => expect(globCovers(p as string, c as string)).toBe(want as boolean));
});
