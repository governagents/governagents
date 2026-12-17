/**
 * A provider turns (config + secrets + the scope the action needs) into a
 * credential with the provider's own lifetime. The tenant layer binds it to a
 * lease on the decision that allowed the action, stores a hash and a hint,
 * injects it on egress or returns it once.
 */
export * from './types';
export * from './secrets';
export * from './sigv4';
export * from './aws-sts';
export * from './aws-operator';
export * from './aws-iam';
export * from './github-app';
export * from './github-pulls';
// Proof certificates delivered as a commit status, a check run and a release asset.
export * from './github-attestations';
export * from './oauth';
export * from './postgres-role';
export * from './static';
export * from './kubernetes';
export * from './railway';
export * from './presets';
// Scope only narrows (the source's ceiling intersected with what the action needs).
export * from './scope';
// The provider lifecycle record (deliveries, residual bounds, revocation) and leak fingerprints.
export * from './lifecycle';
export * from './fingerprints';
export * from './client-config';
export * from './side-doors';
export * from './registry';

import { assumeRole } from './aws-sts';
import { denyAwsSession, awsRoleNameFromArn } from './aws-iam';
import { AWS_AGENT_SESSION_TAG, AWS_REVOKER_SESSION_NAME, operatorAwsCredentials, operatorAwsIdentityFromEnv, type AwsBaseCredentials, type OperatorAwsIdentity } from './aws-operator';
import { githubInstallationToken, revokeGithubInstallationToken } from './github-app';
import { oauthToken } from './oauth';
import { createScopedPostgresRole, postgresRevocationDetail, revokePostgresRole, type SqlExec, type SqlRows } from './postgres-role';
import { staticCredential } from './static';
import { kubernetesTokenRequest, revokeKubernetesLeaseToken } from './kubernetes';
import { deleteRailwayProjectToken, deleteRailwayProjectTokenByName, railwayProjectToken } from './railway';
import { lifecycleFor } from './lifecycle';
import { ecrAuthorizationToken, ecrRegistryHost, ghcrCredential } from './registry';
import { ProviderError, TransportRefused, type CredentialProvider, type FetchLike, type IssuedCredential } from './types';

export interface ProviderDeps {
  fetchImpl?: FetchLike;
  /** Runs one statement as a Postgres superuser / CREATEROLE user for the postgres-role provider; resolves to its rows. */
  execSql?: (connectionString: string, sql: string) => Promise<SqlRows | void>;
  now?: Date;
  /** 7.4.2: the operator AWS base identity; defaults to `operatorAwsIdentityFromEnv()`. */
  awsOperator?: OperatorAwsIdentity | null;
  /** 7.4.2: reads the web-identity token file (tests stub it). */
  readToken?: (path: string) => Promise<string>;
  /** 7.4.3: a fetch whose TLS trusts exactly the given CA (a Kubernetes source's `caPem`), through 0.9's guard. */
  fetchWithCa?: (caPem: string) => FetchLike;
  /** The server-side registry proxy single-flights/cache-bounds ECR tokens per tenant/source version. */
  ecrToken?: (issue: () => Promise<IssuedCredential>) => Promise<IssuedCredential>;
}

export interface IssueInput {
  provider: CredentialProvider;
  /** Non-secret configuration (endpoints, ids, regions, base roles). */
  config: Record<string, unknown>;
  /** Decrypted secrets (client secrets, private keys, admin connection strings). */
  secrets: Record<string, unknown>;
  /** The scope the action needs (permissions, repositories, scope string, session policy). */
  scope: Record<string, unknown>;
  /** The requested lifetime; only `acceptsRequestedLifetime` providers use it (AWS, Postgres, Kubernetes). */
  ttlSeconds: number;
  /** Who is asking — the agent slug; AWS puts it in a session tag. */
  subject: string;
  /** 7.4.2: the lease this credential is minted for; AWS names the session `swayantra-<lease id>`. */
  leaseId?: string;
  /** 7.4.2: the tenant's ExternalId (`awsExternalIdFor`), always sent on AWS; never taken from the source. */
  externalId?: string;
}

const str = (v: unknown, name: string): string => {
  if (typeof v !== 'string' || !v) throw new Error(`broker: ${name} is required`);
  return v;
};
const opt = (v: unknown): string | undefined => (typeof v === 'string' && v ? v : undefined);

/**
 * The credentials an AWS source signs `AssumeRole` with: a pre-7.4.2 source's pasted keys, else the operator base
 * identity (which then needs the tenant's ExternalId).
 */
async function awsBaseFor(secrets: Record<string, unknown>, externalId: string | undefined, deps: ProviderDeps): Promise<AwsBaseCredentials> {
  const pastedKey = opt(secrets.accessKeyId);
  if (pastedKey) {
    const sessionToken = opt(secrets.sessionToken);
    return { accessKeyId: pastedKey, secretAccessKey: str(secrets.secretAccessKey, 'secretAccessKey'), sessionToken, chained: Boolean(sessionToken) };
  }
  const identity = deps.awsOperator !== undefined ? deps.awsOperator : operatorAwsIdentityFromEnv();
  if (!identity) throw new Error('broker: the operator AWS identity is not configured');
  if (!externalId) throw new Error('broker: an operator AWS mint needs the tenant ExternalId');
  return operatorAwsCredentials(identity, { fetchImpl: deps.fetchImpl, now: deps.now, readToken: deps.readToken });
}

/** Whether the tenant says it attached the optional lease-deny grant to an AWS source's role. */
export function awsLeaseDenyGranted(config: Record<string, unknown> | null | undefined): boolean {
  return config?.leaseDenyGrant === true;
}

/** Dispatch to the provider named in the source. */
export async function issueFromProvider(input: IssueInput, deps: ProviderDeps = {}): Promise<IssuedCredential> {
  const { config, secrets, scope } = input;
  switch (input.provider) {
    case 'github-app': {
      const permissions = (scope.permissions ?? config.permissions) as Record<string, 'read' | 'write' | 'admin'> | undefined;
      const repositories = (scope.repositories ?? config.repositories) as string[] | undefined;
      // 7.4.1: an operator-App mint names repository ids only (resolved by the tenant from the bound installation).
      const repositoryIds = Array.isArray(scope.repositoryIds) && scope.repositoryIds.every((n) => Number.isSafeInteger(n) && (n as number) > 0) ? (scope.repositoryIds as number[]) : undefined;
      if (config.mode === 'operator-app' && !repositoryIds?.length) throw new Error('broker: an operator-app GitHub mint needs repository ids');
      return githubInstallationToken({ appId: str(config.appId, 'appId'), privateKeyPem: str(secrets.privateKeyPem, 'privateKeyPem'), installationId: str(config.installationId, 'installationId'), permissions, repositories: repositoryIds ? undefined : repositories, repositoryIds, fetchImpl: deps.fetchImpl, apiBase: opt(config.apiBase), now: deps.now });
    }
    case 'aws-sts': {
      // 7.4.2: tenants no longer paste keys. A source written before 7.4.2 may still hold them (flagged in the
      // console); every other source is assumed from the operator base identity with the tenant's ExternalId.
      const pastedKey = opt(secrets.accessKeyId);
      const base = await awsBaseFor(secrets, input.externalId, deps);
      const externalId = pastedKey ? (opt(config.externalId) ?? input.externalId) : input.externalId;
      const sourceTags = Object.entries(((scope.tags ?? config.tags) as Record<string, string> | undefined) ?? {}).filter(([k]) => k.toLowerCase() !== AWS_AGENT_SESSION_TAG);
      const tags = { ...Object.fromEntries(sourceTags), [AWS_AGENT_SESSION_TAG]: input.subject.replace(/[^\p{L}\p{Z}\p{N}_.:/=+@-]/gu, '-').slice(0, 256) };
      const roleSessionName = input.leaseId ? `swayantra-${input.leaseId}` : `swayantra-${input.subject}`;
      // The lease id is also the session's SourceIdentity, the key a per-lease deny matches chained sessions on.
      return assumeRole({ sourceIdentity: input.leaseId, accessKeyId: base.accessKeyId, secretAccessKey: base.secretAccessKey, sessionToken: base.sessionToken, chained: base.chained, region: str(config.region, 'region'), roleArn: str(config.roleArn, 'roleArn'), roleSessionName: roleSessionName.slice(0, 64), durationSeconds: input.ttlSeconds, policy: opt(scope.policy) ?? opt(config.policy), tags, externalId, fetchImpl: deps.fetchImpl, endpoint: opt(config.endpoint), now: deps.now });
    }
    case 'oauth-exchange':
      return oauthToken({ tokenEndpoint: str(config.tokenEndpoint, 'tokenEndpoint'), clientId: str(config.clientId, 'clientId'), clientSecret: opt(secrets.clientSecret), grant: config.grant === 'client-credentials' ? 'client-credentials' : 'token-exchange', subjectToken: opt(scope.subjectToken) ?? opt(secrets.subjectToken), subjectTokenType: opt(config.subjectTokenType), actorToken: opt(secrets.actorToken), actorTokenType: opt(config.actorTokenType), requestedTokenType: opt(config.requestedTokenType), scope: opt(scope.scope) ?? opt(config.scope), audience: opt(scope.audience) ?? opt(config.audience), resource: opt(scope.resource) ?? opt(config.resource), fetchImpl: deps.fetchImpl, now: deps.now });
    case 'postgres-role': {
      const admin = str(secrets.adminUrl, 'adminUrl');
      const exec: SqlExec = async (sql) => {
        if (!deps.execSql) throw new Error('broker: postgres-role needs an execSql dependency');
        return deps.execSql(admin, sql);
      };
      const u = new URL(admin);
      return createScopedPostgresRole({ exec, baseRole: str(config.baseRole, 'baseRole'), host: opt(config.host) ?? u.hostname, port: config.port ? Number(config.port) : u.port ? Number(u.port) : 5432, database: opt(config.database) ?? u.pathname.replace(/^\//, ''), ttlSeconds: input.ttlSeconds, sslmode: opt(config.sslmode), now: deps.now });
    }
    case 'kubernetes-token': {
      // 7.4.3: the service account's RBAC role is the scope; `scope.audiences` is already narrowed (`intersectScope`).
      const pick = (v: unknown): string[] => (Array.isArray(v) ? v.filter((a): a is string => typeof a === 'string' && a.length > 0) : []);
      const ceiling = pick(config.audiences);
      const audiences = Array.isArray(scope.audiences) ? pick(scope.audiences).filter((a) => ceiling.includes(a)) : ceiling;
      return kubernetesTokenRequest({ server: str(config.server, 'server'), caPem: opt(secrets.caPem), bearer: str(secrets.bearer, 'bearer'), namespace: str(config.namespace, 'namespace'), serviceAccount: str(config.serviceAccount, 'serviceAccount'), audiences, expirationSeconds: input.ttlSeconds, leaseId: input.leaseId, fetchImpl: deps.fetchImpl, fetchWithCa: deps.fetchWithCa, now: deps.now });
    }
    case 'railway-project-token':
      // 7.4.4: one project token per lease, for the source's project and environment (the scope is fixed by the source).
      return railwayProjectToken({ apiToken: str(secrets.apiToken, 'apiToken'), projectId: str(config.projectId, 'projectId'), environmentId: str(config.environmentId, 'environmentId'), leaseId: input.leaseId, fetchImpl: deps.fetchImpl, now: deps.now });
    case 'static':
      // No requested lifetime reaches a static secret (it has none of its own).
      return staticCredential({ secret: str(secrets.token, 'token'), header: opt(config.header), prefix: typeof config.prefix === 'string' ? config.prefix : undefined });
    case 'eks':
      // The Kubernetes proxy mints the token itself (credential-proxy kubernetes/eks.ts). Never minted here.
      throw new Error('broker: eks is minted by the Kubernetes proxy, never returned');
    case 'ghcr':
      return ghcrCredential(str(config.username, 'username'), str(secrets.token, 'token'));
    case 'ecr': {
      const region = str(config.region, 'region'), roleArn = str(config.roleArn, 'roleArn');
      ecrRegistryHost(region, roleArn);
      if (Object.keys(secrets).length || !deps.fetchImpl) throw new ProviderError('ecr', null, 'ECR requires operator identity and guarded transport');
      const fetchImpl = deps.fetchImpl;
      const issue = async () => {
        const base = await awsBaseFor({}, input.externalId, deps);
        const assumed = await assumeRole({ ...base, region, roleArn, roleSessionName: 'swayantra-registry', durationSeconds: 900,
          externalId: input.externalId, policy: opt(config.policy), fetchImpl, now: deps.now });
        return ecrAuthorizationToken({ region, roleArn, credentials: assumed.secret, fetchImpl, now: deps.now });
      };
      return deps.ecrToken ? deps.ecrToken(issue) : issue();
    }
    default:
      throw new Error(`broker: unknown provider ${String(input.provider)}`);
  }
}

/**
 * What a revocation request came to. `confirmed` only when the provider accepted the request
 * (GitHub's 204, a successful `DROP ROLE`); it never means the credential stopped working at once. `failed` when the
 * provider refused or could not be reached; `not_supported` when the provider has no revocation Govern Agents can call
 * (the lifecycle record's `supported: false`). `detail` is a fixed string: the HTTP status or the guard's reason,
 * never the provider's message or body.
 */
export interface RevocationOutcome {
  status: 'confirmed' | 'failed' | 'not_supported';
  detail: string;
}

/**
 * Ask the provider to revoke one issued credential, where it can. GitHub: `DELETE
 * /installation/token` with the token (`secret`, the decrypted revocation handle) against the API it was minted
 * from (`cleanup.apiBase`, else the source's `config.apiBase`). Postgres: `revokePostgresRole` over the admin
 * connection: NOLOGIN, session termination, `DROP OWNED`, `DROP ROLE`. Railway (7.4.4): `projectTokenDelete`.
 * Kubernetes: delete the lease's bound Secret. AWS: where the tenant granted it
 * (`config.leaseDenyGrant`), the per-lease deny (`denyAwsSession`) from the `swayantra-revoker` session; without it
 * `not_supported` and the session runs to its expiry. Every other provider: `not_supported`.
 */
export async function cleanupCredential(
  cred: { provider: CredentialProvider | string; cleanup: Record<string, unknown> | null; secret?: string | null; config?: Record<string, unknown> | null; externalId?: string },
  secrets: Record<string, unknown>,
  deps: ProviderDeps = {},
): Promise<RevocationOutcome> {
  const entry = lifecycleFor(cred.provider);
  if (!entry || entry.revocation.supported === false) return { status: 'not_supported', detail: entry ? entry.revocation.method : 'no lifecycle record for this provider' };
  try {
    if (cred.provider === 'github-app') {
      if (!cred.secret) return { status: 'failed', detail: 'no revocation handle' };
      const apiBase = opt(cred.cleanup?.apiBase) ?? opt(cred.config?.apiBase);
      const res = await revokeGithubInstallationToken(cred.secret, { fetchImpl: deps.fetchImpl, apiBase });
      return res.confirmed ? { status: 'confirmed', detail: `HTTP ${res.status}` } : { status: 'failed', detail: `HTTP ${res.status}` };
    }
    if (cred.provider === 'postgres-role') {
      const role = cred.cleanup && typeof cred.cleanup.role === 'string' ? cred.cleanup.role : null;
      if (!role) return { status: 'failed', detail: 'no role recorded' };
      const admin = typeof secrets.adminUrl === 'string' ? secrets.adminUrl : null;
      if (!admin || !deps.execSql) return { status: 'failed', detail: 'no admin connection' };
      const execSql = deps.execSql;
      // NOLOGIN, terminate sessions, DROP OWNED, DROP ROLE; confirmed only with no session left.
      const res = await revokePostgresRole((sql) => execSql(admin, sql), role);
      return { status: res.confirmed ? 'confirmed' : 'failed', detail: postgresRevocationDetail(res) };
    }
    if (cred.provider === 'kubernetes-token') {
      // Delete the lease's bound Secret; the token is invalid for the API server once it is gone.
      const secretName = opt(cred.cleanup?.secretName);
      const namespace = opt(cred.cleanup?.namespace) ?? opt(cred.config?.namespace);
      const server = opt(cred.cleanup?.server) ?? opt(cred.config?.server);
      if (!secretName || !namespace || !server) return { status: 'failed', detail: 'no bound Secret recorded' };
      const bearer = opt(secrets.bearer);
      if (!bearer) return { status: 'failed', detail: 'no cluster credential' };
      const res = await revokeKubernetesLeaseToken({ server, caPem: opt(secrets.caPem), bearer, namespace, secretName, secretUid: opt(cred.cleanup?.secretUid) ?? null, fetchImpl: deps.fetchImpl, fetchWithCa: deps.fetchWithCa });
      return res.confirmed ? { status: 'confirmed', detail: res.status === 404 || res.status === 409 ? 'bound Secret already gone' : 'bound Secret deleted' } : { status: 'failed', detail: `HTTP ${res.status}` };
    }
    if (cred.provider === 'aws-sts') {
      // Only where the tenant granted iam:PutRolePolicy to the revoker session.
      if (!awsLeaseDenyGranted(cred.config)) return { status: 'not_supported', detail: 'no tenant grant: the session expires' };
      const userId = opt(cred.cleanup?.userId);
      const sourceIdentity = opt(cred.cleanup?.sourceIdentity);
      if (!userId || !sourceIdentity) return { status: 'failed', detail: 'no lease session recorded' };
      const roleArn = opt(cred.cleanup?.roleArn) ?? opt(cred.config?.roleArn);
      const roleName = roleArn ? awsRoleNameFromArn(roleArn) : null;
      const region = opt(cred.config?.region);
      if (!roleArn || !roleName || !region) return { status: 'failed', detail: 'no role recorded' };
      const base = await awsBaseFor(secrets, cred.externalId, deps);
      const revoker = await assumeRole({ accessKeyId: base.accessKeyId, secretAccessKey: base.secretAccessKey, sessionToken: base.sessionToken, chained: base.chained, region, roleArn, roleSessionName: AWS_REVOKER_SESSION_NAME, durationSeconds: 900, externalId: opt(secrets.accessKeyId) ? (opt(cred.config?.externalId) ?? cred.externalId) : cred.externalId, fetchImpl: deps.fetchImpl, endpoint: opt(cred.config?.endpoint), now: deps.now });
      const keys = JSON.parse(revoker.secret) as { accessKeyId: string; secretAccessKey: string; sessionToken: string };
      const expiresAt = opt(cred.cleanup?.expiresAt);
      await denyAwsSession({ roleName, userId, sourceIdentity, expiresAt: expiresAt ? new Date(expiresAt) : null, creds: keys, fetchImpl: deps.fetchImpl, now: deps.now });
      return { status: 'confirmed', detail: 'lease denied (swayantra-lease-denies)' };
    }
    if (cred.provider === 'railway-project-token') {
      // 7.4.4: `projectTokenDelete` by the id read back at mint; by name when no id was recorded.
      const apiToken = typeof secrets.apiToken === 'string' ? secrets.apiToken : null;
      if (!apiToken) return { status: 'failed', detail: 'no API token' };
      const tokenId = opt(cred.cleanup?.tokenId);
      const projectId = opt(cred.cleanup?.projectId) ?? opt(cred.config?.projectId);
      const name = opt(cred.cleanup?.name);
      if (tokenId) {
        const res = await deleteRailwayProjectToken({ apiToken, tokenId, fetchImpl: deps.fetchImpl });
        return res.confirmed ? { status: 'confirmed', detail: 'project token deleted' } : { status: 'failed', detail: 'project token not deleted' };
      }
      if (!projectId || !name) return { status: 'failed', detail: 'no project token recorded' };
      const res = await deleteRailwayProjectTokenByName({ apiToken, projectId, name, fetchImpl: deps.fetchImpl });
      return res.confirmed ? { status: 'confirmed', detail: `project token deleted (${res.deleted})` } : { status: 'failed', detail: 'project token not deleted' };
    }
  } catch (err) {
    // Fixed reasons only: a database error can quote the statement, a provider body can echo what was sent.
    if (err instanceof TransportRefused) return { status: 'failed', detail: `refused: ${err.reason}` };
    if (err instanceof ProviderError) return { status: 'failed', detail: err.status === null ? 'request failed' : `HTTP ${err.status}` };
    return { status: 'failed', detail: cred.provider === 'postgres-role' ? 'DROP ROLE failed' : 'request failed' };
  }
  return { status: 'not_supported', detail: entry.revocation.method };
}
