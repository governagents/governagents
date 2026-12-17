/**
 * The provider lifecycle record (and the 7.4 provider table). One entry per provider, stating only behaviour that has landed: a step that
 * builds a revocation method changes its entry in the same change (7.4.x and 7.1b.x add the providers this step does
 * not cover).
 *
 * Each entry says:
 *   - the deliveries a source of this provider may be configured with, and the default;
 *   - whether it is offered (false while its only delivery is `proxied` and the 7b proxy has not shipped);
 *   - its transport;
 *   - the residual bound of a credential that reached the machine (`returned`): until the provider-stated expiry, or
 *     `unknown` when the provider stated none (never an invented date), or `until-rotated` for a static secret. An
 *     injected or proxied credential never reached the machine, so its bound is `none`;
 *   - the revocation method, whether Govern Agents can ask the provider to revoke (`supported`), and the propagation the
 *     provider documents. "Confirmed" means the provider accepted the request, not that the credential stopped working
 *     at once; only a documented bound (`propagationBoundSeconds`) shortens the residual window after confirmation.
 *
 * Guarantee wording: Govern Agents refuses new issuance; the provider revokes, where
 * it can; residual access is stated and shown. Nothing here reads a plan or an entitlement: revocation is a safety
 * action (assumption 2).
 *
 * Open package (Apache-2.0): no dependencies.
 */
import type { CredentialProvider } from './types';
import { CREDENTIAL_PROVIDERS } from './types';

/** How a source's credential reaches the command (credential_sources.delivery, credential_leases.delivery). */
export const CREDENTIAL_DELIVERIES = ['returned', 'inject-only', 'proxied'] as const;
export type CredentialDelivery = (typeof CREDENTIAL_DELIVERIES)[number];

/** credential_revocations.residual_bound. Only `until` carries a time. */
export type ResidualBoundKind = 'until' | 'until-sessions-terminated' | 'until-deleted' | 'until-rotated' | 'unknown' | 'none';

/** The residual bound of a returned credential: its provider-stated expiry (`expiry`), or a bound with no date. */
export type ReturnedResidual = 'expiry' | 'until-rotated' | 'until-sessions-terminated' | 'until-deleted';

/** `true`: Govern Agents calls the provider. `'tenant-grant'`: only where the tenant granted the call. */
export type RevocationSupport = true | 'tenant-grant' | false;

/** What the provider documents about how long an accepted revocation takes. Null where there is no revocation call. */
export type RevocationPropagation = 'not documented' | 'about 10 s' | 'minutes';

export interface ProviderLifecycle {
  provider: CredentialProvider;
  /** Deliveries a source may be configured with. */
  deliveries: readonly CredentialDelivery[];
  /** The delivery a new source gets when the admin does not choose (long-lived secrets default to inject-only). */
  defaultDelivery: CredentialDelivery;
  /** False while the provider's only delivery is `proxied` and its 7b proxy has not shipped. */
  offered: boolean;
  push?: 'live-check-pending' | 'verified';
  /** How the control plane reaches the provider. */
  transport: string;
  /** The residual bound of a returned credential. */
  returnedResidual: ReturnedResidual;
  revocation: {
    /** What Govern Agents does to ask for revocation (shown as is in the console and the docs). */
    method: string;
    supported: RevocationSupport;
    propagation: RevocationPropagation | null;
    /** A documented upper bound on propagation, in seconds; only it shortens the window after confirmation. */
    propagationBoundSeconds: number | null;
    /** Revocation needs the credential itself (GitHub authenticates the revocation with the token): keep it encrypted. */
    needsHandle: boolean;
    /**
     * For a session-bound residual (`until-sessions-terminated`): whether revocation terminates open sessions. False
     * (Postgres before this feature) words the bound "until each open session ends"; the stored kind is the same.
     */
    terminatesSessions?: boolean;
    /**
     * The provider-side credential outlives the request it was injected into (a per-lease Railway project token, 7.4.4),
     * so the egress release on completion also asks for its deletion; residual stays `none` (it never reached the machine).
     */
    afterInjection?: boolean;
  };
}

const lifecycle = (entry: ProviderLifecycle): ProviderLifecycle => Object.freeze({ ...entry, deliveries: Object.freeze([...entry.deliveries]), revocation: Object.freeze({ ...entry.revocation }) });

/**
 * The record, keyed by provider. `oauth-exchange` with `grant = client-credentials` defaults to inject-only through
 * `defaultDeliveryFor` (a service identity is a long-lived secret's stand-in); token exchange defaults to returned.
 */
export const PROVIDER_LIFECYCLE: Readonly<Record<CredentialProvider, ProviderLifecycle>> = Object.freeze({
  'github-app': lifecycle({
    provider: 'github-app',
    deliveries: ['returned', 'inject-only', 'proxied'],
    defaultDelivery: 'returned',
    offered: true,
    // The operator-run App mints with the tenant's bound installation and explicit repository ids.
    transport: 'HTTPS: the GitHub REST API (installation access tokens, explicit repository ids for the operator App); to the command: the git credential helper and gh via exec, the git proxy in 7b',
    // GitHub installation tokens expire after one hour: the residual of a returned token is at most 60 minutes.
    returnedResidual: 'expiry',
    // GitHub answers 204 when it accepts the revocation; it does not document how quickly the token stops working.
    revocation: { method: 'DELETE /installation/token', supported: true, propagation: 'not documented', propagationBoundSeconds: null, needsHandle: true },
  }),
  'aws-sts': lifecycle({
    provider: 'aws-sts',
    deliveries: ['returned', 'proxied'],
    defaultDelivery: 'returned',
    offered: true,
    transport: 'HTTPS: the STS Query API (AssumeRole, SigV4) from the operator base identity; returned in 7a, proxied for curated services in 7b',
    returnedResidual: 'expiry',
    // 7.4.2: the residual is the session length: 15 minutes minimum, 1 hour when chained (the operator identity is a
    // role), up to 12 hours otherwise. Where the tenant granted iam:PutRolePolicy to the revoker
    // session, a Deny on the lease's aws:userid and aws:SourceIdentity in the role's inline policy; IAM changes are
    // eventually consistent, so the window still runs to the session expiry. Without the grant: not_supported.
    revocation: { method: 'PutRolePolicy: deny the lease session (swayantra-lease-denies)', supported: 'tenant-grant', propagation: 'minutes', propagationBoundSeconds: null, needsHandle: false },
  }),
  'oauth-exchange': lifecycle({
    provider: 'oauth-exchange',
    deliveries: ['returned', 'inject-only'],
    defaultDelivery: 'returned',
    offered: true,
    transport: 'HTTPS: the token endpoint (RFC 8693 token exchange, client credentials)',
    returnedResidual: 'expiry',
    // RFC 7009 makes access-token revocation optional for servers; no revocation call is built.
    revocation: { method: 'none: no revocation call (RFC 7009 is optional for access tokens)', supported: false, propagation: null, propagationBoundSeconds: null, needsHandle: false },
  }),
  'postgres-role': lifecycle({
    provider: 'postgres-role',
    deliveries: ['returned', 'proxied'],
    defaultDelivery: 'returned',
    offered: true,
    transport: 'Postgres protocol: the guarded admin connection (adminUrl); governagents exec psql (returned), or TLS/SCRAM proxy with a one-use lease password and socket-close on release',
    // VALID UNTIL only refuses new logins; an open session outlives it. Revocation sets NOLOGIN, terminates each
    // open session (pg_terminate_backend waits for the exit), then DROP OWNED and DROP ROLE, and is confirmed only when
    // the drop succeeded and no session remains. The lease role is granted the base role WITH INHERIT TRUE, SET FALSE.
    returnedResidual: 'until-sessions-terminated',
    revocation: { method: 'NOLOGIN, terminate sessions, DROP OWNED, DROP ROLE', supported: true, propagation: 'not documented', propagationBoundSeconds: null, needsHandle: false, terminatesSessions: true },
  }),
  'kubernetes-token': lifecycle({
    provider: 'kubernetes-token',
    deliveries: ['returned', 'proxied'],
    defaultDelivery: 'returned',
    offered: true,
    // 7.4.3: returned in 7a (TokenRequest for the tenant's service account, its RBAC role the scope). Proxied
    // sends nothing to the machine; the proxy reaches the cluster with Govern Agents' own credential and impersonates the
    // source's service account, so the cluster's RBAC for it still applies.
    transport: 'HTTPS: the Kubernetes API server (TokenRequest, serviceaccounts/{name}/token), the source CA pinned; the Kubernetes proxy (impersonation) in 7b',
    // The token lifetime the API server stated: 10 minutes at least (expirationSeconds floor 600).
    returnedResidual: 'expiry',
    // The token is bound to a per-lease Secret; deleting it invalidates the token for the API server (about
    // 10 s, its cache). A client validating offline through OIDC discovery accepts it until expiry, so no bound
    // shortens the window.
    revocation: { method: 'delete the bound Secret', supported: true, propagation: 'about 10 s', propagationBoundSeconds: null, needsHandle: false },
  }),
  'railway-project-token': lifecycle({
    provider: 'railway-project-token',
    deliveries: ['returned'],
    defaultDelivery: 'returned',
    offered: true,
    // 7.4.4: one project token per lease (one environment of one project), for the Railway CLI (RAILWAY_TOKEN via
    // exec); a returned source may also inject it into an egress request (Project-Access-Token).
    transport: 'HTTPS: the Railway GraphQL API (projectTokenCreate, projectTokenDelete); to the command: RAILWAY_TOKEN for the Railway CLI via exec',
    // A project token states no expiry: it works until it is deleted. Release deletes it; so does the egress
    // release after an injected request (`afterInjection`).
    returnedResidual: 'until-deleted',
    revocation: { method: 'projectTokenDelete', supported: true, propagation: 'not documented', propagationBoundSeconds: null, needsHandle: false, afterInjection: true },
  }),
  // Credentials that cannot be revoked one by one are never returned. Proxied only, and not offered until
  // their proxy ships; EKS and the registry providers are now offered only through their adapters.
  eks: lifecycle({
    provider: 'eks',
    deliveries: ['proxied'],
    defaultDelivery: 'proxied',
    // The Kubernetes proxy mints the token server side and impersonates the source's service account.
    offered: true,
    // A presigned STS GetCallerIdentity token from the tenant's AWS role, valid 15 minutes; IAM revocation does not stop it.
    transport: 'HTTPS: the Kubernetes proxy (7b), an EKS token from the tenant AWS role, never returned',
    returnedResidual: 'expiry',
    revocation: { method: 'none: the token expires (15 minutes)', supported: false, propagation: null, propagationBoundSeconds: null, needsHandle: false },
  }),
  ecr: lifecycle({
    push: 'live-check-pending',
    provider: 'ecr',
    deliveries: ['proxied'],
    defaultDelivery: 'proxied',
    offered: true,
    transport: 'HTTPS: the registry proxy (7b), an ECR authorization token from the tenant AWS role',
    returnedResidual: 'expiry',
    revocation: { method: 'none: the token expires (12 hours)', supported: false, propagation: null, propagationBoundSeconds: null, needsHandle: false },
  }),
  ghcr: lifecycle({
    push: 'live-check-pending',
    provider: 'ghcr',
    deliveries: ['proxied'],
    defaultDelivery: 'proxied',
    offered: true,
    // GitHub documents only classic personal access tokens for its container registry: a long-lived source secret.
    transport: 'HTTPS: the registry proxy (7b), a classic personal access token held as a source secret',
    returnedResidual: 'until-rotated',
    revocation: { method: 'none: rotate the token at GitHub', supported: false, propagation: null, propagationBoundSeconds: null, needsHandle: false },
  }),
  static: lifecycle({
    provider: 'static',
    deliveries: ['inject-only', 'returned'],
    defaultDelivery: 'inject-only',
    offered: true,
    transport: 'none: a stored secret',
    returnedResidual: 'until-rotated',
    revocation: { method: 'none: rotate the secret at the source', supported: false, propagation: null, propagationBoundSeconds: null, needsHandle: false },
  }),
});

/** The entry for a provider, or null for a provider this record does not cover yet. */
export function lifecycleFor(provider: string): ProviderLifecycle | null {
  return (CREDENTIAL_PROVIDERS as readonly string[]).includes(provider) ? PROVIDER_LIFECYCLE[provider as CredentialProvider] : null;
}

/** The delivery a new source gets when none is chosen: long-lived secrets (static, client-credentials OAuth) are inject-only. */
export function defaultDeliveryFor(provider: string, config: Record<string, unknown> = {}): CredentialDelivery {
  if (provider === 'oauth-exchange' && config.grant === 'client-credentials') return 'inject-only';
  return lifecycleFor(provider)?.defaultDelivery ?? 'returned';
}

/** Whether a source of `provider` may be configured with `delivery`; the reason when not. */
export function deliveryAllowed(provider: string, delivery: string): { ok: true } | { ok: false; reason: string } {
  const entry = lifecycleFor(provider);
  if (!entry) return { ok: false, reason: `provider ${provider} has no lifecycle record yet` };
  // A delivery the record does not allow is refused first (a proxied-only credential is never returned or
  // injected), then a provider that is not offered yet.
  if (!(entry.deliveries as readonly string[]).includes(delivery)) return { ok: false, reason: `provider ${provider} allows delivery ${entry.deliveries.join(' or ')}, not ${delivery}` };
  if (!entry.offered) return { ok: false, reason: `provider ${provider} is not offered until its proxy ships` };
  return { ok: true };
}

export interface ResidualWindow {
  bound: ResidualBoundKind;
  /** Set exactly when `bound` is `until`. */
  until: Date | null;
}

/**
 * The residual bound of one credential: `none` when it never reached the machine (injected or proxied); for a
 * returned one, its provider-stated expiry (`until`), `unknown` when the provider stated none, or the provider's
 * bound without a date (`until-rotated` for a static secret). Never an invented date.
 */
export function residualFor(provider: string, grant: { delivery: string; expiresAt: Date | null }): ResidualWindow {
  if (grant.delivery !== 'returned') return { bound: 'none', until: null };
  const kind = lifecycleFor(provider)?.returnedResidual ?? 'expiry';
  if (kind !== 'expiry') return { bound: kind, until: null };
  return grant.expiresAt ? { bound: 'until', until: grant.expiresAt } : { bound: 'unknown', until: null };
}

/**
 * The residual window once the provider confirmed the revocation: unchanged, unless the provider documents a
 * propagation bound, which then ends it at the confirmation time plus that bound when that is earlier. "Confirmed"
 * alone never ends the window: for GitHub ("not documented"), AWS ("minutes") and Kubernetes ("about 10 s" for the
 * API server; an OIDC-validating client accepts the token until expiry) it runs to the expiry. No provider
 * documents a bound today.
 */
export function residualAfterConfirmation(provider: string, current: ResidualWindow, confirmedAt: Date): ResidualWindow {
  const bound = lifecycleFor(provider)?.revocation.propagationBoundSeconds ?? null;
  if (bound === null || current.bound === 'none') return current;
  const end = new Date(confirmedAt.getTime() + bound * 1_000);
  if (current.bound === 'until' && current.until && current.until.getTime() <= end.getTime()) return current;
  return { bound: 'until', until: end };
}

/** A session-bound residual: "ends" while revocation terminates no session (Postgres before this feature), else "is terminated". */
function sessionsWording(provider: string | undefined): string {
  return provider !== undefined && lifecycleFor(provider)?.revocation.terminatesSessions === false ? 'until each open session ends' : 'until each open session is terminated';
}

/** A deletion-bound residual: a Railway project token states no provider expiry (7.4.4). */
function deletedWording(provider: string | undefined): string {
  return provider === 'railway-project-token' ? 'until the project token is deleted; no provider expiry' : 'until it is deleted at the provider';
}

/** The console and docs wording of a residual bound (the guarantee wording); `provider` words a session-bound one. */
export function residualText(window: ResidualWindow, provider?: string): string {
  switch (window.bound) {
    case 'until':
      return `until ${window.until!.toISOString()}`;
    case 'unknown':
      return "unknown: the provider did not state this token's lifetime";
    case 'until-rotated':
      return 'until rotated at the source';
    case 'until-sessions-terminated':
      return sessionsWording(provider);
    case 'until-deleted':
      return deletedWording(provider);
    case 'none':
      return 'none: the credential never reached the machine';
  }
}

/** How a returned credential's residual window is described in the provider table. */
function returnedResidualText(entry: ProviderLifecycle): string {
  switch (entry.returnedResidual) {
    case 'expiry':
      return 'until the provider-stated expiry; unknown when none was stated';
    case 'until-rotated':
      return 'until rotated at the source';
    case 'until-sessions-terminated':
      return sessionsWording(entry.provider);
    case 'until-deleted':
      return deletedWording(entry.provider);
  }
}

function supportedText(s: RevocationSupport): string {
  return s === true ? 'yes' : s === 'tenant-grant' ? 'where the tenant granted it' : 'no';
}

/**
 * The provider table's row for one entry, cell by cell, as `docs/dev/broker.md` prints it (apps/app's
 * broker-docs-sync test keeps the two in step; the OSS export of this package has no docs, so the check lives there).
 */
export function lifecycleTableRow(entry: ProviderLifecycle): string[] {
  const deliveries = entry.deliveries.map((d) => (d === entry.defaultDelivery ? `${d} (default)` : d)).join(', ');
  return [
    `\`${entry.provider}\``,
    deliveries,
    entry.offered ? 'yes' : 'no',
    returnedResidualText(entry),
    entry.revocation.method,
    supportedText(entry.revocation.supported),
    entry.revocation.propagation ?? 'n/a',
  ];
}

/** The header of that table. */
export const LIFECYCLE_TABLE_HEADER: readonly string[] = Object.freeze(['Provider', 'Deliveries', 'Offered', 'Residual access when returned', 'Revocation', 'Supported', 'Propagation']);
