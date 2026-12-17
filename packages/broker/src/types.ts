/** What every provider hands back: the secret (never stored), when it dies, how to find it if it leaks, how to undo it. */
export interface IssuedCredential {
  provider: CredentialProvider;
  /** The credential itself: a bearer token, a connection string, or a JSON blob (AWS keys). Returned once. */
  secret: string;
  /**
   * The provider's stated lifetime; null when the provider stated none (an OAuth token response without
   * `expires_in`, a static secret, which works until it is rotated at the source). Never invented.
   */
  expiresAt: Date | null;
  /** First characters of the secret, kept so a leaked credential in an agent's output can be recognised. */
  hint: string;
  /** What the credential can do, as the provider reported or as requested. */
  scope: Record<string, unknown>;
  /** Provider-side handle needed to revoke or clean up (a Postgres role name, a GitHub token to revoke). */
  cleanup: Record<string, unknown> | null;
  /** How the egress proxy injects it, when it can. */
  inject: { header: string; value: string } | null;
}

// 7.4.3 adds `kubernetes-token`, 7.4.4 `railway-project-token` (the CHECK on credential_sources.provider was widened in 0069).
// This adds `eks`, `ecr` and `ghcr`: proxied only; their adapters ship.
export const CREDENTIAL_PROVIDERS = ['oauth-exchange', 'aws-sts', 'github-app', 'postgres-role', 'static', 'kubernetes-token', 'railway-project-token', 'eks', 'ecr', 'ghcr'] as const;
export type CredentialProvider = (typeof CREDENTIAL_PROVIDERS)[number];

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

/**
 * A provider call failed. It carries the provider and the HTTP status only:
 * never the provider's message or body, which can echo what was sent and are not the provider's to tell the caller.
 * `status` is null when the failure was not an HTTP answer (a refused connection, a missing configuration value).
 */
export class ProviderError extends Error {
  constructor(public readonly provider: CredentialProvider, public readonly status: number | null, message?: string) {
    super(message ?? `${provider} credential request failed${status === null ? '' : ` (HTTP ${status})`}`);
    this.name = 'ProviderError';
  }
}

/**
 * The control plane's guard refused to send a provider call, or the call got no
 * answer (a destination that resolves to a private or metadata address, a redirect to another origin, a timeout).
 * `reason` is one of the guard's fixed strings; nothing from the destination passes through. The tenant layer's
 * `fetchImpl` and `execSql` throw it; providers let it propagate, so issuance reports a `provider-error` with no
 * status and revocation records the fixed reason.
 */
export class TransportRefused extends Error {
  constructor(public readonly reason: string) {
    super(`provider call refused: ${reason}`);
    this.name = 'TransportRefused';
  }
}

/**
 * The providers that accept a requested lifetime (AWS `DurationSeconds`, Postgres `VALID UNTIL`,
 * Kubernetes `expirationSeconds` from 7.4.3). A source's `maxTtlSeconds` is that request, passed only to these; it
 * never sets a ledger expiry. OAuth, static and GitHub ignore it.
 */
export const REQUESTED_LIFETIME_PROVIDERS: readonly string[] = Object.freeze(['aws-sts', 'postgres-role', 'kubernetes-token']);

export function acceptsRequestedLifetime(provider: string): boolean {
  return REQUESTED_LIFETIME_PROVIDERS.includes(provider);
}

export function credentialHint(secret: string, length = 12): string {
  return secret.slice(0, length);
}
