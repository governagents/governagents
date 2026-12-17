/**
 * Kubernetes TokenRequest.
 *
 * A `kubernetes-token` source names a tenant cluster (`server`), a namespace and a service account. Govern Agents' own
 * cluster credential (`bearer`, a source secret) asks the API server for a short-lived token of that service account
 * (the TokenRequest subresource, `authentication.k8s.io/v1`):
 *
 *   POST {server}/api/v1/namespaces/{namespace}/serviceaccounts/{name}/token
 *   { "apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
 *     "spec": { "audiences": [...], "expirationSeconds": N } }
 *
 * and the answer's `status.token` / `status.expirationTimestamp` are the credential and its expiry. The service
 * account's RBAC role is the scope; nothing here widens or narrows it. The issuer "may return a token with a
 * different validity duration", so the expiry recorded is the one the API server stated, never the one requested.
 * The API server refuses `expirationSeconds` below 600, so a shorter request is raised to 600 (10 minutes).
 *
 * The source's `caPem` (a source secret) is the only trust anchor for the cluster's certificate: it goes to the
 * guarded transport (`fetchWithCa`, 0.9's pinned `node:https` request with that CA, which still checks the
 * certificate against the server's host name). A `caPem` with no CA-aware fetch is refused rather than sent through
 * the system store.
 *
 * Each lease gets its own Secret, `swayantra-lease-<lease id>` (label `swayantra.dev/lease`), in the service
 * account's namespace, created before the TokenRequest; the token is bound to it (`spec.boundObjectRef`, kind Secret,
 * with the Secret's uid). Deleting the Secret invalidates the token for the API server (TokenReview); a client that
 * validates tokens offline through OIDC discovery keeps accepting it until it expires, so confirmation never shortens
 * the residual window. Govern Agents' cluster credential needs `create` on `serviceaccounts/token` and `create` and
 * `delete` on `secrets` in that namespace.
 *
 * Open package (Apache-2.0): no dependencies.
 */
import { credentialHint, ProviderError, type FetchLike, type IssuedCredential } from './types';

/** The API server's floor for `expirationSeconds` (10 minutes). */
export const KUBERNETES_TOKEN_MIN_SECONDS = 600;

export interface KubernetesTokenRequestInput {
  /** The API server's https base URL (e.g. `https://k8s.example:6443`). */
  server: string;
  /** PEM bundle of the cluster CA (a source secret); absent means the system trust store. */
  caPem?: string;
  /** Govern Agents' own cluster credential: a bearer token allowed to `create` `serviceaccounts/token` (a source secret). */
  bearer: string;
  namespace: string;
  serviceAccount: string;
  /** `spec.audiences`; omitted when empty (the API server then uses its own audience). */
  audiences?: string[];
  expirationSeconds: number;
  /** The lease the token is minted for; its bound Secret is named after it. */
  leaseId?: string;
  fetchImpl?: FetchLike;
  /** A fetch whose TLS trusts exactly `caPem` (the tenant layer builds it on 0.9's pinned transport). */
  fetchWithCa?: (caPem: string) => FetchLike;
  now?: Date;
}

// RFC 1123 labels (namespace) and subdomains (service account names), as Kubernetes validates them.
const DNS_LABEL = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
const DNS_SUBDOMAIN = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$/;

export function isKubernetesNamespace(v: unknown): v is string {
  return typeof v === 'string' && v.length <= 63 && DNS_LABEL.test(v);
}
export function isKubernetesServiceAccountName(v: unknown): v is string {
  return typeof v === 'string' && v.length <= 253 && DNS_SUBDOMAIN.test(v);
}

/** The requested lifetime, raised to the API server's floor. */
export function kubernetesExpirationSeconds(requested: number): number {
  const n = Number.isFinite(requested) ? Math.floor(requested) : 0;
  return Math.max(KUBERNETES_TOKEN_MIN_SECONDS, n);
}

/** The TokenRequest URL for one service account. */
export function kubernetesTokenRequestUrl(server: string, namespace: string, serviceAccount: string): string {
  const base = server.replace(/\/+$/, '');
  return `${base}/api/v1/namespaces/${encodeURIComponent(namespace)}/serviceaccounts/${encodeURIComponent(serviceAccount)}/token`;
}

/** The label every per-lease Secret carries (its value is the lease id). */
export const KUBERNETES_LEASE_LABEL = 'swayantra.dev/lease';

/** The per-lease Secret's name: `swayantra-lease-<lease id>`. */
export function kubernetesLeaseSecretName(leaseId: string): string {
  return `swayantra-lease-${leaseId}`;
}

/** The Secrets collection, and one Secret, of a namespace. */
export function kubernetesSecretsUrl(server: string, namespace: string, name?: string): string {
  const base = `${server.replace(/\/+$/, '')}/api/v1/namespaces/${encodeURIComponent(namespace)}/secrets`;
  return name === undefined ? base : `${base}/${encodeURIComponent(name)}`;
}

// A lease id becomes a Secret name and a label value: at most 63 characters, alphanumeric at both ends.
const LEASE_ID = /^[a-z0-9]([-a-z0-9]{0,45}[a-z0-9])?$/;

function transportFor(input: { caPem?: string; fetchImpl?: FetchLike; fetchWithCa?: (caPem: string) => FetchLike }): FetchLike {
  if (input.caPem) {
    // Never fall back to the system store when the source pinned its cluster CA.
    if (!input.fetchWithCa) throw new ProviderError('kubernetes-token', null, 'Kubernetes source pins a CA but no CA-aware transport is configured');
    return input.fetchWithCa(input.caPem);
  }
  return input.fetchImpl ?? fetch;
}

const jsonHeaders = (bearer: string) => ({ authorization: 'Bearer ' + bearer, accept: 'application/json', 'content-type': 'application/json' });

/** Delete one per-lease Secret; the uid precondition keeps a re-created Secret of the same name. */
async function deleteLeaseSecret(doFetch: FetchLike, input: { server: string; bearer: string; namespace: string; name: string; uid: string | null }): Promise<Response> {
  const body = input.uid ? JSON.stringify({ apiVersion: 'v1', kind: 'DeleteOptions', preconditions: { uid: input.uid } }) : undefined;
  return doFetch(kubernetesSecretsUrl(input.server, input.namespace, input.name), { method: 'DELETE', headers: jsonHeaders(input.bearer), ...(body ? { body } : {}) });
}

export async function kubernetesTokenRequest(input: KubernetesTokenRequestInput): Promise<IssuedCredential> {
  if (!/^https:\/\//i.test(input.server)) throw new ProviderError('kubernetes-token', null, 'Kubernetes server must be an https URL');
  if (!isKubernetesNamespace(input.namespace)) throw new ProviderError('kubernetes-token', null, 'Kubernetes namespace is not a valid name');
  if (!isKubernetesServiceAccountName(input.serviceAccount)) throw new ProviderError('kubernetes-token', null, 'Kubernetes service account is not a valid name');
  if (input.leaseId !== undefined && !LEASE_ID.test(input.leaseId)) throw new ProviderError('kubernetes-token', null, 'Kubernetes lease id is not a valid name');
  const doFetch = transportFor(input);
  const expirationSeconds = kubernetesExpirationSeconds(input.expirationSeconds);
  const audiences = (input.audiences ?? []).filter((a) => typeof a === 'string' && a.length > 0);
  const spec: Record<string, unknown> = { expirationSeconds };
  if (audiences.length) spec.audiences = audiences;
  // The per-lease Secret first; the token is bound to it, so deleting it revokes this lease's token only.
  let bound: { name: string; uid: string } | null = null;
  if (input.leaseId !== undefined) {
    const name = kubernetesLeaseSecretName(input.leaseId);
    const created = await doFetch(kubernetesSecretsUrl(input.server, input.namespace), {
      method: 'POST',
      headers: jsonHeaders(input.bearer),
      body: JSON.stringify({ apiVersion: 'v1', kind: 'Secret', metadata: { name, labels: { [KUBERNETES_LEASE_LABEL]: input.leaseId } }, type: 'Opaque' }),
    });
    const meta = ((await created.json().catch(() => ({}))) as { metadata?: { uid?: unknown } }).metadata;
    const uid = typeof meta?.uid === 'string' && meta.uid ? meta.uid : '';
    if (!created.ok || !uid) throw new ProviderError('kubernetes-token', created.status, `Kubernetes Secret create failed (HTTP ${created.status})${created.ok ? ': no uid in the response' : ''}`);
    bound = { name, uid };
    spec.boundObjectRef = { kind: 'Secret', apiVersion: 'v1', name, uid };
  }
  let res: Response;
  let json: { status?: { token?: unknown; expirationTimestamp?: unknown } };
  try {
    res = await doFetch(kubernetesTokenRequestUrl(input.server, input.namespace, input.serviceAccount), {
      method: 'POST',
      headers: jsonHeaders(input.bearer),
      body: JSON.stringify({ apiVersion: 'authentication.k8s.io/v1', kind: 'TokenRequest', spec }),
    });
    json = (await res.json().catch(() => ({}))) as typeof json;
  } catch (err) {
    if (bound) await deleteLeaseSecret(doFetch, { ...input, ...bound }).catch(() => undefined);
    throw err;
  }
  const token = typeof json.status?.token === 'string' ? json.status.token : '';
  // The status only, never the API server's message.
  if (!res.ok || !token) {
    // No token was issued: the Secret is removed best effort (a leftover one binds nothing).
    if (bound) await deleteLeaseSecret(doFetch, { ...input, ...bound }).catch(() => undefined);
    throw new ProviderError('kubernetes-token', res.status, `Kubernetes TokenRequest failed (HTTP ${res.status})${res.ok ? ': no token in the response' : ''}`);
  }
  const stated = typeof json.status?.expirationTimestamp === 'string' ? Date.parse(json.status.expirationTimestamp) : NaN;
  return {
    provider: 'kubernetes-token',
    secret: token,
    expiresAt: Number.isFinite(stated) ? new Date(stated) : null,
    hint: credentialHint(token),
    scope: { namespace: input.namespace, serviceAccount: input.serviceAccount, audiences, requestedExpirationSeconds: expirationSeconds, ...(bound ? { boundSecret: bound.name } : {}) },
    cleanup: bound ? { server: input.server, namespace: input.namespace, secretName: bound.name, secretUid: bound.uid } : null,
    inject: { header: 'authorization', value: 'Bearer ' + token },
  };
}

/**
 * Revoke one lease's token by deleting its bound Secret. Confirmed when the API server accepted the delete
 * (200 or 202) or the Secret is already gone (404); a 409 means the precondition failed, so the Secret with our uid is
 * gone too. Any other answer is failed, and the residual window stays the token's lifetime.
 */
export async function revokeKubernetesLeaseToken(input: { server: string; caPem?: string; bearer: string; namespace: string; secretName: string; secretUid: string | null; fetchImpl?: FetchLike; fetchWithCa?: (caPem: string) => FetchLike }): Promise<{ confirmed: boolean; status: number }> {
  if (!/^https:\/\//i.test(input.server)) throw new ProviderError('kubernetes-token', null, 'Kubernetes server must be an https URL');
  if (!isKubernetesNamespace(input.namespace) || !input.secretName.startsWith('swayantra-lease-')) throw new ProviderError('kubernetes-token', null, 'not a per-lease Secret');
  const res = await deleteLeaseSecret(transportFor(input), { server: input.server, bearer: input.bearer, namespace: input.namespace, name: input.secretName, uid: input.secretUid });
  await res.body?.cancel().catch(() => undefined);
  return { confirmed: res.status === 200 || res.status === 202 || res.status === 404 || res.status === 409, status: res.status };
}

/**
 * The identity a proxied request impersonates, the source's service account as the API server
 * names it (Kubernetes "Authenticating": service-account username `system:serviceaccount:<ns>:<name>`, groups
 * `system:serviceaccounts` and `system:serviceaccounts:<ns>`; every authenticated request also carries
 * `system:authenticated`). The cluster's RBAC for that service account still decides; Govern Agents' own credential
 * needs only `impersonate` on that user and those groups.
 */
export function kubernetesServiceAccountIdentity(namespace: string, serviceAccount: string): { user: string; groups: string[] } {
  if (!isKubernetesNamespace(namespace) || !isKubernetesServiceAccountName(serviceAccount)) throw new ProviderError('kubernetes-token', null, 'Kubernetes service account is not a valid name');
  return { user: `system:serviceaccount:${namespace}:${serviceAccount}`, groups: ['system:serviceaccounts', `system:serviceaccounts:${namespace}`, 'system:authenticated'] };
}
