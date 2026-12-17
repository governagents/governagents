/** OAuth 2.0: token exchange (RFC 8693) for acting-as, client credentials for service identities. */
import { credentialHint, ProviderError, type FetchLike, type IssuedCredential } from './types';

export interface OAuthTokenInput {
  tokenEndpoint: string;
  clientId: string;
  clientSecret?: string;
  grant: 'token-exchange' | 'client-credentials';
  /** token-exchange: the token being exchanged (an agent's identity token, a user token) and its type. */
  subjectToken?: string;
  subjectTokenType?: string;
  actorToken?: string;
  actorTokenType?: string;
  requestedTokenType?: string;
  scope?: string;
  audience?: string;
  resource?: string;
  fetchImpl?: FetchLike;
  now?: Date;
}

export async function oauthToken(input: OAuthTokenInput): Promise<IssuedCredential> {
  const form = new URLSearchParams();
  if (input.grant === 'token-exchange') {
    form.set('grant_type', 'urn:ietf:params:oauth:grant-type:token-exchange');
    if (!input.subjectToken) throw new Error('token exchange needs a subject token');
    form.set('subject_token', input.subjectToken);
    form.set('subject_token_type', input.subjectTokenType ?? 'urn:ietf:params:oauth:token-type:jwt');
    if (input.actorToken) { form.set('actor_token', input.actorToken); form.set('actor_token_type', input.actorTokenType ?? 'urn:ietf:params:oauth:token-type:jwt'); }
    form.set('requested_token_type', input.requestedTokenType ?? 'urn:ietf:params:oauth:token-type:access_token');
  } else {
    form.set('grant_type', 'client_credentials');
  }
  if (input.scope) form.set('scope', input.scope);
  if (input.audience) form.set('audience', input.audience);
  if (input.resource) form.set('resource', input.resource);
  const headers: Record<string, string> = { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' };
  if (input.clientSecret) headers.authorization = `Basic ${Buffer.from(`${input.clientId}:${input.clientSecret}`, 'utf8').toString('base64')}`;
  else form.set('client_id', input.clientId);
  const res = await (input.fetchImpl ?? fetch)(input.tokenEndpoint, { method: 'POST', headers, body: form.toString() });
  const json = (await res.json().catch(() => ({}))) as { access_token?: string; token_type?: string; expires_in?: number; scope?: string; issued_token_type?: string };
  // The status only, never the endpoint's `error` or `error_description`.
  if (!res.ok || !json.access_token) throw new ProviderError('oauth-exchange', res.status, `OAuth token request failed (HTTP ${res.status})${res.ok ? ': no access_token in the response' : ''}`);
  // RFC 6749 makes `expires_in` only recommended: without a positive one the token's lifetime is unknown, and the
  // ledger records none (null) rather than an invented one.
  const lifetimeSeconds = typeof json.expires_in === 'number' && Number.isFinite(json.expires_in) && json.expires_in > 0 ? json.expires_in : null;
  const now = input.now ?? new Date();
  return {
    provider: 'oauth-exchange',
    secret: json.access_token,
    expiresAt: lifetimeSeconds === null ? null : new Date(now.getTime() + lifetimeSeconds * 1000),
    hint: credentialHint(json.access_token),
    scope: { grant: input.grant, scope: json.scope ?? input.scope ?? null, audience: input.audience ?? null, resource: input.resource ?? null, issuedTokenType: json.issued_token_type ?? null },
    cleanup: null,
    inject: { header: 'authorization', value: `${json.token_type && /^bearer$/i.test(json.token_type) ? 'Bearer' : json.token_type ?? 'Bearer'} ${json.access_token}` },
  };
}
