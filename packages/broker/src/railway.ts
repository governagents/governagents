/**
 * Railway project tokens per lease ("the Railway CLI (returned per lease, with a
 * sweeper)").
 *
 * Built from Railway's public API documentation (docs.railway.com/integrations/api): the GraphQL endpoint
 * `https://backboard.railway.com/graphql/v2`; account and workspace tokens in `Authorization: Bearer`; a project
 * token, scoped to one environment of one project, in the `Project-Access-Token` header; and the documented query
 * `projectToken { projectId environmentId }`. The mutations are as named in Railway's public schema (the
 * `src/gql/schema.json` the official Railway CLI vendors, github.com/railwayapp/cli, commit 4a13c46):
 *   - `projectTokenCreate(input: ProjectTokenCreateInput!): String!` with `{ projectId, environmentId, name }`,
 *     answering the token itself;
 *   - `projectTokenDelete(id: String!): Boolean!`;
 *   - `projectTokens(projectId: String!, first: Int)`: edges of `ProjectToken { id name projectId environmentId }`.
 *
 * The create answers the token, not its id, so the id is read back with the token (`projectToken { id ... }`), which
 * also confirms the project and environment it is scoped to. Should that read fail, the token is deleted by name and
 * the mint fails: a token Govern Agents could not delete is never handed out. A project token states no expiry: its
 * residual is "until the project token is deleted; no provider expiry".
 *
 * A GraphQL error arrives with HTTP 200 and an `errors` list; only a fixed reason is kept, never Railway's message.
 *
 * Open package (Apache-2.0): no dependencies.
 */
import { credentialHint, ProviderError, type FetchLike, type IssuedCredential } from './types';

export const RAILWAY_GRAPHQL_ENDPOINT = 'https://backboard.railway.com/graphql/v2';
/** The header a Railway project token is sent in (not `Authorization`). */
export const RAILWAY_PROJECT_TOKEN_HEADER = 'Project-Access-Token';
export const RAILWAY_API_HOST = 'backboard.railway.com';

const CREATE = 'mutation SwayantraProjectTokenCreate($input: ProjectTokenCreateInput!) { projectTokenCreate(input: $input) }';
const WHOAMI = 'query SwayantraProjectToken { projectToken { id projectId environmentId } }';
const DELETE = 'mutation SwayantraProjectTokenDelete($id: String!) { projectTokenDelete(id: $id) }';
const LIST = 'query SwayantraProjectTokens($projectId: String!, $first: Int) { projectTokens(projectId: $projectId, first: $first) { edges { node { id name projectId environmentId } } } }';

/** Railway ids (project, environment, token): the public API shows UUIDs; this only refuses what cannot be an id. Checked before anything is sent. */
export function isRailwayId(v: unknown): v is string {
  return typeof v === 'string' && /^[A-Za-z0-9-]{1,64}$/.test(v);
}

/** The project token's name for a lease: lets the sweeper and the fallback delete find it. */
export function railwayTokenName(leaseId: string | undefined, now: Date = new Date()): string {
  const id = leaseId && /^[A-Za-z0-9-]{1,64}$/.test(leaseId) ? leaseId : `t${now.getTime()}`;
  return `swayantra-lease-${id}`;
}

interface GraphqlAuth {
  /** An account or workspace token (`Authorization: Bearer`). */
  apiToken?: string;
  /** A project token (`Project-Access-Token`). */
  projectToken?: string;
}

async function graphql<T>(doFetch: FetchLike, endpoint: string, auth: GraphqlAuth, query: string, variables: Record<string, unknown>, what: string): Promise<T> {
  const headers: Record<string, string> = { accept: 'application/json', 'content-type': 'application/json' };
  if (auth.apiToken) headers.authorization = 'Bearer ' + auth.apiToken;
  if (auth.projectToken) headers[RAILWAY_PROJECT_TOKEN_HEADER.toLowerCase()] = auth.projectToken;
  const res = await doFetch(endpoint, { method: 'POST', headers, body: JSON.stringify({ query, variables }) });
  if (!res.ok) throw new ProviderError('railway-project-token', res.status, `Railway ${what} failed (HTTP ${res.status})`);
  const json = (await res.json().catch(() => null)) as { data?: T | null; errors?: unknown } | null;
  if (!json || (Array.isArray(json.errors) && json.errors.length > 0) || !json.data) throw new ProviderError('railway-project-token', null, `Railway ${what} failed: the API returned errors`);
  return json.data;
}

export interface RailwayProjectTokenInput {
  /** The tenant's Railway account or workspace token, allowed to create project tokens for the project. */
  apiToken: string;
  projectId: string;
  environmentId: string;
  /** The lease the token is minted for; names the token. */
  leaseId?: string;
  fetchImpl?: FetchLike;
  /** Tests only; the provider dispatch always uses `RAILWAY_GRAPHQL_ENDPOINT`. */
  endpoint?: string;
  now?: Date;
}

/** Create a project token for one environment of one project, read back its id, and hand it out once. */
export async function railwayProjectToken(input: RailwayProjectTokenInput): Promise<IssuedCredential> {
  if (!input.apiToken) throw new ProviderError('railway-project-token', null, 'Railway source needs its API token');
  if (!isRailwayId(input.projectId) || !isRailwayId(input.environmentId)) throw new ProviderError('railway-project-token', null, 'Railway project and environment ids are required');
  const doFetch = input.fetchImpl ?? fetch;
  const endpoint = input.endpoint ?? RAILWAY_GRAPHQL_ENDPOINT;
  const name = railwayTokenName(input.leaseId, input.now);
  const created = await graphql<{ projectTokenCreate?: unknown }>(doFetch, endpoint, { apiToken: input.apiToken }, CREATE, { input: { projectId: input.projectId, environmentId: input.environmentId, name } }, 'project token create');
  const token = typeof created.projectTokenCreate === 'string' ? created.projectTokenCreate : '';
  if (!token) throw new ProviderError('railway-project-token', null, 'Railway project token create failed: no token in the response');
  type Who = { id?: unknown; projectId?: unknown; environmentId?: unknown };
  let who: Who | null;
  try {
    who = (await graphql<{ projectToken?: Who | null }>(doFetch, endpoint, { projectToken: token }, WHOAMI, {}, 'project token lookup')).projectToken ?? null;
  } catch {
    who = null;
  }
  const tokenId = who !== null && isRailwayId(who.id) ? who.id : null;
  if (!tokenId) {
    await deleteRailwayProjectTokenByName({ apiToken: input.apiToken, projectId: input.projectId, name, fetchImpl: doFetch, endpoint }).catch(() => undefined);
    throw new ProviderError('railway-project-token', null, 'Railway project token lookup failed: the token was deleted');
  }
  if (who!.projectId !== input.projectId || who!.environmentId !== input.environmentId) {
    // Scoped elsewhere than asked: never hand it out.
    await deleteRailwayProjectToken({ apiToken: input.apiToken, tokenId, fetchImpl: doFetch, endpoint }).catch(() => undefined);
    throw new ProviderError('railway-project-token', null, 'Railway project token is not scoped to the source project and environment: the token was deleted');
  }
  return {
    provider: 'railway-project-token',
    secret: token,
    // A project token states no expiry: it works until it is deleted.
    expiresAt: null,
    hint: credentialHint(token),
    scope: { projectId: input.projectId, environmentId: input.environmentId },
    cleanup: { tokenId, name, projectId: input.projectId, environmentId: input.environmentId },
    inject: { header: RAILWAY_PROJECT_TOKEN_HEADER.toLowerCase(), value: token },
  };
}

export interface RailwayDeleteResult {
  confirmed: boolean;
  /** The HTTP status of the delete. */
  status: number;
}

/** `projectTokenDelete(id)`: confirmed when Railway answers `true`. */
export async function deleteRailwayProjectToken(input: { apiToken: string; tokenId: string; fetchImpl?: FetchLike; endpoint?: string }): Promise<RailwayDeleteResult> {
  if (!input.apiToken) throw new ProviderError('railway-project-token', null, 'Railway source needs its API token');
  if (!isRailwayId(input.tokenId)) throw new ProviderError('railway-project-token', null, 'Railway project token id is not valid');
  const data = await graphql<{ projectTokenDelete?: unknown }>(input.fetchImpl ?? fetch, input.endpoint ?? RAILWAY_GRAPHQL_ENDPOINT, { apiToken: input.apiToken }, DELETE, { id: input.tokenId }, 'project token delete');
  return { confirmed: data.projectTokenDelete === true, status: 200 };
}

/**
 * Delete the project token named `name` in the project (the mint's fallback, and the sweeper's way to find a token
 * whose id was never recorded). Confirmed when no token of that name is left after the delete; `deleted` counts them.
 */
export async function deleteRailwayProjectTokenByName(input: { apiToken: string; projectId: string; name: string; fetchImpl?: FetchLike; endpoint?: string }): Promise<RailwayDeleteResult & { deleted: number }> {
  const doFetch = input.fetchImpl ?? fetch;
  const endpoint = input.endpoint ?? RAILWAY_GRAPHQL_ENDPOINT;
  const data = await graphql<{ projectTokens?: { edges?: Array<{ node?: { id?: unknown; name?: unknown } }> } }>(doFetch, endpoint, { apiToken: input.apiToken }, LIST, { projectId: input.projectId, first: 100 }, 'project token list');
  const ids = (data.projectTokens?.edges ?? []).map((e) => e.node).filter((n): n is { id: string; name: string } => typeof n?.id === 'string' && n.name === input.name).map((n) => n.id);
  let deleted = 0;
  for (const id of ids) if ((await deleteRailwayProjectToken({ apiToken: input.apiToken, tokenId: id, fetchImpl: doFetch, endpoint })).confirmed) deleted += 1;
  return { confirmed: deleted === ids.length, status: 200, deleted };
}
