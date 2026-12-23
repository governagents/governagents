/** GitHub App installation tokens, narrowed to the permissions and repositories the action needs. */
import * as crypto from 'node:crypto';
import { credentialHint, ProviderError, type FetchLike, type IssuedCredential } from './types';

const b64url = (b: Buffer | string) => Buffer.from(b).toString('base64url');

/**
 * GitHub's REST API refuses a request without a User-Agent (403). The broker's provider calls go through the pinned
 * transport (node https), which sends none, so every installation-token mint was refused. Every GitHub request here names this one.
 */
export const GITHUB_USER_AGENT = 'GovernAgents-Broker';

/** RS256 JWT for the App (GitHub allows at most 10 minutes). */
export function githubAppJwt(appId: string, privateKeyPem: string, now: Date = new Date()): string {
  const iat = Math.floor(now.getTime() / 1000) - 30;
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const payload = b64url(JSON.stringify({ iat, exp: iat + 9 * 60, iss: appId }));
  const sig = crypto.sign('RSA-SHA256', Buffer.from(`${header}.${payload}`, 'utf8'), privateKeyPem);
  return `${header}.${payload}.${b64url(sig)}`;
}

export interface GithubInstallationTokenInput {
  appId: string;
  privateKeyPem: string;
  installationId: string;
  /** e.g. { contents: 'read', pull_requests: 'write' } — a subset of the App's permissions. */
  permissions?: Record<string, 'read' | 'write' | 'admin'>;
  /** Repository names (GitHub's `repositories`); bring-your-own App sources only. Ignored when `repositoryIds` is set. */
  repositories?: string[];
  /**
   * Repository ids (GitHub's `repository_ids`). Operator-App sources always send these, never names,
   * so a name that changed hands cannot widen the token.
   */
  repositoryIds?: number[];
  fetchImpl?: FetchLike;
  apiBase?: string;
  now?: Date;
}

export async function githubInstallationToken(input: GithubInstallationTokenInput): Promise<IssuedCredential> {
  const jwt = githubAppJwt(input.appId, input.privateKeyPem, input.now);
  const base = (input.apiBase ?? 'https://api.github.com').replace(/\/+$/, '');
  const body: Record<string, unknown> = {};
  if (input.permissions && Object.keys(input.permissions).length) body.permissions = input.permissions;
  if (input.repositoryIds?.length) body.repository_ids = input.repositoryIds;
  else if (input.repositories?.length) body.repositories = input.repositories;
  const res = await (input.fetchImpl ?? fetch)(`${base}/app/installations/${encodeURIComponent(input.installationId)}/access_tokens`, { method: 'POST', headers: { authorization: `Bearer ${jwt}`, accept: 'application/vnd.github+json', 'content-type': 'application/json', 'x-github-api-version': '2022-11-28', 'user-agent': GITHUB_USER_AGENT }, body: JSON.stringify(body) });
  const json = (await res.json().catch(() => ({}))) as {
    token?: string;
    expires_at?: string;
    permissions?: Record<string, string>;
    repositories?: Array<{ id?: unknown; name?: unknown }>;
  };
  // The status only, never GitHub's message.
  if (!res.ok || !json.token) throw new ProviderError('github-app', res.status, `GitHub installation token failed (HTTP ${res.status})${res.ok ? ': no token in the response' : ''}`);
  const providerRepositories = Array.isArray(json.repositories) ? json.repositories : null;
  const reportedRepositories = providerRepositories
    ? providerRepositories.map((repository) => repository && typeof repository === 'object' ? repository.id : undefined)
    : null;
  const repositoryIds = input.repositoryIds?.length ? reportedRepositories ?? input.repositoryIds : undefined;
  const repositoriesReported = providerRepositories !== null;
  const repositories = input.repositoryIds?.length
    ? []
    : providerRepositories
      ? providerRepositories.map((repository) => repository && typeof repository === 'object' ? repository.name : undefined)
      : input.repositories ?? [];
  return {
    provider: 'github-app',
    secret: json.token,
    // GitHub states `expires_at` on every installation token (about an hour). Without it the lifetime is unknown and
    // the ledger records none (an expiry Govern Agents does not know is never invented).
    expiresAt: json.expires_at && Number.isFinite(Date.parse(json.expires_at)) ? new Date(json.expires_at) : null,
    hint: credentialHint(json.token),
    scope: { permissions: json.permissions ?? {}, repositories, repositoriesReported, ...(input.repositoryIds?.length ? { repositoryIds, repositoryIdsReported: repositoriesReported } : {}) },
    // The revocation needs the token itself (7.1.3 keeps it encrypted on the grant) and the API it came from.
    cleanup: { revoke: 'github-installation-token', ...(input.apiBase ? { apiBase: base } : {}) },
    inject: { header: 'authorization', value: `Bearer ${json.token}` },
  };
}

/**
 * `DELETE /installation/token`, authenticated with the token itself (GitHub REST API, "Revoke an installation access
 * token"). GitHub answers 204 No Content when it accepts the revocation; that is the only answer reported as
 * confirmed. GitHub does not document how quickly a revoked token stops working everywhere (propagation: not
 * documented), so a confirmed revocation does not end the residual window before the token's expiry.
 */
export async function revokeGithubInstallationToken(token: string, opts: { fetchImpl?: FetchLike; apiBase?: string } = {}): Promise<{ confirmed: boolean; status: number }> {
  const base = (opts.apiBase ?? 'https://api.github.com').replace(/\/+$/, '');
  const res = await (opts.fetchImpl ?? fetch)(`${base}/installation/token`, { method: 'DELETE', headers: { authorization: `Bearer ${token}`, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28', 'user-agent': GITHUB_USER_AGENT } });
  return { confirmed: res.status === 204, status: res.status };
}



const API = 'https://api.github.com';
const GITHUB_HEADERS = { accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28', 'user-agent': GITHUB_USER_AGENT } as const;
/** GitHub's page size ceiling on the list endpoints used here (`per_page`, max 100). */
const PER_PAGE = 100;
/** At most this many pages (10,000 entries); a list longer than that is refused rather than read partially. */
const MAX_PAGES = 100;

export interface InstallationRepository {
  id: number;
  name: string;
  fullName: string;
  ownerLogin: string;
  /**
   * GitHub's `visibility` (`public`, `private`, `internal`), else its `private` flag, else `unknown`. Certificate
   * publication treats every repository that is not `private` as public.
   */
  visibility: RepositoryVisibility;
}

export type RepositoryVisibility = 'public' | 'private' | 'internal' | 'unknown';

/** A repository's visibility from GitHub's repository object (pure). */
export function repositoryVisibility(r: { visibility?: unknown; private?: unknown }): RepositoryVisibility {
  if (r.visibility === 'public' || r.visibility === 'private' || r.visibility === 'internal') return r.visibility;
  if (r.visibility === undefined && r.private === true) return 'private';
  if (r.visibility === undefined && r.private === false) return 'public';
  return 'unknown';
}

/**
 * The repositories an installation can access (`GET /installation/repositories`, paginated, `per_page` at most 100),
 * read with a short installation token narrowed to `metadata: read` that is revoked (`DELETE /installation/token`)
 * as soon as the list is read. Used to turn the repository an action names into the `repository_ids` a mint sends.
 */
export async function listInstallationRepositories(input: { appId: string; privateKeyPem: string; installationId: string; fetchImpl?: FetchLike; apiBase?: string; now?: Date }): Promise<InstallationRepository[]> {
  const base = (input.apiBase ?? API).replace(/\/+$/, '');
  const fetchImpl = input.fetchImpl ?? fetch;
  const lister = await githubInstallationToken({ appId: input.appId, privateKeyPem: input.privateKeyPem, installationId: input.installationId, permissions: { metadata: 'read' }, fetchImpl, apiBase: input.apiBase, now: input.now });
  try {
    const out: InstallationRepository[] = [];
    for (let page = 1; page <= MAX_PAGES; page++) {
      const res = await fetchImpl(`${base}/installation/repositories?per_page=${PER_PAGE}&page=${page}`, { method: 'GET', headers: { authorization: `Bearer ${lister.secret}`, ...GITHUB_HEADERS } });
      const json = (await res.json().catch(() => null)) as { total_count?: number; repositories?: Array<{ id?: unknown; name?: unknown; full_name?: unknown; owner?: { login?: unknown }; private?: unknown; visibility?: unknown }> } | null;
      if (!res.ok || !json || !Array.isArray(json.repositories)) throw new ProviderError('github-app', res.status, `GitHub installation repositories failed (HTTP ${res.status})`);
      for (const r of json.repositories) {
        if (typeof r.id !== 'number' || typeof r.name !== 'string') continue;
        out.push({ id: r.id, name: r.name, fullName: typeof r.full_name === 'string' ? r.full_name : r.name, ownerLogin: typeof r.owner?.login === 'string' ? r.owner.login : '', visibility: repositoryVisibility(r) });
      }
      if (json.repositories.length < PER_PAGE || (typeof json.total_count === 'number' && out.length >= json.total_count)) return out;
    }
    throw new ProviderError('github-app', null, 'GitHub installation repositories: more than 10,000 repositories');
  } finally {
    await revokeGithubInstallationToken(lister.secret, { fetchImpl, apiBase: input.apiBase }).catch(() => undefined);
  }
}

/**
 * The web application flow's code exchange (GitHub docs, "Generating a user access token for a GitHub App"):
 * `POST https://github.com/login/oauth/access_token` with `client_id`, `client_secret` and `code` as query
 * parameters, `Accept: application/json`. GitHub answers 200 with an `error` field when the code is bad, so a
 * missing `access_token` is the failure; only the status is reported.
 */
export async function exchangeGithubUserCode(input: { clientId: string; clientSecret: string; code: string; fetchImpl?: FetchLike; oauthBase?: string }): Promise<string> {
  const base = (input.oauthBase ?? 'https://github.com').replace(/\/+$/, '');
  const q = new URLSearchParams({ client_id: input.clientId, client_secret: input.clientSecret, code: input.code });
  const res = await (input.fetchImpl ?? fetch)(`${base}/login/oauth/access_token?${q.toString()}`, { method: 'POST', headers: { accept: 'application/json', 'user-agent': GITHUB_USER_AGENT } });
  const json = (await res.json().catch(() => ({}))) as { access_token?: unknown };
  if (!res.ok || typeof json.access_token !== 'string' || !json.access_token) throw new ProviderError('github-app', res.status, `GitHub user token exchange failed (HTTP ${res.status})`);
  return json.access_token;
}

export interface GithubUser {
  id: number;
  login: string;
}

export interface GithubUserInstallation {
  id: number;
  appId: number | null;
  account: { id: number; login: string; type: string };
  repositorySelection: 'all' | 'selected' | null;
}

async function userGet(token: string, path: string, opts: { fetchImpl?: FetchLike; apiBase?: string }): Promise<Response> {
  const base = (opts.apiBase ?? API).replace(/\/+$/, '');
  return (opts.fetchImpl ?? fetch)(`${base}${path}`, { method: 'GET', headers: { authorization: `Bearer ${token}`, ...GITHUB_HEADERS } });
}

/** `GET /user` with the user access token: who installed. */
export async function githubAuthenticatedUser(token: string, opts: { fetchImpl?: FetchLike; apiBase?: string } = {}): Promise<GithubUser> {
  const res = await userGet(token, '/user', opts);
  const json = (await res.json().catch(() => ({}))) as { id?: unknown; login?: unknown };
  if (!res.ok || typeof json.id !== 'number' || typeof json.login !== 'string') throw new ProviderError('github-app', res.status, `GitHub user lookup failed (HTTP ${res.status})`);
  return { id: json.id, login: json.login };
}

/**
 * The installation as the installing user sees it (`GET /user/installations`, "installations of your GitHub App that
 * the authenticated user has explicit permission to access"), or null when the user cannot access it. The setup
 * redirect's `installation_id` can be spoofed (GitHub docs, "About the setup URL"), so it is trusted only once it is in
 * this list.
 */
export async function githubUserInstallation(token: string, installationId: number, opts: { fetchImpl?: FetchLike; apiBase?: string } = {}): Promise<GithubUserInstallation | null> {
  for (let page = 1; page <= MAX_PAGES; page++) {
    const res = await userGet(token, `/user/installations?per_page=${PER_PAGE}&page=${page}`, opts);
    const json = (await res.json().catch(() => null)) as { installations?: Array<{ id?: unknown; app_id?: unknown; account?: { id?: unknown; login?: unknown; type?: unknown } | null; repository_selection?: unknown }> } | null;
    if (!res.ok || !json || !Array.isArray(json.installations)) throw new ProviderError('github-app', res.status, `GitHub user installations failed (HTTP ${res.status})`);
    for (const i of json.installations) {
      if (i.id !== installationId) continue;
      const a = i.account;
      if (!a || typeof a.id !== 'number' || typeof a.login !== 'string' || typeof a.type !== 'string') return null;
      return { id: installationId, appId: typeof i.app_id === 'number' ? i.app_id : null, account: { id: a.id, login: a.login, type: a.type }, repositorySelection: i.repository_selection === 'all' || i.repository_selection === 'selected' ? i.repository_selection : null };
    }
    if (json.installations.length < PER_PAGE) return null;
  }
  return null;
}

/**
 * Whether the user administers the installation's account: for an organization, `GET /user/memberships/orgs/{org}`
 * answers `state: active` and `role: admin` (GitHub REST API, "Get an organization membership for the authenticated
 * user"; 404 when the user is not affiliated); for a personal account, the user is the account.
 */
export async function githubUserIsAccountAdmin(token: string, user: GithubUser, account: GithubUserInstallation['account'], opts: { fetchImpl?: FetchLike; apiBase?: string } = {}): Promise<boolean> {
  if (account.type === 'User') return user.id === account.id;
  if (account.type !== 'Organization') return false;
  const res = await userGet(token, `/user/memberships/orgs/${encodeURIComponent(account.login)}`, opts);
  if (res.status === 404 || res.status === 403) return false;
  const json = (await res.json().catch(() => ({}))) as { state?: unknown; role?: unknown; organization?: { id?: unknown } };
  if (!res.ok) throw new ProviderError('github-app', res.status, `GitHub membership lookup failed (HTTP ${res.status})`);
  return json.state === 'active' && json.role === 'admin' && (json.organization?.id === undefined || json.organization.id === account.id);
}

/**
 * `DELETE /applications/{client_id}/token` (GitHub REST "Delete an app token"): basic auth with the App's client id
 * and secret, the user access token in the body; 204 when deleted. The setup callback drops the user token once it
 * has confirmed who installed.
 */
export async function deleteGithubUserToken(input: { clientId: string; clientSecret: string; token: string; fetchImpl?: FetchLike; apiBase?: string }): Promise<boolean> {
  const base = (input.apiBase ?? API).replace(/\/+$/, '');
  const basic = Buffer.from(`${input.clientId}:${input.clientSecret}`, 'utf8').toString('base64');
  const res = await (input.fetchImpl ?? fetch)(`${base}/applications/${encodeURIComponent(input.clientId)}/token`, {
    method: 'DELETE',
    headers: { authorization: `Basic ${basic}`, 'content-type': 'application/json', ...GITHUB_HEADERS },
    body: JSON.stringify({ access_token: input.token }),
  });
  return res.status === 204;
}

// ---- "Outcome unknown": did an action that cannot be taken back take effect? ----

/** What is looked up: a pull request's merge, a release, or a workflow that was started by hand. */
export type GithubOutcomeTarget = { kind: 'pull'; number: number } | { kind: 'release'; tag: string } | { kind: 'workflow'; workflow: string };
/** `settled: null` when GitHub cannot tell. */
export interface GithubOutcomeState { settled: 'happened' | 'did-not-happen' | null; detail: string }

const OUTCOME_CLOCK_SLACK_MS = 2 * 60_000;
const OUTCOME_WORKFLOW_WINDOW_MS = 10 * 60_000;

/**
 * Whether a merge, a release or a workflow start that began at `startedAt` took effect, read with a short installation
 * token narrowed to the one repository and the one permission the look needs (`pull_requests`, `contents` or
 * `actions`, read only), revoked as soon as the state is read. An App without that permission is a failure, so the
 * run stays unknown. Only the status code is reported on failure, never GitHub's message.
 */
export async function githubOutcomeState(input: { appId: string; privateKeyPem: string; installationId: string; owner: string; repo: string; target: GithubOutcomeTarget; startedAt: Date; fetchImpl?: FetchLike; apiBase?: string; now?: Date }): Promise<GithubOutcomeState> {
  const { target, startedAt } = input;
  const base = (input.apiBase ?? API).replace(/\/+$/, '');
  const fetchImpl = input.fetchImpl ?? fetch;
  const permissions: Record<string, 'read'> = { metadata: 'read', ...(target.kind === 'pull' ? { pull_requests: 'read' as const } : target.kind === 'release' ? { contents: 'read' as const } : { actions: 'read' as const }) };
  const reader = await githubInstallationToken({ appId: input.appId, privateKeyPem: input.privateKeyPem, installationId: input.installationId, permissions, repositories: [input.repo], fetchImpl, apiBase: input.apiBase, now: input.now });
  const from = new Date(startedAt.getTime() - OUTCOME_CLOCK_SLACK_MS);
  const to = new Date(startedAt.getTime() + OUTCOME_WORKFLOW_WINDOW_MS);
  try {
    const path = target.kind === 'pull' ? `pulls/${target.number}`
      : target.kind === 'release' ? `releases/tags/${target.tag.split('/').map(encodeURIComponent).join('/')}`
        : `actions/workflows/${encodeURIComponent(target.workflow)}/runs?event=workflow_dispatch&per_page=1&created=${encodeURIComponent(`${from.toISOString()}..${to.toISOString()}`)}`;
    const res = await fetchImpl(`${base}/repos/${encodeURIComponent(input.owner)}/${encodeURIComponent(input.repo)}/${path}`, { method: 'GET', headers: { authorization: `Bearer ${reader.secret}`, ...GITHUB_HEADERS } });
    const json = (await res.json().catch(() => null)) as Record<string, unknown> | null;
    if (target.kind === 'release' && res.status === 404) return { settled: 'did-not-happen', detail: `there is no release ${target.tag}` };
    if (!res.ok || !json) throw new ProviderError('github-app', res.status, `GitHub ${target.kind} read failed (HTTP ${res.status})`);
    if (target.kind === 'pull') {
      if (json.merged === true || (typeof json.merged_at === 'string' && json.merged_at)) return { settled: 'happened', detail: `pull request ${target.number} is merged` };
      if (json.auto_merge) return { settled: null, detail: `pull request ${target.number} is waiting to be merged by GitHub` };
      if (json.state === 'open' || json.state === 'closed') return { settled: 'did-not-happen', detail: `pull request ${target.number} is ${json.state} and not merged` };
      throw new ProviderError('github-app', res.status, 'GitHub pull read had no state');
    }
    if (target.kind === 'release') {
      const at = Date.parse(typeof json.published_at === 'string' ? json.published_at : '');
      if (Number.isNaN(at)) return { settled: null, detail: `release ${target.tag} has no publish time` };
      return at >= from.getTime() ? { settled: 'happened', detail: `release ${target.tag} was published` } : { settled: 'did-not-happen', detail: `release ${target.tag} was already there before` };
    }
    if (typeof json.total_count !== 'number') throw new ProviderError('github-app', res.status, 'GitHub workflow read had no count');
    return json.total_count > 0 ? { settled: 'happened', detail: `workflow ${target.workflow} was started by hand at that time` } : { settled: 'did-not-happen', detail: `workflow ${target.workflow} was not started at that time` };
  } finally {
    await revokeGithubInstallationToken(reader.secret, { fetchImpl, apiBase: input.apiBase }).catch(() => undefined);
  }
}

/** What GitHub says about the checks on one commit: null when there are none, or too many to say. */
export type GithubCommitChecks = 'passed' | 'failed' | 'running' | null;

/** Our own check run on a commit is not evidence for itself. */
const OWN_CHECK = 'Govern Agents proof certificate';
const CHECK_GOOD = new Set(['success', 'neutral', 'skipped']);
const CHECK_BAD = new Set(['failure', 'timed_out', 'cancelled', 'startup_failure', 'action_required']);

/**
 * The checks on one commit (`GET /repos/{owner}/{repo}/commits/{sha}/check-runs`), read with a short installation token
 * narrowed to `checks: read` on that repository and revoked afterwards. Only the status code is reported on failure.
 */
export async function githubCommitChecks(input: { appId: string; privateKeyPem: string; installationId: string; owner: string; repo: string; sha: string; fetchImpl?: FetchLike; apiBase?: string }): Promise<GithubCommitChecks> {
  const base = (input.apiBase ?? API).replace(/\/+$/, '');
  const fetchImpl = input.fetchImpl ?? fetch;
  const reader = await githubInstallationToken({ appId: input.appId, privateKeyPem: input.privateKeyPem, installationId: input.installationId, permissions: { metadata: 'read', checks: 'read' }, repositories: [input.repo], fetchImpl, apiBase: input.apiBase });
  try {
    const res = await fetchImpl(`${base}/repos/${encodeURIComponent(input.owner)}/${encodeURIComponent(input.repo)}/commits/${encodeURIComponent(input.sha)}/check-runs?filter=latest&per_page=100`, { method: 'GET', headers: { authorization: `Bearer ${reader.secret}`, ...GITHUB_HEADERS } });
    // The commit is not on GitHub (yet): nothing can be said.
    if (res.status === 404 || res.status === 422) return null;
    const json = (await res.json().catch(() => null)) as { total_count?: unknown; check_runs?: unknown } | null;
    if (!res.ok || !Array.isArray(json?.check_runs)) throw new ProviderError('github-app', res.status, `GitHub check read failed (HTTP ${res.status})`);
    const runs = (json.check_runs as Array<{ name?: unknown; status?: unknown; conclusion?: unknown }>).filter((r) => r.name !== OWN_CHECK);
    if (runs.some((r) => r.status === 'completed' && CHECK_BAD.has(String(r.conclusion)))) return 'failed';
    if (runs.some((r) => r.status !== 'completed')) return 'running';
    if (!runs.some((r) => r.conclusion === 'success') || typeof json.total_count !== 'number' || json.total_count > 100) return null;
    return runs.every((r) => CHECK_GOOD.has(String(r.conclusion))) ? 'passed' : null;
  } finally {
    await revokeGithubInstallationToken(reader.secret, { fetchImpl, apiBase: input.apiBase }).catch(() => undefined);
  }
}



/** What a task scope needs to know about its GitHub issue or pull request. */
export interface GithubTaskState {
  /** `open` or `closed` (GitHub's `state`). */
  state: 'open' | 'closed';
  /** A pull request that was merged (always false for an issue). */
  merged: boolean;
  /** The pull request's head branch; null for an issue. */
  headRef: string | null;
  /** The pull request's base branch; null for an issue. */
  baseRef: string | null;
  title: string | null;
  /** What the issue or pull request says. */
  body: string | null;
}

/**
 * The state of one issue or pull request (`GET /repos/{owner}/{repo}/pulls/{n}` or `/issues/{n}`), read with a short
 * installation token narrowed to `metadata: read` plus `pull_requests: read` (or `issues: read`) on that one repository,
 * which is revoked as soon as the state is read. Only the status code is reported on failure, never GitHub's message.
 */
export async function githubTaskState(input: { appId: string; privateKeyPem: string; installationId: string; owner: string; repo: string; kind: 'pull' | 'issue'; number: number; fetchImpl?: FetchLike; apiBase?: string; now?: Date }): Promise<GithubTaskState> {
  const base = (input.apiBase ?? API).replace(/\/+$/, '');
  const fetchImpl = input.fetchImpl ?? fetch;
  const permissions: Record<string, 'read'> = input.kind === 'pull' ? { metadata: 'read', pull_requests: 'read' } : { metadata: 'read', issues: 'read' };
  const reader = await githubInstallationToken({ appId: input.appId, privateKeyPem: input.privateKeyPem, installationId: input.installationId, permissions, repositories: [input.repo], fetchImpl, apiBase: input.apiBase, now: input.now });
  try {
    const path = `${base}/repos/${encodeURIComponent(input.owner)}/${encodeURIComponent(input.repo)}/${input.kind === 'pull' ? 'pulls' : 'issues'}/${input.number}`;
    const res = await fetchImpl(path, { method: 'GET', headers: { authorization: `Bearer ${reader.secret}`, ...GITHUB_HEADERS } });
    const json = (await res.json().catch(() => null)) as { state?: unknown; merged?: unknown; merged_at?: unknown; title?: unknown; body?: unknown; head?: { ref?: unknown }; base?: { ref?: unknown } } | null;
    if (!res.ok || !json || (json.state !== 'open' && json.state !== 'closed')) throw new ProviderError('github-app', res.status, `GitHub ${input.kind === 'pull' ? 'pull request' : 'issue'} read failed (HTTP ${res.status})`);
    const str = (v: unknown): string | null => (typeof v === 'string' && v ? v : null);
    return {
      state: json.state,
      merged: input.kind === 'pull' && (json.merged === true || (typeof json.merged_at === 'string' && json.merged_at.length > 0)),
      headRef: input.kind === 'pull' ? str(json.head?.ref) : null,
      baseRef: input.kind === 'pull' ? str(json.base?.ref) : null,
      title: str(json.title)?.slice(0, 300) ?? null,
      body: str(json.body)?.slice(0, 20_000) ?? null,
    };
  } finally {
    await revokeGithubInstallationToken(reader.secret, { fetchImpl, apiBase: input.apiBase }).catch(() => undefined);
  }
}
