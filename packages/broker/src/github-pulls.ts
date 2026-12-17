/**
 * Merged pull requests read through the operator GitHub App's
 * installation, for the "merged changes, reverts" numbers.
 *
 * One installation token narrowed to `pull_requests: read` and `metadata: read` lists the installation's
 * repositories (or uses the names the tenant chose; from the listing, a repository with no push since `since` is
 * skipped, L7) and, per repository, the closed pull requests newest-updated
 * first (`GET /repos/{owner}/{repo}/pulls?state=closed&sort=updated&direction=desc`), stopping at the first one last
 * updated before `since`. The token is revoked as soon as the reads finish. Only what the ROI views need is returned;
 * the description (`body`) is handed to the caller for attribution markers and is never stored by it.
 *
 * `maxPagesPerRepo` bounds one run (a page is 100 pull requests); a repository cut short is reported in `truncated`,
 * with the page to resume from in `resumeAt`, and a later run passes that page back as `startPage` to continue down
 * the same listing. Pull requests updated in between move to the top and are read by the regular
 * pass, so resuming only re-reads a few. An App without the pull-request permission answers 403/422 on the token:
 * that is a `ProviderError`, which the caller records as the sync's error (the numbers read "unknown").
 */
import { githubInstallationToken, revokeGithubInstallationToken } from './github-app';
import { ProviderError, type FetchLike } from './types';

const API = 'https://api.github.com';
const HEADERS = { accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' } as const;
const PER_PAGE = 100;

export interface MergedPullRequest {
  /** `owner/name`. */
  repo: string;
  number: number;
  title: string;
  authorLogin: string | null;
  headRef: string | null;
  /** For attribution markers only; never stored. */
  body: string | null;
  mergedAt: Date;
}

export interface ListMergedPullRequestsInput {
  appId: string;
  privateKeyPem: string;
  installationId: string;
  /** `owner/name` list; null or empty reads every repository the installation can access. */
  repos?: string[] | null;
  since: Date;
  maxPagesPerRepo?: number;
  /** The page to start each repository's listing at (1 by default): a `resumeAt` page from an earlier run. */
  startPage?: number;
  fetchImpl?: FetchLike;
  apiBase?: string;
  now?: Date;
}

export interface ListMergedPullRequestsResult {
  pulls: MergedPullRequest[];
  repos: number;
  /** Repositories whose listing stopped at `maxPagesPerRepo` before reaching `since`. */
  truncated: string[];
  /** For each truncated repository, the page a later run starts at to continue (`startPage`). */
  resumeAt?: Record<string, number>;
}

interface PullJson {
  number?: unknown;
  title?: unknown;
  body?: unknown;
  merged_at?: unknown;
  updated_at?: unknown;
  user?: { login?: unknown } | null;
  head?: { ref?: unknown } | null;
}

export async function listMergedPullRequests(input: ListMergedPullRequestsInput): Promise<ListMergedPullRequestsResult> {
  const base = (input.apiBase ?? API).replace(/\/+$/, '');
  const fetchImpl = input.fetchImpl ?? fetch;
  const maxPages = Math.max(1, input.maxPagesPerRepo ?? 10);
  const token = await githubInstallationToken({ appId: input.appId, privateKeyPem: input.privateKeyPem, installationId: input.installationId, permissions: { pull_requests: 'read', metadata: 'read' }, fetchImpl, apiBase: input.apiBase, now: input.now });
  const auth = { authorization: `Bearer ${token.secret}`, ...HEADERS };
  try {
    // L7: from the installation's listing, a repository with no push since `since` has had no pull request merged
    // since (a merge is a push), so it is not read; one without `pushed_at` is read.
    const listed = input.repos?.length ? null : await installationRepos(base, fetchImpl, auth);
    const repos = listed ? listed.filter((r) => r.pushedAt === null || r.pushedAt >= input.since.getTime()).map((r) => r.fullName) : [...input.repos!];
    const pulls: MergedPullRequest[] = [];
    const truncated: string[] = [];
    const resumeAt: Record<string, number> = {};
    const first = Math.max(1, Math.floor(input.startPage ?? 1));
    const last = first + maxPages - 1;
    for (const repo of repos) {
      let reachedSince = false;
      for (let page = first; page <= last && !reachedSince; page++) {
        const res = await fetchImpl(`${base}/repos/${repo.split('/').map(encodeURIComponent).join('/')}/pulls?state=closed&sort=updated&direction=desc&per_page=${PER_PAGE}&page=${page}`, { method: 'GET', headers: auth });
        // A repository the installation lost between the list and the read is skipped, not fatal.
        if (res.status === 404) { reachedSince = true; break; }
        const json = (await res.json().catch(() => null)) as PullJson[] | null;
        if (!res.ok || !Array.isArray(json)) throw new ProviderError('github-app', res.status, `GitHub pull requests for ${repo} failed (HTTP ${res.status})`);
        for (const p of json) {
          const updated = typeof p.updated_at === 'string' ? Date.parse(p.updated_at) : NaN;
          if (Number.isFinite(updated) && updated < input.since.getTime()) { reachedSince = true; break; }
          if (typeof p.merged_at !== 'string' || typeof p.number !== 'number') continue;
          const mergedAt = new Date(p.merged_at);
          if (!Number.isFinite(mergedAt.getTime())) continue;
          pulls.push({
            repo,
            number: p.number,
            title: typeof p.title === 'string' ? p.title : '',
            authorLogin: typeof p.user?.login === 'string' ? p.user.login : null,
            headRef: typeof p.head?.ref === 'string' ? p.head.ref : null,
            body: typeof p.body === 'string' ? p.body : null,
            mergedAt,
          });
        }
        if (json.length < PER_PAGE) reachedSince = true;
        else if (page === last) { truncated.push(repo); resumeAt[repo] = last + 1; }
      }
    }
    return { pulls, repos: listed ? listed.length : repos.length, truncated, resumeAt };
  } finally {
    await revokeGithubInstallationToken(token.secret, { fetchImpl, apiBase: input.apiBase }).catch(() => undefined);
  }
}

async function installationRepos(base: string, fetchImpl: FetchLike, headers: Record<string, string>): Promise<Array<{ fullName: string; pushedAt: number | null }>> {
  const out: Array<{ fullName: string; pushedAt: number | null }> = [];
  for (let page = 1; ; page++) {
    const res = await fetchImpl(`${base}/installation/repositories?per_page=${PER_PAGE}&page=${page}`, { method: 'GET', headers });
    const json = (await res.json().catch(() => null)) as { total_count?: number; repositories?: Array<{ full_name?: unknown; pushed_at?: unknown }> } | null;
    if (!res.ok || !json || !Array.isArray(json.repositories)) throw new ProviderError('github-app', res.status, `GitHub installation repositories failed (HTTP ${res.status})`);
    for (const r of json.repositories) {
      if (typeof r.full_name !== 'string') continue;
      const pushed = typeof r.pushed_at === 'string' ? Date.parse(r.pushed_at) : NaN;
      out.push({ fullName: r.full_name, pushedAt: Number.isFinite(pushed) ? pushed : null });
    }
    if (json.repositories.length < PER_PAGE || (typeof json.total_count === 'number' && out.length >= json.total_count)) return out;
  }
}
