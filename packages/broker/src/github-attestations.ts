/**
 * Deliver a proof certificate to GitHub through an App installation token.
 *
 *   - commit status: `POST /repos/{owner}/{repo}/statuses/{sha}` (needs `statuses: write`), context
 *     `swayantra/proof-certificate`, state `success`, a link to the certificate in the console;
 *   - check run: `POST /repos/{owner}/{repo}/check-runs` (needs `checks: write`), completed, conclusion `success`
 *     (`neutral` when a recorded scan failed or a claim is not proven, `failure` when the workspace asked for that), the certificate summary as its output;
 *   - release asset: `GET /repos/{owner}/{repo}/releases/tags/{tag}`, then `POST` the file to the release's upload
 *     URL on uploads.github.com (needs `contents: write`), named `swayantra-certificate-<id>.intoto.json`.
 *
 * Each call reports only GitHub's HTTP status or a fixed reason, never GitHub's body or the token. The caller mints
 * one installation token narrowed to the repository and the permissions the tenant's settings need, and revokes it
 * after (`deliverGithubAttestations` does both).
 */
import { githubInstallationToken, revokeGithubInstallationToken } from './github-app';
import type { FetchLike } from './types';

const API = 'https://api.github.com';
const UPLOADS = 'https://uploads.github.com';
const HEADERS = { accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' } as const;
export const CERTIFICATE_STATUS_CONTEXT = 'swayantra/proof-certificate';

export type GithubStepResult = { ok: true; status: number; url?: string | null } | { ok: false; status: number | null; error: string } | { ok: false; skipped: string };

export interface GithubAttestationTarget {
  owner: string;
  repo: string;
  commitSha: string | null;
  releaseTag: string | null;
  certificateId: string;
  /** The console page of the certificate; null for a repository treated as public (no link to our console there). */
  certificateUrl: string | null;
  /** One line for the status (at most 140 characters are sent). */
  description: string;
  /** Markdown for the check run's summary. */
  summary: string;
  scansFailed: number;
  /** Something the agent said is not proven: the check run is neutral, or failed (with the commit status) when the workspace asked for that. */
  claims?: 'neutral' | 'failure';
  /** The exported certificate file, uploaded as a release asset. */
  fileJson: string;
}

const enc = encodeURIComponent;

async function step(fetchImpl: FetchLike, url: string, init: RequestInit, what: string): Promise<GithubStepResult & { json?: Record<string, unknown> | null }> {
  try {
    const res = await fetchImpl(url, init);
    const json = res.ok ? ((await res.json().catch(() => null)) as Record<string, unknown> | null) : null;
    if (!res.ok) return { ok: false, status: res.status, error: `${what}: GitHub answered HTTP ${res.status}` };
    return { ok: true, status: res.status, json, url: typeof json?.html_url === 'string' ? json.html_url : typeof json?.browser_download_url === 'string' ? json.browser_download_url : null };
  } catch {
    return { ok: false, status: null, error: `${what}: GitHub could not be reached` };
  }
}

export async function postCertificateStatus(token: string, t: GithubAttestationTarget, opts: { fetchImpl?: FetchLike; apiBase?: string } = {}): Promise<GithubStepResult> {
  if (!t.commitSha) return { ok: false, skipped: 'no commit sha' };
  const base = (opts.apiBase ?? API).replace(/\/+$/, '');
  const r = await step(opts.fetchImpl ?? fetch, `${base}/repos/${enc(t.owner)}/${enc(t.repo)}/statuses/${enc(t.commitSha)}`, { method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', ...HEADERS }, body: JSON.stringify({ state: t.claims === 'failure' ? 'failure' : 'success', context: CERTIFICATE_STATUS_CONTEXT, description: t.description.slice(0, 140), ...(t.certificateUrl ? { target_url: t.certificateUrl } : {}) }) }, 'commit status');
  return r.ok ? { ok: true, status: r.status } : r;
}

export async function createCertificateCheckRun(token: string, t: GithubAttestationTarget, opts: { fetchImpl?: FetchLike; apiBase?: string } = {}): Promise<GithubStepResult> {
  if (!t.commitSha) return { ok: false, skipped: 'no commit sha' };
  const base = (opts.apiBase ?? API).replace(/\/+$/, '');
  const body = { name: 'Govern Agents proof certificate', head_sha: t.commitSha, status: 'completed', conclusion: t.claims === 'failure' ? 'failure' : t.scansFailed > 0 || t.claims ? 'neutral' : 'success', ...(t.certificateUrl ? { details_url: t.certificateUrl } : {}), external_id: t.certificateId, output: { title: t.description.slice(0, 255), summary: t.summary.slice(0, 60_000) } };
  const r = await step(opts.fetchImpl ?? fetch, `${base}/repos/${enc(t.owner)}/${enc(t.repo)}/check-runs`, { method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', ...HEADERS }, body: JSON.stringify(body) }, 'check run');
  return r.ok ? { ok: true, status: r.status, url: r.url ?? null } : r;
}

export async function uploadCertificateAsset(token: string, t: GithubAttestationTarget, opts: { fetchImpl?: FetchLike; apiBase?: string; uploadsBase?: string } = {}): Promise<GithubStepResult> {
  if (!t.releaseTag) return { ok: false, skipped: 'not a release certificate' };
  const base = (opts.apiBase ?? API).replace(/\/+$/, '');
  const fetchImpl = opts.fetchImpl ?? fetch;
  const rel = await step(fetchImpl, `${base}/repos/${enc(t.owner)}/${enc(t.repo)}/releases/tags/${enc(t.releaseTag)}`, { method: 'GET', headers: { authorization: `Bearer ${token}`, ...HEADERS } }, 'release lookup');
  if (!rel.ok) return rel;
  const id = rel.json?.id;
  if (typeof id !== 'number') return { ok: false, status: rel.status, error: 'release lookup: GitHub answered without a release id' };
  const uploads = (opts.uploadsBase ?? UPLOADS).replace(/\/+$/, '');
  const name = `swayantra-certificate-${t.certificateId}.intoto.json`;
  const r = await step(fetchImpl, `${uploads}/repos/${enc(t.owner)}/${enc(t.repo)}/releases/${id}/assets?name=${enc(name)}`, { method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', ...HEADERS }, body: t.fileJson }, 'release asset');
  // 422: an asset with this name is already on the release (a retried delivery); the certificate is there.
  if (!r.ok && 'status' in r && r.status === 422) return { ok: true, status: 422, url: null };
  return r.ok ? { ok: true, status: r.status, url: r.url ?? null } : r;
}

export interface GithubAttestationDelivery {
  commitStatus: GithubStepResult | null;
  checkRun: GithubStepResult | null;
  releaseAsset: GithubStepResult | null;
  /** True when every step that was asked for succeeded (or was skipped as not applicable). */
  ok: boolean;
  error: string | null;
}

/**
 * Mint one installation token for the repository with only the permissions the wanted steps need, run the steps,
 * revoke the token. A mint failure fails every step with the same reason.
 */
export async function deliverGithubAttestations(input: { appId: string; privateKeyPem: string; installationId: string; repositoryId: number; target: GithubAttestationTarget; want: { commitStatus: boolean; checkRun: boolean; releaseAsset: boolean }; fetchImpl?: FetchLike; apiBase?: string; uploadsBase?: string; now?: Date }): Promise<GithubAttestationDelivery> {
  const permissions: Record<string, 'read' | 'write'> = {};
  if (input.want.commitStatus && input.target.commitSha) permissions.statuses = 'write';
  if (input.want.checkRun && input.target.commitSha) permissions.checks = 'write';
  if (input.want.releaseAsset && input.target.releaseTag) permissions.contents = 'write';
  if (!Object.keys(permissions).length) return { commitStatus: null, checkRun: null, releaseAsset: null, ok: true, error: null };
  let token: string;
  try {
    token = (await githubInstallationToken({ appId: input.appId, privateKeyPem: input.privateKeyPem, installationId: input.installationId, permissions, repositoryIds: [input.repositoryId], fetchImpl: input.fetchImpl, apiBase: input.apiBase, now: input.now })).secret;
  } catch (err) {
    const error = `installation token: ${(err as Error).message}`;
    const failed: GithubStepResult = { ok: false, status: null, error };
    return { commitStatus: permissions.statuses ? failed : null, checkRun: permissions.checks ? failed : null, releaseAsset: permissions.contents ? failed : null, ok: false, error };
  }
  try {
    const opts = { fetchImpl: input.fetchImpl, apiBase: input.apiBase, uploadsBase: input.uploadsBase };
    const commitStatus = permissions.statuses ? await postCertificateStatus(token, input.target, opts) : null;
    const checkRun = permissions.checks ? await createCertificateCheckRun(token, input.target, opts) : null;
    const releaseAsset = permissions.contents ? await uploadCertificateAsset(token, input.target, opts) : null;
    const failures = [commitStatus, checkRun, releaseAsset].filter((r): r is { ok: false; status: number | null; error: string } => !!r && !r.ok && 'error' in r);
    return { commitStatus, checkRun, releaseAsset, ok: failures.length === 0, error: failures.map((f) => f.error).join('; ') || null };
  } finally {
    await revokeGithubInstallationToken(token, { fetchImpl: input.fetchImpl, apiBase: input.apiBase }).catch(() => undefined);
  }
}
