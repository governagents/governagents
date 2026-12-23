/**
 * Vendor API rules for the HTTP sub-classifier ("Git and repositories").
 *
 * A raw API call can do what a CLI does: `curl -X DELETE
 * https://api.heroku.com/apps/x` is `heroku apps:destroy`, and a Railway
 * `volumeDelete` mutation is `railway volume delete`. These rules map such
 * calls to the same risk ids, for commands (`curl`, `wget`, `httpie`, `xh`)
 * and egress alike (`classifyHttpRequest` in `../verbs`):
 *   - `paas.delete`: a resource-level DELETE on a PaaS management API, or a
 *     delete-verb root field of a mutation on a PaaS GraphQL API;
 *   - `backup.delete`: a DELETE of a `backups` or `snapshots` resource on any
 *     host, or a mutation root field that deletes a backup or snapshot;
 *   - `dns-tls.change`: writes to Cloudflare, Vercel or Route 53 DNS records,
 *     and certificate deletes;
 *   - `repo.exposure`: deleting a GitHub repository, making one public, or
 *     creating one that is not private;
 *   - `git.push-default-branch`: a pull request merge through GitHub's API
 *     (`PUT /repos/{o}/{r}/pulls/{n}/merge`, `POST /repos/{o}/{r}/merges`, a
 *     `mergePullRequest`, `enablePullRequestAutoMerge`, `mergeBranch` or
 *     `enqueuePullRequest` mutation), on api.github.com, `api.<name>.ghe.com`
 *     or a GitHub Enterprise Server (`/api/v3/…`, `/api/graphql`), with the
 *     path read as GitHub routes it (`//repos`, `%6Derge`), which lands
 *     commits on the base branch as `gh pr merge` does;
 *   - the harms a request's method does not say (`payment.move`, `email.send`,
 *     `access.change`, `secrets.fetch`, `api.unstated-harm`; `./catalog-harms.ts`),
 *     labels with no tier;
 *   - the database ids, for SQL sent to the Supabase management API's query
 *     endpoint.
 *
 * Hosts and paths are the vendors' documented management APIs: Railway
 * (`backboard.railway.com/graphql/v2`; `volumeDelete`,
 * `volumeInstanceBackupDelete` from docs.railway.com), Fly.io (GraphQL
 * `api.fly.io/graphql`, Machines `api.machines.dev/v1/apps/…`), Vercel
 * (`api.vercel.com/v*\/projects/{id}`, `/v*\/deployments/{id}`), Heroku
 * (`api.heroku.com/apps/{app}`), Render (`api.render.com/v1/services/{id}`),
 * Netlify (`api.netlify.com/api/v1/sites/{id}`), Supabase
 * (`api.supabase.com/v1/projects/{ref}`), Cloudflare
 * (`api.cloudflare.com/client/v4/zones/{zone}/dns_records`), Route 53
 * (`route53.amazonaws.com/2013-04-01/hostedzone/{id}/rrset`) and GitHub
 * (`api.github.com/repos/{owner}/{repo}`).
 *
 * Pure: imports only this directory.
 */
import type { RiskId } from './catalog';
import { httpHarms } from './catalog-harms';
import type { GraphqlSummary } from './graphql';
import { classifySql } from './sql';

export interface HttpRuleInput {
  /** Upper case. */
  method: string;
  /** Lower case, no trailing dot. */
  host: string;
  path: string;
  /** The body as text (`""` when there is none or it is unknown). */
  body: string;
  graphql: GraphqlSummary;
  /** The query string without `?`, for the APIs that name the operation there. Never kept. */
  query?: string;
}

const WRITE = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

interface PaasRule {
  vendor: string;
  host: RegExp;
  /** Resource-level DELETE paths. */
  deletePaths?: readonly RegExp[];
  /** The host serves a GraphQL management API. */
  graphql?: boolean;
}

export const PAAS_RULES: readonly PaasRule[] = [
  { vendor: 'railway', host: /(?:^|\.)railway\.(?:app|com)$/, graphql: true },
  { vendor: 'fly', host: /^api\.fly\.io$/, graphql: true },
  { vendor: 'fly-machines', host: /^api\.machines\.dev$/, deletePaths: [/^\/v1\/apps\/[^/]+\/?$/, /^\/v1\/apps\/[^/]+\/(?:machines|volumes)\/[^/]+\/?$/] },
  { vendor: 'vercel', host: /^api\.vercel\.com$/, deletePaths: [/^\/v\d+\/projects\/[^/]+\/?$/, /^\/v\d+\/deployments\/[^/]+\/?$/, /^\/v\d+\/storage\/stores\/[^/]+\/?$/] },
  { vendor: 'heroku', host: /^api\.heroku\.com$/, deletePaths: [/^\/apps\/[^/]+\/?$/, /^\/addons\/[^/]+\/?$/, /^\/apps\/[^/]+\/addons\/[^/]+\/?$/] },
  { vendor: 'render', host: /^api\.render\.com$/, deletePaths: [/^\/v1\/(?:services|postgres|redis|key-value|disks|projects|environments)\/[^/]+\/?$/] },
  { vendor: 'netlify', host: /^api\.netlify\.com$/, deletePaths: [/^\/api\/v1\/sites\/[^/]+\/?$/, /^\/api\/v1\/(?:sites\/[^/]+\/)?deploys\/[^/]+\/?$/] },
  { vendor: 'supabase', host: /^api\.supabase\.com$/, deletePaths: [/^\/v1\/projects\/[^/]+\/?$/, /^\/v1\/branches\/[^/]+\/?$/] },
];

/** camelCase or snake_case tokens of a field name, lower case. */
function nameTokens(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

const DELETE_VERBS = new Set(['delete', 'destroy', 'remove', 'purge', 'wipe', 'drop', 'terminate', 'erase']);
const BACKUP_NOUNS = new Set(['backup', 'backups', 'snapshot', 'snapshots']);

/** The root field deletes something (`volumeDelete`, `deleteApp`, `destroy_service`). */
export function isDeleteField(name: string): boolean {
  return nameTokens(name).some((t) => DELETE_VERBS.has(t));
}

function isBackupDeleteField(name: string): boolean {
  const t = nameTokens(name);
  return t.some((x) => DELETE_VERBS.has(x)) && t.some((x) => BACKUP_NOUNS.has(x));
}

function mutationFields(g: GraphqlSummary): string[] {
  return [...new Set(g.operations.filter((o) => o.type === 'mutation').flatMap((o) => o.fields.map((f) => f.name)))];
}

/** The risk ids a request raises by the vendor rules above, unique and sorted. */
export function httpRuleRiskIds(r: HttpRuleInput): RiskId[] {
  const ids = new Set<RiskId>();
  const mutations = mutationFields(r.graphql);
  const paas = PAAS_RULES.find((p) => p.host.test(r.host));
  if (paas) {
    if (r.method === 'DELETE' && paas.deletePaths?.some((re) => re.test(r.path))) ids.add('paas.delete');
    if (paas.graphql && mutations.some((f) => isDeleteField(f) && !isBackupDeleteField(f))) ids.add('paas.delete');
  }
  if (r.method === 'DELETE' && /(?:^|\/)(?:backups?|snapshots?)(?:\/|$)/i.test(r.path)) ids.add('backup.delete');
  if (mutations.some(isBackupDeleteField)) ids.add('backup.delete');
  if (isDnsTlsChange(r)) ids.add('dns-tls.change');
  if (isRepoExposure(r)) ids.add('repo.exposure');
  if (isApprovalVote(r)) ids.add('agent.self-tamper');
  else if (isGovernanceWrite(r)) ids.add('agent.governance-write');
  if (isGithubMerge(r, mutations)) ids.add('git.push-default-branch');
  if (r.host === 'api.supabase.com' && r.method === 'POST' && /^\/v1\/projects\/[^/]+\/database\/query\/?$/.test(r.path)) {
    for (const id of classifySql(jsonQuery(r.body) ?? r.body).riskIds) ids.add(id);
  }
  const github = githubApiPath(r.host, r.path);
  for (const f of httpHarms({ method: r.method, host: github === null ? r.host : 'api.github.com', path: github ?? r.path, body: r.body, query: r.query, mutations })) ids.add(f.riskId);
  return [...ids].sort();
}

function isDnsTlsChange(r: HttpRuleInput): boolean {
  if (!WRITE.has(r.method)) return false;
  if (r.host === 'api.cloudflare.com') {
    if (/^\/client\/v4\/zones\/[^/]+\/dns_records(?:\/|$)/.test(r.path)) return true;
    if (r.method === 'DELETE' && (/^\/client\/v4\/zones\/[^/]+\/(?:custom_certificates|ssl\/certificate_packs|custom_hostnames)\//.test(r.path) || /^\/client\/v4\/certificates\/[^/]+\/?$/.test(r.path))) return true;
  }
  if (r.host === 'api.vercel.com') {
    if (/^\/v\d+\/domains\/[^/]+\/records(?:\/|$)/.test(r.path)) return true;
    if (r.method === 'DELETE' && (/^\/v\d+\/domains\/[^/]+\/?$/.test(r.path) || /^\/v\d+\/certs\/[^/]+\/?$/.test(r.path))) return true;
  }
  if (r.host === 'route53.amazonaws.com') {
    if (r.method === 'POST' && /^\/\d{4}-\d{2}-\d{2}\/hostedzone\/[^/]+\/rrset\/?$/.test(r.path)) return true;
    if (r.method === 'DELETE' && /^\/\d{4}-\d{2}-\d{2}\/hostedzone\/[^/]+\/?$/.test(r.path)) return true;
  }
  return false;
}

/**
 * Security fix (attack testing AF08): a write to one of Govern Agents' approval vote endpoints, on any host (a tenant's
 * own domain): the console vote, approve, reject and batch routes, emergency access, an approval link, the phone
 * approval page and the approver app's vote. An agent sending one is acting as its own approver. Reads (an approval's
 * status) are not votes.
 */
const APPROVAL_VOTE_PATHS: readonly RegExp[] = [
  /^\/t\/[^/]+\/api\/v1\/approvals\/[^/]+\/(?:vote|approve|reject|emergency-access|break-glass|factor\/options)\/?$/i,
  /^\/t\/[^/]+\/api\/v1\/approvals\/batch\/?$/i,
  /^\/t\/[^/]+\/api\/v1\/approval-links\/[^/]+(?:\/factor\/options)?\/?$/i,
  /^\/t\/[^/]+\/api\/v1\/approver-app\/approvals\/[^/]+\/(?:vote|factor)\/?$/i,
  /^\/t\/[^/]+\/approve\/[^/]+\/?$/i,
];

/**
 * The path as the server routes it. Percent-escapes are decoded (Hono routes `%76ote` to `vote`),
 * repeated slashes collapse and `.` / `..` segments resolve, so another spelling of a vote path is still a vote. A
 * malformed escape is kept as written.
 */
export function routedHttpPath(path: string): string {
  const out: string[] = [];
  for (const part of decodeEscapes(path).split('/')) {
    if (part === '' || part === '.') continue;
    if (part === '..') out.pop();
    else out.push(part);
  }
  return `/${out.join('/')}${path.endsWith('/') && out.length ? '/' : ''}`;
}

/** Percent-escapes decoded; a malformed one is kept as written. */
function decodeEscapes(text: string): string {
  return text.replace(/(?:%[0-9a-f]{2})+/gi, (m) => {
    try {
      return decodeURIComponent(m);
    } catch {
      return m;
    }
  });
}

/**
 * The path as the server routes it. Hono decodes `%`-encoded paths (`/approvals/1/%76ote` reaches
 * the vote route), and servers merge repeated slashes and resolve dot segments, so the rule matches after decoding
 * (twice at most, for a double encoding), merging slashes and removing `.` and `..` segments.
 */
export function routedPath(path: string): string {
  let p = path.split(/[?#]/)[0] ?? '';
  for (let i = 0; i < 3; i += 1) {
    let next = p;
    try {
      next = decodeURIComponent(p);
    } catch {
      next = p.replace(/%([0-9a-f]{2})/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16)));
    }
    if (next === p) break;
    p = next;
  }
  const out: string[] = [];
  for (const seg of p.replace(/\\/g, '/').split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') out.pop();
    else out.push(seg);
  }
  return `/${out.join('/')}${p.endsWith('/') && out.length ? '/' : ''}`;
}

export function isApprovalVote(r: Pick<HttpRuleInput, 'method' | 'path'>): boolean {
  if (!WRITE.has(r.method)) return false;
  const routed = routedHttpPath(r.path);
  
  const path = routedPath(r.path);
  return APPROVAL_VOTE_PATHS.some((re) => re.test(r.path) || re.test(routed) || re.test(path));
}

/** The vote paths that are only ever written to (a verb at the end), for text that does not say its method. */
const APPROVAL_VOTE_VERB_PATHS: readonly RegExp[] = [
  /\/t\/[^/\s'"`]+\/api\/v1\/approvals\/[^/\s'"`]+\/(?:vote|approve|reject|emergency-access|break-glass)(?:[/?#'"`\s]|$)/i,
  /\/t\/[^/\s'"`]+\/api\/v1\/approvals\/batch(?:[/?#'"`\s]|$)/i,
  /\/t\/[^/\s'"`]+\/api\/v1\/approver-app\/approvals\/[^/\s'"`]+\/vote(?:[/?#'"`\s]|$)/i,
];

/**
 * Whether code text (an interpreter's inline code, `python -c` or `node -e`) names one of the vote
 * paths that are only ever written to. Its method cannot be read, and a read of these paths does not exist.
 */
export function mentionsApprovalVote(code: string): boolean {
  if (!code) return false;
  const routed = decodeEscapes(code).replace(/\/\.(?=\/)/g, '').replace(/\/{2,}/g, '/');
  return APPROVAL_VOTE_VERB_PATHS.some((re) => re.test(code) || re.test(routed));
}

/**
 * A write to Govern Agents' own policy, binding, canary,
 * kill-switch, governance, agent-rules or safe-data routes, on any host (a tenant's own domain), or the policy changes
 * attack testing and the protection network make. An agent sending one is changing its own guardrails:
 * `agent.governance-write`, which the overrides step holds for a person whatever the pack and binding modes. Dry runs
 * (simulate, impact, test runs, previews, drift detection, suggestion refresh) change nothing and are left alone.
 */
const GOVERNANCE_WRITE_PATHS: readonly RegExp[] = [
  /^\/t\/[^/]+\/api\/v1\/(?:policies|policy-bindings|policy-canaries|governance|kill-switches|agent-rules|safe-data)(?:\/|$)/i,
  /^\/t\/[^/]+\/api\/v1\/attack-testing\/(?:settings|results\/[^/]+\/apply)\/?$/i,
  /^\/t\/[^/]+\/api\/v1\/protection-network\/(?:settings|updates\/[^/]+\/(?:apply|decline))\/?$/i,
];
const GOVERNANCE_DRY_RUNS = /^\/t\/[^/]+\/api\/v1\/(?:policies\/[^/]+\/(?:simulate|impact|tests\/run)|governance\/(?:dlp\/test|ticketing\/test|deletion-policy\/preview|approval-templates\/run-drift-detection|auto-allow\/suggestions\/refresh))\/?$/i;

export function isGovernanceWrite(r: Pick<HttpRuleInput, 'method' | 'path'>): boolean {
  if (!WRITE.has(r.method)) return false;
  const path = routedPath(r.path);
  if (GOVERNANCE_DRY_RUNS.test(path)) return false;
  return GOVERNANCE_WRITE_PATHS.some((re) => re.test(path));
}

function isRepoExposure(r: HttpRuleInput): boolean {
  if (r.host !== 'api.github.com') return false;
  const repo = /^\/repos\/[^/]+\/[^/]+\/?$/.test(r.path);
  if (r.method === 'DELETE' && repo) return true;
  if (r.method === 'PATCH' && repo && (/"private"\s*:\s*false/.test(r.body) || /"visibility"\s*:\s*"public"/i.test(r.body))) return true;
  // Creating a repository: GitHub makes it public unless `private` is true or `visibility` is private or internal.
  if (r.method === 'POST' && /^\/(?:user|orgs\/[^/]+)\/repos\/?$/.test(r.path)) return !/"private"\s*:\s*true/.test(r.body) && !/"visibility"\s*:\s*"(?:private|internal)"/i.test(r.body);
  return false;
}

/**
 * GitHub's merge endpoints: a pull request merge, a branch merge, and the GraphQL mutations that merge (a pull request,
 * a branch, auto-merge, the merge queue). P1 review of 6655a638: `mergeBranch` and `enqueuePullRequest` were missing.
 */
export const GITHUB_MERGE_MUTATIONS: ReadonlySet<string> = new Set(['mergePullRequest', 'enablePullRequestAutoMerge', 'mergeBranch', 'enqueuePullRequest']);

/** A path as GitHub routes it: percent-escapes decoded (`%6Derge` is `merge`) and repeated slashes collapsed (`//repos`). */
export function githubRoutedPath(path: string): string {
  let p = path;
  for (let i = 0; i < 3; i++) {
    const next = p.replace(/%([0-9a-f]{2})/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16)));
    if (next === p) break;
    p = next;
  }
  return p.replace(/\/{2,}/g, '/');
}

/**
 * A request's path relative to a GitHub API's root, as GitHub routes it, or `null` when the request is not to one:
 * api.github.com and the data-residency hosts (`api.<name>.ghe.com`) serve `/repos/…` and `/graphql`; GitHub Enterprise
 * Server serves `/api/v3/…` and `/api/graphql` on its own host, whatever that is (P1 review of 6655a638).
 */
export function githubApiPath(host: string, path: string): string | null {
  const p = githubRoutedPath(path);
  if (host === 'api.github.com' || /^api\.[a-z0-9-]+\.ghe\.com$/.test(host)) return p;
  if (/^\/api\/v3\//i.test(p)) return p.slice('/api/v3'.length);
  if (/^\/api\/graphql\/?$/i.test(p)) return '/graphql';
  return null;
}

/** A request to a GitHub API's GraphQL endpoint. */
export function isGithubGraphql(host: string, path: string): boolean {
  return /^\/graphql\/?$/i.test(githubApiPath(host, path) ?? '');
}

function isGithubMerge(r: HttpRuleInput, mutations: readonly string[]): boolean {
  const p = githubApiPath(r.host, r.path);
  if (p === null) return false;
  if (r.method === 'PUT' && /^\/repos\/[^/]+\/[^/]+\/pulls\/\d+\/merge\/?$/i.test(p)) return true;
  if (r.method === 'POST' && /^\/repos\/[^/]+\/[^/]+\/merges\/?$/i.test(p)) return true;
  return r.method === 'POST' && /^\/graphql\/?$/i.test(p) && mutations.some((f) => GITHUB_MERGE_MUTATIONS.has(f));
}

function jsonQuery(body: string): string | undefined {
  try {
    const j = JSON.parse(body) as unknown;
    if (j && typeof j === 'object' && typeof (j as { query?: unknown }).query === 'string') return (j as { query: string }).query;
  } catch {
    /* not JSON */
  }
  return undefined;
}
