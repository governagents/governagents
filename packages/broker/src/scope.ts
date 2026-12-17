/**
 * Scope only narrows ("Requested scope is intersected with the source's
 * scope. For AWS, the session policy names exact actions and resource ARNs, plus conditions such as source IP where
 * the network allows").
 *
 * `intersectScope(provider, ceiling, needed)` is the scope a provider is asked for: the intersection of the source's
 * ceiling (`scopeCeiling`, from the source's `scope` and `config`) and what the action needs (the lease's requested
 * scope: what the hook's intent derived, or what an SDK or MCP caller asked for). It never widens: a request outside
 * the ceiling is narrowed, or refused with `ScopeRefused` (`scope-not-allowed`), and nothing is ever merged over
 * the source's scope.
 *
 *   - GitHub (`github-app`): per permission key the lower level (`read` < `write` < `admin`), keys the ceiling does
 *     not list dropped; repositories intersected. GitHub reads an absent or empty `permissions` or `repositories`
 *     as everything the installation has, so an intersection that comes out empty is refused, never sent empty.
 *   - AWS (`aws-sts`): `buildSessionPolicy` names the exact actions and resource ARNs the call needs. Each must lie
 *     inside the source's `actions` and `resources` patterns (IAM wildcards; action names are case-insensitive,
 *     ARNs are not), or the request is refused. A session policy can only narrow the role (AWS: the session's
 *     permissions are the intersection of the role's policies and the session policy), so with no patterns the
 *     role is the ceiling. A source whose ceiling is a policy document cannot be narrowed per call and refuses one.
 *     `aws:SourceIp` is added only when the source sets `config.sourceIpCondition = true`, with the CIDRs it lists
 *     in `config.sourceIps`. Session tags come from the source only.
 *   - Postgres (`postgres-role`): the base role is fixed by the source.
 *   - OAuth (`oauth-exchange`): the scope string must be a subset of the source's; `audience` and `resource` must
 *     equal the source's.
 *   - Static: no scope.
 *
 * Open package (`oss/MANIFEST.json`); no dependencies.
 */

/** The intersection is empty, or the request names something outside the source's ceiling. */
export class ScopeRefused extends Error {
  readonly code = 'scope-not-allowed' as const;
  constructor(message: string) {
    super(message);
    this.name = 'ScopeRefused';
  }
}

const isRecord = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const strings = (v: unknown): string[] | undefined => (Array.isArray(v) && v.every((x) => typeof x === 'string') ? (v as string[]) : undefined);
const str = (v: unknown): string | undefined => (typeof v === 'string' && v ? v : undefined);

/** IAM's limit on a session policy's plaintext (AssumeRole `Policy`: "can't exceed 2,048 characters"). */
export const SESSION_POLICY_MAX_CHARS = 2_048;

/**
 * The source's ceiling for a provider: its `scope`, with the `config` values the provider also reads
 * (`issueFromProvider` takes GitHub's permissions and repositories, AWS's policy and tags, and OAuth's scope,
 * audience and resource from either).
 */
export function scopeCeiling(provider: string, scope: Record<string, unknown>, config: Record<string, unknown>): Record<string, unknown> {
  const pick = (key: string) => (scope[key] !== undefined ? scope[key] : config[key]);
  switch (provider) {
    case 'github-app':
      return { ...(pick('permissions') !== undefined ? { permissions: pick('permissions') } : {}), ...(pick('repositories') !== undefined ? { repositories: pick('repositories') } : {}) };
    case 'aws-sts':
      return {
        ...(scope.actions !== undefined ? { actions: scope.actions } : {}),
        ...(scope.resources !== undefined ? { resources: scope.resources } : {}),
        ...(pick('policy') !== undefined ? { policy: pick('policy') } : {}),
        ...(pick('tags') !== undefined ? { tags: pick('tags') } : {}),
      };
    case 'oauth-exchange':
      return { ...(pick('scope') !== undefined ? { scope: pick('scope') } : {}), ...(pick('audience') !== undefined ? { audience: pick('audience') } : {}), ...(pick('resource') !== undefined ? { resource: pick('resource') } : {}) };
    case 'kubernetes-token':
      return pick('audiences') !== undefined ? { audiences: pick('audiences') } : {};
    case 'railway-project-token':
      // 7.4.4: one environment of one project, fixed by the source.
      return { projectId: config.projectId, environmentId: config.environmentId };
    default:
      return { ...scope };
  }
}

export interface ScopeOptions {
  /** AWS: the source's `config.sourceIpCondition`; adds `aws:SourceIp` with `sourceIps`. */
  sourceIpCondition?: boolean;
  /** AWS: the CIDRs the source's network uses (`config.sourceIps`). */
  sourceIps?: readonly string[];
}

/** The scope to ask the provider for: the ceiling narrowed to what the action needs. Throws `ScopeRefused`. */
export function intersectScope(provider: string, ceiling: Record<string, unknown>, needed: Record<string, unknown> | null | undefined, opts: ScopeOptions = {}): Record<string, unknown> {
  const want = isRecord(needed) ? needed : {};
  switch (provider) {
    case 'github-app':
      return githubScope(ceiling, want);
    case 'aws-sts':
      return awsScope(ceiling, want, opts);
    case 'postgres-role': {
      for (const key of ['baseRole', 'role']) if (want[key] !== undefined && want[key] !== ceiling[key]) throw new ScopeRefused('the base role is fixed by the source');
      return { ...ceiling };
    }
    case 'oauth-exchange':
      return oauthScope(ceiling, want);
    case 'static':
      return {};
    case 'kubernetes-token':
      return kubernetesScope(ceiling, want);
    case 'railway-project-token': {
      for (const key of ['projectId', 'environmentId']) if (want[key] !== undefined && want[key] !== ceiling[key]) throw new ScopeRefused(`the Railway ${key} is fixed by the source`);
      const extra = Object.keys(want).filter((k) => k !== 'projectId' && k !== 'environmentId');
      if (extra.length) throw new ScopeRefused(`a Railway project token takes no ${extra.join(', ')}`);
      return { projectId: ceiling.projectId, environmentId: ceiling.environmentId };
    }
    default: {
      if (Object.keys(want).length) throw new ScopeRefused(`provider ${provider} takes no requested scope`);
      return { ...ceiling };
    }
  }
}

/**
 * Compare the authority a provider reports with the broker's authorized request.
 * Providers that do not report an effective scope return null; their restriction
 * remains the provider-enforced request and is not described as independently verified.
 */
export function actualScopeMismatch(provider: string, requested: Record<string, unknown>, actual: Record<string, unknown>): string | null {
  if (provider === 'github-app') {
    let expectedPermissions: Record<string, GithubLevel> | undefined;
    let actualPermissions: Record<string, GithubLevel> | undefined;
    try {
      expectedPermissions = githubPermissions(requested.permissions, 'requested');
      actualPermissions = githubPermissions(actual.permissions, 'provider-reported');
    } catch {
      return 'provider returned invalid GitHub permission scope';
    }
    if (expectedPermissions) {
      if (!actualPermissions) return 'provider did not report GitHub permissions';
      for (const [permission, level] of Object.entries(expectedPermissions)) {
        if (actualPermissions[permission] !== level) return 'provider-reported GitHub permissions differ from the authorized request';
      }
      for (const [permission, level] of Object.entries(actualPermissions)) {
        if (!(permission in expectedPermissions) && !(permission === 'metadata' && level === 'read')) {
          return 'provider-reported GitHub permissions exceed the authorized request';
        }
      }
    }

    if (Array.isArray(requested.repositoryIds)) {
      if (actual.repositoryIdsReported !== true) return null;
      const expected = requested.repositoryIds;
      const reported = actual.repositoryIds;
      if (!positiveIds(expected) || !positiveIds(reported) || !sameSet(expected, reported)) {
        return 'provider-reported GitHub repository ids differ from the authorized request';
      }
    } else if (Array.isArray(requested.repositories) && actual.repositoriesReported === true) {
      if (!Array.isArray(actual.repositories) || !sameStringSet(requested.repositories, actual.repositories, true)) {
        return 'provider-reported GitHub repositories differ from the authorized request';
      }
    }
    return null;
  }

  if (provider === 'oauth-exchange' && typeof requested.scope === 'string' && requested.scope.trim().length > 0) {
    if (typeof actual.scope !== 'string') return 'provider did not report the authorized OAuth scope';
    if (!sameStringSet(requested.scope.trim().split(/\s+/).filter(Boolean), actual.scope.trim().split(/\s+/).filter(Boolean))) {
      return 'provider-reported OAuth scope differs from the authorized request';
    }
  }
  return null;
}

function sameSet(expected: readonly number[], actual: readonly number[]): boolean {
  return expected.length === actual.length && new Set(expected).size === new Set(actual).size && expected.every((value) => actual.includes(value));
}

function positiveIds(value: unknown): value is number[] {
  return Array.isArray(value) && value.every((id) => Number.isSafeInteger(id) && id > 0);
}

function sameStringSet(expected: readonly unknown[], actual: readonly unknown[], caseInsensitive = false): boolean {
  if (!expected.every((value) => typeof value === 'string') || !actual.every((value) => typeof value === 'string')) return false;
  const normalize = (value: unknown) => caseInsensitive ? String(value).toLowerCase() : String(value);
  const left = expected.map(normalize);
  const right = actual.map(normalize);
  return left.length === right.length && new Set(left).size === new Set(right).size && left.every((value) => right.includes(value));
}

// ---- Kubernetes (7.4.3) ----

/**
 * The service account's RBAC role is the scope, so the namespace and service account are the source's and cannot be
 * asked for. Only the token audiences narrow: each one asked for must be one of the source's.
 */
function kubernetesScope(ceiling: Record<string, unknown>, want: Record<string, unknown>): Record<string, unknown> {
  for (const key of ['namespace', 'serviceAccount', 'server']) if (want[key] !== undefined) throw new ScopeRefused(`the Kubernetes ${key} is fixed by the source`);
  const extra = Object.keys(want).filter((k) => k !== 'audiences');
  if (extra.length) throw new ScopeRefused(`Kubernetes takes only audiences, not ${extra.join(', ')}`);
  const allowed = ceiling.audiences === undefined ? [] : strings(ceiling.audiences);
  if (!allowed) throw new ScopeRefused('the source audiences must be a list of strings');
  if (want.audiences === undefined) return allowed.length ? { audiences: [...allowed] } : {};
  const asked = strings(want.audiences);
  if (!asked) throw new ScopeRefused('audiences must be a list of strings');
  const outside = asked.filter((a) => !allowed.includes(a));
  if (outside.length) throw new ScopeRefused('an audience is outside the source');
  return asked.length ? { audiences: [...new Set(asked)] } : allowed.length ? { audiences: [...allowed] } : {};
}

// ---- GitHub ----

const GITHUB_LEVELS = ['read', 'write', 'admin'] as const;
type GithubLevel = (typeof GITHUB_LEVELS)[number];
const levelRank = (l: GithubLevel) => GITHUB_LEVELS.indexOf(l);
const REPO_NAME = /^[A-Za-z0-9._-]{1,100}$/;

function githubPermissions(v: unknown, what: string): Record<string, GithubLevel> | undefined {
  if (v === undefined) return undefined;
  if (!isRecord(v)) throw new ScopeRefused(`${what} permissions must be an object`);
  const out: Record<string, GithubLevel> = {};
  for (const [k, level] of Object.entries(v)) {
    if (!/^[a-z_]{1,64}$/.test(k) || !GITHUB_LEVELS.includes(level as GithubLevel)) throw new ScopeRefused(`${what} permission ${k} must be read, write or admin`);
    out[k] = level as GithubLevel;
  }
  return out;
}

function githubRepositories(v: unknown, what: string): string[] | undefined {
  if (v === undefined) return undefined;
  const list = strings(v);
  if (!list || !list.every((r) => REPO_NAME.test(r))) throw new ScopeRefused(`${what} repositories must be repository names`);
  // An empty list is everything to GitHub: it states no narrowing.
  return list.length ? list : undefined;
}

function githubScope(ceiling: Record<string, unknown>, want: Record<string, unknown>): Record<string, unknown> {
  const capPerms = githubPermissions(ceiling.permissions, 'the source');
  const capRepos = githubRepositories(ceiling.repositories, 'the source');
  const wantPerms = githubPermissions(want.permissions, 'the requested');
  const wantRepos = githubRepositories(want.repositories, 'the requested');
  let permissions = capPerms;
  if (wantPerms) {
    if (!capPerms) permissions = wantPerms;
    else {
      permissions = {};
      for (const [k, level] of Object.entries(wantPerms)) {
        const cap = capPerms[k];
        if (cap) permissions[k] = levelRank(level) <= levelRank(cap) ? level : cap;
      }
    }
    if (!Object.keys(permissions).length) throw new ScopeRefused('none of the requested GitHub permissions is within the source');
  }
  let repositories = capRepos;
  if (wantRepos) {
    if (!capRepos) repositories = wantRepos;
    else {
      const asked = new Set(wantRepos.map((r) => r.toLowerCase()));
      repositories = capRepos.filter((r) => asked.has(r.toLowerCase()));
    }
    if (!repositories.length) throw new ScopeRefused('none of the requested repositories is within the source');
  }
  return { ...(permissions ? { permissions } : {}), ...(repositories ? { repositories } : {}) };
}

// ---- AWS ----

const EXACT_ACTION = /^[A-Za-z0-9-]{1,64}:[A-Za-z0-9]{1,128}$/;
const IPV4_CIDR = /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?:\/(?:3[0-2]|[12]?\d))?$/;
const IPV6_CIDR = /^[0-9a-f:]{2,39}(?:\/(?:12[0-8]|1[01]\d|[1-9]?\d))?$/i;

/**
 * Does the IAM wildcard pattern `pattern` cover every string `candidate` can stand for? `*` in the pattern covers
 * any run of the candidate (its wildcards included), `?` one literal or `?`; a `*` in the candidate is covered only
 * by a `*` in the pattern, so `arn:aws:s3:::b/*` covers `arn:aws:s3:::b/prefix/*` and `a?c` does not cover `a*c`.
 */
export function globCovers(pattern: string, candidate: string, opts: { caseInsensitive?: boolean } = {}): boolean {
  const p = opts.caseInsensitive ? pattern.toLowerCase() : pattern;
  const c = opts.caseInsensitive ? candidate.toLowerCase() : candidate;
  if (p.length > 2_048 || c.length > 2_048) return false;
  // reach[j]: the pattern so far covers the candidate's first j characters.
  let reach = new Array<boolean>(c.length + 1).fill(false);
  reach[0] = true;
  for (let i = 0; i < p.length; i += 1) {
    const pc = p[i]!;
    const next = new Array<boolean>(c.length + 1).fill(false);
    if (pc === '*') {
      let any = false;
      for (let j = 0; j <= c.length; j += 1) {
        any ||= reach[j]!;
        next[j] = any;
      }
    } else {
      for (let j = 0; j < c.length; j += 1) {
        if (!reach[j]) continue;
        const cc = c[j]!;
        if (pc === '?' ? cc !== '*' : cc === pc && cc !== '*' && cc !== '?') next[j + 1] = true;
      }
    }
    reach = next;
  }
  return reach[c.length]!;
}

export interface SessionPolicyInput {
  actions: readonly string[];
  resources: readonly string[];
  conditions?: { sourceIp?: readonly string[] };
}

/** An IAM session policy (AssumeRole `Policy`) that allows exactly these actions on these resources. */
export function buildSessionPolicy(input: SessionPolicyInput): string {
  const sort = (xs: readonly string[]) => [...new Set(xs)].sort();
  const statement: Record<string, unknown> = { Effect: 'Allow', Action: sort(input.actions), Resource: sort(input.resources) };
  if (input.conditions?.sourceIp?.length) statement.Condition = { IpAddress: { 'aws:SourceIp': sort(input.conditions.sourceIp) } };
  return JSON.stringify({ Version: '2012-10-17', Statement: [statement] });
}

function awsSourceIps(opts: ScopeOptions): string[] | undefined {
  if (opts.sourceIpCondition !== true) return undefined;
  const ips = [...(opts.sourceIps ?? [])];
  if (!ips.length || !ips.every((ip) => IPV4_CIDR.test(ip) || IPV6_CIDR.test(ip))) throw new ScopeRefused('the source sets sourceIpCondition but lists no valid sourceIps (CIDRs)');
  return ips;
}

function awsScope(ceiling: Record<string, unknown>, want: Record<string, unknown>, opts: ScopeOptions): Record<string, unknown> {
  const capActions = strings(ceiling.actions);
  const capResources = strings(ceiling.resources);
  if ((ceiling.actions !== undefined && !capActions) || (ceiling.resources !== undefined && !capResources)) throw new ScopeRefused('the source\'s actions and resources must be lists of patterns');
  const capPolicy = str(ceiling.policy);
  const tags = isRecord(ceiling.tags) ? { tags: ceiling.tags } : {};
  const sourceIp = awsSourceIps(opts);
  const conditions = sourceIp ? { sourceIp } : undefined;
  const fits = (doc: string) => {
    if (doc.length > SESSION_POLICY_MAX_CHARS) throw new ScopeRefused(`the session policy is over ${SESSION_POLICY_MAX_CHARS} characters; narrow the call or the source's patterns`);
    return doc;
  };
  const wantActions = want.actions === undefined ? undefined : strings(want.actions);
  if (want.actions !== undefined && !wantActions) throw new ScopeRefused('the requested actions must be a list');
  if (wantActions?.length) {
    if (want.policy !== undefined) throw new ScopeRefused('ask for actions and resources, or a policy document, not both');
    if (!wantActions.every((a) => EXACT_ACTION.test(a))) throw new ScopeRefused('the requested actions must be exact IAM actions (service:Action), without wildcards');
    const wantResources = strings(want.resources);
    if (!wantResources?.length || !wantResources.every((r) => r === '*' || (r.startsWith('arn:') && r.length <= 2_048))) throw new ScopeRefused('the requested resources must be ARNs or *');
    if (!capActions && !capResources && capPolicy) throw new ScopeRefused('the source states its ceiling as a policy document, which cannot be narrowed per call; give it actions and resources patterns');
    for (const a of wantActions) if (capActions && !capActions.some((p) => globCovers(p, a, { caseInsensitive: true }))) throw new ScopeRefused(`${a} is outside the source's allowed actions`);
    for (const r of wantResources) if (capResources && !capResources.some((p) => globCovers(p, r))) throw new ScopeRefused(`${r} is outside the source's resources`);
    return { policy: fits(buildSessionPolicy({ actions: wantActions, resources: wantResources, conditions })), ...tags };
  }
  const wantPolicy = str(want.policy);
  if (want.policy !== undefined && !wantPolicy) throw new ScopeRefused('the requested policy must be a policy document');
  if (wantPolicy) {
    // A session policy only narrows the role; it cannot be checked against a narrower ceiling, nor take a condition.
    if (capActions || capResources || capPolicy) throw new ScopeRefused('the source has a narrower ceiling than its role, so a raw policy document cannot be checked against it; ask for actions and resources');
    if (sourceIp) throw new ScopeRefused('the source adds aws:SourceIp, which a raw policy document cannot carry; ask for actions and resources');
    return { policy: fits(wantPolicy), ...tags };
  }
  // Nothing asked: the ceiling itself (with its condition), or the role's own permissions.
  if (capActions || capResources) return { policy: fits(buildSessionPolicy({ actions: capActions ?? ['*'], resources: capResources ?? ['*'], conditions })), ...tags };
  if (capPolicy) {
    if (sourceIp) throw new ScopeRefused('the source adds aws:SourceIp, which its policy document cannot carry; give it actions and resources patterns');
    return { policy: capPolicy, ...tags };
  }
  return sourceIp ? { policy: fits(buildSessionPolicy({ actions: ['*'], resources: ['*'], conditions })), ...tags } : { ...tags };
}

// ---- OAuth ----

function oauthScope(ceiling: Record<string, unknown>, want: Record<string, unknown>): Record<string, unknown> {
  const capScope = str(ceiling.scope);
  const out: Record<string, unknown> = {};
  if (capScope) out.scope = capScope;
  const wantScope = want.scope === undefined ? undefined : str(want.scope);
  if (want.scope !== undefined && wantScope === undefined && want.scope !== '') throw new ScopeRefused('the requested scope must be a space-separated string');
  if (wantScope) {
    const allowed = new Set((capScope ?? '').split(/\s+/).filter(Boolean));
    const asked = [...new Set(wantScope.split(/\s+/).filter(Boolean))];
    const outside = asked.filter((s) => !allowed.has(s));
    if (outside.length) throw new ScopeRefused(capScope ? `scope ${outside.join(' ')} is outside the source's scope` : 'the source states no scope, so none can be requested');
    out.scope = asked.join(' ');
  }
  for (const key of ['audience', 'resource'] as const) {
    const cap = str(ceiling[key]);
    if (cap) out[key] = cap;
    if (want[key] !== undefined && want[key] !== cap) throw new ScopeRefused(`the requested ${key} must be the source's`);
  }
  // The token being exchanged (RFC 8693 subject_token) is an input to the exchange, not a permission.
  const subject = str(want.subjectToken);
  if (subject) out.subjectToken = subject;
  return out;
}
