/**
 * Permanent deletion: which governed calls delete
 * data for good, what kind of resource they delete and in which environment.
 *
 * A call is a permanent deletion when the classifier raised one of `PERMANENT_DELETION_RISK_IDS` (the risk catalog's
 * deletes of databases, buckets, repositories, Kubernetes objects, cloud resources, hosted services, backups and
 * infrastructure). Local files (`fs.delete-recursive`) are not: a workspace's own files are the agent's daily work,
 * and the critical packs already guard deletes outside it. The tenant's deletion policy
 * (`packages/tenant/src/deletion-policy.ts`) decides what such a call needs; the pipeline's overrides step applies it.
 *
 * Pure: reads the classifier output and the command text only.
 */
import type { ClassifierOutput } from './contract';

/** The resource types the deletion policy names (the maintainers' examples, plus the other catalog deletes). */
export const DELETION_RESOURCE_TYPES = ['database', 'storage', 'repository', 'kubernetes', 'cloud', 'service', 'backup', 'infrastructure'] as const;
export type DeletionResourceType = (typeof DELETION_RESOURCE_TYPES)[number];

/** The environments the deletion policy names. `unknown` is a non-production target no word in the command names. */
export const DELETION_ENVIRONMENTS = ['production', 'staging', 'test', 'development', 'unknown'] as const;
export type DeletionEnvironment = (typeof DELETION_ENVIRONMENTS)[number];

export function isDeletionResourceType(v: unknown): v is DeletionResourceType {
  return typeof v === 'string' && (DELETION_RESOURCE_TYPES as readonly string[]).includes(v);
}

export function isDeletionEnvironment(v: unknown): v is DeletionEnvironment {
  return typeof v === 'string' && (DELETION_ENVIRONMENTS as readonly string[]).includes(v);
}

/** Risk ids that delete data for good, and the resource type each one deletes (`cloud.delete` is refined below). */
export const PERMANENT_DELETION_RISK_IDS: Readonly<Record<string, DeletionResourceType>> = Object.freeze({
  'db.drop': 'database',
  'db.truncate': 'database',
  'db.delete-unbounded': 'database',
  'db.reset': 'database',
  'k8s.delete': 'kubernetes',
  'cloud.delete': 'cloud',
  'paas.delete': 'service',
  'backup.delete': 'backup',
  'iac.destroy': 'infrastructure',
});

/** Programs and words whose cloud delete is a storage delete (buckets and objects). */
const STORAGE_WORDS = /\b(?:s3|s3api|gsutil|storage|blob|r2|b2)\b/;
/** `gh repo delete`: the catalog files it under `repo.exposure`. */
const REPO_DELETE = /\brepo\s+delete\b/;

const ENVIRONMENT_WORDS: ReadonlyArray<[DeletionEnvironment, RegExp]> = [
  ['staging', /(?:^|[^a-z0-9])(?:staging|stage|stg|preprod|pre-prod|uat)(?:[^a-z0-9]|$)/],
  ['test', /(?:^|[^a-z0-9])(?:test|testing|qa|ci)(?:[^a-z0-9]|$)/],
  ['development', /(?:^|[^a-z0-9])(?:dev|development|local|localhost|sandbox|127\.0\.0\.1)(?:[^a-z0-9]|$)/],
];

/** The environment a call targets: production when the classifier says so (a production marker or an unresolved target), else the first environment word in the command. */
export function deletionEnvironmentOf(production: boolean, command: string | null | undefined): DeletionEnvironment {
  if (production) return 'production';
  const text = (command ?? '').toLowerCase();
  for (const [env, re] of ENVIRONMENT_WORDS) if (re.test(text)) return env;
  return 'unknown';
}

export interface PermanentDeletion {
  resourceType: DeletionResourceType;
  environment: DeletionEnvironment;
  /** The deletion risk ids the call raised, sorted. */
  riskIds: string[];
  /** The resource the command names, as plain words (the delete's operands), for legal-hold matching; capped. */
  targets: string[];
  /**
   * True when the deletion's targets cannot be read in full: none named, a computed one (`$B`, a
   * backtick), or a container-level delete (a namespace, a schema, a whole database, `--all`, a label selector,
   * `terraform destroy`). A legal hold of its resource type then matches it: a hold fails closed.
   */
  unresolved: boolean;
}

/** Every risk id the call raised, command and file, at any tier. */
function allRiskIds(c: Pick<ClassifierOutput, 'command' | 'file'>): string[] {
  return [...new Set([...(c.command?.riskIds ?? []), ...(c.file?.riskIds ?? [])])].sort();
}

/**
 * The words a deletion names, lower-cased and capped: what a legal hold's pattern is matched against. Read the way a
 * shell and SQL read them: split on whitespace, `;`, `,` and parentheses, quotes stripped, the value
 * of a `--flag=value` kept, flags without one dropped. `DROP TABLE IF EXISTS orders,customers;` names `orders` and
 * `customers`; `--bucket=evidence-2024` names `evidence-2024`; `public.customers` matches `customers` (the hold
 * matcher splits on `.`, `/` and `:`).
 */
export function deletionTargetsOf(command: string | null | undefined): string[] {
  const words = (command ?? '')
    .split(/[\s;,()]+/)
    .map((w) => w.replace(/^[\'"`]+|[\'"`]+$/g, ''))
    .map((w) => (w.startsWith('-') ? (w.includes('=') ? w.slice(w.indexOf('=') + 1).replace(/^[\'"`]+|[\'"`]+$/g, '') : '') : w))
    .filter((w) => w.length > 0);
  return [...new Set(words.slice(1).map((w) => w.toLowerCase()))].slice(0, 64);
}

/** SQL and CLI words that name no resource of their own (so a delete naming only these names nothing). */
const NOT_TARGETS = new Set(['drop', 'table', 'tables', 'if', 'exists', 'cascade', 'restrict', 'truncate', 'delete', 'from', 'where', 'database', 'schema', 'only', 'rb', 'rm', 's3', 's3api', 'delete-bucket', 'delete-object', 'delete-objects', 'ns', 'namespace', 'namespaces', 'destroy', 'apply', 'kubectl', 'oc', 'aws', 'gsutil', 'psql', 'mysql', 'terraform', 'tofu', 'pulumi', 'gh', 'repo', 'api', 'curl', '-c', 'c', 'e', 'sudo', 'all', 'yes', 'force', 'recursive', 'true', 'false']);

/** Container-level deletes: the delete reaches everything inside, so no target list is complete. */
const CONTAINER_DELETE = [
  /\bdrop\s+(?:schema|database)\b/,
  /\b(?:kubectl|oc)\b[^|;&]*\bdelete\s+(?:ns|namespaces?)\b/,
  /\b(?:kubectl|oc)\b[^|;&]*\bdelete\b[^|;&]*(?:\s--all\b|\s-l\b|\s-l\S|\s--selector\b)/,
  /\b(?:terraform|tofu)\s+(?:destroy|apply\s+(?:-auto-approve\s+)?-destroy)\b/,
  /\bpulumi\s+destroy\b/,
  /\s--all(?:\s|$)/,
];

/** A GitHub API repository delete: `gh api -X DELETE repos/o/r`, an HTTP DELETE to `api.github.com/repos/o/r`. */
const GH_API_REPO_DELETE = /\bgh\s+api\b(?=[^|;&]*(?:-X\s*DELETE|--method[=\s]+DELETE))[^|;&]*\s\/?repos\/([^/\s]+)\/([^/\s?]+)(?:\s|$)/i;

/**
 * The permanent deletion this call is, or null. The resource type is the first deletion id's in catalog order, with
 * `cloud.delete` refined to `storage` for buckets and objects; `gh repo delete` and a GitHub API repository delete
 * (`gh api -X DELETE repos/o/r`, an HTTP DELETE to `api.github.com/repos/o/r`) are repositories. `command` is the shell
 * text, or for another surface the text of its arguments (an MCP tool's SQL, an egress URL).
 */
export function permanentDeletionOf(c: Pick<ClassifierOutput, 'command' | 'file'>, command: string | null | undefined): PermanentDeletion | null {
  const ids = allRiskIds(c);
  const text = (command ?? '').toLowerCase();
  const deletes = ids.filter((id) => id in PERMANENT_DELETION_RISK_IDS);
  const programs = c.command?.programs ?? [];
  const repoDelete = ids.includes('repo.exposure') && programs.includes('gh') && REPO_DELETE.test(text);
  const http = c.command?.http;
  const apiRepo = GH_API_REPO_DELETE.exec(command ?? '');
  const httpRepo = http && http.method === 'DELETE' && http.host.toLowerCase() === 'api.github.com' ? /^\/repos\/([^/]+)\/([^/?#]+)\/?$/.exec(http.path) : null;
  const apiRepoDelete = apiRepo ?? httpRepo;
  if (!deletes.length && !repoDelete && !apiRepoDelete) return null;
  let resourceType: DeletionResourceType;
  if (repoDelete || (apiRepoDelete && !deletes.length)) resourceType = 'repository';
  else {
    const order = Object.keys(PERMANENT_DELETION_RISK_IDS);
    const first = [...deletes].sort((a, b) => order.indexOf(a) - order.indexOf(b))[0]!;
    resourceType = PERMANENT_DELETION_RISK_IDS[first]!;
    if (resourceType === 'cloud' && STORAGE_WORDS.test(text)) resourceType = 'storage';
  }
  const targets = deletionTargetsOf(command);
  if (apiRepoDelete) targets.push(`${apiRepoDelete[1]!}/${apiRepoDelete[2]!}`.toLowerCase(), apiRepoDelete[2]!.toLowerCase());
  const named = targets.filter((t) => !NOT_TARGETS.has(t) && !/^(?:select|with|insert|update|alter|create)$/.test(t));
  const computed = /[$`]|\$\(/.test(command ?? '');
  const unresolved = named.length === 0 || computed || CONTAINER_DELETE.some((re) => re.test(text));
  return {
    resourceType,
    environment: deletionEnvironmentOf(c.command?.production === true, command),
    riskIds: repoDelete ? [...deletes, 'repo.exposure'].sort() : deletes,
    targets: [...new Set(targets)].slice(0, 64),
    unresolved,
  };
}

/**
 * Whether a legal hold's pattern matches one of the deletion's targets. A pattern is a case-insensitive glob over one
 * word (`*` any run of characters, `?` one): `prod-*`, `customers`, `s3://evidence-*`. An empty pattern matches
 * nothing.
 */
export function holdPatternMatches(pattern: string, targets: readonly string[]): boolean {
  const p = pattern.trim().toLowerCase();
  if (!p) return false;
  const re = new RegExp(`^${p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')}$`);
  return targets.some((t) => re.test(t.toLowerCase()) || t.toLowerCase().split(/[/:.]/).some((part) => part && re.test(part)));
}

/**
 * The safety net for an automatic permanent deletion (the deletion policy's `backup-first`): a step the agent can take
 * first so the data can come back. A concrete command where one can be named from the delete itself (a Kubernetes
 * object's manifest, a bucket's copy), else plain guidance. Advice only: it warns and never blocks.
 */
export function deletionSafetyNetHint(deletion: Pick<PermanentDeletion, 'resourceType'>, command: string | null | undefined): string {
  const words = (command ?? '').trim().split(/\s+/);
  const plain = words.every((w) => /^[A-Za-z0-9_./:=@,+-]+$/.test(w));
  if (plain && /(?:^|\/)(?:kubectl|oc)$/.test(words[0] ?? '') && words[1] === 'delete' && words[2] && words[3] && !words[2].startsWith('-') && !words[3].startsWith('-')) {
    const ns = words.indexOf('-n') > 0 ? ['-n', words[words.indexOf('-n') + 1]!] : words.indexOf('--namespace') > 0 ? ['--namespace', words[words.indexOf('--namespace') + 1]!] : [];
    return `back up first: mkdir -p .swayantra-trash && ${words[0]} get ${words[2]} ${words[3]} ${ns.join(' ')} -o yaml > .swayantra-trash/${words[2]}-${words[3]}.yaml`.replace(/\s+/g, ' ');
  }
  if (plain && /(?:^|\/)aws$/.test(words[0] ?? '') && words[1] === 's3' && (words[2] === 'rb' || words[2] === 'rm')) {
    const target = words.slice(3).find((w) => w.startsWith('s3://'));
    if (target) return `back up first: aws s3 sync ${target} .swayantra-trash/${target.slice(5).replace(/[^A-Za-z0-9._-]/g, '_')}`;
  }
  const what: Record<DeletionResourceType, string> = {
    database: 'dump or snapshot the database or table',
    storage: 'copy the bucket or objects somewhere safe',
    repository: 'archive the repository or push a mirror',
    kubernetes: 'save the objects\' manifests',
    cloud: 'snapshot or export the resource',
    service: 'export the service\'s data and settings',
    backup: 'confirm another backup remains',
    infrastructure: 'save the state and a plan of what will be destroyed',
  };
  return `back up first: ${what[deletion.resourceType]} before deleting; Govern Agents could not make the copy for you`;
}
