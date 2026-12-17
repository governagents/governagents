/**
 * The production signal.
 *
 * Built-in heuristics read `prod`, `production` and `prd` in what a command
 * targets: kube contexts and namespaces, AWS profiles, Terraform workspaces
 * (and the Terraform directory and var files), Pulumi stacks, GCP projects,
 * Azure subscriptions, PaaS environments and apps, hosts (URLs, database
 * hosts, `ssh` targets, Docker hosts), env files and environment names
 * (`NODE_ENV`, `RAILS_ENV`, `--env`, `--stage`, …). A word is a marker when
 * one of its tokens is `prod`, `production` or `prd`, optionally followed by
 * digits (`prod-eu`, `db.prod.example.com`, `.env.production`, `prd01`), and
 * never by substring (`products`, `preprod`, `nonprod` are not markers).
 *
 * **A target that cannot be resolved counts as production**:
 *   - a variable or command substitution (`--context $CTX`, `psql
 *     $DATABASE_URL`, `DATABASE_URL=$X`), and an environment variable a
 *     wrapper sets without a value the classifier can see;
 *   - an implicit target, where the tool picks one the server cannot see: the
 *     current kube context, Terraform's workspace when none is selected (and
 *     the `default` workspace by name), and, by the same rule, the default
 *     AWS profile, GCP project, Azure subscription, Pulumi stack, Railway and
 *     Doppler environment, and Supabase's `--linked` project.
 * A database URL a tool reads from `.env` itself (Prisma, Drizzle) is not an
 * implicit target here: the hook reads `.env` and reports its production
 * signal as a local verdict (the `envSignals`), which can only add.
 *
 * `productionSignal(targets, opts)` judges targets; `productionTargets(n)`
 * finds them in a normalised command, following `export`, `cd`, `terraform
 * workspace select`, `kubectl config use-context` and sourced env files from
 * one segment to the next. `opts.markers` takes a tenant's own markers
 * (hosts, kube contexts, AWS accounts, Terraform workspaces, PaaS projects,
 * database hosts; 2b.2, `tenants.settings.production_markers`, read with
 * `productionMarkersFrom`), matched against the same credential-stripped
 * values the reasons show: a URL is its host, so a password the hook replaced
 * with its fingerprint token never takes part. Protected branches feed 2.2's
 * `git.force-push` and `git.history-rewrite` tiers, not this signal.
 *
 * Reasons never carry credentials: a URL is reduced to its host.
 *
 * Pure: imports only this directory's types, so `@swayantra/policy/commands`
 * stays free of Cedar.
 */
import type { NormalisedCommand, NormalisedSegment } from './normalise';

export const PRODUCTION_TARGET_KINDS = [
  'kube-context',
  'kube-namespace',
  'kubeconfig',
  'aws-profile',
  'aws-account',
  'gcp-project',
  'azure-subscription',
  'terraform-workspace',
  'pulumi-stack',
  'iac-dir',
  'config-file',
  'host',
  'database-url',
  'env-file',
  'environment',
  'paas-environment',
  'paas-project',
  'docker-context',
] as const;
export type ProductionTargetKind = (typeof PRODUCTION_TARGET_KINDS)[number];

export interface ProductionTarget {
  kind: ProductionTargetKind;
  /** The value as written; `""` when the tool picks it implicitly. */
  value: string;
  /** No value is given and the tool picks one the server cannot see (the current kube context, the default workspace). */
  implicit?: boolean;
  /** The value holds a variable or command substitution, or is set where the classifier cannot see it. */
  unresolved?: boolean;
  /** Where the target came from (`kubectl --context`, `AWS_PROFILE`, …). */
  source: string;
}

/** A tenant's own production markers (2b.2, `tenants.settings.production_markers`). Exact, case-insensitive; a host marker `*.example.com` also matches its subdomains. */
export interface ProductionMarkers {
  hosts?: readonly string[];
  kubeContexts?: readonly string[];
  awsAccounts?: readonly string[];
  terraformWorkspaces?: readonly string[];
  /** PaaS projects and apps (Vercel, Netlify, Fly, Heroku, Supabase, Firebase, Doppler, Railway environments); also GCP project ids, which Firebase projects are. */
  paasProjects?: readonly string[];
  /**
   * For 2.2's `git.force-push` and `git.history-rewrite` tiers ("critical on a protected branch"): `classifyCommand`
   * adds them to `ctx.git.protectedBranches` (`*` matches within one segment, `release/*`). Not read by the
   * production signal.
   */
  protectedBranches?: readonly string[];
  databaseHosts?: readonly string[];
}

/** The marker lists a tenant can set (2b.2), in the order the console shows them. */
export const PRODUCTION_MARKER_KINDS = ['hosts', 'kubeContexts', 'awsAccounts', 'terraformWorkspaces', 'paasProjects', 'protectedBranches', 'databaseHosts'] as const;
export type ProductionMarkerKind = (typeof PRODUCTION_MARKER_KINDS)[number];

/** At most `perKind` markers in each list, each at most `chars` characters (a DNS name's limit). */
export const PRODUCTION_MARKER_LIMITS = Object.freeze({ perKind: 100, chars: 253 });

const MARKER_UNSAFE = /[\s\u0000-\u001f\u007f]/;

/**
 * A tenant's markers from what is stored (`tenants.settings.production_markers`) or what the local profile carries:
 * lenient and total, because the pipeline reads it on every governed call and the hook on every event. Each known
 * list keeps its strings, trimmed, without empty ones, ones longer than `PRODUCTION_MARKER_LIMITS.chars` or with
 * whitespace or control characters, and duplicates (case-insensitively); at most `perKind` each. Lists that end
 * empty, and unknown keys, are left out. A marker only ever adds production, so dropping a bad entry is never a
 * loosening of what the tenant could have meant beyond that entry.
 */
export function productionMarkersFrom(raw: unknown): ProductionMarkers {
  const out: { -readonly [K in ProductionMarkerKind]?: string[] } = {};
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return out;
  for (const kind of PRODUCTION_MARKER_KINDS) {
    const list = (raw as Record<string, unknown>)[kind];
    if (!Array.isArray(list)) continue;
    const seen = new Set<string>();
    const kept: string[] = [];
    for (const v of list) {
      if (kept.length >= PRODUCTION_MARKER_LIMITS.perKind) break;
      if (typeof v !== 'string') continue;
      const m = v.trim();
      if (!m || m.length > PRODUCTION_MARKER_LIMITS.chars || MARKER_UNSAFE.test(m)) continue;
      const key = m.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      kept.push(m);
    }
    if (kept.length) out[kind] = kept;
  }
  return out;
}

/** True when any list holds a marker. */
export function hasProductionMarkers(markers: ProductionMarkers | undefined | null): boolean {
  return Boolean(markers) && PRODUCTION_MARKER_KINDS.some((k) => (markers![k]?.length ?? 0) > 0);
}

export interface ProductionOptions {
  markers?: ProductionMarkers;
}

export type ProductionWhy = 'marker' | 'tenant-marker' | 'unresolved' | 'implicit' | 'default-workspace';

export interface ProductionReason {
  kind: ProductionTargetKind;
  /** The value, with any URL reduced to its host; `""` for an implicit target. */
  value: string;
  why: ProductionWhy;
  source: string;
}

export interface ProductionSignal {
  /** A target carries a production marker, or cannot be resolved. This is the `command.production`. */
  production: boolean;
  /** At least one target cannot be resolved (a variable, an implicit context or workspace). */
  unresolved: boolean;
  reasons: ProductionReason[];
}

// ---------------------------------------------------------------------------
// Markers
// ---------------------------------------------------------------------------

const MARKER_TOKEN = /^(?:prod|production|prd)\d*$/;
const EXPANSION = /\$(?:[A-Za-z_{(@*#?!$0-9-])|`/;

/** The word carries a production marker: a token `prod`, `production` or `prd` (digits may follow), split at punctuation and at camel case. */
export function hasProductionMarker(value: string): boolean {
  return value
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .some((t) => MARKER_TOKEN.test(t));
}

/** The host of a URL or a `user@host:port` spec, lower-cased, with credentials, port and path removed; `""` when there is none. */
export function hostOf(spec: string): string {
  let s = spec.trim();
  const scheme = /^[a-z][a-z0-9+.-]*:\/\//i.exec(s);
  if (scheme) s = s.slice(scheme[0].length);
  s = s.replace(/[/?#].*$/, '');
  const at = s.lastIndexOf('@');
  if (at >= 0) s = s.slice(at + 1);
  if (s.startsWith('[')) return s.slice(1, s.indexOf(']') > 0 ? s.indexOf(']') : undefined).toLowerCase();
  // Multi-host URLs (`host1:5432,host2:5432`): keep them all, without ports.
  return s
    .split(',')
    .map((h) => h.replace(/:\d*$/, ''))
    .filter(Boolean)
    .join(',')
    .toLowerCase();
}

const URL_KINDS: ReadonlySet<ProductionTargetKind> = new Set(['host', 'database-url']);

function displayValue(t: ProductionTarget): string {
  if (t.implicit) return '';
  const v = URL_KINDS.has(t.kind) && !t.unresolved ? hostOf(t.value) : t.value;
  return v.length > 128 ? `${v.slice(0, 128)}…` : v;
}

function matchesMarker(list: readonly string[] | undefined, value: string, host: boolean): boolean {
  if (!list?.length || !value) return false;
  const v = value.toLowerCase();
  for (const m of list) {
    const k = m.toLowerCase().trim();
    if (!k) continue;
    if (k === v) return true;
    if (host && k.startsWith('*.') && (v.endsWith(k.slice(1)) || v === k.slice(2))) return true;
  }
  return false;
}

function tenantMarker(t: ProductionTarget, markers: ProductionMarkers | undefined): boolean {
  if (!markers || t.implicit || t.unresolved) return false;
  switch (t.kind) {
    case 'host':
      return hostOf(t.value).split(',').some((h) => matchesMarker(markers.hosts, h, true) || matchesMarker(markers.databaseHosts, h, true));
    case 'database-url':
      return hostOf(t.value).split(',').some((h) => matchesMarker(markers.databaseHosts, h, true) || matchesMarker(markers.hosts, h, true));
    case 'kube-context':
      return matchesMarker(markers.kubeContexts, t.value, false);
    case 'aws-account':
      return matchesMarker(markers.awsAccounts, t.value, false);
    case 'terraform-workspace':
      return matchesMarker(markers.terraformWorkspaces, t.value, false);
    case 'paas-project':
    case 'paas-environment':
    // 2b.2: a Firebase project is a GCP project, under the same id (`firebase -P x`, `gcloud --project x`).
    case 'gcp-project':
      return matchesMarker(markers.paasProjects, t.value, false);
    default:
      return false;
  }
}

/**
 * Judge targets: production when any carries a marker (built-in or the
 * tenant's), or cannot be resolved. Reasons are in target order, one per
 * production target.
 */
export function productionSignal(targets: readonly ProductionTarget[], opts: ProductionOptions = {}): ProductionSignal {
  const out: ProductionSignal = { production: false, unresolved: false, reasons: [] };
  for (const t of targets) {
    let why: ProductionWhy | undefined;
    if (t.unresolved || (!t.implicit && EXPANSION.test(t.value))) why = 'unresolved';
    else if (t.implicit) why = 'implicit';
    else if (t.kind === 'terraform-workspace' && t.value.toLowerCase() === 'default') why = 'default-workspace';
    else if (t.kind !== 'aws-account' && hasProductionMarker(URL_KINDS.has(t.kind) ? hostOf(t.value) || t.value : t.value)) why = 'marker';
    else if (tenantMarker(t, opts.markers)) why = 'tenant-marker';
    if (!why) continue;
    out.production = true;
    if (why !== 'marker' && why !== 'tenant-marker') out.unresolved = true;
    if (out.reasons.length < 32) out.reasons.push({ kind: t.kind, value: displayValue(t), why, source: t.source });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Finding targets in a command
// ---------------------------------------------------------------------------

/** Environment variables whose value names a target, by the kind it names. Values of other variables are never read (they may be secrets). */
export const PRODUCTION_ENV_VARS: Readonly<Record<string, ProductionTargetKind>> = {
  NODE_ENV: 'environment',
  RAILS_ENV: 'environment',
  RACK_ENV: 'environment',
  APP_ENV: 'environment',
  ENV: 'environment',
  ENVIRONMENT: 'environment',
  STAGE: 'environment',
  MIX_ENV: 'environment',
  FLASK_ENV: 'environment',
  DJANGO_ENV: 'environment',
  DJANGO_SETTINGS_MODULE: 'environment',
  ASPNETCORE_ENVIRONMENT: 'environment',
  DOTNET_ENVIRONMENT: 'environment',
  SPRING_PROFILES_ACTIVE: 'environment',
  DEPLOY_ENV: 'environment',
  TARGET_ENV: 'environment',
  VERCEL_ENV: 'environment',
  SST_STAGE: 'environment',
  SLS_STAGE: 'environment',
  RAILWAY_ENVIRONMENT: 'paas-environment',
  RAILWAY_ENVIRONMENT_NAME: 'paas-environment',
  DOPPLER_CONFIG: 'environment',
  DOPPLER_ENVIRONMENT: 'environment',
  AWS_PROFILE: 'aws-profile',
  AWS_DEFAULT_PROFILE: 'aws-profile',
  AWS_VAULT: 'aws-profile',
  KUBECONFIG: 'kubeconfig',
  HELM_KUBECONTEXT: 'kube-context',
  TF_WORKSPACE: 'terraform-workspace',
  PULUMI_STACK: 'pulumi-stack',
  CLOUDSDK_CORE_PROJECT: 'gcp-project',
  GOOGLE_CLOUD_PROJECT: 'gcp-project',
  GCLOUD_PROJECT: 'gcp-project',
  AZURE_SUBSCRIPTION_ID: 'azure-subscription',
  DATABASE_URL: 'database-url',
  DIRECT_URL: 'database-url',
  SHADOW_DATABASE_URL: 'database-url',
  POSTGRES_URL: 'database-url',
  POSTGRES_PRISMA_URL: 'database-url',
  MYSQL_URL: 'database-url',
  REDIS_URL: 'database-url',
  MONGODB_URI: 'database-url',
  MONGO_URL: 'database-url',
  SUPABASE_DB_URL: 'database-url',
  PGHOST: 'host',
  PGDATABASE: 'environment',
  MYSQL_HOST: 'host',
  REDIS_HOST: 'host',
  DB_HOST: 'host',
  DATABASE_HOST: 'host',
  DOCKER_HOST: 'host',
  DOCKER_CONTEXT: 'docker-context',
};

/** `--name value`, `--name=value`, `-x value` and `-xvalue` from raw words. */
function rawValues(argv: readonly string[], short: readonly string[], long: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const w = argv[i]!;
    if (w === '--') break;
    if (w.startsWith('--')) {
      const eq = w.indexOf('=');
      const name = eq < 0 ? w : w.slice(0, eq);
      if (!long.includes(name)) continue;
      if (eq >= 0) out.push(w.slice(eq + 1));
      else if (i + 1 < argv.length) out.push(argv[++i]!);
      continue;
    }
    for (const s of short) {
      if (w === s && i + 1 < argv.length) {
        out.push(argv[++i]!);
        break;
      }
      if (s.length === 2 && w.startsWith(s) && w.length > 2 && !w.startsWith('--')) {
        out.push(w.slice(2).replace(/^=/, ''));
        break;
      }
      // single-dash long options (`-chdir=x`, `-var-file x`)
      if (s.length > 2 && (w === s || w.startsWith(`${s}=`))) {
        if (w.startsWith(`${s}=`)) out.push(w.slice(s.length + 1));
        else if (i + 1 < argv.length) out.push(argv[++i]!);
        break;
      }
    }
  }
  return out;
}

const URI_OPERAND = /^(?:postgres(?:ql)?|mysql|mariadb|redis|rediss|mongodb(?:\+srv)?|sqlserver|clickhouse|cockroachdb):\/\//i;
const DB_PROGRAMS: ReadonlySet<string> = new Set([
  'psql', 'pg_dump', 'pg_dumpall', 'pg_restore', 'createdb', 'dropdb', 'vacuumdb', 'reindexdb', 'clusterdb', 'pgbench', 'pg_isready',
  'mysql', 'mariadb', 'mysqldump', 'mysqlpump', 'mydumper', 'mysqladmin', 'mariadb-dump', 'redis-cli', 'mongosh', 'mongo', 'mongodump', 'mongorestore', 'mongoexport',
  'mongoimport', 'clickhouse-client', 'cqlsh', 'usql', 'pgcli', 'mycli', 'litecli',
]);
const HTTP_PROGRAMS: ReadonlySet<string> = new Set(['curl', 'wget', 'http', 'https', 'xh', 'xhs', 'httpie', 'curlie']);
const KUBE_PROGRAMS: ReadonlySet<string> = new Set(['kubectl', 'oc', 'kubecolor']);
const KUBE_LOCAL = /^(?:config|completion|help|explain|kustomize|plugin|version)$/;
const HELM_LOCAL = /^(?:repo|version|template|lint|create|package|dependency|dep|search|show|inspect|completion|env|plugin|pull|verify|registry|help)$/;
const TF_STATE_SUBCOMMANDS = /^(?:apply|destroy|plan|import|state|refresh|taint|untaint|output|console|show|force-unlock|test)$/;
const PULUMI_STACK_SUBCOMMANDS = /^(?:up|update|destroy|preview|refresh|import|state|cancel|stack|config|watch)$/;
const AWS_LOCAL = /^(?:configure|help|--version|history)$/;
const AWS_PROGRAMS: ReadonlySet<string> = new Set(['aws', 'cdk', 'sam', 'serverless', 'sls', 'sst', 'copilot', 'eb', 'chalice', 'amplify']);
const GCP_PROGRAMS: ReadonlySet<string> = new Set(['gcloud', 'gsutil', 'bq']);
const GCP_LOCAL = /^(?:config|auth|components|info|help|version|init|topic|cheat-sheet|feedback)$/;
const AZ_LOCAL = /^(?:login|logout|account|configure|extension|version|help|config|upgrade|find|interactive|init|feedback)$/;
const RAILWAY_LOCAL = /^(?:login|logout|link|unlink|init|whoami|list|help|version|docs|completion|environment|open|status)$/;
const LOCAL_HOST = /^(?:localhost|127(?:\.\d+){3}|::1|0\.0\.0\.0|host\.docker\.internal)$/i;
const ENV_FILE_NAME = /(?:^|\/)(?:\.env(?:\.[^/]*)?|[^/]*\.env)$/i;

interface State {
  env: Map<string, string | null>;
  cwd?: string | null;
  tfWorkspace?: string | null;
  kubeContext?: string | null;
  pulumiStack?: string | null;
  gcpProject?: string | null;
  azSubscription?: string | null;
  railwayEnv?: string | null;
  envFiles: string[];
}

function words(seg: NormalisedSegment): string[] {
  return seg.args;
}

function sub(seg: NormalisedSegment): string {
  if (seg.subcommand) return seg.subcommand.split(' ')[0]!;
  return seg.operands[0] ?? '';
}

function valueTarget(kind: ProductionTargetKind, value: string, source: string): ProductionTarget {
  return { kind, value, source, ...(EXPANSION.test(value) ? { unresolved: true } : {}) };
}

/** Environment values a segment runs with: the parsed assignments, `env`/`sudo`/`cross-env` words, and `export`s earlier in the command. */
function envOf(seg: NormalisedSegment, state: State): Map<string, string | null> {
  const env = new Map(state.env);
  const firstWord = seg.origin.words[0];
  // The origin's assignments apply to the command it starts (and to what its wrappers run).
  if (firstWord) for (const a of seg.origin.assignments) env.set(a.name, a.value);
  for (const w of seg.wrapped) {
    if (w.name !== 'env' && w.name !== 'sudo' && w.name !== 'cross-env' && w.name !== 'doas') continue;
    for (const a of w.argv) {
      const m = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s.exec(a);
      if (m) env.set(m[1]!, m[2]!);
    }
  }
  // A name a wrapper or an outer string set whose value is not visible here.
  for (const name of seg.envPrefixNames) if (!env.has(name)) env.set(name, null);
  return env;
}

function segmentTargets(seg: NormalisedSegment, state: State, ctx: { cwd?: string }): ProductionTarget[] {
  const out: ProductionTarget[] = [];
  const p = seg.program;
  const argv = words(seg);
  const env = envOf(seg, state);
  const push = (t: ProductionTarget) => out.push(t);
  const pv = (kind: ProductionTargetKind, values: readonly string[], source: string) => {
    for (const v of values) push(valueTarget(kind, v, source));
  };

  // Environment variables that name a target.
  for (const [name, value] of env) {
    const kind = PRODUCTION_ENV_VARS[name];
    if (!kind) continue;
    if (value === null) push({ kind, value: '', unresolved: true, source: name });
    else if (value !== '') push(valueTarget(kind, value, name));
  }
  // `rails db:drop RAILS_ENV=production`, `make deploy ENV=prod`: variables given as operands.
  for (const o of seg.operands) {
    const m = /^([A-Z_][A-Z0-9_]*)=(.+)$/.exec(o);
    if (m && PRODUCTION_ENV_VARS[m[1]!]) push(valueTarget(PRODUCTION_ENV_VARS[m[1]!]!, m[2]!, `${m[1]} operand`));
  }
  for (const f of state.envFiles) push(valueTarget('env-file', f, 'sourced env file'));

  // Generic options many tools share.
  pv('environment', rawValues(argv, [], ['--env', '--environment', '--stage', '--target-env', '--deploy-env']), `${p} --env`);
  pv('env-file', rawValues(argv, [], ['--env-file', '--dotenv', '--dotenv-path']), `${p} --env-file`);
  pv('database-url', rawValues(argv, [], ['--database-url', '--db-url', '--from-url', '--to-url', '--shadow-database-url', '--connection-string']), `${p} --database-url`);

  // Wrappers that pick an environment.
  for (const w of seg.wrapped) {
    const wa = w.argv.slice(w.name.split(' ').length);
    if (w.name === 'railway run') {
      const e = rawValues(wa, ['-e'], ['--environment']);
      if (e.length) pv('paas-environment', e, 'railway run -e');
      else push({ kind: 'paas-environment', value: '', implicit: true, source: 'railway run' });
    } else if (w.name === 'doppler run') {
      const cfg = rawValues(wa, ['-c'], ['--config']);
      if (cfg.length) pv('environment', cfg, 'doppler run --config');
      else if (!env.has('DOPPLER_CONFIG')) push({ kind: 'environment', value: '', implicit: true, source: 'doppler run' });
      pv('paas-project', rawValues(wa, ['-p'], ['--project']), 'doppler run --project');
    } else if (w.name === 'op run') {
      pv('env-file', rawValues(wa, [], ['--env-file']), 'op run --env-file');
    } else if (w.name === 'aws-vault exec') {
      const profile = wa.find((a) => !a.startsWith('-'));
      if (profile) push(valueTarget('aws-profile', profile, 'aws-vault exec'));
    } else if (w.name === 'direnv exec') {
      const dir = wa.find((a) => !a.startsWith('-'));
      if (dir) push(valueTarget('iac-dir', dir, 'direnv exec'));
    } else {
      pv('env-file', rawValues(wa, [], ['--env-file']), `${w.name} --env-file`);
    }
  }

  // Where a wrapper runs the command.
  if (seg.remote) {
    const r = seg.remote;
    if (r.via === 'ssh' && r.target) push(valueTarget('host', r.target, 'ssh'));
    if (r.via === 'docker' && r.context) push(valueTarget(/^[a-z]+:\/\//i.test(r.context) ? 'host' : 'docker-context', r.context, 'docker --context'));
    if (r.via === 'kubectl') {
      if (r.context) push(valueTarget('kube-context', r.context, 'kubectl exec --context'));
      else if (state.kubeContext !== undefined) push(state.kubeContext === null ? { kind: 'kube-context', value: '', unresolved: true, source: 'kubectl config use-context' } : valueTarget('kube-context', state.kubeContext, 'kubectl config use-context'));
      else push({ kind: 'kube-context', value: '', implicit: true, source: 'kubectl exec' });
      if (r.namespace) push(valueTarget('kube-namespace', r.namespace, 'kubectl exec -n'));
    }
  }

  // Kubernetes.
  if (KUBE_PROGRAMS.has(p) || p === 'helm' || p === 'stern' || p === 'k9s' || p === 'kubectx' || p === 'kubens') {
    const helm = p === 'helm';
    const s = sub(seg);
    const contexts = helm ? rawValues(argv, [], ['--kube-context']) : [...seg.optionValues.filter((o) => o.flag === '--context').map((o) => o.value), ...(KUBE_PROGRAMS.has(p) ? [] : rawValues(argv, [], ['--context']))];
    pv('kube-namespace', helm || !KUBE_PROGRAMS.has(p) ? rawValues(argv, ['-n'], ['--namespace']) : seg.optionValues.filter((o) => o.flag === '--namespace').map((o) => o.value), `${p} --namespace`);
    pv('kubeconfig', rawValues(argv, [], ['--kubeconfig']), `${p} --kubeconfig`);
    pv('host', rawValues(argv, helm ? [] : ['-s'], ['--server', '--kube-apiserver']), `${p} --server`);
    const local = helm ? HELM_LOCAL.test(s) : KUBE_LOCAL.test(s) || p === 'kubectx' || p === 'kubens';
    if (contexts.length) pv('kube-context', contexts, `${p} --context`);
    else if (!local) {
      if (env.has('HELM_KUBECONTEXT') && helm) {
        // counted above as an environment target
      } else if (state.kubeContext !== undefined) push(state.kubeContext === null ? { kind: 'kube-context', value: '', unresolved: true, source: 'kubectl config use-context' } : valueTarget('kube-context', state.kubeContext, 'kubectl config use-context'));
      else push({ kind: 'kube-context', value: '', implicit: true, source: p });
    }
  }

  // Terraform, OpenTofu, Terragrunt.
  if (p === 'terraform' || p === 'tofu' || p === 'terragrunt') {
    const s = sub(seg);
    pv('iac-dir', rawValues(argv, ['-chdir'], ['--terragrunt-working-dir', '--working-dir']), `${p} -chdir`);
    pv('config-file', rawValues(argv, ['-var-file', '-backend-config'], ['--var-file']), `${p} -var-file`);
    for (const v of rawValues(argv, ['-var'], ['--var'])) {
      const m = /^(?:env|environment|stage|workspace)=(.*)$/i.exec(v);
      if (m) push(valueTarget('environment', m[1]!, `${p} -var`));
    }
    if (TF_STATE_SUBCOMMANDS.test(s)) {
      const dir = state.cwd ?? ctx.cwd;
      if (state.cwd === null) push({ kind: 'iac-dir', value: '', unresolved: true, source: 'cd' });
      else if (dir) push(valueTarget('iac-dir', dir, 'working directory'));
      if (env.has('TF_WORKSPACE')) {
        // counted with the environment variables
      } else if (state.tfWorkspace === null) push({ kind: 'terraform-workspace', value: '', unresolved: true, source: `${p} workspace select` });
      else if (state.tfWorkspace !== undefined) push(valueTarget('terraform-workspace', state.tfWorkspace, `${p} workspace select`));
      else push({ kind: 'terraform-workspace', value: '', implicit: true, source: `${p} ${s}` });
    }
  }

  // Pulumi.
  if (p === 'pulumi') {
    const s = sub(seg);
    const stacks = rawValues(argv, ['-s'], ['--stack']);
    if (stacks.length) pv('pulumi-stack', stacks, 'pulumi --stack');
    else if (PULUMI_STACK_SUBCOMMANDS.test(s) && !(s === 'stack' && /^(?:select|init|ls|list)$/.test(seg.operands[1] ?? '')) && !env.has('PULUMI_STACK')) {
      if (state.pulumiStack !== undefined) push(state.pulumiStack === null ? { kind: 'pulumi-stack', value: '', unresolved: true, source: 'pulumi stack select' } : valueTarget('pulumi-stack', state.pulumiStack, 'pulumi stack select'));
      else push({ kind: 'pulumi-stack', value: '', implicit: true, source: `pulumi ${s}` });
    }
  }

  // AWS and the tools built on its profiles.
  if (AWS_PROGRAMS.has(p)) {
    const s = sub(seg);
    const profiles = rawValues(argv, [], ['--profile', '--aws-profile']);
    const endpoints = rawValues(argv, [], ['--endpoint-url', '--endpoint']);
    pv('host', endpoints, `${p} --endpoint-url`);
    pv('environment', rawValues(argv, p === 'sls' || p === 'serverless' ? ['-s'] : [], []), `${p} -s`);
    const localEndpoint = endpoints.length > 0 && endpoints.every((e) => hostOf(e).split(',').every((h) => LOCAL_HOST.test(h)));
    if (profiles.length) pv('aws-profile', profiles, `${p} --profile`);
    else if (!env.has('AWS_PROFILE') && !env.has('AWS_DEFAULT_PROFILE') && !env.has('AWS_VAULT') && !seg.wrappers.includes('aws-vault exec') && !localEndpoint && !(p === 'aws' && AWS_LOCAL.test(s)) && s !== '--version' && s !== 'init') {
      push({ kind: 'aws-profile', value: '', implicit: true, source: p });
    }
    for (const o of seg.operands) {
      for (const m of o.matchAll(/arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:(\d{12}):/g)) push({ kind: 'aws-account', value: m[1]!, source: 'arn' });
    }
  }

  // Google Cloud.
  if (GCP_PROGRAMS.has(p)) {
    const s = sub(seg);
    const projects = rawValues(argv, [], ['--project']);
    if (projects.length) pv('gcp-project', projects, `${p} --project`);
    else if (!GCP_LOCAL.test(s) && !['CLOUDSDK_CORE_PROJECT', 'GOOGLE_CLOUD_PROJECT', 'GCLOUD_PROJECT'].some((n) => env.has(n))) {
      if (state.gcpProject !== undefined) push(state.gcpProject === null ? { kind: 'gcp-project', value: '', unresolved: true, source: 'gcloud config set project' } : valueTarget('gcp-project', state.gcpProject, 'gcloud config set project'));
      else push({ kind: 'gcp-project', value: '', implicit: true, source: p });
    }
  }

  // Azure.
  if (p === 'az') {
    const s = sub(seg);
    const subs = rawValues(argv, [], ['--subscription']);
    if (subs.length) pv('azure-subscription', subs, 'az --subscription');
    else if (!AZ_LOCAL.test(s) && !env.has('AZURE_SUBSCRIPTION_ID')) {
      if (state.azSubscription !== undefined) push(state.azSubscription === null ? { kind: 'azure-subscription', value: '', unresolved: true, source: 'az account set' } : valueTarget('azure-subscription', state.azSubscription, 'az account set'));
      else push({ kind: 'azure-subscription', value: '', implicit: true, source: 'az' });
    }
    pv('environment', rawValues(argv, ['-g'], ['--resource-group']), 'az --resource-group');
  }

  // PaaS.
  if (p === 'railway') {
    const s = sub(seg);
    const e = rawValues(argv, ['-e'], ['--environment']);
    if (e.length) pv('paas-environment', e, 'railway -e');
    else if (s !== 'run' && !RAILWAY_LOCAL.test(s) && !env.has('RAILWAY_ENVIRONMENT')) {
      if (state.railwayEnv !== undefined) push(state.railwayEnv === null ? { kind: 'paas-environment', value: '', unresolved: true, source: 'railway environment' } : valueTarget('paas-environment', state.railwayEnv, 'railway environment'));
      else push({ kind: 'paas-environment', value: '', implicit: true, source: `railway ${s}` });
    }
  }
  if (p === 'vercel' || p === 'netlify') {
    if (seg.flags.includes('--prod') || seg.flags.includes('--production')) push({ kind: 'environment', value: 'production', source: `${p} --prod` });
    pv('environment', rawValues(argv, [], ['--target', '--context']), `${p} --target`);
    pv('paas-project', rawValues(argv, [], ['--scope', '--site', '--project']), `${p} --scope`);
  }
  if (p === 'fly' || p === 'flyctl' || p === 'heroku') {
    pv('paas-project', rawValues(argv, ['-a'], ['--app']), `${p} --app`);
    if (p === 'heroku') pv('environment', rawValues(argv, ['-r'], ['--remote']), 'heroku --remote');
    else pv('config-file', rawValues(argv, ['-c'], ['--config']), `${p} --config`);
  }
  if (p === 'supabase') {
    pv('paas-project', rawValues(argv, [], ['--project-ref']), 'supabase --project-ref');
    if (seg.flags.includes('--linked') || argv.includes('--linked')) push({ kind: 'paas-project', value: '', implicit: true, source: 'supabase --linked' });
  }
  if (p === 'firebase') pv('paas-project', rawValues(argv, ['-P'], ['--project']), 'firebase --project');
  if (p === 'prisma' || p === 'drizzle-kit') {
    pv('database-url', rawValues(argv, [], ['--url']), `${p} --url`);
    pv('config-file', rawValues(argv, [], ['--schema', '--config']), `${p} --config`);
  }
  if (p === 'dotenv' || p === 'dotenvx') pv('env-file', rawValues(argv, ['-e', '-f'], ['--env-file']), `${p} -e`);

  // Databases.
  if (DB_PROGRAMS.has(p)) {
    const hosts = [...seg.optionValues.filter((o) => o.flag === '--host').map((o) => o.value), ...(p === 'psql' || p === 'mysql' || p === 'mariadb' ? [] : rawValues(argv, ['-h'], ['--host']))];
    pv('host', hosts, `${p} --host`);
    const dbnames = seg.optionValues.filter((o) => o.flag === '--dbname').map((o) => o.value);
    for (const v of [...dbnames, ...seg.operands, ...rawValues(argv, ['-u'], ['--uri', '--url'])]) {
      // A libpq keyword/value string names its host too (`"host=db.prod.example.com dbname=shop"`).
      const conninfo = /(?:^|\s)(?:host|hostaddr)\s*=\s*'?([^\s']+)/i.exec(v);
      if (conninfo && !URI_OPERAND.test(v)) push(valueTarget('host', conninfo[1]!, `${p} conninfo host=`));
      if (URI_OPERAND.test(v)) push(valueTarget('database-url', v, `${p} URI`));
      else if (EXPANSION.test(v)) push({ kind: 'database-url', value: v, unresolved: true, source: `${p} operand` });
    }
  }

  // HTTP clients: the host of each URL.
  if (HTTP_PROGRAMS.has(p)) {
    const urls = [...seg.operands, ...seg.optionValues.filter((o) => o.flag === '--url').map((o) => o.value)];
    for (const u of urls) {
      if (/^[a-z][a-z0-9+.-]*:\/\//i.test(u) || /^[a-z0-9.-]+\.[a-z]{2,}(?::\d+)?(?:\/|$)/i.test(u) || /^(?:localhost|\d+\.\d+\.\d+\.\d+)(?::\d+)?(?:\/|$)/.test(u)) push(valueTarget('host', u, `${p} URL`));
    }
  }
  if (p === 'scp' || p === 'rsync' || p === 'sftp') {
    for (const o of seg.operands) {
      const m = /^(?:[^@/:]+@)?([^/:@]+):/.exec(o);
      if (m && !/^[a-z]+:\/\//i.test(o)) push(valueTarget('host', m[1]!, `${p} remote`));
    }
  }
  if (p === 'docker' || p === 'podman') {
    pv('docker-context', seg.optionValues.filter((o) => o.flag === '--context').map((o) => o.value), `${p} --context`);
    pv('host', seg.optionValues.filter((o) => o.flag === '--host').map((o) => o.value), `${p} --host`);
  }
  return out;
}

function updateState(seg: NormalisedSegment, state: State): void {
  const p = seg.program;
  const ops = seg.operands;
  if (p === 'export' || p === 'declare' || p === 'typeset') {
    for (const o of ops) {
      const m = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s.exec(o);
      if (m) state.env.set(m[1]!, m[2]!);
    }
    for (const a of seg.origin.assignments) state.env.set(a.name, a.value);
  } else if (p === 'unset') for (const o of ops) state.env.delete(o);
  else if (p === 'cd' || p === 'pushd') {
    const d = ops[0];
    if (d === undefined) state.cwd = '~';
    else if (d === '-' || EXPANSION.test(d.replace(/^(?:~|\$HOME|\$\{HOME\})/, ''))) state.cwd = null;
    else state.cwd = d.startsWith('/') || d.startsWith('~') || state.cwd == null ? d : `${state.cwd}/${d}`;
  } else if (p === 'popd') state.cwd = null;
  else if ((p === 'terraform' || p === 'tofu' || p === 'terragrunt') && sub(seg) === 'workspace') {
    const verb = seg.subcommand ? ops[0] : ops[1];
    const name = seg.subcommand ? ops[1] : ops[2];
    if ((verb === 'select' || verb === 'new') && name !== undefined) state.tfWorkspace = EXPANSION.test(name) ? null : name;
  } else if (KUBE_PROGRAMS.has(p) && sub(seg) === 'config') {
    const i = ops.indexOf('use-context');
    if (i >= 0 && ops[i + 1] !== undefined) state.kubeContext = EXPANSION.test(ops[i + 1]!) ? null : ops[i + 1]!;
  } else if (p === 'kubectx' && ops[0] && !ops[0].startsWith('-')) state.kubeContext = ops[0] === '-' || EXPANSION.test(ops[0]) ? null : ops[0];
  else if (p === 'pulumi' && ops[0] === 'stack' && ops[1] === 'select' && ops[2]) state.pulumiStack = EXPANSION.test(ops[2]) ? null : ops[2];
  else if (p === 'gcloud' && ops[0] === 'config' && ops[1] === 'set' && ops[2] === 'project' && ops[3]) state.gcpProject = EXPANSION.test(ops[3]) ? null : ops[3];
  else if (p === 'az' && ops[0] === 'account' && ops[1] === 'set') {
    const s = rawValues(seg.args, ['-s'], ['--subscription'])[0];
    if (s) state.azSubscription = EXPANSION.test(s) ? null : s;
  } else if (p === 'railway' && ops[0] === 'environment' && ops[1]) state.railwayEnv = EXPANSION.test(ops[1]) ? null : ops[1];
  else if ((p === 'source' || p === '.') && ops[0] && ENV_FILE_NAME.test(ops[0])) state.envFiles.push(ops[0]);
}

/**
 * The production targets of a normalised command, segment by segment.
 * `ctx.cwd` (the hook's working directory) is a Terraform target, because a
 * directory-per-environment layout (`envs/prod`) names the environment.
 */
export function productionTargets(n: NormalisedCommand, ctx: { cwd?: string } = {}): ProductionTarget[] {
  const state: State = { env: new Map(), envFiles: [] };
  const out: ProductionTarget[] = [];
  for (const seg of n.segments) {
    for (const t of segmentTargets(seg, state, ctx)) if (out.length < 256) out.push(t);
    updateState(seg, state);
  }
  return out;
}

/** `productionSignal(productionTargets(n, ctx), opts)`: the production signal of a normalised command. */
export function commandProductionSignal(n: NormalisedCommand, opts: ProductionOptions & { cwd?: string } = {}): ProductionSignal {
  return productionSignal(productionTargets(n, { cwd: opts.cwd }), opts);
}
