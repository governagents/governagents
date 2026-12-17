/**
 * Credential intents ("Issuance is bound to the action": "Intents come from
 * the 2.1 sub-classifiers: git remote to source and repo, `aws --profile`, `kubectl --context`, the `psql` host and
 * the `curl` host").
 *
 * `extractCredentialIntents(classified, ecdTargets)` says which provider targets a command reaches, so the lease step
 * (packages/mcp-gateway/src/steps/lease.ts) opens leases only for credential sources that serve them:
 *
 *   - `git`: host, owner, repo and `fetch | push`, from the remote URL in the argv or the push remote
 *     (`git.pushRemote`, `git.pushUrl` in the `ecd1` display values);
 *   - `aws`: the profile, the service, the operation and the IAM actions and resource ARNs it needs
 *     (`../aws-actions.ts`), from `--profile` or the `aws.profile` / `env.AWS_PROFILE` display value and the argv;
 *   - `kube`: context, namespace, verb and resource, from `--context` or the resolved context (`kube.context`);
 *   - `postgres`: host, port and database, from the `psql` / `pg_dump` arguments or the `env.DATABASE_URL`,
 *     `env.PGHOST`, `env.PGPORT` and `env.PGDATABASE` display values;
 *   - `http`: host, method, path and GraphQL operations, from `curl`, `wget`, HTTPie and `xh` through the HTTP
 *     sub-classifier (`./http.ts`), a web fetch's request from the classifier output, or an explicit Docker
 *     pull/push image (registry host and `/v2/<repository>`, GET/PUT respectively).
 *
 * Only display values, credentials stripped (§4): a URL's user, password, query and fragment never reach an intent.
 * An unresolvable target yields no intent: a word the shell expands at run time (`git push $REMOTE`,
 * `aws s3 cp f s3://$B/k`), a remote other than the one the digest resolved, a `cd` or `git -C` before the command
 * (the digest was computed for the event's directory), a display value the hook cut short, an opaque command. An
 * AWS call with no exact IAM action yields none either: no lease opens, and the helper refuses
 * with `aws-action-unknown` later (7.3.2).
 *
 * Pure and Cedar-free (this subpath, `./index.ts`): it imports this directory and `../aws-actions.ts` only.
 */
import type { ClassifierOutput } from '../contract';
import { awsCliActions, parseAwsCli } from '../aws-actions';
import { classifyHttpCommand } from './http';
import { normalise, type NormalisedSegment } from './normalise';
import { parseCommand } from './parse';

export type CredentialIntent = GitIntent | AwsIntent | KubeIntent | PostgresIntent | HttpIntent;
export type CredentialIntentKind = CredentialIntent['kind'];

interface IntentBase {
  /** The segment of the command the intent comes from (`-1` for a web fetch, which has no command). */
  segment: number;
}

export interface GitIntent extends IntentBase {
  kind: 'git';
  /** Lower case, no port. */
  host: string;
  /** The account (`acme`), or the group path for hosts that nest them (`group/sub`). */
  owner: string;
  repo: string;
  op: 'fetch' | 'push';
  /**
   * The push is a pull request merge by `gh pr merge` on one named repository (`--repo
   * owner/repo`, or the pull request's URL). GitHub merges it, so the credential also needs the pull request
   * (`neededScopeFor`). Absent for a git command.
   */
  via?: 'gh-pr-merge';
}

export interface AwsIntent extends IntentBase {
  kind: 'aws';
  /** The AWS profile the call runs under (display value). */
  profile: string;
  /** `""` when neither the call nor the profile names one. */
  region: string;
  /** The profile's role account, `""` when unknown. */
  account: string;
  service: string;
  operation: string;
  /** Exact IAM actions (`s3:PutObject`). */
  actions: string[];
  /** Resource ARNs (`arn:aws:s3:::b/k`), `*` where the service's resources are not derived. */
  resources: string[];
}

export interface KubeIntent extends IntentBase {
  kind: 'kube';
  context: string;
  /** `""` when the call and the context name none. */
  namespace: string;
  verb: string;
  /** `""` for a verb without one (`kubectl version`). */
  resource: string;
  name: string;
}

export interface PostgresIntent extends IntentBase {
  kind: 'postgres';
  host: string;
  port: number;
  /** `""` when not named. */
  database: string;
}

export interface HttpIntent extends IntentBase {
  kind: 'http';
  host: string;
  method: string;
  path: string;
  graphqlOperations: string[];
}

/** The `ecd1` digest's display values (`ExecutionContextDigest.display`): credential-stripped, by part name. */
export type EcdTargets = Readonly<Record<string, string>>;

/** What a call carries for intent extraction: its command (or segments already normalised) and its classifier output. */
export interface IntentSource {
  /** The command the call runs, as text or argv. */
  command?: string | readonly string[] | null;
  /** The command's normalised segments, when the caller has them (they are not re-read). */
  segments?: readonly NormalisedSegment[];
  /** The classifier output: a web fetch's request is its `command.http`. */
  output?: Pick<ClassifierOutput, 'op' | 'command'> | null;
}

/** At most this many intents per call. */
export const MAX_CREDENTIAL_INTENTS = 16;

/** A word as the intents read it. */
interface Word {
  value: string;
  raw: string;
  dynamic: boolean;
}

function wordsOf(seg: NormalisedSegment): Word[] {
  return seg.words.map((w) => ({ value: w.value, raw: w.raw, dynamic: w.expansions.length > 0 || w.glob }));
}

/** A display value the hook kept whole (`ecd.ts` cuts long ones with an ellipsis); null otherwise. */
function shown(t: EcdTargets, name: string): string | null {
  const v = t[name];
  if (typeof v !== 'string') return null;
  const s = v.trim();
  if (!s || s.endsWith('…')) return null;
  return s;
}

/** A display value naming exactly one target (the digest joins several with `, `). */
function single(t: EcdTargets, name: string): string | null {
  const v = shown(t, name);
  return v && !v.includes(',') ? v : null;
}

const HOST_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)*$|^\[[0-9a-f:.]+\]$/;
const PATH_PART_RE = /^[A-Za-z0-9._-]{1,100}$/;

/** A host as written, lower case, if it is one. */
function hostOf(raw: string): string | null {
  const h = raw.trim().toLowerCase().replace(/\.$/, '');
  return h && h.length <= 253 && HOST_RE.test(h) ? h : null;
}

/**
 * A git remote URL's host, owner and repository, credentials stripped (`https://user:token@github.com/acme/api.git`,
 * `ssh://git@github.com/acme/api.git`, `git@github.com:acme/api.git` and the digest's stripped `github.com:acme/api`).
 * Null for a local path, a `file://` URL or anything else.
 */
export function parseGitRemote(url: string): { host: string; owner: string; repo: string } | null {
  const v = url.trim();
  let host: string | null = null;
  let path = '';
  const scheme = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)(\/[^?#]*)?/i.exec(v);
  if (scheme) {
    if (!/^(?:https?|ssh|git|git\+ssh|ssh\+git)$/i.test(scheme[1]!)) return null;
    const authority = scheme[2]!.slice(scheme[2]!.lastIndexOf('@') + 1);
    host = hostOf(authority.replace(/:\d+$/, ''));
    path = scheme[3] ?? '';
  } else {
    const scp = /^(?:[^@/\s]+@)?([^:/\s]{2,}):(?!\/\/)([^?#\s]+)$/.exec(v);
    if (!scp) return null;
    host = hostOf(scp[1]!);
    path = scp[2]!;
  }
  if (!host) return null;
  const parts = path.replace(/^\/+|\/+$/g, '').replace(/\.git$/i, '').split('/').filter(Boolean);
  if (parts.length < 2 || !parts.every((p) => PATH_PART_RE.test(p) && p !== '.' && p !== '..')) return null;
  return { host, owner: parts.slice(0, -1).join('/'), repo: parts.at(-1)! };
}

/** git's global options that take a value (`git -C dir`, `git -c k=v`). */
const GIT_GLOBAL_VALUE = new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--exec-path', '--config-env', '--super-prefix', '--list-cmds', '--attr-source']);
/** Global options that point git at another repository than the one the digest read. */
const GIT_OTHER_REPO = new Set(['-C', '--git-dir', '--work-tree']);
/** Options that take a value, per network subcommand (anything else starting with `-` is a flag). */
const GIT_SUB_VALUE: Readonly<Record<string, ReadonlySet<string>>> = {
  push: new Set(['--repo', '-o', '--push-option', '--receive-pack', '--exec']),
  fetch: new Set(['--depth', '--deepen', '--shallow-since', '--shallow-exclude', '-j', '--jobs', '--upload-pack', '--refmap', '-o', '--server-option', '--negotiation-tip', '--filter']),
  pull: new Set(['--depth', '--deepen', '--shallow-since', '--shallow-exclude', '-j', '--jobs', '--upload-pack', '-o', '--server-option', '-s', '--strategy', '-X', '--strategy-option', '--negotiation-tip']),
  'ls-remote': new Set(['--upload-pack', '-o', '--server-option', '--sort']),
  clone: new Set(['-b', '--branch', '--depth', '-o', '--origin', '--reference', '--reference-if-able', '--separate-git-dir', '-c', '--config', '--filter', '--template', '-u', '--upload-pack', '-j', '--jobs', '--server-option', '--bundle-uri', '--shallow-since', '--shallow-exclude', '--revision']),
};
/** `git <sub>` to what it does over the network. */
const GIT_NETWORK: Readonly<Record<string, 'fetch' | 'push'>> = { push: 'push', fetch: 'fetch', pull: 'fetch', 'ls-remote': 'fetch', clone: 'fetch' };

/** The operands of a subcommand (options and their values skipped); `--repo=<r>` / `--repo <r>` is returned as `repo`. */
function subOperands(words: readonly Word[], values: ReadonlySet<string>): { operands: Word[]; repo: Word | null } {
  const operands: Word[] = [];
  let repo: Word | null = null;
  for (let i = 0; i < words.length; i += 1) {
    const w = words[i]!;
    if (w.value === '--') { operands.push(...words.slice(i + 1)); break; }
    if (w.value.startsWith('-') && w.value.length > 1) {
      const eq = w.value.indexOf('=');
      const name = eq > 0 ? w.value.slice(0, eq) : w.value;
      if (name === '--repo') repo = eq > 0 ? { ...w, value: w.value.slice(eq + 1) } : words[i + 1] ?? null;
      if (eq < 0 && values.has(name)) i += 1;
      continue;
    }
    operands.push(w);
  }
  return { operands, repo };
}

function looksLikeUrl(v: string): boolean {
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(v) || /^(?:[^@/\s]+@)?[^:/\s]{2,}:(?!\/\/)[^\s]+\/[^\s]+$/.test(v);
}

function gitIntent(seg: NormalisedSegment, index: number, t: EcdTargets, movedBefore: boolean): GitIntent | null {
  const words = wordsOf(seg).slice(1);
  let otherRepo = false;
  let at = 0;
  for (; at < words.length; at += 1) {
    const w = words[at]!;
    if (!w.value.startsWith('-')) break;
    const name = w.value.includes('=') ? w.value.slice(0, w.value.indexOf('=')) : w.value;
    if (GIT_OTHER_REPO.has(name)) otherRepo = true;
    if (GIT_GLOBAL_VALUE.has(name) && !w.value.includes('=')) at += 1;
  }
  const sub = words[at];
  if (!sub || sub.dynamic) return null;
  const op = GIT_NETWORK[sub.value];
  if (!op) return null;
  const { operands, repo } = subOperands(words.slice(at + 1), GIT_SUB_VALUE[sub.value] ?? new Set());
  const target = repo ?? operands[0] ?? null;
  if (target?.dynamic) return null;
  let url: string | null = null;
  if (target && looksLikeUrl(target.value)) url = target.value;
  else {
    if (sub.value === 'clone') return null;
    // A remote name: only the one the digest resolved, for the repository the digest read.
    if (otherRepo || movedBefore) return null;
    const pushRemote = single(t, 'git.pushRemote');
    const upstream = single(t, 'git.upstream');
    const named = target?.value ?? (op === 'push' ? pushRemote : (upstream ? upstream.split('/')[0]! : 'origin'));
    if (!named || named !== pushRemote) return null;
    url = shown(t, 'git.pushUrl');
  }
  const parsed = url ? parseGitRemote(url) : null;
  return parsed ? { kind: 'git', segment: index, ...parsed, op } : null;
}

/** `gh pr merge` flags that take a value (gh 2.x manual); `-R`/`--repo` names the repository. */
const GH_PR_MERGE_VALUE = new Set(['-b', '--body', '-F', '--body-file', '-t', '--subject', '--match-head-commit', '-A', '--author-email', '-R', '--repo']);
const GH_NAME = /^[A-Za-z0-9_.-]{1,100}$/;

/**
 * `gh pr merge [<number> | <url> | <branch>] --repo [HOST/]OWNER/REPO …`, or with the pull
 * request's URL, is a push to that one repository. Without a named repository (gh would read the working
 * directory's remote) the target is not resolved, and no intent is read: the helper then refuses, never a wider grant.
 */
function ghPrMergeIntent(seg: NormalisedSegment, index: number): GitIntent | null {
  const words = wordsOf(seg).slice(1);
  if (words.some((w) => w.dynamic)) return null;
  const operands: string[] = [];
  let repoFlag: string | null = null;
  for (let at = 0; at < words.length; at += 1) {
    const v = words[at]!.value;
    if (v === '--') { operands.push(...words.slice(at + 1).map((w) => w.value)); break; }
    if (!v.startsWith('-') || v === '-') { operands.push(v); continue; }
    const eq = v.indexOf('=');
    const name = eq > 0 ? v.slice(0, eq) : v.startsWith('-R') && v.length > 2 && !v.startsWith('--') ? '-R' : v;
    const inline = eq > 0 ? v.slice(eq + 1) : name === '-R' && v.length > 2 ? v.slice(2) : null;
    if (!GH_PR_MERGE_VALUE.has(name)) continue;
    const value = inline ?? words[++at]?.value ?? null;
    if (value === null) return null;
    if (name === '-R' || name === '--repo') repoFlag = value;
  }
  if (operands[0] !== 'pr' || operands[1] !== 'merge') return null;
  let host = 'github.com', owner: string | undefined, repo: string | undefined;
  const target = operands[2];
  const url = target && /^https?:\/\//i.test(target) ? (() => { try { return new URL(target); } catch { return null; } })() : null;
  if (url) {
    const m = /^\/([^/]+)\/([^/]+)\/pull\/\d+\/?$/.exec(url.pathname);
    if (!m) return null;
    [host, owner, repo] = [url.hostname.toLowerCase(), m[1], m[2]];
  } else if (repoFlag) {
    const parts = repoFlag.split('/');
    if (parts.length === 3) [host, owner, repo] = [parts[0]!.toLowerCase(), parts[1], parts[2]];
    else if (parts.length === 2) [owner, repo] = [parts[0], parts[1]];
    else return null;
  } else return null;
  if (!owner || !repo || !GH_NAME.test(owner) || !GH_NAME.test(repo) || !/^[a-z0-9.-]+$/.test(host)) return null;
  return { kind: 'git', segment: index, host, owner, repo: repo.replace(/\.git$/, ''), op: 'push', via: 'gh-pr-merge' };
}

function awsIntent(seg: NormalisedSegment, index: number, t: EcdTargets): AwsIntent | null {
  const parsed = parseAwsCli(wordsOf(seg));
  if (!parsed.ok) return null;
  const call = parsed.call;
  // The profile: the flag, else what the digest resolved (it reads `--profile`, `AWS_PROFILE` and the default too).
  const profile = call.profile ?? shown(t, 'aws.profile') ?? shown(t, 'env.AWS_PROFILE');
  if (!profile || !/^[A-Za-z0-9_.+@-]{1,128}$/.test(profile)) return null;
  const digestProfile = shown(t, 'aws.profile');
  const sameProfile = digestProfile === null || digestProfile === profile;
  const region = call.region ?? (sameProfile ? shown(t, 'aws.region') : null) ?? '';
  const account = sameProfile ? (shown(t, 'aws.account') ?? '') : '';
  const derived = awsCliActions(call, { region: region || null, account: /^\d{12}$/.test(account) ? account : null });
  if (!derived.ok) return null;
  return { kind: 'aws', segment: index, profile, region, account: /^\d{12}$/.test(account) ? account : '', service: call.service, operation: call.operation, actions: derived.actions, resources: derived.resources };
}

/** kubectl options that take a value. */
const KUBE_VALUE = new Set(['--context', '-n', '--namespace', '--kubeconfig', '--cluster', '--user', '-s', '--server', '--token', '--as', '--as-group', '--as-uid', '-l', '--selector', '-o', '--output', '-f', '--filename', '-c', '--container', '--request-timeout', '--field-selector', '--type', '-p', '--patch', '--template', '--sort-by', '--image', '--replicas', '--port', '--cache-dir', '--certificate-authority', '--client-certificate', '--client-key', '--tls-server-name', '--profile', '--profile-output', '--log-file', '-v', '--v', '-L', '--label-columns', '--timeout', '--grace-period', '--since', '--tail', '--for', '-k', '--kustomize', '--subresource']);
/** kubectl verbs whose next word is a sub-verb (`set env`, `rollout restart`), not the resource. */
const KUBE_SUBVERB = new Set(['set', 'rollout']);
/** Options that point kubectl at a cluster other than its context's. */
const KUBE_OTHER_TARGET = new Set(['--kubeconfig', '--cluster', '--server', '-s', '--user', '--token']);

function kubeIntent(seg: NormalisedSegment, index: number, t: EcdTargets): KubeIntent | null {
  const words = wordsOf(seg).slice(1);
  if (words.some((w) => w.dynamic)) return null;
  let context: string | null = null;
  let namespace: string | null = null;
  let otherTarget = false;
  const positionals: string[] = [];
  for (let i = 0; i < words.length; i += 1) {
    const v = words[i]!.value;
    if (v === '--') break;
    if (v.startsWith('-') && v.length > 1) {
      const eq = v.indexOf('=');
      let name = eq > 0 ? v.slice(0, eq) : v;
      let value: string | null = eq > 0 ? v.slice(eq + 1) : null;
      // `-nweb`: a short option with its value attached.
      if (!v.startsWith('--') && v.length > 2 && eq < 0 && KUBE_VALUE.has(v.slice(0, 2))) { name = v.slice(0, 2); value = v.slice(2); }
      if (value === null && KUBE_VALUE.has(name)) { value = words[i + 1]?.value ?? null; i += 1; }
      if (KUBE_OTHER_TARGET.has(name)) otherTarget = true;
      if (name === '--context') context = value;
      if (name === '-n' || name === '--namespace') namespace = value;
      continue;
    }
    positionals.push(v);
  }
  if (context === null) {
    if (otherTarget) return null;
    context = single(t, 'kube.context');
  }
  if (!context || !/^[A-Za-z0-9_.:@/-]{1,253}$/.test(context)) return null;
  const ns = namespace ?? single(t, 'kube.namespace') ?? '';
  const [verb] = positionals;
  if (!verb || !/^[a-z][a-z0-9-]*$/.test(verb)) return null;
  // `kubectl set env|image|… <resource>` and `kubectl rollout restart|undo|… <resource>`: the second word is the
  // sub-verb, so the resource and the name follow it (`set env deploy/x` read `env` as the resource
  // and `deploy/x` as the name, so its lease never fitted the PATCH the proxy sees)
  const at = KUBE_SUBVERB.has(verb) ? 2 : 1;
  const res = positionals[at] ?? '', nm = positionals[at + 1] ?? '';
  const slash = res.indexOf('/');
  const resource = slash > 0 ? res.slice(0, slash) : res;
  const name = slash > 0 ? res.slice(slash + 1) : nm;
  return { kind: 'kube', segment: index, context, namespace: ns, verb, resource, name };
}

/** psql and pg_dump options that take a value (the two read `-t` differently: a flag for psql, a table for pg_dump). */
const PG_VALUE: Readonly<Record<string, ReadonlySet<string>>> = {
  psql: new Set(['-c', '--command', '-d', '--dbname', '-f', '--file', '-F', '--field-separator', '-h', '--host', '-L', '--log-file', '-o', '--output', '-p', '--port', '-P', '--pset', '-R', '--record-separator', '-T', '--table-attr', '-U', '--username', '-v', '--set', '--variable']),
  pg_dump: new Set(['-d', '--dbname', '-f', '--file', '-F', '--format', '-h', '--host', '-j', '--jobs', '-n', '--schema', '-N', '--exclude-schema', '-p', '--port', '-t', '--table', '-T', '--exclude-table', '-U', '--username', '-Z', '--compress', '-E', '--encoding', '-S', '--superuser', '--role', '--section', '--exclude-table-data', '--lock-wait-timeout', '--extra-float-digits', '--rows-per-insert', '--filter']),
};
const PG_PROGRAMS = new Set(Object.keys(PG_VALUE));

/** A libpq URI (`postgres://` or `postgresql://`) or conninfo string (`host=x dbname=y`); credentials are never kept. */
function pgTarget(v: string): { host?: string; port?: number; database?: string } | null {
  const uri = /^postgres(?:ql)?:\/\/(?:[^@/?#]*@)?([^/?#:]*|\[[^\]]+\])(?::(\d+))?(?:\/([^?#]*))?/i.exec(v);
  if (uri) {
    const host = uri[1] ? hostOf(decodeURIComponent(uri[1])) : null;
    return { ...(host ? { host } : {}), ...(uri[2] ? { port: Number(uri[2]) } : {}), ...(uri[3] ? { database: decodeURIComponent(uri[3]) } : {}) };
  }
  if (/^\s*[a-z_]+\s*=/.test(v)) {
    const kv = Object.fromEntries([...v.matchAll(/([a-z_]+)\s*=\s*('(?:[^'\\]|\\.)*'|\S+)/g)].map((m) => [m[1]!, m[2]!.replace(/^'|'$/g, '')]));
    const host = kv.host ? hostOf(kv.host) : null;
    return { ...(host ? { host } : {}), ...(kv.port && /^\d+$/.test(kv.port) ? { port: Number(kv.port) } : {}), ...(kv.dbname ? { database: kv.dbname } : {}) };
  }
  return null;
}

const DATABASE_URL_REF = /^\$(?:\{DATABASE_URL\}|DATABASE_URL)$/;

function postgresIntent(seg: NormalisedSegment, index: number, t: EcdTargets): PostgresIntent | null {
  const values = PG_VALUE[seg.program]!;
  const words = wordsOf(seg).slice(1);
  const at: { host: string | null; port: number | null; database: string | null } = { host: null, port: null, database: null };
  const operands: Word[] = [];
  const take = (target: { host?: string; port?: number; database?: string }) => {
    at.host = target.host ?? at.host;
    at.port = target.port ?? at.port;
    at.database = target.database ?? at.database;
  };
  const fromTarget = (w: Word): boolean => {
    if (w.dynamic) {
      // Only `$DATABASE_URL`, which the digest shows with its credentials stripped.
      if (!DATABASE_URL_REF.test(w.raw.replace(/^"|"$/g, ''))) return false;
      const shownUrl = shown(t, 'env.DATABASE_URL');
      const target = shownUrl ? pgTarget(shownUrl) : null;
      if (!target) return false;
      take(target);
      return true;
    }
    const target = pgTarget(w.value);
    if (target) take(target);
    else at.database = w.value;
    return true;
  };
  for (let i = 0; i < words.length; i += 1) {
    const w = words[i]!;
    if (w.value.startsWith('-') && w.value.length > 1) {
      const eq = w.value.indexOf('=');
      let name = eq > 0 ? w.value.slice(0, eq) : w.value;
      let value: Word | null = eq > 0 ? { ...w, value: w.value.slice(eq + 1), raw: w.raw.slice(w.raw.indexOf('=') + 1) } : null;
      if (!w.value.startsWith('--') && w.value.length > 2 && eq < 0 && values.has(w.value.slice(0, 2))) { name = w.value.slice(0, 2); value = { ...w, value: w.value.slice(2), raw: w.raw.slice(2) }; }
      if (value === null && values.has(name)) { value = words[i + 1] ?? null; i += 1; }
      if (!value) continue;
      if (name === '-h' || name === '--host') {
        if (value.dynamic) return null;
        at.host = hostOf(value.value);
        if (!at.host) return null;
      } else if (name === '-p' || name === '--port') {
        if (value.dynamic || !/^\d{1,5}$/.test(value.value)) return null;
        at.port = Number(value.value);
      } else if ((name === '-d' || name === '--dbname') && !fromTarget(value)) return null;
      continue;
    }
    operands.push(w);
  }
  // The first operand is the database name (or a URI or conninfo string); a second is the user, never kept.
  const first = operands[0];
  if (first && !fromTarget(first)) return null;
  if (at.host === null) {
    // Nothing named a host: libpq reads PGHOST, which only the digest's display values carry.
    const envHost = shown(t, 'env.PGHOST');
    if (!envHost) return null;
    at.host = hostOf(envHost.replace(/^[a-z]+:\/\//i, ''));
  }
  if (!at.host) return null;
  const envPort = shown(t, 'env.PGPORT');
  const port = at.port ?? (envPort && /^\d{1,5}$/.test(envPort) ? Number(envPort) : 5432);
  if (port < 1 || port > 65_535) return null;
  return { kind: 'postgres', segment: index, host: at.host, port, database: at.database ?? shown(t, 'env.PGDATABASE') ?? '' };
}

const KUBE_PROGRAMS = new Set(['kubectl', 'kubecolor', 'oc']);
const MOVES = new Set(['cd', 'pushd', 'popd']);

/** Explicit registry names only; a proxy image prefixes the upstream host with its own host. */
export function registryImage(image: string): { host: string; repo: string; proxyHost: string | null } | null {
  if (image.length > 512 || /[%\\\s?#]/.test(image)) return null;
  const parts = image.split('/');
  const authority = (value: string) => /^(?:[a-z0-9-]+\.)+[a-z0-9-]+(?::[1-9]\d{0,4})?$/.test(value);
  if (!authority(parts[0] ?? '')) return null;
  const proxyHost = authority(parts[1] ?? '') ? parts.shift()! : null;
  const host = parts.shift()!;
  const last = parts.pop();
  if (!last) return null;
  const match = /^([a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}|@sha256:[a-f0-9]{64})?$/.exec(last);
  if (!match) return null;
  parts.push(match[1]!);
  const repo = parts.join('/');
  if (repo.length > 240 || !parts.every((part) => /^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$/.test(part))) return null;
  return { host, repo, proxyHost };
}

function registryIntent(seg: NormalisedSegment, index: number): HttpIntent | null {
  const words = wordsOf(seg).slice(1);
  if (words.length !== 2 || !['pull', 'push'].includes(words[0]?.value ?? '') || words.some((word) => word.dynamic)) return null;
  const target = registryImage(words[1]!.value);
  return target ? { kind: 'http', segment: index, host: target.host,
    method: words[0]!.value === 'push' ? 'PUT' : 'GET', path: `/v2/${target.repo}`, graphqlOperations: [] } : null;
}

/** Every credential intent of a call, credentials stripped; none for a target that cannot be resolved. Never throws. */
export function extractCredentialIntents(classified: IntentSource, ecdTargets: EcdTargets = {}): CredentialIntent[] {
  const out: CredentialIntent[] = [];
  const seen = new Set<string>();
  const push = (i: CredentialIntent | null) => {
    if (!i || out.length >= MAX_CREDENTIAL_INTENTS) return;
    const key = JSON.stringify({ ...i, segment: 0 });
    if (seen.has(key)) return;
    seen.add(key);
    out.push(i);
  };
  try {
    let segments = classified.segments;
    if (!segments && classified.command !== undefined && classified.command !== null && classified.command.length > 0) {
      const n = normalise(parseCommand(classified.command));
      // An opaque command (eval, a computed program, a parse failure) is not understood: its targets are not resolved.
      if (n.opaque.length) return [];
      segments = n.segments;
    }
    if (segments?.length) {
      let moved = false;
      segments.forEach((seg, i) => {
        if (MOVES.has(seg.program)) { moved = true; return; }
        if (seg.program === 'git') push(gitIntent(seg, i, ecdTargets, moved));
        else if (seg.program === 'aws') push(awsIntent(seg, i, ecdTargets));
        else if (KUBE_PROGRAMS.has(seg.program)) push(kubeIntent(seg, i, ecdTargets));
        else if (PG_PROGRAMS.has(seg.program)) push(postgresIntent(seg, i, ecdTargets));
        else if (seg.program === 'docker') push(registryIntent(seg, i));
        else if (seg.program === 'gh') push(ghPrMergeIntent(seg, i));
      });
      for (const r of classifyHttpCommand({ segments: [...segments], opaque: [] }).requests) {
        const host = hostOf(r.host);
        if (host) push({ kind: 'http', segment: r.segment, host, method: r.method, path: r.path, graphqlOperations: [...r.classification.graphqlOperations] });
      }
    } else if (classified.output?.op === 'web.fetch') {
      const http = classified.output.command.http;
      const host = hostOf(http.host);
      if (host) push({ kind: 'http', segment: -1, host, method: http.method || 'GET', path: http.path, graphqlOperations: [...http.graphqlOperations] });
    }
  } catch {
    return [];
  }
  return out;
}
