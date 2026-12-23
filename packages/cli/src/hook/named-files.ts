/**
 * The files a command acts on (`psql -f change.sql`, `kubectl apply -f k8s/`,
 * `prisma migrate deploy`, `fly deploy`), for the `files` part of the
 * execution-context digest (`./ecd.ts`). The command's bytes name such a file
 * but do not say what is in it, so an approval has to bind its content too.
 *
 * `namedFiles` says which files and folders one command reads, from the
 * command alone: the ones it names, and the ones its tool reads without being
 * told (`prisma/migrations`, `fly.toml`). It opens nothing. `hashNamedFiles`
 * reads them through the digest's own file access and returns what is hashed.
 *
 * Only commands that apply a file are listed. One that writes the files itself
 * (`prisma migrate dev`, `alembic revision`, `fly launch`) is left out: the
 * digest after the run would differ from the one that was approved.
 *
 * Import rule: part of the hook graph (`scripts/lint-hook-imports.mjs`).
 */
import { createHash } from 'node:crypto';
import * as nodePath from 'node:path';
import { resolvePath, shellFileTargets, type CommandParseResult, type CommandSegment, type NormalisedSegment } from '@governagents/policy/commands';
import type { EcdFs } from './ecd';

const path = nodePath.posix;

/** Files whose content is hashed per call; the ones after them are bound by size, times and inode. */
export const MAX_HASHED_FILES = 512;
/** Files bound per call. */
export const MAX_NAMED_FILES = 4_096;
/** Bytes hashed per call, and so the largest file whose content is hashed. */
export const MAX_NAMED_BYTES = 33_554_432;
const MAX_FOLDER_DEPTH = 8;
const MAX_SQL_INCLUDE_DEPTH = 3;
/** The largest SQL file searched for includes. */
const MAX_SQL_SCAN_BYTES = 1_048_576;
/** `EcdFs.listDir` returns at most this many names. */
const LIST_LIMIT = 1_024;

/** One file or folder a command reads. */
export interface NamedFile {
  /** As written, or the tool's default. */
  path: string;
  /** The command names it, so a missing one is worth telling; a tool's default is not. */
  named: boolean;
  /** For a folder: which entries count, and whether its folders do too. Absent: a folder is not read. */
  folder?: { match: RegExp; deep: boolean };
  /** Bound only when the folder holds this file (`Chart.yaml`), so another folder of the same name is not. */
  marker?: string;
  /** A SQL script: the scripts it includes are read too. */
  sql?: boolean;
}

const ANY = /./;
const MANIFESTS = /\.(?:ya?ml|json)$/i;
const MIGRATIONS = /\.(?:sql|py|rb|[cm]?[jt]s|xml|ya?ml|json|php|exs?|toml|prisma)$/i;
const TF = /(?:\.tf|\.tf\.json|^\.terraform\.lock\.hcl)$/i;

const file = (p: string, named = true): NamedFile => ({ path: p, named });
const folder = (p: string, match: RegExp, named = true, deep = true): NamedFile => ({ path: p, named, folder: { match, deep } });
const defaults = (...paths: string[]): NamedFile[] => paths.map((p) => file(p, false));

/** Values of `--name value`, `--name=value`, `-n value`; also `-name=value` as Go tools write it. */
function values(args: readonly string[], names: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--') break;
    for (const n of names) {
      if (a === n && i + 1 < args.length) { out.push(args[++i]!); break; }
      if (n.length > 2 && a.startsWith(`${n}=`)) { out.push(a.slice(n.length + 1)); break; }
    }
  }
  return out;
}

/** The words that are not flags, in order; the values of flags are among them when the parser does not know the flag. */
const wordsOf = (seg: NormalisedSegment): string[] => seg.args.filter((a) => !a.startsWith('-'));
/** Whether the words hold this verb path in order, next to each other (`stack deploy`). */
function has(words: readonly string[], ...verb: string[]): boolean {
  return words.some((_, i) => verb.every((v, k) => words[i + k] === v));
}
const stripScheme = (v: string): string => v.replace(/^(?:file|filesystem|fileb):(?:\/\/)?/i, '');

const SQL_PROGRAMS: ReadonlySet<string> = new Set(['psql', 'pgcli', 'usql', 'mysql', 'mariadb', 'sqlite3', 'sqlcmd', 'cqlsh', 'cockroach', 'duckdb', 'clickhouse-client', 'mongosh', 'mongo']);
const KUBE_VERBS: ReadonlySet<string> = new Set(['apply', 'create', 'replace', 'delete', 'patch', 'scale', 'set', 'annotate', 'label', 'expose', 'autoscale']);
const COMPOSE_FILES = ['compose.yaml', 'compose.yml', 'docker-compose.yml', 'docker-compose.yaml', 'compose.override.yaml', 'compose.override.yml', 'docker-compose.override.yml', 'docker-compose.override.yaml'];

/** `\i x.sql`, `\ir x.sql` (psql), `.read x.sql` (sqlite3), `source x.sql` (mysql): the path, and whether it is relative to the script. */
function sqlIncludes(text: string): Array<{ path: string; relative: boolean }> {
  const out: Array<{ path: string; relative: boolean }> = [];
  for (const m of text.matchAll(/^\s*(?:\\(ir|include_relative|i|include|\.)|(\.read|source))\s+(?:'([^'\n]+)'|"([^"\n]+)"|([^\s'";]+))/gim)) {
    const p = m[3] ?? m[4] ?? m[5];
    if (p) out.push({ path: p, relative: /^(?:ir|include_relative)$/i.test(m[1] ?? '') });
  }
  return out.slice(0, 64);
}

function sqlFiles(seg: NormalisedSegment): NamedFile[] {
  const p = seg.program;
  // `mysql -f` is `--force`; the clients that take a script take it with `<` or in the statement.
  const flags = p === 'sqlcmd' ? ['-i', '--input-file'] : p === 'clickhouse-client' ? ['--queries-file'] : p === 'mysql' || p === 'mariadb' || p === 'sqlite3' ? [] : ['-f', '--file'];
  const named = values(seg.args, flags).flatMap((v) => (p === 'sqlcmd' ? v.split(',') : [v]));
  if (p === 'mongosh' || p === 'mongo') named.push(...wordsOf(seg).filter((w) => /\.(?:[cm]?js|mongodb)$/i.test(w)));
  const inline = seg.args.flatMap((a) => sqlIncludes(a.replace(/^-(?:c|e)(?=[\\.])/, '')).map((x) => x.path));
  return [...named, ...inline].map((v) => ({ ...file(v), sql: true }));
}

function kubeFiles(seg: NormalisedSegment): NamedFile[] {
  const words = wordsOf(seg);
  if (!words.some((w) => KUBE_VERBS.has(w))) return [];
  const deep = seg.args.includes('-R') || seg.args.includes('--recursive') || seg.args.includes('--recursive=true');
  return [
    ...values(seg.args, ['-f', '--filename']).flatMap((v) => v.split(',')).map((v) => folder(v, MANIFESTS, true, deep)),
    ...values(seg.args, ['-k', '--kustomize']).map((v) => folder(v, ANY)),
    ...values(seg.args, ['--patch-file', '--from-env-file']).map((v) => file(v)),
    ...values(seg.args, ['--from-file']).map((v) => folder(v.replace(/^[^/=]+=/, ''), ANY, true, false)),
  ];
}

function helmFiles(seg: NormalisedSegment): NamedFile[] {
  const words = wordsOf(seg);
  if (!has(words, 'install') && !has(words, 'upgrade')) return [];
  return [
    ...values(seg.args, ['-f', '--values']).flatMap((v) => v.split(',')).map((v) => file(v)),
    ...values(seg.args, ['--set-file']).flatMap((v) => v.split(',')).map((v) => file(v.replace(/^[^=]+=/, ''))),
    // The chart is one of the plain words: a packed file, or a folder with a `Chart.yaml`.
    ...words.map((w): NamedFile => (/\.tgz$/i.test(w) ? file(w, false) : { ...folder(w, ANY, false), marker: 'Chart.yaml' })),
  ];
}

function dockerFiles(seg: NormalisedSegment): NamedFile[] {
  const words = wordsOf(seg);
  if (seg.program === 'docker' && has(words, 'stack', 'deploy')) return values(seg.args, ['-c', '--compose-file']).map((v) => file(v));
  const compose = seg.program === 'docker-compose' || seg.program === 'podman-compose' || words[0] === 'compose' || seg.subcommand.startsWith('compose');
  if (!compose || !words.some((w) => w === 'up' || w === 'create' || w === 'run' || w === 'publish')) return [];
  // The compose file is named before the verb; after it `-f` is another flag.
  const verb = seg.args.findIndex((a) => a === 'up' || a === 'create' || a === 'run' || a === 'publish');
  const before = verb < 0 ? seg.args : seg.args.slice(0, verb);
  const given = values(before, ['-f', '--file']);
  return [...given.map((v) => file(v)), ...values(before, ['--env-file']).map((v) => file(v)), ...(given.length ? [] : defaults(...COMPOSE_FILES))];
}

/** A tool with a config file: the flag that names it, or the ones it looks for. */
function config(seg: NormalisedSegment, flags: readonly string[], ...fallback: string[]): NamedFile[] {
  const given = values(seg.args, flags);
  return given.length ? given.map((v) => file(v)) : defaults(...fallback);
}

function deployFiles(seg: NormalisedSegment): NamedFile[] {
  const words = wordsOf(seg);
  const deploys = has(words, 'deploy');
  switch (seg.program) {
    case 'vercel':
      return deploys || !words.length || seg.args[0]!.startsWith('-') ? config(seg, ['-A', '--local-config'], 'vercel.json') : [];
    case 'netlify':
      return deploys ? config(seg, ['-c', '--config'], 'netlify.toml') : [];
    case 'fly':
    case 'flyctl':
      return deploys ? config(seg, ['-c', '--config'], 'fly.toml') : [];
    case 'firebase':
      return deploys ? [...config(seg, ['-c', '--config'], 'firebase.json'), ...defaults('firestore.rules', 'firestore.indexes.json', 'storage.rules', 'database.rules.json')] : [];
    case 'railway':
      return has(words, 'up') || deploys ? defaults('railway.json', 'railway.toml') : [];
    case 'wrangler': {
      const settings = config(seg, ['-c', '--config'], 'wrangler.toml', 'wrangler.json', 'wrangler.jsonc');
      if (has(words, 'd1', 'execute')) return [...settings, ...values(seg.args, ['--file']).map((v) => ({ ...file(v), sql: true }))];
      if (has(words, 'd1', 'migrations', 'apply')) return [...settings, folder('migrations', MIGRATIONS, false)];
      return deploys || has(words, 'publish') ? settings : [];
    }
    case 'serverless':
    case 'sls':
      return deploys ? config(seg, ['-c', '--config'], 'serverless.yml', 'serverless.yaml', 'serverless.json', 'serverless.ts', 'serverless.js') : [];
    case 'sam':
      return deploys ? [...config(seg, ['-t', '--template', '--template-file'], 'template.yaml', 'template.yml'), ...config(seg, ['--config-file'], 'samconfig.toml')] : [];
    case 'cdk':
      return deploys ? defaults('cdk.json') : [];
    case 'aws':
      return [
        ...values(seg.args, ['--template-file']).map((v) => file(v)),
        ...seg.args.filter((a) => /^(?:--[a-z-]+=)?fileb?:\/\//.test(a)).map((a) => file(stripScheme(a.replace(/^--[a-z-]+=/, '')))),
      ];
    case 'gcloud': {
      if (has(words, 'app', 'deploy')) {
        const given = words.filter((w) => MANIFESTS.test(w));
        return given.length ? given.map((v) => file(v)) : defaults('app.yaml');
      }
      const applies = deploys || has(words, 'replace') || has(words, 'submit') || has(words, 'create') || has(words, 'update');
      return applies ? [...values(seg.args, ['--config', '--flags-file', '--env-vars-file', '--source']).filter((v) => MANIFESTS.test(v)).map((v) => file(v)), ...(has(words, 'replace') ? words.filter((w) => MANIFESTS.test(w)).map((v) => file(v)) : [])] : [];
    }
    case 'pulumi':
      return has(words, 'up') || has(words, 'update') || has(words, 'destroy') ? defaults('Pulumi.yaml', 'Pulumi.yml') : [];
    case 'helmfile':
      return ['apply', 'sync', 'destroy'].some((v) => has(words, v)) ? config(seg, ['-f', '--file'], 'helmfile.yaml', 'helmfile.yaml.gotmpl') : [];
    case 'ansible-playbook':
      return [...words.filter((w) => MANIFESTS.test(w)).map((v) => file(v)), ...values(seg.args, ['-e', '--extra-vars']).filter((v) => v.startsWith('@')).map((v) => file(v.slice(1)))];
    case 'terraform':
    case 'tofu': {
      if (!has(words, 'apply') && !has(words, 'destroy')) return [];
      // `terraform apply plan.out` runs the plan file, which `terraform.planFile` binds; without one the `.tf` files decide.
      const at = words.findIndex((w) => w === 'apply' || w === 'destroy');
      return words.length > at + 1 ? [] : [folder(values(seg.args, ['-chdir'])[0] ?? '.', TF, false, false)];
    }
    default:
      return [];
  }
}

function migrationFiles(seg: NormalisedSegment): NamedFile[] {
  const words = wordsOf(seg);
  const verb = words.find((w) => /migrat|^db:|^up$|^latest$|^down$|^update|^push$|^upgrade$|^downgrade$|^apply$/.test(w)) ?? '';
  const dirs = (flags: readonly string[], ...fallback: string[]): NamedFile[] => {
    const given = values(seg.args, flags).flatMap((v) => v.split(',')).map(stripScheme);
    return given.length ? given.map((v) => folder(v, MIGRATIONS)) : fallback.map((d) => folder(d, MIGRATIONS, false));
  };
  switch (seg.program) {
    case 'prisma': {
      const applies = has(words, 'migrate', 'deploy') || has(words, 'migrate', 'reset') || has(words, 'db', 'push');
      if (has(words, 'db', 'execute')) return values(seg.args, ['--file']).map((v) => ({ ...file(v), sql: true }));
      if (!applies) return [];
      const schema = values(seg.args, ['--schema'])[0];
      if (schema) return [folder(schema, MIGRATIONS), folder(path.join(/\.prisma$/i.test(schema) ? path.dirname(schema) : schema, 'migrations'), MIGRATIONS, false)];
      return [...defaults('prisma/schema.prisma', 'schema.prisma'), folder('prisma/schema', MIGRATIONS, false), folder('prisma/migrations', MIGRATIONS, false)];
    }
    case 'drizzle-kit':
      return has(words, 'push') || has(words, 'migrate') ? [...config(seg, ['--config'], 'drizzle.config.ts', 'drizzle.config.js', 'drizzle.config.json'), folder('drizzle', MIGRATIONS, false)] : [];
    case 'knex':
      return /^migrate:(?:latest|up|down|rollback)$/.test(verb) ? [...config(seg, ['--knexfile'], 'knexfile.js', 'knexfile.ts'), ...dirs(['--migrations-directory'], 'migrations')] : [];
    case 'sequelize':
    case 'sequelize-cli':
      return /^db:migrate/.test(verb) ? dirs(['--migrations-path'], 'migrations') : [];
    case 'typeorm':
      return words.some((w) => /^migration:(?:run|revert)$/.test(w)) ? [...values(seg.args, ['-d', '--dataSource']).map((v) => file(v)), ...dirs([], 'src/migration', 'src/migrations', 'migrations')] : [];
    case 'dbmate':
      return ['up', 'migrate', 'down', 'rollback'].some((v) => has(words, v)) ? dirs(['-d', '--migrations-dir'], 'db/migrations') : [];
    case 'goose':
      return words.some((w) => /^(?:up|down|redo|reset)/.test(w)) ? dirs(['-dir', '--dir'], 'migrations') : [];
    case 'migrate':
      return ['up', 'down', 'goto'].some((v) => has(words, v)) ? dirs(['-path', '--path', '-source', '--source'], 'migrations') : [];
    case 'atlas':
      return has(words, 'apply') ? [...config(seg, ['-c', '--config'], 'atlas.hcl').map((f) => ({ ...f, path: stripScheme(f.path) })), ...dirs(['--dir', '--to', '-f', '--file'], 'migrations')] : [];
    case 'flyway':
      return has(words, 'migrate') || has(words, 'undo') ? [...config(seg, ['-configFiles', '--configFiles'], 'flyway.conf', 'flyway.toml'), ...dirs(['-locations', '--locations'], 'sql')] : [];
    case 'liquibase':
      return words.some((w) => /^(?:update|rollback)/.test(w)) ? values(seg.args, ['--changelog-file', '--changeLogFile', '--change-log-file']).map((v) => file(v)) : [];
    case 'alembic':
      return has(words, 'upgrade') || has(words, 'downgrade') ? [...config(seg, ['-c', '--config'], 'alembic.ini'), ...dirs([], 'alembic/versions', 'migrations/versions')] : [];
    case 'flask':
      return has(words, 'db', 'upgrade') || has(words, 'db', 'downgrade') ? dirs(['-d', '--directory'], 'migrations/versions') : [];
    case 'rails':
    case 'rake':
      return words.some((w) => /^db:(?:migrate|rollback)/.test(w)) ? dirs([], 'db/migrate') : [];
    case 'php':
      return words.some((w) => /(?:^|\/)artisan$/.test(w)) && /^migrate/.test(words[words.findIndex((w) => /(?:^|\/)artisan$/.test(w)) + 1] ?? '') ? dirs(['--path'], 'database/migrations') : [];
    case 'mix':
      return words.some((w) => /^ecto\.(?:migrate|rollback)$/.test(w)) ? dirs(['--migrations-path'], 'priv/repo/migrations') : [];
    case 'diesel':
      return has(words, 'migration', 'run') || has(words, 'migration', 'revert') ? dirs(['--migration-dir'], 'migrations') : [];
    case 'sqlx':
      return has(words, 'migrate', 'run') || has(words, 'migrate', 'revert') ? dirs(['--source'], 'migrations') : [];
    case 'supabase':
      return has(words, 'db', 'push') || has(words, 'migration', 'up') ? [...defaults('supabase/config.toml'), folder('supabase/migrations', MIGRATIONS, false)] : [];
    default:
      // `python manage.py migrate`: Django keeps a `migrations` folder in each app beside `manage.py`.
      if (/^python[\d.]*$|^manage\.py$/.test(seg.program)) {
        const manage = seg.program === 'manage.py' ? seg.programPath : words.find((w) => /(?:^|\/)manage\.py$/.test(w));
        if (manage && has(words, 'migrate')) return [{ path: path.dirname(manage), named: false, folder: { match: DJANGO, deep: true } }];
      }
      return [];
  }
}
/** Matched against the path inside the folder, unlike the other patterns, which test the name. */
const DJANGO = /(?:^|\/)migrations\/[^/]+\.py$/;

const KUBE_PROGRAMS: ReadonlySet<string> = new Set(['kubectl', 'oc', 'kubecolor']);

/** The input files of `< file`. */
function inputRedirects(origin: CommandSegment): string[] {
  return origin.redirects.flatMap((r) => (r.op === '<' && r.target ? [r.target.value] : []));
}

/** Whether the command applies what it reads on standard input. */
function readsInput(seg: NormalisedSegment): boolean {
  if (SQL_PROGRAMS.has(seg.program)) return true;
  return KUBE_PROGRAMS.has(seg.program) && values(seg.args, ['-f', '--filename']).includes('-');
}

/**
 * The files each command reads, by its place in `segments`. A command that runs
 * somewhere else (`ssh host psql -f x.sql`, `docker exec`) names a file there,
 * so it has none, apart from the ones the shell here sends it (`< x.sql`,
 * `cat x.sql |`).
 */
export function namedFiles(segments: readonly NormalisedSegment[], parsed: CommandParseResult): NamedFile[][] {
  const readers = segments.filter(readsInput);
  // `ssh host psql < x.sql`, `cat x.sql | bash -c psql`: the redirect and the pipe are on the outer command, which the
  // normaliser replaced with the one inside it.
  const kept = new Set(segments.map((s) => s.origin));
  const outer = parsed.ok ? parsed.segments.filter((s) => !kept.has(s) && s.argv.length > 0) : [];
  const inner = readers.find((s) => s.depth > 0);
  const feeds = (seg: NormalisedSegment): boolean => {
    const { pipeline, stage } = seg.origin;
    if (pipeline < 0) return false;
    return readers.some((r) => r.depth === seg.depth && r.origin.pipeline === pipeline && r.origin.stage > stage)
      || (inner !== undefined && seg.depth === 0 && outer.some((o) => o.pipeline === pipeline && o.stage > stage));
  };
  return segments.map((seg) => {
    const reads = readsInput(seg);
    const feeder = !reads && feeds(seg);
    const sql = SQL_PROGRAMS.has(seg.program) || (feeder && readers.every((r) => SQL_PROGRAMS.has(r.program)));
    const sent = reads || feeder ? inputRedirects(seg.origin) : [];
    if (seg === inner) sent.push(...outer.flatMap(inputRedirects));
    const input = sent.map((v): NamedFile => ({ ...file(v), ...(sql ? { sql } : {}) }));
    const own = seg.remote ? [] : SQL_PROGRAMS.has(seg.program) ? sqlFiles(seg) : KUBE_PROGRAMS.has(seg.program) ? kubeFiles(seg) : seg.program === 'helm' ? helmFiles(seg)
      : /^(?:docker|podman|docker-compose|podman-compose)$/.test(seg.program) ? dockerFiles(seg) : [...deployFiles(seg), ...migrationFiles(seg)];
    // `cat x.sql | psql`, `kustomize build prod | kubectl apply -f -`: what the earlier commands read is what gets applied.
    const fed = feeder && !seg.remote
      ? wordsOf(seg).map((w): NamedFile => (seg.program === 'kustomize' || seg.program === 'helm' ? folder(w, ANY, false) : { ...file(w, false), ...(sql ? { sql } : {}) }))
      : [];
    return [...own, ...input, ...fed].filter((f) => f.path !== '' && f.path !== '-' && !/^\/dev\/(?:stdin|fd\/\d+|null)$/.test(f.path));
  });
}

// ---------------------------------------------------------------------------
// Reading them
// ---------------------------------------------------------------------------

export interface NamedFileRequest extends NamedFile {
  /** The directories a relative path may start from; the first that holds it wins. */
  bases: ReadonlyArray<string | null>;
  /** The files the command replaced before this read, and whether its own text holds what it wrote. */
  written: ReadonlyMap<string, boolean>;
}

export interface HashedFiles {
  /** What the digest hashes, by path. */
  entries: Array<Record<string, unknown>>;
  /** What the command reads, for the approval card: paths, a folder with a trailing slash. */
  shown: string[];
  /** What could not be bound. */
  missing: string[];
}

/** Programs that only move about, read or print: beside them a command still has one step. */
const QUIET: ReadonlySet<string> = new Set(['cd', 'pushd', 'popd', 'export', 'unset', 'set', 'echo', 'printf', 'true', 'false', ':', 'test', '[', '[[', 'sleep', 'date', 'pwd', 'exit', 'which', 'command', 'type', 'ls', 'cat', 'head', 'tail', 'grep', 'wc', 'jq', 'envsubst']);

/** How many of the commands may write files the others read; `perSegment` is `namedFiles`' answer for them. */
export function otherSteps(segments: readonly NormalisedSegment[], perSegment: ReadonlyArray<readonly NamedFile[]>): number {
  return segments.filter((seg, i) => !perSegment[i]!.length && !readsInput(seg)
    && (!QUIET.has(seg.program) || shellFileTargets({ segments: [seg], opaque: [] }).targets.some((t) => t.access !== 'read'))).length;
}

/**
 * Read and hash the files. With `steps`, the command's other steps may write them, so what depends on what is there now
 * is left out of `missing`: it would read differently after the run.
 */
export function hashNamedFiles(fs: EcdFs, requests: readonly NamedFileRequest[], home: string | undefined, steps: boolean): HashedFiles {
  const entries = new Map<string, Record<string, unknown>>();
  const shown: string[] = [];
  const missing: string[] = [];
  /** What is not there now, or not readable now. */
  const absent = (why: string): void => { if (!steps) missing.push(why); };
  let hashed = 0;
  let bytesLeft = MAX_NAMED_BYTES;
  let full = false;

  const bind = (abs: string): Uint8Array | null => {
    if (entries.has(abs)) return null;
    if (entries.size >= MAX_NAMED_FILES) {
      if (!full) absent(`files: more than ${MAX_NAMED_FILES} files`);
      full = true;
      return null;
    }
    const s = fs.stat(abs);
    if (!s || s.kind !== 'file') { entries.set(abs, { path: abs, missing: true }); return null; }
    const bytes = hashed < MAX_HASHED_FILES && s.size <= bytesLeft ? fs.readBytes(abs, bytesLeft) : null;
    if (bytes) {
      hashed++;
      bytesLeft -= bytes.length;
      entries.set(abs, { path: abs, sha256: createHash('sha256').update(bytes).digest('hex') });
    } else entries.set(abs, { path: abs, id: { dev: s.dev, ino: s.ino, size: s.size, mtimeMs: s.mtimeMs, ...(s.ctimeNs ? { ctimeNs: s.ctimeNs } : {}) } });
    return bytes;
  };

  const walk = (root: string, dir: string, f: NonNullable<NamedFile['folder']>, depth: number): void => {
    const names = (fs.listDir(dir) ?? []).slice().sort();
    if (names.length >= LIST_LIMIT) absent(`files: ${path.basename(dir)} holds more entries than are read`);
    for (const n of names) {
      if (full) return;
      const abs = path.join(dir, n);
      const rel = path.relative(root, abs);
      if (f.match.test(f.match === DJANGO ? rel : n)) {
        if (fs.stat(abs)?.kind === 'file') { bind(abs); continue; }
      }
      if (!f.deep || n.startsWith('.') || n === 'node_modules' || n === '__pycache__' || n === 'venv' || depth >= MAX_FOLDER_DEPTH) continue;
      if (fs.stat(abs)?.kind === 'dir') walk(root, abs, f, depth + 1);
    }
  };

  const bindSql = (abs: string, base: string | null, depth: number): void => {
    if (entries.has(abs)) return;
    const bytes = bind(abs);
    if (!bytes || bytes.length > MAX_SQL_SCAN_BYTES || depth >= MAX_SQL_INCLUDE_DEPTH) return;
    for (const inc of sqlIncludes(Buffer.from(bytes).toString('utf8'))) {
      const p = resolvePath((inc.relative ? path.dirname(abs) : base) ?? undefined, inc.path, home);
      if (p) bindSql(p, base, depth + 1);
      else absent(`files: ${inc.path} is not known until it runs`);
    }
  };

  for (const r of requests) {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(r.path)) {
      if (r.named) missing.push('files: a web address is read when the command runs');
      continue;
    }
    const candidates: Array<{ abs: string; base: string | null }> = [];
    for (const base of r.bases) {
      const abs = resolvePath(base ?? undefined, r.path, home);
      if (abs && !candidates.some((c) => c.abs === abs)) candidates.push({ abs, base });
    }
    if (!candidates.length) {
      if (r.named) missing.push(`files: ${r.path} is not known until it runs`);
      continue;
    }
    // An unquoted `*` in the last part of the path.
    if (/\*/.test(path.basename(r.path))) {
      const { abs, base } = candidates[0]!;
      const re = new RegExp(`^${path.basename(abs).split('*').map((s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*')}$`);
      const hits = (fs.listDir(path.dirname(abs)) ?? []).filter((n) => re.test(n) && !n.startsWith('.')).sort();
      for (const n of hits) if (r.sql) bindSql(path.join(path.dirname(abs), n), base, 0); else bind(path.join(path.dirname(abs), n));
      if (hits.length) shown.push(r.path);
      else if (r.named) absent(`files: ${r.path} does not exist`);
      continue;
    }
    // `cat > a.yaml <<EOF … && kubectl apply -f a.yaml`: what is there now is not what runs, so it is not hashed.
    const written = candidates.find((c) => r.written.has(c.abs));
    if (written) {
      if (!entries.has(written.abs)) entries.set(written.abs, { path: written.abs, written: true });
      if (!r.written.get(written.abs)) missing.push(`files: ${r.path} is written by the command before it is read`);
      shown.push(r.path);
      continue;
    }
    const found = candidates.find((c) => fs.stat(c.abs) !== null);
    if (!found) {
      if (!r.named) continue;
      entries.set(candidates[0]!.abs, { path: candidates[0]!.abs, missing: true });
      absent(`files: ${r.path} does not exist`);
      shown.push(`${r.path} (not there yet)`);
      continue;
    }
    if (fs.stat(found.abs)?.kind === 'dir') {
      if (!r.folder || (r.marker && fs.stat(path.join(found.abs, r.marker))?.kind !== 'file')) continue;
      const before = entries.size;
      walk(found.abs, found.abs, r.folder, 0);
      if (entries.size > before) shown.push(`${r.path.replace(/\/+$/, '')}/`);
      continue;
    }
    if (r.marker) continue;
    if (r.sql) bindSql(found.abs, found.base, 0);
    else bind(found.abs);
    shown.push(r.path);
  }
  return { entries: [...entries.values()].sort((a, b) => ((a.path as string) < (b.path as string) ? -1 : 1)), shown: [...new Set(shown)], missing: [...new Set(missing)] };
}
