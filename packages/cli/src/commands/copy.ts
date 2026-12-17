/**
 * `governagents copy terraform|postgres|kubernetes` ("try a risky change on a copy first").
 *
 * When the hook holds a risky change for approval it names the approval id. The developer, or the agent, then runs
 * one of these so the approver sees on the change-review card what the change did on a disposable copy before
 * approving the real one:
 *
 *   - `terraform`: `terraform plan -input=false -lock=false -out=<temp file>` in the directory, with the user's own
 *     terraform and credentials, then `terraform show -json` of that file, summarized here
 *     (`summarizeTerraformPlan`: resource addresses and actions only; the plan holds sensitive values and never
 *     leaves the machine). The temporary directory is deleted in every case. A failed plan is still reported, as
 *     `errored` with zero counts.
 *   - `postgres`: the control plane makes a disposable database or branch (`POST /copies`) and returns its connection
 *     URL once. The migration command runs from its argv (no shell) with `DATABASE_URL`, `PG*`, every variable whose
 *     value is a Postgres URL in any driver form, and every database URL a `.env` file names pointed at the copy,
 *     until the copy's deadline; config files and separate host variables that name a database are warned about.
 * Its exit code, duration, a redacted output tail and the warnings are reported
 *     (`POST /copies/{id}/result`), and the server then removes the copy. The connection URL is never printed,
 *     logged or written to disk: it lives in the child's environment only, and is scrubbed from the output tail.
 *     A copy that could not be made is `unavailable`, never a pass; nor is an exit 0 that changed nothing on the copy
 *     (the server compares the copy's schema before and after).
 *   - `kubernetes`: the manifests (YAML, multi-document, or JSON; `kind: List` flattened) are sent without any Secret
 *     (each one left out is named); the Govern Agents credential proxy runs a server-side apply dry run, and a
 *     cloned-namespace run when the tenant turned it on. The command polls `GET /copies/{id}` every 2 s until the
 *     copy is done or its deadline passes.
 *
 * Every result but the Kubernetes dry run is labelled on the server as reported by the developer's machine.
 * Requests are signed as this machine's agent (`../copy/client.ts`, the broker routes' identity); `--runtime` signs
 * as that runtime's own agent when the machine has one per runtime.
 *
 * Exit codes: 0 the copy passed; 1 it failed, was unavailable or did not finish by its deadline; 2 an error (bad
 * arguments, no configuration, a refusal from the control plane). The dispatcher loads this module with `import()`.
 */
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { parseAllDocuments } from 'yaml';
import {
  boundedWarnings, COPY_REPORT_BOUNDS, CopyReportError, parseKubernetesManifests, redactReportText, summarizeTerraformPlan,
  type MigrationRunReport, type TerraformPlanSummary,
} from '@governagents/policy/safety-copies';
import { copyClient, CopyApiError, isRecord, oneLine, parseCopyView, type CopyClient, type CopyClientDeps, type CopyView } from '../copy/client';
import { spawnRunner, type CommandRunner, type RunOutcome } from '../copy/runner';
import { currentAccount, loadHookConfig, loadHookConfigWindows, readAgentKey, type ConfigResult } from '../hook/config';
import { loadHostPlatform } from '../platform/host';

export const COPY_EXIT = Object.freeze({ passed: 0, notPassed: 1, error: 2 });
/** How often a queued Kubernetes copy is read again. */
export const COPY_POLL_MS = 2_000;
/**
 * The copy's deadline is the plan's `copyMaxSeconds` (the server names it). When the plan says no limit the
 * server names none, and none is made up here: the migration runs, and a Kubernetes copy is waited for, until done
 * (Ctrl-C stops waiting; the approver still sees the result). Creating the copy and reporting the run wait for the
 * control plane, which bounds that work by the same plan value.
 */
const SERVER_BOUNDED = { timeoutMs: null } as const;
/** Lines of a failed command's redacted output shown on the terminal. */
const SHOWN_LINES = 20;

export const COPY_HELP = `governagents copy: try a held change on a disposable copy, so the approver sees what it did before approving it

  copy terraform --approval <id> [--dir <path>] [--var-file <file>]... [--terraform <program>] [-- <terraform plan args>...]
      run terraform plan here, with your terraform and credentials, and send only resource addresses and actions
      (the plan file stays on this machine and is deleted afterwards; a failed plan is reported as errored)
  copy postgres --approval <id> [--target <copy target>] [--host <production db host>] -- <migration command>...
      make a disposable database copy, run the command against it (DATABASE_URL, PG*, any variable holding a Postgres
      URL and any database URL a .env file names point at the copy; it runs without a shell until the copy's
      deadline) and report its exit code and a redacted output tail. Config that names another database is warned
      about. The copy's connection details are never printed. "unavailable" means no copy could be made, or nothing
      changed on it; it is never a pass
  copy kubernetes --approval <id> --source <name> -f <file|dir|->... [-n <namespace>]
      send the manifests (YAML or JSON; Secrets are left out) for a server-side dry run that the Govern Agents credential
      proxy runs with that source, and wait for the result

  --approval <id>       the approval id the hook named when it held the change
  --runtime <runtime>   sign as that runtime's own agent (the one whose call was held) when this machine has one per runtime

Results this machine ran are labelled "reported by the developer's machine" on the change-review card; the Kubernetes
dry run is run by Govern Agents. On Windows the command must be a program (.exe); run a .cmd script through cmd /c.
Exit 0 when the copy passed; 1 when it failed, was unavailable or did not finish by its deadline; 2 on an error.`;

export interface CopyDeps extends CopyClientDeps {
  run: CommandRunner;
  /** The environment the migration command starts from. */
  env: Readonly<Record<string, string | undefined>>;
  cwd(): string;
  readFile(file: string): string;
  /** A directory's entries, or null when `dir` is not a directory. */
  listDir(dir: string): string[] | null;
  readStdin(): Promise<string>;
  /** A new private temporary directory (the Terraform plan file goes there). */
  makeTempDir(): string;
  removeDir(dir: string): void;
  out(line: string): void;
  err(line: string): void;
  now(): number;
  sleep(ms: number): Promise<void>;
}

async function defaultLoadConfig(): Promise<ConfigResult> {
  if (process.platform === 'win32') {
    // The rule: on Windows the account and its configuration come from the platform layer.
    const host = await loadHostPlatform('win32');
    if (!host.ok) return { ok: false, reason: host.reason };
    if (!host.platform) return { ok: false, reason: 'the Windows platform layer did not load' };
    return loadHookConfigWindows(host.platform);
  }
  const account = currentAccount();
  return account.ok ? loadHookConfig(account.account) : account;
}

export function defaultCopyDeps(): CopyDeps {
  return {
    loadConfig: defaultLoadConfig,
    readKey: readAgentKey,
    run: spawnRunner,
    env: process.env,
    cwd: () => process.cwd(),
    readFile: (file) => readFileSync(file, 'utf8'),
    listDir: (dir) => { try { return statSync(dir).isDirectory() ? readdirSync(dir) : null; } catch { return null; } },
    readStdin: async () => {
      const chunks: Buffer[] = [];
      for await (const chunk of process.stdin) chunks.push(Buffer.from(chunk));
      return Buffer.concat(chunks).toString('utf8');
    },
    makeTempDir: () => mkdtempSync(path.join(tmpdir(), 'swayantra-copy-')),
    removeDir: (dir) => { rmSync(dir, { recursive: true, force: true }); },
    out: (line) => { process.stdout.write(`${line}\n`); },
    err: (line) => { process.stderr.write(`${line}\n`); },
    now: () => Date.now(),
    sleep: (ms) => new Promise<void>((resolve) => { setTimeout(resolve, ms); }),
  };
}

// ---- arguments -------------------------------------------------------------------------------------------------

interface Parsed { values: Map<string, string[]>; rest: string[] | null }

/**
 * Flags by their spellings (`-f` and `--filename` are both `file`), each taking a value (`--x v` or `--x=v`); a
 * flag outside `repeatable` may appear once. `--` ends the flags; the words after it are `rest`. A string is the
 * problem with the arguments.
 */
function parseFlags(args: readonly string[], spellings: Readonly<Record<string, string>>, repeatable: readonly string[] = []): Parsed | string {
  const values = new Map<string, string[]>();
  for (let i = 0; i < args.length; i++) {
    const word = args[i]!;
    if (word === '--') return { values, rest: args.slice(i + 1) };
    const eq = word.startsWith('--') ? word.indexOf('=') : -1;
    const spelled = eq > 0 ? word.slice(0, eq) : word;
    const name = Object.prototype.hasOwnProperty.call(spellings, spelled) ? spellings[spelled]! : null;
    if (!name) return word.startsWith('-') ? `unknown option ${JSON.stringify(word)}` : `unexpected word ${JSON.stringify(word)} (a command goes after --)`;
    const value = eq > 0 ? word.slice(eq + 1) : args[++i];
    if (value === undefined || value === '' || /[\0\r\n]/.test(value)) return `${spelled} needs a value`;
    const list = values.get(name) ?? [];
    if (list.length && !repeatable.includes(name)) return `${spelled} may be given once`;
    values.set(name, [...list, value]);
  }
  return { values, rest: null };
}

const first = (p: Parsed, name: string): string | null => p.values.get(name)?.[0] ?? null;
const APPROVAL_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,63}$/;
const NAME_RE = /^[^\x00-\x1f\x7f]{1,128}$/;
const HOST_RE = /^[^\s\x00-\x1f\x7f/@]{1,253}$/;

/** The flags every subcommand takes. */
const COMMON = { '--approval': 'approval', '--runtime': 'runtime' } as const;

interface Common { approvalId: string; runtime: string | null }

function common(p: Parsed): Common | string {
  const approvalId = first(p, 'approval');
  if (!approvalId) return '--approval <id> is required (the approval id the hook named when it held the change)';
  if (!APPROVAL_RE.test(approvalId)) return '--approval must be the approval id the hook named';
  const runtime = first(p, 'runtime');
  if (runtime !== null && !/^[a-z][a-z0-9-]{0,63}$/.test(runtime)) return '--runtime must be a runtime name such as claude-code';
  return { approvalId, runtime };
}

// ---- output ----------------------------------------------------------------------------------------------------

function who(copy: CopyView): string {
  if (copy.reportedBy === 'swayantra') return 'run by Govern Agents';
  if (copy.reportedBy === 'developer-machine') return 'reported by the developer\'s machine (Govern Agents did not observe it)';
  if (copy.reportedBy === 'relay') return 'run and reported by the hybrid relay in your network';
  return 'reported to Govern Agents';
}

/** The last lines every command prints: the copy's status, why, and where the approver sees it. */
function finish(copy: CopyView, deps: CopyDeps): number {
  deps.out(`Copy ${oneLine(copy.id, 64)}: ${oneLine(copy.status, 32)}${copy.reason ? ` (${oneLine(copy.reason, 120)})` : ''}, ${who(copy)}.`);
  if (copy.detail) deps.out(`  ${oneLine(copy.detail)}`);
  deps.out('The approver now sees this result on the change-review card.');
  return copy.status === 'passed' ? COPY_EXIT.passed : COPY_EXIT.notPassed;
}

function failure(e: unknown, deps: CopyDeps, ctx: { approvalId: string; runtime: string | null; client: CopyClient | null }): number {
  if (!(e instanceof CopyApiError)) {
    deps.err(`governagents copy: ${oneLine(e instanceof Error ? e.message : 'the request failed')}`);
    return COPY_EXIT.error;
  }
  deps.err(`governagents copy: ${e.message}${e.status ? ` (HTTP ${e.status}, ${e.code})` : ''}`);
  if (e.status === 404) {
    deps.err(`Check the approval id the hook named (${ctx.approvalId}); a copy is reported by the agent whose change was held.`);
    const agents = ctx.client?.config.runtimeAgents ? Object.keys(ctx.client.config.runtimeAgents) : [];
    if (!ctx.runtime && agents.length) deps.err(`This machine has an agent per runtime (${agents.join(', ')}): add --runtime <runtime> for the one that held the change.`);
  }
  if (e.status === 409) deps.err('The approval is no longer pending (it was decided or it expired), so there is no held change to try.');
  return COPY_EXIT.error;
}

function showTail(label: string, run: RunOutcome, scrub: (s: string) => string, deps: CopyDeps) {
  const why = run.timedOut ? 'did not finish before the deadline' : run.startError ? `could not start (${oneLine(run.startError, 80)})` : `exited ${run.exitCode}`;
  deps.err(`${label} ${why}.`);
  // Line by line: `redactReportText` folds line breaks into spaces.
  const tail = scrub(run.tail).split('\n').filter((l) => l.trim()).slice(-SHOWN_LINES).map((l) => redactReportText(l, 500));
  if (tail.length) deps.err(`Last lines of its output (redacted):\n${tail.map((l) => `  ${l}`).join('\n')}`);
}

const parseCopy = (body: Record<string, unknown>): CopyView => {
  const copy = parseCopyView(body.copy);
  if (!copy) throw new CopyApiError(0, 'invalid-reply', 'the control plane returned no copy');
  return copy;
};

/**
 * A copy request is itself governed. The tenant's policy can hold it for a person (202
 * `approval-required`: nothing was made; the same command again once that approval is granted), and one copy per
 * approval runs at a time (200 `existing`: the one already queued or running). Null for any other reply.
 */
function heldCopyRequest(body: Record<string, unknown>, deps: CopyDeps): number | null {
  if (body.error !== 'approval-required') return null;
  const approval = typeof body.pendingApprovalId === 'string' ? ` (approval ${oneLine(body.pendingApprovalId, 64)})` : '';
  deps.out(`Govern Agents' policy holds this copy for a person${approval}; nothing was made.`);
  deps.out(typeof body.message === 'string' ? `  ${oneLine(body.message)}` : '  Run the same command again once it is approved.');
  return COPY_EXIT.notPassed;
}
const existingNote = (body: Record<string, unknown>, copy: CopyView) =>
  body.existing === true ? `A copy of this approval is already ${oneLine(copy.status, 32)} (copy ${oneLine(copy.id, 64)}); one copy runs at a time, so no second one was made.` : null;

// ---- terraform -------------------------------------------------------------------------------------------------

/** A plan that did not complete: no counts, `errored`. */
const erroredSummary = (): TerraformPlanSummary => ({ ...summarizeTerraformPlan({}), errored: true });

export function terraformSummaryLines(s: TerraformPlanSummary): string[] {
  if (s.errored && s.total === 0) return ['The plan did not complete; it is reported as errored, with no changes counted.'];
  const c = s.counts;
  const lines = [`Plan: ${c.create} to create, ${c.update} to update, ${c.replace} to replace, ${c.delete} to delete${c.read ? `, ${c.read} to read` : ''}; ${s.destroys} destroyed (deletes and replacements)${s.drift ? `; ${s.drift} drifted outside Terraform` : ''}.`];
  if (s.errored) lines.push('Terraform marked the plan as errored.');
  const destroyed = s.changes.filter((ch) => ch.actions.includes('delete'));
  if (destroyed.length) {
    lines.push('Will destroy:');
    for (const ch of destroyed) lines.push(`  ${ch.address} (${ch.actions.includes('create') ? 'replace' : 'delete'})`);
  }
  if (s.destroys > destroyed.length) lines.push(`  … and ${s.destroys - destroyed.length} more not listed`);
  return lines;
}

async function copyTerraform(args: readonly string[], deps: CopyDeps): Promise<number> {
  const p = parseFlags(args, { ...COMMON, '--dir': 'dir', '--var-file': 'var-file', '--terraform': 'terraform' }, ['var-file']);
  const c = typeof p === 'string' ? p : common(p);
  if (typeof p === 'string' || typeof c === 'string') { deps.err(`governagents copy terraform: ${typeof p === 'string' ? p : c}`); return COPY_EXIT.error; }
  const dir = path.resolve(deps.cwd(), first(p, 'dir') ?? '.');
  const terraform = first(p, 'terraform') ?? 'terraform';
  // A --var-file is read from where the command was typed, also with --dir (terraform would read it from the dir).
  const extra = [...(p.values.get('var-file') ?? []).map((f) => `-var-file=${path.resolve(deps.cwd(), f)}`), ...(p.rest ?? [])];
  let client: CopyClient | null = null;
  try {
    // Signed in first, so a missing configuration does not cost a plan.
    client = await copyClient(deps, c.runtime);
    deps.out(`Running ${terraform} plan in ${dir} with your terraform and credentials; the plan file stays on this machine and is deleted afterwards.`);
    let summary: TerraformPlanSummary;
    const tmp = deps.makeTempDir();
    try {
      const planFile = path.join(tmp, 'swayantra-copy.tfplan');
      const plan = await deps.run([terraform, 'plan', '-input=false', '-lock=false', '-no-color', `-out=${planFile}`, ...extra], { cwd: dir, tailChars: COPY_REPORT_BOUNDS.outputTail });
      if (plan.exitCode !== 0) {
        showTail(`${terraform} plan`, plan, (s) => s, deps);
        summary = erroredSummary();
      } else {
        const shown = await deps.run([terraform, 'show', '-json', planFile], { cwd: dir, keepStdout: true, tailChars: COPY_REPORT_BOUNDS.outputTail });
        let json: unknown;
        if (shown.exitCode === 0) { try { json = JSON.parse(shown.stdout); } catch { json = undefined; } }
        if (isRecord(json)) summary = summarizeTerraformPlan(json);
        else {
          // stdout is the plan with its values; only the (redacted) tail of a failure is shown.
          showTail(`${terraform} show -json`, { ...shown, tail: shown.exitCode === 0 ? 'the output was not a JSON plan' : shown.tail }, (s) => s, deps);
          summary = erroredSummary();
        }
      }
    } finally {
      try { deps.removeDir(tmp); } catch { deps.err(`governagents copy terraform: could not delete ${tmp}; delete it yourself (the plan file holds the plan's values).`); }
    }
    for (const line of terraformSummaryLines(summary)) deps.out(line);
    const reply = await client.request('POST', '', { approvalId: c.approvalId, target: 'terraform', summary });
    const held = heldCopyRequest(reply.body, deps);
    if (held !== null) return held;
    const copy = parseCopy(reply.body);
    const existing = existingNote(reply.body, copy);
    deps.out(existing ?? 'Sent the summary (resource addresses and actions only).');
    return finish(copy, deps);
  } catch (e) {
    return failure(e, deps, { ...c, client });
  }
}

// ---- postgres --------------------------------------------------------------------------------------------------

/** A URL whose scheme names Postgres in any driver form: `postgres://`, `postgresql+psycopg://`, `jdbc:postgresql://`, … */
export function isPostgresUrl(value: string): boolean {
  const m = /^\s*((?:[a-z][a-z0-9+.-]*:)?[a-z][a-z0-9+.-]*):\/\//i.exec(value);
  return !!m && /postgres/i.test(m[1]!);
}

/** The copy's connection in the driver form `original` had (JDBC takes the login as parameters). */
export function repointPostgresUrl(original: string, copyUrl: string): string {
  const lead = original.trim();
  if (/^jdbc:/i.test(lead)) {
    const url = new URL(copyUrl);
    const params = new URLSearchParams();
    if (url.username) params.set('user', decodeURIComponent(url.username));
    if (url.password) params.set('password', decodeURIComponent(url.password));
    for (const [k, v] of url.searchParams) params.set(k, v);
    const query = params.toString();
    return `jdbc:postgresql://${url.port ? `${url.hostname}:${url.port}` : url.hostname}${url.pathname}${query ? `?${query}` : ''}`;
  }
  return `${lead.slice(0, lead.indexOf('://'))}${copyUrl.slice(copyUrl.indexOf('://'))}`;
}

/**
 * The migration command's environment: `DATABASE_URL` and `PGHOST`/`PGPORT`/`PGUSER`/`PGPASSWORD`/`PGDATABASE`
 * (and `PGSSLMODE` from the URL) for the copy. Every other `PG*` variable is dropped (a `PGSERVICE` or `PGPASSFILE`
 * could point elsewhere), and any other variable that holds a URL whose scheme names Postgres (also
 * `postgresql+psycopg://`, `jdbc:postgresql://`, …) is pointed at the copy too, in its own driver form, so no
 * production URL reaches the command; `repointed` names them. `fromFiles` are the database URLs `.env` files name
 * (`envFileDatabaseUrls`): a variable set in the environment wins over a `.env` file in the usual loaders, so each one
 * the environment does not already set is set to the copy as well (`added`).
 */
export function copyDatabaseEnv(
  base: Readonly<Record<string, string | undefined>>, connectionUrl: string, fromFiles: ReadonlyArray<{ key: string; value: string; file: string }> = [],
): { env: Record<string, string>; repointed: string[]; added: Array<{ key: string; file: string }> } {
  const url = new URL(connectionUrl);
  if (!['postgres:', 'postgresql:'].includes(url.protocol) || !url.hostname) throw new Error('the copy\'s connection is not a Postgres URL');
  const env: Record<string, string> = {};
  const repointed: string[] = [];
  for (const [key, value] of Object.entries(base)) {
    if (value === undefined) continue;
    const upper = key.toUpperCase();
    if (upper.startsWith('PG') || upper === 'DATABASE_URL') continue;
    if (isPostgresUrl(value)) { env[key] = repointPostgresUrl(value, connectionUrl); repointed.push(key); continue; }
    env[key] = value;
  }
  env.DATABASE_URL = connectionUrl;
  env.PGHOST = url.hostname.replace(/^\[|\]$/g, '');
  env.PGPORT = url.port || '5432';
  if (url.username) env.PGUSER = decodeURIComponent(url.username);
  if (url.password) env.PGPASSWORD = decodeURIComponent(url.password);
  const database = decodeURIComponent(url.pathname.replace(/^\//, ''));
  if (database) env.PGDATABASE = database;
  const sslmode = url.searchParams.get('sslmode');
  if (sslmode) env.PGSSLMODE = sslmode;
  const added: Array<{ key: string; file: string }> = [];
  for (const f of fromFiles) {
    if (Object.prototype.hasOwnProperty.call(env, f.key) || f.key.toUpperCase().startsWith('PG')) continue;
    env[f.key] = repointPostgresUrl(f.value, connectionUrl);
    added.push({ key: f.key, file: f.file });
  }
  return { env, repointed: repointed.sort(), added };
}

/** A config file the migration command may read, as found in its working directory (relative path and text). */
export interface ConfigFile { path: string; text: string }

/** Config files that commonly name a database, read when present in the working directory. */
const DATABASE_CONFIG_FILES = [
  'alembic.ini', 'flyway.conf', 'flyway.toml', 'liquibase.properties', 'config/database.yml', 'prisma/schema.prisma', 'schema.prisma',
  'knexfile.js', 'knexfile.ts', 'knexfile.cjs', 'knexfile.mjs', 'ormconfig.json', 'ormconfig.js', 'ormconfig.ts', 'drizzle.config.ts', 'drizzle.config.js',
  'database.json', 'dbconfig.yml', 'sqitch.conf', 'config/config.json',
];
const ENV_FILE = /^\.env(?:\..+)?$/;
const ENV_FILE_EXAMPLE = /\.(?:example|sample|template|dist|defaults?)$/i;
/** A variable that names one part of a database connection on its own (host, user, password, …); `PG*` are replaced. */
const DB_PART_KEY = /^(?:[A-Z0-9]+_)*(?:DB|DATABASE|POSTGRES|POSTGRESQL|PSQL)_?(?:HOST|HOSTNAME|SERVER|ADDR|ADDRESS|PORT|USER|USERNAME|PASSWORD|PASS|PWD|NAME)$/i;
const URL_IN_TEXT = /(?:jdbc:)?postgres(?:ql)?(?:\+[a-z0-9]+)?:\/\/[^\s"'`]|\bdb:pg:/i;

function envFileEntries(text: string): Array<{ key: string; value: string }> {
  const out: Array<{ key: string; value: string }> = [];
  for (const raw of text.split(/\r?\n/)) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*?)\s*$/.exec(raw);
    if (!m) continue;
    let value = m[2]!;
    const quoted = /^(["'])(.*)\1$/.exec(value);
    value = quoted ? quoted[2]! : value.replace(/\s+#.*$/, '');
    out.push({ key: m[1]!, value });
  }
  return out;
}

/** The working directory's `.env*` files (not examples) and known database config files that exist. */
export function readDatabaseConfigFiles(deps: Pick<CopyDeps, 'cwd' | 'listDir' | 'readFile'>): ConfigFile[] {
  const cwd = deps.cwd();
  const envFiles = (deps.listDir(cwd) ?? []).filter((f) => ENV_FILE.test(f) && !ENV_FILE_EXAMPLE.test(f)).sort();
  const out: ConfigFile[] = [];
  for (const rel of [...envFiles, ...DATABASE_CONFIG_FILES]) {
    try { out.push({ path: rel, text: deps.readFile(path.join(cwd, rel)) }); } catch { /* not there */ }
  }
  return out;
}

/** The database URLs `.env*` files name, by variable (the first file that names one wins). */
export function envFileDatabaseUrls(files: readonly ConfigFile[]): Array<{ key: string; value: string; file: string }> {
  const out: Array<{ key: string; value: string; file: string }> = [];
  for (const f of files) {
    if (!ENV_FILE.test(path.basename(f.path))) continue;
    for (const { key, value } of envFileEntries(f.text)) if (isPostgresUrl(value) && !out.some((o) => o.key === key)) out.push({ key, value, file: f.path });
  }
  return out;
}

const partsWarning = (where: string, keys: string[]) =>
  `${where} sets ${keys.join(', ')}: if the command reads ${keys.length === 1 ? 'it' : 'them'}, it may reach that database instead of the copy`;

/**
 * What may point the migration at another database than the copy, in plain words with names only (never a
 * value): a variable that names a connection part on its own (the environment's or a `.env` file's), and known config
 * files that name a database (Alembic, Flyway, Liquibase, Rails, Prisma, knex, TypeORM, Drizzle, Sequelize, Sqitch).
 * `env` is the command's environment as it will run; `base` is this process's.
 */
export function databaseConfigWarnings(env: Readonly<Record<string, string>>, base: Readonly<Record<string, string | undefined>>, files: readonly ConfigFile[]): string[] {
  const warnings: string[] = [];
  const parts = (keys: Iterable<string>) => [...new Set([...keys].filter((k) => DB_PART_KEY.test(k) && !k.toUpperCase().startsWith('PG')))].sort();
  const fromEnv = parts(Object.keys(base).filter((k) => base[k] !== undefined && base[k] !== ''));
  if (fromEnv.length) warnings.push(partsWarning('the environment', fromEnv));
  const may = (what: string) => `${what}: the command may use it instead of the copy`;
  for (const f of files) {
    const name = path.basename(f.path);
    if (ENV_FILE.test(name)) {
      const keys = parts(envFileEntries(f.text).filter((e) => e.value && !Object.prototype.hasOwnProperty.call(env, e.key)).map((e) => e.key));
      if (keys.length) warnings.push(partsWarning(f.path, keys));
      continue;
    }
    if (name === 'alembic.ini') {
      const m = /^\s*sqlalchemy\.url\s*=\s*(\S.*)$/m.exec(f.text);
      if (m && !/^driver:\/\//i.test(m[1]!) && !/^%\(/.test(m[1]!)) warnings.push(may(`${f.path} sets sqlalchemy.url`));
    } else if (name === 'flyway.conf') {
      if (/^\s*flyway\.url\s*=\s*\S/m.test(f.text)) warnings.push(may(`${f.path} sets flyway.url`));
    } else if (name === 'flyway.toml' || name === 'liquibase.properties') {
      if (/^\s*url\s*[:=]\s*\S/m.test(f.text)) warnings.push(may(`${f.path} sets url`));
    } else if (name === 'schema.prisma') {
      if (/\b(?:url|directUrl|shadowDatabaseUrl)\s*=\s*"[a-z][a-z0-9+.-]*:\/\//i.test(f.text)) warnings.push(may(`${f.path} names a database in the file itself`));
      for (const m of f.text.matchAll(/\b(url|directUrl|shadowDatabaseUrl)\s*=\s*env\(\s*"([^"]+)"\s*\)/g)) {
        if (!Object.prototype.hasOwnProperty.call(env, m[2]!)) warnings.push(`${f.path} reads ${m[1]} from ${m[2]}, which is not set for this run: Prisma may read it from a .env file and use that database`);
      }
    } else if (URL_IN_TEXT.test(f.text) || /^\s*["']?(?:host|url|database)["']?\s*:\s*\S/m.test(f.text)) {
      warnings.push(may(`${f.path} names a database`));
    }
  }
  return warnings;
}

/** Replaces the connection URL and its password, as given and decoded, wherever a command printed them. */
export function connectionScrubber(connectionUrl: string): (text: string) => string {
  const secrets = new Set<string>([connectionUrl]);
  try {
    const url = new URL(connectionUrl);
    if (url.password) { secrets.add(url.password); try { secrets.add(decodeURIComponent(url.password)); } catch { /* as given only */ } }
    const bare = new URL(connectionUrl); bare.search = ''; bare.hash = '';
    secrets.add(bare.toString());
  } catch { /* the URL itself only */ }
  const list = [...secrets].filter((s) => s.length >= 4).sort((a, b) => b.length - a.length);
  return (text) => list.reduce((t, s) => t.split(s).join('[redacted]'), text);
}

const commandLine = (argv: readonly string[]) => argv.map((a) => (/^[\w@%+=:,./-]+$/.test(a) ? a : JSON.stringify(a))).join(' ');

async function copyPostgres(args: readonly string[], deps: CopyDeps): Promise<number> {
  const p = parseFlags(args, { ...COMMON, '--target': 'target', '--host': 'host' });
  const c = typeof p === 'string' ? p : common(p);
  if (typeof p === 'string' || typeof c === 'string') { deps.err(`governagents copy postgres: ${typeof p === 'string' ? p : c}`); return COPY_EXIT.error; }
  const argv = p.rest ?? [];
  if (!argv.length) { deps.err('governagents copy postgres: give the migration command after -- (for example: -- npx prisma migrate deploy)'); return COPY_EXIT.error; }
  if (argv.some((a) => a.includes('\0'))) { deps.err('governagents copy postgres: the command has a NUL character'); return COPY_EXIT.error; }
  const target = first(p, 'target'), host = first(p, 'host');
  if (target !== null && !NAME_RE.test(target)) { deps.err('governagents copy postgres: --target must be a copy target name'); return COPY_EXIT.error; }
  if (host !== null && !HOST_RE.test(host)) { deps.err('governagents copy postgres: --host must be a database host name'); return COPY_EXIT.error; }
  let client: CopyClient | null = null;
  try {
    client = await copyClient(deps, c.runtime);
    deps.out('Asking Govern Agents for a disposable copy of the database…');
    const created = await client.request('POST', '', { approvalId: c.approvalId, target: 'postgres', ...(target ? { copyTarget: target } : {}), ...(host ? { host } : {}) }, SERVER_BOUNDED);
    const held = heldCopyRequest(created.body, deps);
    if (held !== null) return held;
    const copy = parseCopy(created.body);
    const existing = existingNote(created.body, copy);
    if (existing) {
      // Its connection was handed out once, to the request that made it; this run does not get it again.
      deps.out(existing);
      deps.out('The migration did not run here. The approver sees that copy\'s result when the machine that made it reports.');
      return finish(copy, deps);
    }
    if (copy.status === 'unavailable' || created.status !== 201) {
      deps.out('No disposable copy could be made, so the migration did not run. This is not a pass: the approver sees that no copy was tried.');
      return finish(copy, deps);
    }
    const connectionUrl = typeof created.body.connectionUrl === 'string' ? created.body.connectionUrl : null;
    if (!connectionUrl) throw new CopyApiError(0, 'invalid-reply', 'the control plane returned no connection for the copy; the server removes it at its deadline');
    // `.env` files and config files in the working directory can point the command at another database.
    const configFiles = readDatabaseConfigFiles(deps);
    let prepared: ReturnType<typeof copyDatabaseEnv>;
    try { prepared = copyDatabaseEnv(deps.env, connectionUrl, envFileDatabaseUrls(configFiles)); }
    catch { throw new CopyApiError(0, 'invalid-reply', 'the copy\'s connection is not a Postgres URL; the server removes the copy at its deadline'); }
    const warnings = databaseConfigWarnings(prepared.env, deps.env, configFiles);
    const scrub = connectionScrubber(connectionUrl);
    const deadlineAt = typeof created.body.deadlineAt === 'string' ? created.body.deadlineAt : copy.deadlineAt;
    const deadlineMs = deadlineAt ? Date.parse(deadlineAt) : Number.NaN;
    const timeoutMs = Number.isFinite(deadlineMs) ? Math.max(1_000, deadlineMs - deps.now()) : undefined;
    deps.out(`Copy ${oneLine(copy.id, 64)} is ready${deadlineAt ? ` until ${oneLine(deadlineAt, 40)}` : ' with no time limit (the plan sets none)'}. Its connection is in the command's environment only (DATABASE_URL and PG*).`);
    if (prepared.repointed.length) deps.out(`Also pointed at the copy, because they held a Postgres URL: ${prepared.repointed.join(', ')}.`);
    if (prepared.added.length) deps.out(`Also pointed at the copy, because a .env file named a database: ${prepared.added.map((a) => `${a.key} (${a.file})`).join(', ')}.`);
    for (const w of warnings) deps.err(`Warning: ${w}.`);
    if (warnings.length) deps.err('Govern Agents reads the copy\'s schema before and after the run: if nothing changed on the copy, the result is not a pass. These warnings are sent with the report.');
    const command = redactReportText(scrub(commandLine(argv)), COPY_REPORT_BOUNDS.commandLength);
    deps.out(`Running: ${command}`);
    const run = await deps.run(argv, { cwd: deps.cwd(), env: prepared.env, ...(timeoutMs === undefined ? {} : { timeoutMs }), tailChars: COPY_REPORT_BOUNDS.outputTail });
    const raw = run.exitCode ?? (run.startError ? 127 : -1);
    const report: MigrationRunReport = {
      exitCode: run.timedOut ? -1 : raw < -1 || raw > 255 ? 255 : raw,
      durationMs: Math.max(0, Math.round(run.durationMs)),
      command,
      outputTail: redactReportText(scrub(run.startError ? `could not start ${argv[0]}: ${run.startError}\n${run.tail}` : run.tail), COPY_REPORT_BOUNDS.outputTail),
      timedOut: run.timedOut,
      ...(warnings.length ? { warnings: boundedWarnings(warnings.map(scrub)) } : {}),
    };
    if (report.exitCode === 0 && !report.timedOut) deps.out(`The migration exited 0 in ${(report.durationMs / 1000).toFixed(1)} s.`);
    else showTail('The migration', run, scrub, deps);
    const reported = await client.request('POST', `/${encodeURIComponent(copy.id)}/result`, { ...report }, SERVER_BOUNDED);
    deps.out('Reported the run; Govern Agents now removes the disposable copy.');
    return finish(parseCopy(reported.body), deps);
  } catch (e) {
    return failure(e, deps, { ...c, client });
  }
}

// ---- kubernetes ------------------------------------------------------------------------------------------------

class ManifestError extends Error {}

/** One file's documents: JSON (an object or an array) or YAML, multi-document, with YAML 1.1 rules as kubectl reads them. */
export function parseManifestText(text: string, label: string): unknown[] {
  const lead = text.trimStart();
  if (lead.startsWith('{') || lead.startsWith('[')) {
    try { const value: unknown = JSON.parse(text); return Array.isArray(value) ? value : [value]; } catch { /* YAML flow style, below */ }
  }
  const out: unknown[] = [];
  for (const doc of parseAllDocuments(text, { version: '1.1' })) {
    const problem = doc.errors[0];
    if (problem) throw new ManifestError(`${label} is not valid YAML or JSON (${oneLine(problem.message, 200)})`);
    const value: unknown = doc.toJS({ maxAliasCount: 100 });
    if (value !== null && value !== undefined) out.push(value);
  }
  return out;
}

interface Entry { manifest: unknown; file: string; secret: boolean }

/** Arrays and `kind: *List` objects become their items; a `SecretList`'s items are Secrets whatever they say. */
function flatten(value: unknown, file: string, into: Entry[], inSecretList = false): void {
  if (Array.isArray(value)) { for (const v of value) flatten(v, file, into, inSecretList); return; }
  if (isRecord(value) && typeof value.kind === 'string' && value.kind.endsWith('List') && Array.isArray(value.items)) {
    for (const item of value.items) flatten(item, file, into, inSecretList || value.kind === 'SecretList');
    return;
  }
  into.push({ manifest: value, file, secret: inSecretList || (isRecord(value) && value.kind === 'Secret') });
}

/** The manifests to send and the Secrets left out (with the file each came from). */
export function manifestsWithoutSecrets(entries: readonly Entry[]): { manifests: unknown[]; dropped: Array<{ name: string; file: string }> } {
  const manifests: unknown[] = [], dropped: Array<{ name: string; file: string }> = [];
  for (const e of entries) {
    if (!e.secret) { manifests.push(e.manifest); continue; }
    const meta = isRecord(e.manifest) && isRecord(e.manifest.metadata) ? e.manifest.metadata : {};
    dropped.push({ name: typeof meta.name === 'string' ? meta.name : '(unnamed)', file: e.file });
  }
  return { manifests, dropped };
}

async function readManifests(files: readonly string[], deps: CopyDeps): Promise<Entry[]> {
  const entries: Entry[] = [];
  let stdinUsed = false;
  for (const given of files) {
    if (given === '-') {
      if (stdinUsed) throw new ManifestError('-f - (standard input) may be given once');
      stdinUsed = true;
      flatten(parseManifestText(await deps.readStdin(), 'standard input'), 'standard input', entries);
      continue;
    }
    const full = path.resolve(deps.cwd(), given);
    const listed = deps.listDir(full);
    const paths = listed === null ? [full] : listed.filter((f) => /\.(?:ya?ml|json)$/i.test(f)).sort().map((f) => path.join(full, f));
    if (listed !== null && !paths.length) throw new ManifestError(`${given} has no .yaml, .yml or .json file`);
    for (const file of paths) {
      let text: string;
      try { text = deps.readFile(file); } catch { throw new ManifestError(`could not read ${file}`); }
      flatten(parseManifestText(text, file), file, entries);
    }
  }
  return entries;
}

const str = (v: unknown, max = 200) => (typeof v === 'string' ? oneLine(v, max) : '');

/** Per-item status, effect and changed field paths of a Kubernetes copy (the proxy's dry-run and clone summaries). */
export function kubernetesResultLines(copy: CopyView): string[] {
  const s = copy.summary ?? {};
  const dry = isRecord(s.dryRun) ? s.dryRun : s;
  const lines: string[] = [];
  const items = Array.isArray(dry.items) ? dry.items.filter(isRecord) : [];
  for (const item of items) {
    const where = `${str(item.kind, 80)} ${str(item.namespace, 80) ? `${str(item.namespace, 80)}/` : ''}${str(item.name, 253)}`;
    const changed = Array.isArray(item.changedPaths) ? item.changedPaths.filter((x): x is string => typeof x === 'string').map((x) => oneLine(x, 200)) : [];
    lines.push(`  ${(str(item.status, 20) || 'unknown').padEnd(10)} ${where}${str(item.effect) ? `: ${str(item.effect)}` : ''}${changed.length ? ` (changed: ${changed.join(', ')})` : ''}${str(item.detail) ? `; ${str(item.detail)}` : ''}`);
  }
  if (!items.length && str(dry.effect)) {
    const changed = Array.isArray(dry.changedPaths) ? dry.changedPaths.filter((x): x is string => typeof x === 'string').map((x) => oneLine(x, 200)) : [];
    lines.push(`  ${str(dry.effect)}${changed.length ? ` (changed: ${changed.join(', ')})` : ''}`);
  }
  if (isRecord(s.clone)) {
    const clone = s.clone;
    const state = clone.ready === true ? 'ready' : clone.ready === false ? 'not ready' : str(clone.effect) || 'tried';
    lines.push(`  cloned namespace${str(clone.namespace, 80) ? ` ${str(clone.namespace, 80)}` : ''}: ${state}${str(clone.readiness) ? ` (${str(clone.readiness)})` : ''}`);
  }
  return lines;
}

async function copyKubernetes(args: readonly string[], deps: CopyDeps): Promise<number> {
  const p = parseFlags(args, { ...COMMON, '--source': 'source', '-f': 'file', '--filename': 'file', '-n': 'namespace', '--namespace': 'namespace' }, ['file']);
  const c = typeof p === 'string' ? p : common(p);
  if (typeof p === 'string' || typeof c === 'string') { deps.err(`governagents copy kubernetes: ${typeof p === 'string' ? p : c}`); return COPY_EXIT.error; }
  const fail = (message: string) => { deps.err(`governagents copy kubernetes: ${message}`); return COPY_EXIT.error; };
  if (p.rest !== null) return fail('takes no command after --');
  const source = first(p, 'source'), namespace = first(p, 'namespace'), files = p.values.get('file') ?? [];
  if (!source || !NAME_RE.test(source)) return fail('--source <name> is required (the Kubernetes credential source the change uses)');
  if (!files.length) return fail('-f <file> is required (a manifest file, a directory of them, or - for standard input)');
  if (namespace !== null && !/^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/.test(namespace)) return fail('-n must be a Kubernetes namespace name');
  let manifests: Array<Record<string, unknown>>;
  try {
    const entries = await readManifests(files, deps);
    if (!entries.length) return fail('nothing to send: the files hold no manifest');
    const { manifests: kept, dropped } = manifestsWithoutSecrets(entries);
    for (const d of dropped) deps.out(`Left out Secret ${JSON.stringify(oneLine(d.name, 253))} (${oneLine(d.file)}): Secrets are never sent to Govern Agents.`);
    if (!kept.length) return fail('nothing to send: there is no manifest other than Secrets');
    manifests = parseKubernetesManifests(kept);
  } catch (e) {
    if (e instanceof ManifestError || e instanceof CopyReportError) return fail(e.message);
    return fail('could not read the manifests');
  }
  let client: CopyClient | null = null;
  try {
    client = await copyClient(deps, c.runtime);
    const created = await client.request('POST', '', { approvalId: c.approvalId, target: 'kubernetes', source, manifests, ...(namespace ? { defaultNamespace: namespace } : {}) });
    const held = heldCopyRequest(created.body, deps);
    if (held !== null) return held;
    let copy = parseCopy(created.body);
    const existing = existingNote(created.body, copy);
    // A copy already running for this approval is waited for in the same way; these manifests were not sent to it.
    deps.out(existing ?? `Sent ${manifests.length} manifest${manifests.length === 1 ? '' : 's'} for a server-side dry run with source ${JSON.stringify(source)}; the Govern Agents credential proxy runs it (copy ${oneLine(copy.id, 64)}, ${oneLine(copy.status, 32)}).`);
    const deadlineMs = copy.deadlineAt ? Date.parse(copy.deadlineAt) : Number.NaN;
    const deadline = Number.isFinite(deadlineMs) ? deadlineMs : null;
    if (deadline === null && (copy.status === 'queued' || copy.status === 'running')) deps.out('The plan sets no time limit for copies, so this waits until the copy is done (Ctrl-C stops waiting; the approver still sees the result).');
    let misses = 0;
    while (copy.status === 'queued' || copy.status === 'running') {
      if (deadline !== null && deps.now() >= deadline) {
        deps.out(`Copy ${oneLine(copy.id, 64)} has not finished by its deadline; the approver sees its result on the change-review card when it does.`);
        return COPY_EXIT.notPassed;
      }
      await deps.sleep(COPY_POLL_MS);
      try {
        copy = parseCopy((await client.request('GET', `/${encodeURIComponent(copy.id)}`)).body);
        misses = 0;
      } catch (e) {
        // A refusal ends the wait; a dropped connection is tried again at the next poll, a few times.
        if (e instanceof CopyApiError && e.status >= 400 && e.status < 500) {
          deps.err(`governagents copy: could not read copy ${oneLine(copy.id, 64)}: ${e.message} (HTTP ${e.status}, ${e.code})`);
          return COPY_EXIT.error;
        }
        if (!(e instanceof CopyApiError) || ++misses >= 5) throw e;
      }
    }
    for (const line of kubernetesResultLines(copy)) deps.out(line);
    return finish(copy, deps);
  } catch (e) {
    return failure(e, deps, { ...c, client });
  }
}

// ---- entry -----------------------------------------------------------------------------------------------------

/** `args` are the words after `copy`. Returns the exit code, or `'usage'` for a subcommand it does not know. */
export async function copyMain(args: readonly string[], deps: CopyDeps = defaultCopyDeps()): Promise<number | 'usage'> {
  const own = args.indexOf('--') < 0 ? args : args.slice(0, args.indexOf('--'));
  if (own.includes('--help') || own.includes('-h') || args[0] === 'help') { deps.out(COPY_HELP); return 0; }
  switch (args[0]) {
    case 'terraform': return copyTerraform(args.slice(1), deps);
    case 'postgres': return copyPostgres(args.slice(1), deps);
    case 'kubernetes': return copyKubernetes(args.slice(1), deps);
    default: return 'usage';
  }
}
