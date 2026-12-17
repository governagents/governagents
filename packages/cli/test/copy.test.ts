/**
 * `governagents copy terraform|postgres|kubernetes`. Every test injects the runner and the
 * control plane's fetch: no terraform, migration tool or cluster is started, and no request leaves the process.
 */
import { describe, expect, it } from 'bun:test';
import { generateAgentKeypair, verifySignedRequest } from '@governagents/agent-identity';
import { connectionScrubber, copyDatabaseEnv, copyMain, databaseConfigWarnings, kubernetesResultLines, parseManifestText, COPY_HELP, COPY_POLL_MS, type CopyDeps } from '../src/commands/copy';
import { spawnRunner, type RunOptions, type RunOutcome } from '../src/copy/runner';
import type { HookConfig } from '../src/hook/config';
import type { HookRequestInit, HookResponse } from '../src/hook/http-client';

const kp = generateAgentKeypair();
const cursorKp = generateAgentKeypair();
const APPROVAL = '6f1c1f5e-8d0a-4a51-9a51-2f6d7f0c9a11';
const NOW = Date.parse('2026-11-20T10:00:00.000Z');
const baseConfig: HookConfig = {
  source: 'user', path: '/fake/config', origin: 'https://control.example.com', tenant: 'acme', agentId: 'agent-main', keyPath: '/fake/key',
  pinnedHost: 'control.example.com', bundlePublicKeys: [], caFile: null, osUser: 'dev',
};

interface Call { method: string; path: string; body: Record<string, unknown> | null; agentId: string }
type Route = (call: Call) => { status: number; body: unknown };

function fixture(route: Route, opts: { config?: HookConfig; files?: Record<string, string>; env?: Record<string, string> } = {}) {
  const out: string[] = [], err: string[] = [], calls: Call[] = [], runs: Array<{ argv: readonly string[]; opts: RunOptions }> = [], removed: string[] = [], sleeps: number[] = [];
  /** Per request: whether it carried a client timeout signal. */
  const signals: boolean[] = [];
  let now = NOW;
  const config = opts.config ?? baseConfig;
  const keys: Record<string, { pem: string; publicKey: string }> = { '/fake/key': { pem: kp.privateKeyPem, publicKey: kp.publicKey }, '/fake/cursor-key': { pem: cursorKp.privateKeyPem, publicKey: cursorKp.publicKey } };
  const fetch = async (url: string, init: HookRequestInit): Promise<HookResponse> => {
    const u = new URL(url);
    expect(u.origin).toBe('https://control.example.com');
    expect(init.redirect).toBe('manual');
    expect(init.tls?.rejectUnauthorized).toBe(true);
    const headers = new Headers(init.headers as Record<string, string>);
    const agentId = headers.get('x-swayantra-agent') ?? '';
    const key = Object.values(keys).find((k) => verifySignedRequest({ method: init.method!, path: u.pathname, body: init.body ?? '', header: (n: string) => headers.get(n), publicKey: k.publicKey }).ok);
    expect(key).toBeDefined();
    const call: Call = { method: init.method!, path: u.pathname, body: init.body ? JSON.parse(init.body) : null, agentId };
    calls.push(call);
    signals.push(init.signal !== undefined);
    const r = route(call);
    return { status: r.status, headers: new Headers(), text: async () => JSON.stringify(r.body) };
  };
  let runner: (argv: readonly string[], o: RunOptions) => Promise<RunOutcome> = async () => { throw new Error('no runner in this test'); };
  const deps: CopyDeps = {
    loadConfig: () => ({ ok: true, config }),
    readKey: (p) => (keys[p] ? { ok: true, pem: keys[p]!.pem } : { ok: false, reason: 'no key' }),
    fetch,
    run: (argv, o) => { runs.push({ argv, opts: o }); return runner(argv, o); },
    env: opts.env ?? { PATH: '/usr/bin:/bin', HOME: '/home/dev' },
    cwd: () => '/work/repo',
    readFile: (file) => { const t = opts.files?.[file]; if (t === undefined) throw new Error('ENOENT'); return t; },
    listDir: () => null,
    readStdin: async () => '',
    makeTempDir: () => '/tmp/swayantra-copy-test',
    removeDir: (dir) => { removed.push(dir); },
    out: (l) => { out.push(l); },
    err: (l) => { err.push(l); },
    now: () => now,
    sleep: async (ms) => { sleeps.push(ms); now += ms; },
  };
  return { deps, out, err, calls, runs, removed, sleeps, signals, setRunner: (r: typeof runner) => { runner = r; }, advance: (ms: number) => { now += ms; } };
}

const view = (over: Record<string, unknown> = {}) => ({
  id: 'copy-1', decisionId: 'd-1', approvalId: APPROVAL, target: 'terraform', method: 'plan', runner: 'developer-machine', status: 'passed',
  reportedBy: 'developer-machine', reason: null, detail: null, summary: null, sourceName: null,
  cleanup: { status: 'not-needed', detail: null, at: null }, createdAt: new Date(NOW).toISOString(), finishedAt: null, deadlineAt: null, ...over,
});
const ok = (over: Partial<RunOutcome> = {}): RunOutcome => ({ exitCode: 0, stdout: '', tail: '', timedOut: false, durationMs: 1200, ...over });

const PLAN = {
  format_version: '1.2', terraform_version: '1.9.5',
  resource_changes: [
    { address: 'aws_db_instance.main', type: 'aws_db_instance', change: { actions: ['delete', 'create'], before: { password: 'hunter2-db-password' }, after: { password: 'hunter2-db-password' } } },
    { address: 'aws_s3_bucket.logs', type: 'aws_s3_bucket', change: { actions: ['delete'], before: { bucket: 'logs' }, after: null } },
    { address: 'aws_iam_role.app', type: 'aws_iam_role', change: { actions: ['update'], after: { name: 'app' } } },
    { address: 'aws_sqs_queue.jobs', type: 'aws_sqs_queue', change: { actions: ['create'], after: { name: 'jobs' } } },
    { address: 'data.aws_caller_identity.me', type: 'aws_caller_identity', change: { actions: ['read'] } },
    { address: 'aws_vpc.main', type: 'aws_vpc', change: { actions: ['no-op'] } },
  ],
  variables: { db_password: { value: 'hunter2-db-password' } },
};

describe('governagents copy terraform', () => {
  it('plans into a temporary file, sends only addresses and actions, deletes the file and prints what is destroyed', async () => {
    const f = fixture(() => ({ status: 201, body: { copy: view() } }));
    f.setRunner(async (argv) => (argv[1] === 'plan' ? ok({ tail: 'Plan: 1 to add, 1 to change, 2 to destroy.' }) : ok({ stdout: JSON.stringify(PLAN) })));
    expect(await copyMain(['terraform', '--approval', APPROVAL, '--dir', 'infra', '--var-file', 'prod.tfvars'], f.deps)).toBe(0);
    expect(f.runs.map((r) => r.argv)).toEqual([
      ['terraform', 'plan', '-input=false', '-lock=false', '-no-color', '-out=/tmp/swayantra-copy-test/swayantra-copy.tfplan', '-var-file=/work/repo/prod.tfvars'],
      ['terraform', 'show', '-json', '/tmp/swayantra-copy-test/swayantra-copy.tfplan'],
    ]);
    expect(f.runs.every((r) => r.opts.cwd === '/work/repo/infra')).toBe(true);
    expect(f.runs[1]!.opts.keepStdout).toBe(true);
    expect(f.removed).toEqual(['/tmp/swayantra-copy-test']);
    expect(f.calls).toHaveLength(1);
    const call = f.calls[0]!;
    expect(call).toMatchObject({ method: 'POST', path: '/t/acme/copies', agentId: 'agent-main' });
    expect(call.body).toMatchObject({ approvalId: APPROVAL, target: 'terraform', summary: { kind: 'terraform-plan', terraformVersion: '1.9.5', errored: false, total: 4, destroys: 2, counts: { create: 1, update: 1, delete: 1, replace: 1, read: 1, noOp: 1 } } });
    expect(Object.keys(call.body!).sort()).toEqual(['approvalId', 'summary', 'target']);
    // The plan's values never leave the machine.
    expect(JSON.stringify(call.body)).not.toContain('hunter2');
    const text = f.out.join('\n');
    expect(text).toContain('Plan: 1 to create, 1 to update, 1 to replace, 1 to delete, 1 to read; 2 destroyed');
    expect(text).toContain('  aws_db_instance.main (replace)');
    expect(text).toContain('  aws_s3_bucket.logs (delete)');
    expect(text).not.toContain('aws_iam_role.app (');
    expect(text).toContain('Copy copy-1: passed, reported by the developer\'s machine');
    expect(text).toContain('The approver now sees this result on the change-review card.');
    expect(text).not.toContain('hunter2');
  });

  it('a failed plan is still reported, as errored with zero counts, and the temporary directory is removed', async () => {
    const f = fixture(() => ({ status: 201, body: { copy: view({ status: 'failed', reason: 'plan-errored' }) } }));
    f.setRunner(async () => ok({ exitCode: 1, tail: 'Error: No valid credential sources found\nexport AWS_SECRET_ACCESS_KEY=Zk3q9R2mX8vT1pL6nB4cW7yH0jD5sA2eF9gK3uQ1' }));
    expect(await copyMain(['terraform', '--approval', APPROVAL], f.deps)).toBe(1);
    expect(f.runs).toHaveLength(1);
    expect(f.removed).toEqual(['/tmp/swayantra-copy-test']);
    expect(f.calls[0]!.body!.summary).toEqual({ kind: 'terraform-plan', terraformVersion: null, counts: { create: 0, update: 0, delete: 0, replace: 0, read: 0, noOp: 0 }, changes: [], total: 0, destroys: 0, drift: 0, errored: true });
    expect(f.err.join('\n')).toContain('terraform plan exited 1');
    expect(f.err.join('\n')).toContain('No valid credential sources found');
    expect(f.err.join('\n')).not.toContain('Zk3q9R2mX8vT1pL6nB4cW7yH0jD5sA2eF9gK3uQ1');
    expect(f.out.join('\n')).toContain('Copy copy-1: failed (plan-errored)');
  });

  it('removes the plan directory even when terraform show cannot run, and sends nothing then', async () => {
    const f = fixture(() => ({ status: 201, body: { copy: view() } }));
    f.setRunner(async (argv) => { if (argv[1] === 'show') throw new Error('spawn failed'); return ok(); });
    expect(await copyMain(['terraform', '--approval', APPROVAL], f.deps)).toBe(2);
    expect(f.removed).toEqual(['/tmp/swayantra-copy-test']);
    expect(f.calls).toEqual([]);
  });

  it('checks the configuration before planning, and explains a missing or foreign approval', async () => {
    const none = fixture(() => ({ status: 201, body: {} }));
    none.deps.loadConfig = () => ({ ok: false, reason: 'governagents hook: not configured' });
    expect(await copyMain(['terraform', '--approval', APPROVAL], none.deps)).toBe(2);
    expect(none.runs).toEqual([]);
    expect(none.err.join('\n')).toContain('run governagents init');

    const config: HookConfig = { ...baseConfig, runtimeAgents: { cursor: { agentId: 'agent-cursor', keyPath: '/fake/cursor-key' } } };
    const missing = fixture(() => ({ status: 404, body: { error: 'approval-not-found', message: 'No pending approval with that id for this agent.' } }), { config });
    missing.setRunner(async (argv) => (argv[1] === 'plan' ? ok() : ok({ stdout: JSON.stringify(PLAN) })));
    expect(await copyMain(['terraform', '--approval', APPROVAL], missing.deps)).toBe(2);
    const err = missing.err.join('\n');
    expect(err).toContain('No pending approval with that id for this agent. (HTTP 404, approval-not-found)');
    expect(err).toContain('add --runtime <runtime>');
    expect(err).toContain('cursor');

    const cursor = fixture(() => ({ status: 201, body: { copy: view() } }), { config });
    cursor.setRunner(async (argv) => (argv[1] === 'plan' ? ok() : ok({ stdout: JSON.stringify(PLAN) })));
    expect(await copyMain(['terraform', '--approval', APPROVAL, '--runtime', 'cursor'], cursor.deps)).toBe(0);
    expect(cursor.calls[0]!.agentId).toBe('agent-cursor');
  });

  it('refuses bad arguments before anything runs', async () => {
    for (const args of [['terraform'], ['terraform', '--approval', 'not an id'], ['terraform', '--approval', APPROVAL, '--bogus', 'x'], ['terraform', '--approval', APPROVAL, '--approval', APPROVAL], ['terraform', '--approval', APPROVAL, 'stray']]) {
      const f = fixture(() => ({ status: 201, body: {} }));
      expect(await copyMain(args, f.deps)).toBe(2);
      expect(f.runs).toEqual([]);
      expect(f.calls).toEqual([]);
    }
  });
});

describe('governagents copy postgres', () => {
  const URL_ = 'postgresql://copy_user:S3cr3t%2Fpass-9f8e@copy-ab12.db.example.net:6543/app_copy?sslmode=require';
  const deadlineAt = new Date(NOW + 15 * 60_000).toISOString();
  const created = { status: 201, body: { copy: view({ target: 'postgres', method: 'provider-branch', runner: 'developer-machine', status: 'running', deadlineAt }), connectionUrl: URL_, deadlineAt } };

  it('runs the command against the copy only, never prints the connection, redacts the tail and reports the run', async () => {
    let report: Record<string, unknown> | null = null;
    const f = fixture((call) => {
      if (call.path === '/t/acme/copies') return created;
      report = call.body;
      return { status: 200, body: { copy: view({ target: 'postgres', status: 'passed' }) } };
    }, { env: { PATH: '/usr/bin', PGSERVICE: 'production', PGHOST: 'prod.db.example.net', DATABASE_URL: 'postgres://admin:prodpw@prod.db.example.net/app', DIRECT_URL: 'postgresql://admin:prodpw@prod.db.example.net/app', APP_MODE: 'migrate' } });
    f.setRunner(async (argv, o) => {
      expect(argv).toEqual(['npx', 'prisma', 'migrate', 'deploy']);
      expect(o.env).toEqual({
        PATH: '/usr/bin', APP_MODE: 'migrate', DIRECT_URL: URL_, DATABASE_URL: URL_, PGHOST: 'copy-ab12.db.example.net', PGPORT: '6543',
        PGUSER: 'copy_user', PGPASSWORD: 'S3cr3t/pass-9f8e', PGDATABASE: 'app_copy', PGSSLMODE: 'require',
      });
      expect(o.timeoutMs).toBe(15 * 60_000);
      return ok({ exitCode: 0, durationMs: 4321, tail: `Datasource "db": ${URL_}\npassword S3cr3t/pass-9f8e\nowner alice@example.com\n2 migrations applied` });
    });
    expect(await copyMain(['postgres', '--approval', APPROVAL, '--target', 'neon-main', '--host', 'prod.db.example.net', '--', 'npx', 'prisma', 'migrate', 'deploy'], f.deps)).toBe(0);
    expect(f.calls.map((c) => [c.method, c.path])).toEqual([['POST', '/t/acme/copies'], ['POST', '/t/acme/copies/copy-1/result']]);
    expect(f.calls[0]!.body).toEqual({ approvalId: APPROVAL, target: 'postgres', copyTarget: 'neon-main', host: 'prod.db.example.net' });
    expect(report).not.toBeNull();
    const r = report as unknown as Record<string, unknown>;
    expect(Object.keys(r).sort()).toEqual(['command', 'durationMs', 'exitCode', 'outputTail', 'timedOut']);
    expect(r).toMatchObject({ exitCode: 0, durationMs: 4321, timedOut: false, command: 'npx prisma migrate deploy' });
    expect(String(r.outputTail)).toContain('2 migrations applied');
    for (const secret of [URL_, 'S3cr3t', 'alice@example.com']) expect(String(r.outputTail)).not.toContain(secret);
    const printed = [...f.out, ...f.err].join('\n');
    for (const secret of [URL_, 'S3cr3t', 'copy_user:']) expect(printed).not.toContain(secret);
    expect(printed).toContain('Also pointed at the copy, because they held a Postgres URL: DIRECT_URL.');
    expect(printed).toContain('Copy copy-1: passed, reported by the developer\'s machine');
    expect(printed).toContain('change-review card');
  });

  it('a run past the copy\'s deadline is reported as timed out with exit code -1', async () => {
    let report: Record<string, unknown> | null = null;
    const f = fixture((call) => {
      if (call.path === '/t/acme/copies') return created;
      report = call.body;
      return { status: 200, body: { copy: view({ status: 'failed', reason: 'timed-out' }) } };
    });
    f.setRunner(async (_argv, o) => { expect(o.timeoutMs).toBe(15 * 60_000); return ok({ exitCode: null, timedOut: true, durationMs: 900_000, tail: 'applying 0042_big_index…' }); });
    expect(await copyMain(['postgres', '--approval', APPROVAL, '--', 'sqitch', 'deploy'], f.deps)).toBe(1);
    expect(report).toMatchObject({ exitCode: -1, timedOut: true, durationMs: 900_000 });
    expect(f.err.join('\n')).toContain('The migration did not finish before the deadline.');
    expect(f.out.join('\n')).toContain('Copy copy-1: failed (timed-out)');
  });

  it('a command that does not start is reported, not hidden', async () => {
    let report: Record<string, unknown> | null = null;
    const f = fixture((call) => { if (call.path === '/t/acme/copies') return created; report = call.body; return { status: 200, body: { copy: view({ status: 'failed' }) } }; });
    f.setRunner(async () => ok({ exitCode: null, startError: 'ENOENT', durationMs: 3 }));
    expect(await copyMain(['postgres', '--approval', APPROVAL, '--', 'no-such-migrator'], f.deps)).toBe(1);
    expect(report).toMatchObject({ exitCode: 127, timedOut: false });
    expect(String((report as unknown as Record<string, unknown>).outputTail)).toContain('could not start no-such-migrator: ENOENT');
  });

  it('an unavailable copy is never a pass and runs nothing', async () => {
    const f = fixture(() => ({ status: 200, body: { copy: view({ target: 'postgres', runner: 'control-plane', reportedBy: 'swayantra', status: 'unavailable', reason: 'no-copy-target', detail: 'No copy target is set up for this database.' }) } }));
    expect(await copyMain(['postgres', '--approval', APPROVAL, '--', 'npx', 'prisma', 'migrate', 'deploy'], f.deps)).toBe(1);
    expect(f.runs).toEqual([]);
    expect(f.calls).toHaveLength(1);
    const text = f.out.join('\n');
    expect(text).toContain('This is not a pass');
    expect(text).toContain('Copy copy-1: unavailable (no-copy-target), run by Govern Agents.');
    expect(text).toContain('No copy target is set up for this database.');
  });

  it('a decided approval (409) and a missing command are errors', async () => {
    const f = fixture(() => ({ status: 409, body: { error: 'approval-not-pending', message: 'The approval is already approved.' } }));
    expect(await copyMain(['postgres', '--approval', APPROVAL, '--', 'migrate'], f.deps)).toBe(2);
    expect(f.err.join('\n')).toContain('no longer pending');
    expect(f.runs).toEqual([]);
    const g = fixture(() => ({ status: 201, body: {} }));
    expect(await copyMain(['postgres', '--approval', APPROVAL], g.deps)).toBe(2);
    expect(g.err.join('\n')).toContain('after --');
    expect(g.calls).toEqual([]);
  });

  it('A copy policy holds for a person, or one already running for the approval, runs nothing and says so', async () => {
    const held = fixture(() => ({ status: 202, body: { error: 'approval-required', message: 'Govern Agents\' policy holds this copy for a person (copy-review); run the same command again once it is approved', decisionId: 'd-copy', pendingApprovalId: 'a-copy-1' } }));
    expect(await copyMain(['postgres', '--approval', APPROVAL, '--', 'npx', 'prisma', 'migrate', 'deploy'], held.deps)).toBe(1);
    expect(held.runs).toEqual([]);
    expect(held.out.join('\n')).toContain('approval a-copy-1');
    expect(held.out.join('\n')).toContain('run the same command again once it is approved');

    const live = fixture(() => ({ status: 200, body: { existing: true, copy: view({ id: 'copy-live', target: 'postgres', runner: 'control-plane', reportedBy: 'swayantra', status: 'running' }) } }));
    expect(await copyMain(['postgres', '--approval', APPROVAL, '--', 'npx', 'prisma', 'migrate', 'deploy'], live.deps)).toBe(1);
    expect(live.runs).toEqual([]);
    const text = live.out.join('\n');
    expect(text).toContain('A copy of this approval is already running (copy copy-live)');
    expect(text).not.toContain('No disposable copy could be made');
  });

  it('Every Postgres-scheme URL in the environment points at the copy, in its own driver form', () => {
    const COPY = 'postgresql://copy_user:pw%2F1@copy.example.net:6543/app_copy?sslmode=require';
    const { env, repointed } = copyDatabaseEnv({
      SQLALCHEMY_URL: 'postgresql+psycopg://admin:prod@prod.db/app', ASYNC_URL: 'postgres+asyncpg://admin:prod@prod.db/app',
      JDBC_URL: 'jdbc:postgresql://prod.db:5432/app?user=admin&password=prod', DB_KIND: 'postgres', NOTE: 'see postgres://docs', OTHER: 'x',
    }, COPY);
    expect(env).toMatchObject({
      SQLALCHEMY_URL: 'postgresql+psycopg://copy_user:pw%2F1@copy.example.net:6543/app_copy?sslmode=require',
      ASYNC_URL: 'postgres+asyncpg://copy_user:pw%2F1@copy.example.net:6543/app_copy?sslmode=require',
      JDBC_URL: 'jdbc:postgresql://copy.example.net:6543/app_copy?user=copy_user&password=pw%2F1&sslmode=require',
      DB_KIND: 'postgres', NOTE: 'see postgres://docs', OTHER: 'x',
    });
    expect(repointed).toEqual(['ASYNC_URL', 'JDBC_URL', 'SQLALCHEMY_URL']);
  });

  it('.env files and config that name a database are warned about (names only), and .env URLs point at the copy too', async () => {
    let report: Record<string, unknown> | null = null;
    const files = {
      '/work/repo/.env': 'DATABASE_URL="postgres://admin:prodpw@prod.db.example.net/app"\nDIRECT_URL=postgresql://admin:prodpw@prod.db.example.net/app\nDB_HOST=prod.db.example.net\n# PLAIN=1\n',
      '/work/repo/.env.local': 'export JDBC_URL=jdbc:postgresql://prod.db.example.net/app\n',
      '/work/repo/alembic.ini': '[alembic]\nscript_location = migrations\nsqlalchemy.url = postgresql://admin:prodpw@prod.db.example.net/app\n',
      '/work/repo/prisma/schema.prisma': 'datasource db {\n  provider = "postgresql"\n  url = env("DATABASE_URL")\n  directUrl = env("SHADOW_DIRECT")\n}\n',
    };
    const f = fixture((call) => {
      if (call.path === '/t/acme/copies') return created;
      report = call.body;
      return { status: 200, body: { copy: view({ target: 'postgres', status: 'passed' }) } };
    }, { files, env: { PATH: '/usr/bin', DB_PASSWORD: 'prodpw', PGHOST: 'prod.db.example.net' } });
    f.deps.listDir = (dir) => (dir === '/work/repo' ? ['.env', '.env.local', '.envrc.example', 'alembic.ini', 'prisma', 'src'] : null);
    f.setRunner(async (_argv, o) => {
      expect(o.env).toMatchObject({ DIRECT_URL: URL_, DATABASE_URL: URL_, JDBC_URL: 'jdbc:postgresql://copy-ab12.db.example.net:6543/app_copy?user=copy_user&password=S3cr3t%2Fpass-9f8e&sslmode=require' });
      expect(Object.keys(o.env ?? {})).not.toContain('DB_HOST');
      return ok();
    });
    expect(await copyMain(['postgres', '--approval', APPROVAL, '--', 'npx', 'prisma', 'migrate', 'deploy'], f.deps)).toBe(0);
    const printed = [...f.out, ...f.err].join('\n');
    expect(printed).toContain('Also pointed at the copy, because a .env file named a database: DIRECT_URL (.env), JDBC_URL (.env.local).');
    for (const named of ['.env sets DB_HOST', 'the environment sets DB_PASSWORD', 'alembic.ini sets sqlalchemy.url', 'prisma/schema.prisma reads directUrl from SHADOW_DIRECT']) expect(printed).toContain(named);
    for (const secret of ['prodpw', 'prod.db.example.net']) expect(printed).not.toContain(secret);
    const warnings = (report as unknown as { warnings: string[] }).warnings;
    expect(warnings.some((w) => w.includes('alembic.ini sets sqlalchemy.url'))).toBe(true);
    expect(warnings.some((w) => w.includes('SHADOW_DIRECT'))).toBe(true);
    expect(JSON.stringify(warnings)).not.toContain('prodpw');
    expect(JSON.stringify(warnings)).not.toContain('prod.db.example.net');
  });

  it('DatabaseConfigWarnings reads the known config files on its own', () => {
    expect(databaseConfigWarnings({}, {}, [])).toEqual([]);
    const w = databaseConfigWarnings({ DATABASE_URL: 'postgresql://c@h/d' }, { POSTGRES_HOST: 'x' }, [
      { path: 'flyway.conf', text: 'flyway.url=jdbc:postgresql://prod/app\n' },
      { path: 'config/database.yml', text: 'production:\n  adapter: postgresql\n  host: prod.example\n' },
      { path: 'knexfile.js', text: 'module.exports = { connection: "postgres://u:p@prod/app" }' },
      { path: 'prisma/schema.prisma', text: 'datasource db {\n  url = "postgresql://u:p@prod/app"\n  directUrl = env("DATABASE_URL")\n}' },
      { path: 'alembic.ini', text: 'sqlalchemy.url = driver://user:pass@localhost/dbname\n' },
    ]);
    expect(w).toEqual([
      'the environment sets POSTGRES_HOST: if the command reads it, it may reach that database instead of the copy',
      'flyway.conf sets flyway.url: the command may use it instead of the copy',
      'config/database.yml names a database: the command may use it instead of the copy',
      'knexfile.js names a database: the command may use it instead of the copy',
      'prisma/schema.prisma names a database in the file itself: the command may use it instead of the copy',
    ]);
  });

  it('With no copy deadline (the plan says no limit) the migration runs without one, and creating the copy waits on the server', async () => {
    const noDeadline = { status: 201, body: { copy: view({ target: 'postgres', runner: 'control-plane', status: 'running', deadlineAt: null }), connectionUrl: URL_, deadlineAt: null } };
    const f = fixture((call) => (call.path === '/t/acme/copies' ? noDeadline : { status: 200, body: { copy: view({ status: 'passed' }) } }));
    f.setRunner(async (_argv, o) => { expect(o.timeoutMs).toBeUndefined(); return ok(); });
    expect(await copyMain(['postgres', '--approval', APPROVAL, '--', 'npx', 'prisma', 'migrate', 'deploy'], f.deps)).toBe(0);
    expect(f.runs).toHaveLength(1);
    // The create and the report wait for the control plane (which bounds its own work by the plan); no client timeout.
    expect(f.signals).toEqual([false, false]);
  });

  it('a --help inside the migration command is the command\'s, not swayantra\'s', async () => {
    const f = fixture((call) => (call.path === '/t/acme/copies' ? created : { status: 200, body: { copy: view() } }));
    f.setRunner(async (argv) => { expect(argv).toEqual(['migrate', '--help']); return ok(); });
    expect(await copyMain(['postgres', '--approval', APPROVAL, '--', 'migrate', '--help'], f.deps)).toBe(0);
    expect(f.out.join('\n')).not.toContain(COPY_HELP);
  });

  it('copyDatabaseEnv and connectionScrubber', () => {
    expect(() => copyDatabaseEnv({}, 'mysql://u:p@h/db')).toThrow();
    const { env, repointed } = copyDatabaseEnv({ pgpassfile: '/x', PG_EXTRA: 'y', POSTGRES_URL: 'postgres://a@b/c', OTHER: 'z' }, 'postgres://u@[::1]/db');
    expect(env).toEqual({ OTHER: 'z', POSTGRES_URL: 'postgres://u@[::1]/db', DATABASE_URL: 'postgres://u@[::1]/db', PGHOST: '::1', PGPORT: '5432', PGUSER: 'u', PGDATABASE: 'db' });
    expect(repointed).toEqual(['POSTGRES_URL']);
    const scrub = connectionScrubber('postgresql://u:p%40ss-word@h:5432/db?sslmode=require');
    expect(scrub('a postgresql://u:p%40ss-word@h:5432/db?sslmode=require b p@ss-word c postgresql://u:p%40ss-word@h:5432/db d')).toBe('a [redacted] b [redacted] c [redacted] d');
  });
});

describe('governagents copy kubernetes', () => {
  const YAML = [
    'apiVersion: apps/v1', 'kind: Deployment', 'metadata:', '  name: web', 'spec:', '  replicas: 3', '  template:', '    spec:', '      volumes:', '        - name: cfg', '          configMap:', '            name: web', '            defaultMode: 0644',
    '---', 'apiVersion: v1', 'kind: Secret', 'metadata:', '  name: db-creds', 'stringData:', '  password: hunter2-k8s-secret',
    '---', '# empty document', '---', 'apiVersion: v1', 'kind: List', 'items:',
    '  - apiVersion: v1', '    kind: ConfigMap', '    metadata: { name: web }', '    data: { mode: blue }',
    '  - apiVersion: v1', '    kind: Service', '    metadata: { name: web, namespace: shop }', '    spec: { ports: [{ port: 80 }] }',
  ].join('\n');
  const SECRETS_JSON = JSON.stringify({ apiVersion: 'v1', kind: 'SecretList', items: [{ metadata: { name: 'listed-secret' }, data: { token: 'aGVsbG8=' } }] });

  it('leaves Secrets out, sends the rest, polls every 2 s until the copy is final and prints each item', async () => {
    const final = view({
      target: 'kubernetes', method: 'server-dry-run', runner: 'proxy', reportedBy: 'swayantra', status: 'failed', reason: 'cluster-rejected-change', sourceName: 'prod-cluster',
      summary: { mode: 'server-side-apply-dry-run', items: [
        { kind: 'Deployment', name: 'web', namespace: 'shop', status: 'passed', effect: 'would change', changedPaths: ['spec.replicas', 'spec.template.spec.volumes'] },
        { kind: 'ConfigMap', name: 'web', namespace: 'shop', status: 'passed', effect: 'would create' },
        { kind: 'Service', name: 'web', namespace: 'shop', status: 'failed', detail: '422 Service "web" is invalid: spec.ports[0].port\nbad' },
      ] },
    });
    const replies = [view({ status: 'running', target: 'kubernetes' }), final];
    const f = fixture((call) => {
      if (call.method === 'POST') return { status: 202, body: { copy: view({ target: 'kubernetes', status: 'queued', reportedBy: 'swayantra', deadlineAt: new Date(NOW + 10 * 60_000).toISOString() }) } };
      return { status: 200, body: { copy: replies.shift() } };
    }, { files: { '/work/repo/k8s/app.yaml': YAML, '/work/repo/secrets.json': SECRETS_JSON } });
    expect(await copyMain(['kubernetes', '--approval', APPROVAL, '--source', 'prod-cluster', '-f', 'k8s/app.yaml', '--filename=secrets.json', '-n', 'shop'], f.deps)).toBe(1);
    expect(f.calls.map((c) => `${c.method} ${c.path}`)).toEqual(['POST /t/acme/copies', 'GET /t/acme/copies/copy-1', 'GET /t/acme/copies/copy-1']);
    expect(f.sleeps).toEqual([COPY_POLL_MS, COPY_POLL_MS]);
    const body = f.calls[0]!.body!;
    expect(body).toMatchObject({ approvalId: APPROVAL, target: 'kubernetes', source: 'prod-cluster', defaultNamespace: 'shop' });
    const manifests = body.manifests as Array<Record<string, unknown>>;
    expect(manifests.map((m) => m.kind)).toEqual(['Deployment', 'ConfigMap', 'Service']);
    // YAML 1.1, as kubectl reads it: 0644 is octal.
    expect(JSON.stringify(manifests[0])).toContain('"defaultMode":420');
    expect(JSON.stringify(body)).not.toContain('hunter2');
    expect(JSON.stringify(body)).not.toContain('listed-secret');
    const text = f.out.join('\n');
    expect(text).toContain('Left out Secret "db-creds" (/work/repo/k8s/app.yaml): Secrets are never sent to Govern Agents.');
    expect(text).toContain('Left out Secret "listed-secret" (/work/repo/secrets.json)');
    expect(text).toContain('Sent 3 manifests for a server-side dry run with source "prod-cluster"');
    expect(text).toContain('  passed     Deployment shop/web: would change (changed: spec.replicas, spec.template.spec.volumes)');
    expect(text).toContain('  passed     ConfigMap shop/web: would create');
    expect(text).toContain('  failed     Service shop/web; 422 Service "web" is invalid: spec.ports[0].port bad');
    expect(text).toContain('Copy copy-1: failed (cluster-rejected-change), run by Govern Agents.');
    expect(text).toContain('The approver now sees this result on the change-review card.');
  });

  it('a passed copy exits 0; one still queued at its deadline stops polling and exits 1', async () => {
    const passed = fixture((call) => (call.method === 'POST'
      ? { status: 202, body: { copy: view({ status: 'queued', deadlineAt: new Date(NOW + 60_000).toISOString() }) } }
      : { status: 200, body: { copy: view({ status: 'passed', reportedBy: 'swayantra', summary: { dryRun: { mode: 'server-side-apply-dry-run', items: [{ kind: 'Deployment', name: 'web', namespace: 'default', status: 'passed', effect: 'would create' }] }, clone: { mode: 'cloned-namespace', namespace: 'swy-copy-1', ready: true, readiness: '3/3 ready' } } }) } }),
    { files: { '/work/repo/d.json': JSON.stringify({ apiVersion: 'apps/v1', kind: 'Deployment', metadata: { name: 'web' } }) } });
    expect(await copyMain(['kubernetes', '--approval', APPROVAL, '--source', 'c', '-f', 'd.json'], passed.deps)).toBe(0);
    expect(passed.out.join('\n')).toContain('  cloned namespace swy-copy-1: ready (3/3 ready)');

    const stuck = fixture((call) => (call.method === 'POST'
      ? { status: 202, body: { copy: view({ status: 'queued', deadlineAt: new Date(NOW + 9_000).toISOString() }) } }
      : { status: 200, body: { copy: view({ status: 'running' }) } }),
    { files: { '/work/repo/d.json': JSON.stringify({ apiVersion: 'apps/v1', kind: 'Deployment', metadata: { name: 'web' } }) } });
    expect(await copyMain(['kubernetes', '--approval', APPROVAL, '--source', 'c', '-f', 'd.json'], stuck.deps)).toBe(1);
    expect(stuck.sleeps).toEqual([2_000, 2_000, 2_000, 2_000, 2_000]);
    expect(stuck.calls.filter((c) => c.method === 'GET')).toHaveLength(5);
    expect(stuck.out.join('\n')).toContain('has not finished by its deadline');

    // H-4: a copy run by a hybrid relay is named as the relay's report.
    const relay = fixture((call) => (call.method === 'POST'
      ? { status: 202, body: { copy: view({ status: 'queued', runner: 'relay', reportedBy: 'relay', deadlineAt: new Date(NOW + 60_000).toISOString() }) } }
      : { status: 200, body: { copy: view({ status: 'passed', runner: 'relay', reportedBy: 'relay', target: 'kubernetes', summary: { mode: 'server-side-apply-dry-run', items: [] } }) } }),
    { files: { '/work/repo/d.json': JSON.stringify({ apiVersion: 'apps/v1', kind: 'Deployment', metadata: { name: 'web' } }) } });
    expect(await copyMain(['kubernetes', '--approval', APPROVAL, '--source', 'c', '-f', 'd.json'], relay.deps)).toBe(0);
    expect(relay.out.join('\n')).toContain('Copy copy-1: passed, run and reported by the hybrid relay in your network.');
  });

  it('A copy with no deadline (the plan says no limit) is waited for until it is final, past any fixed time', async () => {
    let gets = 0;
    const f = fixture((call) => {
      if (call.method === 'POST') return { status: 202, body: { copy: view({ target: 'kubernetes', status: 'queued', deadlineAt: null }) } };
      // Final only after 40 minutes of polling (1,200 polls of 2 s): longer than the old fixed 30-minute wait.
      return { status: 200, body: { copy: ++gets < 1_200 ? view({ status: 'running' }) : view({ status: 'passed', reportedBy: 'swayantra' }) } };
    }, { files: { '/work/repo/d.json': JSON.stringify({ apiVersion: 'apps/v1', kind: 'Deployment', metadata: { name: 'web' } }) } });
    expect(await copyMain(['kubernetes', '--approval', APPROVAL, '--source', 'c', '-f', 'd.json'], f.deps)).toBe(0);
    expect(gets).toBe(1_200);
    expect(f.out.join('\n')).toContain('no time limit');
  });

  it('stops at a refusal while polling, and sends nothing when only Secrets or bad files are given', async () => {
    const refused = fixture((call) => (call.method === 'POST' ? { status: 202, body: { copy: view({ status: 'queued' }) } } : { status: 404, body: { error: 'not-found', message: 'No such copy.' } }),
      { files: { '/work/repo/d.json': JSON.stringify({ apiVersion: 'apps/v1', kind: 'Deployment', metadata: { name: 'web' } }) } });
    expect(await copyMain(['kubernetes', '--approval', APPROVAL, '--source', 'c', '-f', 'd.json'], refused.deps)).toBe(2);
    expect(refused.calls).toHaveLength(2);
    expect(refused.err).toEqual(['governagents copy: could not read copy copy-1: No such copy. (HTTP 404, not-found)']);

    const onlySecrets = fixture(() => ({ status: 202, body: {} }), { files: { '/work/repo/s.yaml': 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\n' } });
    expect(await copyMain(['kubernetes', '--approval', APPROVAL, '--source', 'c', '-f', 's.yaml'], onlySecrets.deps)).toBe(2);
    expect(onlySecrets.calls).toEqual([]);
    expect(onlySecrets.err.join('\n')).toContain('no manifest other than Secrets');

    const bad = fixture(() => ({ status: 202, body: {} }), { files: { '/work/repo/b.yaml': 'kind: [unclosed', '/work/repo/n.yaml': 'kind: ConfigMap\n', '/work/repo/e.yaml': '# nothing\n' } });
    expect(await copyMain(['kubernetes', '--approval', APPROVAL, '--source', 'c', '-f', 'b.yaml'], bad.deps)).toBe(2);
    expect(await copyMain(['kubernetes', '--approval', APPROVAL, '--source', 'c', '-f', 'n.yaml'], bad.deps)).toBe(2);
    expect(await copyMain(['kubernetes', '--approval', APPROVAL, '--source', 'c', '-f', 'missing.yaml'], bad.deps)).toBe(2);
    expect(await copyMain(['kubernetes', '--approval', APPROVAL, '-f', 'n.yaml'], bad.deps)).toBe(2);
    expect(await copyMain(['kubernetes', '--approval', APPROVAL, '--source', 'c', '-f', 'e.yaml'], bad.deps)).toBe(2);
    expect(bad.err).toEqual([
      expect.stringContaining('/work/repo/b.yaml is not valid YAML or JSON'),
      expect.stringContaining('manifests[0] needs apiVersion, kind and metadata.name'),
      'governagents copy kubernetes: could not read /work/repo/missing.yaml',
      expect.stringContaining('--source <name> is required'),
      'governagents copy kubernetes: nothing to send: the files hold no manifest',
    ]);
    expect(bad.calls).toEqual([]);
  });

  it('parseManifestText and kubernetesResultLines on their own', () => {
    expect(parseManifestText('[{"kind":"A"},{"kind":"B"}]', 'x')).toEqual([{ kind: 'A' }, { kind: 'B' }]);
    expect(parseManifestText('---\n---\nkind: A\n', 'x')).toEqual([{ kind: 'A' }]);
    expect(kubernetesResultLines({ id: 'c', status: 'passed', target: null, method: null, reportedBy: 'swayantra', reason: null, detail: null, sourceName: null, deadlineAt: null, cleanup: null,
      summary: { method: 'PATCH', resource: 'deployments', effect: 'would change', changedPaths: ['spec.replicas'] } })).toEqual(['  would change (changed: spec.replicas)']);
  });
});

describe('governagents copy: entry', () => {
  it('prints its help, and an unknown subcommand is a usage error', async () => {
    const f = fixture(() => ({ status: 500, body: {} }));
    expect(await copyMain(['--help'], f.deps)).toBe(0);
    expect(await copyMain(['postgres', '-h'], f.deps)).toBe(0);
    expect(f.out).toEqual([COPY_HELP, COPY_HELP]);
    expect(await copyMain([], f.deps)).toBe('usage');
    expect(await copyMain(['mysql'], f.deps)).toBe('usage');
  });
});

describe('spawnRunner (the real child-process runner, with this Bun as the child)', () => {
  it('returns the exit code, the combined tail and, when asked, the whole stdout, without a shell', async () => {
    const r = await spawnRunner([process.execPath, '-e', 'process.stdout.write("x".repeat(50) + "OUT"); process.stderr.write("ERR"); process.exit(3)'], { tailChars: 10, keepStdout: true });
    expect(r.exitCode).toBe(3);
    expect(r.stdout).toBe(`${'x'.repeat(50)}OUT`);
    expect(r.tail.length).toBeLessThanOrEqual(10);
    expect(r.tail).toContain('ERR');
    expect(r.timedOut).toBe(false);
    const literal = await spawnRunner([process.execPath, '-e', 'process.stdout.write(process.argv[1])', '$(echo injected) ; true'], { tailChars: 100 });
    expect(literal.tail).toBe('$(echo injected) ; true');
  }, 30_000);

  it('stops a child at the timeout and reports a program that does not start', async () => {
    const r = await spawnRunner([process.execPath, '-e', 'setTimeout(() => {}, 60_000)'], { tailChars: 100, timeoutMs: 300 });
    expect(r).toMatchObject({ exitCode: null, timedOut: true });
    const missing = await spawnRunner(['swayantra-no-such-migrator-for-copy'], { tailChars: 100 });
    expect(missing.exitCode).toBeNull();
    expect(missing.startError).toBe('ENOENT');
  }, 30_000);
});
