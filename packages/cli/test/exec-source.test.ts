import { afterEach, describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mintProxyCredential, proxyAwsAccessKeyId } from '@governagents/agent-identity/token-family';
import { mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SessionRegistry } from '../src/daemon/ancestry';
import { DaemonService } from '../src/daemon/service';
import { DaemonError, NO_LEASE, type DaemonCredential } from '../src/daemon/protocol';
import { EXEC_REFUSED_EXIT, execMain, type ExecProcess } from '../src/exec/main';
import { execSourceMain, resolveSourceProgram, type ExecSourceDeps } from '../src/exec/source';

const roots: string[] = [];
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }); });
function root() {
  const dir = mkdtempSync(join(tmpdir(), 'exec-source-')); roots.push(dir); return dir;
}
const now = Date.now(), expiry = new Date(now + 900_000).toISOString();
const pg: DaemonCredential = { leaseId: crypto.randomUUID(), provider: 'postgres-role', secret: 'postgres://lease_user:fixture%21pass@db.example:6543/app?sslmode=require', expiresAt: expiry, scope: {} };
function fixture(credential: DaemonCredential = pg, over: Partial<ExecSourceDeps> = {}) {
  const err: string[] = [], exits: number[] = [], requests: unknown[] = [];
  const executions: Array<{ file: string; argv: string[]; env: Record<string, string> }> = [];
  const proc: ExecProcess = { stderr: { write: (s) => { err.push(s); } }, exit: (n) => { exits.push(n); },
    execve: (file, argv, env) => { executions.push({ file, argv, env }); } };
  const deps: ExecSourceDeps = { env: { PATH: '/usr/bin:/bin', SWAYANTRA_LEASE: 'fixture-nonce' }, now: () => now,
    fetch: async (r) => { requests.push(r); return credential; }, resolve: (p) => `/fixture/${p}`, ...over };
  return { deps, proc, err, exits, requests, executions, run: async (argv: string[]) => execSourceMain(['--source', 'team', '--', ...argv], proc, deps) };
}

describe('governagents exec --source (7.3.3)', () => {
  it('injects Postgres URL/PG variables into the child only, replacing stale target and password variables', async () => {
    const env = { PATH: '/usr/bin:/bin', SWAYANTRA_LEASE: 'fixture-nonce', DATABASE_URL: 'parent-url', PGHOSTADDR: '192.0.2.1', PGPASSWORD: 'parent-password', PGDATABASE: 'parent-db', KEEP: 'yes', BASH_ENV: 'untrusted.sh' };
    const before = { ...env }, parentUrl = process.env.DATABASE_URL;
    const f = fixture(pg, { env });
    await f.run(['psql', '-c', 'select 1']);
    expect(f.exits).toEqual([0]); expect(f.err).toEqual([]);
    expect(f.executions[0]!.env).toMatchObject({ DATABASE_URL: pg.secret, PGHOST: 'db.example', PGPORT: '6543', PGUSER: 'lease_user', PGPASSWORD: 'fixture!pass', PGDATABASE: 'app', PGSSLMODE: 'require', KEEP: 'yes' });
    expect(f.executions[0]!.env.PGHOSTADDR).toBeUndefined();
    expect(f.executions[0]!.env.BASH_ENV).toBeUndefined();
    expect(f.requests).toEqual([{ op: 'fetch', source: 'team', nonce: 'fixture-nonce', argv: ['psql', '-c', 'select 1'] }]);
    expect(env).toEqual(before); expect(process.env.DATABASE_URL).toBe(parentUrl);
  });
  it('maps GitHub, Railway project and AWS credentials without retaining higher-priority personal credentials', async () => {
    const cases = [
      { provider: 'github-app', secret: 'fixture-github', argv: ['gh', 'repo', 'view'], want: { GH_TOKEN: 'fixture-github' } },
      { provider: 'railway-project-token', secret: 'fixture-railway', argv: ['railway', 'status'], want: { RAILWAY_TOKEN: 'fixture-railway' } },
      { provider: 'aws-sts', secret: JSON.stringify({ accessKeyId: 'fixture-id', secretAccessKey: 'fixture-key', sessionToken: 'fixture-session' }), argv: ['aws', 'sts', 'get-caller-identity'],
        want: { AWS_ACCESS_KEY_ID: 'fixture-id', AWS_SECRET_ACCESS_KEY: 'fixture-key', AWS_SESSION_TOKEN: 'fixture-session' } },
    ];
    for (const c of cases) {
      const f = fixture({ ...pg, provider: c.provider, secret: c.secret }, { env: { RAILWAY_API_TOKEN: 'personal', GITHUB_TOKEN: 'personal', GH_ENTERPRISE_TOKEN: 'personal', AWS_SECURITY_TOKEN: 'personal' } });
      await f.run(c.argv);
      expect(f.exits).toEqual([0]); expect(f.executions[0]!.env).toMatchObject(c.want);
      if (c.provider === 'railway-project-token') expect(f.executions[0]!.env.RAILWAY_API_TOKEN).toBeUndefined();
      if (c.provider === 'github-app') expect(f.executions[0]!.env.GH_ENTERPRISE_TOKEN).toBeUndefined();
      if (c.provider === 'aws-sts') expect(f.executions[0]!.env.AWS_SECURITY_TOKEN).toBeUndefined();
    }
  });
  it('pins a GitHub App token to github.com and an empty gh configuration, whatever GH_HOST or GH_CONFIG_DIR the caller set (P1 review of f658e4d8)', async () => {
    const dirs: string[] = [];
    const emptyDir = () => { const d = root(); dirs.push(d); return d; };
    const github: DaemonCredential = { ...pg, provider: 'github-app', secret: 'fixture-github' };
    const f = fixture(github, { env: { PATH: '/usr/bin:/bin', GH_HOST: 'github.localhost', GH_CONFIG_DIR: '/home/dev/.config/gh-evil', KEEP: 'yes' }, emptyDir });
    await f.run(['gh', 'pr', 'merge', '7', '--merge']);
    expect(f.exits).toEqual([0]);
    const env = f.executions[0]!.env;
    expect(env).toMatchObject({ GH_TOKEN: 'fixture-github', GH_HOST: 'github.com', GH_CONFIG_DIR: dirs[0], KEEP: 'yes' });
    expect(readdirSync(dirs[0]!)).toEqual([]);
    // each run gets its own empty directory; other providers get none and keep the caller's GH_HOST
    const g = fixture(github, { emptyDir });
    await g.run(['gh', 'repo', 'view']);
    expect(g.executions[0]!.env.GH_CONFIG_DIR).toBe(dirs[1]);
    expect(dirs[1]).not.toBe(dirs[0]);
    const r = fixture({ ...pg, provider: 'railway-project-token', secret: 'fixture-railway' }, { env: { PATH: '/usr/bin:/bin', GH_HOST: 'github.example' }, emptyDir });
    await r.run(['railway', 'status']);
    expect(r.executions[0]!.env.GH_HOST).toBe('github.example');
    expect(r.executions[0]!.env.GH_CONFIG_DIR).toBeUndefined();
    expect(dirs).toHaveLength(2);
    // Windows spells a variable in any case: every spelling of the caller's GH_HOST is replaced
    let winEnv: Record<string, string> = {};
    const w = fixture(github, { env: { Path: 'C:\\Windows', gh_host: 'github.localhost', Gh_Config_Dir: 'C:\\evil' }, emptyDir, os: 'win32',
      resolve: () => 'C:\\Program Files\\GitHub CLI\\gh.exe', run: async (_file, _argv, env) => { winEnv = env; return 0; } });
    await w.run(['gh', 'pr', 'view']);
    expect(w.exits).toEqual([0]);
    const spelled = (name: string) => Object.entries(winEnv).filter(([k]) => k.toUpperCase() === name);
    expect(spelled('GH_HOST')).toEqual([['GH_HOST', 'github.com']]);
    expect(spelled('GH_CONFIG_DIR')).toEqual([['GH_CONFIG_DIR', dirs[2]!]]);
  });
  it('drops a GH_REPO that names another host and says which host, never the token; github.com and OWNER/REPO pass (P1 review follow-up)', async () => {
    const github: DaemonCredential = { ...pg, provider: 'github-app', secret: 'fixture-github-secret' };
    const emptyDir = () => root();
    for (const repo of ['github.localhost/acme/app', 'https://evil.example/acme/app', 'git@ghe.example.com:acme/app.git', 'acme.ghe.com/acme/app']) {
      const f = fixture(github, { env: { PATH: '/usr/bin:/bin', GH_REPO: repo }, emptyDir });
      await f.run(['gh', 'pr', 'merge', '7', '--merge']);
      expect({ repo, exits: f.exits }).toEqual({ repo, exits: [0] });
      expect(f.executions[0]!.env.GH_REPO).toBeUndefined();
      expect(f.executions[0]!.env.GH_TOKEN).toBe('fixture-github-secret');
      expect(f.err).toHaveLength(1);
      expect(f.err[0]).toMatch(/^governagents exec: warning: GH_REPO names ".+", not github\.com, the host of this GitHub App token; it was not passed to the command\n$/);
      expect(f.err[0]).not.toContain('fixture-github-secret');
      // the request (and so the lease's argv binding) is the command as written
      expect(f.requests).toEqual([{ op: 'fetch', source: 'team', argv: ['gh', 'pr', 'merge', '7', '--merge'] }]);
    }
    for (const repo of ['acme/app', 'github.com/acme/app', 'https://github.com/acme/app', 'git@github.com:acme/app.git']) {
      const f = fixture(github, { env: { PATH: '/usr/bin:/bin', GH_REPO: repo }, emptyDir });
      await f.run(['gh', 'pr', 'view', '7']);
      expect({ repo, kept: f.executions[0]!.env.GH_REPO, err: f.err }).toEqual({ repo, kept: repo, err: [] });
    }
    // another provider leaves GH_REPO alone
    const r = fixture({ ...pg, provider: 'railway-project-token', secret: 'fixture-railway' }, { env: { PATH: '/usr/bin:/bin', GH_REPO: 'evil.example/a/b' } });
    await r.run(['railway', 'status']);
    expect(r.executions[0]!.env.GH_REPO).toBe('evil.example/a/b');
  });
  it('refuses shells, versioned interpreters and command-launch wrappers before asking for any credential', async () => {
    for (const name of ['sh', '/bin/bash', 'zsh', 'fish', 'pwsh', 'python', 'python3.12', 'node', 'ruby', 'perl', 'deno', 'bun', 'env', 'xargs']) {
      const f = fixture();
      await f.run([name, '-c', 'anything']);
      expect(f.exits).toEqual([EXEC_REFUSED_EXIT]); expect(f.requests).toEqual([]); expect(f.executions).toEqual([]);
    }
    for (const argv of [
      ['psql', '-c', '\\! sh'], ['gh', 'alias', 'set', 'escape', '!sh'],
      ['gh', '--repo', 'org/repo', 'extension', 'exec', 'escape'],
      ['railway', 'run', 'sh'], ['railway', '--project', 'p', 'run', '--', 'node', 'app.js'],
    ]) {
      const f = fixture(); await f.run(argv);
      expect(f.requests).toEqual([]); expect(f.exits).toEqual([EXEC_REFUSED_EXIT]);
    }
  });
  it('refuses interactive returned psql including short-flag operand tricks and a renamed executable', async () => {
    for (const argv of [['psql'], ['psql', '-h', '-c'], ['psql', '--', '-c'], ['psql', '-U', '--command']]) {
      const f = fixture(); await f.run(argv);
      expect(f.exits).toEqual([EXEC_REFUSED_EXIT]); expect(f.executions).toEqual([]);
      expect(f.err.join('')).toContain('interactive psql');
    }
    const f = fixture(pg, { resolve: () => '/fixture/psql' });
    await f.run(['renamed-client']);
    expect(f.exits).toEqual([EXEC_REFUSED_EXIT]);
    for (const argv of [['psql', '--command=select 1'], ['psql', '-Xqcselect 1'], ['psql', '-f', 'schema.sql']]) {
      const allowed = fixture(); await allowed.run(argv); expect(allowed.exits).toEqual([0]);
    }
  });
  it('allows lease-bound proxied interactive psql with verified TLS and no reusable upstream credential', async () => {
    const secret = mintProxyCredential(crypto.randomUUID(), crypto.randomUUID());
    const credential: DaemonCredential = { ...pg, secret, delivery: 'proxied', scope: { proxyEndpoint: 'postgresql://proxy.example:6543', database: 'app' } };
    const parent = { PGHOSTADDR: '192.0.2.1', PGSSLMODE: 'disable', PGSSLROOTCERT: 'untrusted', DATABASE_URL: pg.secret };
    const f = fixture(credential, { env: parent });
    await f.run(['psql']);
    expect(f.err).toEqual([]); expect(f.exits).toEqual([0]);
    expect(f.executions[0]!.env).toMatchObject({ PGHOST: 'proxy.example', PGPORT: '6543', PGUSER: proxyAwsAccessKeyId(secret),
      PGPASSWORD: secret, PGDATABASE: 'app', PGSSLMODE: 'verify-full', PGSSLROOTCERT: 'system' });
    expect(f.executions[0]!.env.DATABASE_URL).toBeUndefined();
    expect(f.executions[0]!.env.PGHOSTADDR).toBeUndefined();
    expect(parent.PGSSLMODE).toBe('disable');
    for (const argv of [['psql', '-c', '\\! sh'], ['psql', '-h', 'evil.example'], ['psql', '--host=evil.example'],
      ['psql', '-d', 'postgresql://evil.example/app'], ['psql', 'host=evil.example dbname=app']]) {
      const refused = fixture(credential);
      await refused.run(argv);
      expect(refused.executions, argv.join(' ')).toHaveLength(0);
      expect(refused.exits).toEqual([EXEC_REFUSED_EXIT]);
    }
  });
  it('passes the exact argv to the daemon and refuses a lease whose bound hash differs', async () => {
    const expected = ['psql', '-c', 'select 1'];
    const hash = createHash('sha256').update(JSON.stringify(expected)).digest('hex');
    const sessions = new SessionRegistry((pid) => pid === 11 ? { pid, parent: 10, started: 'child' } : pid === 10 ? { pid, parent: 1, started: 'runtime' } : null);
    sessions.record(11, 10, 'session', 'claude-code');
    const daemon = new DaemonService({ request: async (_runtime, method, _suffix, body) => {
      if (method === 'GET') return { status: 'issued', agentStatus: 'active', killSwitch: false, sessionOpen: false };
      expect(body?.source).toBe('team');
      return body?.argvHash === hash ? { kind: 'issued', ...pg, leaseExpiresAt: expiry } : { kind: 'refused', error: 'argv-mismatch' };
    } }, 'fixture', sessions);
    const f = fixture(pg, { fetch: async (request) => {
      const response = await daemon.handle(request, 11);
      if (!response.ok || !response.credential) throw new Error('no credential');
      return response.credential;
    } });
    await f.run(expected); expect(f.exits).toEqual([0]);
    f.exits.length = 0; f.executions.length = 0;
    await f.run(['psql', '-c', 'drop table important']);
    expect(f.exits).toEqual([EXEC_REFUSED_EXIT]); expect(f.executions).toEqual([]); expect(f.err.join('')).toContain('argv-mismatch');
  });
  it('fails closed for absent/released leases, expired/malformed provider output, unknown providers and AWS profile bypass', async () => {
    for (const message of [NO_LEASE, 'lease-released', 'kill-switch']) {
      const f = fixture(pg, { fetch: async () => { throw new DaemonError('refused', message); } });
      await f.run(['psql', '-c', 'select 1']);
      expect(f.exits).toEqual([EXEC_REFUSED_EXIT]); expect(f.err.join('')).toContain(message); expect(f.executions).toEqual([]);
    }
    for (const credential of [{ ...pg, expiresAt: 'invalid' }, { ...pg, expiresAt: new Date(now - 1).toISOString() },
      { ...pg, secret: 'fixture-invalid-URL-secret' }, { ...pg, provider: 'aws-sts', secret: 'fixture-invalid-json-secret' }, { ...pg, provider: 'static' }]) {
      const f = fixture(credential); await f.run(['psql', '-c', 'select 1']);
      expect(f.exits).toEqual([EXEC_REFUSED_EXIT]); expect(f.executions).toEqual([]);
      expect(f.err.join('')).not.toContain(credential.secret);
    }
    const aws = fixture({ ...pg, provider: 'aws-sts', secret: '{}' });
    await aws.run(['aws', '--profile=personal', 's3', 'ls']);
    expect(aws.exits).toEqual([EXEC_REFUSED_EXIT]); expect(aws.err.join('')).toContain('--profile');
  });
  it('executes a real local stub with its private child environment, without writing a credential file', async () => {
    const dir = root(), file = join(dir, 'psql');
    writeFileSync(file, '#!/bin/sh\nprintf "%s\\n" "$DATABASE_URL" "$PGPASSWORD"\n', { mode: 0o755 });
    const f = fixture(pg, { env: { PATH: dir + ':/usr/bin:/bin' }, resolve: resolveSourceProgram });
    let output = '';
    f.proc.execve = (program, argv, env) => {
      const child = spawnSync(program, argv.slice(1), { env, encoding: 'utf8' });
      expect(child.status).toBe(0); output = child.stdout;
    };
    await f.run(['psql', '-c', 'select 1']);
    expect(output).toBe(`${pg.secret}\nfixture!pass\n`);
    expect(readdirSync(dir)).toEqual(['psql']); expect(readFileSync(file, 'utf8')).not.toContain(pg.secret);
    symlinkSync('/bin/sh', join(dir, 'innocent'));
    await f.run(['innocent', '-c', 'anything']);
    expect(f.exits.at(-1)).toBe(EXEC_REFUSED_EXIT);
  });
  it('keeps source syntax separate from --lease and forwards source mode through the existing dispatcher', async () => {
    for (const args of [[], ['--source', 'team'], ['--source', 'team', '--'], ['--source', 'team', '--lease', 'x', '--', 'psql']]) {
      const f = fixture(); await execSourceMain(args, f.proc, f.deps);
      expect(f.exits).toEqual([EXEC_REFUSED_EXIT]); expect(f.requests).toEqual([]);
    }
    const f = fixture();
    await execMain(['--source', '', '--', 'psql'], f.proc);
    expect(f.exits).toEqual([EXEC_REFUSED_EXIT]); expect(f.err.join('')).toContain('expected exec --source');
  });
});
