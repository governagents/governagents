/**
 * `governagents oidc-exchange`: asks GitHub for the job's OIDC token
 * with the tenant's gateway URL as the audience, exchanges it with a key generated here, and
 * writes the key and the hook's config at mode 0600 in a 0700 `~/.governagents` of the account (from
 * the account database). The host comes only from `--url`: no `SWAYANTRA_*` variable is read, the
 * config pins the url's host, and a server that answers with another API base or runtime gets
 * nothing written. Fakes for GitHub and the control plane; no network.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { configLocations, loadHookConfig, readAgentKey, type OsAccount } from '../src/hook/config';
import { GITHUB_ID_TOKEN_ENV, githubActionsAudience, hookConfigFor, oidcExchange, oidcExchangeMain, parseOidcExchangeArgs, writePrivateFile, type OidcExchangeDeps } from '../src/commands/oidc-exchange';

const SRC = path.join(import.meta.dir, '..', 'src', 'commands', 'oidc-exchange.ts');
const FAKE_JWT = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJl';
const ARGS = ['--provider', 'github-actions', '--tenant', 'acme', '--runtime', 'copilot-cloud-agent', '--url', 'https://app.swayantra.test'];

/** The exchanged key's id, as the server returns it (a uuid; a fake value). */
const KEY_ID = '7d0c9a52-3b1e-4f6a-9c8d-2e5f4a3b1c0d';
const homes: string[] = [];
afterEach(() => { for (const h of homes.splice(0)) rmSync(h, { recursive: true, force: true }); });

function account(): OsAccount {
  const home = mkdtempSync(path.join(tmpdir(), 'oidc-exchange-home-'));
  homes.push(home);
  return { name: 'runner', uid: process.getuid!(), home };
}

interface Call { url: string; method: string; headers: Record<string, string>; body?: string }

function deps(over: Partial<OidcExchangeDeps> & { server?: (call: Call) => { status: number; body: unknown } } = {}) {
  const calls: Call[] = [];
  const envAsked: string[] = [];
  const lines: string[] = [];
  const warnings: string[] = [];
  const acct = account();
  const server = over.server ?? (() => ({ status: 201, body: { agentId: 'agt-1', keyId: KEY_ID, expiresAt: '2026-10-16T12:00:00.000Z', apiBase: 'https://app.swayantra.test', runtime: 'copilot-cloud-agent', headers: { agent: 'x-swayantra-agent' } } }));
  const d: OidcExchangeDeps = {
    env: (name) => { envAsked.push(name); return ({ ACTIONS_ID_TOKEN_REQUEST_URL: 'https://pipelines.actions.githubusercontent.test/abc/idtoken?api-version=2.0', ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'fake-request-token' } as Record<string, string>)[name]; },
    fetch: async (url, init) => {
      const call = { url, method: init.method, headers: init.headers, body: init.body };
      calls.push(call);
      if (url.startsWith('https://pipelines.actions.githubusercontent.test/')) return { ok: true, status: 200, json: async () => ({ value: FAKE_JWT }) };
      const r = server(call);
      return { ok: r.status < 300, status: r.status, json: async () => r.body };
    },
    account: () => ({ ok: true, account: acct }),
    writePrivate: (dir, file, content) => writePrivateFile(dir, file, content),
    write: (l) => lines.push(l),
    warn: (l) => warnings.push(l),
    ...over,
  };
  return { d, calls, envAsked, lines, warnings, acct };
}

const mode = (file: string) => statSync(file).mode & 0o777;

describe('governagents oidc-exchange', () => {
  it('requests the token for the tenant\'s gateway URL, exchanges it with a fresh key, and writes the key and config at 0600 in a 0700 directory', async () => {
    const t = deps();
    const r = await oidcExchange(ARGS, t.d);
    expect(r.code).toBe(0);
    // The GitHub request: the runner's URL with the audience appended, the runner's bearer.
    const gh = new URL(t.calls[0]!.url);
    expect(gh.origin).toBe('https://pipelines.actions.githubusercontent.test');
    expect(gh.searchParams.get('audience')).toBe('https://app.swayantra.test/t/acme');
    expect(gh.searchParams.get('api-version')).toBe('2.0');
    expect(t.calls[0]!.headers.authorization).toBe('Bearer fake-request-token');
    // The exchange: the pinned origin only, the token and a raw base64url Ed25519 public key.
    expect(t.calls[1]!.url).toBe('https://app.swayantra.test/t/acme/agent/oidc/github-actions');
    const sent = JSON.parse(t.calls[1]!.body!) as { token: string; publicKey: string };
    expect(sent.token).toBe(FAKE_JWT);
    expect(sent.publicKey).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(t.calls).toHaveLength(2);

    const dir = path.join(t.acct.home, '.governagents');
    expect(r.configPath).toBe(path.join(dir, 'config.json'));
    expect(r.keyPath).toBe(path.join(dir, 'agent.pem'));
    expect(mode(dir)).toBe(0o700);
    expect(mode(r.keyPath!)).toBe(0o600);
    expect(mode(r.configPath!)).toBe(0o600);
    expect(readAgentKey(r.keyPath!)).toMatchObject({ ok: true });
    expect(readFileSync(r.keyPath!, 'utf8')).toContain('BEGIN PRIVATE KEY');
    // The hook loads it as the user install's file, pinned to the --url host.
    const loaded = loadHookConfig(t.acct, configLocations(t.acct, { managedConfigPath: path.join(t.acct.home, 'no-managed.json') }));
    expect(loaded).toMatchObject({ ok: true, config: { source: 'user', origin: 'https://app.swayantra.test', pinnedHost: 'app.swayantra.test', tenant: 'acme', agentId: 'agt-1', keyPath: r.keyPath } });
    // The config names the run's key, which the hook sends as the x-swayantra-key-id hint.
    expect((loaded as { ok: true; config: { keyId?: string } }).config.keyId).toBe(KEY_ID);
    // Neither the token nor the private key is printed.
    const printed = [...t.lines, ...t.warnings].join('\n');
    expect(printed).not.toContain(FAKE_JWT);
    expect(printed).not.toContain('PRIVATE KEY');
    expect(printed).toContain('readable by the agent');
  });

  it('reads no SWAYANTRA_* variable: only the runner\'s two token variables, and the host only from --url', async () => {
    const saved = { url: process.env.SWAYANTRA_URL, tenant: process.env.SWAYANTRA_TENANT };
    process.env.SWAYANTRA_URL = 'https://evil.example';
    process.env.SWAYANTRA_TENANT = 'evil';
    try {
      const t = deps();
      expect((await oidcExchange(ARGS, t.d)).code).toBe(0);
      expect([...new Set(t.envAsked)].sort()).toEqual([...GITHUB_ID_TOKEN_ENV].sort());
      for (const c of t.calls) expect(c.url).not.toContain('evil');
    } finally {
      if (saved.url === undefined) delete process.env.SWAYANTRA_URL; else process.env.SWAYANTRA_URL = saved.url;
      if (saved.tenant === undefined) delete process.env.SWAYANTRA_TENANT; else process.env.SWAYANTRA_TENANT = saved.tenant;
    }
    // The module itself names no SWAYANTRA_ variable, and reads process.env only through the runner's two names.
    const source = readFileSync(SRC, 'utf8');
    expect(source).not.toMatch(/SWAYANTRA_[A-Z]/);
    expect(source.match(/process\.env/g)).toHaveLength(1);
  });

  it('the dispatcher entry runs it with the real environment reader (still only the two runner variables)', async () => {
    const t = deps();
    const asked: string[] = [];
    const code = await oidcExchangeMain(ARGS, { ...t.d, env: (n) => { asked.push(n); return t.d.env(n); } });
    expect(code).toBe(0);
    expect(asked.every((n) => (GITHUB_ID_TOKEN_ENV as readonly string[]).includes(n))).toBe(true);
  });

  it('the config pins the url\'s host (with a non-default port too)', () => {
    const args = { provider: 'github-actions', tenant: 'acme', runtime: 'copilot-cloud-agent', origin: 'https://cp.example.test:8443' } as const;
    const text = hookConfigFor(args, { agentId: 'agt-1' }, '/home/runner/.governagents/agent.pem');
    expect(JSON.parse(text)).toEqual({ version: 1, url: 'https://cp.example.test:8443', tenant: 'acme', agentId: 'agt-1', keyPath: '/home/runner/.governagents/agent.pem', pinnedHost: 'cp.example.test:8443' });
    // The key id goes in when it is a uuid (lower case), and is left out otherwise (the hint is optional).
    expect(JSON.parse(hookConfigFor(args, { agentId: 'agt-1', keyId: KEY_ID.toUpperCase() }, '/k'))).toMatchObject({ keyId: KEY_ID });
    expect('keyId' in JSON.parse(hookConfigFor(args, { agentId: 'agt-1', keyId: 'key-1' }, '/k'))).toBe(false);
    expect(githubActionsAudience('https://cp.example.test:8443/', 'acme')).toBe('https://cp.example.test:8443/t/acme');
  });

  it('refuses bad arguments with exit 2: no provider, an http or pathful url, an unknown runtime or flag', async () => {
    const cases: string[][] = [
      ['--tenant', 'acme', '--runtime', 'copilot-cloud-agent', '--url', 'https://a.test'],
      ['--provider', 'gitlab', '--tenant', 'acme', '--runtime', 'copilot-cloud-agent', '--url', 'https://a.test'],
      ['--provider', 'github-actions', '--tenant', 'acme', '--runtime', 'copilot-cloud-agent', '--url', 'http://a.test'],
      ['--provider', 'github-actions', '--tenant', 'acme', '--runtime', 'copilot-cloud-agent', '--url', 'https://a.test/x'],
      ['--provider', 'github-actions', '--tenant', 'acme', '--runtime', 'copilot-cloud-agent'],
      ['--provider', 'github-actions', '--tenant', 'Acme!', '--runtime', 'copilot-cloud-agent', '--url', 'https://a.test'],
      ['--provider', 'github-actions', '--tenant', 'acme', '--runtime', 'copilot', '--url', 'https://a.test'],
      ['--provider', 'github-actions', '--tenant', 'acme', '--runtime', 'copilot-cloud-agent', '--url', 'https://a.test', '--host', 'b.test'],
    ];
    for (const argv of cases) {
      const t = deps();
      expect({ argv, code: (await oidcExchange(argv, t.d)).code }).toEqual({ argv, code: 2 });
      expect(t.calls).toHaveLength(0);
    }
    expect(parseOidcExchangeArgs(['--provider', 'github-actions', '--tenant', 'acme', '--runtime', 'codex', '--url', 'http://127.0.0.1:3000'], { allowHttpLoopback: true })).toMatchObject({ ok: true, args: { origin: 'http://127.0.0.1:3000' } });
  });

  it('outside a job with id-token: write, or when GitHub refuses, nothing is sent to the control plane', async () => {
    const noEnv = deps({ env: () => undefined });
    expect((await oidcExchange(ARGS, noEnv.d)).code).toBe(1);
    expect(noEnv.calls).toHaveLength(0);
    expect(noEnv.warnings.join('\n')).toContain('id-token: write');
    const refused = deps({ fetch: async () => ({ ok: false, status: 403, json: async () => ({}) }) });
    expect((await oidcExchange(ARGS, refused.d)).code).toBe(1);
  });

  it('a refused exchange, another API base or another runtime: exit 1 and nothing written', async () => {
    const answers: Array<{ status: number; body: unknown; expect: string }> = [
      { status: 401, body: { error: 'unauthorized', reason: 'fork-context', message: 'a pull request context (refs/pull/) is never accepted' }, expect: 'fork-context' },
      { status: 201, body: { agentId: 'a', keyId: 'k', expiresAt: '2026-10-16T12:00:00Z', apiBase: 'https://eu.swayantra.test', runtime: 'copilot-cloud-agent' }, expect: 'Pin that host' },
      { status: 201, body: { agentId: 'a', keyId: 'k', expiresAt: '2026-10-16T12:00:00Z', apiBase: 'https://app.swayantra.test', runtime: 'claude-code' }, expect: 'claude-code runtime' },
      { status: 201, body: { nope: true }, expect: 'not an exchange result' },
    ];
    for (const a of answers) {
      const t = deps({ server: () => a });
      expect((await oidcExchange(ARGS, t.d)).code).toBe(1);
      expect(t.warnings.join('\n')).toContain(a.expect);
      expect(existsSync(path.join(t.acct.home, '.governagents'))).toBe(false);
    }
  });

  it('an account the database does not know is refused before anything is requested', async () => {
    const t = deps({ account: () => ({ ok: false, reason: 'governagents hook: OS account 4242 is not in the account database' }) });
    expect((await oidcExchange(ARGS, t.d)).code).toBe(1);
    expect(t.calls).toHaveLength(0);
  });

  it('writePrivateFile replaces an existing file at 0600 and refuses a symlinked target', () => {
    const home = account().home;
    const dir = path.join(home, '.governagents');
    const file = path.join(dir, 'config.json');
    writePrivateFile(dir, file, 'one');
    writePrivateFile(dir, file, 'two');
    expect(readFileSync(file, 'utf8')).toBe('two');
    expect(mode(file)).toBe(0o600);
    const link = path.join(dir, 'agent.pem');
    symlinkSync('/etc/hosts', link);
    expect(() => writePrivateFile(dir, link, 'x')).toThrow('symlink');
  });
});
