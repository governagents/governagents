import { afterEach, describe, expect, it } from 'bun:test';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createPublicKey } from 'node:crypto';
import { verifySignedRequest } from '@governagents/agent-identity';
import { checkGitRepository, gitCredentialMain, parseGitCredential, type GitCredentialDeps } from '../src/helpers/git-credential';
import { helperCommand, personalHelpers, personalLogin } from '../src/helpers/personal-git-login';
import { processArgv } from '../src/helpers/process-argv';
import { installGitCredentialConfig, planGitCredentialConfig, removeGitCredentialConfig } from '../src/writers/git-credential';
import { PLATFORM_TABLES } from '../src/platform';
import { NO_LEASE, parseDaemonRequest } from '../src/daemon/protocol';
import { daemonApi } from '../src/daemon/control-plane';
import { DaemonService } from '../src/daemon/service';
import { SessionRegistry } from '../src/daemon/ancestry';
import { loadHookConfig } from '../src/hook/config';
import { oidcExchange, writePrivateFile } from '../src/commands/oidc-exchange';
import { gitCredentialHelpers } from '../src/doctor/checks/git-credential-helpers';
import { createDoctorContext } from '../src/doctor/context';
import { mintProxyCredential } from '@governagents/agent-identity/token-family';
import type { CredentialClientSource } from '@governagents/broker';

const roots: string[] = [];
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }); });
function root() {
  const dir = mkdtempSync(join(tmpdir(), 'git-helper-')); roots.push(dir); return dir;
}
const envFor = (home: string) => ({ mode: 'user' as const, paths: { home, env: {} }, platform: PLATFORM_TABLES.darwin, euid: process.getuid!() });
const input = 'protocol=https\nhost=github.com\npath=acme/api.git\n\n';
const credential = { leaseId: '00000000-0000-0000-0000-000000000001', provider: 'github-app', secret: 'fixture-only-installation-token', expiresAt: null, scope: { repositories: ['api'] } };
function deps(over: Partial<GitCredentialDeps> = {}) {
  const out: string[] = [], err: string[] = [], requests: unknown[] = [];
  const d: GitCredentialDeps = {
    input: async () => input, argv: async () => ['git', 'push', 'origin', 'main'], checkRepository() {},
    nonce: () => 'fixture-lease',
    async fetch(request) { requests.push(request); return credential; },
    out: (s) => { out.push(s); }, err: (s) => { err.push(s); }, ...over,
  };
  return { d, out, err, requests };
}
function repo() {
  const dir = root(); mkdirSync(join(dir, '.git/hooks'), { recursive: true }); return dir;
}

describe('Git lease helper (7.3.1)', () => {
  const proxiedSource: CredentialClientSource = { name: 'github', provider: 'github-app', delivery: 'proxied',
    proxyEndpoint: 'https://git.proxy.example', targets: { hosts: ['github.com'], repoOwner: 'acme', awsProfile: null, kubeContexts: [], server: null, caPem: null, namespace: null } };
  it('returns only a proxy credential to the configured proxy; rejects crossed delivery and foreign endpoints', async () => {
    const proxy = mintProxyCredential(crypto.randomUUID(), crypto.randomUUID());
    const input = 'protocol=https\nhost=git.proxy.example\npath=github.com/acme/api.git\n\n';
    expect(parseGitCredential(input, proxiedSource.proxyEndpoint!)).toEqual({ host: 'github.com', repo: 'acme/api' });
    for (const valid of [true, false]) {
      const t = deps({ input: async () => input, fetch: async () => ({ ...credential, secret: valid ? proxy : credential.secret, delivery: valid ? 'proxied' : 'returned' }) });
      expect(await gitCredentialMain(['--proxy', proxiedSource.proxyEndpoint!, 'get'], t.d)).toBe(valid ? 0 : 1);
      expect(t.out.join('')).not.toContain(credential.secret);
      if (valid) expect(t.out.join('')).toContain(proxy);
    }
    const direct = deps({ fetch: async () => ({ ...credential, secret: proxy, delivery: 'proxied' }) });
    expect(await gitCredentialMain(['get'], direct.d)).toBe(1);
    for (const value of [input.replace('git.proxy.example', 'attacker.example'), input.replace('github.com/acme', 'other.example/acme')]) {
      expect(() => parseGitCredential(value, proxiedSource.proxyEndpoint!)).toThrow();
    }
    for (const op of ['store', 'erase']) expect(await gitCredentialMain(['--proxy', proxiedSource.proxyEndpoint!, op], deps({ input: async () => { throw new Error('must not read'); } }).d)).toBe(0);
  });
  it('real Git rewrites HTTPS and both SSH forms only for proxied owners; uninstall removes the rewrites', async () => {
    const home = root(), binary = join(home, 'bin/swayantra'), env = envFor(home);
    await installGitCredentialConfig(env, binary, [proxiedSource]);
    const gitEnv = { PATH: process.env.PATH!, HOME: home, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: join(home, '.gitconfig') };
    for (const original of ['https://github.com/acme/api.git', 'git@github.com:acme/api.git', 'ssh://git@github.com/acme/api.git']) {
      const result = spawnSync('git', ['ls-remote', '--get-url', original], { env: gitEnv, encoding: 'utf8' });
      expect(result.status).toBe(0);
      expect(result.stdout.trim()).toBe('https://git.proxy.example/github.com/acme/api.git');
    }
    expect(spawnSync('git', ['ls-remote', '--get-url', 'https://github.com/other/api.git'], { env: gitEnv, encoding: 'utf8' }).stdout.trim()).toBe('https://github.com/other/api.git');
    const text = readFileSync(join(home, '.gitconfig'), 'utf8');
    expect(text).toContain('git-credential --proxy');
    expect(text).toContain('[credential "https://git.proxy.example"]\n\thelper =\n');
    expect(planGitCredentialConfig(env, binary, [proxiedSource]).after).toBe(text);
    await removeGitCredentialConfig(env);
    expect(readFileSync(join(home, '.gitconfig'), 'utf8')).not.toContain('insteadOf');
    await expect(installGitCredentialConfig(env, binary, [{ ...proxiedSource, proxyEndpoint: null }])).rejects.toThrow('endpoint');
  });
  it('requires https, GitHub and a single repository path; rejects ambiguous protocol input', () => {
    expect(parseGitCredential(input)).toEqual({ host: 'github.com', repo: 'acme/api' });
    for (const bad of [input.replace('https', 'http'), input.replace('github.com', 'evil.example'), input.replace('path=acme/api.git\n', ''),
      input.replace('acme/api.git', '../api'), input.replace('host=github.com', 'host=github.com\nhost=other'), input.replace('acme/api.git', 'acme/api/extra')]) {
      expect(() => parseGitCredential(bad)).toThrow();
    }
    expect(() => parseDaemonRequest({ op: 'fetch', source: { git: { host: 'evil.example', repo: 'acme/api' } }, argv: ['git'] })).toThrow();
  });
  it('names only the requested repo and parent argv, returns a token, and never stores or erases it', async () => {
    const t = deps();
    expect(await gitCredentialMain(['get'], t.d)).toBe(0);
    expect(t.requests).toEqual([{ op: 'fetch', source: { git: { host: 'github.com', repo: 'acme/api' } }, argv: ['git', 'push', 'origin', 'main'], nonce: 'fixture-lease' }]);
    expect(t.out.join('')).toBe(`username=x-access-token\npassword=${credential.secret}\n\n`);
    for (const op of ['store', 'erase', 'future-operation']) {
      expect(await gitCredentialMain([op], deps({ input: () => { throw new Error('must not read'); } }).d)).toBe(0);
    }
  });
  it('fails closed with quit=true and an explicit reason, with or without the nonce fallback', async () => {
    for (const nonce of ['fixture-lease', undefined]) {
      const t = deps({ nonce: () => nonce, fetch: async () => { throw new Error(NO_LEASE); } });
      expect(await gitCredentialMain(['get'], t.d)).toBe(1);
      expect(t.out.join('')).toBe('quit=true\n\n');
      expect(t.err.join('')).toContain(NO_LEASE);
      expect(t.out.join('')).not.toContain(credential.secret);
    }
    const malformed = deps({ fetch: async () => ({ ...credential, secret: 'unsafe\nvalue' }) });
    expect(await gitCredentialMain(['get'], malformed.d)).toBe(1);
  });
  it('accepts the GIT_DIR git sets for its transport when it is the repository found from cwd, and refuses any other', () => {
    const dir = repo();
    checkGitRepository(dir, { GIT_DIR: join(dir, '.git') });
    checkGitRepository(dir, { GIT_DIR: '.git' });
    expect(() => checkGitRepository(dir, { GIT_DIR: repo() + '/.git' })).toThrow('environment configuration');
    expect(() => checkGitRepository(dir, { GIT_DIR: '/elsewhere' })).toThrow('environment configuration');
    expect(() => checkGitRepository(root(), { GIT_DIR: join(dir, '.git') })).toThrow('environment configuration');
    // the other overrides stay refused, with or without git's GIT_DIR
    for (const extra of [{ GIT_CONFIG_COUNT: '1' }, { GIT_CONFIG_PARAMETERS: "'credential.helper'='evil'" }, { GIT_COMMON_DIR: '/x' }, { GIT_WORK_TREE: '/x' }]) {
      expect(() => checkGitRepository(dir, { GIT_DIR: '.git', ...extra })).toThrow('environment configuration');
    }
    // the repository's own config is still checked
    writeFileSync(join(dir, '.git/config'), '[credential]\n helper = evil\n');
    expect(() => checkGitRepository(dir, { GIT_DIR: '.git' })).toThrow('credential.helper');
  });

  it('reads local configs directly, including linked worktrees, and refuses each way to hand the token to another program', () => {
    const dir = repo(), config = join(dir, '.git/config');
    checkGitRepository(dir, {});
    for (const text of ['[credential]\n helper = evil\n', '[credential "https://github.com"]\n helper = evil\n',
      '[credENTial]\n hel\\\nper = evil\n', '[includeIf "gitdir:**"]\npath = elsewhere\n']) {
      writeFileSync(config, text);
      expect(() => checkGitRepository(dir, {})).toThrow();
    }
    writeFileSync(config, '[core]\n bare = false\n');
    expect(() => checkGitRepository(dir, { GIT_CONFIG_COUNT: '1' })).toThrow('environment configuration');
    const linked = root(), meta = root();
    writeFileSync(join(linked, '.git'), `gitdir: ${meta}\n`);
    writeFileSync(join(meta, 'commondir'), join(dir, '.git'));
    checkGitRepository(linked, {});
    writeFileSync(join(meta, 'config.worktree'), '[credential]\nhelper = evil\n');
    expect(() => checkGitRepository(linked, {})).toThrow('credential.helper');
  });
  it('serves a repository with hooks: our own push check is a pre-push hook, and husky sets core.hooksPath', () => {
    const dir = repo();
    writeFileSync(join(dir, '.git/hooks/pre-push'), '#!/bin/sh\ngovernagents push-check\n', { mode: 0o755 });
    for (const platform of ['darwin', 'linux', 'win32']) checkGitRepository(dir, {}, platform);
    writeFileSync(join(dir, '.git/config'), '[core]\n hooksPath = .husky/_\n');
    for (const platform of ['darwin', 'linux', 'win32']) checkGitRepository(dir, {}, platform);
    // A second setting in the same file is still read.
    writeFileSync(join(dir, '.git/config'), '[core]\n hooksPath = .husky/_\n[credential]\n helper = evil\n');
    expect(() => checkGitRepository(dir, {})).toThrow('credential.helper');
  });
  it('installs an idempotent owned helper block, removes only its own entries, refuses edited ownership', async () => {
    const home = root(), env = envFor(home), binary = join(home, 'bin/swayantra');
    const before = '[user]\n name = Fixture\n';
    writeFileSync(join(home, '.gitconfig'), before);
    await installGitCredentialConfig(env, binary);
    expect(planGitCredentialConfig(env, binary).before).toBe(planGitCredentialConfig(env, binary).after);
    await installGitCredentialConfig(env, binary);
    writeFileSync(join(home, '.gitconfig'), readFileSync(join(home, '.gitconfig'), 'utf8') + '[user]\n email = fixture@example.invalid\n');
    await removeGitCredentialConfig(env);
    expect(readFileSync(join(home, '.gitconfig'), 'utf8')).toBe(before + '[user]\n email = fixture@example.invalid\n');
    await installGitCredentialConfig(env, binary);
    writeFileSync(join(home, '.gitconfig'), readFileSync(join(home, '.gitconfig'), 'utf8').replace('useHttpPath = true', 'useHttpPath = false'));
    await expect(removeGitCredentialConfig(env)).rejects.toThrow('edited');
  });
  it('real Git resets a fake system osxkeychain helper for both get and store, including a binary path with spaces', async () => {
    const home = root(), env = envFor(home), bin = join(home, 'bin with spaces/swayantra'), calls = join(home, 'calls'), oldCalls = join(home, 'keychain-calls');
    mkdirSync(join(home, 'bin with spaces'));
    writeFileSync(bin, `#!/bin/sh\nprintf '%s\\n' "$2" >> '${calls}'\nif [ "$2" = get ]; then printf 'username=x-access-token\\npassword=fixture-only\\n\\n'; fi\n`, { mode: 0o755 });
    const old = join(home, 'fake-osxkeychain');
    writeFileSync(old, `#!/bin/sh\nprintf '%s\\n' "$1" >> '${oldCalls}'\nprintf 'username=personal\\npassword=fixture-personal\\n\\n'\n`, { mode: 0o755 });
    const system = join(home, 'system.gitconfig');
    writeFileSync(system, `[credential]\n helper = ${old}\n`);
    await installGitCredentialConfig(env, bin);
    const gitEnv = { PATH: process.env.PATH!, HOME: home, XDG_CONFIG_HOME: join(home, 'xdg'), GIT_CONFIG_SYSTEM: system, GIT_TERMINAL_PROMPT: '0' };
    const result = spawnSync('git', ['credential', 'fill'], { cwd: home, env: gitEnv, input, encoding: 'utf8' });
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('password=fixture-only');
    const stored = spawnSync('git', ['credential', 'approve'], { cwd: home, env: gitEnv, input: input.replace('\n\n', '\nusername=x-access-token\npassword=fixture-only\n\n'), encoding: 'utf8' });
    expect(stored.status).toBe(0);
    expect(readFileSync(calls, 'utf8').trim().split('\n')).toEqual(['get', 'store']);
    expect(existsSync(oldCalls)).toBe(false);
    const doctor = createDoctorContext({ home, projectDir: null, env: gitEnv, exec: (file, argv, opts) => {
      const r = spawnSync(file, [...argv], { cwd: home, env: opts.env, encoding: 'utf8' });
      return { status: r.status, stdout: r.stdout, stderr: r.stderr };
    } });
    expect((await gitCredentialHelpers.run(doctor))[0]!.status).toBe('ok');
    writeFileSync(join(home, '.gitconfig'), readFileSync(join(home, '.gitconfig'), 'utf8') + `[credential "https://github.com"]\n helper = ${old}\n`);
    expect((await gitCredentialHelpers.run(doctor))[0]!.status).toBe('warn');
  });
  describe('a person\'s own Git command keeps their own GitHub login', () => {
    const source = (repoOwner: string | null, provider = 'github-app'): CredentialClientSource => ({ name: 's', provider, delivery: 'returned', proxyEndpoint: null,
      targets: { hosts: ['github.com'], repoOwner, awsProfile: null, awsRegion: null, kubeContexts: [], server: null, caPem: null, namespace: null } });
    const own = 'username=priya\npassword=fixture-personal\n\n';
    function person(over: { agent?: boolean; sources?: () => Promise<CredentialClientSource[]>; login?: () => Promise<string>; deps?: Partial<GitCredentialDeps> } = {}) {
      const results: string[] = [];
      const t = deps({ nonce: () => undefined, fetch: async () => { throw new Error(NO_LEASE); }, personal: {
        agentAsks: async () => over.agent ?? false, sources: over.sources ?? (async () => [source('acme')]), login: over.login ?? (async () => own),
        result: async (operation) => { results.push(operation); },
      }, ...over.deps });
      return { ...t, results };
    }
    it('a person gets it without a lease request, whatever the workspace gives out and whatever the repository sets', async () => {
      for (const broken of [{}, { checkRepository() { throw new Error('repository sets credential.helper'); } }, { argv: async () => { throw new Error('no parent git network command'); } }, { input: async () => 'protocol=https\nhost=github.com\n\n' }]) {
        const t = person({ deps: { fetch: async () => { throw new Error('must not be asked'); }, ...broken } });
        expect(await gitCredentialMain(['get'], t.d)).toBe(0);
        expect(t.out.join('')).toBe(own);
        expect(t.err).toEqual([]);
      }
    });
    it('an agent without a key is refused where the workspace gives one out, and works with this machine\'s login elsewhere', async () => {
      for (const [sources, code] of [[[source('acme')], 1], [[source('ACME')], 1], [[source(null)], 1], [[source('other')], 0], [[source('acme', 'aws-sts')], 0], [[], 0]] as const) {
        const t = person({ agent: true, sources: async () => [...sources] });
        expect(await gitCredentialMain(['get'], t.d)).toBe(code);
        expect(t.out.join('')).toBe(code ? 'quit=true\n\n' : own);
      }
    });
    it('a lease that is there is used; a leased command is never handed over, nor is the proxy', async () => {
      const leased = person({ agent: true, deps: { fetch: async () => credential } });
      expect(await gitCredentialMain(['get'], leased.d)).toBe(0);
      expect(leased.out.join('')).toContain(credential.secret);
      const refused = person({ sources: async () => [], deps: { nonce: () => 'fixture-lease' } });
      expect(await gitCredentialMain(['get'], refused.d)).toBe(1);
      expect(refused.out.join('')).toBe('quit=true\n\n');
      const proxy = person({ deps: { input: async () => 'protocol=https\nhost=git.proxy.example\npath=github.com/acme/api.git\n\n' } });
      expect(await gitCredentialMain(['--proxy', proxiedSource.proxyEndpoint!, 'get'], proxy.d)).toBe(1);
      expect(proxy.out.join('')).not.toContain('fixture-personal');
    });
    it('a workspace that cannot be asked does not stop the work: one line says so', async () => {
      const t = person({ agent: true, sources: async () => { throw new Error('control-plane exchange failed'); } });
      expect(await gitCredentialMain(['get'], t.d)).toBe(0);
      expect(t.out.join('')).toBe(own);
      expect(t.err.join('')).toContain('control-plane exchange failed');
      const none = person({ login: async () => { throw new Error('no sh'); } });
      expect(await gitCredentialMain(['get'], none.d)).toBe(0);
      expect(none.out).toEqual([]);
    });
    it('passes store and erase on for the person\'s login, never for a leased token', async () => {
      const t = person({ deps: { input: async () => input.replace('\n\n', '\nusername=priya\npassword=fixture-personal\n\n') } });
      for (const op of ['store', 'erase', 'future-operation']) expect(await gitCredentialMain([op], t.d)).toBe(0);
      expect(t.results).toEqual(['store', 'erase']);
      const leased = person({ deps: { input: async () => input.replace('\n\n', '\nusername=x-access-token\npassword=fixture\n\n') } });
      for (const op of ['store', 'erase']) expect(await gitCredentialMain([op], leased.d)).toBe(0);
      expect(leased.results).toEqual([]);
    });
    it('reads the helpers Git would have asked without our block, with every other reset and scope kept', () => {
      const list = (...entries: Array<[string, string?]>) => entries.map(([k, v]) => (v === undefined ? k : `${k}\n${v}`)).join('\0') + '\0';
      const gh = 'credential.https://github.com.helper', ours: Array<[string, string]> = [[gh, ''], [gh, "!'/Users/a b/.local/bin/governagents' git-credential"], ['credential.https://github.com.usehttppath', 'true']];
      expect(personalHelpers(list(['credential.helper', 'osxkeychain'], ...ours), input)).toEqual({ helpers: ['osxkeychain'], useHttpPath: false });
      expect(personalHelpers(list(['credential.helper', 'osxkeychain'], [gh, ''], [gh, '!/opt/homebrew/bin/gh auth git-credential'], ...ours), input).helpers).toEqual(['!/opt/homebrew/bin/gh auth git-credential']);
      expect(personalHelpers(list(['credential.helper', 'store'], ...ours, ['credential.helper', 'cache'], ['credential.usehttppath']), input)).toEqual({ helpers: ['store', 'cache'], useHttpPath: true });
      expect(personalHelpers(list(['credential.https://gitlab.com.helper', 'a'], ['credential.https://*.com.helper', 'b'], ['credential.https://github.com/acme.helper', 'c'],
        ['credential.https://github.com/acm.helper', 'd'], ['credential.https://sam@github.com.helper', 'e'], ['credential.http://github.com.helper', 'f'], ...ours), input).helpers).toEqual(['b', 'c']);
      expect(personalHelpers(list([gh, "!'C:/x/swayantra.exe' git-credential"]), input).helpers).toEqual([]);
      expect(['osxkeychain', '!gh auth git-credential', '/usr/bin/helper', 'cache --timeout=60'].map((h) => helperCommand(h, 'get'))).toEqual(['git credential-osxkeychain get', 'gh auth git-credential get', '/usr/bin/helper get', 'git credential-cache --timeout=60 get']);
    });
    it('asks the helpers in turn without the path, passes a name on, and stops at the first login', async () => {
      const asked: Array<[string, string]> = [], answers: Record<string, string> = { 'git credential-first get': '', 'git credential-name get': 'username=priya\n', 'git credential-login get': 'password=fixture-personal\n', 'git credential-last get': 'username=no\npassword=no\n' };
      const listing = () => ['first', 'name', 'login', 'last'].map((h) => `credential.helper\n${h}\0`).join('');
      expect(await personalLogin(input, { listing, run: async (command, text) => { asked.push([command, text]); return answers[command] ?? ''; } })).toBe(own);
      expect(asked.map(([c]) => c)).toEqual(['git credential-first get', 'git credential-name get', 'git credential-login get']);
      expect(asked[0]![1]).toBe('protocol=https\nhost=github.com\n\n');
      expect(asked[2]![1]).toBe('protocol=https\nhost=github.com\nusername=priya\n\n');
      expect(await personalLogin(input, { listing: () => '', run: async () => 'must not run' })).toBe('');
    });
    it.skipIf(process.platform === 'win32')('real Git: the installed block gives a person their saved login back and keeps it, and an agent\'s lease still wins', async () => {
      const home = root(), env = envFor(home), bin = join(home, 'bin with spaces/governagents'), calls = join(home, 'calls'), saved = join(home, 'saved helper');
      mkdirSync(join(home, 'bin with spaces'));
      const runner = join(home, 'runner.ts');
      writeFileSync(runner, `import { gitCredentialDeps, gitCredentialMain } from ${JSON.stringify(join(import.meta.dir, '../src/helpers/git-credential.ts'))};
const real = gitCredentialDeps(), agent = process.env.TEST_AGENT === '1';
process.exit(await gitCredentialMain(process.argv.slice(3), { ...real, nonce: () => undefined, argv: async () => ['git', 'push'], checkRepository() {},
  fetch: async () => (${JSON.stringify(credential)}), personal: { ...real.personal!, agentAsks: async () => agent, sources: async () => [] } }));
`);
      writeFileSync(bin, `#!/bin/sh\nexec '${process.execPath}' '${runner}' "$@"\n`, { mode: 0o755 });
      writeFileSync(saved, `#!/bin/sh\nprintf '%s\\n' "$1" >> '${calls}'\ncat >> '${calls}'\nif [ "$1" = get ]; then printf 'username=priya\\npassword=fixture-personal\\n\\n'; fi\n`, { mode: 0o755 });
      // Apple's Git adds `osxkeychain` from its own folder unless it reads no system configuration: a test must never ask a real keychain.
      mkdirSync(join(home, 'xdg/git'), { recursive: true });
      writeFileSync(join(home, 'xdg/git/config'), `[credential]\n helper = !'${saved}'\n`);
      await installGitCredentialConfig(env, bin);
      const gitEnv = { PATH: process.env.PATH!, HOME: home, XDG_CONFIG_HOME: join(home, 'xdg'), GIT_CONFIG_NOSYSTEM: '1', GIT_TERMINAL_PROMPT: '0' };
      const fill = (extra: Record<string, string> = {}) => spawnSync('git', ['credential', 'fill'], { cwd: home, env: { ...gitEnv, ...extra }, input, encoding: 'utf8' });
      const mine = fill();
      expect(mine.status).toBe(0);
      expect(mine.stdout).toContain('username=priya\npassword=fixture-personal');
      expect(readFileSync(calls, 'utf8')).toMatch(/^get\n/);
      expect(readFileSync(calls, 'utf8')).not.toContain('path=');
      expect(spawnSync('git', ['credential', 'approve'], { cwd: home, env: gitEnv, input: mine.stdout + '\n', encoding: 'utf8' }).status).toBe(0);
      expect(readFileSync(calls, 'utf8')).toContain('store\n');
      const agents = fill({ TEST_AGENT: '1' });
      expect(agents.stdout).toContain(`password=${credential.secret}`);
      expect(readFileSync(calls, 'utf8').match(/^get$/gm)).toHaveLength(1);
    }, 60_000);
  });
  it('reads exact process argv from the kernel on this platform', async () => {
    expect(basename((await processArgv(process.pid))[0]!)).toBe(basename(process.execPath).replace(/\.exe$/, ''));
  });
  it('the simulated Actions daemon signs fetches with the ephemeral key written by oidc-exchange', async () => {
    const home = root(), account = { name: 'runner', uid: process.getuid!(), home }, keyId = crypto.randomUUID(), agentId = crypto.randomUUID();
    let publicKey = '';
    const result = await oidcExchange(['--provider', 'github-actions', '--tenant', 'fixture', '--runtime', 'copilot-cloud-agent', '--url', 'https://app.example.invalid'], {
      env: (key) => key === 'ACTIONS_ID_TOKEN_REQUEST_URL' ? 'https://pipelines.actions.githubusercontent.com/fixture?id=1' : 'fake-request-token',
      account: () => ({ ok: true, account }), writePrivate: writePrivateFile, write() {}, warn() {},
      fetch: async (url, init) => {
        if (url.startsWith('https://pipelines.')) return { ok: true, status: 200, json: async () => ({ value: 'fixture.job.oidc' }) };
        publicKey = String(JSON.parse(init.body!).publicKey);
        return { ok: true, status: 201, json: async () => ({ agentId, keyId, apiBase: 'https://app.example.invalid', runtime: 'copilot-cloud-agent', expiresAt: new Date(Date.now() + 600_000).toISOString() }) };
      },
    });
    expect(result.code).toBe(0);
    const key = readFileSync(result.keyPath!, 'utf8');
    expect(createPublicKey(key).export({ format: 'jwk' }).x).toBe(publicKey);
    const api = daemonApi({
      loadConfig: () => loadHookConfig(account, { userPath: result.configPath!, managedPath: join(home, 'no-managed-config'), managedOwnerUid: 0 }),
      fetch: async (url, init) => {
        const headers = new Headers(init.headers);
        expect(headers.get('x-swayantra-key-id')).toBe(keyId);
        expect(verifySignedRequest({ method: init.method!, path: new URL(url).pathname, body: init.body,
          header: (name) => headers.get(name) ?? undefined, publicKey }).ok).toBe(true);
        expect(JSON.parse(init.body!)).toMatchObject({ source: { git: { host: 'github.com', repo: 'acme/api' } } });
        return { status: 200, headers: new Headers(), text: async () => JSON.stringify({ ...credential, kind: 'issued', leaseExpiresAt: new Date(Date.now() + 60_000).toISOString() }) };
      },
    });
    const sessions = new SessionRegistry((pid) => pid === 11 ? { pid, parent: 10, started: 'helper' } : pid === 10 ? { pid, parent: 1, started: 'cloud-runtime' } : null);
    sessions.record(11, 10, 'cloud-session', 'copilot-cloud-agent');
    const service = new DaemonService(api, 'fixture', sessions);
    const t = deps({ fetch: async (request) => {
      const reply = await service.handle(request, 11);
      if (!reply.ok || !reply.credential) throw new Error(NO_LEASE);
      return reply.credential;
    } });
    expect(await gitCredentialMain(['get'], t.d)).toBe(0);
    expect(t.out.join('')).toContain(`password=${credential.secret}`);
  });
});
